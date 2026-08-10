mod cloudtrail;
mod detectors;

use clap::{Parser, ValueEnum};
use colored::*;
use detectors::{Context, Finding, Severity};
use std::collections::BTreeMap;
use tabled::{Table, Tabled};

/// Cheap, fast CloudTrail anomaly hunter – no SIEM needed
#[derive(Parser, Debug)]
#[command(name = "trail-doctor", version, about)]
struct Cli {
    /// Path to CloudTrail JSON lines file (or JSON array)
    #[arg(value_name = "FILE")]
    file: String,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Output::Table)]
    output: Output,

    /// Minimum severity to show
    #[arg(long, value_enum, default_value_t = SevFilter::Low)]
    min_sev: SevFilter,

    /// Only run specific detectors (comma separated)
    #[arg(long)]
    only: Option<String>,

    /// Show stats summary only
    #[arg(long)]
    summary_only: bool,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq)]
enum Output {
    Table,
    Json,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq, PartialOrd)]
enum SevFilter {
    Low,
    Medium,
    High,
    Critical,
}

impl SevFilter {
    fn includes(&self, sev: &Severity) -> bool {
        match (self, sev) {
            (SevFilter::Low, _) => true,
            (SevFilter::Medium, Severity::Low) => false,
            (SevFilter::Medium, _) => true,
            (SevFilter::High, Severity::Low) | (SevFilter::High, Severity::Medium) => false,
            (SevFilter::High, _) => true,
            (SevFilter::Critical, Severity::Critical) => true,
            (SevFilter::Critical, _) => false,
        }
    }
}

#[derive(Tabled)]
struct Row {
    #[tabled(rename = "SEV")]
    sev: String,
    #[tabled(rename = "DETECTOR")]
    detector: String,
    title: String,
    principal: String,
    event: String,
    ip: String,
    time: String,
}

fn sev_color(s: &Severity) -> ColoredString {
    match s {
        Severity::Low => s.to_string().blue(),
        Severity::Medium => s.to_string().yellow(),
        Severity::High => s.to_string().red(),
        Severity::Critical => s.to_string().red().bold(),
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let records = cloudtrail::Reader::from_file(&cli.file)?;
    if records.is_empty() {
        eprintln!("no records found in {}", cli.file);
        return Ok(());
    }

    let ctx = Context::new(&records);
    let all = detectors::all_detectors();

    let filter: Option<Vec<String>> = cli
        .only
        .as_ref()
        .map(|s| s.split(',').map(|x| x.trim().to_string()).collect());

    let mut findings: Vec<Finding> = Vec::new();

    for rec in &records {
        for det in &all {
            if let Some(ref only) = filter {
                if !only.iter().any(|o| o == det.name()) {
                    continue;
                }
            }
            if let Some(f) = det.check(rec, &ctx) {
                if cli.min_sev.includes(&f.severity) {
                    findings.push(f);
                }
            }
        }
    }

    // sort by severity desc then time
    findings.sort_by(|a, b| {
        let ord = severity_rank(&b.severity).cmp(&severity_rank(&a.severity));
        if ord == std::cmp::Ordering::Equal {
            a.event_time.cmp(&b.event_time)
        } else {
            ord
        }
    });

    if cli.summary_only {
        print_summary(&findings, records.len());
        return Ok(());
    }

    match cli.output {
        Output::Json => {
            println!("{}", serde_json::to_string_pretty(&findings_serializable(&findings))?);
        }
        Output::Table => {
            if findings.is_empty() {
                println!("{}", "✓ No findings – trail looks clean".green());
            } else {
                let rows: Vec<Row> = findings
                    .iter()
                    .map(|f| Row {
                        sev: sev_color(&f.severity).to_string(),
                        detector: f.detector.to_string(),
                        title: truncate(&f.title, 42),
                        principal: truncate(f.principal.split('/').last().unwrap_or(&f.principal), 22).to_string(),
                        event: f.event_name.clone(),
                        ip: f.ip.clone().unwrap_or_else(|| "-".into()),
                        time: f.event_time.clone().unwrap_or_else(|| "-".into()),
                    })
                    .collect();
                let table = Table::new(rows).to_string();
                println!("{table}");
                println!();
                for f in &findings {
                    if matches!(f.severity, Severity::Critical | Severity::High) {
                        println!("{} {} – {}", sev_color(&f.severity), f.title.bold(), f.details.dimmed());
                    }
                }
            }
            println!();
            print_summary(&findings, records.len());
        }
    }

    Ok(())
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn findings_serializable(findings: &[Finding]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "detector": f.detector,
                "severity": f.severity.to_string(),
                "title": f.title,
                "principal": f.principal,
                "event": f.event_name,
                "time": f.event_time,
                "ip": f.ip,
                "region": f.region,
                "details": f.details
            })
        })
        .collect()
}

fn print_summary(findings: &[Finding], total: usize) {
    let mut by_sev: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_det: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *by_sev.entry(f.severity.to_string()).or_default() += 1;
        *by_det.entry(f.detector.to_string()).or_default() += 1;
    }
    println!("{}", "── Summary ──".bold());
    println!("  records scanned: {}", total);
    println!("  findings: {}", findings.len());
    for (k, v) in by_sev {
        println!("    {k}: {v}");
    }
    for (k, v) in by_det {
        println!("    detector {k}: {v}");
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max - 1])
    }
}
