use crate::detectors::Finding;

#[allow(dead_code)]
pub fn redact_arn(arn: &str) -> String {
    // Keep shape but hide account for safe sharing
    if arn.len() > 25 {
        format!("{}…{}", &arn[..12], &arn[arn.len() - 8..])
    } else {
        arn.to_string()
    }
}

#[allow(dead_code)]
pub fn format_table_header() -> String {
    format!(
        "{:<10} {:<8} {:<28} {:<20} {:<12} {}",
        "SEV", "DET", "TITLE", "PRINCIPAL", "IP", "TIME"
    )
}

#[allow(dead_code)]
pub fn finding_to_row(f: &Finding) -> String {
    format!(
        "{:<10} {:<8} {:<28} {:<20} {:<12} {}",
        f.severity.to_string(),
        f.detector,
        truncate(&f.title, 28),
        truncate(&f.principal.split('/').last().unwrap_or(&f.principal), 20),
        f.ip.clone().unwrap_or_else(|| "-".into()),
        f.event_time.clone().unwrap_or_else(|| "-".into())
    )
}

#[allow(dead_code)]
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max - 1])
    }
}
