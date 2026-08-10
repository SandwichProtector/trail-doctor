pub mod assume_role;
pub mod common;
pub mod disable_logging;
pub mod new_ip;
pub mod privilege_escalation;

use crate::cloudtrail::Record;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MED"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRIT"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub detector: &'static str,
    pub severity: Severity,
    pub title: String,
    pub principal: String,
    pub event_name: String,
    pub event_time: Option<String>,
    pub ip: Option<String>,
    pub region: Option<String>,
    pub details: String,
}

pub trait Detector {
    fn name(&self) -> &'static str;
    fn check(&self, record: &Record, ctx: &Context) -> Option<Finding>;
}

pub struct Context {
    pub known_ips: std::collections::HashSet<String>,
}

impl Context {
    pub fn new(records: &[Record]) -> Self {
        // naive baseline: most frequent 2 IPs are "known", rest suspicious
        // In real usage you would feed --known-ips from a file.
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for r in records {
            if let Some(ip) = r.source_ip() {
                *counts.entry(ip.to_string()).or_default() += 1;
            }
        }
        let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        let known = sorted.into_iter().take(2).map(|(ip, _)| ip).collect();
        Self { known_ips: known }
    }
}

pub fn all_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(assume_role::AssumeRoleAnomaly),
        Box::new(disable_logging::DisableLogging),
        Box::new(privilege_escalation::PrivilegeEscalation),
        Box::new(new_ip::NewIp),
    ]
}
