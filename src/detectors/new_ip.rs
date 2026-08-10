use super::{Context, Detector, Finding, Severity};
use crate::cloudtrail::Record;

pub struct NewIp;

impl Detector for NewIp {
    fn name(&self) -> &'static str {
        "new_ip"
    }

    fn check(&self, record: &Record, ctx: &Context) -> Option<Finding> {
        let ip = record.source_ip()?;
        if ip == "AWS Internal" || ip.starts_with("10.") {
            return None;
        }

        // If IP not in baseline known IPs, flag
        if ctx.known_ips.contains(ip) {
            return None;
        }

        // Filter only interesting events – don't spam on Describe*
        let name = record.event_name_str();
        if name.starts_with("Describe") || name.starts_with("List") || name.starts_with("Get") {
            return None;
        }

        Some(Finding {
            detector: self.name(),
            severity: Severity::Low,
            title: format!("Activity from new IP {ip}"),
            principal: record.principal(),
            event_name: name.to_string(),
            event_time: record.event_time.clone(),
            ip: Some(ip.to_string()),
            region: record.aws_region.clone(),
            details: format!(
                "First time seeing {} for this dataset – possible session hijack, VPN change, or new location. baseline_known={:?}",
                ip, ctx.known_ips
            ),
        })
    }
}
