use super::{Context, Detector, Finding, Severity};
use crate::cloudtrail::Record;

pub struct AssumeRoleAnomaly;

impl Detector for AssumeRoleAnomaly {
    fn name(&self) -> &'static str {
        "assume_role"
    }

    fn check(&self, record: &Record, _ctx: &Context) -> Option<Finding> {
        // STS AssumeRole outside typical pattern
        let name = record.event_name_str();
        if name != "AssumeRole" && name != "AssumeRoleWithSAML" && name != "AssumeRoleWithWebIdentity" {
            return None;
        }

        let error = record.error_code.is_some();
        // If error, more suspicious
        let severity = if error { Severity::High } else { Severity::Medium };

        // Heuristic: cross-account assume is higher risk
        let is_cross_account = record
            .request_parameters
            .as_ref()
            .and_then(|v| v.get("roleArn"))
            .and_then(|v| v.as_str())
            .map(|arn| {
                // if userIdentity account != role ARN account
                if let Some(uid) = &record.user_identity {
                    if let Some(acct) = &uid.account_id {
                        return !arn.contains(acct);
                    }
                }
                false
            })
            .unwrap_or(false);

        let sev = if is_cross_account { Severity::High } else { severity };

        Some(Finding {
            detector: self.name(),
            severity: sev,
            title: if is_cross_account {
                "Cross-account AssumeRole".into()
            } else {
                "AssumeRole call".into()
            },
            principal: record.principal(),
            event_name: name.to_string(),
            event_time: record.event_time.clone(),
            ip: record.source_ip().map(|s| s.to_string()),
            region: record.aws_region.clone(),
            details: format!(
                "role={} err={:?} userAgent={}",
                record
                    .request_parameters
                    .as_ref()
                    .and_then(|v| v.get("roleArn"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown"),
                record.error_code,
                record.user_agent.as_deref().unwrap_or("-")
            ),
        })
    }
}
