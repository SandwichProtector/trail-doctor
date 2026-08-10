use super::{Context, Detector, Finding, Severity};
use crate::cloudtrail::Record;

pub struct DisableLogging;

const SUSPICIOUS: &[&str] = &[
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "StopConfigurationRecorder",
    "DeleteDeliveryChannel",
    "PutBucketLogging", // turning off access logging
];

impl Detector for DisableLogging {
    fn name(&self) -> &'static str {
        "disable_logging"
    }

    fn check(&self, record: &Record, _ctx: &Context) -> Option<Finding> {
        let name = record.event_name_str();
        if !SUSPICIOUS.contains(&name) {
            return None;
        }

        // UpdateTrail that disables log file validation or removes bucket is high risk
        let is_dangerous = match name {
            "StopLogging" | "DeleteTrail" | "StopConfigurationRecorder" | "DeleteDeliveryChannel" => true,
            "UpdateTrail" => {
                if let Some(params) = &record.request_parameters {
                    // look for disabling
                    let s = params.to_string().to_lowercase();
                    s.contains("false") || s.contains("null") || s.contains("\"bucketname\": \"\"")
                } else {
                    true
                }
            }
            _ => false,
        };

        Some(Finding {
            detector: self.name(),
            severity: if is_dangerous { Severity::Critical } else { Severity::High },
            title: format!("Logging tampering: {name}"),
            principal: record.principal(),
            event_name: name.to_string(),
            event_time: record.event_time.clone(),
            ip: record.source_ip().map(|s| s.to_string()),
            region: record.aws_region.clone(),
            details: format!(
                "Tampering with audit trail. Check requestParameters for {}",
                record
                    .request_parameters
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into())
                    .chars()
                    .take(200)
                    .collect::<String>()
            ),
        })
    }
}
