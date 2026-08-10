use super::{Context, Detector, Finding, Severity};
use crate::cloudtrail::Record;

pub struct PrivilegeEscalation;

/// Common IAM privilege escalation techniques we watch for in CloudTrail
const RISKY_ACTIONS: &[(&str, &str)] = &[
    ("CreatePolicy", "create new policy then attach"),
    ("CreatePolicyVersion", "new policy version"),
    ("AttachUserPolicy", "attach policy to user"),
    ("AttachGroupPolicy", "attach policy to group"),
    ("AttachRolePolicy", "attach policy to role"),
    ("PutUserPolicy", "inline policy to user"),
    ("PutGroupPolicy", "inline policy to group"),
    ("PutRolePolicy", "inline policy to role"),
    ("AddUserToGroup", "add user to privileged group"),
    ("CreateLoginProfile", "create console login"),
    ("UpdateLoginProfile", "update login profile"),
    ("CreateAccessKey", "create access key"),
    ("UpdateAssumeRolePolicy", "update trust policy"),
];

impl Detector for PrivilegeEscalation {
    fn name(&self) -> &'static str {
        "priv_esc"
    }

    fn check(&self, record: &Record, _ctx: &Context) -> Option<Finding> {
        let name = record.event_name_str();
        let matched = RISKY_ACTIONS.iter().find(|(a, _)| *a == name);

        if let Some((_, desc)) = matched {
            // If event source is iam.amazonaws.com it's worth noting
            let is_iam = record
                .event_source
                .as_deref()
                .map(|s| s.contains("iam"))
                .unwrap_or(false);

            if !is_iam && name != "CreateAccessKey" {
                return None;
            }

            let severity = match name {
                "AttachUserPolicy" | "AttachRolePolicy" | "PutUserPolicy" | "PutRolePolicy" => {
                    Severity::Critical
                }
                _ => Severity::High,
            };

            return Some(Finding {
                detector: self.name(),
                severity,
                title: format!("Potential priv-esc: {name} ({desc})"),
                principal: record.principal(),
                event_name: name.to_string(),
                event_time: record.event_time.clone(),
                ip: record.source_ip().map(|s| s.to_string()),
                region: record.aws_region.clone(),
                details: format!(
                    "suspicious IAM write: {} by {}",
                    name,
                    record.principal()
                ),
            });
        }

        // Also catch iam:PassRole + ec2:RunInstances in close succession would need state – we flag PassRole alone as MED
        if name == "PassRole" {
            return Some(Finding {
                detector: self.name(),
                severity: Severity::Medium,
                title: "PassRole usage".into(),
                principal: record.principal(),
                event_name: name.to_string(),
                event_time: record.event_time.clone(),
                ip: record.source_ip().map(|s| s.to_string()),
                region: record.aws_region.clone(),
                details: "PassRole can lead to priv-esc when combined with service creation".into(),
            });
        }

        None
    }
}
