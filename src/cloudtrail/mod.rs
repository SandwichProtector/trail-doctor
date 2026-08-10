use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Minimal CloudTrail record – we only deserialize what we need.
/// Real CloudTrail has ~80 fields; serde will ignore unknown ones.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub event_time: Option<String>,
    pub event_name: Option<String>,
    pub event_source: Option<String>,
    pub aws_region: Option<String>,
    #[serde(alias = "sourceIPAddress", alias = "source_ip_address")]
    pub source_i_p_address: Option<String>,
    pub user_identity: Option<UserIdentity>,
    pub user_agent: Option<String>,
    pub error_code: Option<String>,
    pub request_parameters: Option<serde_json::Value>,
    pub response_elements: Option<serde_json::Value>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserIdentity {
    #[serde(rename = "type")]
    pub type_: Option<String>,
    pub arn: Option<String>,
    pub user_name: Option<String>,
    pub account_id: Option<String>,
    pub session_context: Option<serde_json::Value>,
}

impl Record {
    pub fn source_ip(&self) -> Option<&str> {
        self.source_i_p_address.as_deref()
    }

    pub fn event_name_str(&self) -> &str {
        self.event_name.as_deref().unwrap_or("Unknown")
    }

    pub fn principal(&self) -> String {
        if let Some(ui) = &self.user_identity {
            ui.arn
                .clone()
                .or(ui.user_name.clone())
                .unwrap_or_else(|| ui.type_.clone().unwrap_or_else(|| "unknown".to_string()))
        } else {
            "unknown".to_string()
        }
    }
}

/// Reader that handles both JSON-Lines (one record per line) and a JSON array file.
pub struct Reader;

impl Reader {
    pub fn from_file(path: &str) -> anyhow::Result<Vec<Record>> {
        let data = std::fs::read_to_string(path)?;
        Self::from_str(&data)
    }

    pub fn from_str(data: &str) -> anyhow::Result<Vec<Record>> {
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Ok(vec![]);
        }

        // Try array first
        if trimmed.starts_with('[') {
            let v: Vec<Record> = serde_json::from_str(trimmed)?;
            return Ok(v);
        }

        // JSONL
        let mut out = Vec::new();
        for (i, line) in data.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // CloudTrail files sometimes have {"Records":[ ... ]}
            if line.contains("\"Records\"") {
                if let Ok(wrapper) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(arr) = wrapper.get("Records").and_then(|r| r.as_array()) {
                        for r in arr {
                            if let Ok(rec) = serde_json::from_value::<Record>(r.clone()) {
                                out.push(rec);
                            }
                        }
                        continue;
                    }
                }
            }
            match serde_json::from_str::<Record>(line) {
                Ok(r) => out.push(r),
                Err(e) => eprintln!("warn: skipping line {}: {}", i + 1, e),
            }
        }
        Ok(out)
    }
}
