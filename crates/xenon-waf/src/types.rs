use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMatchMode {
    Blocked,
    Monitored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRuleMatch {
    pub rule_id: String,
    pub category: String,
    pub message: String,
    pub matched_data: String,
    pub severity: String,
    pub mode: WafMatchMode,
}

#[derive(Debug, Clone)]
pub struct WafRequestInput {
    pub request_id: String,
    pub client_ip: String,
    pub client_port: i32,
    pub server_ip: String,
    pub server_port: i32,
    pub method: String,
    pub uri: String,
    pub http_version: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct WafDecision {
    pub blocked: bool,
    pub status_code: u16,
    pub matches: Vec<WafRuleMatch>,
    pub inspection_us: u64,
}

/// Map a CRS rule ID prefix (e.g. "942100" -> "sqli") to human-readable category.
pub fn category_for_rule_id(rule_id: &str) -> &'static str {
    if rule_id.starts_with("920") {
        "protocol_enforcement"
    } else if rule_id.starts_with("921") {
        "header_injection"
    } else if rule_id.starts_with("930") {
        "os_file_access"
    } else if rule_id.starts_with("931") {
        "rfi"
    } else if rule_id.starts_with("932") {
        "rce_native"
    } else if rule_id.starts_with("933") {
        "php"
    } else if rule_id.starts_with("934") {
        "generic_nodejs"
    } else if rule_id.starts_with("941") {
        "xss"
    } else if rule_id == "942290" {
        "nosql_mongodb"
    } else if rule_id.starts_with("942") {
        "sqli"
    } else if rule_id.starts_with("943") {
        "session_fixation"
    } else if rule_id.starts_with("944") {
        "java"
    } else if rule_id.starts_with("949") {
        "anomaly_blocking"
    } else if rule_id.starts_with("10") || rule_id.starts_with("90") {
        "custom_rule"
    } else {
        "waf"
    }
}

/// Conventional name of a ModSecurity severity number (0..=7).
fn severity_name(severity: Option<u8>) -> String {
    match severity {
        Some(0) => "EMERGENCY",
        Some(1) => "ALERT",
        Some(2) => "CRITICAL",
        Some(3) => "ERROR",
        Some(4) => "WARNING",
        Some(5) => "NOTICE",
        Some(6) => "INFO",
        Some(7) => "DEBUG",
        _ => "NOTICE",
    }
    .to_string()
}

/// Convert an engine rule message into the structured match the proxy,
/// metrics and dashboard consume. Replaces parsing ModSecurity's log text:
/// the engine reports the fields directly.
pub fn rule_message_to_match(
    message: &zentinel_modsec::engine::RuleMessage,
    mode: WafMatchMode,
) -> Option<WafRuleMatch> {
    let rule_id = message
        .rule_id
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    // Ignore CRS internal scoring/correlation noise unless no specific match exists
    if rule_id == "949110" || rule_id == "980130" || rule_id == "980170" {
        return None;
    }
    let category = category_for_rule_id(&rule_id).to_string();

    Some(WafRuleMatch {
        rule_id,
        category,
        message: message.msg.clone().unwrap_or_default(),
        matched_data: message.data.clone().unwrap_or_default(),
        severity: severity_name(message.severity),
        mode,
    })
}
