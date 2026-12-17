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

/// Parse a ModSecurity log callback string into structured rule details.
pub fn parse_modsec_log_line(raw: &str, mode: WafMatchMode) -> Option<WafRuleMatch> {
    let rule_id = extract_bracket_field(raw, "id \"").unwrap_or_else(|| "unknown".to_string());
    // Ignore CRS internal scoring/correlation noise unless no specific match exists
    if rule_id == "949110" || rule_id == "980130" || rule_id == "980170" {
        return None;
    }
    let message = extract_bracket_field(raw, "msg \"").unwrap_or_else(|| raw.chars().take(180).collect());
    let matched_data = extract_bracket_field(raw, "data \"").unwrap_or_default();
    let severity = extract_bracket_field(raw, "severity \"").unwrap_or_else(|| "NOTICE".to_string());
    let category = category_for_rule_id(&rule_id).to_string();

    Some(WafRuleMatch {
        rule_id,
        category,
        message,
        matched_data,
        severity,
        mode,
    })
}

fn extract_bracket_field(haystack: &str, prefix: &str) -> Option<String> {
    let idx = haystack.find(prefix)?;
    let rest = &haystack[idx + prefix.len()..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    Some(out)
}
