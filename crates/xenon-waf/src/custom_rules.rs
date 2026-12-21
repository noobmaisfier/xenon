use xenon_config::{CustomRule, CustomRuleAction, CustomRulePhase};

fn escape_seclang_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(c),
        }
    }
    out
}

fn escape_seclang_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(c),
        }
    }
    out
}

fn sanitize_seclang_header_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

fn is_valid_ip_or_cidr(raw: &str) -> bool {
    let s = raw.trim();
    if let Some((ip_s, prefix_s)) = s.split_once('/') {
        let Ok(ip) = ip_s.parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_s.parse::<u8>() else {
            return false;
        };
        match ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
    }
}

/// Compile a user-friendly YAML/UI `CustomRule` into native ModSecurity SecLang.
pub fn compile_custom_rule_to_seclang(rule: &CustomRule, for_monitor_bundle: bool) -> Option<String> {
    if !rule.enabled {
        return None;
    }

    // Enforce bundle runs Block/Allow rules; Monitor bundle runs Monitor rules.
    match (for_monitor_bundle, rule.action) {
        (false, CustomRuleAction::Monitor) => return None,
        (true, CustomRuleAction::Block | CustomRuleAction::Allow) => return None,
        _ => {}
    }

    let mut conditions: Vec<(String, String, &'static str)> = Vec::new();
    let m = &rule.match_criteria;

    if let Some(exact) = &m.path_exact {
        conditions.push((
            "REQUEST_URI".to_string(),
            format!("@rx ^{}(?:\\?|$)", escape_seclang_str(&regex::escape(exact))),
            "t:urlDecodeUni,t:normalizePath",
        ));
    }
    if let Some(prefix) = &m.path_prefix {
        conditions.push((
            "REQUEST_URI".to_string(),
            format!("@beginsWith {}", escape_seclang_str(prefix)),
            "t:urlDecodeUni,t:normalizePath",
        ));
    }
    if let Some(re) = &m.path_regex {
        conditions.push((
            "REQUEST_URI".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
            "t:urlDecodeUni,t:normalizePath",
        ));
    }
    if !m.methods.is_empty() {
        let joined = m
            .methods
            .iter()
            .map(|x| regex::escape(&x.to_uppercase()))
            .collect::<Vec<_>>()
            .join("|");
        conditions.push((
            "REQUEST_METHOD".to_string(),
            format!("@rx ^(?:{joined})$"),
            "t:none",
        ));
    }
    if !m.ip_cidrs.is_empty() {
        let joined = m
            .ip_cidrs
            .iter()
            .filter(|c| is_valid_ip_or_cidr(c))
            .map(|c| c.trim())
            .collect::<Vec<_>>()
            .join(",");
        if !joined.is_empty() {
            conditions.push((
                "REMOTE_ADDR".to_string(),
                format!("@ipMatch {joined}"),
                "t:none",
            ));
        }
    }
    if let Some(hdr) = &m.header {
        let clean_name = sanitize_seclang_header_name(&hdr.name);
        if !clean_name.is_empty() {
            conditions.push((
                format!("REQUEST_HEADERS:{clean_name}"),
                format!("@rx {}", escape_seclang_str(&hdr.regex)),
                "t:none",
            ));
        }
    }
    if let Some(re) = &m.query_regex {
        conditions.push((
            "QUERY_STRING".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
            "t:none",
        ));
    }
    if let Some(re) = &m.body_regex {
        conditions.push((
            "REQUEST_BODY".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
            "t:none",
        ));
    }
    if let Some(re) = &m.user_agent_regex {
        conditions.push((
            "REQUEST_HEADERS:User-Agent".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
            "t:none",
        ));
    }

    if conditions.is_empty() {
        return None;
    }

    let phase = if m.body_regex.is_some() { 2 } else { 1 };
    let msg = escape_seclang_single(&rule.name);
    let action_str = match rule.action {
        CustomRuleAction::Block => format!(
            "id:{},phase:{phase},deny,status:{},log,msg:'{msg}',tag:'XENON_CUSTOM'",
            rule.id, rule.status
        ),
        CustomRuleAction::Monitor => format!(
            "id:{},phase:{phase},pass,log,msg:'{msg}',tag:'XENON_CUSTOM_MONITOR'",
            rule.id
        ),
        CustomRuleAction::Allow => format!(
            "id:{},phase:{phase},allow:phase,nolog,msg:'{msg}',tag:'XENON_CUSTOM_ALLOW'",
            rule.id
        ),
    };

    let mut out = String::new();
    let total = conditions.len();
    for (idx, (var, op, transforms)) in conditions.into_iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == total;
        let chain_suffix = if is_last { "" } else { ",chain" };
        if is_first {
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"{action_str},{transforms}{chain_suffix}\"\n"
            ));
        } else {
            let tail = if is_last {
                transforms.to_string()
            } else {
                format!("{transforms},chain")
            };
            out.push_str(&format!("    SecRule {var} \"{op}\" \"{tail}\"\n"));
        }
    }
    let _ = CustomRulePhase::BeforeCrs; // phase ordering handled by caller
    Some(out)
}
