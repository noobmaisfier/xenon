use xenon_config::{CustomRule, CustomRuleAction, CustomRulePhase};

fn escape_seclang_str(s: &str) -> String {
    s.replace('"', "\\\"")
}

fn escape_seclang_single(s: &str) -> String {
    s.replace('\'', "\\'")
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

    let mut conditions: Vec<(String, String)> = Vec::new();
    let m = &rule.match_criteria;

    if let Some(exact) = &m.path_exact {
        conditions.push((
            "REQUEST_URI_RAW".to_string(),
            format!("@streq {}", escape_seclang_str(exact)),
        ));
    }
    if let Some(prefix) = &m.path_prefix {
        conditions.push((
            "REQUEST_URI".to_string(),
            format!("@beginsWith {}", escape_seclang_str(prefix)),
        ));
    }
    if let Some(re) = &m.path_regex {
        conditions.push((
            "REQUEST_URI".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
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
        ));
    }
    if !m.ip_cidrs.is_empty() {
        let joined = m.ip_cidrs.join(",");
        conditions.push((
            "REMOTE_ADDR".to_string(),
            format!("@ipMatch {joined}"),
        ));
    }
    if let Some(hdr) = &m.header {
        conditions.push((
            format!("REQUEST_HEADERS:{}", hdr.name),
            format!("@rx {}", escape_seclang_str(&hdr.regex)),
        ));
    }
    if let Some(re) = &m.query_regex {
        conditions.push((
            "QUERY_STRING".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
        ));
    }
    if let Some(re) = &m.body_regex {
        conditions.push((
            "REQUEST_BODY".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
        ));
    }
    if let Some(re) = &m.user_agent_regex {
        conditions.push((
            "REQUEST_HEADERS:User-Agent".to_string(),
            format!("@rx {}", escape_seclang_str(re)),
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
    for (idx, (var, op)) in conditions.into_iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == total;
        let chain_suffix = if is_last { "" } else { ",chain" };
        if is_first {
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"{action_str}{chain_suffix}\"\n"
            ));
        } else {
            let tail = if is_last { "t:none" } else { "t:none,chain" };
            out.push_str(&format!("    SecRule {var} \"{op}\" \"{tail}\"\n"));
        }
    }
    let _ = CustomRulePhase::BeforeCrs; // phase ordering handled by caller
    Some(out)
}
