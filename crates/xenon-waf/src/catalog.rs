use regex::Regex;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use xenon_config::{CategoryMode, WafCategoriesConfig, WafConfig};

pub const CRS_CATEGORIES: &[(&str, &str)] = &[
    ("protocol_enforcement", "REQUEST-920-PROTOCOL-ENFORCEMENT.conf"),
    ("header_injection", "REQUEST-921-PROTOCOL-ATTACK.conf"),
    ("os_file_access", "REQUEST-930-APPLICATION-ATTACK-LFI.conf"),
    ("rfi", "REQUEST-931-APPLICATION-ATTACK-RFI.conf"),
    ("rce_native", "REQUEST-932-APPLICATION-ATTACK-RCE.conf"),
    ("php", "REQUEST-933-APPLICATION-ATTACK-PHP.conf"),
    ("generic_nodejs", "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf"),
    ("xss", "REQUEST-941-APPLICATION-ATTACK-XSS.conf"),
    ("sqli", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"),
    ("session_fixation", "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf"),
    ("java", "REQUEST-944-APPLICATION-ATTACK-JAVA.conf"),
];

#[derive(Debug, Clone, Serialize)]
pub struct ParsedCrsRule {
    pub id: String,
    pub category: String,
    pub file: String,
    pub msg: String,
    pub severity: String,
    pub paranoia_level: u8,
    pub phase: u8,
    pub targets: Vec<String>,
    pub operator: String,
    pub transforms: Vec<String>,
    pub tags: Vec<String>,
    pub description: String,
    pub raw_seclang: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrsRuleInfo {
    pub id: String,
    pub category: String,
    pub file: String,
    pub msg: String,
    pub severity: String,
    pub paranoia_level: u8,
    pub phase: u8,
    pub targets: Vec<String>,
    pub operator: String,
    pub transforms: Vec<String>,
    pub tags: Vec<String>,
    pub description: String,
    pub raw_seclang: String,
    pub category_mode: CategoryMode,
    pub override_mode: Option<CategoryMode>,
    pub effective_mode: CategoryMode,
}

pub fn mode_for_category(cats: &WafCategoriesConfig, name: &str) -> CategoryMode {
    match name {
        "protocol_enforcement" => cats.protocol_enforcement,
        "header_injection" => cats.header_injection,
        "os_file_access" => cats.os_file_access,
        "rfi" => cats.rfi,
        "rce_native" => cats.rce_native,
        "php" => cats.php,
        "generic_nodejs" => cats.generic_nodejs,
        "xss" => cats.xss,
        "sqli" => cats.sqli,
        "session_fixation" => cats.session_fixation,
        "java" => cats.java,
        "nosql_mongodb" => cats.nosql_mongodb,
        _ => CategoryMode::Off,
    }
}

pub fn category_for_rule_range(rule_id_or_range: &str) -> Option<&'static str> {
    let prefix = rule_id_or_range.split('-').next().unwrap_or("");
    if prefix == "942290" {
        Some("nosql_mongodb")
    } else if prefix.starts_with("920") {
        Some("protocol_enforcement")
    } else if prefix.starts_with("921") {
        Some("header_injection")
    } else if prefix.starts_with("930") {
        Some("os_file_access")
    } else if prefix.starts_with("931") {
        Some("rfi")
    } else if prefix.starts_with("932") {
        Some("rce_native")
    } else if prefix.starts_with("933") {
        Some("php")
    } else if prefix.starts_with("934") {
        Some("generic_nodejs")
    } else if prefix.starts_with("941") {
        Some("xss")
    } else if prefix.starts_with("942") {
        Some("sqli")
    } else if prefix.starts_with("943") {
        Some("session_fixation")
    } else if prefix.starts_with("944") {
        Some("java")
    } else {
        None
    }
}

pub fn resolve_crs_rule_file(crs_dir: &Path, file_name: &str) -> Option<PathBuf> {
    let direct = crs_dir.join("rules").join(file_name);
    if direct.exists() {
        return Some(direct);
    }
    let flat = crs_dir.join(file_name);
    if flat.exists() {
        return Some(flat);
    }
    None
}

/// Check if a numeric rule ID falls inside a CRS rule spec (`"942100"` or `"942100-942560"`).
pub fn rule_id_matches_spec(rule_id: &str, spec: &str) -> bool {
    let Ok(id_num) = rule_id.parse::<u64>() else {
        return rule_id == spec;
    };
    if let Some((a, b)) = spec.split_once('-') {
        if let (Ok(start), Ok(end)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            return id_num >= start && id_num <= end;
        }
    } else if let Ok(exact) = spec.trim().parse::<u64>() {
        return id_num == exact;
    }
    false
}

pub fn effective_rule_mode(cfg: &WafConfig, rule_id: &str, rule_category: &str) -> CategoryMode {
    if let Some(ov) = cfg.rule_overrides.get(rule_id) {
        return *ov;
    }
    let cat_mode = mode_for_category(&cfg.categories, rule_category);
    if cat_mode == CategoryMode::Block {
        let unconditionally_monitored = cfg.monitoring_overrides.iter().any(|o| {
            o.enabled
                && o.content_types.is_empty()
                && o.targets.is_empty()
                && o.rule_ids.iter().any(|spec| rule_id_matches_spec(rule_id, spec))
        });
        if unconditionally_monitored {
            return CategoryMode::Monitor;
        }
    }
    cat_mode
}

fn id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bid:['"]?(\d+)['"]?"#).expect("valid id regex"))
}

fn msg_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bmsg:(?:'((?:\\'|[^'])*)'|"((?:\\"|[^"])*)")"#).expect("valid msg regex")
    })
}

fn severity_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bseverity:['"]?([A-Za-z0-9_]+)['"]?"#).expect("valid severity regex")
    })
}

fn phase_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bphase:(\d+)"#).expect("valid phase regex"))
}

fn transform_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bt:([A-Za-z0-9_]+)"#).expect("valid transform regex"))
}

fn tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\btag:(?:'([^']*)'|"([^"]*)")"#).expect("valid tag regex")
    })
}

fn chain_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:^|[,\s"'])chain(?:[,\s"']|$)"#).expect("valid chain regex"))
}

struct LogicalDirective {
    joined: String,
    raw: String,
    comments: Vec<String>,
}

/// Join SecLang backslash line continuations into logical directives while preserving raw text and leading doc comments.
fn logical_directives(raw_file: &str) -> Vec<LogicalDirective> {
    let mut directives = Vec::new();
    let mut current_joined = String::new();
    let mut current_raw = String::new();
    let mut pending_comments: Vec<String> = Vec::new();

    for raw_line in raw_file.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if current_joined.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                let comment_body = trimmed.trim_start_matches('#').trim();
                if !comment_body.is_empty()
                    && !comment_body.starts_with("---------")
                    && !comment_body.starts_with("-= Paranoia Level")
                    && !comment_body.starts_with("Regular expression generated from")
                    && !comment_body.starts_with("To update the regular expression")
                    && !comment_body.starts_with("(consult https://coreruleset.org")
                    && !comment_body.starts_with("crs-toolchain ")
                {
                    pending_comments.push(comment_body.to_string());
                }
                continue;
            }
        }

        if !current_raw.is_empty() {
            current_raw.push('\n');
        }
        current_raw.push_str(line);

        if let Some(without_slash) = trimmed.strip_suffix('\\') {
            current_joined.push_str(without_slash.trim_end());
            current_joined.push(' ');
        } else {
            current_joined.push_str(trimmed);
            directives.push(LogicalDirective {
                joined: std::mem::take(&mut current_joined),
                raw: std::mem::take(&mut current_raw),
                comments: std::mem::take(&mut pending_comments),
            });
        }
    }

    if !current_joined.trim().is_empty() {
        directives.push(LogicalDirective {
            joined: current_joined,
            raw: current_raw,
            comments: pending_comments,
        });
    }
    directives
}

/// Extract `(targets, operator)` from a `SecRule VARIABLES "OPERATOR" "ACTIONS"` line.
fn extract_secrule_targets_and_operator(joined: &str) -> (Vec<String>, String) {
    let rest = if let Some(r) = joined.strip_prefix("SecRule") {
        r.trim_start()
    } else {
        return (Vec::new(), "SecAction".to_string());
    };
    let Some(first_space) = rest.find(char::is_whitespace) else {
        return (Vec::new(), String::new());
    };
    let vars_part = &rest[..first_space];
    let targets: Vec<String> = vars_part
        .split('|')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let after_vars = rest[first_space..].trim_start();
    let operator = if let Some(inner) = after_vars.strip_prefix('"') {
        let mut op = String::new();
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                op.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                break;
            } else {
                op.push(ch);
            }
        }
        op
    } else {
        after_vars.split_whitespace().next().unwrap_or("").to_string()
    };

    (targets, operator)
}

/// Parse all detection rules (`SecRule`/`SecAction` with `id` and `msg`) in a single CRS `.conf` file.
pub fn parse_crs_file(path: &Path, default_category: &str, file_name: &str) -> Vec<ParsedCrsRule> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let directives = logical_directives(&raw);
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();

    let mut i = 0;
    while i < directives.len() {
        let d = &directives[i];
        let dir = &d.joined;
        let starts_rule = dir.starts_with("SecRule ")
            || dir.starts_with("SecRule\t")
            || dir.starts_with("SecAction ")
            || dir.starts_with("SecAction\t");
        if !starts_rule {
            i += 1;
            continue;
        }

        // Collect chained SecRules belonging to this rule
        let mut full_raw = d.raw.clone();
        let mut chain_end = i;
        while chain_regex().is_match(&directives[chain_end].joined)
            && chain_end + 1 < directives.len()
        {
            chain_end += 1;
            full_raw.push('\n');
            full_raw.push_str(&directives[chain_end].raw);
        }

        let Some(id_cap) = id_regex().captures(dir) else {
            i = chain_end + 1;
            continue;
        };
        let id = id_cap[1].to_string();
        let Some(msg_cap) = msg_regex().captures(dir) else {
            i = chain_end + 1;
            continue;
        };
        if !seen_ids.insert(id.clone()) {
            i = chain_end + 1;
            continue;
        }

        let raw_msg = msg_cap
            .get(1)
            .or_else(|| msg_cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        let msg = raw_msg.replace("\\'", "'").replace("\\\"", "\"");

        let severity = severity_regex()
            .captures(dir)
            .map(|c| c[1].to_uppercase())
            .unwrap_or_else(|| "NOTICE".to_string());

        let phase = phase_regex()
            .captures(dir)
            .and_then(|c| c[1].parse::<u8>().ok())
            .unwrap_or(2);

        let (targets, operator) = extract_secrule_targets_and_operator(dir);

        let mut transforms = Vec::new();
        for tcap in transform_regex().captures_iter(dir) {
            let tname = tcap[1].to_string();
            if tname != "none" && !transforms.contains(&tname) {
                transforms.push(tname);
            }
        }

        let mut tags = Vec::new();
        let mut paranoia_level = 1u8;
        for tcap in tag_regex().captures_iter(dir) {
            let tag = tcap
                .get(1)
                .or_else(|| tcap.get(2))
                .map(|m| m.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(lvl) = tag.strip_prefix("paranoia-level/") {
                if let Ok(n) = lvl.parse::<u8>() {
                    paranoia_level = n;
                }
            }
            if !tag.is_empty() && tag != "OWASP_CRS" {
                tags.push(tag);
            }
        }

        let description = d.comments.join("\n");
        let category = if id == "942290" {
            "nosql_mongodb".to_string()
        } else {
            default_category.to_string()
        };

        out.push(ParsedCrsRule {
            id,
            category,
            file: file_name.to_string(),
            msg,
            severity,
            paranoia_level,
            phase,
            targets,
            operator,
            transforms,
            tags,
            description,
            raw_seclang: full_raw,
        });

        i = chain_end + 1;
    }
    out
}

/// Build the full CRS rule catalog annotated with effective category/override status.
pub fn build_crs_catalog(cfg: &WafConfig) -> Vec<CrsRuleInfo> {
    let mut rules = Vec::new();
    for (cat_name, file_name) in CRS_CATEGORIES {
        if let Some(path) = resolve_crs_rule_file(&cfg.crs_dir, file_name) {
            for r in parse_crs_file(&path, cat_name, file_name) {
                let category_mode = mode_for_category(&cfg.categories, &r.category);
                let override_mode = cfg.rule_overrides.get(&r.id).copied();
                let effective_mode = effective_rule_mode(cfg, &r.id, &r.category);
                rules.push(CrsRuleInfo {
                    id: r.id,
                    category: r.category,
                    file: r.file,
                    msg: r.msg,
                    severity: r.severity,
                    paranoia_level: r.paranoia_level,
                    phase: r.phase,
                    targets: r.targets,
                    operator: r.operator,
                    transforms: r.transforms,
                    tags: r.tags,
                    description: r.description,
                    raw_seclang: r.raw_seclang,
                    category_mode,
                    override_mode,
                    effective_mode,
                });
            }
        }
    }
    rules
}
