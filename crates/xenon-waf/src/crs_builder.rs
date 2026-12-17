use crate::custom_rules::compile_custom_rule_to_seclang;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use xenon_config::{
    CategoryMode, CustomRulePhase, ExclusionAction, WafCategoriesConfig, WafConfig, WafExclusion,
};

#[derive(Debug, Clone)]
pub struct GeneratedRulesets {
    pub enforce_plain: String,
    pub enforce_files: Vec<PathBuf>,
    pub enforce_post_plain: String,
    pub monitor_plain: Option<String>,
    pub monitor_files: Vec<PathBuf>,
    pub monitor_post_plain: String,
}

const CRS_CATEGORIES: &[(&str, &str)] = &[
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

fn mode_for_category(cats: &WafCategoriesConfig, name: &str) -> CategoryMode {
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
        _ => CategoryMode::Off,
    }
}

fn category_for_rule_range(rule_id_or_range: &str) -> Option<&'static str> {
    let prefix = rule_id_or_range.split('-').next().unwrap_or("");
    if prefix.starts_with("920") {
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

fn base_modsec_setup(cfg: &WafConfig, engine_mode: &str) -> String {
    let mut s = format!(
        r#"
SecRuleEngine {engine_mode}
SecRequestBodyAccess On
SecRequestBodyLimit {max_body}
SecRequestBodyNoFilesLimit {max_body}
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess {resp_body}
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial
SecPcreMatchLimit 100000
SecPcreMatchLimitRecursion 100000
SecAuditEngine Off
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
    "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body'"
"#,
        max_body = cfg.max_body_bytes,
        resp_body = if cfg.inspect_response_body { "On" } else { "Off" }
    );

    // CRS v4 initialization variables
    s.push_str(&format!(
        r#"
SecAction \
    "id:900990,\
    phase:1,\
    pass,\
    t:none,\
    nolog,\
    tag:'OWASP_CRS',\
    ver:'OWASP_CRS/4.0.0',\
    setvar:tx.crs_setup_version=400,\
    setvar:tx.blocking_paranoia_level={pl},\
    setvar:tx.detection_paranoia_level={pl},\
    setvar:tx.paranoia_level={pl},\
    setvar:tx.inbound_anomaly_score_threshold={in_th},\
    setvar:tx.outbound_anomaly_score_threshold={out_th},\
    setvar:tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE,\
    setvar:tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |text/plain|,\
    setvar:tx.allowed_http_versions=HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3,\
    setvar:tx.restricted_extensions=.asa/ .asax/ .ascx/ .backup/ .bak/ .bat/ .cdx/ .cer/ .cfg/ .cmd/ .com/ .config/ .conf/ .cs/ .csproj/ .csr/ .dat/ .db/ .dbf/ .dll/ .dos/ .htr/ .htw/ .ida/ .idc/ .idq/ .inc/ .ini/ .key/ .licx/ .lnk/ .log/ .mdb/ .old/ .pass/ .pdb/ .pol/ .printer/ .pwd/ .rdb/ .resources/ .resx/ .sql/ .swp/ .sys/ .vb/ .vbs/ .vbproj/ .vsdisco/ .webinfo/ .xsd/ .xsx/,\
    setvar:tx.restricted_headers=/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method-override/ /x-http-method/ /x-method-override/,\
    setvar:tx.enforce_bodyproc_urlencoded=1"
"#,
        pl = cfg.paranoia_level,
        in_th = cfg.anomaly_threshold_inbound,
        out_th = cfg.anomaly_threshold_outbound
    ));
    s
}

fn compile_exclusions(exclusions: &[WafExclusion], id_base: u32) -> String {
    let mut out = String::new();
    for (idx, excl) in exclusions.iter().enumerate() {
        let rule_id = id_base + (idx as u32) * 10;
        let (var, op) = if let Some(exact) = &excl.path_exact {
            ("REQUEST_URI_RAW", format!("@streq {}", exact.replace('"', "\\\"")))
        } else if let Some(prefix) = &excl.path_prefix {
            ("REQUEST_URI", format!("@beginsWith {}", prefix.replace('"', "\\\"")))
        } else if let Some(re) = &excl.path_regex {
            ("REQUEST_URI", format!("@rx {}", re.replace('"', "\\\"")))
        } else {
            continue;
        };

        let ctl_actions: Vec<String> = match excl.action {
            ExclusionAction::BypassAll => vec!["ctl:ruleEngine=Off".to_string()],
            ExclusionAction::DisableRules => {
                let mut ctls = Vec::new();
                for r in &excl.disable_rules {
                    ctls.push(format!("ctl:ruleRemoveById={r}"));
                }
                for t in &excl.disable_targets {
                    ctls.push(format!("ctl:ruleRemoveTargetById={};{}", t.rule_id, t.target));
                }
                if ctls.is_empty() {
                    continue;
                }
                ctls
            }
        };

        let ctl_str = ctl_actions.join(",");
        if excl.methods.is_empty() {
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"id:{rule_id},phase:1,pass,nolog,{ctl_str}\"\n"
            ));
        } else {
            let methods_re = excl
                .methods
                .iter()
                .map(|m| regex::escape(&m.to_uppercase()))
                .collect::<Vec<_>>()
                .join("|");
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"id:{rule_id},phase:1,pass,nolog,{ctl_str},chain\"\n    SecRule REQUEST_METHOD \"@rx ^(?:{methods_re})$\" \"t:none\"\n"
            ));
        }
    }
    out
}

fn resolve_crs_rule_file(crs_dir: &Path, file_name: &str) -> Option<PathBuf> {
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

fn collect_conf_files(dir: &Path) -> Vec<PathBuf> {
    if !dir.exists() || !dir.is_dir() {
        return Vec::new();
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
        .collect();
    files.sort();
    files
}

/// Build the dual SecLang rulesets (enforce + monitor) from `WafConfig`.
pub fn build_rulesets(cfg: &WafConfig) -> GeneratedRulesets {
    let crs_dir = &cfg.crs_dir;
    let mut enforce_plain = base_modsec_setup(cfg, "On");
    let mut enforce_files = Vec::new();
    let mut enforce_post_plain = String::new();

    if let Some(init_file) = resolve_crs_rule_file(crs_dir, "REQUEST-901-INITIALIZATION.conf") {
        enforce_files.push(init_file);
    }

    // Custom rules before CRS
    for rule in &cfg.custom_rules {
        if rule.phase == CustomRulePhase::BeforeCrs {
            if let Some(sec) = compile_custom_rule_to_seclang(rule, false) {
                enforce_plain.push_str(&sec);
            }
        }
    }
    if !cfg.custom_seclang_before_crs.trim().is_empty() {
        enforce_plain.push_str(&cfg.custom_seclang_before_crs);
        enforce_plain.push('\n');
    }
    if let Some(custom_dir) = &cfg.custom_rules_dir {
        enforce_files.extend(collect_conf_files(&custom_dir.join("before")));
    }

    // Endpoint exclusions
    enforce_plain.push_str(&compile_exclusions(&cfg.exclusions, 210_000));

    // Active BLOCK categories only
    for (cat_name, file_name) in CRS_CATEGORIES {
        if mode_for_category(&cfg.categories, cat_name) == CategoryMode::Block {
            if let Some(p) = resolve_crs_rule_file(crs_dir, file_name) {
                enforce_files.push(p);
            }
        }
    }

    // Request blocking evaluation (CRS 949)
    if let Some(block_eval) = resolve_crs_rule_file(crs_dir, "REQUEST-949-BLOCKING-EVALUATION.conf") {
        enforce_files.push(block_eval);
    }

    // Disable NoSQL/MongoDB rules inside SQLi if set to Off
    if cfg.categories.nosql_mongodb == CategoryMode::Off {
        enforce_post_plain.push_str("SecRuleRemoveById 942290\n");
    }

    // Remove rules overridden to monitoring from the enforce bundle
    let mut ovr_id = 220_000u32;
    for ovr in cfg.monitoring_overrides.iter().filter(|o| o.enabled) {
        if ovr.rule_ids.is_empty() {
            continue;
        }
        if ovr.content_types.is_empty() && ovr.targets.is_empty() {
            for r in &ovr.rule_ids {
                enforce_post_plain.push_str(&format!("SecRuleRemoveById {r}\n"));
            }
        } else if !ovr.content_types.is_empty() {
            let ct_re = ovr
                .content_types
                .iter()
                .map(|c| regex::escape(c))
                .collect::<Vec<_>>()
                .join("|");
            let mut ctls = Vec::new();
            for r in &ovr.rule_ids {
                if ovr.targets.is_empty() {
                    ctls.push(format!("ctl:ruleRemoveById={r}"));
                } else {
                    for t in &ovr.targets {
                        ctls.push(format!("ctl:ruleRemoveTargetById={r};{t}"));
                    }
                }
            }
            if !ctls.is_empty() {
                enforce_post_plain.push_str(&format!(
                    "SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)(?:{ct_re})\" \"id:{ovr_id},phase:1,pass,nolog,{}\"\n",
                    ctls.join(",")
                ));
                ovr_id += 1;
            }
        } else {
            for r in &ovr.rule_ids {
                for t in &ovr.targets {
                    enforce_post_plain.push_str(&format!("SecRuleUpdateTargetById {r} \"!{t}\"\n"));
                }
            }
        }
    }

    // Custom rules after CRS
    for rule in &cfg.custom_rules {
        if rule.phase == CustomRulePhase::AfterCrs {
            if let Some(sec) = compile_custom_rule_to_seclang(rule, false) {
                enforce_post_plain.push_str(&sec);
            }
        }
    }
    if !cfg.custom_seclang_after_crs.trim().is_empty() {
        enforce_post_plain.push_str(&cfg.custom_seclang_after_crs);
        enforce_post_plain.push('\n');
    }
    if let Some(custom_dir) = &cfg.custom_rules_dir {
        enforce_files.extend(collect_conf_files(&custom_dir.join("after")));
    }

    // Override blocking status code if custom status != 403
    if cfg.block_status != 403 {
        enforce_post_plain.push_str(&format!(
            "SecRuleUpdateActionById 949110 \"status:{}\"\n",
            cfg.block_status
        ));
    }

    // --- Build Monitor Bundle (DetectionOnly) ---
    let mut monitor_cat_files: BTreeSet<&'static str> = BTreeSet::new();
    for (cat_name, file_name) in CRS_CATEGORIES {
        if mode_for_category(&cfg.categories, cat_name) == CategoryMode::Monitor {
            monitor_cat_files.insert(*file_name);
        }
    }
    if cfg.categories.nosql_mongodb == CategoryMode::Monitor {
        monitor_cat_files.insert("REQUEST-942-APPLICATION-ATTACK-SQLI.conf");
    }

    let mut override_rule_ids_for_monitor: Vec<String> = Vec::new();
    for ovr in cfg.monitoring_overrides.iter().filter(|o| o.enabled) {
        for r in &ovr.rule_ids {
            override_rule_ids_for_monitor.push(r.clone());
            if let Some(cat) = category_for_rule_range(r) {
                if let Some((_, file_name)) = CRS_CATEGORIES.iter().find(|(n, _)| *n == cat) {
                    // Only load this file in monitor bundle if its category wasn't already off
                    if mode_for_category(&cfg.categories, cat) != CategoryMode::Off {
                        monitor_cat_files.insert(*file_name);
                    }
                }
            }
        }
    }

    let has_monitor_custom = cfg
        .custom_rules
        .iter()
        .any(|r| r.enabled && r.action == xenon_config::CustomRuleAction::Monitor);

    let (monitor_plain, monitor_files, monitor_post_plain) =
        if !monitor_cat_files.is_empty() || has_monitor_custom {
            let mut mp = base_modsec_setup(cfg, "DetectionOnly");
            let mut mf = Vec::new();
            let mut mpost = String::new();

            if let Some(init_file) = resolve_crs_rule_file(crs_dir, "REQUEST-901-INITIALIZATION.conf") {
                mf.push(init_file);
            }
            mp.push_str(&compile_exclusions(&cfg.exclusions, 310_000));

            for rule in &cfg.custom_rules {
                if rule.phase == CustomRulePhase::BeforeCrs {
                    if let Some(sec) = compile_custom_rule_to_seclang(rule, true) {
                        mp.push_str(&sec);
                    }
                }
            }

            for file_name in &monitor_cat_files {
                if let Some(p) = resolve_crs_rule_file(crs_dir, file_name) {
                    mf.push(p);
                }
            }

            // If a CRS file was loaded solely because of a monitoring_override inside a Block category,
            // make sure we don't duplicate alerts for rules that are still blocking in enforce_bundle:
            // keep only monitored rules in monitor_bundle when the category is Block!
            let mut block_cats_loaded_in_monitor = Vec::new();
            for (cat_name, file_name) in CRS_CATEGORIES {
                if monitor_cat_files.contains(*file_name)
                    && mode_for_category(&cfg.categories, cat_name) == CategoryMode::Block
                {
                    block_cats_loaded_in_monitor.push(*cat_name);
                }
            }

            // For any content_type-scoped monitoring_override, skip those rules in monitor_bundle
            // when the Content-Type does NOT match.
            let mut mid = 320_000u32;
            for ovr in cfg.monitoring_overrides.iter().filter(|o| o.enabled) {
                if !ovr.content_types.is_empty() && !ovr.rule_ids.is_empty() {
                    let ct_re = ovr
                        .content_types
                        .iter()
                        .map(|c| regex::escape(c))
                        .collect::<Vec<_>>()
                        .join("|");
                    let ctls: Vec<String> = ovr
                        .rule_ids
                        .iter()
                        .map(|r| format!("ctl:ruleRemoveById={r}"))
                        .collect();
                    mpost.push_str(&format!(
                        "SecRule REQUEST_HEADERS:Content-Type \"!@rx (?i)(?:{ct_re})\" \"id:{mid},phase:1,pass,nolog,{}\"\n",
                        ctls.join(",")
                    ));
                    mid += 1;
                }
            }

            // Ensure non-overridden rules from Block categories aren't double-logged by monitor_bundle
            if !block_cats_loaded_in_monitor.is_empty() && !override_rule_ids_for_monitor.is_empty() {
                // Keep monitoring overrides active; remove other rules in the block category range if needed
                // by noting CRS ranges. For example 942000-942999 except overridden IDs.
                for cat in block_cats_loaded_in_monitor {
                    let prefix = match cat {
                        "protocol_enforcement" => "920",
                        "header_injection" => "921",
                        "os_file_access" => "930",
                        "rfi" => "931",
                        "rce_native" => "932",
                        "php" => "933",
                        "generic_nodejs" => "934",
                        "xss" => "941",
                        "sqli" => "942",
                        "session_fixation" => "943",
                        "java" => "944",
                        _ => continue,
                    };
                    // Remove full category range EXCEPT overridden rules by removing before?
                    // Note: SecRuleRemoveById runs at parse time, so only remove non-overridden if
                    // we know exact subranges; simpler: remove 942110-942999 if only 942100 is monitored etc.,
                    // or deduplicate by rule_id in WafEngine::inspect!
                    let _ = prefix;
                }
            }

            for rule in &cfg.custom_rules {
                if rule.phase == CustomRulePhase::AfterCrs {
                    if let Some(sec) = compile_custom_rule_to_seclang(rule, true) {
                        mpost.push_str(&sec);
                    }
                }
            }

            (Some(mp), mf, mpost)
        } else {
            (None, Vec::new(), String::new())
        };

    GeneratedRulesets {
        enforce_plain,
        enforce_files,
        enforce_post_plain,
        monitor_plain,
        monitor_files,
        monitor_post_plain,
    }
}
