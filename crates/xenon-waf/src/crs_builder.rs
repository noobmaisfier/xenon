use crate::catalog::{
    category_for_rule_range, effective_rule_mode, mode_for_category, parse_crs_file,
    resolve_crs_rule_file, rule_id_matches_spec, CRS_CATEGORIES,
};
use crate::custom_rules::compile_custom_rule_to_seclang;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use xenon_config::{
    CategoryMode, CustomRulePhase, ExclusionAction, WafConfig, WafExclusion,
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

    // CRS v4 initialization variables. List-valued variables compared with
    // `@within` (allowed_http_versions, allowed_request_content_type) are
    // pipe-delimited, as upstream CRS writes them: each entry is compared as
    // a whole. Keep the pipes when editing these values - without them CRS
    // rule 920430 ("HTTP protocol version not allowed") blocks every request
    // on zentinel-modsec, which does not tokenise the list on spaces the way
    // libmodsecurity did.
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
    setvar:tx.allowed_http_versions=|HTTP/1.0| |HTTP/1.1| |HTTP/2| |HTTP/2.0| |HTTP/3|,\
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

fn escape_excl_arg(s: &str) -> String {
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

fn compile_exclusions(exclusions: &[WafExclusion], id_base: u32) -> String {
    let mut out = String::new();
    for (idx, excl) in exclusions.iter().enumerate() {
        let rule_id = id_base + (idx as u32) * 10;
        let (var, op) = if let Some(exact) = &excl.path_exact {
            (
                "REQUEST_URI_RAW",
                format!("@rx ^{}(?:\\?|$)", escape_excl_arg(&regex::escape(exact))),
            )
        } else if let Some(prefix) = &excl.path_prefix {
            ("REQUEST_URI", format!("@beginsWith {}", escape_excl_arg(prefix)))
        } else if let Some(re) = &excl.path_regex {
            ("REQUEST_URI", format!("@rx {}", escape_excl_arg(re)))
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
        // Never apply path-based exclusions to URIs carrying traversal or encoded dot segments
        // (e.g. /api/webhooks/../admin/secret), because the router normalizes them to another path.
        let anti_traversal =
            "    SecRule REQUEST_URI_RAW \"!@rx (?i)(?:/\\.\\.(?:/|\\?|$)|%2e%2e|%252e|\\\\|//)\"";
        if excl.methods.is_empty() {
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"id:{rule_id},phase:1,pass,nolog,{ctl_str},chain\"\n{anti_traversal} \"t:none\"\n"
            ));
        } else {
            let methods_re = excl
                .methods
                .iter()
                .map(|m| regex::escape(&m.to_uppercase()))
                .collect::<Vec<_>>()
                .join("|");
            out.push_str(&format!(
                "SecRule {var} \"{op}\" \"id:{rule_id},phase:1,pass,nolog,{ctl_str},chain\"\n{anti_traversal} \"t:none,chain\"\n    SecRule REQUEST_METHOD \"@rx ^(?:{methods_re})$\" \"t:none\"\n"
            ));
        }
    }
    out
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

fn is_conditional_ct_monitored(cfg: &WafConfig, rule_id: &str) -> bool {
    cfg.monitoring_overrides.iter().any(|o| {
        o.enabled
            && !o.content_types.is_empty()
            && o.rule_ids.iter().any(|spec| rule_id_matches_spec(rule_id, spec))
    })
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

    // Endpoint exclusions emitted before custom rules so BypassAll covers them too
    enforce_plain.push_str(&compile_exclusions(&cfg.exclusions, 210_000));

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

    // Partition CRS categories & per-rule overrides into enforce and monitor sets
    let mut monitor_cat_files: BTreeSet<&'static str> = BTreeSet::new();
    let mut monitor_removals: Vec<String> = Vec::new();

    for (cat_name, file_name) in CRS_CATEGORIES {
        if let Some(p) = resolve_crs_rule_file(crs_dir, file_name) {
            let parsed_rules = parse_crs_file(&p, cat_name, file_name);
            if !parsed_rules.is_empty() {
                let mut enforce_ids = Vec::new();
                let mut non_enforce_ids = Vec::new();
                let mut monitor_ids = Vec::new();
                let mut non_monitor_ids = Vec::new();

                for r in &parsed_rules {
                    let eff = effective_rule_mode(cfg, &r.id, &r.category);
                    if eff == CategoryMode::Block {
                        enforce_ids.push(r.id.clone());
                    } else {
                        non_enforce_ids.push(r.id.clone());
                    }

                    let keep_for_conditional_ct =
                        eff == CategoryMode::Block && is_conditional_ct_monitored(cfg, &r.id);
                    if eff == CategoryMode::Monitor || keep_for_conditional_ct {
                        monitor_ids.push(r.id.clone());
                    } else {
                        non_monitor_ids.push(r.id.clone());
                    }
                }

                if !enforce_ids.is_empty() {
                    enforce_files.push(p.clone());
                    for id in non_enforce_ids {
                        enforce_post_plain.push_str(&format!("SecRuleRemoveById {id}\n"));
                    }
                }
                if !monitor_ids.is_empty() {
                    monitor_cat_files.insert(*file_name);
                    monitor_removals.extend(non_monitor_ids);
                }
                continue;
            }
        }

        // Fallback if CRS files aren't on disk (e.g. host unit test without /etc/xenon/crs)
        let cat_mode = mode_for_category(&cfg.categories, cat_name);
        if cat_mode == CategoryMode::Block {
            if let Some(p) = resolve_crs_rule_file(crs_dir, file_name) {
                enforce_files.push(p);
            }
        } else if cat_mode == CategoryMode::Monitor {
            monitor_cat_files.insert(*file_name);
        }
    }

    // Apply rule_overrides for enforce/monitor even if CRS files weren't parsed
    for (rule_id, mode) in &cfg.rule_overrides {
        match mode {
            CategoryMode::Monitor | CategoryMode::Off => {
                // Only emit if not already emitted from catalog parsing
                let directive = format!("SecRuleRemoveById {rule_id}\n");
                if !enforce_post_plain.contains(&directive) {
                    enforce_post_plain.push_str(&directive);
                }
            }
            CategoryMode::Block => {}
        }
    }

    // Request blocking evaluation (CRS 949)
    if let Some(block_eval) = resolve_crs_rule_file(crs_dir, "REQUEST-949-BLOCKING-EVALUATION.conf") {
        enforce_files.push(block_eval);
    }

    // Disable NoSQL/MongoDB fallback when CRS files weren't parsed
    if cfg.categories.nosql_mongodb == CategoryMode::Off
        && !cfg.rule_overrides.contains_key("942290")
        && !enforce_post_plain.contains("SecRuleRemoveById 942290\n")
    {
        enforce_post_plain.push_str("SecRuleRemoveById 942290\n");
    }

    // Conditional content_type / target monitoring_overrides still remove targeted rules/vars from enforce
    let mut ovr_id = 220_000u32;
    for ovr in cfg.monitoring_overrides.iter().filter(|o| o.enabled) {
        if ovr.rule_ids.is_empty() {
            continue;
        }
        if !ovr.content_types.is_empty() {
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
        } else if !ovr.targets.is_empty() {
            for r in &ovr.rule_ids {
                for t in &ovr.targets {
                    enforce_post_plain.push_str(&format!("SecRuleUpdateTargetById {r} \"!{t}\"\n"));
                }
            }
        } else {
            for r in &ovr.rule_ids {
                if !r.contains('-') {
                    if matches!(cfg.rule_overrides.get(r), Some(CategoryMode::Block)) {
                        continue;
                    }
                    let directive = format!("SecRuleRemoveById {r}\n");
                    if !enforce_post_plain.contains(&directive) {
                        enforce_post_plain.push_str(&directive);
                    }
                } else {
                    // Range fallback when files weren't parsed
                    if enforce_post_plain.is_empty() || resolve_crs_rule_file(crs_dir, "REQUEST-942-APPLICATION-ATTACK-SQLI.conf").is_none() {
                        enforce_post_plain.push_str(&format!("SecRuleRemoveById {r}\n"));
                    }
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

    if cfg.block_status != 403 {
        enforce_post_plain.push_str(&format!(
            "SecRuleUpdateActionById 949110 \"status:{}\"\n",
            cfg.block_status
        ));
    }

    // --- Build Monitor Bundle (DetectionOnly) ---
    for ovr in cfg.monitoring_overrides.iter().filter(|o| o.enabled) {
        for r in &ovr.rule_ids {
            if let Some(cat) = category_for_rule_range(r) {
                if let Some((_, file_name)) = CRS_CATEGORIES.iter().find(|(n, _)| *n == cat) {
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

            for id in monitor_removals {
                mpost.push_str(&format!("SecRuleRemoveById {id}\n"));
            }

            // Conditional content-type rules inside monitor bundle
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
