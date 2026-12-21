use crate::catalog::{build_crs_catalog, CrsRuleInfo};
use crate::crs_builder::{build_rulesets, GeneratedRulesets};
use crate::types::{rule_message_to_match, WafDecision, WafMatchMode, WafRequestInput, WafRuleMatch};
use arc_swap::ArcSwap;
use crossbeam_channel::{Receiver, Sender};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use tokio::sync::oneshot;
use tracing::info;
use xenon_config::WafConfig;
use zentinel_modsec::ModSecurity;

#[derive(Debug, Error)]
pub enum WafError {
    #[error("ModSecurity error: {0}")]
    ModSec(String),
    #[error("WAF worker queue full or unavailable")]
    QueueUnavailable,
}

const MAX_QUEUED_BODY_BYTES: usize = 256 * 1024 * 1024; // 256 MiB hard cap across queued WAF jobs

struct QueueBudgetGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for QueueBudgetGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

struct WorkerJob {
    input: WafRequestInput,
    reply: oneshot::Sender<Result<WafDecision, WafError>>,
    _budget: QueueBudgetGuard,
}

struct CompiledBundle {
    enabled: bool,
    block_status: u16,
    enforce: ModSecurity,
    monitor: Option<ModSecurity>,
    catalog: Arc<Vec<CrsRuleInfo>>,
}

/// Assemble one SecLang program: the inline setup, the CRS rule files by
/// absolute path (`Include` resolves absolute paths as given, whatever the
/// process cwd), then the inline post-processing. Order is significant:
/// the post-processing rules must come after the files they amend.
fn assemble(
    plain: &str,
    files: &[std::path::PathBuf],
    post: &str,
) -> String {
    let mut program = String::from(plain);
    for path in files {
        program.push_str("\nInclude ");
        program.push_str(&path.display().to_string());
        program.push('\n');
    }
    program.push_str(post);
    program
}

fn compile_rules_from_generated(
    rulesets: &GeneratedRulesets,
) -> Result<(ModSecurity, Option<ModSecurity>), WafError> {
    let enforce = ModSecurity::from_string(&assemble(
        &rulesets.enforce_plain,
        &rulesets.enforce_files,
        &rulesets.enforce_post_plain,
    ))
    .map_err(|e| WafError::ModSec(format!("enforce rules: {e}")))?;

    let monitor = match &rulesets.monitor_plain {
        Some(plain) => Some(
            ModSecurity::from_string(&assemble(
                plain,
                &rulesets.monitor_files,
                &rulesets.monitor_post_plain,
            ))
            .map_err(|e| WafError::ModSec(format!("monitor rules: {e}")))?,
        ),
        None => None,
    };

    Ok((enforce, monitor))
}

fn run_single_ruleset(
    ms: &ModSecurity,
    input: &WafRequestInput,
    mode: WafMatchMode,
) -> Result<(Option<u16>, Vec<WafRuleMatch>), WafError> {
    let mut tx = ms.new_transaction();
    tx.set_unique_id(&input.request_id);
    tx.set_client_addr(
        &input.client_ip,
        input.client_port.clamp(0, i32::from(u16::MAX)) as u16,
    );
    tx.set_server_addr(
        &input.server_ip,
        input.server_port.clamp(0, i32::from(u16::MAX)) as u16,
    );
    // The engine reads REQUEST_PROTOCOL verbatim, while libmodsecurity
    // prepended "HTTP/" itself: the proxy hands us "1.1", so normalise here
    // or CRS 920430 ("protocol version not allowed") fires on every request.
    let protocol = if input.http_version.starts_with("HTTP/") {
        input.http_version.clone()
    } else {
        format!("HTTP/{}", input.http_version)
    };
    tx.process_uri(&input.uri, &input.method, &protocol)
        .map_err(|e| WafError::ModSec(e.to_string()))?;

    for (k, v) in &input.headers {
        if !k.contains('\0') && !v.contains('\0') {
            let _ = tx.add_request_header(k, v);
        }
    }

    tx.process_request_headers()
        .map_err(|e| WafError::ModSec(e.to_string()))?;

    // zentinel-modsec only records an intervention for a disruptive action
    // (deny/block/redirect/drop) in RuleEngineMode::On, so no extra filter
    // is needed here (unlike libmodsecurity's ModSecurityIntervention).
    let mut intervention_status = tx.intervention().map(|iv| iv.status);

    if intervention_status.is_none() {
        if let Some(body) = &input.body {
            if !body.is_empty() {
                tx.append_request_body(body)
                    .map_err(|e| WafError::ModSec(e.to_string()))?;
            }
        }
        tx.process_request_body()
            .map_err(|e| WafError::ModSec(e.to_string()))?;

        intervention_status = tx.intervention().map(|iv| iv.status);
    }

    // Phase 5 (logging) runs even after an intervention, and its rules can
    // still add messages, so read the messages after it.
    let _ = tx.process_logging();
    let matches = tx
        .messages()
        .iter()
        .filter_map(|m| rule_message_to_match(m, mode))
        .collect();
    Ok((intervention_status, matches))
}

/// Thread-safe, hot-reloadable WAF engine powered by the pure-Rust
/// `zentinel-modsec` SecLang engine running OWASP CRS v4.
/// Evaluation runs on a dedicated OS worker pool so Pingora async threads
/// never block.
pub struct WafEngine {
    tx: Sender<WorkerJob>,
    queued_bytes: Arc<AtomicUsize>,
    config: Arc<ArcSwap<WafConfig>>,
    bundle: Arc<ArcSwap<CompiledBundle>>,
    generation: Arc<AtomicU64>,
}

impl WafEngine {
    pub fn new(initial: WafConfig, workers: usize) -> Result<Arc<Self>, WafError> {
        let compiled = Arc::new(Self::build_bundle(&initial, true)?);
        let bundle = Arc::new(ArcSwap::from(compiled));
        let config = Arc::new(ArcSwap::from_pointee(initial));
        let generation = Arc::new(AtomicU64::new(1));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let (tx, rx): (Sender<WorkerJob>, Receiver<WorkerJob>) = crossbeam_channel::bounded(4096);

        let worker_count = workers.max(2);
        for idx in 0..worker_count {
            let rx_c = rx.clone();
            let bundle_c = Arc::clone(&bundle);

            std::thread::Builder::new()
                .name(format!("xenon-waf-{idx}"))
                .spawn(move || {
                    while let Ok(job) = rx_c.recv() {
                        let current_bundle = bundle_c.load();
                        let result = Self::evaluate_on_worker(&current_bundle, &job.input);
                        let _ = job.reply.send(result);
                    }
                })
                .map_err(|e| WafError::ModSec(format!("spawn waf worker: {e}")))?;
        }

        info!(workers = worker_count, "Initialized zentinel-modsec WAF worker pool");
        Ok(Arc::new(Self {
            tx,
            queued_bytes,
            config,
            bundle,
            generation,
        }))
    }

    fn build_bundle(cfg: &WafConfig, include_catalog: bool) -> Result<CompiledBundle, WafError> {
        let catalog = if include_catalog {
            Arc::new(build_crs_catalog(cfg))
        } else {
            Arc::new(Vec::new())
        };
        if !cfg.enabled {
            // An empty SecLang program: keeps the bundle types uniform
            // without compiling any rule.
            let empty = ModSecurity::from_string("")
                .map_err(|e| WafError::ModSec(format!("empty ruleset: {e}")))?;
            return Ok(CompiledBundle {
                enabled: false,
                block_status: cfg.block_status,
                enforce: empty,
                monitor: None,
                catalog,
            });
        }
        let generated = build_rulesets(cfg);
        let (mut enforce, monitor) = compile_rules_from_generated(&generated)?;
        enforce.set_default_status(cfg.block_status);
        Ok(CompiledBundle {
            enabled: true,
            block_status: cfg.block_status,
            enforce,
            monitor,
            catalog,
        })
    }

    fn evaluate_on_worker(
        bundle: &CompiledBundle,
        input: &WafRequestInput,
    ) -> Result<WafDecision, WafError> {
        if !bundle.enabled {
            return Ok(WafDecision::default());
        }
        let started = Instant::now();
        let (intervention, mut matches) =
            run_single_ruleset(&bundle.enforce, input, WafMatchMode::Blocked)?;

        if intervention.is_none() {
            for m in &mut matches {
                m.mode = WafMatchMode::Monitored;
            }
            if let Some(mon) = &bundle.monitor {
                if let Ok((_, mon_matches)) =
                    run_single_ruleset(mon, input, WafMatchMode::Monitored)
                {
                    if matches.is_empty() {
                        matches = mon_matches;
                    } else if !mon_matches.is_empty() {
                        let blocked_ids: HashSet<String> =
                            matches.iter().map(|m| m.rule_id.clone()).collect();
                        for m in mon_matches {
                            if !blocked_ids.contains(&m.rule_id) {
                                matches.push(m);
                            }
                        }
                    }
                }
            }
        }

        let blocked = intervention.is_some();
        let status_code = intervention
            .map(|s| if s == 0 { bundle.block_status } else { s })
            .unwrap_or(200);

        Ok(WafDecision {
            blocked,
            status_code,
            matches,
            inspection_us: started.elapsed().as_micros() as u64,
        })
    }

    /// Validate a candidate `WafConfig` by compiling both enforce and monitor rulesets.
    pub fn validate_config(cfg: &WafConfig) -> Result<(), WafError> {
        let _ = Self::build_bundle(cfg, false)?;
        Ok(())
    }

    /// Return the pre-parsed CRS rule catalog cached at startup/reload.
    pub fn catalog(&self) -> Arc<Vec<CrsRuleInfo>> {
        Arc::clone(&self.bundle.load().catalog)
    }

    /// Atomically hot-reload the WAF engine with a new validated configuration.
    pub fn reload(&self, new_cfg: WafConfig) -> Result<u64, WafError> {
        let new_bundle = Arc::new(Self::build_bundle(&new_cfg, true)?);
        self.bundle.store(new_bundle);
        self.config.store(Arc::new(new_cfg));
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        info!(generation = next_gen, "WAF rulesets hot-reloaded");
        Ok(next_gen)
    }

    pub fn config(&self) -> Arc<WafConfig> {
        self.config.load_full()
    }

    /// Evaluate a request asynchronously on the WAF worker pool.
    pub async fn inspect(&self, input: WafRequestInput) -> Result<WafDecision, WafError> {
        if !self.config.load().enabled {
            return Ok(WafDecision::default());
        }
        let body_bytes = input.body.as_ref().map_or(0, |b| b.len());
        if body_bytes > 0 {
            let prev = self.queued_bytes.fetch_add(body_bytes, Ordering::AcqRel);
            if prev.saturating_add(body_bytes) > MAX_QUEUED_BODY_BYTES {
                self.queued_bytes.fetch_sub(body_bytes, Ordering::AcqRel);
                return Err(WafError::QueueUnavailable);
            }
        }
        let budget = QueueBudgetGuard {
            counter: Arc::clone(&self.queued_bytes),
            bytes: body_bytes,
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(WorkerJob {
                input,
                reply: reply_tx,
                _budget: budget,
            })
            .map_err(|_| WafError::QueueUnavailable)?;
        reply_rx.await.map_err(|_| WafError::QueueUnavailable)?
    }
}
