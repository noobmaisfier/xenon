use crate::crs_builder::{build_rulesets, GeneratedRulesets};
use crate::types::{parse_modsec_log_line, WafDecision, WafMatchMode, WafRequestInput, WafRuleMatch};
use arc_swap::ArcSwap;
use crossbeam_channel::{Receiver, Sender};
use modsecurity::{ModSecurity, Rules};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use thiserror::Error;
use tokio::sync::oneshot;
use tracing::info;
use xenon_config::WafConfig;

static GLOBAL_MSC: OnceLock<ModSecurity> = OnceLock::new();

fn global_msc() -> &'static ModSecurity {
    GLOBAL_MSC.get_or_init(|| {
        ModSecurity::builder()
            .with_connector_info("Xenon-WAF/0.1")
            .expect("connector info")
            .with_log_callbacks()
            .build()
    })
}

#[derive(Debug, Error)]
pub enum WafError {
    #[error("ModSecurity error: {0}")]
    ModSec(String),
    #[error("WAF worker queue full or unavailable")]
    QueueUnavailable,
}

struct WorkerJob {
    input: WafRequestInput,
    reply: oneshot::Sender<Result<WafDecision, WafError>>,
}

struct CompiledBundle {
    enabled: bool,
    block_status: u16,
    enforce_rules: Rules,
    monitor_rules: Option<Rules>,
}

fn compile_rules_from_generated(rulesets: &GeneratedRulesets) -> Result<(Rules, Option<Rules>), WafError> {
    let mut enforce = Rules::new();
    enforce
        .add_plain(&rulesets.enforce_plain)
        .map_err(|e| WafError::ModSec(format!("enforce setup: {e}")))?;
    for path in &rulesets.enforce_files {
        enforce
            .add_file(path)
            .map_err(|e| WafError::ModSec(format!("enforce file {}: {e}", path.display())))?;
    }
    if !rulesets.enforce_post_plain.trim().is_empty() {
        enforce
            .add_plain(&rulesets.enforce_post_plain)
            .map_err(|e| WafError::ModSec(format!("enforce post-rules: {e}")))?;
    }

    let monitor = if let Some(mp) = &rulesets.monitor_plain {
        let mut mon = Rules::new();
        mon.add_plain(mp)
            .map_err(|e| WafError::ModSec(format!("monitor setup: {e}")))?;
        for path in &rulesets.monitor_files {
            mon.add_file(path)
                .map_err(|e| WafError::ModSec(format!("monitor file {}: {e}", path.display())))?;
        }
        if !rulesets.monitor_post_plain.trim().is_empty() {
            mon.add_plain(&rulesets.monitor_post_plain)
                .map_err(|e| WafError::ModSec(format!("monitor post-rules: {e}")))?;
        }
        Some(mon)
    } else {
        None
    };

    Ok((enforce, monitor))
}

fn run_single_ruleset(
    ms: &ModSecurity,
    rules: &Rules,
    input: &WafRequestInput,
    mode: WafMatchMode,
) -> Result<(Option<u16>, Vec<WafRuleMatch>), WafError> {
    let captured: Arc<Mutex<Vec<WafRuleMatch>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_cb = Arc::clone(&captured);

    let mut tx = ms
        .transaction_builder()
        .with_rules(rules)
        .with_id(&input.request_id)
        .with_logging(move |msg| {
            if let Some(line) = msg {
                if let Some(parsed) = parse_modsec_log_line(line, mode) {
                    captured_cb.lock().push(parsed);
                }
            }
        })
        .build()
        .map_err(|e| WafError::ModSec(e.to_string()))?;

    tx.process_connection(
        &input.client_ip,
        input.client_port,
        &input.server_ip,
        input.server_port,
    )
    .map_err(|e| WafError::ModSec(e.to_string()))?;

    tx.process_uri(&input.uri, &input.method, &input.http_version)
        .map_err(|e| WafError::ModSec(e.to_string()))?;

    for (k, v) in &input.headers {
        if !k.contains('\0') && !v.contains('\0') {
            let _ = tx.add_request_header(k, v);
        }
    }

    tx.process_request_headers()
        .map_err(|e| WafError::ModSec(e.to_string()))?;

    let mut intervention_status = tx
        .intervention()
        .filter(|iv| iv.disruptive())
        .map(|iv| iv.status() as u16);

    if intervention_status.is_none() {
        if let Some(body) = &input.body {
            if !body.is_empty() {
                tx.append_request_body(body)
                    .map_err(|e| WafError::ModSec(e.to_string()))?;
            }
        }
        tx.process_request_body()
            .map_err(|e| WafError::ModSec(e.to_string()))?;

        intervention_status = tx
            .intervention()
            .filter(|iv| iv.disruptive())
            .map(|iv| iv.status() as u16);
    }

    let _ = tx.process_logging();
    let matches = std::mem::take(&mut *captured.lock());
    Ok((intervention_status, matches))
}

/// Thread-safe, hot-reloadable WAF engine powered by `libmodsecurity` v3 + OWASP CRS v4.
/// Offloads C++ evaluation to a dedicated OS worker pool so Pingora async threads never block.
pub struct WafEngine {
    tx: Sender<WorkerJob>,
    config: Arc<ArcSwap<WafConfig>>,
    bundle: Arc<ArcSwap<CompiledBundle>>,
    generation: Arc<AtomicU64>,
}

impl WafEngine {
    pub fn new(initial: WafConfig, workers: usize) -> Result<Arc<Self>, WafError> {
        // Ensure singleton ModSecurity exists before compiling rules
        let _ = global_msc();
        let compiled = Arc::new(Self::build_bundle(&initial)?);
        let bundle = Arc::new(ArcSwap::from(compiled));
        let config = Arc::new(ArcSwap::from_pointee(initial));
        let generation = Arc::new(AtomicU64::new(1));
        let (tx, rx): (Sender<WorkerJob>, Receiver<WorkerJob>) = crossbeam_channel::bounded(4096);

        let worker_count = workers.max(2);
        for idx in 0..worker_count {
            let rx_c = rx.clone();
            let bundle_c = Arc::clone(&bundle);

            std::thread::Builder::new()
                .name(format!("xenon-waf-{idx}"))
                .spawn(move || {
                    let ms = global_msc();
                    while let Ok(job) = rx_c.recv() {
                        let current_bundle = bundle_c.load();
                        let result = Self::evaluate_on_worker(ms, &current_bundle, &job.input);
                        let _ = job.reply.send(result);
                    }
                })
                .map_err(|e| WafError::ModSec(format!("spawn waf worker: {e}")))?;
        }

        info!(workers = worker_count, "Initialized libmodsecurity v3 WAF worker pool");
        Ok(Arc::new(Self {
            tx,
            config,
            bundle,
            generation,
        }))
    }

    fn build_bundle(cfg: &WafConfig) -> Result<CompiledBundle, WafError> {
        if !cfg.enabled {
            return Ok(CompiledBundle {
                enabled: false,
                block_status: cfg.block_status,
                enforce_rules: Rules::new(),
                monitor_rules: None,
            });
        }
        let generated = build_rulesets(cfg);
        let (enforce_rules, monitor_rules) = compile_rules_from_generated(&generated)?;
        Ok(CompiledBundle {
            enabled: true,
            block_status: cfg.block_status,
            enforce_rules,
            monitor_rules,
        })
    }

    fn evaluate_on_worker(
        ms: &ModSecurity,
        bundle: &CompiledBundle,
        input: &WafRequestInput,
    ) -> Result<WafDecision, WafError> {
        if !bundle.enabled {
            return Ok(WafDecision::default());
        }
        let started = Instant::now();
        let (intervention, mut matches) =
            run_single_ruleset(ms, &bundle.enforce_rules, input, WafMatchMode::Blocked)?;

        if intervention.is_none() {
            for m in &mut matches {
                m.mode = WafMatchMode::Monitored;
            }
        }

        if let Some(mon_rules) = &bundle.monitor_rules {
            let blocked_ids: HashSet<String> = matches.iter().map(|m| m.rule_id.clone()).collect();
            if let Ok((_, mon_matches)) =
                run_single_ruleset(ms, mon_rules, input, WafMatchMode::Monitored)
            {
                for m in mon_matches {
                    if !blocked_ids.contains(&m.rule_id) {
                        matches.push(m);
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
        let _ = Self::build_bundle(cfg)?;
        Ok(())
    }

    /// Atomically hot-reload the WAF engine with a new validated configuration.
    pub fn reload(&self, new_cfg: WafConfig) -> Result<u64, WafError> {
        let new_bundle = Arc::new(Self::build_bundle(&new_cfg)?);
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
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(WorkerJob {
                input,
                reply: reply_tx,
            })
            .map_err(|_| WafError::QueueUnavailable)?;
        reply_rx.await.map_err(|_| WafError::QueueUnavailable)?
    }
}
