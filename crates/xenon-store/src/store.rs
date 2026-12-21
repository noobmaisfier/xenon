use crate::redact::{redact_yaml_secrets, sha256_hex, truncate_chars, REDACTED_SENTINEL};
use crate::schema::{INIT_PRAGMAS_NEW_DB, INIT_PRAGMAS_RUNTIME, SCHEMA_V1_DDL};
use chrono::Utc;
use parking_lot::{Condvar, Mutex};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::thread::JoinHandle;
use thiserror::Error;
use tracing::{error, info, warn};
use xenon_config::StorageConfig;

pub const MAX_URI_CHARS: usize = 512;
pub const MAX_DETAIL_CHARS: usize = 512;
pub const MAX_EXTRA_JSON_CHARS: usize = 2048;
pub const MAX_AUDIT_ENTRIES: usize = 10_000;
pub const OVERVIEW_COUNTERS_KV_KEY: &str = "overview_counters";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Store writer channel disconnected")]
    Disconnected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigVersionSummary {
    pub id: i64,
    pub generation: u64,
    pub created_at: i64,
    pub actor: String,
    pub source: String,
    pub sha256: String,
    pub comment: Option<String>,
    pub has_redacted_secrets: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigVersion {
    pub id: i64,
    pub generation: u64,
    pub created_at: i64,
    pub actor: String,
    pub source: String,
    pub sha256: String,
    pub comment: Option<String>,
    pub has_redacted_secrets: bool,
    pub yaml_body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    #[serde(default)]
    pub id: i64,
    pub ts_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    #[serde(default)]
    pub id: i64,
    pub ts_ms: i64,
    pub kind: String, // "waf" | "bot" | "ip_acl"
    pub request_id: String,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub route_id: Option<String>,
    pub rule_or_reason: String,
    pub category: String,
    pub mode: String,
    pub score: Option<u8>,
    pub severity: Option<String>,
    pub detail: String,
    pub extra_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityHourlyStat {
    pub hour_ts: i64,
    pub kind: String,
    pub key_id: String,
    pub category: String,
    pub mode: String,
    pub route_id: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeseriesRow {
    pub resolution: String, // "1m" | "1h"
    pub bucket_ts: i64,
    pub label: String,
    pub requests: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub waf_blocked: u64,
    pub waf_monitored: u64,
    pub bot_blocked: u64,
    pub bot_challenged: u64,
    pub ip_acl_blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStats {
    pub enabled: bool,
    pub db_path: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub config_versions: u64,
    pub audit_entries: u64,
    pub security_events: u64,
    pub hourly_stat_rows: u64,
    pub timeseries_rows: u64,
    pub dropped_events: u64,
    pub retention_days: u32,
    pub stats_retention_days: u32,
    pub max_security_events: usize,
    pub config_history_limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HourlyKey {
    hour_ts: i64,
    kind: String,
    key_id: String,
    category: String,
    mode: String,
    route_id: String,
}

enum ControlCmd {
    ConfigVersion {
        generation: u64,
        created_at: i64,
        actor: String,
        source: String,
        sha256: String,
        comment: Option<String>,
        yaml_body: String,
    },
    Audit(AuditEntry),
    FlushHourlyStats,
    SaveTimeseries(Vec<TimeseriesRow>),
    SaveKv {
        key: String,
        value_json: String,
        updated_at: i64,
    },
    Purge,
    Flush(std::sync::mpsc::SyncSender<()>),
}

struct WriterQueues {
    control: VecDeque<ControlCmd>,
    events: VecDeque<SecurityEvent>,
    shutdown: bool,
    event_capacity: usize,
}

struct SharedQueues {
    queues: Mutex<WriterQueues>,
    cv: Condvar,
}

impl SharedQueues {
    fn new(event_capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::new(WriterQueues {
                control: VecDeque::new(),
                events: VecDeque::with_capacity(event_capacity.min(4096)),
                shutdown: false,
                event_capacity,
            }),
            cv: Condvar::new(),
        })
    }

    fn push_control(&self, cmd: ControlCmd) -> bool {
        let mut q = self.queues.lock();
        if q.shutdown {
            return false;
        }
        q.control.push_back(cmd);
        self.cv.notify_one();
        true
    }

    fn try_push_event(&self, ev: SecurityEvent) -> bool {
        let mut q = self.queues.lock();
        if q.shutdown || q.events.len() >= q.event_capacity {
            return false;
        }
        q.events.push_back(ev);
        self.cv.notify_one();
        true
    }

    fn shutdown(&self) {
        let mut q = self.queues.lock();
        q.shutdown = true;
        self.cv.notify_one();
    }
}

/// Optional callback invoked when the bounded security-event queue drops an item.
pub type DropHook = Arc<dyn Fn() + Send + Sync>;

/// Bounded single-node SQLite operational store with a dedicated non-blocking writer thread.
///
/// Control commands (`config_versions`, `audit_log`, `timeseries`, `kv_state`, `purge`, `flush`)
/// use a dedicated priority queue so they are never dropped even if high-volume security events
/// saturate the bounded event queue during an attack or flood.
pub struct XenonStore {
    config: StorageConfig,
    db_path: PathBuf,
    reader: Mutex<Connection>,
    shared: Arc<SharedQueues>,
    writer_join: Mutex<Option<JoinHandle<()>>>,
    pending_hourly: Arc<Mutex<HashMap<HourlyKey, u64>>>,
    dropped_events: AtomicU64,
    drop_hook: Option<DropHook>,
}

impl XenonStore {
    pub fn open(config: StorageConfig) -> Result<Arc<Self>, StoreError> {
        Self::open_with_drop_hook(config, None)
    }

    pub fn open_with_drop_hook(
        config: StorageConfig,
        drop_hook: Option<DropHook>,
    ) -> Result<Arc<Self>, StoreError> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db_path = config.data_dir.join("xenon.db");
        let is_new_db = !db_path.exists()
            || std::fs::metadata(&db_path).map(|m| m.len() == 0).unwrap_or(true);

        let writer_conn = Connection::open(&db_path)?;
        if is_new_db {
            writer_conn.execute_batch(INIT_PRAGMAS_NEW_DB)?;
        }
        writer_conn.execute_batch(INIT_PRAGMAS_RUNTIME)?;
        writer_conn.execute_batch(SCHEMA_V1_DDL)?;

        let reader_conn = Connection::open(&db_path)?;
        reader_conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;")?;

        let pending_hourly: Arc<Mutex<HashMap<HourlyKey, u64>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let shared = SharedQueues::new(config.queue_capacity.max(1));

        let writer_cfg = config.clone();
        let writer_hourly = Arc::clone(&pending_hourly);
        let writer_shared = Arc::clone(&shared);
        let join = std::thread::Builder::new()
            .name("xenon-store-writer".to_string())
            .spawn(move || writer_loop(writer_conn, writer_shared, writer_hourly, writer_cfg))?;

        info!(path = %db_path.display(), "SQLite operational store initialized");

        Ok(Arc::new(Self {
            config,
            db_path,
            reader: Mutex::new(reader_conn),
            shared,
            writer_join: Mutex::new(Some(join)),
            pending_hourly,
            dropped_events: AtomicU64::new(0),
            drop_hook,
        }))
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    fn inc_dropped(&self) {
        self.dropped_events.fetch_add(1, Ordering::Relaxed);
        if let Some(hook) = &self.drop_hook {
            hook();
        }
    }

    /// Record a config snapshot after redacting literal secrets (deduplicated vs latest row).
    pub fn record_config_version(
        &self,
        generation: u64,
        actor: impl Into<String>,
        source: impl Into<String>,
        raw_yaml: &str,
        comment: Option<String>,
    ) {
        let redacted = redact_yaml_secrets(raw_yaml);
        let sha256 = sha256_hex(&redacted);
        self.shared.push_control(ControlCmd::ConfigVersion {
            generation,
            created_at: Utc::now().timestamp_millis(),
            actor: actor.into(),
            source: source.into(),
            sha256,
            comment,
            yaml_body: redacted,
        });
    }

    pub fn record_audit(&self, entry: AuditEntry) {
        self.shared.push_control(ControlCmd::Audit(entry));
    }

    /// Record a security event (truncated and bounded) plus its hourly aggregate.
    /// The hourly aggregate is buffered in memory so it is never lost under a queue flood.
    pub fn record_security_event(&self, mut ev: SecurityEvent) {
        let hour_ts = ev.ts_ms.div_euclid(1000).div_euclid(3600);
        let key = HourlyKey {
            hour_ts,
            kind: ev.kind.clone(),
            key_id: ev.rule_or_reason.clone(),
            category: ev.category.clone(),
            mode: ev.mode.clone(),
            route_id: ev.route_id.clone().unwrap_or_default(),
        };
        {
            let mut map = self.pending_hourly.lock();
            *map.entry(key).or_insert(0) += 1;
        }

        ev.uri = truncate_chars(&ev.uri, MAX_URI_CHARS);
        ev.detail = truncate_chars(&ev.detail, MAX_DETAIL_CHARS);
        if ev.extra_json.chars().count() > MAX_EXTRA_JSON_CHARS {
            // Avoid slicing mid-JSON and corrupting stored payloads.
            ev.extra_json = r#"{"truncated":true}"#.to_string();
        }
        if !self.shared.try_push_event(ev) {
            self.inc_dropped();
        }
    }

    pub fn flush_hourly_stats(&self) {
        self.shared.push_control(ControlCmd::FlushHourlyStats);
    }

    pub fn save_timeseries(&self, rows: Vec<TimeseriesRow>) {
        if rows.is_empty() {
            return;
        }
        self.shared.push_control(ControlCmd::SaveTimeseries(rows));
    }

    pub fn save_kv(&self, key: impl Into<String>, value_json: String) {
        self.shared.push_control(ControlCmd::SaveKv {
            key: key.into(),
            value_json,
            updated_at: Utc::now().timestamp_millis(),
        });
    }

    pub fn trigger_purge(&self) {
        self.shared.push_control(ControlCmd::Purge);
    }

    /// Flush all queued control commands, security events, and pending hourly stats synchronously.
    pub fn flush_sync(&self) -> Result<(), StoreError> {
        let (ack_tx, ack_rx) = sync_channel(1);
        if !self.shared.push_control(ControlCmd::Flush(ack_tx)) {
            return Err(StoreError::Disconnected);
        }
        ack_rx.recv().map_err(|_| StoreError::Disconnected)?;
        Ok(())
    }

    pub fn list_config_versions(
        &self,
        limit: usize,
    ) -> Result<Vec<ConfigVersionSummary>, StoreError> {
        let conn = self.reader.lock();
        let pattern = format!("%{REDACTED_SENTINEL}%");
        let mut stmt = conn.prepare(
            "SELECT id, generation, created_at, actor, source, sha256, comment,
                    CASE WHEN yaml_body LIKE ?2 THEN 1 ELSE 0 END
             FROM config_versions
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.min(500) as i64, pattern], |row| {
                Ok(ConfigVersionSummary {
                    id: row.get(0)?,
                    generation: row.get::<_, i64>(1)?.max(0) as u64,
                    created_at: row.get(2)?,
                    actor: row.get(3)?,
                    source: row.get(4)?,
                    sha256: row.get(5)?,
                    comment: row.get(6)?,
                    has_redacted_secrets: row.get::<_, i64>(7)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_config_version(&self, id: i64) -> Result<Option<ConfigVersion>, StoreError> {
        let conn = self.reader.lock();
        let mut stmt = conn.prepare(
            "SELECT id, generation, created_at, actor, source, sha256, comment, yaml_body
             FROM config_versions
             WHERE id = ?1",
        )?;
        let res = stmt
            .query_row(params![id], |row| {
                let yaml_body: String = row.get(7)?;
                let has_redacted_secrets = yaml_body.contains(REDACTED_SENTINEL);
                Ok(ConfigVersion {
                    id: row.get(0)?,
                    generation: row.get::<_, i64>(1)?.max(0) as u64,
                    created_at: row.get(2)?,
                    actor: row.get(3)?,
                    source: row.get(4)?,
                    sha256: row.get(5)?,
                    comment: row.get(6)?,
                    has_redacted_secrets,
                    yaml_body,
                })
            })
            .optional()?;
        Ok(res)
    }

    pub fn list_audit_log(
        &self,
        action: Option<&str>,
        limit: usize,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.reader.lock();
        let mut stmt = conn.prepare(
            "SELECT id, ts_ms, actor, action, target, details_json
             FROM audit_log
             WHERE (?1 IS NULL OR action = ?1)
               AND (?2 IS NULL OR ts_ms >= ?2)
               AND (?3 IS NULL OR ts_ms <= ?3)
             ORDER BY ts_ms DESC, id DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![action, since_ms, until_ms, limit.min(1000) as i64],
                |row| {
                    Ok(AuditEntry {
                        id: row.get(0)?,
                        ts_ms: row.get(1)?,
                        actor: row.get(2)?,
                        action: row.get(3)?,
                        target: row.get(4)?,
                        details_json: row.get(5)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn query_security_events(
        &self,
        kind: &str,
        limit: usize,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
    ) -> Result<Vec<SecurityEvent>, StoreError> {
        let conn = self.reader.lock();
        let mut stmt = conn.prepare(
            "SELECT id, ts_ms, kind, request_id, client_ip, method, host, uri,
                    route_id, rule_or_reason, category, mode, score, severity, detail, extra_json
             FROM security_events
             WHERE kind = ?1
               AND (?2 IS NULL OR ts_ms >= ?2)
               AND (?3 IS NULL OR ts_ms <= ?3)
             ORDER BY ts_ms DESC, id DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![kind, since_ms, until_ms, limit.min(2000) as i64],
                |row| {
                    Ok(SecurityEvent {
                        id: row.get(0)?,
                        ts_ms: row.get(1)?,
                        kind: row.get(2)?,
                        request_id: row.get(3)?,
                        client_ip: row.get(4)?,
                        method: row.get(5)?,
                        host: row.get(6)?,
                        uri: row.get(7)?,
                        route_id: row.get(8)?,
                        rule_or_reason: row.get(9)?,
                        category: row.get(10)?,
                        mode: row.get(11)?,
                        score: row.get::<_, Option<i64>>(12)?.map(|v| v.clamp(0, 255) as u8),
                        severity: row.get(13)?,
                        detail: row.get(14)?,
                        extra_json: row.get(15)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn query_hourly_stats(
        &self,
        kind: Option<&str>,
        since_hour: i64,
    ) -> Result<Vec<SecurityHourlyStat>, StoreError> {
        let conn = self.reader.lock();
        let mut stmt = conn.prepare(
            "SELECT hour_ts, kind, key_id, category, mode, route_id, count
             FROM security_hourly_stats
             WHERE hour_ts >= ?1
               AND (?2 IS NULL OR kind = ?2)
             ORDER BY hour_ts DESC, count DESC
             LIMIT 5000",
        )?;
        let rows = stmt
            .query_map(params![since_hour, kind], |row| {
                Ok(SecurityHourlyStat {
                    hour_ts: row.get(0)?,
                    kind: row.get(1)?,
                    key_id: row.get(2)?,
                    category: row.get(3)?,
                    mode: row.get(4)?,
                    route_id: row.get(5)?,
                    count: row.get::<_, i64>(6)?.max(0) as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn load_timeseries(
        &self,
        resolution: &str,
        min_bucket_ts: i64,
    ) -> Result<Vec<TimeseriesRow>, StoreError> {
        let conn = self.reader.lock();
        let mut stmt = conn.prepare(
            "SELECT resolution, bucket_ts, label, requests, errors, cache_hits,
                    waf_blocked, waf_monitored, bot_blocked, bot_challenged, ip_acl_blocked
             FROM timeseries_buckets
             WHERE resolution = ?1 AND bucket_ts >= ?2
             ORDER BY bucket_ts ASC",
        )?;
        let rows = stmt
            .query_map(params![resolution, min_bucket_ts], |row| {
                Ok(TimeseriesRow {
                    resolution: row.get(0)?,
                    bucket_ts: row.get(1)?,
                    label: row.get(2)?,
                    requests: row.get::<_, i64>(3)?.max(0) as u64,
                    errors: row.get::<_, i64>(4)?.max(0) as u64,
                    cache_hits: row.get::<_, i64>(5)?.max(0) as u64,
                    waf_blocked: row.get::<_, i64>(6)?.max(0) as u64,
                    waf_monitored: row.get::<_, i64>(7)?.max(0) as u64,
                    bot_blocked: row.get::<_, i64>(8)?.max(0) as u64,
                    bot_challenged: row.get::<_, i64>(9)?.max(0) as u64,
                    ip_acl_blocked: row.get::<_, i64>(10)?.max(0) as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn load_kv(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.reader.lock();
        let res = conn
            .query_row(
                "SELECT value_json FROM kv_state WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(res)
    }

    pub fn stats_snapshot(&self) -> StoreStats {
        let wal_path = self.db_path.with_extension("db-wal");
        let db_bytes = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);
        let wal_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let count_of = |conn: &Connection, table: &str| -> u64 {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            conn.query_row(&sql, [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                .max(0) as u64
        };
        let conn = self.reader.lock();
        StoreStats {
            enabled: self.config.enabled,
            db_path: self.db_path.display().to_string(),
            db_bytes,
            wal_bytes,
            config_versions: count_of(&conn, "config_versions"),
            audit_entries: count_of(&conn, "audit_log"),
            security_events: count_of(&conn, "security_events"),
            hourly_stat_rows: count_of(&conn, "security_hourly_stats"),
            timeseries_rows: count_of(&conn, "timeseries_buckets"),
            dropped_events: self.dropped_events(),
            retention_days: self.config.retention_days,
            stats_retention_days: self.config.stats_retention_days,
            max_security_events: self.config.max_security_events,
            config_history_limit: self.config.config_history_limit,
        }
    }
}

impl Drop for XenonStore {
    fn drop(&mut self) {
        self.shared.shutdown();
        if let Some(j) = self.writer_join.lock().take() {
            let _ = j.join();
        }
    }
}

fn writer_loop(
    mut conn: Connection,
    shared: Arc<SharedQueues>,
    pending_hourly: Arc<Mutex<HashMap<HourlyKey, u64>>>,
    cfg: StorageConfig,
) {
    let mut batch_events: Vec<SecurityEvent> = Vec::with_capacity(256);
    loop {
        let (ctrl_batch, has_barrier, shutdown) = {
            let mut q = shared.queues.lock();
            while q.control.is_empty() && q.events.is_empty() && !q.shutdown {
                shared.cv.wait(&mut q);
            }
            let ctrl: Vec<ControlCmd> = q.control.drain(..).collect();
            let barrier = ctrl
                .iter()
                .any(|c| matches!(c, ControlCmd::Flush(_) | ControlCmd::Purge));
            // Drain all queued events before Flush/Purge barriers so callers
            // observe every event enqueued prior to the barrier.
            let limit = if barrier { usize::MAX } else { 256 };
            while batch_events.len() < limit {
                match q.events.pop_front() {
                    Some(ev) => batch_events.push(ev),
                    None => break,
                }
            }
            (
                ctrl,
                barrier,
                q.shutdown && q.control.is_empty() && q.events.is_empty(),
            )
        };

        if !batch_events.is_empty() {
            if has_barrier && batch_events.len() > 256 {
                let mut chunk = Vec::with_capacity(256);
                let mut rest = std::mem::take(&mut batch_events);
                for ev in rest.drain(..) {
                    chunk.push(ev);
                    if chunk.len() == 256 {
                        flush_security_batch(&mut conn, &mut chunk);
                    }
                }
                if !chunk.is_empty() {
                    flush_security_batch(&mut conn, &mut chunk);
                }
            } else {
                flush_security_batch(&mut conn, &mut batch_events);
            }
        }
        for cmd in ctrl_batch {
            handle_control_cmd(&mut conn, &pending_hourly, &cfg, cmd);
        }
        if shutdown {
            flush_hourly_stats(&mut conn, &pending_hourly);
            break;
        }
    }
}

fn handle_control_cmd(
    conn: &mut Connection,
    pending_hourly: &Arc<Mutex<HashMap<HourlyKey, u64>>>,
    cfg: &StorageConfig,
    cmd: ControlCmd,
) {
    match cmd {
        ControlCmd::ConfigVersion {
            generation,
            created_at,
            actor,
            source,
            sha256,
            comment,
            yaml_body,
        } => {
            if let Err(e) = insert_config_version(
                conn,
                cfg.config_history_limit,
                generation,
                created_at,
                &actor,
                &source,
                &sha256,
                comment.as_deref(),
                &yaml_body,
            ) {
                warn!(error = %e, "Failed to persist config version");
            }
        }
        ControlCmd::Audit(entry) => {
            if let Err(e) = conn.execute(
                "INSERT INTO audit_log (ts_ms, actor, action, target, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    entry.ts_ms,
                    entry.actor,
                    entry.action,
                    entry.target,
                    entry.details_json,
                ],
            ) {
                warn!(error = %e, "Failed to persist audit log entry");
            }
        }
        ControlCmd::FlushHourlyStats => {
            flush_hourly_stats(conn, pending_hourly);
        }
        ControlCmd::SaveTimeseries(rows) => {
            if let Err(e) = upsert_timeseries(conn, &rows) {
                warn!(error = %e, "Failed to persist timeseries buckets");
            }
        }
        ControlCmd::SaveKv {
            key,
            value_json,
            updated_at,
        } => {
            if let Err(e) = conn.execute(
                "INSERT INTO kv_state (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                   value_json = excluded.value_json,
                   updated_at = excluded.updated_at",
                params![key, value_json, updated_at],
            ) {
                warn!(error = %e, "Failed to persist kv_state entry");
            }
        }
        ControlCmd::Purge => {
            flush_hourly_stats(conn, pending_hourly);
            if let Err(e) = run_purge(conn, cfg) {
                error!(error = %e, "SQLite retention purge failed");
            }
        }
        ControlCmd::Flush(ack) => {
            flush_hourly_stats(conn, pending_hourly);
            let _ = ack.send(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_config_version(
    conn: &mut Connection,
    history_limit: usize,
    generation: u64,
    created_at: i64,
    actor: &str,
    source: &str,
    sha256: &str,
    comment: Option<&str>,
    yaml_body: &str,
) -> rusqlite::Result<()> {
    let latest_sha: Option<String> = conn
        .query_row(
            "SELECT sha256 FROM config_versions ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if latest_sha.as_deref() == Some(sha256) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO config_versions (generation, created_at, actor, source, sha256, comment, yaml_body)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            generation as i64,
            created_at,
            actor,
            source,
            sha256,
            comment,
            yaml_body,
        ],
    )?;
    if history_limit > 0 {
        tx.execute(
            "DELETE FROM config_versions
             WHERE id <= (
               SELECT id FROM config_versions ORDER BY id DESC LIMIT 1 OFFSET ?1
             )",
            params![history_limit as i64],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn flush_security_batch(conn: &mut Connection, batch: &mut Vec<SecurityEvent>) {
    if batch.is_empty() {
        return;
    }
    let res = (|| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO security_events (
                   ts_ms, kind, request_id, client_ip, method, host, uri,
                   route_id, rule_or_reason, category, mode, score, severity, detail, extra_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            for ev in batch.iter() {
                stmt.execute(params![
                    ev.ts_ms,
                    ev.kind,
                    ev.request_id,
                    ev.client_ip,
                    ev.method,
                    ev.host,
                    ev.uri,
                    ev.route_id,
                    ev.rule_or_reason,
                    ev.category,
                    ev.mode,
                    ev.score.map(|s| s as i64),
                    ev.severity,
                    ev.detail,
                    ev.extra_json,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(e) = res {
        warn!(error = %e, count = batch.len(), "Failed to persist security event batch");
    }
    batch.clear();
}

fn flush_hourly_stats(
    conn: &mut Connection,
    pending_hourly: &Arc<Mutex<HashMap<HourlyKey, u64>>>,
) {
    let drained: Vec<(HourlyKey, u64)> = {
        let mut map = pending_hourly.lock();
        if map.is_empty() {
            return;
        }
        map.drain().collect()
    };
    let res = (|| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO security_hourly_stats (hour_ts, kind, key_id, category, mode, route_id, count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(hour_ts, kind, key_id, category, mode, route_id)
                 DO UPDATE SET count = count + excluded.count",
            )?;
            for (k, inc) in &drained {
                stmt.execute(params![
                    k.hour_ts,
                    k.kind,
                    k.key_id,
                    k.category,
                    k.mode,
                    k.route_id,
                    *inc as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(e) = res {
        warn!(error = %e, "Failed to flush security hourly stats; restoring pending counters");
        let mut map = pending_hourly.lock();
        for (k, inc) in drained {
            *map.entry(k).or_insert(0) += inc;
        }
    }
}

fn upsert_timeseries(conn: &mut Connection, rows: &[TimeseriesRow]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO timeseries_buckets (
               resolution, bucket_ts, label, requests, errors, cache_hits,
               waf_blocked, waf_monitored, bot_blocked, bot_challenged, ip_acl_blocked
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(resolution, bucket_ts) DO UPDATE SET
               label = excluded.label,
               requests = excluded.requests,
               errors = excluded.errors,
               cache_hits = excluded.cache_hits,
               waf_blocked = excluded.waf_blocked,
               waf_monitored = excluded.waf_monitored,
               bot_blocked = excluded.bot_blocked,
               bot_challenged = excluded.bot_challenged,
               ip_acl_blocked = excluded.ip_acl_blocked",
        )?;
        for r in rows {
            stmt.execute(params![
                r.resolution,
                r.bucket_ts,
                r.label,
                r.requests as i64,
                r.errors as i64,
                r.cache_hits as i64,
                r.waf_blocked as i64,
                r.waf_monitored as i64,
                r.bot_blocked as i64,
                r.bot_challenged as i64,
                r.ip_acl_blocked as i64,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn run_purge(conn: &mut Connection, cfg: &StorageConfig) -> rusqlite::Result<()> {
    let now = Utc::now();
    let event_cutoff_ms = now
        .timestamp_millis()
        .saturating_sub((cfg.retention_days as i64).saturating_mul(86_400_000));
    let stats_cutoff_hour = now
        .timestamp()
        .div_euclid(3600)
        .saturating_sub((cfg.stats_retention_days as i64).saturating_mul(24));
    let min_bucket_cutoff = now.timestamp().div_euclid(60) - 1440;
    let hour_bucket_cutoff = now.timestamp().div_euclid(3600) - 720;

    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM security_events WHERE ts_ms < ?1",
        params![event_cutoff_ms],
    )?;
    if cfg.max_security_events > 0 {
        tx.execute(
            "DELETE FROM security_events
             WHERE id <= (
               SELECT id FROM security_events ORDER BY id DESC LIMIT 1 OFFSET ?1
             )",
            params![cfg.max_security_events as i64],
        )?;
    }
    tx.execute(
        "DELETE FROM security_hourly_stats WHERE hour_ts < ?1",
        params![stats_cutoff_hour],
    )?;
    tx.execute(
        "DELETE FROM timeseries_buckets WHERE resolution = '1m' AND bucket_ts < ?1",
        params![min_bucket_cutoff],
    )?;
    tx.execute(
        "DELETE FROM timeseries_buckets WHERE resolution = '1h' AND bucket_ts < ?1",
        params![hour_bucket_cutoff],
    )?;
    tx.execute(
        "DELETE FROM audit_log
         WHERE id <= (
           SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET ?1
         )",
        params![MAX_AUDIT_ENTRIES as i64],
    )?;
    if cfg.config_history_limit > 0 {
        tx.execute(
            "DELETE FROM config_versions
             WHERE id <= (
               SELECT id FROM config_versions ORDER BY id DESC LIMIT 1 OFFSET ?1
             )",
            params![cfg.config_history_limit as i64],
        )?;
    }
    tx.commit()?;

    let _ = conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(PASSIVE);");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("xenon-store-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn config_versions_dedup_only_against_latest_and_redact_secrets() {
        let dir = temp_store_dir("cfg");
        let cfg = StorageConfig {
            data_dir: dir.clone(),
            config_history_limit: 5,
            ..Default::default()
        };
        let store = XenonStore::open(cfg).expect("open store");
        let yaml_a = "admin:\n  jwt_secret: top-secret-a\nserver:\n  threads: 2\n";
        let yaml_b = "admin:\n  jwt_secret: \"${JWT_SECRET}\"\nserver:\n  threads: 4\n";

        store.record_config_version(1, "system", "startup", yaml_a, None);
        store.record_config_version(1, "admin", "api", yaml_a, None); // identical to latest -> dedup
        store.record_config_version(2, "admin", "api", yaml_b, Some("use env".into()));
        store.record_config_version(3, "admin", "rollback", yaml_a, Some("revert".into())); // revert A -> B -> A must record!
        store.flush_sync().expect("flush");

        let list = store.list_config_versions(10).expect("list");
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].source, "rollback");
        assert!(list[0].has_redacted_secrets);
        assert!(!list[1].has_redacted_secrets);
        assert_eq!(list[1].comment.as_deref(), Some("use env"));

        let latest = store.get_config_version(list[0].id).unwrap().unwrap();
        assert!(latest.yaml_body.contains("<redacted>"));
        assert!(!latest.yaml_body.contains("top-secret-a"));

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_events_enforce_row_cap_and_keep_hourly_aggregates() {
        let dir = temp_store_dir("sec");
        let cfg = StorageConfig {
            data_dir: dir.clone(),
            retention_days: 7,
            stats_retention_days: 30,
            max_security_events: 5,
            ..Default::default()
        };
        let store = XenonStore::open(cfg).expect("open store");
        let now_ms = Utc::now().timestamp_millis();

        for i in 0..12 {
            store.record_security_event(SecurityEvent {
                id: 0,
                ts_ms: now_ms + i,
                kind: "waf".to_string(),
                request_id: format!("req-{i}"),
                client_ip: "1.2.3.4".to_string(),
                method: "GET".to_string(),
                host: "example.com".to_string(),
                uri: "/x".repeat(400),
                route_id: Some("api".to_string()),
                rule_or_reason: "942100".to_string(),
                category: "sqli".to_string(),
                mode: "blocked".to_string(),
                score: None,
                severity: Some("CRITICAL".to_string()),
                detail: "select * from".to_string(),
                extra_json: "{}".to_string(),
            });
        }
        store.trigger_purge();
        store.flush_sync().expect("flush");

        let events = store.query_security_events("waf", 50, None, None).unwrap();
        assert_eq!(events.len(), 5, "row cap must bound security_events");
        assert_eq!(events[0].request_id, "req-11");
        assert_eq!(events[0].uri.chars().count(), MAX_URI_CHARS);

        let since_hour = now_ms.div_euclid(1000).div_euclid(3600) - 1;
        let stats = store.query_hourly_stats(Some("waf"), since_hour).unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].count, 12, "hourly aggregate must keep full count");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_queue_survives_saturated_event_queue() {
        let dir = temp_store_dir("prio");
        let cfg = StorageConfig {
            data_dir: dir.clone(),
            queue_capacity: 1,
            ..Default::default()
        };
        let store = XenonStore::open(cfg).expect("open store");
        let now_ms = Utc::now().timestamp_millis();

        for i in 0..50 {
            store.record_security_event(SecurityEvent {
                id: 0,
                ts_ms: now_ms + i,
                kind: "ip_acl".into(),
                request_id: format!("flood-{i}"),
                client_ip: "10.0.0.1".into(),
                method: "GET".into(),
                host: String::new(),
                uri: "/".into(),
                route_id: None,
                rule_or_reason: "deny_match".into(),
                category: "global".into(),
                mode: "blocked".into(),
                score: None,
                severity: None,
                detail: "10.0.0.0/8".into(),
                extra_json: "{}".into(),
            });
        }
        store.record_audit(AuditEntry {
            id: 0,
            ts_ms: now_ms,
            actor: "admin".into(),
            action: "ip_acl.deny_global".into(),
            target: "10.0.0.1/32".into(),
            details_json: "{}".into(),
        });
        store.record_config_version(2, "admin", "api", "server:\n  threads: 4\n", None);
        store.flush_sync().expect("flush");

        assert_eq!(store.list_audit_log(None, 10, None, None).unwrap().len(), 1);
        assert_eq!(store.list_config_versions(10).unwrap().len(), 1);
        let since_hour = now_ms.div_euclid(1000).div_euclid(3600) - 1;
        let stats = store.query_hourly_stats(Some("ip_acl"), since_hour).unwrap();
        assert_eq!(stats[0].count, 50, "hourly stats must count all 50 events");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_timeseries_kv_and_audit() {
        let dir = temp_store_dir("ts");
        let cfg = StorageConfig {
            data_dir: dir.clone(),
            ..Default::default()
        };
        let store = XenonStore::open(cfg.clone()).expect("open store");
        let now_min = Utc::now().timestamp().div_euclid(60);

        store.save_timeseries(vec![TimeseriesRow {
            resolution: "1m".into(),
            bucket_ts: now_min,
            label: "12:00".into(),
            requests: 42,
            errors: 3,
            cache_hits: 10,
            waf_blocked: 2,
            waf_monitored: 1,
            bot_blocked: 4,
            bot_challenged: 5,
            ip_acl_blocked: 6,
        }]);
        store.save_kv(OVERVIEW_COUNTERS_KV_KEY, r#"{"total_requests":42}"#.into());
        store.record_audit(AuditEntry {
            id: 0,
            ts_ms: Utc::now().timestamp_millis(),
            actor: "admin".into(),
            action: "cache.purge".into(),
            target: "all".into(),
            details_json: r#"{"kind":"all","purged_entries":7}"#.into(),
        });
        store.flush_sync().expect("flush");
        drop(store);

        let reopened = XenonStore::open(cfg).expect("reopen store");
        let rows = reopened.load_timeseries("1m", now_min - 1).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bot_blocked, 4);
        assert_eq!(rows[0].ip_acl_blocked, 6);
        assert_eq!(
            reopened.load_kv(OVERVIEW_COUNTERS_KV_KEY).unwrap().as_deref(),
            Some(r#"{"total_requests":42}"#)
        );
        let audit = reopened.list_audit_log(Some("cache.purge"), 10, None, None).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].actor, "admin");

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_sync_drains_more_than_one_batch_of_events() {
        let dir = temp_store_dir("barrier");
        let cfg = StorageConfig {
            data_dir: dir.clone(),
            queue_capacity: 1024,
            max_security_events: 1024,
            ..Default::default()
        };
        let store = XenonStore::open(cfg).expect("open store");
        let now_ms = Utc::now().timestamp_millis();

        for i in 0..320 {
            store.record_security_event(SecurityEvent {
                id: 0,
                ts_ms: now_ms + i,
                kind: "waf".into(),
                request_id: format!("b-{i}"),
                client_ip: "127.0.0.1".into(),
                method: "GET".into(),
                host: "example.com".into(),
                uri: "/".into(),
                route_id: None,
                rule_or_reason: "941100".into(),
                category: "xss".into(),
                mode: "blocked".into(),
                score: None,
                severity: Some("CRITICAL".into()),
                detail: String::new(),
                extra_json: r#"{"message":"ok"}"#.into(),
            });
        }
        store.flush_sync().expect("flush");
        let events = store.query_security_events("waf", 500, None, None).unwrap();
        assert_eq!(events.len(), 320, "flush_sync must drain all queued events");

        // Oversized extra_json must remain valid JSON.
        store.record_security_event(SecurityEvent {
            id: 0,
            ts_ms: now_ms + 999,
            kind: "waf".into(),
            request_id: "huge-extra".into(),
            client_ip: "127.0.0.1".into(),
            method: "GET".into(),
            host: "example.com".into(),
            uri: "/".into(),
            route_id: None,
            rule_or_reason: "941100".into(),
            category: "xss".into(),
            mode: "blocked".into(),
            score: None,
            severity: Some("CRITICAL".into()),
            detail: String::new(),
            extra_json: format!(r#"{{"message":"{}"}}"#, "x".repeat(3000)),
        });
        store.flush_sync().expect("flush oversized");
        let latest = store.query_security_events("waf", 1, None, None).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&latest[0].extra_json).is_ok());

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
