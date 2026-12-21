/// SQLite schema v1 for Xenon operational persistence.
///
/// NOTE: `PRAGMA auto_vacuum = INCREMENTAL` must execute before any tables are
/// created on a new database file, so it is applied separately during init.
pub const SCHEMA_VERSION: i64 = 1;

pub const INIT_PRAGMAS_NEW_DB: &str = r#"
PRAGMA auto_vacuum = INCREMENTAL;
"#;

pub const INIT_PRAGMAS_RUNTIME: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
"#;

pub const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS config_versions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  generation  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  actor       TEXT NOT NULL,
  source      TEXT NOT NULL CHECK (source IN ('startup', 'api', 'file_watcher', 'sighup', 'rollback')),
  sha256      TEXT NOT NULL,
  comment     TEXT,
  yaml_body   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cfg_created_at ON config_versions(created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms        INTEGER NOT NULL,
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL,
  target       TEXT NOT NULL DEFAULT '',
  details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_log(action, ts_ms DESC);

CREATE TABLE IF NOT EXISTS security_events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms          INTEGER NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('waf', 'bot', 'ip_acl')),
  request_id     TEXT NOT NULL,
  client_ip      TEXT NOT NULL,
  method         TEXT NOT NULL DEFAULT '',
  host           TEXT NOT NULL DEFAULT '',
  uri            TEXT NOT NULL DEFAULT '',
  route_id       TEXT,
  rule_or_reason TEXT NOT NULL,
  category       TEXT NOT NULL DEFAULT '',
  mode           TEXT NOT NULL,
  score          INTEGER,
  severity       TEXT,
  detail         TEXT NOT NULL DEFAULT '',
  extra_json     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_sec_kind_ts ON security_events(kind, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_sec_ts ON security_events(ts_ms DESC);

CREATE TABLE IF NOT EXISTS security_hourly_stats (
  hour_ts  INTEGER NOT NULL,
  kind     TEXT NOT NULL CHECK (kind IN ('waf', 'bot', 'ip_acl')),
  key_id   TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  mode     TEXT NOT NULL,
  route_id TEXT NOT NULL DEFAULT '',
  count    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour_ts, kind, key_id, category, mode, route_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS timeseries_buckets (
  resolution     TEXT NOT NULL CHECK (resolution IN ('1m', '1h')),
  bucket_ts      INTEGER NOT NULL,
  label          TEXT NOT NULL,
  requests       INTEGER NOT NULL DEFAULT 0,
  errors         INTEGER NOT NULL DEFAULT 0,
  cache_hits     INTEGER NOT NULL DEFAULT 0,
  waf_blocked    INTEGER NOT NULL DEFAULT 0,
  waf_monitored  INTEGER NOT NULL DEFAULT 0,
  bot_blocked    INTEGER NOT NULL DEFAULT 0,
  bot_challenged INTEGER NOT NULL DEFAULT 0,
  ip_acl_blocked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (resolution, bucket_ts)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS kv_state (
  key        TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;

PRAGMA user_version = 1;
"#;
