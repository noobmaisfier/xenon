use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::warn;

const MAX_RECENT_ITEMS: usize = 2000;
const MAX_RECENT_PURGES: usize = 256;
const MAX_SECOND_BUCKETS: usize = 90;
const MAX_MINUTE_BUCKETS: usize = 1440;
const MAX_HOUR_BUCKETS: usize = 720; // 30 days

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveEvent {
    Request(RequestSummaryEvent),
    Waf(WafEventRecord),
    Bot(BotEventRecord),
    Purge(PurgeEventRecord),
    IpAcl(IpAclEventRecord),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestSummaryEvent {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub route_id: String,
    pub status: u16,
    pub duration_ms: u64,
    pub cache_status: String,
    pub waf_status: String,
    pub bot_score: u8,
    pub client_ip: String,
    pub otel_decision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafEventRecord {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub rule_id: String,
    pub category: String,
    pub mode: String, // "blocked" | "monitored"
    pub severity: String,
    pub message: String,
    pub matched_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotEventRecord {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    pub client_ip: String,
    pub user_agent: String,
    pub path: String,
    pub score: u8,
    pub action: String, // "allow" | "verified_bot" | "monitor" | "challenge" | "block"
    pub fingerprint: String,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeEventRecord {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub targets: Vec<String>,
    pub purged_entries: usize,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpAclEventRecord {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    pub client_ip: String,
    pub scope: String, // "global" | "route"
    pub route_id: Option<String>,
    pub method: String,
    pub uri: String,
    pub reason: String, // "deny_match" | "not_in_allowlist"
    pub matched_cidr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeseriesBucket {
    pub ts: String,
    pub requests: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub waf_blocked: u64,
    pub waf_monitored: u64,
    #[serde(default)]
    pub bot_blocked: u64,
    #[serde(default)]
    pub bot_challenged: u64,
    #[serde(default)]
    pub ip_acl_blocked: u64,
}

/// Optional sink invoked asynchronously (non-blocking) when notable events are pushed.
pub trait EventPersistSink: Send + Sync {
    fn on_waf(&self, _ev: &WafEventRecord) {}
    fn on_bot(&self, _ev: &BotEventRecord) {}
    fn on_ip_acl(&self, _ev: &IpAclEventRecord) {}
    fn on_purge(&self, _ev: &PurgeEventRecord) {}
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TimeseriesSnapshot {
    #[serde(default)]
    minute_buckets: Vec<(i64, TimeseriesBucket)>,
    #[serde(default)]
    hour_buckets: Vec<(i64, TimeseriesBucket)>,
}

/// Thread-safe ring buffers and broadcast channel for real-time Dashboard streaming.
pub struct EventBus {
    tx: broadcast::Sender<LiveEvent>,
    requests: RwLock<VecDeque<RequestSummaryEvent>>,
    waf_events: RwLock<VecDeque<WafEventRecord>>,
    bot_events: RwLock<VecDeque<BotEventRecord>>,
    purge_events: RwLock<VecDeque<PurgeEventRecord>>,
    ip_acl_events: RwLock<VecDeque<IpAclEventRecord>>,
    buckets: RwLock<VecDeque<(i64, TimeseriesBucket)>>,
    minute_buckets: RwLock<VecDeque<(i64, TimeseriesBucket)>>,
    hour_buckets: RwLock<VecDeque<(i64, TimeseriesBucket)>>,
    persist_path: RwLock<Option<PathBuf>>,
    sink: RwLock<Option<Arc<dyn EventPersistSink>>>,
}

fn update_or_push_bucket(
    buckets: &mut VecDeque<(i64, TimeseriesBucket)>,
    key: i64,
    label: impl FnOnce() -> String,
    max_len: usize,
    apply: impl FnOnce(&mut TimeseriesBucket),
) {
    if let Some((last_ts, b)) = buckets.back_mut() {
        if *last_ts == key {
            apply(b);
            return;
        }
        if *last_ts > key {
            if let Some((_, existing)) = buckets.iter_mut().rev().find(|(ts, _)| *ts == key) {
                apply(existing);
            }
            return;
        }
    }
    let mut bucket = TimeseriesBucket {
        ts: label(),
        requests: 0,
        errors: 0,
        cache_hits: 0,
        waf_blocked: 0,
        waf_monitored: 0,
        bot_blocked: 0,
        bot_challenged: 0,
        ip_acl_blocked: 0,
    };
    apply(&mut bucket);
    buckets.push_back((key, bucket));
    while buckets.len() > max_len {
        buckets.pop_front();
    }
}

fn filter_recent<T: Clone>(
    ring: &RwLock<VecDeque<T>>,
    limit: usize,
    ts_of: impl Fn(&T) -> DateTime<Utc>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> Vec<T> {
    ring.read()
        .iter()
        .rev()
        .filter(|ev| {
            let ts = ts_of(ev);
            since.map_or(true, |s| ts >= s) && until.map_or(true, |u| ts <= u)
        })
        .take(limit)
        .cloned()
        .collect()
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(1024);
        Arc::new(Self {
            tx,
            requests: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            waf_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            bot_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            purge_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_PURGES)),
            ip_acl_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            buckets: RwLock::new(VecDeque::with_capacity(120)),
            minute_buckets: RwLock::new(VecDeque::with_capacity(MAX_MINUTE_BUCKETS)),
            hour_buckets: RwLock::new(VecDeque::with_capacity(MAX_HOUR_BUCKETS)),
            persist_path: RwLock::new(None),
            sink: RwLock::new(None),
        })
    }

    pub fn set_sink(&self, sink: Arc<dyn EventPersistSink>) {
        *self.sink.write() = Some(sink);
    }

    pub fn export_timeseries_buckets(
        &self,
    ) -> (Vec<(i64, TimeseriesBucket)>, Vec<(i64, TimeseriesBucket)>) {
        let now_secs = Utc::now().timestamp();
        let min_cutoff = now_secs.div_euclid(60) - (MAX_MINUTE_BUCKETS as i64);
        let hour_cutoff = now_secs.div_euclid(3600) - (MAX_HOUR_BUCKETS as i64);
        let mins = self
            .minute_buckets
            .read()
            .iter()
            .filter(|(ts, _)| *ts >= min_cutoff)
            .cloned()
            .collect();
        let hrs = self
            .hour_buckets
            .read()
            .iter()
            .filter(|(ts, _)| *ts >= hour_cutoff)
            .cloned()
            .collect();
        (mins, hrs)
    }

    pub fn hydrate_timeseries(
        &self,
        mut minute_rows: Vec<(i64, TimeseriesBucket)>,
        mut hour_rows: Vec<(i64, TimeseriesBucket)>,
    ) {
        minute_rows.sort_by_key(|(ts, _)| *ts);
        hour_rows.sort_by_key(|(ts, _)| *ts);
        let now_secs = Utc::now().timestamp();
        let min_cutoff = now_secs.div_euclid(60) - (MAX_MINUTE_BUCKETS as i64);
        let hour_cutoff = now_secs.div_euclid(3600) - (MAX_HOUR_BUCKETS as i64);

        let mut mins = self.minute_buckets.write();
        mins.clear();
        for (ts, b) in minute_rows {
            if ts >= min_cutoff {
                mins.push_back((ts, b));
            }
        }
        while mins.len() > MAX_MINUTE_BUCKETS {
            mins.pop_front();
        }
        let mut hrs = self.hour_buckets.write();
        hrs.clear();
        for (ts, b) in hour_rows {
            if ts >= hour_cutoff {
                hrs.push_back((ts, b));
            }
        }
        while hrs.len() > MAX_HOUR_BUCKETS {
            hrs.pop_front();
        }
    }

    pub fn hydrate_waf(&self, mut events: Vec<WafEventRecord>) {
        events.sort_by_key(|e| e.timestamp);
        let mut q = self.waf_events.write();
        q.clear();
        for ev in events {
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn hydrate_bot(&self, mut events: Vec<BotEventRecord>) {
        events.sort_by_key(|e| e.timestamp);
        let mut q = self.bot_events.write();
        q.clear();
        for ev in events {
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn hydrate_ip_acl(&self, mut events: Vec<IpAclEventRecord>) {
        events.sort_by_key(|e| e.timestamp);
        let mut q = self.ip_acl_events.write();
        q.clear();
        for ev in events {
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn hydrate_purges(&self, mut events: Vec<PurgeEventRecord>) {
        events.sort_by_key(|e| e.timestamp);
        let mut q = self.purge_events.write();
        q.clear();
        for ev in events {
            if q.len() >= MAX_RECENT_PURGES {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    /// Create an `EventBus` backed by a persistent JSON snapshot for 24h/7d/30d timeseries buckets.
    pub fn with_persistence(path: PathBuf) -> Arc<Self> {
        let bus = Self::new();
        if path.exists() {
            match std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str::<TimeseriesSnapshot>(&s).ok())
            {
                Some(snap) => {
                    let now_secs = Utc::now().timestamp();
                    let min_cutoff = now_secs.div_euclid(60) - (MAX_MINUTE_BUCKETS as i64);
                    let hour_cutoff = now_secs.div_euclid(3600) - (MAX_HOUR_BUCKETS as i64);

                    let mut mins = bus.minute_buckets.write();
                    for (ts, b) in snap.minute_buckets {
                        if ts >= min_cutoff {
                            mins.push_back((ts, b));
                        }
                    }
                    let mut hrs = bus.hour_buckets.write();
                    for (ts, b) in snap.hour_buckets {
                        if ts >= hour_cutoff {
                            hrs.push_back((ts, b));
                        }
                    }
                }
                None => {
                    warn!(path = %path.display(), "Ignoring unreadable timeseries history snapshot");
                }
            }
        }
        *bus.persist_path.write() = Some(path);
        bus
    }

    /// Persist minute and hourly timeseries buckets atomically to disk when configured.
    pub fn save_snapshot(&self) -> std::io::Result<()> {
        let Some(path) = self.persist_path.read().clone() else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let now_secs = Utc::now().timestamp();
        let min_cutoff = now_secs.div_euclid(60) - (MAX_MINUTE_BUCKETS as i64);
        let hour_cutoff = now_secs.div_euclid(3600) - (MAX_HOUR_BUCKETS as i64);

        let snap = TimeseriesSnapshot {
            minute_buckets: self
                .minute_buckets
                .read()
                .iter()
                .filter(|(ts, _)| *ts >= min_cutoff)
                .cloned()
                .collect(),
            hour_buckets: self
                .hour_buckets
                .read()
                .iter()
                .filter(|(ts, _)| *ts >= hour_cutoff)
                .cloned()
                .collect(),
        };
        let body = serde_json::to_string(&snap)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn record_event_buckets(&self, ts: DateTime<Utc>, apply: impl Fn(&mut TimeseriesBucket)) {
        let sec_ts = ts.timestamp();
        let min_ts = sec_ts.div_euclid(60);
        let hour_ts = sec_ts.div_euclid(3600);

        update_or_push_bucket(
            &mut self.buckets.write(),
            sec_ts,
            || ts.format("%H:%M:%S").to_string(),
            MAX_SECOND_BUCKETS,
            &apply,
        );
        update_or_push_bucket(
            &mut self.minute_buckets.write(),
            min_ts,
            || ts.format("%H:%M").to_string(),
            MAX_MINUTE_BUCKETS,
            &apply,
        );
        update_or_push_bucket(
            &mut self.hour_buckets.write(),
            hour_ts,
            || ts.format("%m-%d %H:00").to_string(),
            MAX_HOUR_BUCKETS,
            &apply,
        );
    }

    pub fn recent_waf_count(&self, max: usize) -> usize {
        self.waf_events.read().len().min(max)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.tx.subscribe()
    }

    pub fn push_request(&self, ev: RequestSummaryEvent) {
        let is_err = ev.status >= 400;
        let is_hit = ev.cache_status == "HIT" || ev.cache_status == "STALE";

        self.record_event_buckets(ev.timestamp, |b| {
            b.requests += 1;
            if is_err {
                b.errors += 1;
            }
            if is_hit {
                b.cache_hits += 1;
            }
        });

        let has_subs = self.tx.receiver_count() > 0;
        if has_subs {
            {
                let mut q = self.requests.write();
                if q.len() >= MAX_RECENT_ITEMS {
                    q.pop_front();
                }
                q.push_back(ev.clone());
            }
            let _ = self.tx.send(LiveEvent::Request(ev));
        } else {
            let mut q = self.requests.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn push_waf(&self, ev: WafEventRecord) {
        let is_block = ev.mode == "blocked";

        self.record_event_buckets(ev.timestamp, |b| {
            if is_block {
                b.waf_blocked += 1;
            } else {
                b.waf_monitored += 1;
            }
        });

        if let Some(sink) = self.sink.read().clone() {
            sink.on_waf(&ev);
        }
        if self.tx.receiver_count() > 0 {
            {
                let mut q = self.waf_events.write();
                if q.len() >= MAX_RECENT_ITEMS {
                    q.pop_front();
                }
                q.push_back(ev.clone());
            }
            let _ = self.tx.send(LiveEvent::Waf(ev));
        } else {
            let mut q = self.waf_events.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn push_bot(&self, ev: BotEventRecord) {
        if ev.action == "block" {
            self.record_event_buckets(ev.timestamp, |b| b.bot_blocked += 1);
        } else if ev.action == "challenge" {
            self.record_event_buckets(ev.timestamp, |b| b.bot_challenged += 1);
        }
        if ev.action != "allow" && ev.action != "verified_bot" {
            if let Some(sink) = self.sink.read().clone() {
                sink.on_bot(&ev);
            }
        }
        if self.tx.receiver_count() > 0 {
            {
                let mut q = self.bot_events.write();
                if q.len() >= MAX_RECENT_ITEMS {
                    q.pop_front();
                }
                q.push_back(ev.clone());
            }
            let _ = self.tx.send(LiveEvent::Bot(ev));
        } else {
            let mut q = self.bot_events.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn push_purge(&self, ev: PurgeEventRecord) {
        if let Some(sink) = self.sink.read().clone() {
            sink.on_purge(&ev);
        }
        if self.tx.receiver_count() > 0 {
            {
                let mut q = self.purge_events.write();
                if q.len() >= MAX_RECENT_PURGES {
                    q.pop_front();
                }
                q.push_back(ev.clone());
            }
            let _ = self.tx.send(LiveEvent::Purge(ev));
        } else {
            let mut q = self.purge_events.write();
            if q.len() >= MAX_RECENT_PURGES {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn push_ip_acl(&self, ev: IpAclEventRecord) {
        self.record_event_buckets(ev.timestamp, |b| b.ip_acl_blocked += 1);
        if let Some(sink) = self.sink.read().clone() {
            sink.on_ip_acl(&ev);
        }
        if self.tx.receiver_count() > 0 {
            {
                let mut q = self.ip_acl_events.write();
                if q.len() >= MAX_RECENT_ITEMS {
                    q.pop_front();
                }
                q.push_back(ev.clone());
            }
            let _ = self.tx.send(LiveEvent::IpAcl(ev));
        } else {
            let mut q = self.ip_acl_events.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn recent_requests(&self, limit: usize) -> Vec<RequestSummaryEvent> {
        self.recent_requests_filtered(limit, None, None)
    }

    pub fn recent_requests_filtered(
        &self,
        limit: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Vec<RequestSummaryEvent> {
        filter_recent(&self.requests, limit, |ev| ev.timestamp, since, until)
    }

    pub fn recent_waf(&self, limit: usize) -> Vec<WafEventRecord> {
        self.recent_waf_filtered(limit, None, None)
    }

    pub fn recent_waf_filtered(
        &self,
        limit: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Vec<WafEventRecord> {
        filter_recent(&self.waf_events, limit, |ev| ev.timestamp, since, until)
    }

    pub fn recent_bot(&self, limit: usize) -> Vec<BotEventRecord> {
        self.recent_bot_filtered(limit, None, None)
    }

    pub fn recent_bot_filtered(
        &self,
        limit: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Vec<BotEventRecord> {
        filter_recent(&self.bot_events, limit, |ev| ev.timestamp, since, until)
    }

    pub fn recent_purges(&self, limit: usize) -> Vec<PurgeEventRecord> {
        self.recent_purges_filtered(limit, None, None)
    }

    pub fn recent_purges_filtered(
        &self,
        limit: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Vec<PurgeEventRecord> {
        filter_recent(&self.purge_events, limit, |ev| ev.timestamp, since, until)
    }

    pub fn recent_ip_acl_filtered(
        &self,
        limit: usize,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> Vec<IpAclEventRecord> {
        filter_recent(&self.ip_acl_events, limit, |ev| ev.timestamp, since, until)
    }

    pub fn timeseries(&self) -> Vec<TimeseriesBucket> {
        self.buckets.read().iter().map(|(_, b)| b.clone()).collect()
    }

    /// Return time-series buckets for `"live"` (1s), `"15m"`/`"1h"`/`"24h"` (1m), or `"7d"`/`"30d"` (1h).
    pub fn timeseries_window(&self, window: &str) -> Vec<TimeseriesBucket> {
        let now_secs = Utc::now().timestamp();
        match window {
            "15m" | "1h" | "24h" => {
                let mins: i64 = match window {
                    "15m" => 15,
                    "1h" => 60,
                    _ => 1440,
                };
                let cutoff_min = now_secs.div_euclid(60) - mins;
                self.minute_buckets
                    .read()
                    .iter()
                    .filter(|(ts, _)| *ts >= cutoff_min)
                    .map(|(_, b)| b.clone())
                    .collect()
            }
            "7d" | "30d" => {
                let hours: i64 = if window == "7d" { 168 } else { 720 };
                let cutoff_hour = now_secs.div_euclid(3600) - hours;
                self.hour_buckets
                    .read()
                    .iter()
                    .filter(|(ts, _)| *ts >= cutoff_hour)
                    .map(|(_, b)| b.clone())
                    .collect()
            }
            _ => self.timeseries(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_req(ts: DateTime<Utc>, id: &str, status: u16) -> RequestSummaryEvent {
        RequestSummaryEvent {
            timestamp: ts,
            request_id: id.to_string(),
            method: "GET".to_string(),
            host: "localhost".to_string(),
            path: "/api".to_string(),
            route_id: "r1".to_string(),
            status,
            duration_ms: 5,
            cache_status: "HIT".to_string(),
            waf_status: "allow".to_string(),
            bot_score: 0,
            client_ip: "127.0.0.1".to_string(),
            otel_decision: "drop".to_string(),
        }
    }

    #[test]
    fn filters_recent_requests_by_since_and_until() {
        let bus = EventBus::new();
        let now = Utc::now();
        bus.push_request(sample_req(now - Duration::minutes(30), "old", 200));
        bus.push_request(sample_req(now - Duration::minutes(10), "mid", 200));
        bus.push_request(sample_req(now - Duration::minutes(2), "new", 500));

        let mid_only = bus.recent_requests_filtered(
            50,
            Some(now - Duration::minutes(15)),
            Some(now - Duration::minutes(5)),
        );
        assert_eq!(mid_only.len(), 1);
        assert_eq!(mid_only[0].request_id, "mid");
    }

    #[test]
    fn aggregates_minute_buckets_across_windows() {
        let bus = EventBus::new();
        let now = Utc::now();
        bus.push_request(sample_req(now - Duration::minutes(120), "h2", 200));
        bus.push_request(sample_req(now - Duration::minutes(5), "m5", 200));

        assert_eq!(bus.timeseries_window("15m").len(), 1);
        assert_eq!(bus.timeseries_window("1h").len(), 1);
        assert_eq!(bus.timeseries_window("24h").len(), 2);
    }

    #[test]
    fn aggregates_hourly_buckets_and_persists_snapshot() {
        let path = std::env::temp_dir().join(format!(
            "xenon_ts_test_{}.json",
            uuid::Uuid::new_v4()
        ));
        let now = Utc::now();
        {
            let bus = EventBus::with_persistence(path.clone());
            bus.push_request(sample_req(now - Duration::days(10), "d10", 200));
            bus.push_request(sample_req(now - Duration::days(2), "d2", 500));
            assert_eq!(bus.timeseries_window("7d").len(), 1);
            assert_eq!(bus.timeseries_window("30d").len(), 2);
            bus.save_snapshot().expect("save snapshot");
        }

        let reloaded = EventBus::with_persistence(path.clone());
        assert_eq!(reloaded.timeseries_window("7d").len(), 1);
        assert_eq!(reloaded.timeseries_window("30d").len(), 2);
        let _ = std::fs::remove_file(&path);
    }
}
