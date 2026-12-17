use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::broadcast;

const MAX_RECENT_ITEMS: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveEvent {
    Request(RequestSummaryEvent),
    Waf(WafEventRecord),
    Bot(BotEventRecord),
    Purge(PurgeEventRecord),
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
pub struct TimeseriesBucket {
    pub ts: String,
    pub requests: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub waf_blocked: u64,
    pub waf_monitored: u64,
}

/// Thread-safe ring buffers and broadcast channel for real-time Dashboard streaming.
pub struct EventBus {
    tx: broadcast::Sender<LiveEvent>,
    requests: RwLock<VecDeque<RequestSummaryEvent>>,
    waf_events: RwLock<VecDeque<WafEventRecord>>,
    bot_events: RwLock<VecDeque<BotEventRecord>>,
    purge_events: RwLock<VecDeque<PurgeEventRecord>>,
    buckets: RwLock<VecDeque<(i64, TimeseriesBucket)>>,
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(1024);
        Arc::new(Self {
            tx,
            requests: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            waf_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            bot_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ITEMS)),
            purge_events: RwLock::new(VecDeque::with_capacity(128)),
            buckets: RwLock::new(VecDeque::with_capacity(120)),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.tx.subscribe()
    }

    pub fn push_request(&self, ev: RequestSummaryEvent) {
        let bucket_ts = ev.timestamp.timestamp();
        let is_err = ev.status >= 400;
        let is_hit = ev.cache_status == "HIT" || ev.cache_status == "STALE";
        {
            let mut buckets = self.buckets.write();
            if let Some((last_ts, b)) = buckets.back_mut() {
                if *last_ts == bucket_ts {
                    b.requests += 1;
                    if is_err {
                        b.errors += 1;
                    }
                    if is_hit {
                        b.cache_hits += 1;
                    }
                } else {
                    buckets.push_back((
                        bucket_ts,
                        TimeseriesBucket {
                            ts: ev.timestamp.format("%H:%M:%S").to_string(),
                            requests: 1,
                            errors: u64::from(is_err),
                            cache_hits: u64::from(is_hit),
                            waf_blocked: 0,
                            waf_monitored: 0,
                        },
                    ));
                }
            } else {
                buckets.push_back((
                    bucket_ts,
                    TimeseriesBucket {
                        ts: ev.timestamp.format("%H:%M:%S").to_string(),
                        requests: 1,
                        errors: u64::from(is_err),
                        cache_hits: u64::from(is_hit),
                        waf_blocked: 0,
                        waf_monitored: 0,
                    },
                ));
            }
            while buckets.len() > 90 {
                buckets.pop_front();
            }
        }

        {
            let mut q = self.requests.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev.clone());
        }
        let _ = self.tx.send(LiveEvent::Request(ev));
    }

    pub fn push_waf(&self, ev: WafEventRecord) {
        {
            let bucket_ts = ev.timestamp.timestamp();
            let mut buckets = self.buckets.write();
            if let Some((last_ts, b)) = buckets.back_mut() {
                if *last_ts == bucket_ts {
                    if ev.mode == "blocked" {
                        b.waf_blocked += 1;
                    } else {
                        b.waf_monitored += 1;
                    }
                }
            }
        }
        {
            let mut q = self.waf_events.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev.clone());
        }
        let _ = self.tx.send(LiveEvent::Waf(ev));
    }

    pub fn push_bot(&self, ev: BotEventRecord) {
        {
            let mut q = self.bot_events.write();
            if q.len() >= MAX_RECENT_ITEMS {
                q.pop_front();
            }
            q.push_back(ev.clone());
        }
        let _ = self.tx.send(LiveEvent::Bot(ev));
    }

    pub fn push_purge(&self, ev: PurgeEventRecord) {
        {
            let mut q = self.purge_events.write();
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(ev.clone());
        }
        let _ = self.tx.send(LiveEvent::Purge(ev));
    }

    pub fn recent_requests(&self, limit: usize) -> Vec<RequestSummaryEvent> {
        self.requests.read().iter().rev().take(limit).cloned().collect()
    }

    pub fn recent_waf(&self, limit: usize) -> Vec<WafEventRecord> {
        self.waf_events.read().iter().rev().take(limit).cloned().collect()
    }

    pub fn recent_bot(&self, limit: usize) -> Vec<BotEventRecord> {
        self.bot_events.read().iter().rev().take(limit).cloned().collect()
    }

    pub fn recent_purges(&self, limit: usize) -> Vec<PurgeEventRecord> {
        self.purge_events.read().iter().rev().take(limit).cloned().collect()
    }

    pub fn timeseries(&self) -> Vec<TimeseriesBucket> {
        self.buckets.read().iter().map(|(_, b)| b.clone()).collect()
    }
}
