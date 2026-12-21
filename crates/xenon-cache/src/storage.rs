use crate::stats::{CacheStatsCounters, CacheStatsSnapshot};
use crate::tags::{parse_cache_tags, LocalCacheIndex};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use moka::sync::Cache as MokaCache;
use parking_lot::RwLock;
use pingora_cache::key::CacheHashKey;
use pingora_cache::storage::{
    HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget,
    PurgeType, Storage,
};
use pingora_cache::trace::SpanHandle;
use pingora_cache::{CacheKey, CacheMeta};
use pingora_error::{Error, ErrorType, Result};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};
use xenon_config::{CacheBackendKind, CacheConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedCacheEntry {
    meta_internal: Vec<u8>,
    meta_header: Vec<u8>,
    compressed: bool,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub meta_internal: Vec<u8>,
    pub meta_header: Vec<u8>,
    pub body: Bytes,
    /// Pre-parsed freshness deadline so `has_fresh_l1_hit` avoids `CacheMeta::deserialize`.
    pub fresh_until: Option<SystemTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PurgeBroadcastMsg {
    Hashes(Vec<String>),
    All,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgeKind {
    Url,
    Prefix,
    Tags,
    All,
}

/// Production-ready `pingora-cache` Storage backend supporting:
/// - L1 in-memory TinyLFU bounded cache (`moka`)
/// - L2 Redis distributed cache with zstd compression
/// - Tiered L1+L2 mode with Redis Pub/Sub cross-node invalidation
/// - Tag (`Surrogate-Key` / `Cache-Tag`), URL, prefix, and global purging
pub struct XenonCacheStorage {
    config: ArcSwap<CacheConfig>,
    l1: MokaCache<String, Arc<CachedEntry>>,
    redis_conn: RwLock<Option<ConnectionManager>>,
    redis_connected: AtomicBool,
    index: LocalCacheIndex,
    pub stats: CacheStatsCounters,
}

impl XenonCacheStorage {
    pub fn new(initial: CacheConfig) -> &'static Self {
        let max_bytes = (initial.memory_max_mb.max(8) as u64) * 1024 * 1024;
        let l1 = MokaCache::builder()
            .max_capacity(max_bytes)
            .weigher(|_k: &String, v: &Arc<CachedEntry>| -> u32 {
                let sz = v.body.len() + v.meta_internal.len() + v.meta_header.len() + 64;
                sz.min(u32::MAX as usize) as u32
            })
            .build();

        let storage = Box::new(Self {
            config: ArcSwap::from_pointee(initial),
            l1,
            redis_conn: RwLock::new(None),
            redis_connected: AtomicBool::new(false),
            index: LocalCacheIndex::new(),
            stats: CacheStatsCounters::default(),
        });
        Box::leak(storage)
    }

    pub fn config(&self) -> Arc<CacheConfig> {
        self.config.load_full()
    }

    pub fn reconfigure(&self, cfg: CacheConfig) {
        self.config.store(Arc::new(cfg));
    }

    /// Fast lock-free peek to check whether an entry currently resides in L1 memory.
    pub fn has_l1_hit(&self, key: &CacheKey) -> bool {
        self.use_l1() && self.l1.contains_key(&key.combined())
    }

    /// Fast lock-free peek that checks pre-parsed freshness without deserializing `CacheMeta`.
    pub fn has_fresh_l1_hit(&self, key: &CacheKey) -> bool {
        if !self.use_l1() {
            return false;
        }
        let Some(entry) = self.l1.get(&key.combined()) else {
            return false;
        };
        entry
            .fresh_until
            .is_some_and(|deadline| SystemTime::now() < deadline)
    }

    fn key_prefix(&self) -> String {
        self.config.load().key_prefix.clone()
    }

    fn redis_tag_key(&self, tag: &str) -> String {
        format!("{}tag:{tag}", self.key_prefix())
    }

    fn redis_lock_key(&self, combined_hash: &str) -> String {
        format!("{}lock:{combined_hash}", self.key_prefix())
    }

    fn redis_urls_key(&self) -> String {
        format!("{}urls", self.key_prefix())
    }

    fn redis_purge_channel(&self) -> String {
        format!("{}purge", self.key_prefix())
    }

    /// Connect to Redis L2 and spawn Pub/Sub invalidation listener.
    pub async fn init_redis(&'static self) {
        let cfg = self.config.load_full();
        if cfg.backend == CacheBackendKind::Memory {
            return;
        }
        let redis_url = cfg.redis_url.clone();
        match redis::Client::open(redis_url.as_str()) {
            Ok(client) => match ConnectionManager::new(client.clone()).await {
                Ok(mgr) => {
                    *self.redis_conn.write() = Some(mgr);
                    self.redis_connected.store(true, Ordering::Release);
                    info!(redis_url = %redis_url, "Connected cache L2 to Redis");
                    self.spawn_pubsub_listener(client);
                }
                Err(e) => {
                    warn!(error = %e, redis_url = %redis_url, "Failed to connect Redis cache L2; running with L1 fallback");
                }
            },
            Err(e) => {
                warn!(error = %e, redis_url = %redis_url, "Invalid Redis URL for cache");
            }
        }
    }

    fn spawn_pubsub_listener(&'static self, client: redis::Client) {
        tokio::spawn(async move {
            loop {
                match client.get_async_pubsub().await {
                    Ok(mut pubsub) => {
                        let channel = self.redis_purge_channel();
                        if let Err(e) = pubsub.subscribe(&channel).await {
                            warn!(error = %e, channel = %channel, "Failed to subscribe to Redis purge channel");
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            continue;
                        }
                        let mut stream = pubsub.on_message();
                        while let Some(msg) = stream.next().await {
                            if let Ok(payload) = msg.get_payload::<String>() {
                                if let Ok(cmd) = serde_json::from_str::<PurgeBroadcastMsg>(&payload) {
                                    match cmd {
                                        PurgeBroadcastMsg::All => {
                                            self.l1.invalidate_all();
                                            self.index.clear();
                                        }
                                        PurgeBroadcastMsg::Hashes(hashes) => {
                                            for h in hashes {
                                                self.l1.invalidate(&h);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "Redis Pub/Sub reconnect pending");
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
        });
    }

    fn redis_manager(&self) -> Option<ConnectionManager> {
        self.redis_conn.read().clone()
    }

    fn redis_key(&self, combined_hash: &str) -> String {
        format!("{}{}", self.config.load().key_prefix, combined_hash)
    }

    fn use_l1(&self) -> bool {
        matches!(
            self.config.load().backend,
            CacheBackendKind::Memory | CacheBackendKind::Tiered
        )
    }

    fn use_l2(&self) -> bool {
        matches!(
            self.config.load().backend,
            CacheBackendKind::Redis | CacheBackendKind::Tiered
        )
    }

    async fn read_from_redis(&self, combined_hash: &str) -> Option<Arc<CachedEntry>> {
        let mut mgr = self.redis_manager()?;
        let rkey = self.redis_key(combined_hash);
        let raw: Option<Vec<u8>> = mgr.get(&rkey).await.ok()?;
        let bytes = raw?;
        let max_object_bytes = self.config.load().max_object_bytes;
        const BLOCKING_THRESHOLD: usize = 16 * 1024;
        let decoded = if bytes.len() <= BLOCKING_THRESHOLD {
            let ser: SerializedCacheEntry = bincode::deserialize(&bytes).ok()?;
            let body = if ser.compressed {
                zstd::bulk::decompress(&ser.body, max_object_bytes).ok()?
            } else {
                ser.body
            };
            (ser.meta_internal, ser.meta_header, body)
        } else {
            tokio::task::spawn_blocking(move || {
                let ser: SerializedCacheEntry = bincode::deserialize(&bytes).ok()?;
                let body = if ser.compressed {
                    zstd::bulk::decompress(&ser.body, max_object_bytes).ok()?
                } else {
                    ser.body
                };
                Some((ser.meta_internal, ser.meta_header, body))
            })
            .await
            .ok()??
        };
        let fresh_until = CacheMeta::deserialize(&decoded.0, &decoded.1)
            .ok()
            .map(|m| m.fresh_until());
        self.stats.l2_hits.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(CachedEntry {
            meta_internal: decoded.0,
            meta_header: decoded.1,
            body: Bytes::from(decoded.2),
            fresh_until,
        }))
    }

    async fn write_to_redis(
        &self,
        combined_hash: &str,
        url_key: Option<&str>,
        tags: &[String],
        entry: &CachedEntry,
        ttl_secs: u64,
    ) {
        let Some(mut mgr) = self.redis_manager() else {
            return;
        };
        let cfg = self.config.load();
        let compress_min = cfg.compress_min_bytes;
        let meta_internal = entry.meta_internal.clone();
        let meta_header = entry.meta_header.clone();
        let body_bytes = entry.body.clone();
        const BLOCKING_THRESHOLD: usize = 16 * 1024;
        let encoded = if body_bytes.len() < compress_min && body_bytes.len() <= BLOCKING_THRESHOLD {
            let ser = SerializedCacheEntry {
                meta_internal,
                meta_header,
                compressed: false,
                body: body_bytes.to_vec(),
            };
            bincode::serialize(&ser).ok()
        } else {
            tokio::task::spawn_blocking(move || {
                let (compressed, payload_body) = if body_bytes.len() >= compress_min {
                    match zstd::bulk::compress(&body_bytes, 3) {
                        Ok(c) if c.len() < body_bytes.len() => (true, c),
                        _ => (false, body_bytes.to_vec()),
                    }
                } else {
                    (false, body_bytes.to_vec())
                };
                let ser = SerializedCacheEntry {
                    meta_internal,
                    meta_header,
                    compressed,
                    body: payload_body,
                };
                bincode::serialize(&ser).ok()
            })
            .await
            .ok()
            .flatten()
        };
        let Some(encoded) = encoded else {
            return;
        };

        let rkey = self.redis_key(combined_hash);
        let ttl = ttl_secs.max(60);
        // Pipeline SETEX + tag SADD/EXPIRE + url HSET into a single Redis round-trip.
        let mut pipe = redis::pipe();
        pipe.set_ex(&rkey, encoded, ttl).ignore();
        for tag in tags {
            let tkey = self.redis_tag_key(tag);
            pipe.sadd(&tkey, combined_hash).ignore();
            pipe.expire(&tkey, (ttl * 2) as i64).ignore();
        }
        let ukey = url_key.map(|u| {
            let ukey = self.redis_urls_key();
            pipe.hset(&ukey, u, combined_hash).ignore();
            ukey
        });
        if let Err(e) = pipe.query_async::<()>(&mut mgr).await {
            debug!(error = %e, "Failed to write cache entry to Redis");
            return;
        }
        self.stats.l2_writes.fetch_add(1, Ordering::Relaxed);

        if let Some(ukey) = ukey {
            // Only set EXPIRE when the hash has no TTL yet so constant write traffic
            // does not extend expired URL fields indefinitely.
            if matches!(mgr.ttl::<_, i64>(&ukey).await, Ok(-1)) {
                let _: std::result::Result<(), _> =
                    mgr.expire(&ukey, (ttl.max(3600) * 2) as i64).await;
            }
        }
    }

    /// Try to acquire a short-lived distributed revalidation lock in Redis.
    pub async fn try_distributed_reval_lock(&self, combined_hash: &str) -> bool {
        let Some(mut mgr) = self.redis_manager() else {
            return true;
        };
        let lock_key = self.redis_lock_key(combined_hash);
        let res: redis::RedisResult<Option<String>> = redis::cmd("SET")
            .arg(&lock_key)
            .arg("1")
            .arg("NX")
            .arg("PX")
            .arg(5000)
            .query_async(&mut mgr)
            .await;
        matches!(res, Ok(Some(_)))
    }

    /// Purge cached entries by exact URL, URL prefix, Surrogate-Key tags, or everything.
    pub async fn execute_purge(&self, kind: PurgeKind, targets: &[String]) -> usize {
        let mut hashes: Vec<String> = Vec::new();
        let urls_key = self.redis_urls_key();
        let purge_channel = self.redis_purge_channel();
        match kind {
            PurgeKind::All => {
                self.l1.invalidate_all();
                self.index.clear();
                if let Some(mut mgr) = self.redis_manager() {
                    let pattern = format!("{}*", self.key_prefix());
                    let mut cursor: u64 = 0;
                    loop {
                        let res: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("SCAN")
                            .arg(cursor)
                            .arg("MATCH")
                            .arg(&pattern)
                            .arg("COUNT")
                            .arg(500)
                            .query_async(&mut mgr)
                            .await;
                        match res {
                            Ok((next_cursor, keys)) => {
                                if !keys.is_empty() {
                                    let _: std::result::Result<(), _> = mgr.del(keys).await;
                                }
                                cursor = next_cursor;
                                if cursor == 0 {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _: std::result::Result<(), _> = mgr.del(&urls_key).await;
                    if let Ok(msg) = serde_json::to_string(&PurgeBroadcastMsg::All) {
                        let _: std::result::Result<(), _> = mgr.publish(&purge_channel, msg).await;
                    }
                }
                self.stats.purges.fetch_add(1, Ordering::Relaxed);
                return 1;
            }
            PurgeKind::Tags => {
                for tag in targets {
                    hashes.extend(self.index.hashes_for_tag(tag));
                    self.index.remove_tag(tag);
                    if let Some(mut mgr) = self.redis_manager() {
                        let tkey = self.redis_tag_key(tag);
                        if let Ok(members) = mgr.smembers::<_, Vec<String>>(&tkey).await {
                            hashes.extend(members);
                        }
                        let _: std::result::Result<(), _> = mgr.del(&tkey).await;
                    }
                }
            }
            PurgeKind::Url => {
                for u in targets {
                    hashes.extend(self.index.hashes_for_url(u, false));
                    if let Some(mut mgr) = self.redis_manager() {
                        let mut cursor: u64 = 0;
                        let mut to_del: Vec<String> = Vec::new();
                        loop {
                            let res: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("HSCAN")
                                .arg(&urls_key)
                                .arg(cursor)
                                .arg("COUNT")
                                .arg(500)
                                .query_async(&mut mgr)
                                .await;
                            match res {
                                Ok((next_cursor, items)) => {
                                    for pair in items.chunks_exact(2) {
                                        let uk = &pair[0];
                                        let h = &pair[1];
                                        if uk == u || crate::tags::extract_path_part(uk) == u.as_str()
                                        {
                                            hashes.push(h.clone());
                                            to_del.push(uk.clone());
                                        }
                                    }
                                    cursor = next_cursor;
                                    if cursor == 0 {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if !to_del.is_empty() {
                            let _: std::result::Result<(), _> = mgr.hdel(&urls_key, to_del).await;
                        }
                    }
                }
            }
            PurgeKind::Prefix => {
                for p in targets {
                    hashes.extend(self.index.hashes_for_url(p, true));
                    if let Some(mut mgr) = self.redis_manager() {
                        let mut cursor: u64 = 0;
                        let mut to_del: Vec<String> = Vec::new();
                        loop {
                            let res: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("HSCAN")
                                .arg(&urls_key)
                                .arg(cursor)
                                .arg("COUNT")
                                .arg(500)
                                .query_async(&mut mgr)
                                .await;
                            match res {
                                Ok((next_cursor, items)) => {
                                    for pair in items.chunks_exact(2) {
                                        let uk = &pair[0];
                                        let h = &pair[1];
                                        let path_part = crate::tags::extract_path_part(uk);
                                        if uk.starts_with(p.as_str())
                                            || path_part.starts_with(p.as_str())
                                        {
                                            hashes.push(h.clone());
                                            to_del.push(uk.clone());
                                        }
                                    }
                                    cursor = next_cursor;
                                    if cursor == 0 {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if !to_del.is_empty() {
                            let _: std::result::Result<(), _> = mgr.hdel(&urls_key, to_del).await;
                        }
                    }
                }
            }
        }

        hashes.sort();
        hashes.dedup();
        let count = hashes.len();
        for h in &hashes {
            self.l1.invalidate(h);
        }
        if let Some(mut mgr) = self.redis_manager() {
            if !hashes.is_empty() {
                let rkeys: Vec<String> = hashes.iter().map(|h| self.redis_key(h)).collect();
                let _: std::result::Result<(), _> = mgr.del(rkeys).await;
                if let Ok(msg) = serde_json::to_string(&PurgeBroadcastMsg::Hashes(hashes)) {
                    let _: std::result::Result<(), _> = mgr.publish(&purge_channel, msg).await;
                }
            }
        }
        self.stats.purges.fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    pub fn stats_snapshot(&self) -> CacheStatsSnapshot {
        self.l1.run_pending_tasks();
        let cfg = self.config.load();
        CacheStatsSnapshot {
            backend: format!("{:?}", cfg.backend).to_lowercase(),
            redis_connected: self.redis_connected.load(Ordering::Acquire),
            hits: self.stats.hits.load(Ordering::Relaxed),
            stale_hits: self.stats.stale_hits.load(Ordering::Relaxed),
            misses: self.stats.misses.load(Ordering::Relaxed),
            bypasses: self.stats.bypasses.load(Ordering::Relaxed),
            l2_hits: self.stats.l2_hits.load(Ordering::Relaxed),
            l2_writes: self.stats.l2_writes.load(Ordering::Relaxed),
            purges: self.stats.purges.load(Ordering::Relaxed),
            bytes_served: self.stats.bytes_served.load(Ordering::Relaxed),
            l1_entries: self.l1.entry_count(),
            l1_weighted_bytes: self.l1.weighted_size(),
            tracked_tags: self.index.tracked_tags_count(),
            tracked_urls: self.index.tracked_urls_count(),
        }
    }
}

pub struct XenonHitHandler {
    body: Bytes,
    range_start: usize,
    range_end: usize,
    done: bool,
}

impl XenonHitHandler {
    fn new(body: Bytes) -> Self {
        let len = body.len();
        Self {
            body,
            range_start: 0,
            range_end: len,
            done: false,
        }
    }
}

#[async_trait]
impl HandleHit for XenonHitHandler {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        self.done = true;
        Ok(Some(self.body.slice(self.range_start..self.range_end)))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        if start >= self.body.len() {
            return Error::e_explain(
                ErrorType::InternalError,
                format!("seek start out of range {start} >= {}", self.body.len()),
            );
        }
        self.range_start = start;
        self.range_end = end.map(|e| e.min(self.body.len())).unwrap_or(self.body.len());
        self.done = false;
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.body.len()
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

pub struct XenonMissHandler {
    storage: &'static XenonCacheStorage,
    combined_hash: String,
    url_key: Option<String>,
    tags: Vec<String>,
    meta_internal: Vec<u8>,
    meta_header: Vec<u8>,
    fresh_until: SystemTime,
    ttl_secs: u64,
    max_object_bytes: usize,
    buf: Vec<u8>,
    overflowed: bool,
}

#[async_trait]
impl HandleMiss for XenonMissHandler {
    async fn write_body(&mut self, data: Bytes, _eof: bool) -> Result<()> {
        if !self.overflowed {
            if self.buf.len() + data.len() > self.max_object_bytes {
                self.overflowed = true;
                self.buf.clear();
            } else {
                self.buf.extend_from_slice(&data);
            }
        }
        Ok(())
    }

    async fn finish(self: Box<Self>) -> Result<MissFinishType> {
        if self.overflowed {
            return Error::e_explain(
                ErrorType::InternalError,
                format!("cached response exceeds max_object_bytes ({})", self.max_object_bytes),
            );
        }
        let size = self.buf.len();
        let entry = Arc::new(CachedEntry {
            meta_internal: self.meta_internal,
            meta_header: self.meta_header,
            body: Bytes::from(self.buf),
            fresh_until: Some(self.fresh_until),
        });

        if self.storage.index.needs_prune() {
            let l1 = &self.storage.l1;
            self.storage.index.prune_with(|h| l1.contains_key(h));
        }
        self.storage
            .index
            .register(&self.combined_hash, self.url_key.as_deref(), &self.tags);

        if self.storage.use_l1() {
            self.storage
                .l1
                .insert(self.combined_hash.clone(), Arc::clone(&entry));
        }
        if self.storage.use_l2() {
            self.storage
                .write_to_redis(
                    &self.combined_hash,
                    self.url_key.as_deref(),
                    &self.tags,
                    &entry,
                    self.ttl_secs,
                )
                .await;
        }
        Ok(MissFinishType::Created(size))
    }
}

#[async_trait]
impl Storage for XenonCacheStorage {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<Option<(CacheMeta, HitHandler)>> {
        let hash = key.combined();
        if self.use_l1() {
            if let Some(entry) = self.l1.get(&hash) {
                let meta = CacheMeta::deserialize(&entry.meta_internal, &entry.meta_header)?;
                let handler: HitHandler = Box::new(XenonHitHandler::new(entry.body.clone()));
                return Ok(Some((meta, handler)));
            }
        }

        if self.use_l2() {
            if let Some(entry) = self.read_from_redis(&hash).await {
                if self.use_l1() {
                    self.l1.insert(hash, Arc::clone(&entry));
                }
                let meta = CacheMeta::deserialize(&entry.meta_internal, &entry.meta_header)?;
                let handler: HitHandler = Box::new(XenonHitHandler::new(entry.body.clone()));
                return Ok(Some((meta, handler)));
            }
        }

        Ok(None)
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<MissHandler> {
        let cfg = self.config.load();
        let (meta_internal, meta_header) = meta.serialize()?;
        let hash = key.combined();
        let url_key = key.primary_key_str().map(|s| s.to_string());

        let mut raw_tag_headers = Vec::new();
        for header_name in &cfg.tag_headers {
            for val in meta.headers().get_all(header_name.as_str()) {
                if let Ok(s) = val.to_str() {
                    raw_tag_headers.push(s);
                }
            }
        }
        let tags = parse_cache_tags(raw_tag_headers.into_iter());

        let now = SystemTime::now();
        let fresh_secs = meta
            .fresh_until_fallback(now)
            .unwrap_or(cfg.default_ttl_secs);
        let ttl_secs = fresh_secs
            .saturating_add(cfg.stale_while_revalidate_secs as u64)
            .saturating_add(cfg.stale_if_error_secs as u64)
            .max(60);

        Ok(Box::new(XenonMissHandler {
            storage: self,
            combined_hash: hash,
            url_key,
            tags,
            meta_internal,
            meta_header,
            fresh_until: meta.fresh_until(),
            ttl_secs,
            max_object_bytes: cfg.max_object_bytes,
            buf: Vec::new(),
            overflowed: false,
        }))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        _purge_type: PurgeType,
        _trace: &SpanHandle,
    ) -> Result<PurgeOutcome> {
        let hash = target.key().combined();
        let had_l1 = self.l1.remove(&hash).is_some();
        let mut had_l2 = false;
        if let Some(mut mgr) = self.redis_manager() {
            let rkey = self.redis_key(&hash);
            if let Ok(deleted) = mgr.del::<_, usize>(&rkey).await {
                had_l2 = deleted > 0;
            }
        }
        if had_l1 || had_l2 {
            Ok(PurgeOutcome::Purged(None))
        } else {
            Ok(PurgeOutcome::NotFound)
        }
    }

    async fn expire(
        &'static self,
        target: PurgeTarget<'_>,
        _trace: &SpanHandle,
    ) -> Result<PurgeOutcome> {
        let hash = target.key().combined();
        let mut entry_opt = self.l1.get(&hash);
        if entry_opt.is_none() && self.use_l2() {
            entry_opt = self.read_from_redis(&hash).await;
        }
        if let Some(entry) = entry_opt {
            if let Ok(mut meta) = CacheMeta::deserialize(&entry.meta_internal, &entry.meta_header) {
                let expired_at = SystemTime::now() - Duration::from_secs(1);
                meta.expire_at(expired_at);
                if let Ok((mi, mh)) = meta.serialize() {
                    let updated = Arc::new(CachedEntry {
                        meta_internal: mi,
                        meta_header: mh,
                        body: entry.body.clone(),
                        fresh_until: Some(expired_at),
                    });
                    if self.use_l1() {
                        self.l1.insert(hash.clone(), Arc::clone(&updated));
                    }
                    if self.use_l2() {
                        let cfg = self.config.load();
                        let ttl = (cfg.stale_while_revalidate_secs as u64)
                            + (cfg.stale_if_error_secs as u64);
                        self.write_to_redis(&hash, None, &[], &updated, ttl.max(60))
                            .await;
                    }
                    return Ok(PurgeOutcome::Expired);
                }
            }
        }
        Ok(PurgeOutcome::NotFound)
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<bool> {
        let hash = key.combined();
        let mut entry_opt = self.l1.get(&hash);
        if entry_opt.is_none() && self.use_l2() {
            entry_opt = self.read_from_redis(&hash).await;
        }
        if let Some(entry) = entry_opt {
            let (mi, mh) = meta.serialize()?;
            let updated = Arc::new(CachedEntry {
                meta_internal: mi,
                meta_header: mh,
                body: entry.body.clone(),
                fresh_until: Some(meta.fresh_until()),
            });
            if self.use_l1() {
                self.l1.insert(hash.clone(), Arc::clone(&updated));
            }
            if self.use_l2() {
                let cfg = self.config.load();
                let now = SystemTime::now();
                let ttl = meta.fresh_until_fallback(now).unwrap_or(cfg.default_ttl_secs)
                    + cfg.stale_while_revalidate_secs as u64
                    + cfg.stale_if_error_secs as u64;
                self.write_to_redis(&hash, key.primary_key_str(), &[], &updated, ttl)
                    .await;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync + 'static) {
        self
    }
}

trait CacheMetaTtlHelper {
    fn fresh_until_fallback(&self, now: SystemTime) -> Option<u64>;
}

impl CacheMetaTtlHelper for CacheMeta {
    fn fresh_until_fallback(&self, now: SystemTime) -> Option<u64> {
        self.fresh_until()
            .duration_since(now)
            .ok()
            .map(|d| d.as_secs())
    }
}
