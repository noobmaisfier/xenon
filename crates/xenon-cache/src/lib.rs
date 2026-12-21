pub mod stats;
pub mod storage;
pub mod tags;

pub use stats::{CacheStatsCounters, CacheStatsSnapshot};
pub use storage::{PurgeKind, XenonCacheStorage};
pub use tags::{parse_cache_tags, LocalCacheIndex};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use pingora_cache::storage::{PurgeTarget, PurgeType, Storage};
    use pingora_cache::trace::Span;
    use pingora_cache::{CacheKey, CacheMeta};
    use pingora_http::ResponseHeader;
    use std::time::{Duration, SystemTime};
    use xenon_config::{CacheBackendKind, CacheConfig};

    #[tokio::test]
    async fn cache_storage_supports_lookup_tags_url_and_prefix_purge() {
        let storage = XenonCacheStorage::new(CacheConfig {
            enabled: true,
            backend: CacheBackendKind::Memory,
            memory_max_mb: 16,
            ..Default::default()
        });
        let span = Span::inactive().handle();

        let key1 = CacheKey::new("example.com/products/42", "");
        let key2 = CacheKey::new("example.com/products/99", "");
        let key3 = CacheKey::new("example.com/about", "");

        for (k, tag_val, body) in [
            (&key1, "products cat-shoes", "shoe-42"),
            (&key2, "products cat-hats", "hat-99"),
            (&key3, "pages", "about-page"),
        ] {
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("Surrogate-Key", tag_val).unwrap();
            let now = SystemTime::now();
            let meta = CacheMeta::new(
                now + Duration::from_secs(60),
                now,
                300,
                3600,
                resp,
            );
            let mut mh = storage.get_miss_handler(k, &meta, &span).await.unwrap();
            mh.write_body(Bytes::from(body), true).await.unwrap();
            mh.finish().await.unwrap();
        }

        // Fast L1 peek + Lookup hit
        assert!(storage.has_l1_hit(&key1));
        let (meta, mut hh) = storage.lookup(&key1, &span).await.unwrap().expect("hit expected");
        assert_eq!(meta.response_header().status, 200);
        let chunk = hh.read_body().await.unwrap().unwrap();
        assert_eq!(chunk, Bytes::from_static(b"shoe-42"));

        // Purge by tag "products" should evict key1 and key2 but keep key3
        let purged = storage
            .execute_purge(PurgeKind::Tags, &["products".to_string()])
            .await;
        assert_eq!(purged, 2);
        assert!(!storage.has_l1_hit(&key1));
        assert!(storage.lookup(&key1, &span).await.unwrap().is_none());
        assert!(storage.lookup(&key2, &span).await.unwrap().is_none());
        assert!(storage.lookup(&key3, &span).await.unwrap().is_some());

        // Purge by exact URL
        let purged_url = storage
            .execute_purge(PurgeKind::Url, &["/about".to_string()])
            .await;
        assert_eq!(purged_url, 1);
        assert!(storage.lookup(&key3, &span).await.unwrap().is_none());

        // Direct Storage::purge works cleanly
        let compact = key1.to_compact();
        let _ = storage
            .purge(PurgeTarget::Active(&compact), PurgeType::Invalidation, &span)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cache_purge_url_and_prefix_handle_scheme_keys() {
        let storage = XenonCacheStorage::new(CacheConfig {
            enabled: true,
            backend: CacheBackendKind::Memory,
            memory_max_mb: 16,
            ..Default::default()
        });
        let span = Span::inactive().handle();

        let key1 = CacheKey::new("https://example.com/products/42", "");
        let key2 = CacheKey::new("https://example.com/foo/a", "");
        let key3 = CacheKey::new("https://example.com/a", "");

        for (k, body) in [(&key1, "p42"), (&key2, "fa"), (&key3, "a")] {
            let resp = ResponseHeader::build(200, None).unwrap();
            let now = SystemTime::now();
            let meta = CacheMeta::new(now + Duration::from_secs(60), now, 300, 3600, resp);
            let mut mh = storage.get_miss_handler(k, &meta, &span).await.unwrap();
            mh.write_body(Bytes::from(body), true).await.unwrap();
            mh.finish().await.unwrap();
        }

        // Exact URL purge of "/a" must NOT purge "/foo/a"
        assert_eq!(
            storage.execute_purge(PurgeKind::Url, &["/a".to_string()]).await,
            1
        );
        assert!(storage.lookup(&key3, &span).await.unwrap().is_none());
        assert!(storage.lookup(&key2, &span).await.unwrap().is_some());

        // Prefix purge of "/products/" must match "https://example.com/products/42"
        assert_eq!(
            storage
                .execute_purge(PurgeKind::Prefix, &["/products/".to_string()])
                .await,
            1
        );
        assert!(storage.lookup(&key1, &span).await.unwrap().is_none());
        assert!(storage.lookup(&key2, &span).await.unwrap().is_some());
    }
}
