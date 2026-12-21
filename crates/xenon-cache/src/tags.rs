use dashmap::DashMap;
use std::collections::HashSet;

const MAX_INDEX_URLS: usize = 50_000;
const MAX_INDEX_TAGS: usize = 20_000;

/// In-memory reverse indexes for tag-based (`Surrogate-Key` / `Cache-Tag`) and URL/prefix purging.
pub struct LocalCacheIndex {
    /// tag -> set of combined cache hashes
    tags: DashMap<String, HashSet<String>>,
    /// url string (e.g. "GET:example.com/products?a=1") -> set of combined cache hashes
    urls: DashMap<String, HashSet<String>>,
}

impl LocalCacheIndex {
    pub fn new() -> Self {
        Self {
            tags: DashMap::new(),
            urls: DashMap::new(),
        }
    }

    pub fn register(&self, combined_hash: &str, url_key: Option<&str>, tags: &[String]) {
        if self.tags.len() >= MAX_INDEX_TAGS {
            self.prune_map(&self.tags, MAX_INDEX_TAGS / 2);
        }
        for tag in tags {
            if !tag.is_empty() {
                self.tags
                    .entry(tag.clone())
                    .or_default()
                    .insert(combined_hash.to_string());
            }
        }
        if let Some(u) = url_key {
            if self.urls.len() >= MAX_INDEX_URLS && !self.urls.contains_key(u) {
                self.prune_map(&self.urls, MAX_INDEX_URLS / 2);
            }
            self.urls
                .entry(u.to_string())
                .or_default()
                .insert(combined_hash.to_string());
        }
    }

    pub fn needs_prune(&self) -> bool {
        self.tags.len() >= MAX_INDEX_TAGS || self.urls.len() >= MAX_INDEX_URLS
    }

    fn prune_map(&self, map: &DashMap<String, HashSet<String>>, remove_count: usize) {
        let keys: Vec<String> = map
            .iter()
            .take(remove_count)
            .map(|e| e.key().clone())
            .collect();
        for k in keys {
            map.remove(&k);
        }
    }

    /// Remove stale index entries whose hashes are no longer present in L1.
    pub fn prune_with<F: Fn(&str) -> bool>(&self, is_present: F) {
        self.urls.retain(|_, hashes| {
            hashes.retain(|h| is_present(h));
            !hashes.is_empty()
        });
        self.tags.retain(|_, hashes| {
            hashes.retain(|h| is_present(h));
            !hashes.is_empty()
        });
    }

    pub fn hashes_for_tag(&self, tag: &str) -> Vec<String> {
        self.tags
            .get(tag)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn hashes_for_url(&self, url_substring_or_exact: &str, prefix: bool) -> Vec<String> {
        let mut out = HashSet::new();
        for entry in self.urls.iter() {
            let k = entry.key();
            let matched = if prefix {
                k.starts_with(url_substring_or_exact)
                    || extract_path_part(k).starts_with(url_substring_or_exact)
            } else {
                k == url_substring_or_exact || extract_path_part(k) == url_substring_or_exact
            };
            if matched {
                for h in entry.value().iter() {
                    out.insert(h.clone());
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn remove_tag(&self, tag: &str) {
        self.tags.remove(tag);
    }

    pub fn clear(&self) {
        self.tags.clear();
        self.urls.clear();
    }

    pub fn tracked_tags_count(&self) -> usize {
        self.tags.len()
    }

    pub fn tracked_urls_count(&self) -> usize {
        self.urls.len()
    }
}

pub fn extract_path_part(url_key: &str) -> &str {
    // Format used by proxy: "{scheme}://{host}{uri}" e.g. "https://example.com/items" or "/items"
    let without_scheme = url_key
        .find("://")
        .map(|pos| &url_key[pos + 3..])
        .unwrap_or(url_key);
    if let Some(pos) = without_scheme.find('/') {
        &without_scheme[pos..]
    } else {
        without_scheme
    }
}

/// Parse Surrogate-Key / Cache-Tag header values (space or comma separated).
pub fn parse_cache_tags<'a>(header_values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut tags = Vec::new();
    for raw in header_values {
        for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let t = part.trim();
            if !t.is_empty() && !tags.iter().any(|x| x == t) {
                tags.push(t.to_string());
            }
        }
    }
    tags
}
