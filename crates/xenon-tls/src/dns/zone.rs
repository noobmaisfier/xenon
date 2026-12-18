use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::Resolver;
use std::time::{Duration, Instant};

fn uncached_resolver() -> Option<Resolver<hickory_resolver::name_server::TokioConnectionProvider>> {
    let mut builder = Resolver::builder_tokio().ok()?;
    // `wait_for_txt` polls the same name while the record propagates. With the
    // default cache, the first NXDOMAIN/NODATA would be served from cache for
    // the negative TTL (often 300s+), i.e. longer than the propagation timeout,
    // so every poll must hit the network.
    builder.options_mut().cache_size = 0;
    Some(builder.build())
}

/// `_acme-challenge.<domain>` (the domain may itself be a wildcard entry like `*.example.com`).
pub fn acme_record_name(domain: &str) -> String {
    let bare = domain.trim_start_matches("*.").trim_end_matches('.');
    format!("_acme-challenge.{bare}")
}

/// Candidate zone names for `name`, from the most specific to the broadest
/// (the top-level label is never a candidate).
pub fn zone_candidates(name: &str) -> Vec<String> {
    let labels: Vec<&str> = name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

/// Finds the authoritative zone for `name` by walking up labels until a name has NS records.
pub async fn discover_zone(name: &str) -> Option<String> {
    let resolver = uncached_resolver()?;
    for candidate in zone_candidates(name) {
        match resolver.lookup(candidate.as_str(), RecordType::NS).await {
            Ok(lookup) if lookup.iter().next().is_some() => return Some(candidate),
            _ => continue,
        }
    }
    None
}

/// Polls public DNS until the TXT record carries `value`, giving up after `timeout`.
pub async fn wait_for_txt(
    fqdn: &str,
    value: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<(), String> {
    let resolver = uncached_resolver().ok_or_else(|| "no DNS resolver available".to_string())?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(lookup) = resolver.lookup(fqdn, RecordType::TXT).await {
            for rdata in lookup.iter() {
                if let RData::TXT(txt) = rdata {
                    if txt
                        .txt_data()
                        .iter()
                        .any(|chunk| chunk.as_ref() == value.as_bytes())
                    {
                        return Ok(());
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "TXT record {}={} not visible after {}s",
                fqdn,
                value,
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_record_names_strip_wildcards() {
        assert_eq!(acme_record_name("shop.example.com"), "_acme-challenge.shop.example.com");
        assert_eq!(acme_record_name("*.example.com"), "_acme-challenge.example.com");
    }

    #[test]
    fn zone_candidates_walk_up_to_but_exclude_the_tld() {
        assert_eq!(
            zone_candidates("_acme-challenge.shop.example.com"),
            vec![
                "_acme-challenge.shop.example.com",
                "shop.example.com",
                "example.com",
            ]
        );
        assert_eq!(zone_candidates("example.com"), vec!["example.com"]);
        assert!(zone_candidates("com").is_empty());
    }

    #[test]
    fn propagation_resolver_disables_the_dns_cache() {
        // Without a system resolver there is nothing to inspect; never touch the network.
        if let Some(resolver) = uncached_resolver() {
            assert_eq!(
                resolver.options().cache_size,
                0,
                "a cached NXDOMAIN/NODATA would outlive the propagation timeout"
            );
        }
    }
}
