use async_trait::async_trait;
use tracing::warn;

use super::DnsProvider;

/// Human-in-the-loop provider: prints the record to add and lets the
/// propagation wait in the ACME flow block until it shows up (or times out).
pub struct ManualProvider;

#[async_trait]
impl DnsProvider for ManualProvider {
    async fn present(&self, fqdn: &str, value: &str) -> Result<(), String> {
        warn!(
            record = %fqdn,
            txt = %value,
            "DNS-01 manual: add this TXT record now, waiting for it to propagate"
        );
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String> {
        warn!(record = %fqdn, txt = %value, "DNS-01 manual: you can remove this TXT record");
        Ok(())
    }
}
