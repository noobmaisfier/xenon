pub mod cloudflare;
pub mod manual;
pub mod zone;

use async_trait::async_trait;
use xenon_config::{DnsProviderConfig, DnsProviderKind};

/// Publishes/removes the `_acme-challenge` TXT record for DNS-01 validation.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    async fn present(&self, fqdn: &str, value: &str) -> Result<(), String>;
    async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String>;
}

/// Builds the configured provider, or `None` when its credentials are missing.
pub fn build(cfg: &DnsProviderConfig) -> Option<Box<dyn DnsProvider>> {
    match cfg.kind {
        DnsProviderKind::Manual => Some(Box::new(manual::ManualProvider)),
        DnsProviderKind::Cloudflare => cloudflare::CloudflareProvider::new(cfg)
            .map(|provider| Box::new(provider) as Box<dyn DnsProvider>),
    }
}
