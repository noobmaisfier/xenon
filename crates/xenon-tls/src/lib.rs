pub mod acceptor;
pub mod acme;
pub mod self_signed;

pub use acceptor::{DynamicTlsAcceptor, LoadedCert, TlsCertSummary};
pub use acme::AcmeManager;
pub use self_signed::generate_self_signed_pem;

use std::sync::Arc;
use tracing::info;
use xenon_config::{TlsConfig, TlsMode};

/// Initialize or reload static/self-signed certificates into `DynamicTlsAcceptor`.
pub fn apply_tls_config(acceptor: &DynamicTlsAcceptor, cfg: &TlsConfig) -> Result<(), String> {
    match cfg.mode {
        TlsMode::Disabled => {
            acceptor.set_certs(Vec::new());
            Ok(())
        }
        TlsMode::SelfSigned => {
            let domains = if cfg.acme.domains.is_empty() {
                vec!["localhost".to_string(), "127.0.0.1".to_string()]
            } else {
                cfg.acme.domains.clone()
            };
            let (cert_pem, key_pem) = generate_self_signed_pem(&domains)
                .map_err(|e| format!("self-signed generation failed: {e}"))?;
            let loaded = LoadedCert::from_pem(domains, &cert_pem, &key_pem, "self_signed")?;
            acceptor.set_certs(vec![Arc::new(loaded)]);
            info!("Generated self-signed TLS certificate for local/dev HTTPS");
            Ok(())
        }
        TlsMode::Static => {
            let mut list = Vec::new();
            for sc in &cfg.static_certs {
                let cert_pem = std::fs::read_to_string(&sc.cert_path)
                    .map_err(|e| format!("read cert {}: {e}", sc.cert_path.display()))?;
                let key_pem = std::fs::read_to_string(&sc.key_path)
                    .map_err(|e| format!("read key {}: {e}", sc.key_path.display()))?;
                let loaded = LoadedCert::from_pem(sc.domains.clone(), &cert_pem, &key_pem, "static")?;
                list.push(Arc::new(loaded));
            }
            acceptor.set_certs(list);
            info!("Loaded static TLS certificates");
            Ok(())
        }
        TlsMode::Acme => {
            // Ensure a temporary self-signed fallback cert exists until ACME completes
            let (cert_pem, key_pem) = generate_self_signed_pem(&cfg.acme.domains)
                .map_err(|e| format!("acme fallback cert failed: {e}"))?;
            let loaded = LoadedCert::from_pem(
                cfg.acme.domains.clone(),
                &cert_pem,
                &key_pem,
                "acme_pending_fallback",
            )?;
            acceptor.upsert_cert(Arc::new(loaded));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_loads_self_signed_cert() {
        let acceptor = DynamicTlsAcceptor::new();
        let cfg = TlsConfig {
            mode: TlsMode::SelfSigned,
            ..Default::default()
        };
        apply_tls_config(&acceptor, &cfg).unwrap();
        let summary = acceptor.summary();
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].source, "self_signed");
        assert!(summary[0].expires_at.is_some());
    }
}
pub mod dns;
