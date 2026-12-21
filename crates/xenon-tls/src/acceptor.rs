use arc_swap::ArcSwap;
use async_trait::async_trait;
use openssl::pkey::{PKey, Private};
use openssl::ssl::NameType;
use openssl::x509::X509;
use pingora_core::listeners::TlsAccept;
use pingora_core::protocols::tls::TlsRef;
use pingora_core::tls::ext;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;
use xenon_bot::TlsFingerprintInfo;

#[derive(Clone)]
pub struct LoadedCert {
    pub domains: Vec<String>,
    pub leaf: X509,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    pub not_after_epoch: Option<i64>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertSummary {
    pub domains: Vec<String>,
    pub source: String,
    pub expires_at: Option<String>,
}

impl LoadedCert {
    pub fn from_pem(
        domains: Vec<String>,
        cert_chain_pem: &str,
        key_pem: &str,
        source: impl Into<String>,
    ) -> Result<Self, String> {
        let mut certs = X509::stack_from_pem(cert_chain_pem.as_bytes())
            .map_err(|e| format!("invalid cert PEM: {e}"))?;
        if certs.is_empty() {
            return Err("empty certificate PEM".to_string());
        }
        let leaf = certs.remove(0);
        let key = PKey::private_key_from_pem(key_pem.as_bytes())
            .map_err(|e| format!("invalid private key PEM: {e}"))?;
        let leaf_pub = leaf
            .public_key()
            .map_err(|e| format!("failed to extract leaf public key: {e}"))?;
        if !leaf_pub.public_eq(&key) {
            return Err("certificate public key does not match private key".to_string());
        }

        let not_after_epoch = parse_not_after(cert_chain_pem);

        Ok(Self {
            domains,
            leaf,
            chain: certs,
            key,
            not_after_epoch,
            source: source.into(),
        })
    }
}

fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_not_after(pem: &str) -> Option<i64> {
    let (_, pem_obj) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem_obj.contents).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// Dynamic SNI certificate selector & TLS fingerprint extractor for Pingora OpenSSL listeners.
pub struct DynamicTlsAcceptor {
    certs_by_domain: ArcSwap<HashMap<String, Arc<LoadedCert>>>,
    fallback: ArcSwap<Option<Arc<LoadedCert>>>,
}

impl DynamicTlsAcceptor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            certs_by_domain: ArcSwap::from_pointee(HashMap::new()),
            fallback: ArcSwap::from_pointee(None),
        })
    }

    pub fn set_certs(&self, certs: Vec<Arc<LoadedCert>>) {
        let mut map = HashMap::new();
        let mut first: Option<Arc<LoadedCert>> = None;
        for cert in certs {
            if first.is_none() {
                first = Some(Arc::clone(&cert));
            }
            for d in &cert.domains {
                map.insert(normalize_domain(d), Arc::clone(&cert));
            }
        }
        self.certs_by_domain.store(Arc::new(map));
        self.fallback.store(Arc::new(first));
    }

    pub fn upsert_cert(&self, cert: Arc<LoadedCert>) {
        let mut map = (*self.certs_by_domain.load_full()).clone();
        for d in &cert.domains {
            map.insert(normalize_domain(d), Arc::clone(&cert));
        }
        self.certs_by_domain.store(Arc::new(map));
        let replace_fallback = {
            let cur = self.fallback.load();
            match cur.as_ref() {
                None => true,
                Some(existing) => {
                    existing.source == "acme_pending_fallback"
                        && cert.source != "acme_pending_fallback"
                }
            }
        };
        if replace_fallback {
            self.fallback.store(Arc::new(Some(cert)));
        }
    }

    fn resolve_cert(&self, sni: Option<&str>) -> Option<Arc<LoadedCert>> {
        let map = self.certs_by_domain.load();
        if let Some(name) = sni {
            let lower = normalize_domain(name);
            if let Some(c) = map.get(&lower) {
                return Some(Arc::clone(c));
            }
            if let Some((_, rest)) = lower.split_once('.') {
                let wildcard = format!("*.{rest}");
                if let Some(c) = map.get(&wildcard) {
                    return Some(Arc::clone(c));
                }
            }
        }
        self.fallback.load().as_ref().clone()
    }

    pub fn summary(&self) -> Vec<TlsCertSummary> {
        let map = self.certs_by_domain.load();
        let mut seen = Vec::new();
        let mut out = Vec::new();
        for cert in map.values() {
            let ptr = Arc::as_ptr(cert) as usize;
            if seen.contains(&ptr) {
                continue;
            }
            seen.push(ptr);
            let expires_at = cert.not_after_epoch.and_then(|ts| {
                chrono::DateTime::from_timestamp(ts, 0).map(|dt| dt.to_rfc3339())
            });
            out.push(TlsCertSummary {
                domains: cert.domains.clone(),
                source: cert.source.clone(),
                expires_at,
            });
        }
        out
    }
}

#[async_trait]
impl TlsAccept for DynamicTlsAcceptor {
    async fn certificate_callback(&self, ssl: &mut TlsRef) -> () {
        let sni = ssl.servername(NameType::HOST_NAME).map(|s| s.to_string());
        if let Some(cert) = self.resolve_cert(sni.as_deref()) {
            if let Err(e) = ext::ssl_use_certificate(ssl, &cert.leaf) {
                warn!(error = %e, "Failed to apply leaf certificate on TLS handshake");
                return;
            }
            if let Err(e) = ext::ssl_use_private_key(ssl, &cert.key) {
                warn!(error = %e, "Failed to apply private key on TLS handshake");
                return;
            }
            for intermediate in &cert.chain {
                let _ = ext::ssl_add_chain_cert(ssl, intermediate);
            }
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let tls_version = ssl.version_str().to_string();
        let cipher = ssl
            .current_cipher()
            .map(|c| c.name().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let alpn = ssl
            .selected_alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("http/1.1")
            .to_string();

        Some(Arc::new(TlsFingerprintInfo {
            tls_version,
            cipher,
            alpn,
        }))
    }
}
