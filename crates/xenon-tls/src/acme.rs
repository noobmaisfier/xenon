use crate::acceptor::{DynamicTlsAcceptor, LoadedCert};
use crate::dns::{self, zone, DnsProvider};
use dashmap::DashMap;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{error, info, warn};
use xenon_config::{AcmeChallengeType, AcmeConfig};

/// Manages Let's Encrypt / ACME automatic certificate issuance and background renewal.
pub struct AcmeManager {
    pub http01_challenges: Arc<DashMap<String, String>>,
    acceptor: Arc<DynamicTlsAcceptor>,
}

impl AcmeManager {
    pub fn new(acceptor: Arc<DynamicTlsAcceptor>) -> Arc<Self> {
        Arc::new(Self {
            http01_challenges: Arc::new(DashMap::new()),
            acceptor,
        })
    }

    pub fn lookup_http01(&self, token: &str) -> Option<String> {
        self.http01_challenges.get(token).map(|v| v.value().clone())
    }

    pub fn spawn_renewal_loop(self: &Arc<Self>, config: Arc<arc_swap::ArcSwap<xenon_config::XenonConfig>>) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let cfg = config.load();
                if cfg.tls.mode == xenon_config::TlsMode::Acme {
                    if let Err(e) = mgr.reconcile_certificates(&cfg.tls.acme).await {
                        error!(error = %e, "ACME certificate reconciliation failed");
                    }
                }
                tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
            }
        });
    }

    pub async fn reconcile_certificates(&self, acme: &AcmeConfig) -> Result<(), String> {
        if acme.domains.is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(&acme.storage_dir)
            .map_err(|e| format!("create acme storage_dir: {e}"))?;

        let primary_domain = &acme.domains[0];
        let cert_path = acme.storage_dir.join(format!("{primary_domain}.crt.pem"));
        let key_path = acme.storage_dir.join(format!("{primary_domain}.key.pem"));

        if let Ok((cert_pem, key_pem)) = load_pem_pair(&cert_path, &key_path) {
            if let Ok(loaded) = LoadedCert::from_pem(acme.domains.clone(), &cert_pem, &key_pem, "acme") {
                let renew_threshold_secs = (acme.renew_before_days as i64) * 86400;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let needs_renew = loaded
                    .not_after_epoch
                    .is_none_or(|exp| exp - now < renew_threshold_secs);

                self.acceptor.upsert_cert(Arc::new(loaded));
                if !needs_renew {
                    info!(domains = ?acme.domains, "Loaded valid ACME certificate from disk");
                    return Ok(());
                }
            }
        }

        info!(domains = ?acme.domains, staging = acme.staging, "Requesting ACME certificate");
        let (cert_pem, key_pem) = self.obtain_certificate(acme).await?;
        std::fs::write(&cert_path, &cert_pem).map_err(|e| format!("write cert: {e}"))?;
        std::fs::write(&key_path, &key_pem).map_err(|e| format!("write key: {e}"))?;

        let loaded = LoadedCert::from_pem(acme.domains.clone(), &cert_pem, &key_pem, "acme")?;
        self.acceptor.upsert_cert(Arc::new(loaded));
        info!(domains = ?acme.domains, "Issued and activated ACME certificate");
        Ok(())
    }

    async fn load_or_create_account(&self, acme: &AcmeConfig) -> Result<Account, String> {
        let creds_path: PathBuf = acme.storage_dir.join("acme-account.json");
        if creds_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&creds_path) {
                if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&raw) {
                    if let Ok(acc) = Account::builder()
                        .map_err(|e| e.to_string())?
                        .from_credentials(creds)
                        .await
                    {
                        return Ok(acc);
                    }
                }
            }
        }

        let directory_url = acme.directory_url.clone().unwrap_or_else(|| {
            if acme.staging {
                LetsEncrypt::Staging.url().to_owned()
            } else {
                LetsEncrypt::Production.url().to_owned()
            }
        });
        let contact = format!("mailto:{}", acme.email);
        let contacts = [contact.as_str()];

        let (account, credentials) = Account::builder()
            .map_err(|e| e.to_string())?
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory_url,
                None,
            )
            .await
            .map_err(|e| format!("ACME account create: {e}"))?;

        if let Ok(json) = serde_json::to_string_pretty(&credentials) {
            let _ = std::fs::write(&creds_path, json);
        }
        Ok(account)
    }

    async fn obtain_certificate(&self, acme: &AcmeConfig) -> Result<(String, String), String> {
        let account = self.load_or_create_account(acme).await?;
        let identifiers: Vec<Identifier> = acme
            .domains
            .iter()
            .map(|d| Identifier::Dns(d.clone()))
            .collect();

        let mut order = account
            .new_order(&NewOrder::new(identifiers.as_slice()))
            .await
            .map_err(|e| format!("ACME new_order: {e}"))?;

        let mut tokens_to_clean = Vec::new();
        let mut dns_records: Vec<(Box<dyn DnsProvider>, String, String)> = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(res) = authorizations.next().await {
            let mut authz = res.map_err(|e| format!("ACME authz: {e}"))?;
            if authz.status == AuthorizationStatus::Valid {
                continue;
            }
            if authz.status != AuthorizationStatus::Pending {
                return Err(format!("Unexpected ACME authorization status: {:?}", authz.status));
            }

            match acme.challenge {
                AcmeChallengeType::Http01 => {
                    let mut challenge = authz
                        .challenge(ChallengeType::Http01)
                        .ok_or_else(|| "No HTTP-01 challenge returned by ACME server".to_string())?;
                    let token = challenge.token.clone();
                    let key_auth = challenge.key_authorization().as_str().to_string();
                    self.http01_challenges.insert(token.clone(), key_auth);
                    tokens_to_clean.push(token);
                    challenge
                        .set_ready()
                        .await
                        .map_err(|e| format!("HTTP-01 set_ready: {e}"))?;
                }
                AcmeChallengeType::Dns01 => {
                    let mut challenge = authz
                        .challenge(ChallengeType::Dns01)
                        .ok_or_else(|| "No DNS-01 challenge returned by ACME server".to_string())?;
                    let domain = challenge.identifier().to_string();
                    let txt_value = challenge.key_authorization().dns_value();
                    let fqdn = zone::acme_record_name(&domain);
                    if let Some(provider_cfg) = &acme.dns_provider {
                        let provider = dns::build(provider_cfg).ok_or_else(|| {
                            format!(
                                "DNS-01 provider {:?} is missing its api_token",
                                provider_cfg.kind
                            )
                        })?;
                        provider.present(&fqdn, &txt_value).await.map_err(|e| {
                            format!("DNS-01 provider publish failed for {fqdn}: {e}")
                        })?;
                        zone::wait_for_txt(
                            &fqdn,
                            &txt_value,
                            Duration::from_secs(provider_cfg.propagation_timeout_secs.max(1)),
                            Duration::from_secs(provider_cfg.propagation_poll_secs.max(1)),
                        )
                        .await?;
                        dns_records.push((provider, fqdn, txt_value.clone()));
                    } else if let Some(webhook) = &acme.dns_webhook_url {
                        let client = reqwest::Client::new();
                        let resp = client
                            .post(webhook)
                            .json(&serde_json::json!({
                                "action": "present",
                                "domain": domain,
                                "record": format!("_acme-challenge.{domain}"),
                                "value": txt_value,
                            }))
                            .send()
                            .await
                            .map_err(|e| format!("DNS-01 webhook failed: {e}"))?;
                        if !resp.status().is_success() {
                            return Err(format!("DNS-01 webhook returned {}", resp.status()));
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else {
                        warn!(domain = %domain, txt = %txt_value, "DNS-01 challenge requested without dns_webhook_url");
                    }
                    challenge
                        .set_ready()
                        .await
                        .map_err(|e| format!("DNS-01 set_ready: {e}"))?;
                }
            }
        }

        let status_res = order.poll_ready(&RetryPolicy::default()).await;
        for (provider, fqdn, value) in dns_records {
            if let Err(e) = provider.cleanup(&fqdn, &value).await {
                warn!(error = %e, record = %fqdn, "DNS-01 TXT record cleanup failed");
            }
        }
        let status = status_res.map_err(|e| format!("ACME poll_ready: {e}"))?;

        for t in tokens_to_clean {
            self.http01_challenges.remove(&t);
        }

        if status != OrderStatus::Ready {
            return Err(format!("ACME order failed with status {status:?}"));
        }

        let key_pem = order
            .finalize()
            .await
            .map_err(|e| format!("ACME finalize: {e}"))?;
        let cert_pem = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|e| format!("ACME poll_certificate: {e}"))?;

        Ok((cert_pem, key_pem))
    }
}

fn load_pem_pair(cert_path: &Path, key_path: &Path) -> Result<(String, String), std::io::Error> {
    let c = std::fs::read_to_string(cert_path)?;
    let k = std::fs::read_to_string(key_path)?;
    Ok((c, k))
}
