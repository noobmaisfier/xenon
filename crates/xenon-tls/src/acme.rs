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

        let primary_domain = acme.domains[0].trim();
        for d in &acme.domains {
            if !is_safe_acme_domain(d) {
                return Err(format!("invalid ACME domain name: {d:?}"));
            }
        }
        let cert_path = acme.storage_dir.join(format!("{primary_domain}.crt.pem"));
        let key_path = acme.storage_dir.join(format!("{primary_domain}.key.pem"));

        if let Ok((cert_pem, key_pem)) = load_pem_pair(&cert_path, &key_path) {
            if let Ok(loaded) = LoadedCert::from_pem(acme.domains.clone(), &cert_pem, &key_pem, "acme") {
                let renew_threshold_secs = (acme.renew_before_days as i64) * 86400;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let expiring = loaded
                    .not_after_epoch
                    .is_none_or(|exp| exp - now < renew_threshold_secs);
                let covers_all = cert_covers_domains(&cert_pem, &acme.domains);

                self.acceptor.upsert_cert(Arc::new(loaded));
                if !expiring && covers_all {
                    info!(domains = ?acme.domains, "Loaded valid ACME certificate from disk");
                    return Ok(());
                }
                if !covers_all {
                    info!(domains = ?acme.domains, "Cached ACME certificate does not cover all configured domains; renewing");
                }
            }
        }

        info!(domains = ?acme.domains, staging = acme.staging, "Requesting ACME certificate");
        let (cert_pem, key_pem) = self.obtain_certificate(acme).await?;
        write_file_atomic(&cert_path, cert_pem.as_bytes(), false)
            .map_err(|e| format!("write cert {}: {e}", cert_path.display()))?;
        write_file_atomic(&key_path, key_pem.as_bytes(), true)
            .map_err(|e| format!("write key {}: {e}", key_path.display()))?;

        let loaded = LoadedCert::from_pem(acme.domains.clone(), &cert_pem, &key_pem, "acme")?;
        self.acceptor.upsert_cert(Arc::new(loaded));
        info!(domains = ?acme.domains, "Issued and activated ACME certificate");
        Ok(())
    }

    async fn load_or_create_account(&self, acme: &AcmeConfig) -> Result<Account, String> {
        let creds_path: PathBuf = acme.storage_dir.join("acme-account.json");
        let directory_url = acme_directory_url(acme);
        if creds_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&creds_path) {
                if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&raw) {
                    warn_on_directory_mismatch(&raw, &directory_url, &creds_path);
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
            if let Err(e) = write_file_atomic(&creds_path, json.as_bytes(), true) {
                warn!(
                    error = %e,
                    path = %creds_path.display(),
                    "Failed to persist the ACME account credentials"
                );
            }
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
        let mut dns_webhooks: Vec<(String, String, String, String)> = Vec::new();

        // Run the order in an inner block so that every exit path (success or
        // error) reaches the challenge cleanup below.
        let result: Result<(String, String), String> = async {
            let mut authorizations = order.authorizations();
            while let Some(res) = authorizations.next().await {
                let mut authz = res.map_err(|e| format!("ACME authz: {e}"))?;
                if authz.status == AuthorizationStatus::Valid {
                    continue;
                }
                if authz.status != AuthorizationStatus::Pending {
                    return Err(format!(
                        "Unexpected ACME authorization status: {:?}",
                        authz.status
                    ));
                }

                match acme.challenge {
                    AcmeChallengeType::Http01 => {
                        let mut challenge = authz.challenge(ChallengeType::Http01).ok_or_else(
                            || "No HTTP-01 challenge returned by ACME server".to_string(),
                        )?;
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
                        let mut challenge = authz.challenge(ChallengeType::Dns01).ok_or_else(
                            || "No DNS-01 challenge returned by ACME server".to_string(),
                        )?;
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
                            // Register for cleanup before waiting: a propagation
                            // timeout must still remove the published record.
                            dns_records.push((provider, fqdn.clone(), txt_value.clone()));
                            zone::wait_for_txt(
                                &fqdn,
                                &txt_value,
                                Duration::from_secs(
                                    provider_cfg.propagation_timeout_secs.max(1),
                                ),
                                Duration::from_secs(provider_cfg.propagation_poll_secs.max(1)),
                            )
                            .await?;
                        } else if let Some(webhook) = &acme.dns_webhook_url {
                            let client = reqwest::Client::builder()
                                .timeout(Duration::from_secs(30))
                                .build()
                                .map_err(|e| format!("DNS-01 webhook client: {e}"))?;
                            let resp = client
                                .post(webhook)
                                .json(&serde_json::json!({
                                    "action": "present",
                                    "domain": domain,
                                    "record": fqdn,
                                    "value": txt_value,
                                }))
                                .send()
                                .await
                                .map_err(|e| format!("DNS-01 webhook failed: {e}"))?;
                            if !resp.status().is_success() {
                                return Err(format!(
                                    "DNS-01 webhook returned {}",
                                    resp.status()
                                ));
                            }
                            dns_webhooks.push((
                                webhook.clone(),
                                domain.to_string(),
                                fqdn.clone(),
                                txt_value.clone(),
                            ));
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

            let status = order
                .poll_ready(&RetryPolicy::default())
                .await
                .map_err(|e| format!("ACME poll_ready: {e}"))?;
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
        .await;

        cleanup_challenges(
            dns_records,
            dns_webhooks,
            tokens_to_clean,
            &self.http01_challenges,
        )
        .await;
        result
    }
}

fn is_safe_acme_domain(domain: &str) -> bool {
    let d = domain.trim();
    !d.is_empty()
        && !d.contains('/')
        && !d.contains('\\')
        && !d.contains("..")
        && !d.contains('\0')
}

fn cert_covers_domains(cert_pem: &str, required: &[String]) -> bool {
    let Ok((_, pem_obj)) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()) else {
        return false;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&pem_obj.contents) else {
        return false;
    };
    let mut sans: Vec<String> = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                sans.push(dns.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    if sans.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                sans.push(s.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    required.iter().all(|req| {
        let target = req.trim().trim_end_matches('.').to_ascii_lowercase();
        sans.iter().any(|san| {
            san == &target
                || san.strip_prefix("*.").is_some_and(|suffix| {
                    target
                        .strip_suffix(suffix)
                        .and_then(|prefix| prefix.strip_suffix('.'))
                        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
                })
        })
    })
}

fn load_pem_pair(cert_path: &Path, key_path: &Path) -> Result<(String, String), std::io::Error> {
    let c = std::fs::read_to_string(cert_path)?;
    let k = std::fs::read_to_string(key_path)?;
    Ok((c, k))
}

/// Removes every published challenge artifact, whether the order succeeded or failed.
async fn cleanup_challenges(
    dns_records: Vec<(Box<dyn DnsProvider>, String, String)>,
    dns_webhooks: Vec<(String, String, String, String)>,
    tokens: Vec<String>,
    http01_challenges: &DashMap<String, String>,
) {
    for (provider, fqdn, value) in dns_records {
        if let Err(e) = provider.cleanup(&fqdn, &value).await {
            warn!(error = %e, record = %fqdn, "DNS-01 TXT record cleanup failed");
        }
    }
    if !dns_webhooks.is_empty() {
        if let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
        {
            for (webhook, domain, fqdn, value) in dns_webhooks {
                let res = client
                    .post(&webhook)
                    .json(&serde_json::json!({
                        "action": "cleanup",
                        "domain": domain,
                        "record": fqdn,
                        "value": value,
                    }))
                    .send()
                    .await;
                match res {
                    Ok(r) if !r.status().is_success() => {
                        warn!(status = %r.status(), record = %fqdn, "DNS-01 webhook cleanup returned non-success");
                    }
                    Err(e) => {
                        warn!(error = %e, record = %fqdn, "DNS-01 webhook cleanup failed");
                    }
                    _ => {}
                }
            }
        }
    }
    for token in tokens {
        let _ = http01_challenges.remove(&token);
    }
}

/// The ACME directory URL the configuration asks for (`directory_url` wins over `staging`).
fn acme_directory_url(acme: &AcmeConfig) -> String {
    acme.directory_url.clone().unwrap_or_else(|| {
        if acme.staging {
            LetsEncrypt::Staging.url().to_owned()
        } else {
            LetsEncrypt::Production.url().to_owned()
        }
    })
}

/// The directory URL stored inside a serialized `acme-account.json`, if present.
fn cached_credentials_directory(raw: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()?
        .get("directory")?
        .as_str()
        .map(str::to_owned)
}

fn normalize_directory(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// Cached account credentials embed their directory URL, so `from_credentials`
/// silently ignores the configured one. Tell the operator how to switch.
fn warn_on_directory_mismatch(raw: &str, configured: &str, path: &Path) {
    let Some(cached) = cached_credentials_directory(raw) else {
        return;
    };
    if normalize_directory(&cached) != normalize_directory(configured) {
        warn!(
            cached = %cached,
            configured = %configured,
            credentials = %path.display(),
            "ACME account credentials belong to a different directory URL; the configured \
             directory/staging setting is ignored. Delete the credentials file to switch."
        );
    }
}

/// Writes `contents` to `path` through a unique same-directory temp file
/// (`create_new(true)`), fsync, rename and parent directory fsync, so a crash
/// never leaves a truncated certificate, key or account file behind.
/// On Unix, `private` files (keys, account credentials) are forced to `0600`.
fn write_file_atomic(path: &Path, contents: &[u8], private: bool) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{}.{}.{nonce}.{seq}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
    ));

    match write_tmp_then_rename(&tmp, dir, path, contents, private) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn write_tmp_then_rename(
    tmp: &Path,
    dir: &Path,
    path: &Path,
    contents: &[u8],
    private: bool,
) -> std::io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    // create_new (O_EXCL) refuses to follow a pre-existing symlink or collide
    // with another concurrent writer in the same process.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;

    let mut file = options.open(tmp)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private {
            // The umask may strip bits from the creation mode.
            std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    std::fs::rename(tmp, path)?;
    #[cfg(unix)]
    {
        if let Ok(dir_handle) = std::fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingProvider {
        cleaned: Arc<Mutex<Vec<(String, String)>>>,
    }

    #[async_trait::async_trait]
    impl DnsProvider for RecordingProvider {
        async fn present(&self, _fqdn: &str, _value: &str) -> Result<(), String> {
            Err("present failed".to_string())
        }

        async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String> {
            self.cleaned
                .lock()
                .expect("cleanup log lock")
                .push((fqdn.to_string(), value.to_string()));
            Err("cleanup failed".to_string())
        }
    }

    #[tokio::test]
    async fn cleanup_removes_dns_records_and_http01_tokens_even_when_cleanup_fails() {
        let cleaned = Arc::new(Mutex::new(Vec::new()));
        let records: Vec<(Box<dyn DnsProvider>, String, String)> = vec![(
            Box::new(RecordingProvider {
                cleaned: Arc::clone(&cleaned),
            }),
            "_acme-challenge.example.com".to_string(),
            "txt-value".to_string(),
        )];
        let http01 = DashMap::new();
        http01.insert("token-1".to_string(), "key-auth".to_string());

        cleanup_challenges(records, Vec::new(), vec!["token-1".to_string()], &http01).await;

        assert_eq!(
            *cleaned.lock().expect("cleanup log lock"),
            vec![(
                "_acme-challenge.example.com".to_string(),
                "txt-value".to_string()
            )]
        );
        assert!(http01.is_empty(), "HTTP-01 token must not stay published");
    }

    #[test]
    fn configured_directory_wins_over_staging() {
        let acme = AcmeConfig {
            directory_url: Some("https://ca.example/directory".to_string()),
            staging: true,
            ..Default::default()
        };
        assert_eq!(acme_directory_url(&acme), "https://ca.example/directory");

        let acme = AcmeConfig {
            directory_url: None,
            staging: true,
            ..Default::default()
        };
        assert_eq!(acme_directory_url(&acme), LetsEncrypt::Staging.url());

        let acme = AcmeConfig {
            directory_url: None,
            staging: false,
            ..Default::default()
        };
        assert_eq!(acme_directory_url(&acme), LetsEncrypt::Production.url());
    }

    #[test]
    fn reads_and_normalizes_the_cached_directory() {
        let raw = r#"{"id":"acct","key_pkcs8":"","directory":"https://acme-staging-v02.api.letsencrypt.org/directory/"}"#;
        assert_eq!(
            cached_credentials_directory(raw).as_deref(),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory/")
        );
        assert_eq!(
            normalize_directory("https://acme.example/directory/"),
            normalize_directory("https://acme.example/directory")
        );
        assert_ne!(
            normalize_directory("https://acme.example/directory"),
            normalize_directory("https://acme-staging.example/directory")
        );
    }

    #[test]
    fn ignores_credentials_without_a_directory() {
        assert_eq!(
            cached_credentials_directory(r#"{"id":"acct","key_pkcs8":""}"#),
            None
        );
        assert_eq!(cached_credentials_directory("not json"), None);
    }

    #[test]
    fn writes_files_atomically_with_private_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "xenon-tls-atomic-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after the epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("account.json");

        write_file_atomic(&path, b"first", true).expect("initial write");
        assert_eq!(std::fs::read(&path).expect("read back"), b"first".to_vec());

        // Overwriting replaces the content in place and stays private.
        write_file_atomic(&path, b"second", true).expect("rewrite");
        assert_eq!(std::fs::read(&path).expect("read back"), b"second".to_vec());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let leftovers = std::fs::read_dir(&dir)
            .expect("read test dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(
            leftovers, 0,
            "temp file must not survive a successful write"
        );

        std::fs::remove_dir_all(&dir).expect("remove test dir");
    }
}
