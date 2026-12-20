use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use xenon_config::DnsProviderConfig;

use super::{zone, DnsProvider};

const API: &str = "https://api.cloudflare.com/client/v4";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Cloudflare DNS-01 provider using a scoped API token (`Zone.DNS: Edit`).
pub struct CloudflareProvider {
    client: reqwest::Client,
    token: String,
    zone: Option<String>,
    zone_ids: Mutex<HashMap<String, String>>,
    record_ids: Mutex<HashMap<(String, String), String>>,
}

fn default_none<T>() -> Option<T> {
    None
}

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    #[serde(default = "default_none")]
    result: Option<T>,
}

#[derive(Deserialize)]
struct CfError {
    message: String,
}

#[derive(Deserialize)]
struct CfZone {
    id: String,
}

#[derive(Deserialize)]
struct CfRecord {
    id: String,
    #[serde(default)]
    content: String,
}

impl CloudflareProvider {
    pub fn new(cfg: &DnsProviderConfig) -> Option<Self> {
        let token = cfg.api_token.clone().filter(|t| !t.is_empty())?;
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .ok()?;
        Some(Self {
            client,
            token,
            zone: cfg
                .zone
                .as_deref()
                .map(|z| z.trim().trim_end_matches('.').to_string())
                .filter(|z| !z.is_empty()),
            zone_ids: Mutex::new(HashMap::new()),
            record_ids: Mutex::new(HashMap::new()),
        })
    }

    async fn parse_envelope<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
        context: &str,
    ) -> Result<T, String> {
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("{context} body: {e}"))?;
        if let Ok(env) = serde_json::from_slice::<CfEnvelope<T>>(&body) {
            if !env.success || !status.is_success() {
                return Err(format!("{context} refused ({status}): {}", error_messages(&env.errors)));
            }
            return env
                .result
                .ok_or_else(|| format!("{context} returned empty result"));
        }
        if !status.is_success() {
            return Err(format!("{context} status: {status}"));
        }
        Err(format!("{context}: unexpected JSON response"))
    }

    async fn zone_id(&self, fqdn: &str) -> Result<String, String> {
        let zone_name = match &self.zone {
            Some(zone_name) => zone_name.clone(),
            None => zone::discover_zone(fqdn)
                .await
                .ok_or_else(|| format!("unable to discover the authoritative zone of {fqdn}"))?,
        };
        if let Some(id) = self
            .zone_ids
            .lock()
            .map_err(|_| "cloudflare zone lock poisoned".to_string())?
            .get(&zone_name)
            .cloned()
        {
            return Ok(id);
        }
        let resp = self
            .client
            .get(format!("{API}/zones"))
            .query(&[("name", zone_name.as_str())])
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("cloudflare zones request: {e}"))?;
        let zones: Vec<CfZone> = Self::parse_envelope(resp, "cloudflare zones").await?;
        let id = zones
            .first()
            .map(|z| z.id.clone())
            .ok_or_else(|| format!("cloudflare has no zone named {zone_name}"))?;
        self.zone_ids
            .lock()
            .map_err(|_| "cloudflare zone lock poisoned".to_string())?
            .insert(zone_name, id.clone());
        Ok(id)
    }
}

fn error_messages(errors: &[CfError]) -> String {
    if errors.is_empty() {
        "unknown error".to_string()
    } else {
        errors
            .iter()
            .map(|e| e.message.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[async_trait]
impl DnsProvider for CloudflareProvider {
    async fn present(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let zone_id = self.zone_id(fqdn).await?;
        let resp = self
            .client
            .post(format!("{API}/zones/{zone_id}/dns_records"))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "type": "TXT",
                "name": fqdn,
                "content": value,
                "ttl": 120,
            }))
            .send()
            .await
            .map_err(|e| format!("cloudflare record create: {e}"))?;
        let record: CfRecord = Self::parse_envelope(resp, "cloudflare record create").await?;
        self.record_ids
            .lock()
            .map_err(|_| "cloudflare record lock poisoned".to_string())?
            .insert((fqdn.to_string(), value.to_string()), record.id);
        Ok(())
    }

    async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let zone_id = self.zone_id(fqdn).await?;
        // Prefer the id remembered from present(); otherwise find the record by name + content.
        let known = self
            .record_ids
            .lock()
            .map_err(|_| "cloudflare record lock poisoned".to_string())?
            .remove(&(fqdn.to_string(), value.to_string()));
        let record_id = match known {
            Some(id) => id,
            None => {
                let resp = self
                    .client
                    .get(format!("{API}/zones/{zone_id}/dns_records"))
                    .query(&[("type", "TXT"), ("name", fqdn)])
                    .bearer_auth(&self.token)
                    .send()
                    .await
                    .map_err(|e| format!("cloudflare record list: {e}"))?;
                let records: Vec<CfRecord> =
                    Self::parse_envelope(resp, "cloudflare record list").await?;
                match records.into_iter().find(|record| record.content == value) {
                    Some(record) => record.id,
                    None => return Ok(()),
                }
            }
        };
        let resp = self
            .client
            .delete(format!("{API}/zones/{zone_id}/dns_records/{record_id}"))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("cloudflare record delete: {e}"))?;
        let _: serde_json::Value = Self::parse_envelope(resp, "cloudflare record delete").await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zone_and_record_envelopes() {
        let zones: CfEnvelope<Vec<CfZone>> =
            serde_json::from_str(r#"{"success":true,"errors":[],"result":[{"id":"zone-1"}]}"#)
                .unwrap();
        assert!(zones.success);
        assert_eq!(zones.result.unwrap()[0].id, "zone-1");

        let record: CfEnvelope<CfRecord> = serde_json::from_str(
            r#"{"success":true,"result":{"id":"rec-1","content":"abc"}}"#,
        )
        .unwrap();
        assert_eq!(record.result.unwrap().id, "rec-1");

        // Error responses return result: null; deserialization must still succeed.
        let err_env: CfEnvelope<CfRecord> = serde_json::from_str(
            r#"{"success":false,"errors":[{"message":"Authentication error"}],"result":null}"#,
        )
        .unwrap();
        assert!(!err_env.success);
        assert!(err_env.result.is_none());
        assert_eq!(error_messages(&err_env.errors), "Authentication error");
    }

    #[test]
    fn refuses_to_build_without_token() {
        let cfg = DnsProviderConfig::default();
        assert!(CloudflareProvider::new(&cfg).is_none());
        let cfg = DnsProviderConfig {
            api_token: Some("token".to_string()),
            ..Default::default()
        };
        assert!(CloudflareProvider::new(&cfg).is_some());
    }

    #[test]
    fn formats_api_errors() {
        let errors = vec![CfError {
            message: "bad token".to_string(),
        }];
        assert_eq!(error_messages(&errors), "bad token");
        assert_eq!(error_messages(&[]), "unknown error");
    }
}
