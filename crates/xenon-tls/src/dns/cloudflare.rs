use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;
use xenon_config::DnsProviderConfig;

use super::{zone, DnsProvider};

const API: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare DNS-01 provider using a scoped API token (`Zone.DNS: Edit`).
pub struct CloudflareProvider {
    client: reqwest::Client,
    token: String,
    zone: Option<String>,
    zone_id: Mutex<Option<String>>,
    record_ids: Mutex<HashMap<(String, String), String>>,
}

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    result: T,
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
        Some(Self {
            client: reqwest::Client::new(),
            token,
            zone: cfg.zone.clone(),
            zone_id: Mutex::new(None),
            record_ids: Mutex::new(HashMap::new()),
        })
    }

    async fn zone_id(&self, fqdn: &str) -> Result<String, String> {
        if let Some(id) = self
            .zone_id
            .lock()
            .map_err(|_| "cloudflare zone lock poisoned".to_string())?
            .clone()
        {
            return Ok(id);
        }
        let zone_name = match &self.zone {
            Some(zone_name) => zone_name.clone(),
            None => zone::discover_zone(fqdn)
                .await
                .ok_or_else(|| format!("unable to discover the authoritative zone of {fqdn}"))?,
        };
        let resp = self
            .client
            .get(format!("{API}/zones"))
            .query(&[("name", zone_name.as_str())])
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("cloudflare zones request: {e}"))?
            .error_for_status()
            .map_err(|e| format!("cloudflare zones status: {e}"))?
            .json::<CfEnvelope<Vec<CfZone>>>()
            .await
            .map_err(|e| format!("cloudflare zones body: {e}"))?;
        if !resp.success {
            return Err(format!(
                "cloudflare zones refused: {}",
                error_messages(&resp.errors)
            ));
        }
        let id = resp
            .result
            .first()
            .map(|z| z.id.clone())
            .ok_or_else(|| format!("cloudflare has no zone named {zone_name}"))?;
        *self
            .zone_id
            .lock()
            .map_err(|_| "cloudflare zone lock poisoned".to_string())? = Some(id.clone());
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
            .map_err(|e| format!("cloudflare record create: {e}"))?
            .json::<CfEnvelope<CfRecord>>()
            .await
            .map_err(|e| format!("cloudflare record create body: {e}"))?;
        if !resp.success {
            return Err(format!(
                "cloudflare record create refused: {}",
                error_messages(&resp.errors)
            ));
        }
        self.record_ids
            .lock()
            .map_err(|_| "cloudflare record lock poisoned".to_string())?
            .insert((fqdn.to_string(), value.to_string()), resp.result.id);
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
                    .map_err(|e| format!("cloudflare record list: {e}"))?
                    .json::<CfEnvelope<Vec<CfRecord>>>()
                    .await
                    .map_err(|e| format!("cloudflare record list body: {e}"))?;
                match resp
                    .result
                    .into_iter()
                    .find(|record| record.content == value)
                {
                    Some(record) => record.id,
                    None => return Ok(()),
                }
            }
        };
        self.client
            .delete(format!("{API}/zones/{zone_id}/dns_records/{record_id}"))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("cloudflare record delete: {e}"))?
            .error_for_status()
            .map_err(|e| format!("cloudflare record delete status: {e}"))?;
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
        assert_eq!(zones.result[0].id, "zone-1");

        let record: CfEnvelope<CfRecord> = serde_json::from_str(
            r#"{"success":true,"result":{"id":"rec-1","content":"abc"}}"#,
        )
        .unwrap();
        assert_eq!(record.result.id, "rec-1");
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
