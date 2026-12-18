use arc_swap::ArcSwap;
use ipnet::IpNet;
use maxminddb::{geoip2, Reader};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::{info, warn};
use xenon_config::GeoIpConfig;

struct GeoIpCompiled {
    config: GeoIpConfig,
    reader: Option<Reader<Vec<u8>>>,
    custom_cidrs: Vec<(IpNet, String)>,
    allow_set: HashSet<String>,
    block_set: HashSet<String>,
}

/// GeoIP lookup and country allow/block policy engine supporting MaxMind `.mmdb` databases and custom CIDR mappings.
pub struct GeoIpEngine {
    inner: ArcSwap<GeoIpCompiled>,
}

impl GeoIpEngine {
    pub fn new(initial: GeoIpConfig) -> Arc<Self> {
        Arc::new(Self {
            inner: ArcSwap::from_pointee(Self::compile(&initial)),
        })
    }

    pub fn reconfigure(&self, cfg: GeoIpConfig) {
        self.inner.store(Arc::new(Self::compile(&cfg)));
    }

    fn compile(cfg: &GeoIpConfig) -> GeoIpCompiled {
        let mut reader = None;
        if cfg.enabled {
            if let Some(path) = &cfg.db_path {
                match std::fs::read(path) {
                    Ok(bytes) => match Reader::from_source(bytes) {
                        Ok(r) => {
                            info!(path = %path.display(), "Loaded MaxMind GeoIP2 database");
                            reader = Some(r);
                        }
                        Err(e) => {
                            warn!(error = %e, path = %path.display(), "Failed to parse MaxMind GeoIP2 database");
                        }
                    },
                    Err(e) => {
                        warn!(error = %e, path = %path.display(), "Failed to read GeoIP2 database file");
                    }
                }
            }
        }

        let mut custom_cidrs = Vec::new();
        for (country, cidrs) in &cfg.custom_cidrs {
            let code = country.trim().to_ascii_uppercase();
            for cidr_str in cidrs {
                if let Ok(net) = cidr_str.parse::<IpNet>() {
                    custom_cidrs.push((net, code.clone()));
                }
            }
        }

        let allow_set = cfg
            .allow_countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .collect();

        let block_set = cfg
            .block_countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .collect();

        GeoIpCompiled {
            config: cfg.clone(),
            reader,
            custom_cidrs,
            allow_set,
            block_set,
        }
    }

    /// Look up the ISO country code for `ip` and evaluate allow/block policies.
    /// Returns `(country_code, allowed)`.
    pub fn lookup_and_check(&self, ip: IpAddr) -> (Option<String>, bool) {
        let compiled = self.inner.load();
        if !compiled.config.enabled {
            return (None, true);
        }

        let mut country: Option<String> = None;
        for (net, code) in &compiled.custom_cidrs {
            if net.contains(&ip) {
                country = Some(code.clone());
                break;
            }
        }

        if country.is_none() {
            if let Some(reader) = &compiled.reader {
                if let Ok(Some(res)) = reader
                    .lookup(ip)
                    .and_then(|result| result.decode::<geoip2::Country>())
                {
                    if let Some(iso) = res.country.iso_code {
                        country = Some(iso.to_ascii_uppercase());
                    }
                }
            }
        }

        let allowed = match &country {
            Some(code) => {
                if compiled.block_set.contains(code) {
                    false
                } else if !compiled.allow_set.is_empty() {
                    compiled.allow_set.contains(code)
                } else {
                    true
                }
            }
            None => compiled.allow_set.is_empty(),
        };

        (country, allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn geoip_custom_cidrs_allow_and_block() {
        let mut custom = BTreeMap::new();
        custom.insert("fr".to_string(), vec!["10.10.0.0/16".to_string()]);
        custom.insert("kp".to_string(), vec!["10.20.0.0/16".to_string()]);

        let engine = GeoIpEngine::new(GeoIpConfig {
            enabled: true,
            db_path: None,
            header_name: "X-Geo-Country".to_string(),
            allow_countries: vec![],
            block_countries: vec!["KP".to_string()],
            custom_cidrs: custom.clone(),
        });

        assert_eq!(
            engine.lookup_and_check("10.10.1.5".parse().unwrap()),
            (Some("FR".to_string()), true)
        );
        assert_eq!(
            engine.lookup_and_check("10.20.1.5".parse().unwrap()),
            (Some("KP".to_string()), false)
        );
        assert_eq!(
            engine.lookup_and_check("192.0.2.1".parse().unwrap()),
            (None, true)
        );

        engine.reconfigure(GeoIpConfig {
            enabled: true,
            db_path: None,
            header_name: "X-Geo-Country".to_string(),
            allow_countries: vec!["FR".to_string()],
            block_countries: vec![],
            custom_cidrs: custom,
        });
        assert_eq!(
            engine.lookup_and_check("10.10.1.5".parse().unwrap()),
            (Some("FR".to_string()), true)
        );
        assert_eq!(
            engine.lookup_and_check("10.20.1.5".parse().unwrap()),
            (Some("KP".to_string()), false)
        );
        assert_eq!(
            engine.lookup_and_check("192.0.2.1".parse().unwrap()),
            (None, false)
        );
    }
}
