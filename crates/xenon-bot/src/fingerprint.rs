use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct TlsFingerprintInfo {
    pub tls_version: String,
    pub cipher: String,
    pub alpn: String,
}

#[derive(Debug, Clone)]
pub struct BotRequestMeta<'a> {
    pub client_ip: std::net::IpAddr,
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub accept: Option<&'a str>,
    pub accept_language: Option<&'a str>,
    pub accept_encoding: Option<&'a str>,
    pub sec_fetch_mode: Option<&'a str>,
    pub sec_ch_ua: Option<&'a str>,
    pub cookie_header: Option<&'a str>,
    pub header_count: usize,
    pub tls_info: Option<&'a TlsFingerprintInfo>,
}

/// Compute a compact JA4-like fingerprint string combining TLS and HTTP header characteristics.
pub fn compute_fingerprint(meta: &BotRequestMeta<'_>) -> String {
    let mut h = Sha256::new();
    if let Some(tls) = meta.tls_info {
        h.update(tls.tls_version.as_bytes());
        h.update(b"|");
        h.update(tls.cipher.as_bytes());
        h.update(b"|");
        h.update(tls.alpn.as_bytes());
    } else {
        h.update(b"plain-http");
    }
    h.update(b"|");
    h.update(meta.user_agent.as_bytes());
    let digest = h.finalize();
    let short = hex::encode(&digest[..6]);
    let prefix = if let Some(tls) = meta.tls_info {
        format!("{}_{}", tls.tls_version, tls.alpn)
    } else {
        "http".to_string()
    };
    format!("{prefix}_{short}")
}

/// Evaluate Layer-1 TLS & HTTP header consistency signals.
/// Returns `(score_contribution, signal_descriptions)`.
pub fn analyze_fingerprint_and_headers(meta: &BotRequestMeta<'_>) -> (u8, Vec<String>) {
    let mut score: u16 = 0;
    let mut signals = Vec::new();
    let ua_lower = meta.user_agent.to_ascii_lowercase();

    if ua_lower.is_empty() {
        score += 35;
        signals.push("empty_user_agent".to_string());
    }

    // Known exploit scanners & aggressive scrapers
    const MALICIOUS_SCANNERS: &[&str] = &[
        "sqlmap",
        "nikto",
        "masscan",
        "zgrab",
        "nmap",
        "nuclei",
        "gobuster",
        "dirbuster",
        "wfuzz",
        "acunetix",
        "nessus",
    ];
    if MALICIOUS_SCANNERS.iter().any(|s| ua_lower.contains(s)) {
        score += 90;
        signals.push("known_scanner_ua".to_string());
    }

    // Scripted HTTP clients (moderate signal - only blocks/challenges if combined with behavior or high threshold)
    const SCRIPT_CLIENTS: &[&str] = &[
        "python-requests",
        "python-urllib",
        "aiohttp",
        "scrapy",
        "go-http-client",
        "libwww-perl",
        "java/",
        "okhttp",
        "headlesschrome",
        "phantomjs",
        "playwright",
        "puppeteer",
        "selenium",
    ];
    if SCRIPT_CLIENTS.iter().any(|s| ua_lower.contains(s)) {
        score += 40;
        signals.push("automation_client_ua".to_string());
    }

    // Browser impersonation check: claims to be modern Chrome/Firefox/Edge on HTTPS without browser headers
    let claims_modern_browser = (ua_lower.contains("chrome/") && !ua_lower.contains("headless"))
        || ua_lower.contains("firefox/")
        || ua_lower.contains("edg/");

    if claims_modern_browser {
        if meta.accept_language.is_none() {
            score += 20;
            signals.push("browser_ua_missing_accept_language".to_string());
        }
        if meta.accept.is_none() {
            score += 15;
            signals.push("browser_ua_missing_accept".to_string());
        }
        if meta.tls_info.is_some()
            && ua_lower.contains("chrome/")
            && meta.sec_fetch_mode.is_none()
            && meta.sec_ch_ua.is_none()
        {
            score += 25;
            signals.push("chrome_https_missing_sec_headers".to_string());
        }
    }

    if meta.header_count <= 2 && !ua_lower.is_empty() {
        score += 15;
        signals.push("minimal_http_headers".to_string());
    }

    (score.min(100) as u8, signals)
}
