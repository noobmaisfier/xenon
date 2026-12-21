use ipnet::IpNet;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use xenon_config::{IpAccessEval, RouteConfig, ServerConfig};

/// Pre-parsed CIDR list used on the request hot path (zero per-request parsing).
#[derive(Debug, Clone, Default)]
pub struct CompiledCidrList {
    entries: Vec<(String, IpNet)>,
    /// True when the raw config list was non-empty (fail-closed even if entries failed parsing).
    configured: bool,
}

impl CompiledCidrList {
    pub fn compile(raw: &[String]) -> Self {
        let entries = raw
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok().map(|net| (s.clone(), net)))
            .collect();
        Self {
            entries,
            configured: !raw.is_empty(),
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.configured
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.entries.iter().any(|(_, net)| net.contains(&ip))
    }

    pub fn match_raw(&self, ip: IpAddr) -> Option<&str> {
        self.entries
            .iter()
            .find(|(_, net)| net.contains(&ip))
            .map(|(raw, _)| raw.as_str())
    }

    pub fn evaluate(ip: IpAddr, allow: &Self, deny: &Self) -> IpAccessEval {
        if let Some(matched) = deny.match_raw(ip) {
            return IpAccessEval {
                allowed: false,
                reason: "deny_match".to_string(),
                matched_cidr: Some(matched.to_string()),
            };
        }
        if !allow.is_empty() {
            if let Some(matched) = allow.match_raw(ip) {
                return IpAccessEval {
                    allowed: true,
                    reason: "allow_match".to_string(),
                    matched_cidr: Some(matched.to_string()),
                };
            }
            return IpAccessEval {
                allowed: false,
                reason: "not_in_allowlist".to_string(),
                matched_cidr: None,
            };
        }
        IpAccessEval {
            allowed: true,
            reason: "default_allow".to_string(),
            matched_cidr: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pub config: Arc<RouteConfig>,
    pub hosts_lower: Vec<String>,
    pub path_regex: Option<Regex>,
    pub ip_allow: CompiledCidrList,
    pub ip_deny: CompiledCidrList,
}

/// Fast route matcher supporting host exact/wildcard, exact path, `matchit` radix tree,
/// regex, and pre-parsed network ACL / trusted proxy CIDR lists.
pub struct Router {
    routes: Vec<CompiledRoute>,
    radix: matchit::Router<usize>,
    trusted_proxies: CompiledCidrList,
    global_ip_allow: CompiledCidrList,
    global_ip_deny: CompiledCidrList,
}

impl Router {
    pub fn compile(routes: &[RouteConfig]) -> Self {
        Self::compile_with_network(routes, &ServerConfig::default())
    }

    pub fn compile_with_network(routes: &[RouteConfig], server: &ServerConfig) -> Self {
        let mut compiled = Vec::with_capacity(routes.len());
        let mut radix = matchit::Router::new();
        let mut seen_radix_paths: HashMap<String, usize> = HashMap::new();

        for (idx, r) in routes.iter().enumerate() {
            let hosts_lower = r.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
            let path_regex = r.path_regex.as_ref().and_then(|re| Regex::new(re).ok());
            let ip_allow = CompiledCidrList::compile(&r.ip_allow);
            let ip_deny = CompiledCidrList::compile(&r.ip_deny);
            compiled.push(CompiledRoute {
                config: Arc::new(r.clone()),
                hosts_lower,
                path_regex,
                ip_allow,
                ip_deny,
            });

            if let Some(exact) = &r.path_exact {
                if !seen_radix_paths.contains_key(exact) && r.hosts.is_empty() && r.methods.is_empty() {
                    let _ = radix.insert(exact.clone(), idx);
                    seen_radix_paths.insert(exact.clone(), idx);
                }
            }
        }

        Self {
            routes: compiled,
            radix,
            trusted_proxies: CompiledCidrList::compile(&server.trusted_proxies),
            global_ip_allow: CompiledCidrList::compile(&server.ip_allow),
            global_ip_deny: CompiledCidrList::compile(&server.ip_deny),
        }
    }

    pub fn routes(&self) -> &[CompiledRoute] {
        &self.routes
    }

    pub fn trusted_proxies(&self) -> &CompiledCidrList {
        &self.trusted_proxies
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.contains(ip)
    }

    pub fn evaluate_global_acl(&self, ip: IpAddr) -> IpAccessEval {
        CompiledCidrList::evaluate(ip, &self.global_ip_allow, &self.global_ip_deny)
    }

    pub fn evaluate_route_acl(&self, route_id: &str, ip: IpAddr) -> Option<IpAccessEval> {
        self.routes
            .iter()
            .find(|r| r.config.id == route_id)
            .map(|r| CompiledCidrList::evaluate(ip, &r.ip_allow, &r.ip_deny))
    }

    pub fn match_request<'a>(&'a self, host: &str, method: &str, path: &str) -> Option<&'a CompiledRoute> {
        let norm_path = normalize_path(path);
        self.match_request_normalized(host, method, &norm_path)
    }

    /// Match a request when `norm_path` was already normalized via `normalize_path`.
    pub fn match_request_normalized<'a>(
        &'a self,
        host: &str,
        method: &str,
        norm_path: &str,
    ) -> Option<&'a CompiledRoute> {
        let clean_host = strip_host_port(host);

        // Fast radix path check when exact route has no host/method constraints,
        // still honoring earlier higher-priority routes that might match.
        if let Ok(m) = self.radix.at(norm_path) {
            let idx = *m.value;
            for r in &self.routes[..idx] {
                if route_matches(r, &clean_host, method, norm_path) {
                    return Some(r);
                }
            }
            let candidate = &self.routes[idx];
            if route_matches(candidate, &clean_host, method, norm_path) {
                return Some(candidate);
            }
        }

        // Ordered evaluation for host/prefix/regex/method matching
        for r in &self.routes {
            if route_matches(r, &clean_host, method, norm_path) {
                return Some(r);
            }
        }
        None
    }
}

/// Strip an optional `:port` from an HTTP `Host` header while preserving IPv6 literals.
pub fn strip_host_port(host: &str) -> String {
    let trimmed = host.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((addr, _rest)) = after_open.split_once(']') {
            return addr.to_ascii_lowercase();
        }
        return after_open.to_ascii_lowercase();
    }
    // Plain IPv6 literal without brackets has more than one colon
    if trimmed.bytes().filter(|&b| b == b':').count() > 1 {
        return trimmed.to_ascii_lowercase();
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Normalize a request path for routing and security checks:
/// decodes percent-encoded unreserved/dot/slash bytes (e.g. `/%61dmin`, `/%2e%2e/`),
/// collapses repeated slashes, and resolves `.` / `..` segments without escaping `/`.
pub fn normalize_path(path: &str) -> String {
    let raw = path.split('?').next().unwrap_or(path);
    let mut decoded = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let ch = (hi * 16 + lo) as u8;
                // Decode safe ASCII path characters (alnum, -._~/) so encoded traversal
                // or encoded route characters cannot bypass route/ACL matching.
                if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'.' | b'_' | b'~' | b'/') {
                    decoded.push(ch);
                    i += 3;
                    continue;
                }
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }

    let decoded_str = String::from_utf8_lossy(&decoded);
    let had_trailing_slash = decoded_str.ends_with('/') && decoded_str.len() > 1;
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded_str.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }

    if segments.is_empty() {
        return "/".to_string();
    }
    let mut out = String::with_capacity(decoded_str.len() + 1);
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    if had_trailing_slash {
        out.push('/');
    }
    out
}

fn route_matches(route: &CompiledRoute, host: &str, method: &str, path: &str) -> bool {
    let cfg = &route.config;
    if !route.hosts_lower.is_empty() {
        let host_ok = route.hosts_lower.iter().any(|p| {
            if p == "*" || p == host {
                true
            } else if let Some(suffix) = p.strip_prefix("*.") {
                host.len() > suffix.len() + 1
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            } else {
                false
            }
        });
        if !host_ok {
            return false;
        }
    }

    if !cfg.methods.is_empty() && !cfg.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
        return false;
    }

    if let Some(exact) = &cfg.path_exact {
        if path != exact {
            return false;
        }
    }
    if let Some(prefix) = &cfg.path_prefix {
        if !path.starts_with(prefix.as_str()) {
            return false;
        }
    }
    if let Some(re) = &route.path_regex {
        if !re.is_match(path) {
            return false;
        }
    }

    true
}

/// Apply optional `strip_prefix` and `rewrite` rules to compute the upstream URI.
pub fn rewrite_uri(route: &RouteConfig, uri: &str) -> String {
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };

    let mut new_path = path.to_string();
    if let Some(strip) = &route.strip_prefix {
        if let Some(rest) = new_path.strip_prefix(strip.as_str()) {
            new_path = if rest.is_empty() {
                "/".to_string()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
        }
    }
    if let Some(rewrite) = &route.rewrite {
        new_path = rewrite.clone();
    }

    match query {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str, hosts: &[&str], exact: Option<&str>, prefix: Option<&str>) -> RouteConfig {
        RouteConfig {
            id: id.to_string(),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            path_exact: exact.map(|s| s.to_string()),
            path_prefix: prefix.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn wildcard_host_requires_dot_boundary_and_strips_ipv6_port() {
        let router = Router::compile(&[route("wild", &["*.example.com"], None, Some("/"))]);
        assert!(router.match_request("api.example.com:8443", "GET", "/").is_some());
        assert!(router.match_request("a.b.example.com", "GET", "/").is_some());
        assert!(router.match_request("notexample.com", "GET", "/").is_none());
        assert!(router.match_request("example.com", "GET", "/").is_none());

        assert_eq!(strip_host_port("[::1]:8080"), "::1");
        assert_eq!(strip_host_port("2001:db8::1"), "2001:db8::1");
        assert_eq!(strip_host_port("Example.COM:443"), "example.com");
    }

    #[test]
    fn normalize_path_and_router_priority() {
        assert_eq!(normalize_path("/public/../admin/secret"), "/admin/secret");
        assert_eq!(normalize_path("/%61dmin/%2e%2e/secret"), "/secret");
        assert_eq!(normalize_path("/a//b/./c/"), "/a/b/c/");

        let router = Router::compile(&[
            route("admin_restricted", &["admin.example.com"], None, Some("/health")),
            route("catch_all_exact", &[], Some("/health"), None),
        ]);
        let hit = router
            .match_request("admin.example.com", "GET", "/public/../health")
            .unwrap();
        assert_eq!(hit.config.id, "admin_restricted");
        let fallback = router
            .match_request("other.example.com", "GET", "/health")
            .unwrap();
        assert_eq!(fallback.config.id, "catch_all_exact");
    }

    #[test]
    fn preparsed_cidr_lists_evaluate_trusted_proxies_and_acls() {
        let mut r = route("api", &[], None, Some("/api"));
        r.ip_allow = vec!["10.0.0.0/8".to_string()];
        r.ip_deny = vec!["10.1.2.3/32".to_string()];

        let mut server = ServerConfig::default();
        server.trusted_proxies = vec!["127.0.0.1/32".to_string(), "192.168.0.0/16".to_string()];
        server.ip_deny = vec!["203.0.113.0/24".to_string()];

        let router = Router::compile_with_network(&[r], &server);
        assert!(router.is_trusted_proxy("127.0.0.1".parse().unwrap()));
        assert!(router.is_trusted_proxy("192.168.1.50".parse().unwrap()));
        assert!(!router.is_trusted_proxy("198.51.100.1".parse().unwrap()));

        let g_deny = router.evaluate_global_acl("203.0.113.7".parse().unwrap());
        assert!(!g_deny.allowed);
        assert_eq!(g_deny.reason, "deny_match");
        assert!(router.evaluate_global_acl("198.51.100.7".parse().unwrap()).allowed);

        assert!(router.evaluate_route_acl("api", "10.0.0.5".parse().unwrap()).unwrap().allowed);
        assert!(!router.evaluate_route_acl("api", "10.1.2.3".parse().unwrap()).unwrap().allowed);
        assert!(!router.evaluate_route_acl("api", "198.51.100.5".parse().unwrap()).unwrap().allowed);

        // Unparseable allowlist must fail closed rather than allowing everyone
        let bad_allow = CompiledCidrList::compile(&["not-a-cidr".to_string()]);
        let bad_eval = CompiledCidrList::evaluate(
            "198.51.100.5".parse().unwrap(),
            &bad_allow,
            &CompiledCidrList::default(),
        );
        assert!(!bad_eval.allowed);
        assert_eq!(bad_eval.reason, "not_in_allowlist");
    }
}
