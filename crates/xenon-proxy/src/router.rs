use regex::Regex;
use std::collections::HashMap;
use xenon_config::RouteConfig;

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pub config: RouteConfig,
    pub path_regex: Option<Regex>,
}

/// Fast route matcher supporting host exact/wildcard, exact path, `matchit` radix tree, and regex.
pub struct Router {
    routes: Vec<CompiledRoute>,
    radix: matchit::Router<usize>,
}

impl Router {
    pub fn compile(routes: &[RouteConfig]) -> Self {
        let mut compiled = Vec::with_capacity(routes.len());
        let mut radix = matchit::Router::new();
        let mut seen_radix_paths: HashMap<String, usize> = HashMap::new();

        for (idx, r) in routes.iter().enumerate() {
            let path_regex = r.path_regex.as_ref().and_then(|re| Regex::new(re).ok());
            compiled.push(CompiledRoute {
                config: r.clone(),
                path_regex,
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
        }
    }

    pub fn routes(&self) -> &[CompiledRoute] {
        &self.routes
    }

    pub fn match_request<'a>(&'a self, host: &str, method: &str, path: &str) -> Option<&'a CompiledRoute> {
        let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();

        // Fast radix path check when exact route has no host/method constraints
        if let Ok(m) = self.radix.at(path) {
            let candidate = &self.routes[*m.value];
            if route_matches(candidate, &clean_host, method, path) {
                return Some(candidate);
            }
        }

        // Ordered evaluation for host/prefix/regex/method matching
        for r in &self.routes {
            if route_matches(r, &clean_host, method, path) {
                return Some(r);
            }
        }
        None
    }
}

fn route_matches(route: &CompiledRoute, host: &str, method: &str, path: &str) -> bool {
    let cfg = &route.config;
    if !cfg.hosts.is_empty() {
        let host_ok = cfg.hosts.iter().any(|pattern| {
            let p = pattern.to_ascii_lowercase();
            if p == "*" || p == host {
                true
            } else if let Some(suffix) = p.strip_prefix("*.") {
                host.ends_with(suffix) && host.len() > suffix.len()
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
