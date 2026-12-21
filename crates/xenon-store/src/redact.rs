use sha2::{Digest, Sha256};

/// Sentinel replacing literal secret values inside stored YAML config snapshots.
pub const REDACTED_SENTINEL: &str = "<redacted>";

const SECRET_KEYS: &[&str] = &[
    "password_hash",
    "password",
    "jwt_secret",
    "hmac_secret",
    "api_token",
    "client_secret",
    "secret",
];

const SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
    "api-key",
];

/// Compute a lowercase hexadecimal SHA-256 digest of `input`.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Truncate a string to at most `max_chars` Unicode scalar values.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Strip an unquoted trailing YAML `# comment` from a scalar value portion.
fn strip_inline_comment(val: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_ws = true;
    let mut escaped = false;
    for (i, c) in val.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            prev_ws = false;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            prev_ws = false;
            continue;
        }
        match c {
            '"' => {
                in_double = true;
                prev_ws = false;
            }
            '\'' => {
                in_single = true;
                prev_ws = false;
            }
            '#' if prev_ws => return val[..i].trim(),
            ch if ch.is_whitespace() => prev_ws = true,
            _ => prev_ws = false,
        }
    }
    val.trim()
}

/// Redact literal secret values in raw YAML while preserving comments, structure,
/// and `${ENV_VAR}` placeholders so config diffs remain readable and safe.
///
/// Covers:
/// - Scalar secret keys (`password_hash`, `jwt_secret`, `hmac_secret`, `api_token`, etc.)
/// - Plaintext route `api_keys` lists (both block `- "sk-..."` and flow `["sk-..."]`),
///   without touching `admin.api_keys` mapping objects (`name` / `key_hash` / `scopes`)
/// - Sensitive HTTP header entries under `headers:` (block and flow `{ ... }`)
/// - Credentials embedded in `redis_url`
pub fn redact_yaml_secrets(raw_yaml: &str) -> String {
    let mut out = String::with_capacity(raw_yaml.len());
    let mut in_api_keys_indent: Option<usize> = None;
    let mut in_headers_indent: Option<usize> = None;

    for chunk in raw_yaml.split_inclusive('\n') {
        let (line, ending) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        let (line, cr) = match line.strip_suffix('\r') {
            Some(l) => (l, "\r"),
            None => (line, ""),
        };
        let redacted = redact_yaml_line(line, &mut in_api_keys_indent, &mut in_headers_indent);
        out.push_str(&redacted);
        out.push_str(cr);
        out.push_str(ending);
    }
    out
}

fn is_empty_or_placeholder(val: &str) -> bool {
    val.is_empty()
        || val == "null"
        || val == "~"
        || val == "\"\""
        || val == "''"
        || val.contains("${")
        || val == REDACTED_SENTINEL
        || val == format!("\"{REDACTED_SENTINEL}\"")
}

fn redact_headers_flow_map(inner: &str) -> String {
    if inner.trim().is_empty() {
        return "{}".to_string();
    }
    let parts: Vec<String> = inner
        .split(',')
        .map(|entry| {
            let trimmed = entry.trim();
            let Some((raw_hdr, raw_val)) = trimmed.split_once(':') else {
                return trimmed.to_string();
            };
            let hdr_name = raw_hdr
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            let val = raw_val.trim();
            if SECRET_HEADER_NAMES.contains(&hdr_name.as_str()) && !is_empty_or_placeholder(val) {
                format!("{}: \"{REDACTED_SENTINEL}\"", raw_hdr.trim())
            } else {
                trimmed.to_string()
            }
        })
        .collect();
    format!("{{{}}}", parts.join(", "))
}

fn redact_yaml_line(
    line: &str,
    in_api_keys_indent: &mut Option<usize>,
    in_headers_indent: &mut Option<usize>,
) -> String {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return line.to_string();
    }
    let indent_len = line.len() - trimmed.len();
    let indent = &line[..indent_len];

    // Exit block contexts when indentation returns to or above the parent key.
    if let Some(parent_indent) = *in_api_keys_indent {
        let is_list_item = trimmed.starts_with("- ");
        if indent_len < parent_indent || (indent_len == parent_indent && !is_list_item) {
            *in_api_keys_indent = None;
        }
    }
    if let Some(parent_indent) = *in_headers_indent {
        if indent_len <= parent_indent {
            *in_headers_indent = None;
        }
    }

    // Handle plaintext string items inside `api_keys:` block sequences.
    // Mapping objects (like `admin.api_keys` entries with `- name: ...`) contain `: ` and are kept.
    if in_api_keys_indent.is_some() {
        if let Some(item) = trimmed.strip_prefix("- ") {
            let val = strip_inline_comment(item.trim());
            if !val.contains(": ") && !is_empty_or_placeholder(val) {
                return format!("{indent}- \"{REDACTED_SENTINEL}\"");
            }
        }
    }

    // Handle sensitive header entries inside `headers:` mappings.
    if in_headers_indent.is_some() {
        if let Some((raw_hdr, raw_val)) = trimmed.split_once(':') {
            let hdr_name = raw_hdr
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            let val = strip_inline_comment(raw_val.trim());
            if SECRET_HEADER_NAMES.contains(&hdr_name.as_str()) && !is_empty_or_placeholder(val) {
                return format!("{indent}{raw_hdr}: \"{REDACTED_SENTINEL}\"");
            }
        }
    }

    // Support list entries like `- api_token: "abc"`.
    let (prefix, body) = match trimmed.strip_prefix("- ") {
        Some(rest) => ("- ", rest),
        None => ("", trimmed),
    };

    let Some((raw_key, raw_val)) = body.split_once(':') else {
        return line.to_string();
    };
    let key = raw_key.trim().trim_matches('"').trim_matches('\'');
    let val = strip_inline_comment(raw_val.trim());

    if key == "api_keys" {
        if val.is_empty() {
            *in_api_keys_indent = Some(indent_len);
            return line.to_string();
        }
        if val.starts_with('[') && val.ends_with(']') {
            let inner = &val[1..val.len() - 1];
            if inner.trim().is_empty() {
                return line.to_string();
            }
            let items: Vec<String> = inner
                .split(',')
                .map(|part| {
                    let item = part.trim();
                    if item.is_empty() || is_empty_or_placeholder(item) {
                        item.to_string()
                    } else {
                        format!("\"{REDACTED_SENTINEL}\"")
                    }
                })
                .collect();
            return format!("{indent}{prefix}{raw_key}: [{}]", items.join(", "));
        }
        return line.to_string();
    }

    if key == "headers" {
        if val.is_empty() {
            *in_headers_indent = Some(indent_len);
            return line.to_string();
        }
        if val.starts_with('{') && val.ends_with('}') {
            let inner = &val[1..val.len() - 1];
            return format!("{indent}{prefix}{raw_key}: {}", redact_headers_flow_map(inner));
        }
        return line.to_string();
    }

    let is_secret_key = SECRET_KEYS.contains(&key);
    let is_redis_url = key == "redis_url";
    if !is_secret_key && !is_redis_url {
        return line.to_string();
    }

    if is_empty_or_placeholder(val) {
        return line.to_string();
    }

    if is_redis_url {
        let unquoted = val.trim_matches('"').trim_matches('\'');
        if let Some(redacted_url) = redact_url_credentials(unquoted) {
            let quote = if val.starts_with('"') {
                "\""
            } else if val.starts_with('\'') {
                "'"
            } else {
                ""
            };
            return format!("{indent}{prefix}{raw_key}: {quote}{redacted_url}{quote}");
        }
        return line.to_string();
    }

    format!("{indent}{prefix}{raw_key}: \"{REDACTED_SENTINEL}\"")
}

fn redact_url_credentials(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let at_pos = rest.rfind('@')?;
    let host_part = &rest[at_pos + 1..];
    Some(format!("{scheme}://{REDACTED_SENTINEL}@{host_part}"))
}

/// Returns true if the YAML snapshot contains a redacted secret sentinel.
pub fn contains_redacted_secret(yaml: &str) -> bool {
    yaml.contains(REDACTED_SENTINEL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_literal_secrets_and_preserves_placeholders_and_comments() {
        let yaml = r#"
# Top comment
admin:
  username: admin
  password_hash: "$argon2id$v=19$m=19456,t=2,p=1$salt$digest"
  jwt_secret: my-super-secret
  api_keys:
    - name: ci-bot
      key_hash: abcdef123456
      scopes: ["read"]
routes:
  - id: api
    auth:
      api_keys: # route keys comment
        - "sk-live-secret-1"
        - "${API_KEY_2}"
  - id: api2
    auth:
      api_keys: ["sk-inline-secret", "${INLINE_VAR}"]
tls:
  acme:
    dns_provider:
      api_token: "${CF_API_TOKEN}"
bot_detection:
  hmac_secret: "literal-hmac"
cache:
  redis_url: "redis://user:pass123@redis.internal:6379/0"
telemetry:
  otel:
    headers: # otel auth headers
      Authorization: "Bearer super-secret-token"
      X-API-Key: "${OTEL_KEY}"
      Content-Type: "application/json"
  flow:
    headers: { Authorization: "Bearer flow-secret", X-Trace: "1" }
"#;
        let out = redact_yaml_secrets(yaml);
        assert!(out.contains("# Top comment"));
        assert!(out.contains("username: admin"));
        assert!(out.contains("password_hash: \"<redacted>\""));
        assert!(out.contains("jwt_secret: \"<redacted>\""));
        assert!(out.contains("- name: ci-bot"));
        assert!(out.contains("key_hash: abcdef123456"));
        assert!(!out.contains("sk-live-secret-1"));
        assert!(out.contains("\"${API_KEY_2}\""));
        assert!(!out.contains("sk-inline-secret"));
        assert!(out.contains("api_keys: [\"<redacted>\", \"${INLINE_VAR}\"]"));
        assert!(out.contains("api_token: \"${CF_API_TOKEN}\""));
        assert!(out.contains("hmac_secret: \"<redacted>\""));
        assert!(out.contains("redis_url: \"redis://<redacted>@redis.internal:6379/0\""));
        assert!(!out.contains("my-super-secret"));
        assert!(!out.contains("literal-hmac"));
        assert!(!out.contains("pass123"));
        assert!(!out.contains("super-secret-token"));
        assert!(!out.contains("flow-secret"));
        assert!(out.contains("Authorization: \"<redacted>\""));
        assert!(out.contains("X-API-Key: \"${OTEL_KEY}\""));
        assert!(out.contains("Content-Type: \"application/json\""));
        assert!(out.contains("{Authorization: \"<redacted>\", X-Trace: \"1\"}"));
        assert!(contains_redacted_secret(&out));
    }

    #[test]
    fn truncates_unicode_safely() {
        assert_eq!(truncate_chars("héllo 🌍 world", 7), "héllo 🌍");
        assert_eq!(truncate_chars("short", 10), "short");
    }
}
