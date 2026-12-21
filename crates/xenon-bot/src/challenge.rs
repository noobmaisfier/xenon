use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const BOT_PASS_COOKIE_NAME: &str = "xenon_bot_pass";

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sign_token(secret: &str, payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Issue a short-lived signed PoW challenge token bound to IP + timestamp + random salt.
pub fn create_challenge_seed(secret: &str, ip: IpAddr) -> String {
    let ts = current_epoch_secs();
    let mut salt = [0u8; 8];
    rand::rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let payload = format!("{ip}|{ts}|{salt_hex}");
    let sig = sign_token(secret, &payload);
    format!("{ts}.{salt_hex}.{sig}")
}

/// Verify a submitted SHA-256 Proof-of-Work solution (`sha256(seed + ":" + nonce)` has `difficulty` leading zero bits).
pub fn verify_pow_solution(
    secret: &str,
    ip: IpAddr,
    seed: &str,
    nonce: &str,
    difficulty_bits: u8,
) -> bool {
    let parts: Vec<&str> = seed.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(ts) = parts[0].parse::<u64>() else {
        return false;
    };
    let now = current_epoch_secs();
    if now.saturating_sub(ts) > 300 {
        return false;
    }

    let payload = format!("{ip}|{}|{}", parts[0], parts[1]);
    let expected_sig = sign_token(secret, &payload);
    if !bool::from(expected_sig.as_bytes().ct_eq(parts[2].as_bytes())) {
        return false;
    }

    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    let digest = hasher.finalize();

    has_leading_zero_bits(&digest, difficulty_bits)
}

pub fn has_leading_zero_bits(hash: &[u8], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if hash.len() <= full_bytes && rem_bits > 0 {
        return false;
    }
    if hash[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem_bits > 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (hash[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

/// Issue a signed `xenon_bot_pass` cookie value valid for `ttl_secs`.
pub fn issue_pass_cookie(secret: &str, ip: IpAddr, ua: &str, ttl_secs: u64) -> String {
    let exp = current_epoch_secs().saturating_add(ttl_secs);
    let ua_hash = hex::encode(&Sha256::digest(ua.as_bytes())[..8]);
    let payload = format!("{ip}|{ua_hash}|{exp}");
    let sig = sign_token(secret, &payload);
    format!("{exp}.{ua_hash}.{sig}")
}

/// Validate `xenon_bot_pass` cookie from `Cookie` header.
pub fn validate_pass_cookie(secret: &str, ip: IpAddr, ua: &str, cookie_header: Option<&str>) -> bool {
    let Some(raw_cookies) = cookie_header else {
        return false;
    };
    for part in raw_cookies.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{BOT_PASS_COOKIE_NAME}=")) {
            let segments: Vec<&str> = val.split('.').collect();
            if segments.len() != 3 {
                continue;
            }
            let Ok(exp) = segments[0].parse::<u64>() else {
                continue;
            };
            if current_epoch_secs() > exp {
                return false;
            }
            let expected_ua_hash = hex::encode(&Sha256::digest(ua.as_bytes())[..8]);
            if expected_ua_hash != segments[1] {
                return false;
            }
            let payload = format!("{ip}|{expected_ua_hash}|{exp}");
            let expected_sig = sign_token(secret, &payload);
            return bool::from(expected_sig.as_bytes().ct_eq(segments[2].as_bytes()));
        }
    }
    false
}

/// Render a lightweight, zero-external-dependency HTML+JS SHA-256 Proof-of-Work challenge page.
pub fn render_challenge_html(seed: &str, difficulty_bits: u8, redirect_to: &str) -> String {
    let safe_path = if redirect_to.starts_with('/')
        && !redirect_to.starts_with("//")
        && !redirect_to.starts_with("/\\")
    {
        redirect_to
    } else {
        "/"
    };
    let safe_redirect = urlencoding::encode(safe_path);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Security Verification — Xenon</title>
  <style>
    body {{ margin:0; font-family: system-ui, -apple-system, sans-serif; background:#09090b; color:#fafafa; display:flex; align-items:center; justify-content:center; min-height:100vh; }}
    .card {{ background:#18181b; border:1px solid #27272a; border-radius:12px; padding:32px; max-width:420px; width:90%; text-align:center; box-shadow:0 20px 50px rgba(0,0,0,.5); }}
    .spinner {{ width:36px; height:36px; border:3px solid #27272a; border-top-color:#38bdf8; border-radius:50%; margin:0 auto 20px; animation:spin .8s linear infinite; }}
    @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
    h1 {{ font-size:1.15rem; margin:0 0 8px; }}
    p {{ color:#a1a1aa; font-size:.9rem; line-height:1.5; margin:0; }}
    .status {{ margin-top:16px; font-size:.8rem; color:#38bdf8; font-family:monospace; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="spinner"></div>
    <h1>Verifying your browser</h1>
    <p>Please wait a moment while Xenon completes an automated security check.</p>
    <div id="status" class="status">Solving cryptographic check...</div>
  </div>
  <script>
    (async function() {{
      const seed = "{seed}";
      const difficulty = {difficulty_bits};
      const redirectTo = decodeURIComponent("{safe_redirect}");
      const statusEl = document.getElementById("status");
      const enc = new TextEncoder();

      function ok(bytes) {{
        const full = Math.floor(difficulty / 8);
        const rem = difficulty % 8;
        for (let i = 0; i < full; i++) {{ if (bytes[i] !== 0) return false; }}
        if (rem > 0) {{
          const mask = (0xff << (8 - rem)) & 0xff;
          if ((bytes[full] & mask) !== 0) return false;
        }}
        return true;
      }}

      let nonce = 0;
      while (true) {{
        const buf = await crypto.subtle.digest("SHA-256", enc.encode(seed + ":" + nonce));
        if (ok(new Uint8Array(buf))) {{
          statusEl.textContent = "Verified. Redirecting...";
          const res = await fetch("/__xenon/bot-challenge", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ seed: seed, nonce: String(nonce), redirect_to: redirectTo }})
          }});
          if (res.ok) {{
            const next = (redirectTo && redirectTo.startsWith("/") && !redirectTo.startsWith("//") && !redirectTo.startsWith("/\\")) ? redirectTo : "/";
            window.location.replace(next);
            return;
          }}
        }}
        nonce++;
      }}
    }})();
  </script>
</body>
</html>"#
    )
}
