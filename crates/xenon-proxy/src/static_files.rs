use pingora_core::modules::http::compression::ResponseCompression;
use pingora_error::{Error, Result};
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Maximum number of bytes read from disk at once when streaming a file.
const STREAM_CHUNK: u64 = 64 * 1024;
const ROOT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

fn canonical_root_cache(
) -> &'static dashmap::DashMap<PathBuf, (PathBuf, std::time::Instant)> {
    static CACHE: std::sync::OnceLock<dashmap::DashMap<PathBuf, (PathBuf, std::time::Instant)>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(dashmap::DashMap::new)
}

async fn canonicalize_root_cached(root: &Path) -> std::io::Result<PathBuf> {
    let cache = canonical_root_cache();
    let now = std::time::Instant::now();
    if let Some(entry) = cache.get(root) {
        if now.duration_since(entry.1) < ROOT_CACHE_TTL {
            return Ok(entry.0.clone());
        }
    }
    let real = tokio::fs::canonicalize(root).await?;
    if cache.len() >= 1024 {
        cache.retain(|_, (_, ts)| now.duration_since(*ts) < ROOT_CACHE_TTL);
    }
    cache.insert(root.to_path_buf(), (real.clone(), now));
    Ok(real)
}

/// Maps a file extension to a Content-Type, defaulting to `application/octet-stream`.
pub fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Decodes `%XX` escapes; invalid escapes are kept verbatim.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resolves a request path under `root`, refusing any traversal outside it.
pub fn resolve(root: &Path, uri_path: &str) -> Option<PathBuf> {
    let decoded = percent_decode(uri_path.split('?').next().unwrap_or(uri_path));
    let mut out = root.to_path_buf();
    for component in Path::new(decoded.trim_start_matches('/')).components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            // ParentDir, RootDir and Windows prefixes all escape the root.
            _ => return None,
        }
    }
    Some(out)
}

/// Request aspects the static handler needs (owned by the caller to avoid
/// borrowing the session it is about to write to).
pub struct StaticRequest<'a> {
    pub method: &'a str,
    pub if_none_match: Option<&'a str>,
    pub range: Option<&'a str>,
    pub etag_enabled: bool,
    /// File (relative to the root) served when the requested path is missing.
    pub spa_fallback: Option<&'a str>,
}

/// Resolves a relative filesystem path under `root` without URL decoding or
/// query stripping (used for config values such as `spa_fallback`).
fn resolve_relative(root: &Path, rel_path: &str) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    let mut has_normal = false;
    for component in Path::new(rel_path).components() {
        match component {
            Component::Normal(part) => {
                out.push(part);
                has_normal = true;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    has_normal.then_some(out)
}

/// Resolves the requested file (or a directory's `index.html`), falling back to
/// `spa_fallback` when nothing exists at the requested path.
async fn resolve_file(
    root: &Path,
    requested: PathBuf,
    spa_fallback: Option<&str>,
) -> Option<(PathBuf, std::fs::Metadata)> {
    if let Ok(meta) = tokio::fs::metadata(&requested).await {
        if meta.is_dir() {
            let index = requested.join("index.html");
            if let Ok(meta) = tokio::fs::metadata(&index).await {
                if meta.is_file() {
                    return Some((index, meta));
                }
            }
        } else if meta.is_file() {
            return Some((requested, meta));
        }
    }
    let candidate = resolve_relative(root, spa_fallback?)?;
    let meta = tokio::fs::metadata(&candidate).await.ok()?;
    meta.is_file().then_some((candidate, meta))
}

/// Outcome of parsing a single `bytes=` `Range` header.
#[derive(Debug, PartialEq, Eq)]
enum RangeSpec {
    /// Satisfiable single inclusive byte range `(start, end)`.
    Satisfiable(u64, u64),
    /// Syntactically valid single `bytes=` range that cannot be satisfied for `len`.
    Unsatisfiable,
    /// Not a single `bytes=` range (ignored per RFC 9110 §14.2).
    Ignore,
}

/// Parses a single `bytes=` range (case-insensitive unit) into an inclusive `(start, end)` pair.
fn parse_range(header: &str, len: u64) -> RangeSpec {
    let Some(spec) = header
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bytes="))
        .map(|_| &header[6..])
    else {
        return RangeSpec::Ignore;
    };
    if spec.contains(',') {
        return RangeSpec::Ignore;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeSpec::Ignore;
    };
    if start_s.trim().is_empty() {
        let Ok(suffix) = end_s.trim().parse::<u64>() else {
            return RangeSpec::Ignore;
        };
        if suffix == 0 || len == 0 {
            return RangeSpec::Unsatisfiable;
        }
        return RangeSpec::Satisfiable(len.saturating_sub(suffix), len - 1);
    }
    let Ok(start) = start_s.trim().parse::<u64>() else {
        return RangeSpec::Ignore;
    };
    let end_opt = if end_s.trim().is_empty() {
        None
    } else {
        let Ok(end) = end_s.trim().parse::<u64>() else {
            return RangeSpec::Ignore;
        };
        if end < start {
            return RangeSpec::Ignore;
        }
        Some(end)
    };
    if start >= len {
        return RangeSpec::Unsatisfiable;
    }
    let end = end_opt.map_or(len - 1, |e| e.min(len - 1));
    RangeSpec::Satisfiable(start, end)
}

/// Writes a file (or `index.html` for directories) as the downstream response,
/// with `ETag`/`If-None-Match` (304), single-range support (206 / 416) and chunked
/// streaming (memory stays bounded whatever the file size).
/// Returns the status actually sent, or the error status for the caller to
/// render (so custom error pages apply to static routes too).
pub async fn serve(
    session: &mut Session,
    root: &Path,
    uri_path: &str,
    req: &StaticRequest<'_>,
    extra_headers: &[(&str, &str)],
) -> Result<u16> {
    let Some(requested) = resolve(root, uri_path) else {
        return Ok(403);
    };

    let Some((path, _)) = resolve_file(root, requested, req.spa_fallback).await else {
        return Ok(404);
    };

    // Symlinks are followed only when the real path stays inside the root;
    // an unresolvable path fails closed. Open `real` directly (not `path`) to
    // avoid a TOCTOU swap between canonicalize() and open().
    let real = match (
        tokio::fs::canonicalize(&path).await,
        canonicalize_root_cached(root).await,
    ) {
        (Ok(real), Ok(real_root)) if real.starts_with(&real_root) => real,
        _ => return Ok(403),
    };

    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return Ok(405);
    }
    let is_head = req.method.eq_ignore_ascii_case("HEAD");

    let mut file = match tokio::fs::File::open(&real).await {
        Ok(file) => file,
        Err(_) => return Ok(404),
    };
    let meta = match file.metadata().await {
        Ok(meta) if meta.is_file() => meta,
        _ => return Ok(404),
    };

    let total = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{:x}-{:x}\"", total, mtime);

    // Conditional request: an unchanged representation answers 304.
    // If-None-Match uses weak comparison (RFC 9110), and the compression
    // module may have weakened our ETag to W/"…" on a previous response.
    if req.etag_enabled
        && req.if_none_match.is_some_and(|value| {
            value.split(',').map(str::trim).any(|tag| {
                tag == "*"
                    || tag == etag
                    || tag.strip_prefix("W/") == Some(etag.as_str())
            })
        })
    {
        let mut header = ResponseHeader::build(304, None)?;
        header.insert_header("ETag", &etag)?;
        for (k, v) in extra_headers {
            let _ = header.insert_header(k.to_string(), v.to_string());
        }
        session.write_response_header(Box::new(header), true).await?;
        return Ok(304);
    }

    let range = match req.range.map(|value| parse_range(value, total)) {
        Some(RangeSpec::Satisfiable(start, end)) => Some((start, end)),
        Some(RangeSpec::Unsatisfiable) => {
            let mut header = ResponseHeader::build(416, None)?;
            header.insert_header("Content-Range", format!("bytes */{total}"))?;
            header.insert_header("Content-Length", "0")?;
            for (k, v) in extra_headers {
                let _ = header.insert_header(k.to_string(), v.to_string());
            }
            session.write_response_header(Box::new(header), true).await?;
            return Ok(416);
        }
        Some(RangeSpec::Ignore) | None => None,
    };
    let status = if range.is_some() { 206 } else { 200 };

    if let Some((start, _)) = range {
        if file.seek(SeekFrom::Start(start)).await.is_err() {
            return Ok(500);
        }
        // A partial response must never be re-coded by the compression module:
        // Content-Range describes the uncompressed representation.
        if let Some(comp) = session.downstream_modules_ctx.get_mut::<ResponseCompression>() {
            comp.adjust_level(0);
        }
    }

    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("Content-Type", content_type(&path))?;
    header.insert_header("Accept-Ranges", "bytes")?;
    if req.etag_enabled {
        header.insert_header("ETag", &etag)?;
    }
    for (k, v) in extra_headers {
        let _ = header.insert_header(k.to_string(), v.to_string());
    }

    let (mut remaining, content_length) = match range {
        Some((start, end)) => {
            let len = end - start + 1;
            header.insert_header("Content-Range", format!("bytes {start}-{end}/{total}"))?;
            (len, len)
        }
        None => (total, total),
    };
    header.insert_header("Content-Length", content_length.to_string())?;

    if is_head {
        session
            .write_response_header(Box::new(header), true)
            .await?;
        return Ok(status);
    }

    session
        .write_response_header(Box::new(header), false)
        .await?;

    while remaining > 0 {
        let want = remaining.min(STREAM_CHUNK) as usize;
        let mut buf = vec![0u8; want];
        let read = file
            .read(&mut buf)
            .await
            .map_err(|_| Error::new_str("static file read error"))?;
        if read == 0 {
            // The file shrank after Content-Length was committed: abort the stream.
            return Err(Error::new_str("static file truncated while streaming"));
        }
        remaining -= read as u64;
        buf.truncate(read);
        session
            .write_response_body(Some(bytes::Bytes::from(buf)), false)
            .await?;
    }
    session.write_response_body(None, true).await?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_normal_paths() {
        let root = Path::new("/srv/www");
        assert_eq!(
            resolve(root, "/css/app.css"),
            Some(PathBuf::from("/srv/www/css/app.css"))
        );
        assert_eq!(
            resolve(root, "/a%20b/index.html"),
            Some(PathBuf::from("/srv/www/a b/index.html"))
        );
        assert_eq!(resolve(root, "/"), Some(PathBuf::from("/srv/www")));
    }

    #[test]
    fn refuses_traversal_and_absolute_escapes() {
        let root = Path::new("/srv/www");
        assert_eq!(resolve(root, "/../etc/passwd"), None);
        assert_eq!(resolve(root, "/%2e%2e/etc/passwd"), None);
        assert_eq!(resolve(root, "/a/../../etc/passwd"), None);
    }

    #[test]
    fn parses_single_ranges() {
        assert_eq!(parse_range("bytes=0-499", 1000), RangeSpec::Satisfiable(0, 499));
        assert_eq!(parse_range("Bytes=500-", 1000), RangeSpec::Satisfiable(500, 999));
        assert_eq!(parse_range("bytes=-100", 1000), RangeSpec::Satisfiable(900, 999));
        assert_eq!(parse_range("bytes=0-5000", 1000), RangeSpec::Satisfiable(0, 999));
        // Unsatisfiable single bytes= ranges answer 416.
        assert_eq!(parse_range("bytes=1000-", 1000), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-1", 0), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), RangeSpec::Unsatisfiable);
        // Multi-range, unknown unit or malformed inputs are ignored.
        assert_eq!(parse_range("bytes=0-1,5-9", 1000), RangeSpec::Ignore);
        assert_eq!(parse_range("items=0-1", 1000), RangeSpec::Ignore);
        assert_eq!(parse_range("bytes=5-2", 1000), RangeSpec::Ignore);
    }

    #[tokio::test]
    async fn falls_back_to_the_spa_entry_point() {
        let dir = std::env::temp_dir().join(format!("xenon-static-spa-{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("assets"));
        std::fs::write(dir.join("index.html"), "<h1>app</h1>").unwrap();
        std::fs::write(dir.join("assets/app.js"), "console.log(1)").unwrap();

        // Existing file wins over the fallback.
        let (path, _) = resolve_file(&dir, dir.join("assets/app.js"), Some("index.html"))
            .await
            .unwrap();
        assert_eq!(path, dir.join("assets/app.js"));
        // A client-side route falls back to index.html.
        let (path, _) = resolve_file(&dir, dir.join("dashboard/settings"), Some("index.html"))
            .await
            .unwrap();
        assert_eq!(path, dir.join("index.html"));
        // Without a fallback, a missing path stays missing.
        assert!(resolve_file(&dir, dir.join("nope"), None).await.is_none());
        // A fallback that escapes the root or names no file is refused.
        assert!(resolve_file(&dir, dir.join("nope"), Some("../etc/passwd")).await.is_none());
        assert!(resolve_file(&dir, dir.join("nope"), Some(".")).await.is_none());
        assert!(resolve_file(&dir, dir.join("nope"), Some("./")).await.is_none());
        assert!(resolve_file(&dir, dir.join("nope"), Some("/etc/passwd")).await.is_none());
        // Literal filenames with '%' or '?' are not percent-decoded or split.
        std::fs::write(dir.join("app%20v1.html"), "<h1>pct</h1>").unwrap();
        let (path, _) = resolve_file(&dir, dir.join("nope"), Some("app%20v1.html"))
            .await
            .unwrap();
        assert_eq!(path, dir.join("app%20v1.html"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn maps_common_content_types() {
        assert_eq!(content_type(Path::new("a.html")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("a.css")), "text/css; charset=utf-8");
        assert_eq!(content_type(Path::new("a.bin")), "application/octet-stream");
    }
}
