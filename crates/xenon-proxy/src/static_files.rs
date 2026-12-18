use pingora_error::Result;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::path::{Component, Path, PathBuf};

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

/// Writes a file (or `index.html` for directories) as the downstream response.
/// Returns `200` on success, or the error status for the caller to render
/// (so custom error pages apply to static routes too).
pub async fn serve(session: &mut Session, root: &Path, uri_path: &str, method: &str) -> Result<u16> {
    let Some(mut path) = resolve(root, uri_path) else {
        return Ok(403);
    };

    let mut meta = match tokio::fs::metadata(&path).await {
        Ok(meta) => meta,
        Err(_) => return Ok(404),
    };
    if meta.is_dir() {
        path.push("index.html");
        meta = match tokio::fs::metadata(&path).await {
            Ok(meta) => meta,
            Err(_) => return Ok(404),
        };
    }
    if !meta.is_file() {
        return Ok(404);
    }

    let body = match tokio::fs::read(&path).await {
        Ok(body) => body,
        Err(_) => return Ok(500),
    };

    let mut header = ResponseHeader::build(200, None)?;
    header.insert_header("Content-Type", content_type(&path))?;
    header.insert_header("Content-Length", body.len().to_string())?;
    header.insert_header("X-Content-Type-Options", "nosniff")?;
    let is_head = method.eq_ignore_ascii_case("HEAD");
    session
        .write_response_header(Box::new(header), is_head)
        .await?;
    if !is_head {
        session
            .write_response_body(Some(bytes::Bytes::from(body)), true)
            .await?;
    }
    Ok(200)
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
    fn maps_common_content_types() {
        assert_eq!(content_type(Path::new("a.html")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("a.css")), "text/css; charset=utf-8");
        assert_eq!(content_type(Path::new("a.bin")), "application/octet-stream");
    }
}
