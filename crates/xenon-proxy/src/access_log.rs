use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use xenon_config::ServerConfig;

struct OpenLog {
    file: File,
    size: u64,
}

/// nginx combined-like access log, with optional size-based rotation and a
/// minimum-status filter. One append-only handle is kept per configured path.
///
/// The configuration is re-read on every write so a hot-reloaded
/// `server.access_log` takes effect without restarting the process.
pub struct AccessLog {
    files: Mutex<HashMap<PathBuf, OpenLog>>,
}

impl AccessLog {
    pub fn new() -> Self {
        Self {
            files: Mutex::new(HashMap::new()),
        }
    }

    pub fn write(&self, cfg: &ServerConfig, entry: &AccessLogEntry<'_>) {
        let Some(access_log) = &cfg.access_log else {
            return;
        };
        if access_log
            .min_status
            .is_some_and(|min| entry.status < min)
        {
            return;
        }
        let line = entry.combined();
        let Ok(mut files) = self.files.lock() else {
            return;
        };
        let path = &access_log.path;
        if !files.contains_key(path) {
            match open(path) {
                Some(handle) => {
                    files.insert(path.clone(), handle);
                }
                None => return,
            }
        }
        let Some(slot) = files.get_mut(path) else {
            return;
        };

        let max_bytes = access_log
            .max_size_mb
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .filter(|max| *max > 0);
        if let Some(max) = max_bytes {
            let line_len = line.len() as u64 + 1;
            if slot.size > 0 && slot.size + line_len > max {
                rotate(path, access_log.keep_files);
                match open(path) {
                    Some(handle) => *slot = handle,
                    None => {
                        files.remove(path);
                        return;
                    }
                }
            }
        }

        if writeln!(slot.file, "{line}").is_ok() {
            slot.size += line.len() as u64 + 1;
        }
    }
}

impl Default for AccessLog {
    fn default() -> Self {
        Self::new()
    }
}

fn open(path: &Path) -> Option<OpenLog> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = OpenOptions::new().create(true).append(true).open(path).ok()?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Some(OpenLog { file, size })
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{index}", path.display()))
}

/// Shifts `<path>.N-1` into `<path>.N` and the live file into `<path>.1`.
fn rotate(path: &Path, keep: usize) {
    if keep == 0 {
        let _ = std::fs::remove_file(path);
        return;
    }
    let _ = std::fs::remove_file(rotated(path, keep));
    for index in (1..keep).rev() {
        let _ = std::fs::rename(rotated(path, index), rotated(path, index + 1));
    }
    let _ = std::fs::rename(path, rotated(path, 1));
}

/// One request as it appears in the access log.
pub struct AccessLogEntry<'a> {
    pub client_ip: &'a str,
    pub timestamp: DateTime<Utc>,
    pub method: &'a str,
    pub host: &'a str,
    pub uri: &'a str,
    pub status: u16,
    pub user_agent: &'a str,
    pub duration_ms: u64,
    pub route_id: &'a str,
}

impl AccessLogEntry<'_> {
    /// `$remote_addr - - [$time_local] "$request" $status - "-" "$http_user_agent" rt=… route=…`
    pub fn combined(&self) -> String {
        format!(
            "{} - - [{}] \"{} {}{} HTTP/1.1\" {} - \"-\" \"{}\" rt={}ms route={}",
            self.client_ip,
            self.timestamp.format("%d/%b/%Y:%H:%M:%S %z"),
            self.method,
            self.host,
            self.uri,
            self.status,
            self.user_agent.replace('"', "'"),
            self.duration_ms,
            self.route_id,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use xenon_config::AccessLogConfig;

    fn entry(status: u16) -> AccessLogEntry<'static> {
        AccessLogEntry {
            client_ip: "10.0.0.1",
            timestamp: DateTime::from_timestamp(0, 0).unwrap(),
            method: "GET",
            host: "shop.example",
            uri: "/items?page=2",
            status,
            user_agent: "curl/8.0",
            duration_ms: 12,
            route_id: "main",
        }
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("xenon-access-log-{}-{tag}", std::process::id()))
            .join("access.log")
    }

    #[test]
    fn writes_combined_line_to_configured_path() {
        let path = temp_path("combined");
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig {
            path: path.clone(),
            ..Default::default()
        });

        AccessLog::new().write(&cfg, &entry(200));

        let mut content = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert!(content.contains(
            "\"GET shop.example/items?page=2 HTTP/1.1\" 200 - \"-\" \"curl/8.0\" rt=12ms route=main"
        ));
        assert!(content.contains("10.0.0.1 - - [01/Jan/1970:00:00:00 +0000]"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn min_status_filters_entries() {
        let path = temp_path("min-status");
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig {
            path: path.clone(),
            min_status: Some(400),
            ..Default::default()
        });
        let log = AccessLog::new();
        log.write(&cfg, &entry(200));
        log.write(&cfg, &entry(404));

        let mut content = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content.lines().count(), 1);
        assert!(content.contains(" 404 "));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rotates_when_max_size_is_reached() {
        let path = temp_path("rotate");
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig {
            path: path.clone(),
            max_size_mb: Some(1),
            keep_files: 2,
            min_status: None,
        });
        let log = AccessLog::new();
        // ~136 bytes per line: 12000 lines push past the 1 MiB cap at least once.
        for _ in 0..12000 {
            log.write(&cfg, &entry(200));
        }

        assert!(path.exists());
        assert!(rotated(&path, 1).exists(), "first rotated file missing");
        assert!(
            std::fs::metadata(&path).unwrap().len() < 1024 * 1024,
            "live file should be smaller than the cap"
        );
        let total: u64 = [path.clone(), rotated(&path, 1), rotated(&path, 2)]
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .sum();
        assert!(total > 1024 * 1024);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
