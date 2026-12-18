use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use xenon_config::ServerConfig;

/// nginx combined-like access log, with one append-only file handle per configured path.
///
/// The configuration is re-read on every write so a hot-reloaded `server.access_log`
/// takes effect without restarting the process.
pub struct AccessLog {
    files: Mutex<HashMap<PathBuf, File>>,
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
        let Ok(mut files) = self.files.lock() else {
            return;
        };
        let file = match files.get_mut(&access_log.path) {
            Some(file) => file,
            None => {
                let path = &access_log.path;
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match OpenOptions::new().create(true).append(true).open(path) {
                    Ok(file) => files.entry(path.clone()).or_insert(file),
                    Err(_) => return,
                }
            }
        };
        let _ = writeln!(file, "{}", entry.combined());
    }
}

impl Default for AccessLog {
    fn default() -> Self {
        Self::new()
    }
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

    #[test]
    fn writes_combined_line_to_configured_path() {
        let dir = std::env::temp_dir().join(format!("xenon-access-log-{}", std::process::id()));
        let path = dir.join("access.log");
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig { path: path.clone() });

        let log = AccessLog::new();
        log.write(
            &cfg,
            &AccessLogEntry {
                client_ip: "10.0.0.1",
                timestamp: DateTime::from_timestamp(0, 0).unwrap(),
                method: "GET",
                host: "shop.example",
                uri: "/items?page=2",
                status: 200,
                user_agent: "curl/8.0",
                duration_ms: 12,
                route_id: "main",
            },
        );

        let mut content = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert!(content.contains(
            "\"GET shop.example/items?page=2 HTTP/1.1\" 200 - \"-\" \"curl/8.0\" rt=12ms route=main"
        ));
        assert!(content.contains("10.0.0.1 - - [01/Jan/1970:00:00:00 +0000]"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
