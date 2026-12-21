use chrono::{DateTime, Utc};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use xenon_config::ServerConfig;
use xenon_telemetry::metrics::access_log_dropped_counter;

/// Pending lines the writer accepts before new lines are dropped.
const QUEUE_CAPACITY: usize = 4096;
/// Cooldown after a failed rotation so permission errors do not hammer the FS per line.
const ROTATE_RETRY_COOLDOWN: Duration = Duration::from_secs(30);

struct OpenLog {
    file: File,
    size: u64,
}

/// One queued line, carrying everything the writer needs so it never has to
/// look at the live configuration.
struct LogLine {
    path: PathBuf,
    line: String,
    max_bytes: Option<u64>,
    keep_files: usize,
}

enum Command {
    Line(LogLine),
    Shutdown,
}

struct Writer {
    tx: SyncSender<Command>,
    handle: JoinHandle<()>,
}

/// nginx combined-like access log, with optional size-based rotation and a
/// minimum-status filter.
///
/// `write` only formats the line and enqueues it: a dedicated writer thread
/// (started on the first write) performs the file I/O, so the async request
/// path never blocks on disk. The configuration is re-read on every write so a
/// hot-reloaded `server.access_log` takes effect without restarting the
/// process; the writer flushes and closes the previous handle whenever the
/// configured path changes.
pub struct AccessLog {
    writer: Mutex<Option<Writer>>,
}

impl AccessLog {
    pub fn new() -> Self {
        Self {
            writer: Mutex::new(None),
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
        let Some(tx) = self.sender() else {
            return;
        };
        let max_bytes = access_log
            .max_size_mb
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .filter(|max| *max > 0);
        let command = Command::Line(LogLine {
            path: access_log.path.clone(),
            line: entry.combined(),
            max_bytes,
            keep_files: access_log.keep_files,
        });
        // Never block the request path: a full queue drops the line instead.
        // If the writer thread died, reset the slot so the next call respawns it.
        match tx.try_send(command) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                access_log_dropped_counter().inc();
            }
            Err(TrySendError::Disconnected(_)) => {
                access_log_dropped_counter().inc();
                self.reset_writer();
            }
        }
    }

    fn reset_writer(&self) {
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writer.take();
        }
    }

    /// Returns the queue sender, spawning the writer thread on first use.
    fn sender(&self) -> Option<SyncSender<Command>> {
        let mut writer = self.writer.lock().ok()?;
        if writer.is_none() {
            let (tx, rx) = sync_channel(QUEUE_CAPACITY);
            let handle = std::thread::Builder::new()
                .name("xenon-access-log".to_string())
                .spawn(move || writer_loop(rx))
                .ok()?;
            *writer = Some(Writer {
                tx: tx.clone(),
                handle,
            });
        }
        writer.as_ref().map(|writer| writer.tx.clone())
    }
}

impl Default for AccessLog {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        let slot = self
            .writer
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(writer) = slot.take() else {
            return;
        };
        // The writer drains everything queued before it sees the shutdown.
        let _ = writer.tx.send(Command::Shutdown);
        let _ = writer.handle.join();
    }
}

/// Dedicated writer: owns the append-only handle and performs rotation.
fn writer_loop(rx: Receiver<Command>) {
    let mut current: Option<(PathBuf, OpenLog)> = None;
    let mut failed_rotate_at: Option<Instant> = None;
    while let Ok(command) = rx.recv() {
        let line = match command {
            Command::Shutdown => break,
            Command::Line(line) => line,
        };

        // The configured path changed (hot reload): flush and close the old
        // handle so files for paths no longer configured do not stay open.
        if current.as_ref().is_some_and(|(path, _)| *path != line.path) {
            if let Some((_, mut open)) = current.take() {
                let _ = open.file.flush();
            }
            failed_rotate_at = None;
        }
        if current.is_none() {
            current = open(&line.path).map(|handle| (line.path.clone(), handle));
            if current.is_none() {
                access_log_dropped_counter().inc();
                continue;
            }
        }

        let Some((path, mut slot)) = current.take() else {
            continue;
        };
        let line_len = line.line.len() as u64 + 1;
        let mut writable = true;
        if let Some(max) = line.max_bytes {
            let rotate_due = failed_rotate_at
                .is_none_or(|t| t.elapsed() >= ROTATE_RETRY_COOLDOWN);
            if slot.size > 0 && slot.size + line_len > max && rotate_due {
                if rotate(&path, line.keep_files) {
                    failed_rotate_at = None;
                    match open(&path) {
                        Some(handle) => slot = handle,
                        None => {
                            access_log_dropped_counter().inc();
                            writable = false;
                        }
                    }
                } else {
                    failed_rotate_at = Some(Instant::now());
                }
            }
        }
        if writable {
            if writeln!(slot.file, "{}", line.line).is_ok() {
                slot.size += line_len;
            }
            current = Some((path, slot));
        }
    }
    if let Some((_, mut open)) = current.take() {
        let _ = open.file.flush();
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
/// Returns `true` if the active log file was moved/removed successfully.
fn rotate(path: &Path, keep: usize) -> bool {
    if keep == 0 {
        return std::fs::remove_file(path).is_ok();
    }
    let _ = std::fs::remove_file(rotated(path, keep));
    for index in (1..keep).rev() {
        let _ = std::fs::rename(rotated(path, index), rotated(path, index + 1));
    }
    std::fs::rename(path, rotated(path, 1)).is_ok()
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

/// Neutralises a field directly into `out` so request data cannot forge log
/// fields: quotes become apostrophes and every control character becomes a space.
fn write_escaped(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push('\''),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
}

impl AccessLogEntry<'_> {
    /// `$remote_addr - - [$time_local] "$request" $status - "-" "$http_user_agent" rt=… route=…`
    pub fn combined(&self) -> String {
        use std::fmt::Write;
        let cap = self.client_ip.len()
            + self.method.len()
            + self.host.len()
            + self.uri.len()
            + self.user_agent.len()
            + self.route_id.len()
            + 96;
        let mut out = String::with_capacity(cap);
        write_escaped(&mut out, self.client_ip);
        out.push_str(" - - [");
        let _ = write!(out, "{}", self.timestamp.format("%d/%b/%Y:%H:%M:%S %z"));
        out.push_str("] \"");
        write_escaped(&mut out, self.method);
        out.push(' ');
        write_escaped(&mut out, self.host);
        write_escaped(&mut out, self.uri);
        let _ = write!(out, " HTTP/1.1\" {} - \"-\" \"", self.status);
        write_escaped(&mut out, self.user_agent);
        let _ = write!(out, "\" rt={}ms route=", self.duration_ms);
        write_escaped(&mut out, self.route_id);
        out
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

    fn read(path: &Path) -> String {
        let mut content = String::new();
        File::open(path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        content
    }

    #[test]
    fn writes_combined_line_to_configured_path() {
        let path = temp_path("combined");
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig {
            path: path.clone(),
            ..Default::default()
        });

        // The temporary is dropped at the end of the statement, which flushes.
        AccessLog::new().write(&cfg, &entry(200));

        let content = read(&path);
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
        drop(log);

        let content = read(&path);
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
        // ~8 KiB per line: 300 lines stay below the queue capacity (no drops)
        // and push past the 1 MiB cap at least once.
        let user_agent = "x".repeat(8192);
        let long_entry = AccessLogEntry {
            client_ip: "10.0.0.1",
            timestamp: DateTime::from_timestamp(0, 0).unwrap(),
            method: "GET",
            host: "shop.example",
            uri: "/items?page=2",
            status: 200,
            user_agent: &user_agent,
            duration_ms: 12,
            route_id: "main",
        };
        for _ in 0..300 {
            log.write(&cfg, &long_entry);
        }
        drop(log);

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

    #[test]
    fn switches_handle_when_configured_path_changes() {
        let path_a = temp_path("switch-a");
        let path_b = temp_path("switch-b");
        let log = AccessLog::new();
        let mut cfg = ServerConfig::default();
        cfg.access_log = Some(AccessLogConfig {
            path: path_a.clone(),
            ..Default::default()
        });
        log.write(&cfg, &entry(200));
        cfg.access_log = Some(AccessLogConfig {
            path: path_b.clone(),
            ..Default::default()
        });
        log.write(&cfg, &entry(201));
        drop(log);

        // The line written after the switch must land in B, never in A.
        let content_a = read(&path_a);
        assert_eq!(content_a.lines().count(), 1);
        assert!(content_a.contains(" 200 "));
        let content_b = read(&path_b);
        assert_eq!(content_b.lines().count(), 1);
        assert!(content_b.contains(" 201 "));
        let _ = std::fs::remove_dir_all(path_a.parent().unwrap());
        let _ = std::fs::remove_dir_all(path_b.parent().unwrap());
    }

    #[test]
    fn combined_escapes_every_interpolated_field() {
        let entry = AccessLogEntry {
            client_ip: "10.0.0.1\r\n",
            timestamp: DateTime::from_timestamp(0, 0).unwrap(),
            method: "GE\"T\n",
            host: "evil.example\"\r\n",
            uri: "/x\ty\" HTTP/1.1\r\n",
            status: 200,
            user_agent: "ua\"\n",
            duration_ms: 1,
            route_id: "ro\tute\"",
        };
        let line = entry.combined();

        assert!(!line.contains('\r') && !line.contains('\n') && !line.contains('\t'));
        // Only the six structural quotes remain (request line, referer, user agent).
        assert_eq!(line.matches('"').count(), 6);
        assert!(line.contains("GE'T "));
        assert!(line.contains("evil.example'  /x y' HTTP/1.1"));
        assert!(line.contains("\"ua' \""));
        assert!(line.contains("route=ro ute'"));
    }
}
