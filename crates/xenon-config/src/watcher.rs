use crate::loader::{parse_and_validate, save_raw_yaml_atomic, ConfigError};
use crate::schema::XenonConfig;
use arc_swap::ArcSwap;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

/// Validator hook run before committing a new configuration during hot-reload.
pub type ConfigValidatorFn = Arc<dyn Fn(&XenonConfig) -> Result<(), String> + Send + Sync>;

/// Optional hook invoked synchronously right after a config commit with
/// `(generation, raw_yaml, actor, source, comment)`.
pub type ConfigCommitHookFn =
    Arc<dyn Fn(u64, &str, &str, &str, Option<String>) + Send + Sync>;

/// Manages live configuration state, atomic hot-reload, file watching, and subscriber notifications.
pub struct ConfigManager {
    path: PathBuf,
    current: Arc<ArcSwap<XenonConfig>>,
    raw_yaml: std::sync::RwLock<String>,
    generation: AtomicU64,
    commit_lock: std::sync::Mutex<()>,
    validators: std::sync::RwLock<Vec<ConfigValidatorFn>>,
    commit_hook: std::sync::RwLock<Option<ConfigCommitHookFn>>,
    reload_tx: broadcast::Sender<u64>,
}

impl ConfigManager {
    pub fn load(path: impl Into<PathBuf>) -> Result<Arc<Self>, ConfigError> {
        let path = path.into();
        let raw = std::fs::read_to_string(&path)?;
        let cfg = parse_and_validate(&raw)?;
        let (reload_tx, _) = broadcast::channel(64);
        Ok(Arc::new(Self {
            path,
            current: Arc::new(ArcSwap::from_pointee(cfg)),
            raw_yaml: std::sync::RwLock::new(raw),
            generation: AtomicU64::new(1),
            commit_lock: std::sync::Mutex::new(()),
            validators: std::sync::RwLock::new(Vec::new()),
            commit_hook: std::sync::RwLock::new(None),
            reload_tx,
        }))
    }

    pub fn from_config(path: impl Into<PathBuf>, cfg: XenonConfig) -> Arc<Self> {
        let (reload_tx, _) = broadcast::channel(64);
        let raw = serde_yaml_ng::to_string(&cfg).unwrap_or_default();
        Arc::new(Self {
            path: path.into(),
            current: Arc::new(ArcSwap::from_pointee(cfg)),
            raw_yaml: std::sync::RwLock::new(raw),
            generation: AtomicU64::new(1),
            commit_lock: std::sync::Mutex::new(()),
            validators: std::sync::RwLock::new(Vec::new()),
            commit_hook: std::sync::RwLock::new(None),
            reload_tx,
        })
    }

    pub fn register_commit_hook(&self, hook: ConfigCommitHookFn) {
        if let Ok(mut guard) = self.commit_hook.write() {
            *guard = Some(hook);
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the latest validated raw YAML representation in memory.
    pub fn raw_yaml(&self) -> String {
        self.raw_yaml
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn set_raw_yaml(&self, raw: String) {
        if let Ok(mut guard) = self.raw_yaml.write() {
            *guard = raw;
        }
    }

    pub fn get(&self) -> Arc<XenonConfig> {
        self.current.load_full()
    }

    pub fn arc_swap(&self) -> Arc<ArcSwap<XenonConfig>> {
        self.current.clone()
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<u64> {
        self.reload_tx.subscribe()
    }

    pub fn register_validator(&self, validator: ConfigValidatorFn) {
        if let Ok(mut guard) = self.validators.write() {
            guard.push(validator);
        }
    }

    fn run_validators(&self, cfg: &XenonConfig) -> Result<(), ConfigError> {
        let guard = self.validators.read().map_err(|_| {
            ConfigError::Validation("Config validator lock poisoned".to_string())
        })?;
        for validator in guard.iter() {
            validator(cfg).map_err(ConfigError::Validation)?;
        }
        Ok(())
    }

    fn persist_yaml_or_warn(&self, raw_yaml: &str) -> Result<bool, ConfigError> {
        match save_raw_yaml_atomic(&self.path, raw_yaml) {
            Ok(()) => Ok(true),
            Err(ConfigError::Io(e))
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(30) =>
            {
                warn!(
                    path = %self.path.display(),
                    error = %e,
                    "Config file is read-only or not writable; applying validated hot-reload in memory only"
                );
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Reload configuration from disk, validating before swapping atomically.
    pub fn reload_from_disk(&self) -> Result<u64, ConfigError> {
        self.reload_from_disk_with_meta("system", "file_watcher", None)
    }

    /// Reload configuration from disk while attributing the change to `(actor, source)`.
    pub fn reload_from_disk_with_meta(
        &self,
        actor: &str,
        source: &str,
        comment: Option<String>,
    ) -> Result<u64, ConfigError> {
        let _guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let raw = std::fs::read_to_string(&self.path)?;
        let new_cfg = parse_and_validate(&raw)?;
        self.run_validators(&new_cfg)?;
        self.set_raw_yaml(raw.clone());
        self.commit_config_with_meta(new_cfg, &raw, actor, source, comment)
    }

    /// Validate, persist YAML atomically to disk when writable, and hot-swap live config.
    pub fn update_from_raw_yaml(&self, raw_yaml: &str) -> Result<u64, ConfigError> {
        self.update_from_raw_yaml_with_meta(raw_yaml, "system", "api", None)
    }

    /// Validate, persist raw YAML, and hot-swap while attributing the change to `(actor, source)`.
    pub fn update_from_raw_yaml_with_meta(
        &self,
        raw_yaml: &str,
        actor: &str,
        source: &str,
        comment: Option<String>,
    ) -> Result<u64, ConfigError> {
        let _guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let new_cfg = parse_and_validate(raw_yaml)?;
        self.run_validators(&new_cfg)?;
        self.persist_yaml_or_warn(raw_yaml)?;
        self.set_raw_yaml(raw_yaml.to_string());
        self.commit_config_with_meta(new_cfg, raw_yaml, actor, source, comment)
    }

    /// Validate, serialize to YAML, persist atomically when writable, and hot-swap live config.
    pub fn update_config(&self, new_cfg: XenonConfig) -> Result<u64, ConfigError> {
        self.update_config_with_meta(new_cfg, "system", "api", None)
    }

    /// Validate, serialize, persist, and hot-swap while attributing the change to `(actor, source)`.
    pub fn update_config_with_meta(
        &self,
        new_cfg: XenonConfig,
        actor: &str,
        source: &str,
        comment: Option<String>,
    ) -> Result<u64, ConfigError> {
        let _guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::loader::validate_config(&new_cfg)?;
        self.run_validators(&new_cfg)?;
        let raw_yaml = serde_yaml_ng::to_string(&new_cfg)?;
        self.persist_yaml_or_warn(&raw_yaml)?;
        self.set_raw_yaml(raw_yaml.clone());
        self.commit_config_with_meta(new_cfg, &raw_yaml, actor, source, comment)
    }

    /// Atomically modify the raw unexpanded YAML document under `commit_lock`,
    /// preserving `${ENV_VAR}` placeholders in untouched sections.
    pub fn modify_raw_yaml_with_meta<F>(
        &self,
        modify: F,
        actor: &str,
        source: &str,
        comment: Option<String>,
    ) -> Result<u64, ConfigError>
    where
        F: FnOnce(&mut serde_yaml_ng::Value, &XenonConfig) -> Result<(), ConfigError>,
    {
        let _guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_raw = self.raw_yaml();
        let current_cfg = self.get();
        let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&current_raw)?;
        if doc.is_null() {
            doc = serde_yaml_ng::Value::Mapping(serde_yaml_ng::Mapping::new());
        }
        modify(&mut doc, &current_cfg)?;
        let next_raw = serde_yaml_ng::to_string(&doc)?;
        let new_cfg = parse_and_validate(&next_raw)?;
        self.run_validators(&new_cfg)?;
        self.persist_yaml_or_warn(&next_raw)?;
        self.set_raw_yaml(next_raw.clone());
        self.commit_config_with_meta(new_cfg, &next_raw, actor, source, comment)
    }

    /// Validate and hot-swap without writing to disk.
    pub fn apply_new_config(&self, new_cfg: XenonConfig) -> Result<u64, ConfigError> {
        let _guard = self
            .commit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::loader::validate_config(&new_cfg)?;
        self.run_validators(&new_cfg)?;
        let raw = self.raw_yaml();
        self.commit_config_with_meta(new_cfg, &raw, "system", "api", None)
    }

    fn commit_config_with_meta(
        &self,
        new_cfg: XenonConfig,
        raw_yaml: &str,
        actor: &str,
        source: &str,
        comment: Option<String>,
    ) -> Result<u64, ConfigError> {
        self.current.store(Arc::new(new_cfg));
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let hook = self.commit_hook.read().ok().and_then(|g| g.clone());
        if let Some(hook) = hook {
            hook(next_gen, raw_yaml, actor, source, comment);
        }
        let _ = self.reload_tx.send(next_gen);
        info!(generation = next_gen, source, actor, "Configuration hot-reloaded cleanly");
        Ok(next_gen)
    }

    /// Spawn a background filesystem watcher that debounces changes and hot-reloads.
    pub fn spawn_file_watcher(self: &Arc<Self>) -> notify::Result<RecommendedWatcher> {
        let manager = Arc::clone(self);
        let watch_target = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let file_name = self.path.file_name().map(|s| s.to_os_string());

        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })?;
        watcher.watch(&watch_target, RecursiveMode::NonRecursive)?;

        std::thread::Builder::new()
            .name("xenon-config-watcher".to_string())
            .spawn(move || {
                let is_relevant = |event: &notify::Event| {
                    matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_))
                        && event.paths.iter().any(|p| {
                            file_name
                                .as_ref()
                                .is_none_or(|n| p.file_name() == Some(n.as_os_str()))
                        })
                };
                while let Ok(res) = rx.recv() {
                    match res {
                        Ok(event) => {
                            if !is_relevant(&event) {
                                continue;
                            }
                            // Trailing-edge debounce: wait for writes to settle without
                            // dropping the final event in a burst (capped at ~1s).
                            let deadline = Instant::now() + Duration::from_secs(1);
                            while Instant::now() < deadline {
                                match rx.recv_timeout(Duration::from_millis(150)) {
                                    Ok(Ok(ev)) => {
                                        if is_relevant(&ev) {
                                            continue;
                                        }
                                    }
                                    Ok(Err(e)) => warn!(error = %e, "Config file watcher error"),
                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                                }
                            }
                            // Skip redundant reload when the file matches what we already committed (e.g. API self-write).
                            if let Ok(on_disk) = std::fs::read_to_string(&manager.path) {
                                if on_disk == manager.raw_yaml() {
                                    continue;
                                }
                            }
                            if let Err(err) = manager.reload_from_disk() {
                                error!(error = %err, "Hot-reload rejected; keeping previous config active");
                            }
                        }
                        Err(e) => warn!(error = %e, "Config file watcher error"),
                    }
                }
            })
            .expect("failed to spawn config watcher thread");

        Ok(watcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "xenon-watcher-{label}-{}-{nanos}.yaml",
            std::process::id()
        ))
    }

    #[test]
    fn update_from_raw_yaml_persists_writable_and_falls_back_on_readonly() {
        let path = unique_temp_path("reload");
        let initial_yaml = "server:\n  threads: 2\n";
        std::fs::write(&path, initial_yaml).expect("write initial yaml");

        let mgr = ConfigManager::load(&path).expect("load config manager");
        assert_eq!(mgr.get().server.threads, 2);
        assert_eq!(mgr.raw_yaml(), initial_yaml);

        let updated_yaml = "server:\n  threads: 4\n";
        let next_gen = mgr
            .update_from_raw_yaml(updated_yaml)
            .expect("update writable config");
        assert_eq!(next_gen, 2);
        assert_eq!(mgr.get().server.threads, 4);
        assert_eq!(mgr.raw_yaml(), updated_yaml);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), updated_yaml);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = unique_temp_path("ro-dir");
            std::fs::create_dir_all(&ro_dir).expect("create ro dir");
            let ro_file = ro_dir.join("xenon.yaml");
            std::fs::write(&ro_file, initial_yaml).expect("write ro yaml");
            std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444))
                .expect("chmod file 0444");
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555))
                .expect("chmod dir 0555");

            let ro_mgr = ConfigManager::load(&ro_file).expect("load ro config");
            let ro_updated = "server:\n  threads: 6\n";
            let ro_gen = ro_mgr
                .update_from_raw_yaml(ro_updated)
                .expect("hot-reload must succeed even when file is read-only");
            assert_eq!(ro_gen, 2);
            assert_eq!(ro_mgr.get().server.threads, 6);
            assert_eq!(ro_mgr.raw_yaml(), ro_updated);

            let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o644));
            let _ = std::fs::remove_dir_all(&ro_dir);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn modify_raw_yaml_preserves_env_placeholders_in_untouched_sections() {
        let path = unique_temp_path("preserve-env");
        let initial_yaml = r#"server:
  threads: 2
admin:
  jwt_secret: "${XENON_TEST_JWT:-super-secret-value-12345}"
"#;
        std::fs::write(&path, initial_yaml).expect("write initial yaml");

        let mgr = ConfigManager::load(&path).expect("load config manager");
        let next_gen = mgr
            .modify_raw_yaml_with_meta(
                |doc, _| {
                    let server = doc
                        .as_mapping_mut()
                        .unwrap()
                        .get_mut("server")
                        .unwrap()
                        .as_mapping_mut()
                        .unwrap();
                    server.insert(
                        serde_yaml_ng::Value::String("threads".to_string()),
                        serde_yaml_ng::Value::Number(8.into()),
                    );
                    Ok(())
                },
                "alice",
                "api",
                None,
            )
            .expect("modify raw yaml");
        assert_eq!(next_gen, 2);
        assert_eq!(mgr.get().server.threads, 8);
        let saved = std::fs::read_to_string(&path).expect("read saved yaml");
        assert!(saved.contains("${XENON_TEST_JWT:-super-secret-value-12345}"));
        assert!(!saved.contains("jwt_secret: super-secret-value-12345"));

        let _ = std::fs::remove_file(&path);
    }
}
