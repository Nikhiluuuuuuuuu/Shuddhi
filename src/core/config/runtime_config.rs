use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::error::{Result, ShuddhiError};

/// Controls whether Shuddhi may perform privacy-preserving Clean-Probe checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Microsecond local 5-layer engine + background clean-only canonical probing
    /// exclusively for uncertain parameters and public shortlinks (never sends dirty tokens;
    /// strictly blocks private IPs, localhost, intranet hosts, and signed/auth URLs).
    #[default]
    BalancedHybrid,
    /// Zero network requests ever. Relies strictly on local ML, guardrails, structural
    /// unwrapping, and local self-learning memory.
    StrictOffline,
}

/// Controls which clipboard text shapes are eligible for URL cleaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardScope {
    /// Cleans standalone copied URLs and URLs embedded inside copied text/Markdown,
    /// modifying the clipboard only when at least one tracker or wrapper is stripped.
    #[default]
    StandaloneAndEmbedded,
    /// Cleans only when the entire trimmed clipboard text is a single URL.
    StandaloneOnly,
}

/// Controls desktop toast notifications when clipboard URLs are processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPolicy {
    /// Show a native notification only when tracking data or wrappers were removed.
    #[default]
    NotifyOnCleaned,
    /// Show a notification for every copied URL, including already-clean links.
    NotifyAlwaysForUrls,
    /// Suppress all desktop popup notifications.
    Silent,
}

/// Validated, immutable runtime settings for the Shuddhi purification engine and daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub privacy_mode: PrivacyMode,
    pub clipboard_scope: ClipboardScope,
    pub notification_policy: NotificationPolicy,
    /// Probability threshold at or above which Layer 3 classifies a parameter as Tracking.
    pub strip_threshold: f32,
    /// Lower bound of the uncertainty band [uncertain_lower, strip_threshold).
    pub uncertain_lower: f32,
    /// Maximum recursive redirect-wrapper / Base64 unwrapping passes.
    pub max_unwrap_depth: usize,
    /// Network timeout in milliseconds for Clean-Probe canonical checks.
    pub probe_timeout_ms: u64,
    /// Maximum response head bytes inspected for `<link rel="canonical">` / `og:url`.
    pub max_probe_html_bytes: usize,
    /// Upper bound on clipboard payload size inspected by the daemon.
    pub max_clipboard_bytes: usize,
    /// Maximum recent cleaning records kept in the instant Undo ring buffer.
    pub undo_capacity: usize,
    /// Maximum learned `(domain, key)` entries persisted locally.
    pub cache_capacity: usize,
    /// Optional strip of Chrome/Edge `#:~:text=...` scroll-to-text highlight fragments (preserved by default).
    pub strip_text_fragments: bool,
    /// Optional explicit directory for local self-learning memory, PID lock, and logs.
    pub data_dir: Option<PathBuf>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            privacy_mode: PrivacyMode::BalancedHybrid,
            clipboard_scope: ClipboardScope::StandaloneAndEmbedded,
            notification_policy: NotificationPolicy::NotifyOnCleaned,
            strip_threshold: 0.62,
            uncertain_lower: 0.36,
            max_unwrap_depth: 10,
            probe_timeout_ms: 1_500,
            max_probe_html_bytes: 262_144,
            max_clipboard_bytes: 262_144,
            undo_capacity: 64,
            cache_capacity: 10_000,
            strip_text_fragments: false,
            data_dir: None,
        }
    }
}

impl RuntimeConfig {
    /// Validates every numeric invariant at construction/load boundaries.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    pub fn validate(&self) -> Result<()> {
        if !(0.20..=0.95).contains(&self.strip_threshold) || self.strip_threshold.is_nan() {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "strip_threshold".to_owned(),
                reason: "must lie within [0.20, 0.95]".to_owned(),
            });
        }
        if !(0.05..self.strip_threshold).contains(&self.uncertain_lower)
            || self.uncertain_lower.is_nan()
        {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "uncertain_lower".to_owned(),
                reason: "must lie within [0.05, strip_threshold)".to_owned(),
            });
        }
        if !(1..=16).contains(&self.max_unwrap_depth) {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "max_unwrap_depth".to_owned(),
                reason: "must lie within [1, 16]".to_owned(),
            });
        }
        if !(100..=15_000).contains(&self.probe_timeout_ms) {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "probe_timeout_ms".to_owned(),
                reason: "must lie within [100, 15000] ms".to_owned(),
            });
        }
        if !(4_096..=1_048_576).contains(&self.max_probe_html_bytes) {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "max_probe_html_bytes".to_owned(),
                reason: "must lie within [4096, 1048576] bytes".to_owned(),
            });
        }
        if !(1_024..=4_194_304).contains(&self.max_clipboard_bytes) {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "max_clipboard_bytes".to_owned(),
                reason: "must lie within [1024, 4194304] bytes".to_owned(),
            });
        }
        if self.undo_capacity == 0 || self.cache_capacity == 0 {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "undo_capacity/cache_capacity".to_owned(),
                reason: "capacities must be strictly positive".to_owned(),
            });
        }
        Ok(())
    }

    /// Resolves the active local data directory across Windows, macOS, and Linux.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    pub fn resolved_data_dir(&self) -> PathBuf {
        if let Some(ref custom) = self.data_dir {
            return custom.clone();
        }
        dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join("shuddhi")
    }

    /// Resolves the runtime configuration JSON path inside the active data directory.
    pub fn config_file_path(&self) -> PathBuf {
        self.resolved_data_dir().join("settings.json")
    }

    /// Loads runtime preferences from disk if present, validating before returning.
    ///
    /// Time Complexity:  O(F) where F is settings file size.
    /// Space Complexity: O(F)
    pub fn load_or_default(explicit_data_dir: Option<&Path>) -> Result<Self> {
        let mut base = Self::default();
        if let Some(dir) = explicit_data_dir {
            base.data_dir = Some(dir.to_path_buf());
        }
        let path = base.config_file_path();
        if !path.is_file() {
            base.validate()?;
            return Ok(base);
        }
        let content = fs::read_to_string(&path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        let mut parsed: Self =
            serde_json::from_str(&content).map_err(|err| ShuddhiError::StorageCorruption {
                path: path.display().to_string(),
                reason: err.to_string(),
            })?;
        if let Some(dir) = explicit_data_dir {
            parsed.data_dir = Some(dir.to_path_buf());
        }
        parsed.validate()?;
        Ok(parsed)
    }

    /// Persists validated runtime preferences atomically.
    ///
    /// Time Complexity:  O(F)
    /// Space Complexity: O(F)
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        let dir = self.resolved_data_dir();
        fs::create_dir_all(&dir).map_err(|source| ShuddhiError::StorageIo {
            path: dir.display().to_string(),
            source,
        })?;
        let path = self.config_file_path();
        let tmp = dir.join("settings.json.tmp");
        let serialized = serde_json::to_string_pretty(self).map_err(|err| {
            ShuddhiError::InvalidConfiguration {
                field: "settings.json".to_owned(),
                reason: err.to_string(),
            }
        })?;
        fs::write(&tmp, serialized).map_err(|source| ShuddhiError::StorageIo {
            path: tmp.display().to_string(),
            source,
        })?;
        fs::rename(&tmp, &path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
    }
}
