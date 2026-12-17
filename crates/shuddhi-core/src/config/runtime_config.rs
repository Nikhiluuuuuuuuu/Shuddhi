#[cfg(feature = "native-fs")]
use std::path::Path;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use url::Url;

#[cfg(feature = "native-fs")]
use crate::atomic_io::{
    exists_primary_or_backup, read_and_parse_with_backup, write_atomic_with_backup,
};
use crate::error::{Result, ShuddhiError};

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

/// High-level cleaning aggressiveness presets mapped cleanly to calibrated conformal bands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CleaningPreset {
    /// Strictest conformal abstention (`strip >= 0.90`, `uncertain >= 0.50`) for zero-breakage paranoia.
    Conservative,
    /// Default calibrated 5-layer balance (`strip >= 0.62`, `uncertain >= 0.36`) + Clean-Probe.
    #[default]
    Balanced,
    /// Aggressive cleanup (`strip >= 0.55`, `uncertain >= 0.30`, strips text-highlight fragments).
    Strict,
    /// Share-ready canonical links (Aggressive cleanup + canonical Amazon `/dp/ASIN` path shortening).
    ShareReady,
}

/// Browser profile lane selected by OS Default-Link Broker smart routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BrowserProfileMode {
    #[default]
    Normal,
    Work,
    Personal,
    Ephemeral,
}

/// Per-domain browser & profile routing rule for OS Default-Link Broker mode (e.g., Work vs. Personal vs. Ephemeral).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainBrowserRule {
    pub domain: String,
    #[serde(default)]
    pub browser: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub profile_mode: Option<BrowserProfileMode>,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
}

/// Validated, immutable runtime settings for the Shuddhi purification engine and daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub privacy_mode: PrivacyMode,
    pub clipboard_scope: ClipboardScope,
    pub notification_policy: NotificationPolicy,
    pub preset: CleaningPreset,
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
    /// Time-to-live in seconds before Undo records expire and are purged (default: 900s / 15m).
    pub undo_ttl_secs: u64,
    /// Opt-in flag to persist Undo clipboard records to disk; disabled by default (RAM-only).
    pub persist_undo_history: bool,
    /// Maximum learned `(domain, key)` entries persisted locally.
    pub cache_capacity: usize,
    /// Optional strip of Chrome/Edge `#:~:text=...` scroll-to-text highlight fragments (preserved by default).
    pub strip_text_fragments: bool,
    /// Opt-in diagnostic logging of raw unredacted URLs (disabled by default; logs domain hashes/keys only).
    pub debug_unsafe_raw: bool,
    /// Automatically pause clipboard cleaning when IDEs, terminals, API clients, or password managers are focused.
    pub auto_pause_sensitive_apps: bool,
    /// Additional user-configured process names for automatic foreground-app pause.
    pub paused_apps: Vec<String>,
    /// Register customizable global Undo shortcut (`Ctrl+Shift+Z` / `Cmd+Shift+Z`) in tray daemon.
    pub global_undo_hotkey: bool,
    /// Optional trusted 64-hex Ed25519 public key used to verify signed `rules.shuddhi` delta packs.
    pub trusted_pack_pubkey_hex: Option<String>,
    /// Optional SOCKS5 / HTTP proxy URL for zero-IP-leak Clean-Probe resolution (e.g. `socks5h://127.0.0.1:9050`).
    pub probe_proxy_url: Option<String>,
    /// Optional Oblivious HTTP (RFC 9458) relay endpoint URL for blind shortlink unwrapping.
    pub probe_ohttp_relay_url: Option<String>,
    /// Optional OHTTP target gateway label / authority sent alongside oblivious probes.
    pub probe_ohttp_gateway: Option<String>,
    /// Blocks/strips or flags links triggering mixed-script IDN homograph checks under enterprise or strict policy.
    pub block_homograph_links: bool,
    /// Optional target browser binary or name used when acting as OS Default-Link Broker.
    pub broker_browser: Option<String>,
    /// Extra CLI arguments passed to the target browser (e.g. `--profile-directory=Work`).
    pub broker_browser_args: Vec<String>,
    /// Route unknown shortlinks or IDN homograph-warned URLs into an ephemeral/private browser window.
    pub broker_route_suspicious_ephemeral: bool,
    /// Per-domain browser or profile overrides evaluated before the default broker browser.
    pub broker_domain_profiles: Vec<DomainBrowserRule>,
    /// Optional explicit directory for local self-learning memory, PID lock, and logs.
    pub data_dir: Option<PathBuf>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            privacy_mode: PrivacyMode::BalancedHybrid,
            clipboard_scope: ClipboardScope::StandaloneAndEmbedded,
            notification_policy: NotificationPolicy::NotifyOnCleaned,
            preset: CleaningPreset::Balanced,
            strip_threshold: 0.62,
            uncertain_lower: 0.36,
            max_unwrap_depth: 10,
            probe_timeout_ms: 1_500,
            max_probe_html_bytes: 262_144,
            max_clipboard_bytes: 262_144,
            undo_capacity: 64,
            undo_ttl_secs: 900,
            persist_undo_history: false,
            cache_capacity: 10_000,
            strip_text_fragments: false,
            debug_unsafe_raw: false,
            auto_pause_sensitive_apps: true,
            paused_apps: Vec::new(),
            global_undo_hotkey: true,
            trusted_pack_pubkey_hex: None,
            probe_proxy_url: None,
            probe_ohttp_relay_url: None,
            probe_ohttp_gateway: None,
            block_homograph_links: false,
            broker_browser: None,
            broker_browser_args: Vec::new(),
            broker_route_suspicious_ephemeral: true,
            broker_domain_profiles: Vec::new(),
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
        if !(0.20..=0.995).contains(&self.strip_threshold) || self.strip_threshold.is_nan() {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "strip_threshold".to_owned(),
                reason: "must lie within [0.20, 0.995]".to_owned(),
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
        if let Some(ref proxy_raw) = self.probe_proxy_url {
            let trimmed = proxy_raw.trim();
            if !trimmed.is_empty() {
                let parsed =
                    Url::parse(trimmed).map_err(|err| ShuddhiError::InvalidConfiguration {
                        field: "probe_proxy_url".to_owned(),
                        reason: err.to_string(),
                    })?;
                if !matches!(
                    parsed.scheme(),
                    "socks5" | "socks5h" | "socks4" | "socks4a" | "http" | "https"
                ) || parsed.host_str().is_none()
                {
                    return Err(ShuddhiError::InvalidConfiguration {
                        field: "probe_proxy_url".to_owned(),
                        reason: "must use socks5://, socks5h://, http://, or https:// with a host"
                            .to_owned(),
                    });
                }
            }
        }
        if let Some(ref relay_raw) = self.probe_ohttp_relay_url {
            let trimmed = relay_raw.trim();
            if !trimmed.is_empty() {
                let parsed =
                    Url::parse(trimmed).map_err(|err| ShuddhiError::InvalidConfiguration {
                        field: "probe_ohttp_relay_url".to_owned(),
                        reason: err.to_string(),
                    })?;
                if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                    return Err(ShuddhiError::InvalidConfiguration {
                        field: "probe_ohttp_relay_url".to_owned(),
                        reason: "must use https:// or http:// with a host".to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolves the active local data directory across Windows, macOS, and Linux.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    #[cfg(feature = "native-fs")]
    pub fn resolved_data_dir(&self) -> PathBuf {
        if let Some(ref custom) = self.data_dir {
            return custom.clone();
        }
        dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join("shuddhi")
    }

    /// Applies a named cleaning preset to conformal thresholds and fragment behavior.
    pub fn apply_preset(&mut self, preset: CleaningPreset) {
        self.preset = preset;
        match preset {
            CleaningPreset::Conservative => {
                self.strip_threshold = 0.90;
                self.uncertain_lower = 0.50;
                self.strip_text_fragments = false;
            }
            CleaningPreset::Balanced => {
                self.strip_threshold = 0.62;
                self.uncertain_lower = 0.36;
                self.strip_text_fragments = false;
            }
            CleaningPreset::Strict | CleaningPreset::ShareReady => {
                self.strip_threshold = 0.55;
                self.uncertain_lower = 0.30;
                self.strip_text_fragments = true;
            }
        }
    }

    /// Resolves the optional signed delta rule pack file path (`rules.shuddhi`).
    #[cfg(feature = "native-fs")]
    pub fn rule_pack_path(&self) -> PathBuf {
        self.resolved_data_dir().join("rules.shuddhi")
    }

    /// Parses the configured trusted 64-hex Ed25519 rule-pack public key if set.
    pub fn parsed_pack_pubkey(&self) -> Result<Option<[u8; 32]>> {
        let Some(ref hex) = self.trusted_pack_pubkey_hex else {
            return Ok(None);
        };
        Self::parse_hex_32(hex, "trusted_pack_pubkey_hex").map(Some)
    }

    /// Parses a 64-character hexadecimal string into a fixed 32-byte key/seed array.
    pub fn parse_hex_32(hex: &str, field: &str) -> Result<[u8; 32]> {
        let trimmed = hex.trim();
        if trimmed.len() != 64 {
            return Err(ShuddhiError::InvalidConfiguration {
                field: field.to_owned(),
                reason: "must be 64 hexadecimal characters (32 bytes)".to_owned(),
            });
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
                ShuddhiError::InvalidConfiguration {
                    field: field.to_owned(),
                    reason: "invalid hexadecimal character".to_owned(),
                }
            })?;
        }
        Ok(out)
    }

    /// Resolves the runtime configuration JSON path inside the active data directory.
    #[cfg(feature = "native-fs")]
    pub fn config_file_path(&self) -> PathBuf {
        self.resolved_data_dir().join("settings.json")
    }

    /// Loads runtime preferences from disk if present, validating before returning.
    ///
    /// Time Complexity:  O(F) where F is settings file size.
    /// Space Complexity: O(F)
    #[cfg(feature = "native-fs")]
    pub fn load_or_default(explicit_data_dir: Option<&Path>) -> Result<Self> {
        let mut base = Self::default();
        if let Some(dir) = explicit_data_dir {
            base.data_dir = Some(dir.to_path_buf());
        }
        let path = base.config_file_path();
        if !exists_primary_or_backup(&path) {
            base.validate()?;
            return Ok(base);
        }
        let mut parsed: Self = read_and_parse_with_backup(&path, |raw| {
            serde_json::from_str::<Self>(raw).map_err(|err| err.to_string())
        })?;
        if let Some(dir) = explicit_data_dir {
            parsed.data_dir = Some(dir.to_path_buf());
        }
        if let Ok(Some(policy)) = super::policy::EnterprisePolicy::load_system_policy() {
            policy.apply_to_config(&mut parsed);
        }
        parsed.validate()?;
        Ok(parsed)
    }

    /// Persists validated runtime preferences atomically (`sync_all` + `.bak` + `rename`).
    ///
    /// Time Complexity:  O(F)
    /// Space Complexity: O(F)
    #[cfg(feature = "native-fs")]
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        let path = self.config_file_path();
        let serialized = serde_json::to_string_pretty(self).map_err(|err| {
            ShuddhiError::InvalidConfiguration {
                field: "settings.json".to_owned(),
                reason: err.to_string(),
            }
        })?;
        write_atomic_with_backup(&path, serialized.as_bytes())
    }
}
