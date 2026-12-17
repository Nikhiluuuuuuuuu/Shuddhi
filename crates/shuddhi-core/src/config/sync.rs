use serde::{Deserialize, Serialize};

use crate::error::Result;
#[cfg(feature = "native-fs")]
use crate::error::ShuddhiError;
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache};
use crate::time_util::now_epoch_secs;

use super::policy::EnterprisePolicy;
use super::runtime_config::{
    CleaningPreset, ClipboardScope, DomainBrowserRule, NotificationPolicy, PrivacyMode,
    RuntimeConfig,
};

/// Current schema version for portable TOML/JSON rule-and-profile sync bundles.
pub const PORTABLE_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Portable `(host, key)` functional override entry synced across user devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableOverrideEntry {
    pub host: String,
    pub key: String,
    #[serde(default)]
    pub verdict: Option<String>,
}

/// Self-contained, zero-cloud portable configuration and override bundle suitable for syncing
/// via Git, Syncthing, iCloud Drive, or shared workstation dotfiles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortableRuleBundle {
    pub schema_version: u32,
    pub exported_at_epoch_secs: u64,
    pub privacy_mode: PrivacyMode,
    pub clipboard_scope: ClipboardScope,
    pub notification_policy: NotificationPolicy,
    pub preset: CleaningPreset,
    pub strip_text_fragments: bool,
    pub auto_pause_sensitive_apps: bool,
    pub paused_apps: Vec<String>,
    pub probe_proxy_url: Option<String>,
    pub probe_ohttp_relay_url: Option<String>,
    pub broker_browser: Option<String>,
    pub broker_browser_args: Vec<String>,
    pub broker_route_suspicious_ephemeral: bool,
    pub broker_domain_profiles: Vec<DomainBrowserRule>,
    pub user_overrides: Vec<PortableOverrideEntry>,
}

impl Default for PortableRuleBundle {
    fn default() -> Self {
        Self {
            schema_version: PORTABLE_BUNDLE_SCHEMA_VERSION,
            exported_at_epoch_secs: 0,
            privacy_mode: PrivacyMode::BalancedHybrid,
            clipboard_scope: ClipboardScope::StandaloneAndEmbedded,
            notification_policy: NotificationPolicy::NotifyOnCleaned,
            preset: CleaningPreset::Balanced,
            strip_text_fragments: false,
            auto_pause_sensitive_apps: true,
            paused_apps: Vec::new(),
            probe_proxy_url: None,
            probe_ohttp_relay_url: None,
            broker_browser: None,
            broker_browser_args: Vec::new(),
            broker_route_suspicious_ephemeral: true,
            broker_domain_profiles: Vec::new(),
            user_overrides: Vec::new(),
        }
    }
}

impl PortableRuleBundle {
    /// Exports active user configuration and `UserUndoOverride`s into a deterministic portable bundle.
    ///
    /// Time Complexity:  O(E log E) where E = learned cache entries
    /// Space Complexity: O(E + R)
    pub fn from_runtime_state(config: &RuntimeConfig, cache: &LearningCache) -> Self {
        let mut overrides: Vec<PortableOverrideEntry> = cache
            .snapshot_entries()
            .into_iter()
            .filter(|e| e.source == LearnedSource::UserUndoOverride)
            .map(|e| PortableOverrideEntry {
                host: e.host,
                key: e.key,
                verdict: Some(match e.verdict {
                    LearnedVerdict::Functional => "functional".to_owned(),
                    LearnedVerdict::Tracking => "tracking".to_owned(),
                }),
            })
            .collect();
        overrides.sort_by(|a, b| a.host.cmp(&b.host).then(a.key.cmp(&b.key)));

        Self {
            schema_version: PORTABLE_BUNDLE_SCHEMA_VERSION,
            exported_at_epoch_secs: now_epoch_secs(),
            privacy_mode: config.privacy_mode,
            clipboard_scope: config.clipboard_scope,
            notification_policy: config.notification_policy,
            preset: config.preset,
            strip_text_fragments: config.strip_text_fragments,
            auto_pause_sensitive_apps: config.auto_pause_sensitive_apps,
            paused_apps: config.paused_apps.clone(),
            probe_proxy_url: config.probe_proxy_url.clone(),
            probe_ohttp_relay_url: config.probe_ohttp_relay_url.clone(),
            broker_browser: config.broker_browser.clone(),
            broker_browser_args: config.broker_browser_args.clone(),
            broker_route_suspicious_ephemeral: config.broker_route_suspicious_ephemeral,
            broker_domain_profiles: config.broker_domain_profiles.clone(),
            user_overrides: overrides,
        }
    }

    /// Imports bundle preferences & user overrides into active state, honoring any MDM policy lock.
    ///
    /// Time Complexity:  O(O + R) where O = overrides imported
    /// Space Complexity: O(O + R)
    pub fn apply_to_state(
        &self,
        config: &mut RuntimeConfig,
        cache: &mut LearningCache,
        policy: Option<&EnterprisePolicy>,
    ) -> Result<usize> {
        if self.schema_version == 0 || self.schema_version > PORTABLE_BUNDLE_SCHEMA_VERSION {
            return Err(crate::error::ShuddhiError::InvalidConfiguration {
                field: "schema_version".to_owned(),
                reason: format!(
                    "unsupported sync bundle schema version {}",
                    self.schema_version
                ),
            });
        }

        let locked = policy.is_some_and(|p| p.lock_user_overrides);
        if !locked {
            config.apply_preset(self.preset);
            config.privacy_mode = self.privacy_mode;
            config.clipboard_scope = self.clipboard_scope;
            config.notification_policy = self.notification_policy;
            config.strip_text_fragments = self.strip_text_fragments;
            config.auto_pause_sensitive_apps = self.auto_pause_sensitive_apps;
            config.paused_apps = self.paused_apps.clone();
            config.probe_proxy_url = self.probe_proxy_url.clone();
            config.probe_ohttp_relay_url = self.probe_ohttp_relay_url.clone();
            config.broker_browser = self.broker_browser.clone();
            config.broker_browser_args = self.broker_browser_args.clone();
            config.broker_route_suspicious_ephemeral = self.broker_route_suspicious_ephemeral;
            config.broker_domain_profiles = self.broker_domain_profiles.clone();
        }

        let mut applied_overrides = 0usize;
        for entry in &self.user_overrides {
            let host = entry.host.trim();
            let key = entry.key.trim();
            if host.is_empty() || key.is_empty() {
                continue;
            }
            let verdict = match entry
                .verdict
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("tracking") => LearnedVerdict::Tracking,
                _ => LearnedVerdict::Functional,
            };
            cache.record(host, key, verdict, LearnedSource::UserUndoOverride, 1.0);
            applied_overrides += 1;
        }

        if let Some(p) = policy {
            p.apply_to_config(config);
            p.seed_protected_params(cache);
        }
        config.validate()?;
        Ok(applied_overrides)
    }

    #[cfg(feature = "native-fs")]
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|err| ShuddhiError::StorageCorruption {
            path: "rules_sync.toml".to_owned(),
            reason: err.to_string(),
        })
    }

    #[cfg(feature = "native-fs")]
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        toml::from_str::<Self>(raw).map_err(|err| ShuddhiError::StorageCorruption {
            path: "rules_sync.toml".to_owned(),
            reason: err.to_string(),
        })
    }

    pub fn to_json_string(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            crate::error::ShuddhiError::StorageCorruption {
                path: "rules_sync.json".to_owned(),
                reason: err.to_string(),
            }
        })
    }

    pub fn from_json_str(raw: &str) -> Result<Self> {
        serde_json::from_str::<Self>(raw).map_err(|err| {
            crate::error::ShuddhiError::StorageCorruption {
                path: "rules_sync.json".to_owned(),
                reason: err.to_string(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_bundle_roundtrips_json_and_toml_with_mdm_policy_respect() {
        let mut cfg = RuntimeConfig::default();
        cfg.apply_preset(CleaningPreset::ShareReady);
        cfg.probe_proxy_url = Some("socks5h://127.0.0.1:9050".to_owned());
        let mut cache = LearningCache::in_memory(64);
        cache.record(
            "docs.example.org",
            "ref",
            LearnedVerdict::Functional,
            LearnedSource::UserUndoOverride,
            1.0,
        );

        let bundle = PortableRuleBundle::from_runtime_state(&cfg, &cache);
        let json = bundle.to_json_string().unwrap();
        let decoded_json = PortableRuleBundle::from_json_str(&json).unwrap();
        assert_eq!(decoded_json.user_overrides.len(), 1);
        assert_eq!(decoded_json.user_overrides[0].key, "ref");

        #[cfg(feature = "native-fs")]
        {
            let toml_text = bundle.to_toml_string().unwrap();
            let decoded_toml = PortableRuleBundle::from_toml_str(&toml_text).unwrap();
            assert_eq!(decoded_toml.preset, CleaningPreset::ShareReady);
            assert_eq!(
                decoded_toml.probe_proxy_url.as_deref(),
                Some("socks5h://127.0.0.1:9050")
            );
        }

        // Enterprise policy forcing StrictOffline must still hold after import.
        let policy = EnterprisePolicy {
            forced_privacy_mode: Some(PrivacyMode::StrictOffline),
            lock_user_overrides: false,
            ..Default::default()
        };
        let mut dst_cfg = RuntimeConfig::default();
        let mut dst_cache = LearningCache::in_memory(64);
        let count = decoded_json
            .apply_to_state(&mut dst_cfg, &mut dst_cache, Some(&policy))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(dst_cfg.privacy_mode, PrivacyMode::StrictOffline);
    }
}
