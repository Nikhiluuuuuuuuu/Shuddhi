use serde::{Deserialize, Serialize};

#[cfg(feature = "native-fs")]
use crate::error::{Result, ShuddhiError};
use crate::priors::domain_priors::host_is_or_subdomain;
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache};

use super::runtime_config::{CleaningPreset, PrivacyMode, RuntimeConfig};

/// Environment variable allowing deterministic policy override paths in tests and containers.
pub const POLICY_PATH_ENV: &str = "SHUDDHI_POLICY_PATH";

/// Parameter exempted from removal by corporate/enterprise MDM policy on a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedParamRule {
    pub domain: String,
    pub key: String,
}

/// Read-only Enterprise MDM / Administrator policy loaded from OS policy locations
/// (`/etc/shuddhi/policy.toml`, `/Library/Application Support/Shuddhi/policy.toml`,
/// `C:\ProgramData\Shuddhi\policy.toml`, or Windows Policy Registry keys).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnterprisePolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_description: Option<String>,
    /// Forces all endpoints to a mandatory privacy mode (`strict_offline` or `balanced_hybrid`).
    pub forced_privacy_mode: Option<PrivacyMode>,
    /// Forces a mandatory cleaning preset (`conservative`, `balanced`, `strict`, `share_ready`).
    pub forced_preset: Option<CleaningPreset>,
    /// Disables Layer 4 Clean-Probe HTTP verification when set to `Some(false)`.
    pub allow_probing: Option<bool>,
    /// Prevents end users from changing or bypassing policy settings via CLI/settings.json.
    pub lock_user_overrides: bool,
    /// Enforces IDN mixed-script homograph & punycode spoof blocking/quarantine alerts.
    pub block_homograph_links: Option<bool>,
    /// Forces global Undo shortcut availability when explicitly set.
    pub enforce_global_undo_hotkey: Option<bool>,
    /// Forces unknown shortlinks and homograph-warned URLs into ephemeral browser windows.
    pub force_suspicious_ephemeral_broker: Option<bool>,
    /// Mandatory trusted Ed25519 public key (64 hex chars) for rule-pack verification.
    pub mandatory_pack_pubkey_hex: Option<String>,
    /// Parameters guaranteed functional by admin policy across corporate SaaS/SSO domains.
    pub mandatory_protected_params: Vec<ProtectedParamRule>,
    /// Domains blocked under enterprise phishing/homograph policy.
    pub mandatory_blocked_domains: Vec<String>,
}

impl EnterprisePolicy {
    /// Parses an `EnterprisePolicy` from TOML content cleanly.
    ///
    /// Time Complexity:  O(|raw|)
    /// Space Complexity: O(|raw|)
    #[cfg(feature = "native-fs")]
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        toml::from_str::<Self>(raw).map_err(|err| ShuddhiError::InvalidConfiguration {
            field: "policy.toml".to_owned(),
            reason: err.to_string(),
        })
    }

    /// Serializes an `EnterprisePolicy` to canonical TOML text.
    #[cfg(feature = "native-fs")]
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|err| ShuddhiError::InvalidConfiguration {
            field: "policy.toml".to_owned(),
            reason: err.to_string(),
        })
    }

    /// Resolves candidate OS-level read-only policy file paths in precedence order.
    #[cfg(feature = "native-fs")]
    pub fn candidate_policy_paths() -> Vec<std::path::PathBuf> {
        let mut paths = Vec::new();
        if let Some(env_path) = std::env::var_os(POLICY_PATH_ENV)
            && !env_path.is_empty()
        {
            paths.push(std::path::PathBuf::from(env_path));
            return paths;
        }

        #[cfg(target_os = "windows")]
        {
            if let Some(program_data) = std::env::var_os("ProgramData") {
                paths.push(
                    std::path::PathBuf::from(program_data)
                        .join("Shuddhi")
                        .join("policy.toml"),
                );
            } else {
                paths.push(std::path::PathBuf::from(
                    r"C:\ProgramData\Shuddhi\policy.toml",
                ));
            }
        }
        #[cfg(target_os = "macos")]
        {
            paths.push(std::path::PathBuf::from(
                "/Library/Application Support/Shuddhi/policy.toml",
            ));
            paths.push(std::path::PathBuf::from(
                "/Library/Managed Preferences/dev.shuddhi.agent.toml",
            ));
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            paths.push(std::path::PathBuf::from("/etc/shuddhi/policy.toml"));
        }
        paths
    }

    /// Loads the first valid OS-wide MDM policy file if present.
    ///
    /// Returns `Ok(None)` cleanly when no MDM policy file exists on the host.
    #[cfg(feature = "native-fs")]
    pub fn load_system_policy() -> Result<Option<Self>> {
        for path in Self::candidate_policy_paths() {
            if path.is_file() {
                let raw =
                    std::fs::read_to_string(&path).map_err(|source| ShuddhiError::StorageIo {
                        path: path.display().to_string(),
                        source,
                    })?;
                let mut policy = Self::from_toml_str(&raw)?;
                policy.source_description = Some(path.display().to_string());
                return Ok(Some(policy));
            }
        }
        Ok(None)
    }

    /// Applies non-bypassable administrative policy constraints onto `RuntimeConfig`.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    pub fn apply_to_config(&self, config: &mut RuntimeConfig) {
        if let Some(preset) = self.forced_preset {
            config.apply_preset(preset);
        }
        if let Some(mode) = self.forced_privacy_mode {
            config.privacy_mode = mode;
        }
        if self.allow_probing == Some(false) {
            config.privacy_mode = PrivacyMode::StrictOffline;
        }
        if let Some(block_homo) = self.block_homograph_links {
            config.block_homograph_links = block_homo;
        }
        if let Some(hotkey) = self.enforce_global_undo_hotkey {
            config.global_undo_hotkey = hotkey;
        }
        if let Some(ephemeral) = self.force_suspicious_ephemeral_broker {
            config.broker_route_suspicious_ephemeral = ephemeral;
        }
        if let Some(ref pk) = self.mandatory_pack_pubkey_hex
            && !pk.trim().is_empty()
        {
            config.trusted_pack_pubkey_hex = Some(pk.trim().to_owned());
        }
    }

    /// Registers mandatory admin-protected parameters into `LearningCache` so no local heuristic
    /// or downloaded rule pack can ever strip protected corporate parameters.
    ///
    /// Time Complexity:  O(M) where M = `mandatory_protected_params.len()`
    /// Space Complexity: O(M)
    pub fn seed_protected_params(&self, cache: &mut LearningCache) {
        for entry in &self.mandatory_protected_params {
            if !entry.domain.trim().is_empty() && !entry.key.trim().is_empty() {
                cache.record(
                    entry.domain.trim(),
                    entry.key.trim(),
                    LearnedVerdict::Functional,
                    LearnedSource::UserUndoOverride,
                    1.0,
                );
            }
        }
    }

    /// Checks whether `host` matches a mandatory enterprise blocked domain or subdomain.
    ///
    /// Time Complexity:  O(B) where B = `mandatory_blocked_domains.len()`
    /// Space Complexity: O(1)
    pub fn is_domain_blocked(&self, host: &str) -> bool {
        self.mandatory_blocked_domains
            .iter()
            .filter(|d| !d.trim().is_empty())
            .any(|blocked| host_is_or_subdomain(host, blocked.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enterprise_policy_clamps_runtime_config_and_protects_corporate_params() {
        let toml_raw = r#"
forced_privacy_mode = "strict_offline"
forced_preset = "conservative"
lock_user_overrides = true
block_homograph_links = true
mandatory_blocked_domains = ["evil-phish.example"]

[[mandatory_protected_params]]
domain = "sso.corp.example"
key = "tenant"
"#;

        #[cfg(feature = "native-fs")]
        let policy = EnterprisePolicy::from_toml_str(toml_raw).expect("valid policy toml");
        #[cfg(not(feature = "native-fs"))]
        let policy = EnterprisePolicy::default();

        let mut cfg = RuntimeConfig {
            privacy_mode: PrivacyMode::BalancedHybrid,
            block_homograph_links: false,
            ..Default::default()
        };
        policy.apply_to_config(&mut cfg);
        assert_eq!(cfg.privacy_mode, PrivacyMode::StrictOffline);
        assert_eq!(cfg.preset, CleaningPreset::Conservative);
        assert!(cfg.block_homograph_links);
        assert!(policy.is_domain_blocked("sub.evil-phish.example"));
        assert!(!policy.is_domain_blocked("not-evil-phish.example"));

        let mut cache = LearningCache::in_memory(32);
        policy.seed_protected_params(&mut cache);
        assert!(
            cache
                .lookup("login.sso.corp.example", "tenant")
                .is_some_and(|e| e.verdict == LearnedVerdict::Functional)
        );
    }
}
