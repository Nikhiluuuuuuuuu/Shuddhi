use crate::core::config::EnterprisePolicy;
use crate::core::error::Result;

/// Loads the effective OS-wide Enterprise MDM policy, combining read-only filesystem
/// policy (`policy.toml`) with native Windows Group Policy Registry keys when present.
///
/// Time Complexity:  O(1) bounded file/registry lookup
/// Space Complexity: O(P)
pub fn load_effective_policy() -> Result<Option<EnterprisePolicy>> {
    let policy = EnterprisePolicy::load_system_policy()?;

    #[cfg(target_os = "windows")]
    if let Some(reg_policy) = read_windows_registry_policy() {
        let mut base = policy;
        let merged = match base.take() {
            Some(mut existing) => {
                if reg_policy.forced_privacy_mode.is_some() {
                    existing.forced_privacy_mode = reg_policy.forced_privacy_mode;
                }
                if reg_policy.forced_preset.is_some() {
                    existing.forced_preset = reg_policy.forced_preset;
                }
                if reg_policy.allow_probing.is_some() {
                    existing.allow_probing = reg_policy.allow_probing;
                }
                if reg_policy.lock_user_overrides {
                    existing.lock_user_overrides = true;
                }
                if reg_policy.block_homograph_links.is_some() {
                    existing.block_homograph_links = reg_policy.block_homograph_links;
                }
                if reg_policy.mandatory_pack_pubkey_hex.is_some() {
                    existing.mandatory_pack_pubkey_hex = reg_policy.mandatory_pack_pubkey_hex;
                }
                existing
                    .mandatory_blocked_domains
                    .extend(reg_policy.mandatory_blocked_domains);
                existing
            }
            None => reg_policy,
        };
        return Ok(Some(merged));
    }

    Ok(policy)
}

#[cfg(target_os = "windows")]
fn read_windows_registry_policy() -> Option<EnterprisePolicy> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    use crate::core::config::{CleaningPreset, PrivacyMode};

    for (root_hkey, root_label) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        let root = RegKey::predef(root_hkey);
        let Ok(key) = root.open_subkey(r"Software\Policies\Shuddhi") else {
            continue;
        };

        let mut policy = EnterprisePolicy {
            source_description: Some(format!(r"{root_label}\Software\Policies\Shuddhi")),
            ..Default::default()
        };

        if let Ok(mode) = key.get_value::<String, _>("ForcedPrivacyMode") {
            match mode.trim().to_ascii_lowercase().as_str() {
                "strict_offline" | "offline" => {
                    policy.forced_privacy_mode = Some(PrivacyMode::StrictOffline);
                }
                "balanced_hybrid" | "hybrid" => {
                    policy.forced_privacy_mode = Some(PrivacyMode::BalancedHybrid);
                }
                _ => {}
            }
        }
        if let Ok(preset) = key.get_value::<String, _>("ForcedPreset") {
            match preset.trim().to_ascii_lowercase().as_str() {
                "conservative" => policy.forced_preset = Some(CleaningPreset::Conservative),
                "balanced" => policy.forced_preset = Some(CleaningPreset::Balanced),
                "strict" => policy.forced_preset = Some(CleaningPreset::Strict),
                "share_ready" | "share-ready" => {
                    policy.forced_preset = Some(CleaningPreset::ShareReady);
                }
                _ => {}
            }
        }
        if let Ok(disable_probe) = key.get_value::<u32, _>("DisableProbing")
            && disable_probe != 0
        {
            policy.allow_probing = Some(false);
        }
        if let Ok(lock_val) = key.get_value::<u32, _>("LockUserOverrides") {
            policy.lock_user_overrides = lock_val != 0;
        }
        if let Ok(block_homo) = key.get_value::<u32, _>("BlockHomographLinks") {
            policy.block_homograph_links = Some(block_homo != 0);
        }
        if let Ok(pk) = key.get_value::<String, _>("MandatoryPackPubkeyHex")
            && !pk.trim().is_empty()
        {
            policy.mandatory_pack_pubkey_hex = Some(pk.trim().to_owned());
        }
        if let Ok(blocked) = key.get_value::<String, _>("MandatoryBlockedDomains") {
            policy.mandatory_blocked_domains = blocked
                .split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        return Some(policy);
    }

    None
}
