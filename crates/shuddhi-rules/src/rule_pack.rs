use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "native-fs")]
use std::fs;
#[cfg(feature = "native-fs")]
use std::path::Path;

use shuddhi_core::error::{Result, ShuddhiError};
use shuddhi_core::priors::domain_priors::host_is_or_subdomain;
use shuddhi_core::priors::{DomainPriorAction, ExternalRuleEvaluator};
use shuddhi_core::text::{extract_etld_plus_one, with_lower_ascii};
use shuddhi_core::time_util::now_epoch_secs;

use crate::ed25519::{ed25519_public_key_from_seed, sign_ed25519, verify_ed25519};

const PACK_MAGIC: &[u8; 8] = b"SHUDDHI1";
const PACK_VERSION: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 8 + 32 + 64 + 4; // 120 bytes

/// Supported external tracking rule formats compiled into binary delta packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSourceFormat {
    Auto,
    ClearUrls,
    BraveQueryFilter,
    AdGuardRemoveParam,
}

/// Host matching scope for a compiled rule-pack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RuleScope {
    ExactHost = 0,
    EtldOrSubdomain = 1,
    Global = 2,
}

impl RuleScope {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::ExactHost),
            1 => Some(Self::EtldOrSubdomain),
            2 => Some(Self::Global),
            _ => None,
        }
    }
}

/// Key matching mode for a compiled rule-pack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyMatchKind {
    Exact = 0,
    Prefix = 1,
}

impl KeyMatchKind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Exact),
            1 => Some(Self::Prefix),
            _ => None,
        }
    }
}

/// Single normalized rule compiled from ClearURLs, Brave, AdGuard, or uBlock Origin lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CompiledRule {
    pub scope: RuleScope,
    pub domain: String,
    pub key_kind: KeyMatchKind,
    pub key_pattern: String,
    pub action: DomainPriorActionNorm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DomainPriorActionNorm {
    Protect = 0,
    Strip = 1,
}

impl DomainPriorActionNorm {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Protect),
            1 => Some(Self::Strip),
            _ => None,
        }
    }

    fn to_prior_action(self) -> DomainPriorAction {
        match self {
            Self::Protect => DomainPriorAction::Protect,
            Self::Strip => DomainPriorAction::Strip,
        }
    }
}

/// Cryptographically signed, zero-regex binary rule index loaded alongside the engine.
#[derive(Debug, Clone, Default)]
pub struct RulePack {
    pub version: u32,
    pub created_epoch_secs: u64,
    pub signer_pubkey: [u8; 32],
    pub rule_count: usize,
    exact_host_rules: HashMap<String, Vec<(KeyMatchKind, String, DomainPriorAction)>>,
    domain_tree_rules: HashMap<String, Vec<(KeyMatchKind, String, DomainPriorAction)>>,
    global_exact: HashMap<String, DomainPriorAction>,
    global_prefixes: Vec<(String, DomainPriorAction)>,
}

impl RulePack {
    /// Compiles external filter lists into a deduplicated, sorted, Ed25519-signed binary delta pack.
    ///
    /// Time Complexity:  O(R log R) where R = compiled rule count
    /// Space Complexity: O(R)
    pub fn compile_signed_bytes(
        rules: &[CompiledRule],
        signing_seed: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let mut dedup: BTreeMap<(u8, String, u8, String), DomainPriorActionNorm> = BTreeMap::new();
        for rule in rules {
            let domain = rule.domain.trim().to_ascii_lowercase();
            let key = rule.key_pattern.trim().to_ascii_lowercase();
            if key.is_empty() || (rule.scope != RuleScope::Global && domain.is_empty()) {
                continue;
            }
            let slot_key = (rule.scope as u8, domain, rule.key_kind as u8, key);
            // Protect rules always take precedence over Strip rules on identical selectors.
            match dedup.get(&slot_key) {
                Some(DomainPriorActionNorm::Protect) => {}
                _ => {
                    dedup.insert(slot_key, rule.action);
                }
            }
        }

        let mut payload = Vec::with_capacity(dedup.len() * 24);
        for ((scope, domain, key_kind, key_pat), action) in &dedup {
            let dom_bytes = domain.as_bytes();
            let key_bytes = key_pat.as_bytes();
            if dom_bytes.len() > u16::MAX as usize || key_bytes.len() > u16::MAX as usize {
                return Err(ShuddhiError::InvalidConfiguration {
                    field: "rule_pack".to_owned(),
                    reason: "rule domain/key exceeds u16 length limit".to_owned(),
                });
            }
            payload.push(*action as u8);
            payload.push(*scope);
            payload.push(*key_kind);
            payload.extend_from_slice(&(dom_bytes.len() as u16).to_le_bytes());
            payload.extend_from_slice(&(key_bytes.len() as u16).to_le_bytes());
            payload.extend_from_slice(dom_bytes);
            payload.extend_from_slice(key_bytes);
        }

        let created_at = now_epoch_secs();
        let rule_count = dedup.len() as u32;
        let derived_pubkey = ed25519_public_key_from_seed(signing_seed);
        let signed_body = build_signed_message(
            PACK_VERSION,
            created_at,
            &derived_pubkey,
            rule_count,
            &payload,
        );
        let (pubkey, sig) = sign_ed25519(signing_seed, &signed_body);

        let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
        out.extend_from_slice(PACK_MAGIC);
        out.extend_from_slice(&PACK_VERSION.to_le_bytes());
        out.extend_from_slice(&created_at.to_le_bytes());
        out.extend_from_slice(&pubkey);
        out.extend_from_slice(&sig);
        out.extend_from_slice(&rule_count.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Parses and cryptographically verifies a signed binary delta pack against `expected_pubkey`.
    ///
    /// Time Complexity:  O(|bytes| + R)
    /// Space Complexity: O(R)
    pub fn from_verified_bytes(bytes: &[u8], expected_pubkey: Option<&[u8; 32]>) -> Result<Self> {
        if bytes.len() < HEADER_LEN || &bytes[..8] != PACK_MAGIC {
            return Err(ShuddhiError::StorageCorruption {
                path: "rule_pack".to_owned(),
                reason: "invalid rule-pack magic header".to_owned(),
            });
        }

        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
        if version != PACK_VERSION {
            return Err(ShuddhiError::StorageCorruption {
                path: "rule_pack".to_owned(),
                reason: format!("unsupported rule-pack version {version}"),
            });
        }

        let created_epoch_secs = u64::from_le_bytes(bytes[12..20].try_into().unwrap_or([0; 8]));
        let mut signer_pubkey = [0u8; 32];
        signer_pubkey.copy_from_slice(&bytes[20..52]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[52..116]);
        let rule_count = u32::from_le_bytes(bytes[116..120].try_into().unwrap_or([0; 4])) as usize;
        let payload = &bytes[120..];

        if let Some(trusted_pk) = expected_pubkey
            && &signer_pubkey != trusted_pk
        {
            return Err(ShuddhiError::StorageCorruption {
                path: "rule_pack".to_owned(),
                reason: "rule-pack signer public key does not match trusted key".to_owned(),
            });
        }

        let signed_msg = build_signed_message(
            version,
            created_epoch_secs,
            &signer_pubkey,
            rule_count as u32,
            payload,
        );
        if !verify_ed25519(&signer_pubkey, &signed_msg, &signature) {
            return Err(ShuddhiError::StorageCorruption {
                path: "rule_pack".to_owned(),
                reason: "Ed25519 signature verification failed on rule pack".to_owned(),
            });
        }

        let mut pack = Self {
            version,
            created_epoch_secs,
            signer_pubkey,
            rule_count,
            ..Default::default()
        };

        let mut cursor = 0usize;
        for _ in 0..rule_count {
            if cursor + 7 > payload.len() {
                return Err(ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "truncated rule entry header".to_owned(),
                });
            }
            let action = DomainPriorActionNorm::from_byte(payload[cursor])
                .ok_or_else(|| ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "invalid rule action byte".to_owned(),
                })?
                .to_prior_action();
            let scope = RuleScope::from_byte(payload[cursor + 1]).ok_or_else(|| {
                ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "invalid rule scope byte".to_owned(),
                }
            })?;
            let key_kind = KeyMatchKind::from_byte(payload[cursor + 2]).ok_or_else(|| {
                ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "invalid rule key match kind".to_owned(),
                }
            })?;
            let dom_len =
                u16::from_le_bytes(payload[cursor + 3..cursor + 5].try_into().unwrap_or([0; 2]))
                    as usize;
            let key_len =
                u16::from_le_bytes(payload[cursor + 5..cursor + 7].try_into().unwrap_or([0; 2]))
                    as usize;
            cursor += 7;

            if cursor + dom_len + key_len > payload.len() {
                return Err(ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "truncated rule entry body".to_owned(),
                });
            }
            let domain = std::str::from_utf8(&payload[cursor..cursor + dom_len])
                .map_err(|e| ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: e.to_string(),
                })?
                .to_owned();
            cursor += dom_len;
            let key_pat = std::str::from_utf8(&payload[cursor..cursor + key_len])
                .map_err(|e| ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: e.to_string(),
                })?
                .to_owned();
            cursor += key_len;

            match scope {
                RuleScope::ExactHost => {
                    pack.exact_host_rules
                        .entry(domain)
                        .or_default()
                        .push((key_kind, key_pat, action));
                }
                RuleScope::EtldOrSubdomain => {
                    pack.domain_tree_rules
                        .entry(domain)
                        .or_default()
                        .push((key_kind, key_pat, action));
                }
                RuleScope::Global => match key_kind {
                    KeyMatchKind::Exact => {
                        pack.global_exact.insert(key_pat, action);
                    }
                    KeyMatchKind::Prefix => {
                        pack.global_prefixes.push((key_pat, action));
                    }
                },
            }
        }

        if cursor != payload.len() {
            return Err(ShuddhiError::StorageCorruption {
                path: "rule_pack".to_owned(),
                reason: "trailing unread bytes in rule pack".to_owned(),
            });
        }

        Ok(pack)
    }

    /// Loads and verifies a signed binary pack from disk.
    #[cfg(feature = "native-fs")]
    pub fn load_verified_file(path: &Path, expected_pubkey: Option<&[u8; 32]>) -> Result<Self> {
        let bytes = fs::read(path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_verified_bytes(&bytes, expected_pubkey)
    }

    /// Evaluates `(host, key)` against compiled signed rules using `eTLD+1` matching.
    ///
    /// Time Complexity:  O(1) hash lookup on host/key + O(P_host) prefix matches for host
    /// Space Complexity: O(1) stack scratch
    pub fn evaluate(&self, host: &str, key: &str) -> Option<DomainPriorAction> {
        if self.rule_count == 0 || host.is_empty() || key.is_empty() {
            return None;
        }
        let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let etld = extract_etld_plus_one(&norm_host);

        with_lower_ascii(key, |k| {
            if let Some(list) = self.exact_host_rules.get(&norm_host)
                && let Some(act) = eval_rule_list(list, k)
            {
                return Some(act);
            }

            if let Some(list) = self.domain_tree_rules.get(&etld)
                && let Some(act) = eval_rule_list(list, k)
            {
                return Some(act);
            }
            if norm_host != etld
                && let Some(list) = self.domain_tree_rules.get(&norm_host)
                && let Some(act) = eval_rule_list(list, k)
            {
                return Some(act);
            }
            for (dom, list) in &self.domain_tree_rules {
                if dom != &etld
                    && dom != &norm_host
                    && host_is_or_subdomain(&norm_host, dom)
                    && let Some(act) = eval_rule_list(list, k)
                {
                    return Some(act);
                }
            }

            if let Some(&act) = self.global_exact.get(k) {
                return Some(act);
            }
            let mut found_strip = false;
            for (prefix, act) in &self.global_prefixes {
                if k.starts_with(prefix) {
                    if *act == DomainPriorAction::Protect {
                        return Some(DomainPriorAction::Protect);
                    }
                    found_strip = true;
                }
            }
            if found_strip {
                Some(DomainPriorAction::Strip)
            } else {
                None
            }
        })
    }

    /// Exports normalized rules stored in the verified pack for browser DNR or audit inspection.
    ///
    /// Time Complexity:  O(R)
    /// Space Complexity: O(R)
    pub fn to_compiled_rules(&self) -> Vec<CompiledRule> {
        let mut out = Vec::with_capacity(self.rule_count);
        for (domain, list) in &self.exact_host_rules {
            for (kind, key_pat, action) in list {
                out.push(CompiledRule {
                    scope: RuleScope::ExactHost,
                    domain: domain.clone(),
                    key_kind: *kind,
                    key_pattern: key_pat.clone(),
                    action: action_to_norm(*action),
                });
            }
        }
        for (domain, list) in &self.domain_tree_rules {
            for (kind, key_pat, action) in list {
                out.push(CompiledRule {
                    scope: RuleScope::EtldOrSubdomain,
                    domain: domain.clone(),
                    key_kind: *kind,
                    key_pattern: key_pat.clone(),
                    action: action_to_norm(*action),
                });
            }
        }
        for (key_pat, action) in &self.global_exact {
            out.push(CompiledRule {
                scope: RuleScope::Global,
                domain: String::new(),
                key_kind: KeyMatchKind::Exact,
                key_pattern: key_pat.clone(),
                action: action_to_norm(*action),
            });
        }
        for (key_pat, action) in &self.global_prefixes {
            out.push(CompiledRule {
                scope: RuleScope::Global,
                domain: String::new(),
                key_kind: KeyMatchKind::Prefix,
                key_pattern: key_pat.clone(),
                action: action_to_norm(*action),
            });
        }
        out
    }
}

impl ExternalRuleEvaluator for RulePack {
    fn evaluate(&self, host: &str, key: &str) -> Option<DomainPriorAction> {
        RulePack::evaluate(self, host, key)
    }
}

fn action_to_norm(action: DomainPriorAction) -> DomainPriorActionNorm {
    match action {
        DomainPriorAction::Protect => DomainPriorActionNorm::Protect,
        DomainPriorAction::Strip => DomainPriorActionNorm::Strip,
    }
}

fn eval_rule_list(
    list: &[(KeyMatchKind, String, DomainPriorAction)],
    lower_key: &str,
) -> Option<DomainPriorAction> {
    let mut strip_match = false;
    for (kind, pat, action) in list {
        let matched = match kind {
            KeyMatchKind::Exact => lower_key == pat,
            KeyMatchKind::Prefix => lower_key.starts_with(pat),
        };
        if matched {
            if *action == DomainPriorAction::Protect {
                return Some(DomainPriorAction::Protect);
            }
            strip_match = true;
        }
    }
    if strip_match {
        Some(DomainPriorAction::Strip)
    } else {
        None
    }
}

fn build_signed_message(
    version: u32,
    created_at: u64,
    pubkey: &[u8; 32],
    rule_count: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(8 + 4 + 8 + 32 + 4 + payload.len());
    msg.extend_from_slice(PACK_MAGIC);
    msg.extend_from_slice(&version.to_le_bytes());
    msg.extend_from_slice(&created_at.to_le_bytes());
    msg.extend_from_slice(pubkey);
    msg.extend_from_slice(&rule_count.to_le_bytes());
    msg.extend_from_slice(payload);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_external_rules;

    #[test]
    fn external_formats_compile_sign_verify_and_evaluate_cleanly() {
        let clearurls = r#"{
            "providers": {
                "globalRules": {
                    "urlPattern": ".*",
                    "rules": ["utm_[a-z_]+", "gbraid"]
                },
                "youtube": {
                    "urlPattern": "^https?:\\/\\/(?:www\\.)?youtube\\.com\\/",
                    "rules": ["si", "pp"]
                }
            }
        }"#;
        let brave = r#"[
            {"include": ["*://*.shop.example.co.uk/*"], "params": ["aff_track", "ref_src"]}
        ]"#;
        let adguard = "\
||news.example.org^$removeparam=share_tok\n\
@@||news.example.org^$removeparam=share_tok\n\
||blog.example.net^$removeparam=/^trk_/\n\
$removeparam=fb_action_ids\n";

        let mut rules = parse_external_rules(clearurls, RuleSourceFormat::Auto).unwrap();
        rules.extend(parse_external_rules(brave, RuleSourceFormat::Auto).unwrap());
        rules.extend(parse_external_rules(adguard, RuleSourceFormat::Auto).unwrap());

        let seed: [u8; 32] = [0x42; 32];
        let pubkey = ed25519_public_key_from_seed(&seed);
        let packed = RulePack::compile_signed_bytes(&rules, &seed).unwrap();

        let loaded = RulePack::from_verified_bytes(&packed, Some(&pubkey)).unwrap();
        assert_eq!(
            loaded.evaluate("m.youtube.com", "si"),
            Some(DomainPriorAction::Strip)
        );
        assert_eq!(
            loaded.evaluate("checkout.shop.example.co.uk", "aff_track"),
            Some(DomainPriorAction::Strip)
        );
        assert_eq!(
            loaded.evaluate("news.example.org", "share_tok"),
            Some(DomainPriorAction::Protect)
        );
        assert_eq!(
            loaded.evaluate("blog.example.net", "trk_campaign_9"),
            Some(DomainPriorAction::Strip)
        );
        assert_eq!(
            loaded.evaluate("any.example.com", "utm_custom_tag"),
            Some(DomainPriorAction::Strip)
        );
        assert_eq!(
            loaded.evaluate("any.example.com", "fb_action_ids"),
            Some(DomainPriorAction::Strip)
        );

        let mut tampered = packed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(RulePack::from_verified_bytes(&tampered, Some(&pubkey)).is_err());

        let wrong_pk: [u8; 32] = [0x99; 32];
        assert!(RulePack::from_verified_bytes(&packed, Some(&wrong_pk)).is_err());
    }
}
