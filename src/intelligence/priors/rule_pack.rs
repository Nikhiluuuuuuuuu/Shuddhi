use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::core::error::{Result, ShuddhiError};
use crate::core::text::{extract_etld_plus_one, with_lower_ascii};

use super::domain_priors::{DomainPriorAction, host_is_or_subdomain};
use super::ed25519::{sign_ed25519, verify_ed25519};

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

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rule_count = dedup.len() as u32;
        let derived_pubkey = super::ed25519::ed25519_public_key_from_seed(signing_seed);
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
    /// If `expected_pubkey` is `Some(pk)`, the pack's embedded signer key must match `pk`
    /// and verify under Ed25519. If `None`, it verifies self-consistency against the embedded key.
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

        if let Some(trusted_pk) = expected_pubkey {
            if &signer_pubkey != trusted_pk {
                return Err(ShuddhiError::StorageCorruption {
                    path: "rule_pack".to_owned(),
                    reason: "rule-pack signer public key does not match trusted key".to_owned(),
                });
            }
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
    pub fn load_verified_file(path: &Path, expected_pubkey: Option<&[u8; 32]>) -> Result<Self> {
        let bytes = fs::read(path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_verified_bytes(&bytes, expected_pubkey)
    }

    /// Evaluates `(host, key)` against compiled signed rules using `eTLD+1` matching.
    ///
    /// Precedence: `Protect` overrides `Strip`; host-specific rules precede global rules.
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
            // 1. Exact host rules
            if let Some(list) = self.exact_host_rules.get(&norm_host) {
                if let Some(act) = eval_rule_list(list, k) {
                    return Some(act);
                }
            }

            // 2. Domain-tree (`eTLD+1` or parent domain) rules
            if let Some(list) = self.domain_tree_rules.get(&etld) {
                if let Some(act) = eval_rule_list(list, k) {
                    return Some(act);
                }
            }
            if norm_host != etld {
                if let Some(list) = self.domain_tree_rules.get(&norm_host) {
                    if let Some(act) = eval_rule_list(list, k) {
                        return Some(act);
                    }
                }
            }
            for (dom, list) in &self.domain_tree_rules {
                if dom != &etld && dom != &norm_host && host_is_or_subdomain(&norm_host, dom) {
                    if let Some(act) = eval_rule_list(list, k) {
                        return Some(act);
                    }
                }
            }

            // 3. Global exact & prefix rules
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

// ============================================================================
// External Corpus Parsers (ClearURLs JSON, Brave clean-urls.json, AdGuard/uBlock)
// ============================================================================

/// Parses external rule text in ClearURLs, Brave Query Filter, or AdGuard/uBlock `$removeparam` format.
///
/// Time Complexity:  O(|input|)
/// Space Complexity: O(R)
pub fn parse_external_rules(input: &str, format: RuleSourceFormat) -> Result<Vec<CompiledRule>> {
    let resolved_format = match format {
        RuleSourceFormat::Auto => detect_rule_format(input),
        other => other,
    };

    match resolved_format {
        RuleSourceFormat::ClearUrls => parse_clearurls_json(input),
        RuleSourceFormat::BraveQueryFilter => parse_brave_json(input),
        RuleSourceFormat::AdGuardRemoveParam | RuleSourceFormat::Auto => {
            Ok(parse_adguard_removeparam_lines(input))
        }
    }
}

fn detect_rule_format(input: &str) -> RuleSourceFormat {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') && trimmed.contains("\"providers\"") {
        RuleSourceFormat::ClearUrls
    } else if trimmed.starts_with('[') && trimmed.contains("\"params\"") {
        RuleSourceFormat::BraveQueryFilter
    } else {
        RuleSourceFormat::AdGuardRemoveParam
    }
}

fn parse_clearurls_json(input: &str) -> Result<Vec<CompiledRule>> {
    let root: Value = serde_json::from_str(input).map_err(|e| ShuddhiError::StorageCorruption {
        path: "clearurls.json".to_owned(),
        reason: e.to_string(),
    })?;
    let Some(providers) = root.get("providers").and_then(|v| v.as_object()) else {
        return Err(ShuddhiError::StorageCorruption {
            path: "clearurls.json".to_owned(),
            reason: "missing 'providers' object".to_owned(),
        });
    };

    let mut out = Vec::new();
    for (provider_name, cfg) in providers {
        let domains = cfg
            .get("urlPattern")
            .and_then(|v| v.as_str())
            .map(extract_domains_from_regex_pattern)
            .unwrap_or_default();
        let is_global =
            provider_name.eq_ignore_ascii_case("globalRules") || domains.iter().any(|d| d == "*");

        for field in ["rules", "referralMarketing"] {
            let Some(arr) = cfg.get(field).and_then(|v| v.as_array()) else {
                continue;
            };
            for item in arr {
                let Some(raw_pat) = item.as_str() else {
                    continue;
                };
                if let Some((kind, pat)) = simplify_param_pattern(raw_pat) {
                    if is_global || domains.is_empty() {
                        if is_global {
                            out.push(CompiledRule {
                                scope: RuleScope::Global,
                                domain: String::new(),
                                key_kind: kind,
                                key_pattern: pat,
                                action: DomainPriorActionNorm::Strip,
                            });
                        }
                    } else {
                        for dom in &domains {
                            out.push(CompiledRule {
                                scope: RuleScope::EtldOrSubdomain,
                                domain: dom.clone(),
                                key_kind: kind,
                                key_pattern: pat.clone(),
                                action: DomainPriorActionNorm::Strip,
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_brave_json(input: &str) -> Result<Vec<CompiledRule>> {
    let items: Vec<Value> =
        serde_json::from_str(input).map_err(|e| ShuddhiError::StorageCorruption {
            path: "brave-clean-urls.json".to_owned(),
            reason: e.to_string(),
        })?;
    let mut out = Vec::new();

    for entry in items {
        let Some(params) = entry.get("params").and_then(|v| v.as_array()) else {
            continue;
        };
        let includes: Vec<String> = entry
            .get("include")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(extract_domain_from_match_pattern)
                    .collect()
            })
            .unwrap_or_default();

        let is_global = includes.is_empty() || includes.iter().any(|d| d == "*");
        for p in params {
            let Some(raw_p) = p.as_str() else {
                continue;
            };
            let Some((kind, pat)) = simplify_param_pattern(raw_p) else {
                continue;
            };
            if is_global {
                out.push(CompiledRule {
                    scope: RuleScope::Global,
                    domain: String::new(),
                    key_kind: kind,
                    key_pattern: pat,
                    action: DomainPriorActionNorm::Strip,
                });
            } else {
                for dom in &includes {
                    if !dom.is_empty() {
                        out.push(CompiledRule {
                            scope: RuleScope::EtldOrSubdomain,
                            domain: dom.clone(),
                            key_kind: kind,
                            key_pattern: pat.clone(),
                            action: DomainPriorActionNorm::Strip,
                        });
                    }
                }
            }
        }
    }

    Ok(out)
}

fn parse_adguard_removeparam_lines(input: &str) -> Vec<CompiledRule> {
    let mut out = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let (is_exception, body) = if let Some(rest) = line.strip_prefix("@@") {
            (true, rest)
        } else {
            (false, line)
        };
        let Some((rule_part, opts_part)) = body.split_once('$') else {
            continue;
        };

        let mut removeparam_val: Option<&str> = None;
        for opt in opts_part.split(',') {
            let trimmed = opt.trim();
            if let Some(val) = trimmed.strip_prefix("removeparam=") {
                removeparam_val = Some(val.trim());
                break;
            }
        }
        let Some(raw_param) = removeparam_val else {
            continue;
        };
        if raw_param.is_empty() {
            continue;
        }

        let (action, clean_param) = if let Some(neg) = raw_param.strip_prefix('~') {
            (DomainPriorActionNorm::Protect, neg)
        } else if is_exception {
            (DomainPriorActionNorm::Protect, raw_param)
        } else {
            (DomainPriorActionNorm::Strip, raw_param)
        };

        let Some((kind, pat)) = simplify_adguard_param(clean_param) else {
            continue;
        };

        let domain = extract_domain_from_abp_selector(rule_part);
        let (scope, dom_str) = if domain.is_empty() {
            (RuleScope::Global, String::new())
        } else {
            (RuleScope::EtldOrSubdomain, domain)
        };
        out.push(CompiledRule {
            scope,
            domain: dom_str,
            key_kind: kind,
            key_pattern: pat,
            action,
        });
    }
    out
}

fn simplify_adguard_param(raw: &str) -> Option<(KeyMatchKind, String)> {
    // Handle `/^utm_/` or `/^utm_[a-z_]+$/i` regex-style prefixes as safe prefix rules.
    if raw.starts_with('/') {
        let stripped = raw.trim_start_matches('/').split('/').next().unwrap_or("");
        if let Some(prefix_body) = stripped.strip_prefix('^') {
            if !prefix_body.ends_with('$')
                && !prefix_body.contains('=')
                && prefix_body.len() >= 3
                && prefix_body.bytes().all(is_valid_key_char)
            {
                return Some((KeyMatchKind::Prefix, prefix_body.to_ascii_lowercase()));
            }
            return simplify_param_pattern(prefix_body);
        }
        return simplify_param_pattern(stripped);
    }
    // Literal or `key=val` (`key` part before `=`).
    let key_only = raw.split('=').next().unwrap_or(raw).trim();
    simplify_param_pattern(key_only)
}

fn simplify_param_pattern(raw: &str) -> Option<(KeyMatchKind, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Recognizes literal keys (`fbclid`) and prefix wildcards (`utm_[a-z_]+`, `pf_rd_.*`, `utm_*`).
    for marker in ['[', '.', '*', '(', '\\'] {
        if let Some(pos) = trimmed.find(marker) {
            let prefix = trimmed[..pos].to_ascii_lowercase();
            if prefix.len() >= 3 && prefix.bytes().all(is_valid_key_char) {
                return Some((KeyMatchKind::Prefix, prefix));
            }
            return None;
        }
    }
    let clean = trimmed.trim_end_matches('$').to_ascii_lowercase();
    if !clean.is_empty() && clean.bytes().all(is_valid_key_char) {
        Some((KeyMatchKind::Exact, clean))
    } else {
        None
    }
}

fn is_valid_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn extract_domains_from_regex_pattern(pattern: &str) -> Vec<String> {
    // Handles common ClearURLs regexes such as `^https?:\/\/(?:[a-z0-9-]+\.)*?youtube\.com`
    // or `^https?:\/\/example\.org\/`.
    if pattern == ".*" || pattern == "^https?:\\/\\/.*$" {
        return vec!["*".to_owned()];
    }
    let unescaped = pattern.replace("\\/", "/").replace("\\.", ".");
    let after_scheme = unescaped
        .split("://")
        .nth(1)
        .unwrap_or(&unescaped)
        .trim_start_matches("(?:[a-z0-9-]+.)*?")
        .trim_start_matches("(?:[a-z0-9-]+.)*")
        .trim_start_matches("(?:www.)?")
        .trim_start_matches("www.");

    let host_part = after_scheme
        .split(['/', '?', '$'])
        .next()
        .unwrap_or("")
        .trim();

    // Handle alternations like `(youtube\.com|youtu\.be)`
    let inner = host_part.trim_start_matches('(').trim_end_matches(')');
    let mut domains = Vec::new();
    for alt in inner.split('|') {
        let candidate = alt
            .trim()
            .trim_start_matches("?:")
            .trim_start_matches("www.")
            .to_ascii_lowercase();
        if candidate.contains('.')
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            domains.push(extract_etld_plus_one(&candidate));
        }
    }
    domains
}

fn extract_domain_from_match_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim();
    if trimmed == "*://*/*" || trimmed == "*" {
        return "*".to_owned();
    }
    let after_scheme = trimmed.split("://").nth(1).unwrap_or(trimmed);
    let host = after_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim_start_matches("*.")
        .trim_start_matches('*');
    if host.is_empty() || host == "*" {
        "*".to_owned()
    } else {
        extract_etld_plus_one(host)
    }
}

fn extract_domain_from_abp_selector(selector: &str) -> String {
    let trimmed = selector.trim();
    if let Some(rest) = trimmed.strip_prefix("||") {
        let host = rest.split(['^', '/', '$']).next().unwrap_or("").trim();
        if !host.is_empty() && host.contains('.') {
            return extract_etld_plus_one(host);
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let pubkey = super::super::ed25519::ed25519_public_key_from_seed(&seed);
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
        // Protect exception must override Strip on news.example.org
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

        // Tampered payload byte must fail Ed25519 verification!
        let mut tampered = packed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(RulePack::from_verified_bytes(&tampered, Some(&pubkey)).is_err());

        // Untrusted signer key must be rejected!
        let wrong_pk: [u8; 32] = [0x99; 32];
        assert!(RulePack::from_verified_bytes(&packed, Some(&wrong_pk)).is_err());
    }
}
