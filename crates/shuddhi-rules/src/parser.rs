use serde_json::Value;

use shuddhi_core::error::{Result, ShuddhiError};
use shuddhi_core::text::{extract_etld_plus_one, normalize_host_ascii};

use crate::rule_pack::{
    CompiledRule, DomainPriorActionNorm, KeyMatchKind, RuleScope, RuleSourceFormat,
};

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
        normalize_host_ascii(host)
    }
}

fn extract_domain_from_abp_selector(selector: &str) -> String {
    let trimmed = selector.trim();
    if let Some(rest) = trimmed.strip_prefix("||") {
        let host = rest.split(['^', '/', '$']).next().unwrap_or("").trim();
        if !host.is_empty() && host.contains('.') {
            return normalize_host_ascii(host);
        }
    }
    String::new()
}
