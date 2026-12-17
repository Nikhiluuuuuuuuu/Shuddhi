use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use shuddhi_core::error::{Result, ShuddhiError};

use crate::rule_pack::{CompiledRule, DomainPriorActionNorm, KeyMatchKind, RulePack, RuleScope};

const SIGNED_SAFE_EXCLUDED_DOMAINS: &[&str] = &[
    "amazonaws.com",
    "storage.googleapis.com",
    "blob.core.windows.net",
    "cloudfront.net",
    "imgix.net",
    "res.cloudinary.com",
];

/// Compiles normalized rules into Chrome Manifest V3 `declarativeNetRequest` JSON rules
/// (`action.type = "redirect"`, `redirect.transform.queryTransform.removeParams`) for 0 ms
/// pre-flight browser-level parameter stripping.
///
/// Honors `Protect` (`@@` / `~`) exceptions by omitting protected keys per domain and adding
/// `excludedRequestDomains` to global rules when a specific domain protects a global key.
///
/// Time Complexity:  O(R log R)
/// Space Complexity: O(R)
pub fn export_dnr_ruleset(rules: &[CompiledRule]) -> Result<Vec<Value>> {
    let mut domain_strip: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut domain_protect: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut global_strip: BTreeSet<String> = BTreeSet::new();
    let mut global_protect: BTreeSet<String> = BTreeSet::new();

    for rule in rules {
        if rule.key_kind != KeyMatchKind::Exact {
            continue;
        }
        let key = rule.key_pattern.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        match rule.scope {
            RuleScope::Global => match rule.action {
                DomainPriorActionNorm::Strip => {
                    global_strip.insert(key);
                }
                DomainPriorActionNorm::Protect => {
                    global_protect.insert(key);
                }
            },
            RuleScope::ExactHost | RuleScope::EtldOrSubdomain => {
                let dom = rule
                    .domain
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if dom.is_empty() {
                    continue;
                }
                match rule.action {
                    DomainPriorActionNorm::Strip => {
                        domain_strip.entry(dom).or_default().insert(key);
                    }
                    DomainPriorActionNorm::Protect => {
                        domain_protect.entry(dom).or_default().insert(key);
                    }
                }
            }
        }
    }

    let mut dnr_rules = Vec::new();
    let mut next_id: u32 = 1;

    // 1. Global queryTransform rules grouped cleanly by any excludedRequestDomains.
    let mut global_by_exclusions: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for key in global_strip {
        if global_protect.contains(&key) {
            continue;
        }
        let mut excluded: Vec<String> = domain_protect
            .iter()
            .filter(|(_, keys)| keys.contains(&key))
            .map(|(dom, _)| dom.clone())
            .collect();
        for &signed_dom in SIGNED_SAFE_EXCLUDED_DOMAINS {
            excluded.push(signed_dom.to_owned());
        }
        excluded.sort();
        excluded.dedup();
        global_by_exclusions.entry(excluded).or_default().push(key);
    }

    for (excluded_domains, remove_params) in global_by_exclusions {
        if remove_params.is_empty() {
            continue;
        }
        let mut condition = json!({
            "resourceTypes": ["main_frame", "sub_frame"]
        });
        if !excluded_domains.is_empty()
            && let Some(obj) = condition.as_object_mut()
        {
            obj.insert("excludedRequestDomains".to_owned(), json!(excluded_domains));
        }
        dnr_rules.push(json!({
            "id": next_id,
            "priority": 1,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "removeParams": remove_params
                        }
                    }
                }
            },
            "condition": condition
        }));
        next_id += 1;
    }

    // 2. Domain-specific queryTransform rules (higher priority = 2), filtering domain protections.
    for (domain, mut strip_keys) in domain_strip {
        if let Some(protected) = domain_protect.get(&domain) {
            strip_keys.retain(|k| !protected.contains(k));
        }
        strip_keys.retain(|k| !global_protect.contains(k));
        if strip_keys.is_empty() {
            continue;
        }
        let params: Vec<String> = strip_keys.into_iter().collect();
        dnr_rules.push(json!({
            "id": next_id,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "removeParams": params
                        }
                    }
                }
            },
            "condition": {
                "requestDomains": [domain],
                "resourceTypes": ["main_frame", "sub_frame"]
            }
        }));
        next_id += 1;
    }

    Ok(dnr_rules)
}

/// Serializes normalized rules into pretty Chrome MV3 `declarativeNetRequest` JSON.
pub fn export_dnr_ruleset_json(rules: &[CompiledRule]) -> Result<String> {
    let entries = export_dnr_ruleset(rules)?;
    serde_json::to_string_pretty(&entries).map_err(|err| ShuddhiError::StorageCorruption {
        path: "rules_dnr.json".to_owned(),
        reason: err.to_string(),
    })
}

/// Exports a verified `RulePack` directly to Chrome MV3 `declarativeNetRequest` JSON.
pub fn export_pack_to_dnr_json(pack: &RulePack) -> Result<String> {
    let compiled = pack.to_compiled_rules();
    export_dnr_ruleset_json(&compiled)
}

/// Built-in high-precision curated DNR starter ruleset covering universal trackers and
/// social-graph identity-leak tokens with zero-breakage domain protections.
pub fn built_in_curated_dnr_rules() -> Vec<CompiledRule> {
    let exact = |scope, domain: &str, key: &str, action| CompiledRule {
        scope,
        domain: domain.to_owned(),
        key_kind: KeyMatchKind::Exact,
        key_pattern: key.to_owned(),
        action,
    };

    let mut rules = Vec::new();
    for g in [
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "ttclid",
        "twclid",
        "yclid",
        "srsltid",
        "mc_cid",
        "mc_eid",
        "mkt_tok",
        "_hsenc",
        "_hsmi",
        "__hsfp",
        "__hssc",
        "__hstc",
        "igshid",
        "igsh",
    ] {
        rules.push(exact(
            RuleScope::Global,
            "",
            g,
            DomainPriorActionNorm::Strip,
        ));
    }
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "youtube.com",
        "si",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "youtu.be",
        "si",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "open.spotify.com",
        "si",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "reddit.com",
        "share_id",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "x.com",
        "s",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "x.com",
        "t",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "linkedin.com",
        "lipi",
        DomainPriorActionNorm::Strip,
    ));
    rules.push(exact(
        RuleScope::EtldOrSubdomain,
        "linkedin.com",
        "trackingid",
        DomainPriorActionNorm::Strip,
    ));
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_external_rules;
    use crate::rule_pack::RuleSourceFormat;

    #[test]
    fn dnr_exporter_respects_domain_protections_and_produces_valid_mv3_schema() {
        let adguard = "\
$removeparam=share_tok\n\
||news.example.org^$removeparam=share_tok\n\
@@||news.example.org^$removeparam=share_tok\n\
||blog.example.net^$removeparam=ref_src\n";

        let rules = parse_external_rules(adguard, RuleSourceFormat::AdGuardRemoveParam).unwrap();
        let dnr_json = export_dnr_ruleset_json(&rules).unwrap();
        let parsed: Vec<Value> = serde_json::from_str(&dnr_json).unwrap();
        assert_eq!(parsed.len(), 2);

        let global = &parsed[0];
        assert_eq!(global["action"]["type"], "redirect");
        assert_eq!(
            global["action"]["redirect"]["transform"]["queryTransform"]["removeParams"],
            json!(["share_tok"])
        );
        let excluded = global["condition"]["excludedRequestDomains"]
            .as_array()
            .expect("excludedRequestDomains array");
        assert!(excluded.contains(&json!("news.example.org")));
        assert!(excluded.contains(&json!("amazonaws.com")));

        let blog = &parsed[1];
        assert_eq!(
            blog["condition"]["requestDomains"],
            json!(["blog.example.net"])
        );
        assert_eq!(
            blog["action"]["redirect"]["transform"]["queryTransform"]["removeParams"],
            json!(["ref_src"])
        );
    }
}
