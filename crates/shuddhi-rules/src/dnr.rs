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

/// Maximum Chrome Manifest V3 static `declarativeNetRequest` rules per ruleset resource.
pub const MAX_MV3_STATIC_RULES: usize = 30_000;

/// Built-in high-precision curated DNR ruleset covering universal trackers, ad-click IDs,
/// email telemetry tokens, marketplace attribution tags, and social-graph identity-leak parameters
/// with zero-breakage domain protections.
///
/// Time Complexity:  O(1) bounded static rule list (< 30,000 MV3 cap)
/// Space Complexity: O(R)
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
        // Universal UTM / analytics / GA
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "utm_source_platform",
        "utm_creative_format",
        "utm_marketing_tactic",
        "utm_reader",
        "utm_name",
        "utm_cid",
        "utm_pubreferrer",
        "utm_swu",
        "_ga",
        "_gl",
        "_gac",
        "gclsrc",
        // Ad-click identifiers
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "ttclid",
        "twclid",
        "yclid",
        "ysclid",
        "srsltid",
        "rb_clickid",
        "sclid",
        "epik",
        "pp",
        "ScCid",
        "wickedid",
        "vmcid",
        "li_fat_id",
        "irclickid",
        "sscid",
        "cjdata",
        "cjevent",
        // Email & ESP attribution
        "mc_cid",
        "mc_eid",
        "mkt_tok",
        "vero_conv",
        "vero_id",
        "_hsenc",
        "_hsmi",
        "__hsfp",
        "__hssc",
        "__hstc",
        "hsa_acc",
        "hsa_ad",
        "hsa_cam",
        "hsa_grp",
        "hsa_kw",
        "hsa_mt",
        "hsa_net",
        "hsa_src",
        "hsa_tgt",
        "hsa_ver",
        "_ke",
        "_kx",
        "oly_anon_id",
        "oly_enc_id",
        "__s",
        "ml_subscriber",
        "ml_subscriber_hash",
        "br_t",
        "_bta_tid",
        "_bta_c",
        // Social / share-graph / Matomo / Yandex / Adobe / Branch / Adjust
        "igshid",
        "igsh",
        "mtm_source",
        "mtm_medium",
        "mtm_campaign",
        "mtm_keyword",
        "mtm_cid",
        "mtm_content",
        "mtm_group",
        "pk_source",
        "pk_medium",
        "pk_campaign",
        "pk_kwd",
        "pk_content",
        "guccounter",
        "guce_referrer",
        "guce_referrer_sig",
        "stm_source",
        "stm_medium",
        "stm_campaign",
        "stm_term",
        "stm_content",
        "spm",
        "scm",
        "xtor",
        "at_medium",
        "at_campaign",
        "_openstat",
        "zanpid",
        "ns_mchannel",
        "ns_source",
        "ns_campaign",
        "ns_linkname",
        "ns_fee",
        "icid",
        "itscg",
        "itsct",
        "cmpid",
    ] {
        rules.push(exact(
            RuleScope::Global,
            "",
            &g.to_ascii_lowercase(),
            DomainPriorActionNorm::Strip,
        ));
    }

    // Domain-scoped identity-leak & telemetry strips (never touching global functional parameters).
    let domain_strips: &[(&str, &[&str])] = &[
        ("youtube.com", &["si", "feature", "kw", "ab_channel"]),
        ("youtu.be", &["si", "feature"]),
        ("open.spotify.com", &["si", "dlsi", "nd"]),
        (
            "reddit.com",
            &[
                "share_id",
                "rdt",
                "correlation_id",
                "ref_campaign",
                "ref_source",
            ],
        ),
        ("x.com", &["s", "t", "ref_src", "ref_url", "cxt"]),
        ("twitter.com", &["s", "t", "ref_src", "ref_url", "cxt"]),
        (
            "linkedin.com",
            &[
                "lipi",
                "licu",
                "trackingid",
                "trk",
                "trkinfo",
                "rcm",
                "midtoken",
                "midsig",
            ],
        ),
        ("instagram.com", &["igsh", "igshid"]),
        ("threads.net", &["xmt", "slof", "igsh"]),
        ("facebook.com", &["mibextid", "sfnsn"]),
        (
            "tiktok.com",
            &[
                "is_from_webapp",
                "sender_device",
                "sec_uid",
                "_r",
                "_t",
                "checksum",
                "share_app_id",
                "tt_from",
            ],
        ),
        (
            "amazon.com",
            &[
                "tag", "qid", "sr", "keywords", "ref", "ref_", "pf_rd_r", "pf_rd_p", "pd_rd_r",
                "pd_rd_w", "pd_rd_wg", "dib", "dib_tag", "sprefix", "crid",
            ],
        ),
        (
            "amazon.co.uk",
            &[
                "tag", "qid", "sr", "keywords", "ref", "ref_", "pf_rd_r", "pf_rd_p", "pd_rd_r",
                "pd_rd_w", "pd_rd_wg",
            ],
        ),
        (
            "amazon.de",
            &[
                "tag", "qid", "sr", "keywords", "ref", "ref_", "pf_rd_r", "pf_rd_p", "pd_rd_r",
                "pd_rd_w", "pd_rd_wg",
            ],
        ),
        (
            "amazon.in",
            &[
                "tag", "qid", "sr", "keywords", "ref", "ref_", "pf_rd_r", "pf_rd_p", "pd_rd_r",
                "pd_rd_w", "pd_rd_wg",
            ],
        ),
        (
            "amazon.co.jp",
            &[
                "tag", "qid", "sr", "keywords", "ref", "ref_", "pf_rd_r", "pf_rd_p",
            ],
        ),
        (
            "flipkart.com",
            &[
                "lid",
                "marketplace",
                "store",
                "srno",
                "otracker",
                "otracker1",
                "fm",
                "iid",
                "ppt",
                "ppn",
                "ssid",
                "cmpid",
            ],
        ),
        (
            "ebay.com",
            &[
                "mkcid",
                "mkrid",
                "siteid",
                "campid",
                "customid",
                "toolid",
                "mkevt",
                "_trkparms",
                "_trksid",
                "amdata",
                "itmmeta",
            ],
        ),
        (
            "ebay.co.uk",
            &[
                "mkcid",
                "mkrid",
                "siteid",
                "campid",
                "customid",
                "toolid",
                "mkevt",
                "_trkparms",
                "_trksid",
                "amdata",
            ],
        ),
        (
            "aliexpress.com",
            &[
                "spm",
                "algo_pvid",
                "algo_exp_id",
                "pdp_npi",
                "utparam-url",
                "curpageloguid",
                "aff_fcid",
                "aff_fsk",
                "aff_platform",
                "pdp_ext_f",
            ],
        ),
        (
            "substack.com",
            &[
                "r",
                "triedredirect",
                "publication_id",
                "isfreemail",
                "showwelcomeonshare",
                "open_app",
            ],
        ),
        ("medium.com", &["source", "gi", "sk"]),
        ("nytimes.com", &["unlocked_article_code", "smid", "smtyp"]),
        (
            "bilibili.com",
            &[
                "buvid",
                "vd_source",
                "spm_id_from",
                "from_spmid",
                "share_source",
                "share_medium",
                "share_session_id",
            ],
        ),
    ];

    for (dom, keys) in domain_strips {
        for &k in *keys {
            // Respect NYT unlocked gift-article capability code.
            if *dom == "nytimes.com" && k == "unlocked_article_code" {
                rules.push(exact(
                    RuleScope::EtldOrSubdomain,
                    dom,
                    k,
                    DomainPriorActionNorm::Protect,
                ));
            } else {
                rules.push(exact(
                    RuleScope::EtldOrSubdomain,
                    dom,
                    k,
                    DomainPriorActionNorm::Strip,
                ));
            }
        }
    }

    // Explicit functional domain protections so global `ref` / `source` / `t` never hurt code/canvas tools.
    for (dom, protected_keys) in [
        ("github.com", &["ref"][..]),
        ("gitlab.com", &["ref"][..]),
        ("figma.com", &["node-id", "t", "page-id"][..]),
        ("google.com", &["q", "tbm", "hl", "gl", "source"][..]),
    ] {
        for &k in protected_keys {
            rules.push(exact(
                RuleScope::EtldOrSubdomain,
                dom,
                k,
                DomainPriorActionNorm::Protect,
            ));
        }
    }

    rules.truncate(MAX_MV3_STATIC_RULES);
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
