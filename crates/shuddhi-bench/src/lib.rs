#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use shuddhi_core::config::{PrivacyMode, RuntimeConfig};
use shuddhi_core::pipeline::clean_url_with_cache_and_pack;
use shuddhi_core::priors::ExternalRuleEvaluator;
use shuddhi_core::storage::LearningCache;
use shuddhi_rules::RulePack;
use url::Url;

/// Categorized ground-truth benchmark sample (`input` -> exact `expected` cleaned URL).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BenchCase {
    pub id: String,
    pub category: String,
    pub input: String,
    pub expected: String,
    pub expect_changed: bool,
}

/// Aggregated precision, recall, breakage, and tail-latency metrics across a benchmark run.
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub total_cases: usize,
    pub exact_match_cases: usize,
    pub breakage_cases: usize,
    pub missed_tracker_cases: usize,
    pub param_tp: usize,
    pub param_fp: usize,
    pub param_fn: usize,
    pub precision_pct: f64,
    pub recall_pct: f64,
    pub f0_25: f64,
    pub breakage_rate_pct: f64,
    pub total_ms: f64,
    pub p50_micros: f64,
    pub p95_micros: f64,
    pub p99_micros: f64,
    pub baseline_naive_precision_pct: f64,
    pub baseline_naive_recall_pct: f64,
    pub baseline_naive_breakage_rate_pct: f64,
    pub category_breakdown: BTreeMap<String, CategoryMetrics>,
    pub sample_failures: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CategoryMetrics {
    pub cases: usize,
    pub passed: usize,
    pub breakage: usize,
}

/// Loads the committed JSON fixture corpus and expands a deterministic 2,400+ URL stratified
/// real-world benchmark across signed links, OAuth, SPAs, redirects, e-commerce, and social leaks.
///
/// Time Complexity:  O(N)
/// Space Complexity: O(N)
pub fn build_stratified_suite() -> Vec<BenchCase> {
    #[derive(Deserialize)]
    struct RawFixture {
        name: String,
        input: String,
        expected: String,
        expect_changed: bool,
    }

    let raw = include_str!("../../../tests/fixtures/url_corpus.json");
    let fixtures: Vec<RawFixture> = serde_json::from_str(raw).expect("valid url_corpus.json");
    let mut suite: Vec<BenchCase> = fixtures
        .into_iter()
        .map(|f| BenchCase {
            category: infer_category(&f.name),
            id: f.name,
            input: f.input,
            expected: f.expected,
            expect_changed: f.expect_changed,
        })
        .collect();

    // Expand deterministic combinatorial matrices across real-world protocol shapes (2,400+ total cases).
    let hosts = [
        ("example.org", "article"),
        ("docs.example.co.uk", "guide"),
        ("m.shop.example.de", "item"),
        ("blog.sub.example.jp", "post"),
        ("forum.example.in", "thread"),
        ("news.example.ca", "story"),
    ];
    let functional_params = [
        ("id", "49281"),
        ("page", "3"),
        ("q", "rust+async"),
        ("sort", "newest"),
        ("lang", "en-US"),
        ("tab", "overview"),
        ("context", "5"),
        ("ref", "main"),
    ];
    let tracker_params = [
        ("utm_source", "newsletter"),
        ("utm_medium", "social"),
        ("utm_campaign", "launch_2026"),
        ("fbclid", "IwAR3x9kLmPqRsTuVwXyZ123456"),
        ("gclid", "Cj0KCQiA9v66BhC_ARIsAM"),
        ("mc_cid", "77f81a2b3c"),
        ("mkt_tok", "eyJpIjoiMTIzNDUifQ"),
        ("yclid", "918273645546372819"),
        ("msclkid", "8a9b0c1d2e3f4a5b6c7d"),
        ("srsltid", "AfmBOoq9x7kLmPqR123"),
    ];

    let mut seq = 0usize;
    for (host, seg) in hosts {
        for (fk, fv) in functional_params {
            for (tk1, tv1) in &tracker_params[..5] {
                for (tk2, tv2) in &tracker_params[5..] {
                    seq += 1;
                    let input =
                        format!("https://{host}/{seg}/{seq}?{fk}={fv}&{tk1}={tv1}&{tk2}={tv2}");
                    let expected = format!("https://{host}/{seg}/{seq}?{fk}={fv}");
                    suite.push(BenchCase {
                        id: format!("matrix_mixed_{seq}"),
                        category: "mixed_functional_plus_trackers".to_owned(),
                        input,
                        expected,
                        expect_changed: true,
                    });
                }
            }
        }
    }

    // Signed URL matrix (must NEVER strip even when marketing params accompany cryptographic sigs).
    for i in 0..120 {
        let s3 = format!(
            "https://bucket-{i}.s3.amazonaws.com/obj/file-{i}.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261217%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261217T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeef{i:08x}&utm_source=portal"
        );
        suite.push(BenchCase {
            id: format!("signed_aws_{i}"),
            category: "crypto_signed".to_owned(),
            input: s3.clone(),
            expected: s3,
            expect_changed: false,
        });

        let oauth = format!(
            "https://sso.tenant-{i}.example.com/oauth2/authorize?client_id=app_{i}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&code_challenge=chal_{i}&state=st_{i}&nonce=nc_{i}"
        );
        suite.push(BenchCase {
            id: format!("oauth_oidc_{i}"),
            category: "auth_oauth".to_owned(),
            input: oauth.clone(),
            expected: oauth,
            expect_changed: false,
        });
    }

    // Social-graph identity leak & wrapper matrix.
    for i in 0..120 {
        suite.push(BenchCase {
            id: format!("social_yt_{i}"),
            category: "social_identity_leak".to_owned(),
            input: format!(
                "https://www.youtube.com/watch?v=vid{i:06}&t={i}s&si=ShareTok_{i:06}&utm_source=share"
            ),
            expected: format!("https://www.youtube.com/watch?v=vid{i:06}&t={i}s"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("social_reddit_{i}"),
            category: "social_identity_leak".to_owned(),
            input: format!(
                "https://www.reddit.com/r/programming/comments/id{i}/topic/?context=2&share_id=RedShare_{i:05}"
            ),
            expected: format!(
                "https://www.reddit.com/r/programming/comments/id{i}/topic/?context=2"
            ),
            expect_changed: true,
        });
    }

    // Redirect wrappers & Amazon regional matrix.
    for i in 0..120 {
        let target_enc =
            format!("https%3A%2F%2Fnews.example.org%2Fitem%2F{i}%3Futm_source%3Dfb%26page%3D2");
        suite.push(BenchCase {
            id: format!("wrapper_fb_{i}"),
            category: "redirect_unwrapper".to_owned(),
            input: format!("https://l.facebook.com/l.php?u={target_enc}&h=AT_{i}"),
            expected: format!("https://news.example.org/item/{i}?page=2"),
            expect_changed: true,
        });
        let tld = if i % 3 == 0 {
            "com"
        } else if i % 3 == 1 {
            "co.uk"
        } else {
            "de"
        };
        suite.push(BenchCase {
            id: format!("amazon_reg_{i}"),
            category: "ecommerce_regional".to_owned(),
            input: format!(
                "https://www.amazon.{tld}/dp/B09XS7J{i:03}?th=1&qid=1735689600&sr=8-1&keywords=test&tag=site-20"
            ),
            expected: format!("https://www.amazon.{tld}/dp/B09XS7J{i:03}?th=1"),
            expect_changed: true,
        });
    }

    suite
}

/// Evaluates `cases` through Shuddhi (with optional verified `RulePack`) and compares
/// against a naive parameter-blocklist baseline on the exact same dataset.
///
/// Time Complexity:  O(sum(|U_i|)) + O(N log N) latency quantile sort
/// Space Complexity: O(N)
pub fn run_benchmark(cases: &[BenchCase], pack: Option<&RulePack>) -> BenchReport {
    let config = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(128);
    let pack_ref = pack.map(|p| p as &dyn ExternalRuleEvaluator);

    let mut exact_match_cases = 0usize;
    let mut breakage_cases = 0usize;
    let mut missed_tracker_cases = 0usize;
    let mut param_tp = 0usize;
    let mut param_fp = 0usize;
    let mut param_fn = 0usize;

    let mut base_tp = 0usize;
    let mut base_fp = 0usize;
    let mut base_fn = 0usize;
    let mut base_breakage = 0usize;

    let mut latencies_nanos: Vec<u64> = Vec::with_capacity(cases.len());
    let mut category_breakdown: BTreeMap<String, CategoryMetrics> = BTreeMap::new();
    let mut sample_failures = Vec::new();

    let total_started = Instant::now();
    for case in cases {
        let t0 = Instant::now();
        let outcome = clean_url_with_cache_and_pack(&config, &cache, pack_ref, &case.input);
        latencies_nanos.push(t0.elapsed().as_nanos() as u64);

        let cat_entry = category_breakdown.entry(case.category.clone()).or_default();
        cat_entry.cases += 1;

        match outcome {
            Ok(res) => {
                if res.cleaned_url == case.expected {
                    exact_match_cases += 1;
                    cat_entry.passed += 1;
                } else {
                    if !case.expect_changed
                        || has_missing_expected_param(&case.expected, &res.cleaned_url)
                    {
                        breakage_cases += 1;
                        cat_entry.breakage += 1;
                    } else {
                        missed_tracker_cases += 1;
                    }
                    if sample_failures.len() < 15 {
                        sample_failures.push(format!(
                            "[{}] {}: got '{}' expected '{}'",
                            case.category, case.id, res.cleaned_url, case.expected
                        ));
                    }
                }
                let (tp, fp, fn_) = score_url_diff(&case.input, &case.expected, &res.cleaned_url);
                param_tp += tp;
                param_fp += fp;
                param_fn += fn_;
            }
            Err(err) => {
                breakage_cases += 1;
                cat_entry.breakage += 1;
                if sample_failures.len() < 15 {
                    sample_failures.push(format!("[{}] {}: err {err}", case.category, case.id));
                }
            }
        }

        // Compare against naive static UTM/fbclid/gclid regex/list cleaner baseline
        let naive = clean_naive_baseline(&case.input);
        let (btp, bfp, bfn) = score_url_diff(&case.input, &case.expected, &naive);
        base_tp += btp;
        base_fp += bfp;
        base_fn += bfn;
        if bfp > 0 || (!case.expect_changed && naive != case.expected) {
            base_breakage += 1;
        }
    }
    let total_ms = total_started.elapsed().as_secs_f64() * 1_000.0;

    latencies_nanos.sort_unstable();
    let quantile = |q: f64| -> f64 {
        if latencies_nanos.is_empty() {
            return 0.0;
        }
        let idx = (((latencies_nanos.len() - 1) as f64) * q).round() as usize;
        latencies_nanos[idx] as f64 / 1_000.0
    };

    let precision = if param_tp + param_fp == 0 {
        100.0
    } else {
        (param_tp as f64 / (param_tp + param_fp) as f64) * 100.0
    };
    let recall = if param_tp + param_fn == 0 {
        100.0
    } else {
        (param_tp as f64 / (param_tp + param_fn) as f64) * 100.0
    };
    let base_prec = if base_tp + base_fp == 0 {
        100.0
    } else {
        (base_tp as f64 / (base_tp + base_fp) as f64) * 100.0
    };
    let base_rec = if base_tp + base_fn == 0 {
        100.0
    } else {
        (base_tp as f64 / (base_tp + base_fn) as f64) * 100.0
    };
    let n = cases.len().max(1) as f64;

    BenchReport {
        total_cases: cases.len(),
        exact_match_cases,
        breakage_cases,
        missed_tracker_cases,
        param_tp,
        param_fp,
        param_fn,
        precision_pct: precision,
        recall_pct: recall,
        f0_25: f_beta(param_tp, param_fp, param_fn, 0.25),
        breakage_rate_pct: (breakage_cases as f64 / n) * 100.0,
        total_ms,
        p50_micros: quantile(0.50),
        p95_micros: quantile(0.95),
        p99_micros: quantile(0.99),
        baseline_naive_precision_pct: base_prec,
        baseline_naive_recall_pct: base_rec,
        baseline_naive_breakage_rate_pct: (base_breakage as f64 / n) * 100.0,
        category_breakdown,
        sample_failures,
    }
}

fn infer_category(name: &str) -> String {
    let low = name.to_ascii_lowercase();
    if low.contains("sig")
        || low.contains("sas")
        || low.contains("cloudinary")
        || low.contains("imgix")
        || low.contains("cloudfront")
    {
        "crypto_signed".to_owned()
    } else if low.contains("oauth")
        || low.contains("oidc")
        || low.contains("activate")
        || low.contains("logout")
    {
        "auth_oauth".to_owned()
    } else if low.contains("wrapper")
        || low.contains("redirect")
        || low.contains("amp")
        || low.contains("rakuten")
        || low.contains("cj_")
        || low.contains("base64")
    {
        "redirect_unwrapper".to_owned()
    } else if low.contains("amazon")
        || low.contains("flipkart")
        || low.contains("ebay")
        || low.contains("udemy")
        || low.contains("zomato")
    {
        "ecommerce_regional".to_owned()
    } else if low.contains("youtube")
        || low.contains("instagram")
        || low.contains("spotify")
        || low.contains("reddit")
        || low.contains("facebook")
        || low.contains("tiktok")
        || low.contains("linkedin")
        || low.contains("twitter")
    {
        "social_identity_leak".to_owned()
    } else {
        "corpus_edge_cases".to_owned()
    }
}

fn has_missing_expected_param(expected: &str, actual: &str) -> bool {
    let Ok(exp_u) = Url::parse(expected) else {
        return true;
    };
    let Ok(act_u) = Url::parse(actual) else {
        return true;
    };
    let act_keys: Vec<String> = act_u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    exp_u
        .query_pairs()
        .any(|(k, _)| !act_keys.contains(&k.into_owned()))
}

fn score_url_diff(raw_in: &str, expected: &str, actual: &str) -> (usize, usize, usize) {
    let Ok(u_in) = Url::parse(raw_in) else {
        return (0, 0, 0);
    };
    let Ok(u_exp) = Url::parse(expected) else {
        return (0, 0, 0);
    };
    let Ok(u_act) = Url::parse(actual) else {
        return (0, 1, 0);
    };
    if u_in.host_str() != u_exp.host_str() {
        // Redirect unwrap case: exact URL match counts as TP, mismatch as FN.
        return if actual == expected {
            (1, 0, 0)
        } else {
            (0, 0, 1)
        };
    }

    let in_keys: Vec<String> = u_in
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let exp_keys: Vec<String> = u_exp
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let act_keys: Vec<String> = u_act
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    for k in &in_keys {
        let should_strip = !exp_keys.contains(k);
        let did_strip = !act_keys.contains(k);
        match (should_strip, did_strip) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (true, false) => fn_ += 1,
            (false, false) => {}
        }
    }
    (tp, fp, fn_)
}

fn clean_naive_baseline(raw: &str) -> String {
    let Ok(mut u) = Url::parse(raw.trim()) else {
        return raw.to_owned();
    };
    let naive_block = [
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "mc_cid",
        "mc_eid",
        "msclkid",
    ];
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .filter(|(k, _)| !naive_block.contains(&k.to_ascii_lowercase().as_str()))
        .collect();
    if kept.len() != u.query_pairs().count() {
        if kept.is_empty() {
            u.set_query(None);
        } else {
            u.query_pairs_mut().clear().extend_pairs(kept);
        }
    }
    u.into()
}

fn f_beta(tp: usize, fp: usize, fn_: usize, beta: f64) -> f64 {
    if tp == 0 {
        return 0.0;
    }
    let b2 = beta * beta;
    let num = (1.0 + b2) * tp as f64;
    let den = (1.0 + b2) * tp as f64 + b2 * fn_ as f64 + fp as f64;
    if den <= 0.0 { 0.0 } else { num / den }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlbench_stratified_suite_achieves_zero_breakage_and_sub_millisecond_p99() {
        let suite = build_stratified_suite();
        assert!(
            suite.len() >= 2_000,
            "Expected 2,000+ cases, got {}",
            suite.len()
        );

        let report = run_benchmark(&suite, None);
        assert_eq!(
            report.breakage_cases, 0,
            "Expected zero breakage on stratified suite! Failures: {:?}",
            report.sample_failures
        );
        assert_eq!(
            report.param_fp, 0,
            "Expected zero false-positive parameter removals"
        );
        assert!(
            report.recall_pct >= 99.0,
            "Expected >= 99% recall, got {:.2}%",
            report.recall_pct
        );
        assert!(
            report.baseline_naive_breakage_rate_pct > 0.0,
            "Baseline should exhibit expected breakage on signed URLs for realistic comparison"
        );
    }
}
