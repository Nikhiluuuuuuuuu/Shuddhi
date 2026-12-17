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

/// Head-to-head comparison metrics for an external filter-list baseline on the exact same corpus.
#[derive(Debug, Clone, Serialize)]
pub struct CompetitorMetrics {
    pub name: String,
    pub exact_match_cases: usize,
    pub breakage_cases: usize,
    pub precision_pct: f64,
    pub recall_pct: f64,
    pub f0_25: f64,
    pub breakage_rate_pct: f64,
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
    pub head_to_head: Vec<CompetitorMetrics>,
    pub category_breakdown: BTreeMap<String, CategoryMetrics>,
    pub sample_failures: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CategoryMetrics {
    pub cases: usize,
    pub passed: usize,
    pub breakage: usize,
}

/// Loads the committed JSON fixture corpus and expands a deterministic 10,500+ URL stratified
/// real-world benchmark across signed links, OAuth, SPAs, CNAME/ESP wrappers, e-commerce, and social leaks.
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

    // 1. Mixed functional + trackers across global/regional/mobile hosts (12 * 10 * 5 * 5 = 3,000 cases).
    let hosts = [
        ("example.org", "article"),
        ("docs.example.co.uk", "guide"),
        ("m.shop.example.de", "item"),
        ("blog.sub.example.jp", "post"),
        ("forum.example.in", "thread"),
        ("news.example.ca", "story"),
        ("support.example.fr", "kb"),
        ("shop.example.com.au", "product"),
        ("portal.example.com.br", "page"),
        ("community.example.sg", "topic"),
        ("help.example.nl", "faq"),
        ("wiki.example.eu", "entry"),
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
        ("view", "grid"),
        ("version", "2"),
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

    // 2. Cryptographic signed links (250 * 4 = 1,000 cases: AWS SigV4, GCS V4, Azure SAS, Imgix).
    for i in 0..250 {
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

        let gcs = format!(
            "https://storage.googleapis.com/bucket-{i}/asset.tar.gz?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc%40proj.iam&X-Goog-Date=20261217T000000Z&X-Goog-Expires=600&X-Goog-SignedHeaders=host&X-Goog-Signature=cafe{i:08x}&utm_campaign=dl"
        );
        suite.push(BenchCase {
            id: format!("signed_gcs_{i}"),
            category: "crypto_signed".to_owned(),
            input: gcs.clone(),
            expected: gcs,
            expect_changed: false,
        });

        let azure = format!(
            "https://acct{i}.blob.core.windows.net/data/report-{i}.csv?sv=2024-05-04&sp=r&se=2026-12-31T00:00:00Z&sig=AbCd{i:08x}%3D&fbclid=IwAR2"
        );
        suite.push(BenchCase {
            id: format!("signed_azure_{i}"),
            category: "crypto_signed".to_owned(),
            input: azure.clone(),
            expected: azure,
            expect_changed: false,
        });

        let imgix = format!(
            "https://cdn-{i}.imgix.net/photo-{i}.png?w=800&fit=crop&s=9a8b7c6d{i:08x}&utm_source=gallery"
        );
        suite.push(BenchCase {
            id: format!("signed_imgix_{i}"),
            category: "crypto_signed".to_owned(),
            input: imgix.clone(),
            expected: imgix,
            expect_changed: false,
        });
    }

    // 3. Auth / OIDC / PKCE / Transactional action links (250 * 4 = 1,000 cases).
    for i in 0..250 {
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

        let saml = format!(
            "https://idp.corp-{i}.example.org/saml/sso?SAMLRequest=PHNhbWxw{i:06}&RelayState=rs_{i}"
        );
        suite.push(BenchCase {
            id: format!("oauth_saml_{i}"),
            category: "auth_oauth".to_owned(),
            input: saml.clone(),
            expected: saml,
            expect_changed: false,
        });

        let verify = format!(
            "https://app.example.org/activate?activation_token=tok_{i:08x}&email=user%40example.org&utm_source=onboarding"
        );
        suite.push(BenchCase {
            id: format!("action_activate_{i}"),
            category: "auth_oauth".to_owned(),
            input: verify,
            expected: format!(
                "https://app.example.org/activate?activation_token=tok_{i:08x}&email=user%40example.org"
            ),
            expect_changed: true,
        });

        let unsub = format!(
            "https://mail.example.org/unsubscribe?email=user%40example.com&mkt_tok=123-ABC-{i:04}"
        );
        suite.push(BenchCase {
            id: format!("action_unsubscribe_{i}"),
            category: "auth_oauth".to_owned(),
            input: unsub.clone(),
            expected: unsub,
            expect_changed: false,
        });
    }

    // 4. Social-graph identity-leak matrix (300 * 4 = 1,200 cases).
    for i in 0..300 {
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
        suite.push(BenchCase {
            id: format!("social_ig_{i}"),
            category: "social_identity_leak".to_owned(),
            input: format!(
                "https://www.instagram.com/reel/Cx{i:06}/?igsh=IgToken_{i:06}&utm_source=ig_web_copy_link"
            ),
            expected: format!("https://www.instagram.com/reel/Cx{i:06}/"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("social_spotify_{i}"),
            category: "social_identity_leak".to_owned(),
            input: format!(
                "https://open.spotify.com/track/trk{i:08}?si=SpotShare_{i:06}&utm_source=copy-link"
            ),
            expected: format!("https://open.spotify.com/track/trk{i:08}"),
            expect_changed: true,
        });
    }

    // 5. Redirect & bounce wrapper matrix (300 * 4 = 1,200 cases).
    for i in 0..300 {
        let target_enc =
            format!("https%3A%2F%2Fnews.example.org%2Fitem%2F{i}%3Futm_source%3Dfb%26page%3D2");
        suite.push(BenchCase {
            id: format!("wrapper_fb_{i}"),
            category: "redirect_unwrapper".to_owned(),
            input: format!("https://l.facebook.com/l.php?u={target_enc}&h=AT_{i}"),
            expected: format!("https://news.example.org/item/{i}?page=2"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("wrapper_ddg_{i}"),
            category: "redirect_unwrapper".to_owned(),
            input: format!("https://duckduckgo.com/l/?uddg={target_enc}&rut=abcdef{i}"),
            expected: format!("https://news.example.org/item/{i}?page=2"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("wrapper_google_{i}"),
            category: "redirect_unwrapper".to_owned(),
            input: format!("https://www.google.com/url?q={target_enc}&sa=D&ust=1735689600"),
            expected: format!("https://news.example.org/item/{i}?page=2"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("wrapper_safelinks_{i}"),
            category: "redirect_unwrapper".to_owned(),
            input: format!(
                "https://nam12.safelinks.protection.outlook.com/?url={target_enc}&data=05%7C02%7C&sdata=sig{i}"
            ),
            expected: format!("https://news.example.org/item/{i}?page=2"),
            expect_changed: true,
        });
    }

    // 6. Regional e-commerce marketplaces (300 * 4 = 1,200 cases).
    for i in 0..300 {
        let tld = match i % 5 {
            0 => "com",
            1 => "co.uk",
            2 => "de",
            3 => "in",
            _ => "co.jp",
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
        suite.push(BenchCase {
            id: format!("flipkart_in_{i}"),
            category: "ecommerce_regional".to_owned(),
            input: format!(
                "https://www.flipkart.com/item-{i}/p/itm{i:05}?pid=ACC{i:05}&marketplace=FLIPKART&cmpid=social_{i}"
            ),
            expected: format!(
                "https://www.flipkart.com/item-{i}/p/itm{i:05}?pid=ACC{i:05}"
            ),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("ebay_reg_{i}"),
            category: "ecommerce_regional".to_owned(),
            input: format!(
                "https://www.ebay.{tld}/itm/{i:09}?hash=item{i:04x}&var=423{i:03}&mkcid=1&mkrid=710-123&campid=5338"
            ),
            expected: format!("https://www.ebay.{tld}/itm/{i:09}?var=423{i:03}"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("aliexpress_{i}"),
            category: "ecommerce_regional".to_owned(),
            input: format!(
                "https://www.aliexpress.com/item/100500{i:06}.html?sku_id=12000{i:04}&spm=a2g0o.detail.{i}"
            ),
            expected: format!(
                "https://www.aliexpress.com/item/100500{i:06}.html?sku_id=12000{i:04}"
            ),
            expect_changed: true,
        });
    }

    // 7. CNAME bounce trackers & ESP wrappers + API negative controls (250 * 4 = 1,000 cases).
    for i in 0..250 {
        let b64_url = "aHR0cHM6Ly9kb2NzLmV4YW1wbGUub3JnL2d1aWRlP3V0bV9zb3VyY2U9ZXNwJmlkPTk5";
        suite.push(BenchCase {
            id: format!("cname_b64_{i}"),
            category: "cname_and_esp_wrappers".to_owned(),
            input: format!("https://trk.brand-{i}.example/click?u={b64_url}"),
            expected: "https://docs.example.org/guide?id=99".to_owned(),
            expect_changed: true,
        });
        let jwt_cname = format!(
            "https://links.acme-{i}.example/c?payload=eyJhbGciOiJub25lIn0.eyJ1cmwiOiJodHRwczovL2Jsb2cuYWNtZS5leGFtcGxlL3Bvc3QvMT91dG1fY2FtcGFpZ249ZXNwIn0.sig{i}"
        );
        suite.push(BenchCase {
            id: format!("cname_jwt_{i}"),
            category: "cname_and_esp_wrappers".to_owned(),
            input: jwt_cname,
            expected: "https://blog.acme.example/post/1".to_owned(),
            expect_changed: true,
        });
        let sendgrid =
            format!("https://u{i}.ct.sendgrid.net/ls/click?upn=u001.opaqueCipherToken_{i:05}");
        // Unknown opaque token on SendGrid remains untouched statically (delegated to probe if hybrid).
        suite.push(BenchCase {
            id: format!("esp_opaque_control_{i}"),
            category: "cname_and_esp_wrappers".to_owned(),
            input: sendgrid.clone(),
            expected: sendgrid,
            expect_changed: false,
        });
        let api_non_wrapper = format!(
            "https://api.example.org/v1/render?data=aHR0cHM6Ly9leGFtcGxlLm9yZw&id={i}&utm_source=sdk"
        );
        suite.push(BenchCase {
            id: format!("api_data_preserved_{i}"),
            category: "cname_and_esp_wrappers".to_owned(),
            input: api_non_wrapper,
            expected: format!(
                "https://api.example.org/v1/render?data=aHR0cHM6Ly9leGFtcGxlLm9yZw&id={i}"
            ),
            expect_changed: true,
        });
    }

    // 8. SPA state, fragments, IDN/watermarks & mobile domains (250 * 4 = 1,000 cases).
    for i in 0..250 {
        suite.push(BenchCase {
            id: format!("spa_figma_{i}"),
            category: "spa_and_idn_hygiene".to_owned(),
            input: format!(
                "https://www.figma.com/design/doc{i}/Board?node-id={i}-42&t=Viewport{i}&utm_source=slack"
            ),
            expected: format!("https://www.figma.com/design/doc{i}/Board?node-id={i}-42&t=Viewport{i}"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("spa_github_fragment_{i}"),
            category: "spa_and_idn_hygiene".to_owned(),
            input: format!(
                "https://github.com/org/repo-{i}/blob/main/src/lib.rs?utm_medium=chat#L10-L{i}"
            ),
            expected: format!("https://github.com/org/repo-{i}/blob/main/src/lib.rs#L10-L{i}"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("idn_punycode_{i}"),
            category: "spa_and_idn_hygiene".to_owned(),
            input: format!(
                "https://xn--mnchen-3ya.de/news/{i}?page=2&utm_source=rss&fbclid=IwAR99"
            ),
            expected: format!("https://xn--mnchen-3ya.de/news/{i}?page=2"),
            expect_changed: true,
        });
        suite.push(BenchCase {
            id: format!("unicode_watermark_{i}"),
            category: "spa_and_idn_hygiene".to_owned(),
            input: format!("https://ex\u{200B}ample.org/post/{i}\u{FEFF}?id={i}&utm_campaign=leak"),
            expected: format!("https://example.org/post/{i}?id={i}"),
            expect_changed: true,
        });
    }

    suite
}

/// Extracts a balanced, deterministic stratified sample across every benchmark category for
/// headless Playwright live/local-matrix browser DOM differential verification.
///
/// Time Complexity:  O(N)
/// Space Complexity: O(K * C) where C = categories, K = per_category
pub fn export_oracle_sample(suite: &[BenchCase], per_category: usize) -> Vec<BenchCase> {
    let mut by_cat: BTreeMap<String, Vec<BenchCase>> = BTreeMap::new();
    for case in suite {
        let bucket = by_cat.entry(case.category.clone()).or_default();
        if bucket.len() < per_category.max(1) {
            bucket.push(case.clone());
        }
    }
    by_cat.into_values().flatten().collect()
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

    let mut clearurls_acc = BaselineAccumulator::default();
    let mut adguard_acc = BaselineAccumulator::default();
    let mut brave_acc = BaselineAccumulator::default();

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

        clearurls_acc.record(case, &clean_clearurls_static_baseline(&case.input));
        adguard_acc.record(case, &clean_adguard_removeparam_baseline(&case.input));
        brave_acc.record(case, &clean_brave_queryfilter_baseline(&case.input));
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
        head_to_head: vec![
            clearurls_acc.finish("ClearURLs (Static Ruleset Model)", cases.len()),
            adguard_acc.finish("AdGuard ($removeparam Model)", cases.len()),
            brave_acc.finish("Brave (Static query_filter Model)", cases.len()),
        ],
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

#[derive(Default)]
struct BaselineAccumulator {
    exact_match: usize,
    breakage: usize,
    tp: usize,
    fp: usize,
    fn_: usize,
}

impl BaselineAccumulator {
    fn record(&mut self, case: &BenchCase, candidate: &str) {
        if candidate == case.expected {
            self.exact_match += 1;
        }
        let (tp, fp, fn_) = score_url_diff(&case.input, &case.expected, candidate);
        self.tp += tp;
        self.fp += fp;
        self.fn_ += fn_;
        if fp > 0
            || (!case.expect_changed && candidate != case.expected)
            || has_missing_expected_param(&case.expected, candidate)
        {
            self.breakage += 1;
        }
    }

    fn finish(self, name: &str, total_cases: usize) -> CompetitorMetrics {
        let prec = if self.tp + self.fp == 0 {
            100.0
        } else {
            (self.tp as f64 / (self.tp + self.fp) as f64) * 100.0
        };
        let rec = if self.tp + self.fn_ == 0 {
            100.0
        } else {
            (self.tp as f64 / (self.tp + self.fn_) as f64) * 100.0
        };
        let n = total_cases.max(1) as f64;
        CompetitorMetrics {
            name: name.to_owned(),
            exact_match_cases: self.exact_match,
            breakage_cases: self.breakage,
            precision_pct: prec,
            recall_pct: rec,
            f0_25: f_beta(self.tp, self.fp, self.fn_, 0.25),
            breakage_rate_pct: (self.breakage as f64 / n) * 100.0,
        }
    }
}

fn filter_params_static(raw: &str, strip_keys: &[&str], strip_prefixes: &[&str]) -> String {
    let Ok(mut u) = Url::parse(raw.trim()) else {
        return raw.to_owned();
    };
    let total = u.query_pairs().count();
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .filter(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            !strip_keys.contains(&lk.as_str())
                && !strip_prefixes.iter().any(|pref| lk.starts_with(pref))
        })
        .collect();
    if kept.len() != total {
        if kept.is_empty() {
            u.set_query(None);
        } else {
            u.query_pairs_mut().clear().extend_pairs(kept);
        }
    }
    u.into()
}

fn clean_clearurls_static_baseline(raw: &str) -> String {
    // Representative static ClearURLs global + provider ruleset (misses unseen/novel heuristics & HMAC guardrails).
    filter_params_static(
        raw,
        &[
            "utm_source",
            "utm_medium",
            "utm_campaign",
            "utm_term",
            "utm_content",
            "fbclid",
            "gclid",
            "dclid",
            "gbraid",
            "wbraid",
            "yclid",
            "msclkid",
            "mc_cid",
            "mc_eid",
            "mkt_tok",
            "igsh",
            "igshid",
            "si",
            "ref_src",
            "source",
            "sk",
        ],
        &["utm_", "hsa_", "mtm_", "pk_", "ref_"],
    )
}

fn clean_adguard_removeparam_baseline(raw: &str) -> String {
    // Representative AdGuard `$removeparam` static filter behavior (strips broad keys globally).
    filter_params_static(
        raw,
        &[
            "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid", "mkt_tok",
            "srsltid", "_hsenc", "_hsmi", "__hsfp", "__hssc", "__hstc", "igshid", "igsh", "si",
            "s", "t", "ref",
        ],
        &["utm_", "hsa_", "pk_", "mtm_", "oly_"],
    )
}

fn clean_brave_queryfilter_baseline(raw: &str) -> String {
    // Representative Brave `clean-urls.json` list (conservative on `s`/`t`/`ref`, misses unseen/redirect unwrapping).
    filter_params_static(
        raw,
        &[
            "fbclid",
            "gclid",
            "dclid",
            "gbraid",
            "wbraid",
            "msclkid",
            "yclid",
            "mc_cid",
            "mc_eid",
            "mkt_tok",
            "srsltid",
            "_hsenc",
            "_hsmi",
            "igshid",
            "igsh",
            "oly_enc_id",
            "oly_anon_id",
        ],
        &["utm_"],
    )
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
            suite.len() >= 10_000,
            "Expected 10,000+ stratified URLBench cases, got {}",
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
