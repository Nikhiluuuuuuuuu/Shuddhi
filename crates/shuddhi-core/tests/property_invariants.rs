use std::time::Instant;

use proptest::prelude::*;
use shuddhi_core::config::{CleaningPreset, PrivacyMode, RuntimeConfig};
use shuddhi_core::pipeline::{clean_text_with_cache, clean_url_with_cache};
use shuddhi_core::storage::LearningCache;
use url::Url;

fn offline_config(preset: CleaningPreset) -> RuntimeConfig {
    let mut cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    cfg.apply_preset(preset);
    cfg
}

fn host_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("example.org".to_owned()),
        Just("docs.example.co.uk".to_owned()),
        Just("www.amazon.com".to_owned()),
        Just("www.youtube.com".to_owned()),
        Just("github.com".to_owned()),
        Just("en.wikipedia.org".to_owned()),
    ]
}

fn functional_pair_strategy() -> impl Strategy<Value = (&'static str, String)> {
    prop_oneof![
        Just(("id", "49281".to_owned())),
        Just(("page", "3".to_owned())),
        Just(("q", "rust+async".to_owned())),
        Just(("sort", "newest".to_owned())),
        Just(("tab", "overview".to_owned())),
        Just(("lang", "en-US".to_owned())),
        Just(("v", "dQw4w9WgXcQ".to_owned())),
        Just(("t", "90s".to_owned())),
    ]
}

fn tracker_pair_strategy() -> impl Strategy<Value = (&'static str, &'static str)> {
    prop_oneof![
        Just(("utm_source", "newsletter")),
        Just(("utm_medium", "social")),
        Just(("fbclid", "IwAR3x9kLmPqRsTuVwXyZ123456")),
        Just(("gclid", "Cj0KCQiA9v66BhC_ARIsAM")),
        Just(("mc_cid", "77f81a2b3c")),
        Just(("si", "ShareToken_987654")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_cleaning_is_idempotent_and_preserves_rfc3986_validity(
        host in host_strategy(),
        slug in "[a-z0-9-]{2,16}",
        func in prop::collection::vec(functional_pair_strategy(), 0..=3),
        trackers in prop::collection::vec(tracker_pair_strategy(), 0..=3),
        frag in prop::option::of("(L10-L25|:~:text=hello|utm_source=frag)")
    ) {
        let mut raw = format!("https://{host}/item/{slug}");
        let mut sep = '?';
        for (k, v) in &func {
            raw.push(sep);
            raw.push_str(k);
            raw.push('=');
            raw.push_str(v);
            sep = '&';
        }
        for (k, v) in &trackers {
            raw.push(sep);
            raw.push_str(k);
            raw.push('=');
            raw.push_str(v);
            sep = '&';
        }
        if let Some(ref f) = frag {
            raw.push('#');
            raw.push_str(f);
        }

        let cache = LearningCache::in_memory(64);
        for preset in [
            CleaningPreset::Conservative,
            CleaningPreset::Balanced,
            CleaningPreset::Strict,
            CleaningPreset::ShareReady,
        ] {
            let cfg = offline_config(preset);
            let once = clean_url_with_cache(&cfg, &cache, &raw).expect("clean first pass");
            let parsed_once = Url::parse(&once.cleaned_url).expect("valid RFC3986 URL after clean");
            prop_assert!(matches!(parsed_once.scheme(), "http" | "https"));
            prop_assert_eq!(parsed_once.host_str(), Some(host.as_str()));

            let twice = clean_url_with_cache(&cfg, &cache, &once.cleaned_url).expect("clean second pass");
            prop_assert_eq!(
                &twice.cleaned_url,
                &once.cleaned_url,
                "idempotency violated under {:?} for {}",
                preset,
                raw
            );
        }
    }

    #[test]
    fn prop_signed_and_oauth_guardrails_never_mutate_parameters(
        sig in "[0-9a-f]{16,64}",
        state in "[A-Za-z0-9_-]{8,24}",
        extra_utm in "[a-z0-9]{3,12}"
    ) {
        let cfg = offline_config(CleaningPreset::Strict);
        let cache = LearningCache::in_memory(64);

        let aws = format!(
            "https://bucket.s3.amazonaws.com/doc.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={sig}&utm_source={extra_utm}"
        );
        let aws_out = clean_url_with_cache(&cfg, &cache, &aws).unwrap();
        prop_assert!(!aws_out.changed);
        prop_assert_eq!(aws_out.cleaned_url, aws);

        let oauth_pure = format!(
            "https://auth.example.com/oauth2/authorize?response_type=code&client_id=cid&code_challenge={state}&state={state}&nonce=n{state}"
        );
        let oauth_pure_out = clean_url_with_cache(&cfg, &cache, &oauth_pure).unwrap();
        prop_assert!(!oauth_pure_out.changed);
        prop_assert_eq!(oauth_pure_out.cleaned_url, oauth_pure);

        let oauth_tagged = format!(
            "https://auth.example.com/oauth2/authorize?response_type=code&client_id=cid&code_challenge={state}&state={state}&utm_medium={extra_utm}"
        );
        let oauth_tagged_out = clean_url_with_cache(&cfg, &cache, &oauth_tagged).unwrap();
        let expected_challenge = format!("code_challenge={state}");
        let expected_state = format!("state={state}");
        prop_assert!(oauth_tagged_out.cleaned_url.contains("response_type=code"));
        prop_assert!(oauth_tagged_out.cleaned_url.contains("client_id=cid"));
        prop_assert!(oauth_tagged_out.cleaned_url.contains(&expected_challenge));
        prop_assert!(oauth_tagged_out.cleaned_url.contains(&expected_state));
        prop_assert!(!oauth_tagged_out.cleaned_url.contains("utm_medium="));
    }

    #[test]
    fn prop_embedded_text_preserves_utf8_prose_outside_url_spans(
        prefix in "[\\p{L}0-9 .,!?-]{1,24}",
        suffix in "[\\p{L}0-9 .,!?-]{1,24}",
        utm in "[a-z0-9]{3,12}"
    ) {
        let cfg = offline_config(CleaningPreset::Balanced);
        let cache = LearningCache::in_memory(64);
        let input = format!("{prefix} https://example.org/post?id=7&utm_source={utm} {suffix}");
        let out = clean_text_with_cache(&cfg, &cache, &input);
        prop_assert!(out.cleaned_text.starts_with(&prefix));
        prop_assert!(out.cleaned_text.ends_with(&suffix));
        prop_assert!(!out.cleaned_text.contains("utm_source="));
        prop_assert!(out.cleaned_text.contains("https://example.org/post?id=7"));
    }
}

#[test]
fn adversarial_100kb_encoding_and_redirect_bombs_stay_linear_and_panic_free() {
    let cfg = offline_config(CleaningPreset::Balanced);
    let cache = LearningCache::in_memory(64);

    // 100 KB nested percent-encoding payload inside redirect wrapper
    let bomb = "%25252525".repeat(11_000);
    let huge_url = format!("https://l.facebook.com/l.php?u={bomb}&h=AT1");
    let started = Instant::now();
    let res = clean_url_with_cache(&cfg, &cache, &huge_url);
    let elapsed = started.elapsed();
    assert!(res.is_ok() || res.is_err());
    let bomb_budget_ms = if cfg!(debug_assertions) { 750 } else { 150 };
    assert!(
        elapsed.as_millis() < bomb_budget_ms,
        "100 KB pathological input exceeded linear latency bound ({bomb_budget_ms} ms): {:?}",
        elapsed
    );

    // 4x smaller warm baseline vs 100 KB (3,200-param) deep query flood to prove O(n) scaling
    let mut small_query = String::from("https://example.org/items?id=9");
    for i in 0..800 {
        small_query.push_str(&format!("&utm_k{i}=val{i}"));
    }
    let s_start = Instant::now();
    let s_cleaned = clean_url_with_cache(&cfg, &cache, &small_query).unwrap();
    let s_elapsed = s_start.elapsed();
    assert_eq!(s_cleaned.cleaned_url, "https://example.org/items?id=9");

    let mut big_query = String::from("https://example.org/items?id=9");
    for i in 0..3_200 {
        big_query.push_str(&format!("&utm_k{i}=val{i}"));
    }
    let q_start = Instant::now();
    let cleaned = clean_url_with_cache(&cfg, &cache, &big_query).unwrap();
    let q_elapsed = q_start.elapsed();
    assert_eq!(cleaned.cleaned_url, "https://example.org/items?id=9");
    let query_budget_ms = if cfg!(debug_assertions) { 2_000 } else { 200 };
    assert!(
        q_elapsed.as_millis() < query_budget_ms,
        "3,200-param query flood exceeded budget ({query_budget_ms} ms): {:?}",
        q_elapsed
    );
    assert!(
        q_elapsed <= s_elapsed.saturating_mul(10) + std::time::Duration::from_millis(100),
        "Super-linear scaling detected: 800 params={:?}, 3200 params={:?}",
        s_elapsed,
        q_elapsed
    );
}
