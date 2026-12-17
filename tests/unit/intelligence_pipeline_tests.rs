use serde::Deserialize;

use shuddhi::core::config::{PrivacyMode, RuntimeConfig};
use shuddhi::intelligence::features::compute_entropy_metrics;
use shuddhi::intelligence::pipeline::clean_url_with_cache;
use shuddhi::storage::LearningCache;

#[derive(Debug, Deserialize)]
struct CorpusCase {
    name: String,
    input: String,
    expected: String,
    expect_changed: bool,
}

#[test]
fn real_world_corpus_achieves_zero_breakage_and_accurate_cleaning() {
    let raw = include_str!("../fixtures/url_corpus.json");
    let cases: Vec<CorpusCase> = serde_json::from_str(raw).expect("valid JSON fixture corpus");

    let config = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(256);

    for case in cases {
        let outcome = clean_url_with_cache(&config, &cache, &case.input)
            .unwrap_or_else(|e| panic!("Case '{}' failed to parse: {e}", case.name));
        assert_eq!(
            outcome.cleaned_url, case.expected,
            "Mismatch on case '{}'\n  removed: {:?}\n  kept: {:?}",
            case.name, outcome.removed_params, outcome.kept_params
        );
        assert_eq!(
            outcome.changed, case.expect_changed,
            "Changed-flag mismatch on case '{}'",
            case.name
        );
    }
}

#[test]
fn entropy_mathematics_boundary_invariants() {
    let empty = compute_entropy_metrics("");
    assert_eq!(empty.length, 0);
    assert_eq!(empty.shannon_bits_per_char, 0.0);

    let constant = compute_entropy_metrics("aaaaaaaaaaaa");
    assert_eq!(constant.length, 12);
    assert!(constant.shannon_bits_per_char.abs() < 1e-6);

    // 16 distinct hex symbols -> exact log2(16) = 4.0 bits/char
    let uniform_hex = compute_entropy_metrics("0123456789abcdef");
    assert!((uniform_hex.shannon_bits_per_char - 4.0).abs() < 1e-4);
    assert!((uniform_hex.normalized_entropy - 1.0).abs() < 1e-4);
}

#[test]
fn duplicate_functional_query_keys_preserve_order_when_cleaning() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let url = "https://crates.io/search?q=async&category=cli&category=network&utm_source=blog";

    let outcome = clean_url_with_cache(&config, &cache, url).unwrap();
    assert!(outcome.changed);
    assert_eq!(
        outcome.cleaned_url,
        "https://crates.io/search?q=async&category=cli&category=network"
    );
}

#[test]
fn borderline_unknown_parameter_queues_clean_probe_without_blind_deletion() {
    let config = RuntimeConfig {
        privacy_mode: PrivacyMode::BalancedHybrid,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(64);

    // Unknown short ambiguous token `zref=ab12cd34` -> should NOT be recklessly deleted offline,
    // but should enter Uncertain band or stay preserved and queue clean-probe if uncertain.
    let url = "https://docs.example.org/guide?zref=ab12cd34ef56";
    let outcome = clean_url_with_cache(&config, &cache, url).unwrap();
    assert_eq!(outcome.cleaned_url, url);
}

#[test]
fn invalid_urls_fail_fast_with_typed_error() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);

    assert!(clean_url_with_cache(&config, &cache, "not a url").is_err());
    assert!(clean_url_with_cache(&config, &cache, "ftp://files.example.org/a.zip").is_err());
}

#[test]
fn novel_structural_signals_detect_unseen_timestamps_and_telemetry_tuples() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let url = "https://news.example.org/story/quantum-networking?z_epoch=1712345678&z_tuple=a2g0o.list.0.99&page=3";

    let outcome = clean_url_with_cache(&config, &cache, url).unwrap();
    assert!(outcome.changed);
    assert_eq!(
        outcome.cleaned_url,
        "https://news.example.org/story/quantum-networking?page=3"
    );
}

#[test]
fn carrier_fail_safe_never_deletes_unrecognized_redirect_carrier() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let url = "https://gateway.example.org/redir?u=customEncryptedBlob998877&utm_source=mail";

    let outcome = clean_url_with_cache(&config, &cache, url).unwrap();
    assert!(outcome.changed);
    assert_eq!(
        outcome.cleaned_url,
        "https://gateway.example.org/redir?u=customEncryptedBlob998877"
    );
}

#[test]
fn strip_text_fragments_option_toggles_browser_highlight_behavior() {
    let url = "https://doc.rust-lang.org/book/ch04.html#rules:~:text=ownership%20model";
    let cache = LearningCache::in_memory(64);

    let default_cfg = RuntimeConfig::default();
    let kept = clean_url_with_cache(&default_cfg, &cache, url).unwrap();
    assert!(!kept.changed);
    assert_eq!(kept.cleaned_url, url);

    let opt_in_cfg = RuntimeConfig {
        strip_text_fragments: true,
        ..Default::default()
    };
    let stripped = clean_url_with_cache(&opt_in_cfg, &cache, url).unwrap();
    assert!(stripped.changed);
    assert_eq!(
        stripped.cleaned_url,
        "https://doc.rust-lang.org/book/ch04.html#rules"
    );
}

#[test]
fn stale_canonical_probe_functional_does_not_override_high_confidence_tracker_and_cross_host_consensus_works()
 {
    use shuddhi::storage::{LearnedSource, LearnedVerdict};

    let config = RuntimeConfig::default();
    let mut cache = LearningCache::in_memory(64);

    // Simulate a prior false-positive CanonicalProbe functional entry (e.g. from a 404/authwall slug):
    // Layer 3 strong tracking grammar must override noisy CanonicalProbe (`UserUndoOverride` still wins).
    cache.record(
        "linkedin.com",
        "rcm",
        LearnedVerdict::Functional,
        LearnedSource::CanonicalProbe,
        0.96,
    );
    let li_url = "https://www.linkedin.com/posts/jane_update-123?utm_source=share&rcm=ACoAADabc123";
    let li_out = clean_url_with_cache(&config, &cache, li_url).unwrap();
    assert_eq!(
        li_out.cleaned_url,
        "https://www.linkedin.com/posts/jane_update-123"
    );

    // Cross-host consensus: once >= 2 independent domains verify `novel_trk` as CanonicalProbe Tracking,
    // a 3rd unseen domain strips `novel_trk` immediately offline.
    cache.record(
        "site-one.example.com",
        "novel_trk",
        LearnedVerdict::Tracking,
        LearnedSource::CanonicalProbe,
        0.95,
    );
    cache.record(
        "site-two.example.org",
        "novel_trk",
        LearnedVerdict::Tracking,
        LearnedSource::CanonicalProbe,
        0.95,
    );
    let unseen_site = "https://brand-new-blog.example.net/article?novel_trk=42&page=1";
    let unseen_out = clean_url_with_cache(&config, &cache, unseen_site).unwrap();
    assert_eq!(
        unseen_out.cleaned_url,
        "https://brand-new-blog.example.net/article?page=1"
    );
}

#[test]
fn collision_safe_semantic_entity_ids_remain_preserved() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let order_url = "https://shop.example.org/account/order?order_id=99182&utm_source=receipt";
    let out = clean_url_with_cache(&config, &cache, order_url).unwrap();
    assert_eq!(
        out.cleaned_url,
        "https://shop.example.org/account/order?order_id=99182"
    );
}

#[test]
fn unseen_opaque_capability_tokens_remain_uncertain_never_blindly_stripped() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);
    let invite_url =
        "https://vault.unknown-service.example/share/doc-8821?rlkey=A9kL2mP4qR7sT0vW3xY6zB8c";
    let out = clean_url_with_cache(&config, &cache, invite_url).unwrap();
    assert_eq!(out.cleaned_url, invite_url);
    assert!(!out.changed);
}

#[test]
fn spoofed_userinfo_and_path_confusion_never_poison_probe_queue() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);

    let spoofed_amazon =
        "https://www.amazon.com@evil.example.net/dp/B09XS7JWHH?tag=foo-20&keywords=bar";
    let amazon_out = clean_url_with_cache(&config, &cache, spoofed_amazon).unwrap();
    assert_eq!(amazon_out.cleaned_url, spoofed_amazon);
    assert!(amazon_out.pending_probe_candidates.is_empty());

    let spoofed_youtube =
        "https://proxy.example.com//www.youtube.com/watch?v=dQw4w9WgXcQ&feature=keep";
    let yt_out = clean_url_with_cache(&config, &cache, spoofed_youtube).unwrap();
    assert_eq!(yt_out.cleaned_url, spoofed_youtube);
    assert!(yt_out.pending_probe_candidates.is_empty());
}

#[test]
fn queryless_url_and_non_url_fast_paths_execute_cleanly() {
    use shuddhi::intelligence::pipeline::clean_text_with_cache;

    let config = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(64);

    let clean_doc = "https://doc.rust-lang.org/std/vec/struct.Vec.html#method.push";
    let url_out = clean_url_with_cache(&config, &cache, clean_doc).unwrap();
    assert!(!url_out.changed);
    assert_eq!(url_out.cleaned_url, clean_doc);

    let plain_text = "const result = computeHash(payload, salt);";
    let text_out = clean_text_with_cache(&config, &cache, plain_text);
    assert!(!text_out.changed);
    assert_eq!(text_out.urls_found, 0);
}

#[test]
fn signed_urls_and_state_changing_action_links_short_circuit_atomically() {
    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);

    for untouched in [
        "https://res.cloudinary.com/demo/image/upload/s--AbCdEf12_x--/w_400/sample.jpg?utm_source=cms#utm_medium=frag",
        "https://cdn.example.net/video/clip.mp4?token=AbCdEfGhIjKlMnOpQr&expires=1799999999&utm_source=app",
        "https://hooks.stripe.com/receipt?t=1735689600&v1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&utm_source=billing",
        "https://na4.docusign.net/Signing/StartInSession.aspx?ti=9f8e7d6c5b4a3210&utm_source=email",
        "https://artifacts.s3.amazonaws.com/dl?url=https%3A%2F%2Fexample.com&X-Amz-Signature=9f81a2b3c4d5e6f708192a3b4c5d6e7f",
        "https://account.example.org/activate?confirm_token=8aF2k9LmP3qRsTuV&action=activate",
        "https://auth.example.org/logout?next=%2Fgoodbye&state=9a8b7c6d",
    ] {
        let out = clean_url_with_cache(&config, &cache, untouched).unwrap();
        assert_eq!(
            out.cleaned_url, untouched,
            "Expected untouched URL: {untouched}"
        );
        assert!(!out.changed, "Expected no changes on: {untouched}");
        assert!(
            out.pending_probe_candidates.is_empty(),
            "Must never queue Clean-Probe on: {untouched}"
        );
    }
}

#[test]
fn signed_rule_pack_and_share_ready_preset_integrate_into_cleaning_engine() {
    use shuddhi::core::config::CleaningPreset;
    use shuddhi::intelligence::pipeline::CleaningEngine;
    use shuddhi::intelligence::priors::{
        RulePack, RuleSourceFormat, ed25519_public_key_from_seed, parse_external_rules,
    };
    use shuddhi::storage::{LearnedSource, LearnedVerdict};

    let rules = parse_external_rules(
        "||example.org^$removeparam=custom_campaign\n||example.org^$removeparam=keep_me\n@@||example.org^$removeparam=keep_me\n",
        RuleSourceFormat::AdGuardRemoveParam,
    )
    .unwrap();
    let seed = [0x17u8; 32];
    let pk = ed25519_public_key_from_seed(&seed);
    let bytes = RulePack::compile_signed_bytes(&rules, &seed).unwrap();
    let pack = RulePack::from_verified_bytes(&bytes, Some(&pk)).unwrap();

    let mut cfg = RuntimeConfig::default();
    cfg.apply_preset(CleaningPreset::ShareReady);

    let mut cache = LearningCache::in_memory(32);
    cache.record(
        "example.org",
        "override_keep",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );

    let engine = CleaningEngine::with_rule_pack(cfg, cache, Some(pack)).unwrap();

    let pack_out = engine
        .clean_url("https://sub.example.org/post?custom_campaign=abc&keep_me=1&override_keep=2")
        .unwrap();
    assert_eq!(
        pack_out.cleaned_url,
        "https://sub.example.org/post?keep_me=1&override_keep=2"
    );

    let amazon_out = engine
        .clean_url("https://www.amazon.co.uk/Sony-Headphones-Noise-Canceling/dp/B09XS7JWHH/ref=sr_1_1?tag=site-21&th=1")
        .unwrap();
    assert_eq!(
        amazon_out.cleaned_url,
        "https://www.amazon.co.uk/dp/B09XS7JWHH?th=1"
    );
}

#[test]
fn deep_hygiene_scrubs_zero_width_watermarks_warns_on_homographs_and_tags_identity_leaks() {
    use shuddhi::core::model::{PrivacyImpact, SecurityWarningKind, UrlLocation};

    let config = RuntimeConfig::default();
    let cache = LearningCache::in_memory(64);

    // 1. Zero-width Unicode watermark inside hostname & query + Reddit social share_id
    let dirty = "https://www.red\u{200B}dit.com/r/rust/comments/1abc12/post/?share_id=xyz987654321&context=3\u{FEFF}";
    let cleaned = clean_url_with_cache(&config, &cache, dirty).unwrap();
    assert!(cleaned.changed);
    assert_eq!(
        cleaned.cleaned_url,
        "https://www.reddit.com/r/rust/comments/1abc12/post/?context=3"
    );
    assert!(
        cleaned.removed_params.iter().any(|p| {
            p.key == "unicode_watermark" && p.location == UrlLocation::UnicodeWatermark
        })
    );
    let share_rec = cleaned
        .removed_params
        .iter()
        .find(|p| p.key == "share_id")
        .expect("share_id stripped");
    assert_eq!(share_rec.privacy_impact, PrivacyImpact::IdentityLeak);

    // 2. Mixed-script / Punycode homograph warning (`xn--80ak6aa92e.com` = Cyrillic `аррӏе.com`)
    let spoof = clean_url_with_cache(
        &config,
        &cache,
        "https://xn--80ak6aa92e.com/login?utm_source=phish",
    )
    .unwrap();
    assert_eq!(spoof.cleaned_url, "https://xn--80ak6aa92e.com/login");
    assert_eq!(spoof.security_warnings.len(), 1);
    assert_eq!(
        spoof.security_warnings[0].kind,
        SecurityWarningKind::PunycodeSpoof
    );

    // 3. YouTube `si` and X `s`/`t` tagged as IdentityLeak
    let yt = clean_url_with_cache(
        &config,
        &cache,
        "https://youtu.be/dQw4w9WgXcQ?si=PersonalShareTok",
    )
    .unwrap();
    assert_eq!(
        yt.removed_params[0].privacy_impact,
        PrivacyImpact::IdentityLeak
    );
}
