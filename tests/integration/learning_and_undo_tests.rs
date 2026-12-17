use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use shuddhi::core::config::RuntimeConfig;
use shuddhi::intelligence::pipeline::clean_url_with_cache;
use shuddhi::storage::{LearnedSource, LearnedVerdict, LearningCache, UndoHistory};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("shuddhi_test_{label}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn learning_cache_persists_atomically_and_respects_undo_override_precedence() {
    let dir = unique_temp_dir("cache");

    {
        let mut cache = LearningCache::load_or_create(&dir, 16).unwrap();
        cache.record(
            "www.example.org",
            "trk_token",
            LearnedVerdict::Tracking,
            LearnedSource::CanonicalProbe,
            0.94,
        );
        // Simulate explicit user Undo override on `view_token`
        cache.record(
            "example.org",
            "view_token",
            LearnedVerdict::Functional,
            LearnedSource::UserUndoOverride,
            1.0,
        );
        // Automated probe MUST NOT overwrite an explicit user Undo override
        cache.record(
            "example.org",
            "view_token",
            LearnedVerdict::Tracking,
            LearnedSource::CanonicalProbe,
            0.99,
        );
        cache.save().unwrap();
    }

    let reloaded = LearningCache::load_or_create(&dir, 16).unwrap();
    assert_eq!(
        reloaded.lookup("example.org", "trk_token").unwrap().verdict,
        LearnedVerdict::Tracking
    );
    assert_eq!(
        reloaded
            .lookup("www.example.org", "view_token")
            .unwrap()
            .verdict,
        LearnedVerdict::Functional
    );
    assert_eq!(
        reloaded.lookup("example.org", "view_token").unwrap().source,
        LearnedSource::UserUndoOverride
    );

    let config = RuntimeConfig::default();
    let res = clean_url_with_cache(
        &config,
        &reloaded,
        "https://example.org/item?trk_token=abc&view_token=xyz",
    )
    .unwrap();
    assert_eq!(res.cleaned_url, "https://example.org/item?view_token=xyz");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn undo_history_ring_buffer_enforces_capacity_and_persists() {
    let dir = unique_temp_dir("undo");
    {
        let mut hist = UndoHistory::load_or_create(&dir, 2).unwrap();
        hist.push(
            "https://a.org?utm_source=1".to_owned(),
            "https://a.org".to_owned(),
            "a.org".to_owned(),
            vec!["utm_source".to_owned()],
        );
        hist.push(
            "https://b.org?fbclid=2".to_owned(),
            "https://b.org".to_owned(),
            "b.org".to_owned(),
            vec!["fbclid".to_owned()],
        );
        hist.push(
            "https://c.org?gclid=3".to_owned(),
            "https://c.org".to_owned(),
            "c.org".to_owned(),
            vec!["gclid".to_owned()],
        );
        assert_eq!(hist.len(), 2);
        hist.save().unwrap();
    }

    let mut loaded = UndoHistory::load_or_create(&dir, 2).unwrap();
    assert_eq!(loaded.len(), 2);
    let latest = loaded.pop_latest().unwrap();
    assert_eq!(latest.primary_host, "c.org");
    assert_eq!(loaded.pop_latest().unwrap().primary_host, "b.org");
    assert!(loaded.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_backup_recovery_and_undo_ttl_and_redacted_logging() {
    use shuddhi::daemon::DaemonLog;

    let dir = unique_temp_dir("bak_ttl");

    // 1. Write two valid generations of LearningCache so `.bak` exists, then corrupt primary JSON.
    let mut cache = LearningCache::load_or_create(&dir, 16).unwrap();
    cache.record(
        "docs.example.org",
        "kept_param",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );
    cache.save().unwrap();
    cache.record(
        "docs.example.org",
        "second_param",
        LearnedVerdict::Tracking,
        LearnedSource::CanonicalProbe,
        0.95,
    );
    cache.save().unwrap();

    fs::write(dir.join("learned_verdicts.json"), "{corrupted_json").unwrap();
    let recovered = LearningCache::load_or_create(&dir, 16).unwrap();
    assert!(
        recovered.lookup("docs.example.org", "kept_param").is_some(),
        "Expected automatic recovery from .bak when primary file is corrupted"
    );

    // 2. UndoHistory enforces TTL eviction deterministically.
    let mut hist = UndoHistory::in_memory_with_ttl(8, 900);
    hist.push_at(
        "https://expired.example.org?utm_source=1".to_owned(),
        "https://expired.example.org".to_owned(),
        "expired.example.org".to_owned(),
        vec!["utm_source".to_owned()],
        1_000,
    );
    hist.push_at(
        "https://fresh.example.org?utm_source=2".to_owned(),
        "https://fresh.example.org".to_owned(),
        "fresh.example.org".to_owned(),
        vec!["utm_source".to_owned()],
        1_800,
    );
    assert_eq!(hist.purge_expired_at(1_950), 1);
    assert_eq!(hist.len(), 1);
    assert_eq!(hist.latest().unwrap().primary_host, "fresh.example.org");

    // 3. DaemonLog redacts raw URLs and query secrets by default.
    let log = DaemonLog::new(&dir);
    log.log_probe_refinement(
        "https://private.example.com/secret/doc?token=SUPERSECRET",
        "https://private.example.com/secret/doc",
        &["tracking_id".to_owned()],
    );
    let logged = fs::read_to_string(dir.join("shuddhi.log")).unwrap();
    assert!(!logged.contains("private.example.com"));
    assert!(!logged.contains("SUPERSECRET"));
    assert!(logged.contains("host_hash="));
    assert!(logged.contains("stripped_keys=[tracking_id]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn learning_cache_normalizes_etld_plus_one_and_isolates_multitenant_suffixes() {
    let mut cache = LearningCache::in_memory(32);
    cache.record(
        "m.youtube.com",
        "custom_ref",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );
    assert!(cache.lookup("youtube.com", "custom_ref").is_some());
    assert!(cache.lookup("music.youtube.com", "custom_ref").is_some());
    assert!(
        cache
            .lookup("youtube.com.evil.example", "custom_ref")
            .is_none()
    );

    // Multi-tenant PSL suffix (`github.io`) must isolate distinct user sites.
    cache.record(
        "alice.github.io",
        "tab_id",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );
    assert!(cache.lookup("alice.github.io", "tab_id").is_some());
    assert!(cache.lookup("bob.github.io", "tab_id").is_none());
}
