use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use shuddhi::core::config::{
    CleaningPreset, POLICY_PATH_ENV, PortableRuleBundle, PrivacyMode, RuntimeConfig,
};
use shuddhi::engine::CleaningEngine;
use shuddhi::platform::policy_os::load_effective_policy;
use shuddhi::platform::tray::{
    DiffChipKind, RecentCleanDiff, StatsSnapshot, StatsViewModel, TraySharedState, UpdateUiState,
    format_recent_diff_summary,
};
use shuddhi::storage::{LearnedSource, LearnedVerdict, LearningCache};

static POLICY_ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "shuddhi_int_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn enterprise_policy_os_and_sync_bundle_enforce_corporate_guardrails_end_to_end() {
    let _guard = POLICY_ENV_LOCK.lock().unwrap();
    let dir = temp_test_dir("policy_sync");
    let policy_path = dir.join("policy.toml");

    let policy_toml = r#"
forced_privacy_mode = "strict_offline"
forced_preset = "balanced"
allow_probing = false
lock_user_overrides = true
block_homograph_links = true
mandatory_blocked_domains = ["phish.corp.invalid"]

[[mandatory_protected_params]]
domain = "sso.corp.example"
key = "trk_corp_id"
"#;
    fs::write(&policy_path, policy_toml).expect("write policy toml");

    let prev = env::var_os(POLICY_PATH_ENV);
    // SAFETY: Protected by global `POLICY_ENV_LOCK` within single-test scope.
    unsafe {
        env::set_var(POLICY_PATH_ENV, &policy_path);
    }

    let loaded = load_effective_policy()
        .expect("load policy")
        .expect("policy file exists");
    assert_eq!(loaded.forced_privacy_mode, Some(PrivacyMode::StrictOffline));
    assert!(loaded.lock_user_overrides);
    assert!(loaded.is_domain_blocked("login.phish.corp.invalid"));

    // Simulate portable bundle trying to override preset + privacy mode to Strict / BalancedHybrid.
    let mut foreign_cfg = RuntimeConfig::default();
    foreign_cfg.apply_preset(CleaningPreset::Strict);
    foreign_cfg.privacy_mode = PrivacyMode::BalancedHybrid;
    let mut foreign_cache = LearningCache::in_memory(32);
    foreign_cache.record(
        "docs.example.org",
        "context",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );
    let bundle = PortableRuleBundle::from_runtime_state(&foreign_cfg, &foreign_cache);
    let json_text = bundle.to_json_string().expect("serialize sync json");
    let sync_json_path = dir.join("sync_bundle.json");
    fs::write(&sync_json_path, &json_text).expect("write sync json");

    let reloaded = PortableRuleBundle::from_json_str(
        &fs::read_to_string(&sync_json_path).expect("read sync json"),
    )
    .expect("decode sync json");

    let mut local_cfg = RuntimeConfig::default();
    let mut local_cache = LearningCache::in_memory(64);
    let imported = reloaded
        .apply_to_state(&mut local_cfg, &mut local_cache, Some(&loaded))
        .expect("apply sync with policy");
    assert_eq!(imported, 1);

    // Locked MDM policy prevents changing local_cfg privacy/preset, while still protecting `trk_corp_id`.
    assert_eq!(local_cfg.privacy_mode, PrivacyMode::StrictOffline);
    assert_eq!(local_cfg.preset, CleaningPreset::Balanced);

    let engine = CleaningEngine::new(local_cfg, local_cache).expect("engine");
    let corp_out = engine
        .clean_url("https://auth.sso.corp.example/login?trk_corp_id=Tenant42&utm_source=portal")
        .expect("clean corp URL");
    assert!(corp_out.changed);
    assert_eq!(
        corp_out.cleaned_url,
        "https://auth.sso.corp.example/login?trk_corp_id=Tenant42"
    );

    if let Some(old_val) = prev {
        // SAFETY: Restoring env var under `POLICY_ENV_LOCK`.
        unsafe {
            env::set_var(POLICY_PATH_ENV, old_val);
        }
    } else {
        // SAFETY: Removing test env var under `POLICY_ENV_LOCK`.
        unsafe {
            env::remove_var(POLICY_PATH_ENV);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tray_shared_state_diff_chips_and_view_model_pipeline_syncs_clean_deltas() {
    let shared = TraySharedState::new(false, false);
    shared.record_clean_stats(3, 1, 96);
    shared.record_clean_diff(RecentCleanDiff {
        host: "docs.example.org".to_owned(),
        removed_keys: vec![
            "utm_source".to_owned(),
            "fbclid".to_owned(),
            "gclid".to_owned(),
        ],
        hops_removed: 1,
        bytes_saved: 96,
        security_warning_count: 0,
    });
    shared.set_update_state(UpdateUiState::UpToDate {
        latest: env!("CARGO_PKG_VERSION").to_owned(),
    });

    let snap = StatsSnapshot::from_shared(&shared);
    let vm = StatsViewModel::from_snapshot(&snap);

    assert_eq!(vm.tiles[0].value, "1");
    assert_eq!(vm.tiles[1].value, "3");
    assert_eq!(vm.tiles[2].value, "1");
    assert_eq!(vm.tiles[3].value, "96 B");
    assert_eq!(vm.update_button_label, "Up to date");
    assert_eq!(vm.diff_chips.len(), 3);
    assert_eq!(vm.diff_chips[0].kind, DiffChipKind::RemovedParam);
    assert_eq!(vm.diff_chips[0].label, "-3 params");
    assert_eq!(vm.diff_chips[1].label, "-1 hop");
    assert_eq!(vm.diff_chips[2].label, "-96 B");

    let summary = format_recent_diff_summary(shared.latest_clean_diff().as_ref()).expect("summary");
    assert!(summary.contains("docs.example.org"));
    assert!(summary.contains("-utm_source"));
}
