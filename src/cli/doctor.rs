use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::core::atomic_io::exists_primary_or_backup;
use crate::core::config::RuntimeConfig;
use crate::core::error::Result;
use crate::daemon::read_running_pid;
use crate::platform::autostart::{AutostartStatus, autostart_status};
#[cfg(target_os = "linux")]
use crate::platform::clipboard::WaylandDataControlStatus;
use crate::platform::clipboard::{ClipboardBackend, SystemClipboard, probe_wayland_data_control};
use crate::platform::tray::has_graphical_session;
use crate::priors::RulePack;
use crate::storage::LearningCache;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub os: &'static str,
    pub data_dir: PathBuf,
    pub daemon_pid: Option<u32>,
    pub autostart: String,
    pub graphical_session: bool,
    pub clipboard_accessible: bool,
    pub clipboard_sequence: Option<u64>,
    pub wayland_protocol: String,
    pub config_present: bool,
    pub cache_entries: usize,
    pub rule_pack_status: String,
    pub rule_pack_rules: usize,
    pub auto_pause_sensitive_apps: bool,
    pub global_undo_hotkey: bool,
    pub persist_undo_history: bool,
    pub enterprise_policy: String,
    pub probe_proxy: String,
    pub probe_ohttp_relay: String,
    pub smart_router_rules: usize,
    pub warnings: Vec<String>,
}

/// Inspects lock health, storage/backup integrity, Ed25519 rule packs, clipboard backends,
/// Wayland protocols, graphical tray readiness, and autostart state.
///
/// Time Complexity:  O(K) where K = learned cache entries loaded from disk
/// Space Complexity: O(K) temporary cache table during verification
pub fn run_doctor_diagnostics(data_dir_override: Option<&Path>) -> Result<DoctorReport> {
    let mut warnings = Vec::new();
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();

    let cfg_path = cfg.config_file_path();
    let config_present = exists_primary_or_backup(&cfg_path);

    let daemon_pid = read_running_pid(&dir);

    let autostart = match autostart_status() {
        Ok(AutostartStatus::Installed { detail }) => format!("installed ({detail})"),
        Ok(AutostartStatus::NotInstalled) => "not installed".to_owned(),
        Err(err) => {
            warnings.push(format!("autostart probe failed: {err}"));
            format!("error: {err}")
        }
    };

    let graphical_session = has_graphical_session();
    if !graphical_session {
        warnings.push("No graphical desktop session detected (daemon runs headless).".to_owned());
    }

    let clipboard = SystemClipboard::new();
    let (clipboard_accessible, clipboard_sequence) = match clipboard.read_snapshot() {
        Ok(snap) => (true, snap.sequence),
        Err(err) => {
            warnings.push(format!("clipboard probe failed: {err}"));
            (false, None)
        }
    };

    let wl_status = probe_wayland_data_control();
    let wayland_protocol = wl_status.summary();
    #[cfg(target_os = "linux")]
    if matches!(
        wl_status,
        WaylandDataControlStatus::UnsupportedCompositor { .. }
    ) {
        warnings.push(
            "Wayland compositor does not advertise ext-data-control-v1 or zwlr-data-control-manager-v1; XWayland fallback only."
                .to_owned(),
        );
    }

    let cache_path = dir.join("learning_cache.json");
    let cache_entries = match LearningCache::load_or_create(&dir, cfg.cache_capacity) {
        Ok(c) => c.len(),
        Err(err) => {
            warnings.push(format!(
                "learning cache unreadable at {}: {err}",
                cache_path.display()
            ));
            0
        }
    };

    let pack_path = cfg.rule_pack_path();
    let (rule_pack_status, rule_pack_rules) = if pack_path.is_file() {
        let expected_pk = cfg.parsed_pack_pubkey().unwrap_or(None);
        match RulePack::load_verified_file(&pack_path, expected_pk.as_ref()) {
            Ok(pack) => ("verified-ed25519".to_owned(), pack.rule_count),
            Err(err) => {
                warnings.push(format!("rule pack verification failed: {err}"));
                (format!("invalid ({err})"), 0)
            }
        }
    } else {
        ("not-installed (built-in priors active)".to_owned(), 0)
    };

    let enterprise_policy = match crate::platform::policy_os::load_effective_policy() {
        Ok(Some(p)) => format!(
            "active ({})",
            p.source_description.unwrap_or_else(|| "system".to_owned())
        ),
        Ok(None) => "none".to_owned(),
        Err(err) => {
            warnings.push(format!("enterprise policy parse error: {err}"));
            format!("error ({err})")
        }
    };

    Ok(DoctorReport {
        os: std::env::consts::OS,
        data_dir: dir,
        daemon_pid,
        autostart,
        graphical_session,
        clipboard_accessible,
        clipboard_sequence,
        wayland_protocol,
        config_present,
        cache_entries,
        rule_pack_status,
        rule_pack_rules,
        auto_pause_sensitive_apps: cfg.auto_pause_sensitive_apps,
        global_undo_hotkey: cfg.global_undo_hotkey,
        persist_undo_history: cfg.persist_undo_history,
        enterprise_policy,
        probe_proxy: cfg
            .probe_proxy_url
            .clone()
            .unwrap_or_else(|| "direct".to_owned()),
        probe_ohttp_relay: cfg
            .probe_ohttp_relay_url
            .clone()
            .unwrap_or_else(|| "disabled".to_owned()),
        smart_router_rules: cfg.broker_domain_profiles.len(),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn doctor_diagnostics_reports_storage_and_integrity_status() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("shuddhi_doctor_{nanos}"));
        fs::create_dir_all(&temp_dir).unwrap();

        let mut cfg = RuntimeConfig::load_or_default(Some(&temp_dir)).unwrap();
        cfg.data_dir = Some(temp_dir.clone());
        cfg.save().unwrap();

        let report = run_doctor_diagnostics(Some(&temp_dir)).unwrap();
        assert_eq!(report.data_dir, temp_dir);
        assert!(report.config_present);
        assert!(report.daemon_pid.is_none());
        assert_eq!(report.rule_pack_rules, 0);
        assert!(!report.persist_undo_history);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
