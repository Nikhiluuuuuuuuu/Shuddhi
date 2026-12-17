use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::core::config::RuntimeConfig;
use crate::core::error::{Result, ShuddhiError};
use crate::daemon::{read_running_pid, request_stop};
use crate::engine::CleaningEngine;
use crate::platform::autostart::{
    AutostartStatus, add_bin_dir_to_path, autostart_status, install_autostart,
    remove_bin_dir_from_path, uninstall_autostart,
};
use crate::storage::{LearningCache, UndoHistory};

use super::super::doctor::run_doctor_diagnostics;
use super::super::native_host::process_native_messaging_stream;
use super::resolve_shuddhi_exe;

fn spawn_detached_daemon(
    shuddhi_exe: &Path,
    data_dir: Option<&Path>,
    debug_unsafe_raw: bool,
) -> Result<u32> {
    let mut cmd = Command::new(shuddhi_exe);
    if let Some(dir) = data_dir {
        cmd.arg("--data-dir").arg(dir);
    }
    if debug_unsafe_raw {
        cmd.arg("--debug-unsafe-raw");
    }
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let child = cmd.spawn().map_err(|source| ShuddhiError::StorageIo {
        path: shuddhi_exe.display().to_string(),
        source,
    })?;
    Ok(child.id())
}

pub(super) fn cmd_start(data_dir_override: Option<&Path>, debug_unsafe_raw: bool) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    if let Some(pid) = read_running_pid(&dir) {
        println!("Shuddhi daemon is already running (PID {pid}).");
        return Ok(());
    }
    let shuddhi_exe = resolve_shuddhi_exe()?;
    let pid = spawn_detached_daemon(&shuddhi_exe, data_dir_override, debug_unsafe_raw)?;
    println!("Started hidden Shuddhi daemon (PID {pid}).");
    Ok(())
}

pub(super) fn cmd_stop(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    match request_stop(&dir)? {
        Some(pid) => {
            for _ in 0..20 {
                if read_running_pid(&dir).is_none() {
                    println!("Stopped Shuddhi daemon (PID {pid}).");
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(150));
            }
            println!("Stop signal sent to Shuddhi daemon (PID {pid}).");
        }
        None => println!("Shuddhi daemon is not currently running."),
    }
    Ok(())
}

pub(super) fn cmd_status(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let pid = read_running_pid(&dir);
    let autostart = autostart_status()?;
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let undo_count = if cfg.persist_undo_history {
        UndoHistory::load_or_create_with_ttl(&dir, cfg.undo_capacity, cfg.undo_ttl_secs)?.len()
    } else {
        0
    };

    println!("Shuddhi Status");
    println!(
        "  Daemon:       {}",
        pid.map(|p| format!("running (PID {p})"))
            .unwrap_or_else(|| "stopped".to_owned())
    );
    println!(
        "  Autostart:    {}",
        match autostart {
            AutostartStatus::Installed { detail } => format!("installed ({detail})"),
            AutostartStatus::NotInstalled => "not installed".to_owned(),
        }
    );
    println!("  Privacy Mode: {:?}", cfg.privacy_mode);
    println!("  Scope:        {:?}", cfg.clipboard_scope);
    println!("  Notify:       {:?}", cfg.notification_policy);
    println!(
        "  Undo Storage: {}",
        if cfg.persist_undo_history {
            format!("disk (TTL {}s, {undo_count} saved)", cfg.undo_ttl_secs)
        } else {
            format!("ram-only (TTL {}s)", cfg.undo_ttl_secs)
        }
    );
    println!("  Learned Keys: {}", cache.len());
    println!("  Data Dir:     {}", dir.display());
    Ok(())
}

pub(super) fn cmd_install(
    data_dir_override: Option<&Path>,
    no_start: bool,
    add_to_path: bool,
) -> Result<()> {
    let shuddhi_exe = resolve_shuddhi_exe()?;
    if add_to_path
        && let Some(dir) = shuddhi_exe.parent()
        && add_bin_dir_to_path(dir)?
    {
        println!("Added {} to User PATH.", dir.display());
    }
    let msg = install_autostart(&shuddhi_exe)?;
    println!("{msg}");
    if !no_start {
        cmd_start(data_dir_override, false)?;
    }
    Ok(())
}

pub(super) fn cmd_uninstall(
    data_dir_override: Option<&Path>,
    remove_from_path: bool,
) -> Result<()> {
    cmd_stop(data_dir_override)?;
    let msg = uninstall_autostart()?;
    println!("{msg}");
    if remove_from_path
        && let Ok(shuddhi_exe) = resolve_shuddhi_exe()
        && let Some(dir) = shuddhi_exe.parent()
        && remove_bin_dir_from_path(dir)?
    {
        println!("Removed {} from User PATH.", dir.display());
    }
    Ok(())
}

pub(super) fn cmd_doctor(data_dir_override: Option<&Path>, json: bool) -> Result<()> {
    let report = run_doctor_diagnostics(data_dir_override)?;
    if json {
        let serialized = serde_json::to_string_pretty(&report).map_err(|err| {
            ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: err.to_string(),
            }
        })?;
        println!("{serialized}");
        return Ok(());
    }

    println!("Shuddhi Doctor ({})", report.os);
    println!("  Data Dir:         {}", report.data_dir.display());
    println!(
        "  Daemon Lock:      {}",
        report
            .daemon_pid
            .map(|p| format!("running (PID {p})"))
            .unwrap_or_else(|| "stopped (clean)".to_owned())
    );
    println!("  Config Present:   {}", report.config_present);
    println!("  Autostart:        {}", report.autostart);
    println!("  Graphical Tray:   {}", report.graphical_session);
    println!("  Clipboard Access: {}", report.clipboard_accessible);
    println!("  Wayland Control:  {}", report.wayland_protocol);
    println!("  Learned Entries:  {}", report.cache_entries);
    println!(
        "  Signed Rule Pack: {} ({} rules)",
        report.rule_pack_status, report.rule_pack_rules
    );
    println!("  App Auto-Pause:   {}", report.auto_pause_sensitive_apps);
    println!("  Global Hotkey:    {}", report.global_undo_hotkey);
    println!("  Persist Undo:     {}", report.persist_undo_history);
    println!("  Enterprise MDM:   {}", report.enterprise_policy);
    println!("  Probe Proxy:      {}", report.probe_proxy);
    println!("  OHTTP Relay:      {}", report.probe_ohttp_relay);
    println!("  Router Profiles:  {}", report.smart_router_rules);
    if !report.warnings.is_empty() {
        println!("\nWarnings:");
        for warn in &report.warnings {
            println!("  ! {warn}");
        }
    }
    Ok(())
}

pub(super) fn cmd_native_host(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg, cache)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    process_native_messaging_stream(stdin.lock(), stdout.lock(), &engine)
}

pub(super) fn cmd_update(
    data_dir_override: Option<&Path>,
    check_only: bool,
    json: bool,
) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();

    if check_only {
        match crate::updater::check_for_update(&dir, None, None, None)? {
            crate::updater::UpdateCheckOutcome::UpToDate { current, latest } => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "current_version": current,
                            "latest_version": latest,
                            "update_available": false,
                        })
                    );
                } else {
                    println!("Shuddhi v{current} is up to date (latest: v{latest}).");
                }
            }
            crate::updater::UpdateCheckOutcome::UpdateAvailable {
                current,
                latest,
                asset,
                cached_path,
                ..
            } => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "update_available",
                            "current_version": current,
                            "latest_version": latest,
                            "update_available": true,
                            "asset_name": asset.name,
                            "cached": cached_path.is_some(),
                        })
                    );
                } else {
                    println!(
                        "Update available: v{current} -> v{latest} ({}{}). Run `shuddhi update` to upgrade.",
                        asset.name,
                        if cached_path.is_some() {
                            ", cached & verified"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        return Ok(());
    }

    let summary =
        crate::updater::check_and_install_update(&dir, None, None, None, false, &[], |phase| {
            if !json {
                match phase {
                    crate::updater::UpdatePhase::Checking => {
                        eprintln!("Checking for Shuddhi releases...");
                    }
                    crate::updater::UpdatePhase::Downloading {
                        version,
                        received_bytes,
                        total_bytes,
                    } => {
                        if let Some(tot) = total_bytes.filter(|&t| t > 0) {
                            let pct = (received_bytes * 100 / tot).min(100);
                            eprint!("\rDownloading v{version}... {pct}%");
                        }
                    }
                    crate::updater::UpdatePhase::Verifying { version } => {
                        eprintln!("\nVerifying SHA-256 checksum for v{version}...");
                    }
                    crate::updater::UpdatePhase::Installing { version } => {
                        eprintln!("Installing v{version}...");
                    }
                }
            }
        })?;

    if json {
        let serialized = serde_json::to_string_pretty(&summary).map_err(|err| {
            ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: err.to_string(),
            }
        })?;
        println!("{serialized}");
    } else {
        println!("{}", summary.detail);
    }
    Ok(())
}
