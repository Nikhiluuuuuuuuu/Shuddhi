use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::core::config::{PrivacyMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::daemon::{read_running_pid, request_stop, restore_last_undo, run_hidden_daemon};
use crate::intelligence::pipeline::CleaningEngine;
use crate::platform::autostart::{
    AutostartStatus, add_bin_dir_to_path, autostart_status, install_autostart,
    remove_bin_dir_from_path, uninstall_autostart,
};
use crate::platform::clipboard::SystemClipboard;
use crate::storage::{LearningCache, UndoHistory};

use super::args::{CliArgs, CliCommand, MemoryAction};

pub fn dispatch(args: CliArgs) -> Result<()> {
    let data_dir_override = args.data_dir.as_deref();
    match args.command {
        None | Some(CliCommand::Daemon) => run_hidden_daemon(data_dir_override),
        Some(CliCommand::Start) => cmd_start(data_dir_override),
        Some(CliCommand::Stop) => cmd_stop(data_dir_override),
        Some(CliCommand::Status) => cmd_status(data_dir_override),
        Some(CliCommand::Install {
            no_start,
            add_to_path,
        }) => cmd_install(data_dir_override, no_start, add_to_path),
        Some(CliCommand::Uninstall { remove_from_path }) => {
            cmd_uninstall(data_dir_override, remove_from_path)
        }
        Some(CliCommand::Clean {
            input,
            json,
            offline,
            verify,
        }) => cmd_clean(data_dir_override, &input, json, offline, verify),
        Some(CliCommand::Explain { url, json }) => cmd_explain(data_dir_override, &url, json),
        Some(CliCommand::Undo) => cmd_undo(data_dir_override),
        Some(CliCommand::Config {
            privacy,
            scope,
            notify,
        }) => cmd_config(data_dir_override, privacy, scope, notify),
        Some(CliCommand::Memory { action }) => cmd_memory(data_dir_override, action),
    }
}

fn resolve_shuddhi_exe() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut candidates = Vec::new();
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join("Applications/Shuddhi.app/Contents/MacOS/shuddhi"));
        }
        candidates.push(PathBuf::from(
            "/Applications/Shuddhi.app/Contents/MacOS/shuddhi",
        ));
        for c in candidates {
            if c.is_file() {
                return Ok(c);
            }
        }
    }

    std::env::current_exe().map_err(|source| ShuddhiError::StorageIo {
        path: "current_exe".to_owned(),
        source,
    })
}

fn spawn_detached_daemon(shuddhi_exe: &Path, data_dir: Option<&Path>) -> Result<u32> {
    let mut cmd = Command::new(shuddhi_exe);
    if let Some(dir) = data_dir {
        cmd.arg("--data-dir").arg(dir);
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

fn cmd_start(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    if let Some(pid) = read_running_pid(&dir) {
        println!("Shuddhi daemon is already running (PID {pid}).");
        return Ok(());
    }
    let shuddhi_exe = resolve_shuddhi_exe()?;
    let pid = spawn_detached_daemon(&shuddhi_exe, data_dir_override)?;
    println!("Started hidden Shuddhi daemon (PID {pid}).");
    Ok(())
}

fn cmd_stop(data_dir_override: Option<&Path>) -> Result<()> {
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

fn cmd_status(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let pid = read_running_pid(&dir);
    let autostart = autostart_status()?;
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let undo = UndoHistory::load_or_create(&dir, cfg.undo_capacity)?;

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
    println!("  Learned Keys: {}", cache.len());
    println!("  Undo Stack:   {}", undo.len());
    println!("  Data Dir:     {}", dir.display());
    Ok(())
}

fn cmd_install(data_dir_override: Option<&Path>, no_start: bool, add_to_path: bool) -> Result<()> {
    let shuddhi_exe = resolve_shuddhi_exe()?;
    if add_to_path {
        if let Some(dir) = shuddhi_exe.parent() {
            if add_bin_dir_to_path(dir)? {
                println!("Added {} to User PATH.", dir.display());
            }
        }
    }
    let msg = install_autostart(&shuddhi_exe)?;
    println!("{msg}");
    if !no_start {
        cmd_start(data_dir_override)?;
    }
    Ok(())
}

fn cmd_uninstall(data_dir_override: Option<&Path>, remove_from_path: bool) -> Result<()> {
    cmd_stop(data_dir_override)?;
    let msg = uninstall_autostart()?;
    println!("{msg}");
    if remove_from_path {
        if let Ok(shuddhi_exe) = resolve_shuddhi_exe() {
            if let Some(dir) = shuddhi_exe.parent() {
                if remove_bin_dir_from_path(dir)? {
                    println!("Removed {} from User PATH.", dir.display());
                }
            }
        }
    }
    Ok(())
}

fn cmd_clean(
    data_dir_override: Option<&Path>,
    input: &str,
    json: bool,
    offline: bool,
    verify: bool,
) -> Result<()> {
    let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    if offline {
        cfg.privacy_mode = PrivacyMode::StrictOffline;
    }
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg, cache)?;

    let mut outcome = engine.clean_text(input);
    if verify && !offline {
        for report in &mut outcome.reports {
            if let Some(verified_url) = engine.verify_and_learn_async_targets(report, false) {
                if let Some(pos) = outcome.cleaned_text.find(&report.cleaned_url) {
                    outcome
                        .cleaned_text
                        .replace_range(pos..pos + report.cleaned_url.len(), &verified_url);
                    outcome.changed = true;
                }
                report.cleaned_url = verified_url;
                report.changed = true;
            }
        }
    }

    if json {
        let serialized = serde_json::to_string_pretty(&outcome).map_err(|e| {
            ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: e.to_string(),
            }
        })?;
        println!("{serialized}");
    } else {
        println!("{}", outcome.cleaned_text);
    }
    Ok(())
}

fn cmd_explain(data_dir_override: Option<&Path>, url: &str, json: bool) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg, cache)?;
    let report = engine.clean_url(url)?;

    if json {
        let serialized =
            serde_json::to_string_pretty(&report).map_err(|e| ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: e.to_string(),
            })?;
        println!("{serialized}");
        return Ok(());
    }

    println!("Original: {}", report.original_url);
    println!("Cleaned:  {}", report.cleaned_url);
    println!(
        "Changed:  {} ({} µs)",
        report.changed, report.elapsed_micros
    );
    if !report.removed_params.is_empty() {
        println!("\nRemoved:");
        for item in &report.removed_params {
            println!(
                "  - {}={} [{:?} | {:?} | conf={:.2} | H={:.2}] -> {}",
                item.key,
                item.value_preview,
                item.location,
                item.source,
                item.confidence,
                item.entropy_bits,
                item.reason
            );
        }
    }
    if !report.kept_params.is_empty() {
        println!("\nPreserved:");
        for item in &report.kept_params {
            println!(
                "  + {}={} [{:?} | {:?} | conf={:.2} | H={:.2}] -> {}",
                item.key,
                item.value_preview,
                item.label,
                item.source,
                item.confidence,
                item.entropy_bits,
                item.reason
            );
        }
    }
    Ok(())
}

fn cmd_undo(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let mut history = UndoHistory::load_or_create(&dir, cfg.undo_capacity)?;
    let mut cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let clipboard = SystemClipboard::new();

    let Some(record) = restore_last_undo(&mut history, &mut cache, &clipboard)? else {
        println!("Undo history is empty.");
        return Ok(());
    };

    println!(
        "Restored original URL to clipboard and learned Functional override for [{}] on {}.",
        record.removed_keys.join(", "),
        record.primary_host
    );
    Ok(())
}

fn cmd_config(
    data_dir_override: Option<&Path>,
    privacy: Option<super::args::PrivacyArg>,
    scope: Option<super::args::ScopeArg>,
    notify: Option<super::args::NotifyArg>,
) -> Result<()> {
    let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let mut updated = false;
    if let Some(p) = privacy {
        cfg.privacy_mode = p.into();
        updated = true;
    }
    if let Some(s) = scope {
        cfg.clipboard_scope = s.into();
        updated = true;
    }
    if let Some(n) = notify {
        cfg.notification_policy = n.into();
        updated = true;
    }

    if updated {
        cfg.save()?;
        println!(
            "Saved updated settings to {}",
            cfg.config_file_path().display()
        );
    }
    println!("  privacy_mode:        {:?}", cfg.privacy_mode);
    println!("  clipboard_scope:     {:?}", cfg.clipboard_scope);
    println!("  notification_policy: {:?}", cfg.notification_policy);
    Ok(())
}

fn cmd_memory(data_dir_override: Option<&Path>, action: MemoryAction) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let mut cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;

    match action {
        MemoryAction::List => {
            let entries = cache.snapshot_entries();
            if entries.is_empty() {
                println!("No learned parameter verdicts recorded yet.");
            } else {
                for e in entries {
                    println!(
                        "  {} | {} -> {:?} ({:?}, conf={:.2}, hits={})",
                        e.host, e.key, e.verdict, e.source, e.confidence, e.hits
                    );
                }
            }
        }
        MemoryAction::Clear => {
            cache.clear()?;
            println!("Cleared all learned verdicts.");
        }
    }
    Ok(())
}
