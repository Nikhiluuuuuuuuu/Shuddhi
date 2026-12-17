use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::core::config::{PrivacyMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::daemon::{
    read_running_pid, request_stop, request_undo, restore_last_undo, run_hidden_daemon,
    undo_signal_path,
};
use crate::intelligence::classifier::{
    extract_samples_from_corpus, train_asymmetric_calibrated_model,
};
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::priors::{
    RulePack, built_in_curated_dnr_rules, ed25519_public_key_from_seed, export_dnr_ruleset_json,
    export_pack_to_dnr_json, parse_external_rules,
};
use crate::platform::autostart::{
    AutostartStatus, add_bin_dir_to_path, autostart_status, install_autostart,
    remove_bin_dir_from_path, uninstall_autostart,
};
use crate::platform::clipboard::SystemClipboard;
use crate::platform::link_broker::{
    disable_link_broker, enable_link_broker, execute_cleaned_open, link_broker_status,
};
use crate::storage::{LearningCache, UndoHistory};

use super::args::{CliArgs, CliCommand, LinkBrokerAction, MemoryAction, PackAction};
use super::completions::{ShellArg, render_shell_completion};
use super::doctor::run_doctor_diagnostics;
use super::native_host::process_native_messaging_stream;

pub fn dispatch(args: CliArgs) -> Result<()> {
    let data_dir_override = args.data_dir.as_deref();
    let debug_unsafe_raw = args.debug_unsafe_raw;
    match args.command {
        None | Some(CliCommand::Daemon) => run_hidden_daemon(data_dir_override, debug_unsafe_raw),
        Some(CliCommand::Start) => cmd_start(data_dir_override, debug_unsafe_raw),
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
            preset,
            persist_undo,
            undo_ttl_secs,
            trusted_pack_pubkey,
        }) => cmd_config(
            data_dir_override,
            privacy,
            scope,
            notify,
            preset,
            persist_undo,
            undo_ttl_secs,
            trusted_pack_pubkey,
        ),
        Some(CliCommand::Memory { action }) => cmd_memory(data_dir_override, action),
        Some(CliCommand::Pack { action }) => cmd_pack(data_dir_override, action),
        Some(CliCommand::Calibrate {
            corpus,
            fp_cost,
            epochs,
        }) => cmd_calibrate(&corpus, fp_cost, epochs),
        Some(CliCommand::Doctor { json }) => cmd_doctor(data_dir_override, json),
        Some(CliCommand::Completions { shell }) => cmd_completions(shell),
        Some(CliCommand::NativeHost) => cmd_native_host(data_dir_override),
        Some(CliCommand::Open {
            url,
            browser,
            args,
            dry_run,
            json,
        }) => cmd_open(
            data_dir_override,
            &url,
            browser.as_deref(),
            &args,
            dry_run,
            json,
        ),
        Some(CliCommand::LinkBroker { action }) => cmd_link_broker(data_dir_override, action),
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

fn cmd_start(data_dir_override: Option<&Path>, debug_unsafe_raw: bool) -> Result<()> {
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

fn cmd_install(data_dir_override: Option<&Path>, no_start: bool, add_to_path: bool) -> Result<()> {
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

fn cmd_uninstall(data_dir_override: Option<&Path>, remove_from_path: bool) -> Result<()> {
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

    let owned_stdin;
    let effective_input = if input == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|source| ShuddhiError::StorageIo {
                path: "stdin".to_owned(),
                source,
            })?;
        owned_stdin = buf;
        owned_stdin.trim_end_matches(&['\r', '\n'][..])
    } else {
        input
    };

    let mut outcome = engine.clean_text(effective_input);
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
            let tag = match item.privacy_impact {
                crate::core::model::PrivacyImpact::IdentityLeak => " [IDENTITY LEAK]",
                crate::core::model::PrivacyImpact::SecurityHygiene => " [HYGIENE]",
                _ => "",
            };
            println!(
                "  - {}={} [{:?} | {:?} | conf={:.2} | H={:.2}]{tag} -> {}",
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
    if !report.security_warnings.is_empty() {
        println!("\nSecurity Warnings:");
        for w in &report.security_warnings {
            println!("  ! [{:?}] {}", w.kind, w.summary);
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
    if let Some(pid) = request_undo(&dir)? {
        let signal = undo_signal_path(&dir);
        for _ in 0..16 {
            if !signal.is_file() {
                println!("Sent Undo signal to running Shuddhi daemon (PID {pid}).");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        println!("Queued Undo request for Shuddhi daemon (PID {pid}).");
        return Ok(());
    }

    if !cfg.persist_undo_history {
        println!(
            "Undo history is RAM-only while the daemon runs (enable with `shuddhi config --persist-undo true`)."
        );
        return Ok(());
    }

    let mut history =
        UndoHistory::load_or_create_with_ttl(&dir, cfg.undo_capacity, cfg.undo_ttl_secs)?;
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

#[allow(clippy::too_many_arguments)]
fn cmd_config(
    data_dir_override: Option<&Path>,
    privacy: Option<super::args::PrivacyArg>,
    scope: Option<super::args::ScopeArg>,
    notify: Option<super::args::NotifyArg>,
    preset: Option<super::args::PresetArg>,
    persist_undo: Option<bool>,
    undo_ttl_secs: Option<u64>,
    trusted_pack_pubkey: Option<String>,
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
    if let Some(pr) = preset {
        cfg.apply_preset(pr.into());
        updated = true;
    }
    if let Some(persist) = persist_undo {
        cfg.persist_undo_history = persist;
        updated = true;
    }
    if let Some(ttl) = undo_ttl_secs {
        cfg.undo_ttl_secs = ttl;
        updated = true;
    }
    if let Some(pk) = trusted_pack_pubkey {
        cfg.trusted_pack_pubkey_hex = if pk.trim().is_empty() { None } else { Some(pk) };
        updated = true;
    }

    if updated {
        cfg.save()?;
        println!(
            "Saved updated settings to {}",
            cfg.config_file_path().display()
        );
    }
    println!("  privacy_mode:         {:?}", cfg.privacy_mode);
    println!("  clipboard_scope:      {:?}", cfg.clipboard_scope);
    println!("  notification_policy:  {:?}", cfg.notification_policy);
    println!("  preset:               {:?}", cfg.preset);
    println!(
        "  thresholds:           uncertain>={:.2}, strip>={:.2}",
        cfg.uncertain_lower, cfg.strip_threshold
    );
    println!("  persist_undo_history: {}", cfg.persist_undo_history);
    println!("  undo_ttl_secs:        {}", cfg.undo_ttl_secs);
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

fn cmd_pack(data_dir_override: Option<&Path>, action: PackAction) -> Result<()> {
    match action {
        PackAction::Keygen => {
            let mut seed = [0u8; 32];
            let now_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            let mut state =
                (now_nanos as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
            for byte in &mut seed {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                *byte = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
            }
            let pubkey = ed25519_public_key_from_seed(&seed);
            println!("signing_seed_hex={}", encode_hex(&seed));
            println!("public_key_hex={}", encode_hex(&pubkey));
        }
        PackAction::Compile {
            input,
            format,
            out,
            signing_seed_hex,
        } => {
            let raw =
                std::fs::read_to_string(&input).map_err(|source| ShuddhiError::StorageIo {
                    path: input.display().to_string(),
                    source,
                })?;
            let rules = parse_external_rules(&raw, format.into())?;
            let seed = RuntimeConfig::parse_hex_32(&signing_seed_hex, "signing_seed_hex")?;
            let packed = RulePack::compile_signed_bytes(&rules, &seed)?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out, &packed).map_err(|source| ShuddhiError::StorageIo {
                path: out.display().to_string(),
                source,
            })?;
            let pubkey = ed25519_public_key_from_seed(&seed);
            println!(
                "Compiled & Ed25519-signed {} rules -> {} ({} bytes, pubkey={})",
                rules.len(),
                out.display(),
                packed.len(),
                encode_hex(&pubkey)
            );
        }
        PackAction::Verify { pack, pubkey_hex } => {
            let expected = match pubkey_hex {
                Some(ref h) => Some(RuntimeConfig::parse_hex_32(h, "pubkey_hex")?),
                None => None,
            };
            let loaded = RulePack::load_verified_file(&pack, expected.as_ref())?;
            println!(
                "Verified Ed25519 signature OK: {} rules (v{}, signer={})",
                loaded.rule_count,
                loaded.version,
                encode_hex(&loaded.signer_pubkey)
            );
        }
        PackAction::Install { pack, pubkey_hex } => {
            let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let expected = match pubkey_hex {
                Some(ref h) => Some(RuntimeConfig::parse_hex_32(h, "pubkey_hex")?),
                None => cfg.parsed_pack_pubkey()?,
            };
            let loaded = RulePack::load_verified_file(&pack, expected.as_ref())?;
            let bytes = std::fs::read(&pack).map_err(|source| ShuddhiError::StorageIo {
                path: pack.display().to_string(),
                source,
            })?;
            let dest = cfg.rule_pack_path();
            crate::core::atomic_io::write_atomic_with_backup(&dest, &bytes)?;
            println!(
                "Installed verified signed pack ({} rules) to {}",
                loaded.rule_count,
                dest.display()
            );
        }
        PackAction::ExportDnr {
            input,
            format,
            pack,
            out,
        } => {
            let json_out = if let Some(ref pack_path) = pack {
                let loaded = RulePack::load_verified_file(pack_path, None)?;
                export_pack_to_dnr_json(&loaded)?
            } else if let Some(ref raw_path) = input {
                let raw = std::fs::read_to_string(raw_path).map_err(|source| {
                    ShuddhiError::StorageIo {
                        path: raw_path.display().to_string(),
                        source,
                    }
                })?;
                let rules = parse_external_rules(&raw, format.into())?;
                export_dnr_ruleset_json(&rules)?
            } else {
                let rules = built_in_curated_dnr_rules();
                export_dnr_ruleset_json(&rules)?
            };
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out, json_out.as_bytes()).map_err(|source| {
                ShuddhiError::StorageIo {
                    path: out.display().to_string(),
                    source,
                }
            })?;
            println!(
                "Exported Chrome MV3 declarativeNetRequest rules -> {}",
                out.display()
            );
        }
    }
    Ok(())
}

fn cmd_calibrate(corpus_path: &Path, fp_cost: f32, epochs: usize) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct RawPair {
        input: String,
        expected: String,
    }
    let raw = std::fs::read_to_string(corpus_path).map_err(|source| ShuddhiError::StorageIo {
        path: corpus_path.display().to_string(),
        source,
    })?;
    let items: Vec<RawPair> =
        serde_json::from_str(&raw).map_err(|err| ShuddhiError::StorageCorruption {
            path: corpus_path.display().to_string(),
            reason: err.to_string(),
        })?;
    let pairs: Vec<(String, String)> = items.into_iter().map(|i| (i.input, i.expected)).collect();
    let samples = extract_samples_from_corpus(&pairs);
    let report = train_asymmetric_calibrated_model(&samples, fp_cost, 0.05, epochs);

    println!(
        "Calibrated on {} Layer-3 parameter samples ({} tracking, {} functional)",
        report.total_samples, report.tracking_samples, report.functional_samples
    );
    println!(
        "  Precision: {:.4} | Recall: {:.4} | F0.25: {:.4} | FP breakage: {}",
        report.precision, report.recall, report.f0_25, report.false_positives
    );
    println!(
        "  Conformal Band: uncertain>={:.2}, strip>={:.2} (abstained={})",
        report.recommended_uncertain_lower,
        report.recommended_strip_threshold,
        report.abstained_uncertain
    );
    println!("  Calibrated BIAS: {:.4}", report.calibrated_bias);
    Ok(())
}

fn cmd_doctor(data_dir_override: Option<&Path>, json: bool) -> Result<()> {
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
    if !report.warnings.is_empty() {
        println!("\nWarnings:");
        for warn in &report.warnings {
            println!("  ! {warn}");
        }
    }
    Ok(())
}

fn cmd_completions(shell: ShellArg) -> Result<()> {
    print!("{}", render_shell_completion(shell));
    Ok(())
}

fn cmd_native_host(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg, cache)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    process_native_messaging_stream(stdin.lock(), stdout.lock(), &engine)
}

fn cmd_open(
    data_dir_override: Option<&Path>,
    url: &str,
    browser: Option<&str>,
    extra_args: &[String],
    dry_run: bool,
    json: bool,
) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg.clone(), cache)?;
    let plan = execute_cleaned_open(url, &cfg, &engine, browser, extra_args, dry_run)?;
    if json {
        let serialized =
            serde_json::to_string_pretty(&plan).map_err(|err| ShuddhiError::StorageCorruption {
                path: "stdout".to_owned(),
                reason: err.to_string(),
            })?;
        println!("{serialized}");
    } else if dry_run {
        println!(
            "Dry-run open -> {} {:?} {:?}",
            plan.browser.display(),
            plan.args,
            plan.cleaned_url
        );
    }
    Ok(())
}

fn cmd_link_broker(data_dir_override: Option<&Path>, action: LinkBrokerAction) -> Result<()> {
    match action {
        LinkBrokerAction::Enable { browser, args } => {
            let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let exe = resolve_shuddhi_exe()?;
            let msg = enable_link_broker(&exe, &mut cfg, browser.as_deref(), &args)?;
            println!("{msg}");
        }
        LinkBrokerAction::Disable => {
            let msg = disable_link_broker()?;
            println!("{msg}");
        }
        LinkBrokerAction::Status { json } => {
            let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let report = link_broker_status(&cfg);
            if json {
                let serialized = serde_json::to_string_pretty(&report).map_err(|err| {
                    ShuddhiError::StorageCorruption {
                        path: "stdout".to_owned(),
                        reason: err.to_string(),
                    }
                })?;
                println!("{serialized}");
            } else {
                println!("Shuddhi Link Broker ({})", report.os);
                println!("  Registered:   {}", report.registered);
                println!("  Detail:       {}", report.registration_detail);
                println!(
                    "  Target:       {}",
                    report
                        .configured_browser
                        .as_deref()
                        .unwrap_or("(auto-detect first non-Shuddhi browser)")
                );
                println!("  Domain Rules: {}", cfg.broker_domain_profiles.len());
                println!("  Detected Browsers:");
                for b in &report.detected_browsers {
                    println!("    - {} ({})", b.name, b.path.display());
                }
            }
        }
        LinkBrokerAction::Route {
            domain,
            browser,
            args,
            remove,
        } => {
            let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
            let norm = domain.trim().to_ascii_lowercase();
            cfg.broker_domain_profiles
                .retain(|r| !r.domain.eq_ignore_ascii_case(&norm));
            if !remove {
                cfg.broker_domain_profiles
                    .push(crate::core::config::DomainBrowserRule {
                        domain: norm.clone(),
                        browser,
                        args,
                    });
                cfg.save()?;
                println!("Saved domain browser route for '{norm}'.");
            } else {
                cfg.save()?;
                println!("Removed domain browser route for '{norm}'.");
            }
        }
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
