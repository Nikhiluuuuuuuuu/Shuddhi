use std::io::{self, Read};
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::core::config::{PrivacyMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::daemon::{request_undo, restore_last_undo, undo_signal_path};
use crate::engine::CleaningEngine;
use crate::platform::clipboard::SystemClipboard;
use crate::storage::{LearningCache, UndoHistory};

use super::super::args::{MemoryAction, NotifyArg, PresetArg, PrivacyArg, ScopeArg};
use super::super::completions::{ShellArg, render_shell_completion};

pub(super) fn cmd_clean(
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

pub(super) fn cmd_explain(data_dir_override: Option<&Path>, url: &str, json: bool) -> Result<()> {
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

pub(super) fn cmd_undo(data_dir_override: Option<&Path>) -> Result<()> {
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
pub(super) fn cmd_config(
    data_dir_override: Option<&Path>,
    privacy: Option<PrivacyArg>,
    scope: Option<ScopeArg>,
    notify: Option<NotifyArg>,
    preset: Option<PresetArg>,
    persist_undo: Option<bool>,
    undo_ttl_secs: Option<u64>,
    trusted_pack_pubkey: Option<String>,
    proxy: Option<String>,
    ohttp_relay: Option<String>,
    suspicious_ephemeral: Option<bool>,
) -> Result<()> {
    let mut cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let policy_locked = crate::platform::policy_os::load_effective_policy()
        .ok()
        .flatten()
        .is_some_and(|p| p.lock_user_overrides);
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
    if let Some(px) = proxy {
        cfg.probe_proxy_url = if px.trim().is_empty() { None } else { Some(px) };
        updated = true;
    }
    if let Some(rel) = ohttp_relay {
        cfg.probe_ohttp_relay_url = if rel.trim().is_empty() {
            None
        } else {
            Some(rel)
        };
        updated = true;
    }
    if let Some(eph) = suspicious_ephemeral {
        cfg.broker_route_suspicious_ephemeral = eph;
        updated = true;
    }

    if updated {
        if policy_locked {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "enterprise_policy".to_owned(),
                reason: "enterprise MDM policy locks user configuration overrides".to_owned(),
            });
        }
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
    println!(
        "  probe_proxy:          {}",
        cfg.probe_proxy_url.as_deref().unwrap_or("(direct)")
    );
    println!(
        "  probe_ohttp_relay:    {}",
        cfg.probe_ohttp_relay_url.as_deref().unwrap_or("(disabled)")
    );
    println!(
        "  suspicious_ephemeral: {}",
        cfg.broker_route_suspicious_ephemeral
    );
    Ok(())
}

pub(super) fn cmd_memory(data_dir_override: Option<&Path>, action: MemoryAction) -> Result<()> {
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

pub(super) fn cmd_completions(shell: ShellArg) -> Result<()> {
    print!("{}", render_shell_completion(shell));
    Ok(())
}

pub(super) fn cmd_playground(data_dir_override: Option<&Path>) -> Result<()> {
    let cfg = RuntimeConfig::load_or_default(data_dir_override)?;
    let dir = cfg.resolved_data_dir();
    let cache = LearningCache::load_or_create(&dir, cfg.cache_capacity)?;
    let engine = CleaningEngine::new(cfg, cache)?;

    let samples = [
        (
            "Social Share + Trackers",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&si=IdentityLeakToken&utm_source=share&fbclid=IwAR2abc",
        ),
        (
            "Email Bounce Wrapper",
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.amazon.com%2FProduct-Title%2Fdp%2FB09XS7JWHH%3Ftag%3Daff-20%26th%3D1&h=AT0x99",
        ),
        (
            "AWS Presigned URL (Protected Atomically)",
            "https://bucket.s3.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeefcafebabe1234567890abcdef&utm_source=portal",
        ),
    ];

    println!("Shuddhi 30-Second Interactive Playground (Zero Network / Zero Telemetry)");
    println!("==========================================================================");
    for (label, raw) in samples {
        let rep = engine.clean_url(raw)?;
        let stripped: Vec<&str> = rep.removed_params.iter().map(|p| p.key.as_str()).collect();
        println!("\n[{label}]");
        println!("  Raw:      {raw}");
        println!("  Cleaned:  {}", rep.cleaned_url);
        println!(
            "  Action:   {} in {} µs (stripped: {})",
            if rep.changed { "CLEANED" } else { "PROTECTED" },
            rep.elapsed_micros,
            if stripped.is_empty() {
                "none".to_owned()
            } else {
                stripped.join(", ")
            }
        );
    }

    println!(
        "\nCopy sample #1 directly into clipboard to test live tray cleaning right now (y/N)? "
    );
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_ok()
        && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    {
        use crate::platform::clipboard::ClipboardBackend;
        let clip = SystemClipboard::new();
        clip.write_text(samples[0].1)?;
        println!("Copied sample tracking URL to clipboard — check your tray & notification!");
    }
    Ok(())
}
