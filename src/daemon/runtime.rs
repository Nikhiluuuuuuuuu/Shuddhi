use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crossbeam_channel::{Receiver, RecvTimeoutError, bounded, select};

use crate::core::config::{PrivacyMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::engine::CleaningEngine;
use crate::platform::clipboard::{ClipboardBackend, SystemClipboard, spawn_clipboard_watcher};
use crate::platform::hotkey::spawn_global_undo_hotkey;
use crate::platform::notifications::{DesktopNotifier, NotificationPayload, Notifier};
use crate::platform::tray::{
    TrayCommand, TrayLoopEvent, TraySharedState, UpdateUiState, create_tray_event_loop,
    has_graphical_session, run_tray_event_loop,
};
use crate::storage::{LearningCache, UndoHistory};
use crate::updater::{InstallMethod, UpdatePhase, check_and_install_update, detect_install_method};

use super::clipboard_processor::{ClipboardDigest, ClipboardProcessor};
use super::daemon_log::DaemonLog;
use super::single_instance::{InstanceLockGuard, request_undo};

/// Runs Shuddhi's clipboard purifier with a cross-OS system tray icon (when a graphical desktop
/// is available) or falls back cleanly to headless daemon mode on terminal-only Linux hosts.
pub fn run_hidden_daemon(explicit_data_dir: Option<&Path>, debug_unsafe_raw: bool) -> Result<()> {
    let mut config = RuntimeConfig::load_or_default(explicit_data_dir)?;
    if let Ok(Some(policy)) = crate::platform::policy_os::load_effective_policy() {
        policy.apply_to_config(&mut config);
    }
    config.debug_unsafe_raw |= debug_unsafe_raw;
    let data_dir = config.resolved_data_dir();
    let lock = InstanceLockGuard::acquire(&data_dir)?;
    let log = DaemonLog::with_raw_logging(&data_dir, config.debug_unsafe_raw);
    log.info(&format!(
        "Shuddhi starting (PID {}, privacy={:?}, scope={:?}, persist_undo={}, raw_logs={})",
        std::process::id(),
        config.privacy_mode,
        config.clipboard_scope,
        config.persist_undo_history,
        config.debug_unsafe_raw
    ));

    let initial_hybrid = config.privacy_mode == PrivacyMode::BalancedHybrid;
    let initial_preset = config.preset;
    let enable_global_hotkey = config.global_undo_hotkey;
    let mut cache = LearningCache::load_or_create(&data_dir, config.cache_capacity)?;
    if let Ok(Some(policy)) = crate::platform::policy_os::load_effective_policy() {
        policy.seed_protected_params(&mut cache);
    }
    let undo = if config.persist_undo_history {
        UndoHistory::load_or_create_with_ttl(&data_dir, config.undo_capacity, config.undo_ttl_secs)?
    } else {
        UndoHistory::in_memory_with_ttl(config.undo_capacity, config.undo_ttl_secs)
    };
    let initial_can_undo = !undo.is_empty();
    let engine = CleaningEngine::new(config, cache)?;

    let clipboard = Arc::new(SystemClipboard::new());

    if !has_graphical_session() {
        let undo_data_dir = data_dir.clone();
        let notifier = Arc::new(DesktopNotifier::with_undo_handler(Arc::new(move || {
            let _ = request_undo(&undo_data_dir);
        })));
        let mut processor = ClipboardProcessor::new(
            engine,
            Arc::clone(&clipboard),
            notifier,
            undo,
            true,
            false,
            Some(log.clone()),
        );
        let (clip_tx, clip_rx) = bounded::<()>(4);
        let watcher_shutdown = spawn_clipboard_watcher(clip_tx)?;
        seed_initial_digest(&clipboard, &mut processor);
        log.info("No graphical display detected; running in headless daemon mode.");
        run_headless_loop(&lock, &log, &mut processor, &clip_rx);
        watcher_shutdown.stop();
        drop(lock);
        return Ok(());
    }

    let (event_loop, proxy) = create_tray_event_loop();
    let shared = Arc::new(
        TraySharedState::new(initial_hybrid, initial_can_undo).with_preset(initial_preset),
    );
    let (cmd_tx, cmd_rx) = bounded::<TrayCommand>(16);

    let toast_cmd_tx = cmd_tx.clone();
    let notifier = Arc::new(DesktopNotifier::with_undo_handler(Arc::new(move || {
        let _ = toast_cmd_tx.send(TrayCommand::UndoLast);
    })));
    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        notifier,
        undo,
        true,
        false,
        Some(log.clone()),
    );
    processor.attach_tray(Arc::clone(&shared), proxy.clone());

    let (clip_tx, clip_rx) = bounded::<()>(4);
    let watcher_shutdown = spawn_clipboard_watcher(clip_tx)?;
    seed_initial_digest(&clipboard, &mut processor);

    let (hotkey_rx, hotkey_guard) = if enable_global_hotkey {
        let (hk_tx, hk_rx) = bounded::<()>(4);
        let guard = spawn_global_undo_hotkey(hk_tx);
        (hk_rx, guard)
    } else {
        (crossbeam_channel::never(), None)
    };

    let worker_shared = Arc::clone(&shared);
    let worker_proxy = proxy.clone();
    let worker_log = log.clone();
    let worker_data_dir = data_dir.clone();
    let worker_cmd_tx = cmd_tx.clone();
    let worker_notifier = Arc::new(DesktopNotifier::new());
    let pending_relaunch: Arc<std::sync::Mutex<Option<PathBuf>>> =
        Arc::new(std::sync::Mutex::new(None));
    let worker_relaunch = Arc::clone(&pending_relaunch);

    let worker_handle = thread::Builder::new()
        .name("shuddhi-clipboard-worker".to_owned())
        .spawn(move || {
            run_worker_loop(
                lock,
                worker_log,
                &mut processor,
                &clip_rx,
                &cmd_rx,
                &hotkey_rx,
                &worker_shared,
                &worker_proxy,
                &worker_data_dir,
                &worker_cmd_tx,
                &worker_notifier,
                &worker_relaunch,
            );
            watcher_shutdown.stop();
            if let Some(guard) = hotkey_guard {
                guard.stop();
            }
        })
        .map_err(|source| ShuddhiError::StorageIo {
            path: "shuddhi-clipboard-worker".to_owned(),
            source,
        })?;

    run_tray_event_loop(event_loop, proxy, shared, cmd_tx, &data_dir, worker_handle)?;

    if let Some(target_exe) = pending_relaunch.lock().ok().and_then(|mut g| g.take()) {
        spawn_upgraded_instance(&target_exe);
    }
    Ok(())
}

fn seed_initial_digest<N: Notifier + 'static>(
    clipboard: &Arc<SystemClipboard>,
    processor: &mut ClipboardProcessor<SystemClipboard, N>,
) {
    if let Ok(snap) = clipboard.read_snapshot()
        && let Some(ref initial) = snap.text
    {
        processor.last_observed = Some(ClipboardDigest::from_parts(
            initial,
            snap.html.as_deref(),
            snap.sequence,
        ));
    }
}

fn run_headless_loop<C: ClipboardBackend + 'static, N: Notifier + 'static>(
    lock: &InstanceLockGuard,
    log: &DaemonLog,
    processor: &mut ClipboardProcessor<C, N>,
    clip_rx: &Receiver<()>,
) {
    loop {
        if lock.stop_requested() {
            log.info("Stop signal received; shutting down cleanly.");
            break;
        }
        if lock.take_undo_request()
            && let Err(err) = processor.undo_last()
        {
            log.warn(&format!("External undo failed: {err}"));
        }
        match clip_rx.recv_timeout(Duration::from_millis(350)) {
            Ok(()) => {
                while clip_rx.try_recv().is_ok() {}
                if let Err(err) = processor.process_once() {
                    log.warn(&format!("Clipboard cycle error: {err}"));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                log.warn("Clipboard watcher channel disconnected.");
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_loop<C: ClipboardBackend + 'static, N: Notifier + 'static>(
    lock: InstanceLockGuard,
    log: DaemonLog,
    processor: &mut ClipboardProcessor<C, N>,
    clip_rx: &Receiver<()>,
    cmd_rx: &Receiver<TrayCommand>,
    hotkey_rx: &Receiver<()>,
    shared: &Arc<TraySharedState>,
    proxy: &tao::event_loop::EventLoopProxy<TrayLoopEvent>,
    data_dir: &Path,
    cmd_tx: &crossbeam_channel::Sender<TrayCommand>,
    notifier: &Arc<DesktopNotifier>,
    pending_relaunch: &Arc<std::sync::Mutex<Option<PathBuf>>>,
) {
    let poll_tick = crossbeam_channel::tick(Duration::from_millis(350));
    let update_in_flight = Arc::new(AtomicBool::new(false));

    loop {
        if lock.stop_requested() {
            log.info("Stop signal received; shutting down cleanly.");
            let _ = proxy.send_event(TrayLoopEvent::ExternalStop);
            break;
        }

        select! {
            recv(clip_rx) -> msg => {
                if msg.is_err() {
                    log.warn("Clipboard watcher channel disconnected.");
                    let _ = proxy.send_event(TrayLoopEvent::ExternalStop);
                    break;
                }
                while clip_rx.try_recv().is_ok() {}
                match processor.process_once() {
                    Ok(Some(out)) if out.changed => {
                        shared.can_undo.store(processor.has_undo_history(), Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(_) => {}
                    Err(err) => log.warn(&format!("Clipboard cycle error: {err}")),
                }
            }
            recv(hotkey_rx) -> hk => {
                if hk.is_ok() {
                    while hotkey_rx.try_recv().is_ok() {}
                    match processor.undo_last() {
                        Ok(Some(_)) => {
                            log.info("Executed Undo via global hotkey.");
                        }
                        Ok(None) => {}
                        Err(err) => log.warn(&format!("Global hotkey undo failed: {err}")),
                    }
                    shared.can_undo.store(processor.has_undo_history(), Ordering::Relaxed);
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                }
            }
            recv(cmd_rx) -> cmd => {
                match cmd {
                    Ok(TrayCommand::TogglePause) => {
                        let next = !processor.is_paused();
                        processor.set_paused(next);
                        shared.paused.store(next, Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(TrayCommand::SetHybridMode(hybrid)) => {
                        let mode = if hybrid {
                            PrivacyMode::BalancedHybrid
                        } else {
                            PrivacyMode::StrictOffline
                        };
                        if let Err(err) = processor.set_privacy_mode(mode) {
                            log.warn(&format!("Failed to persist privacy mode: {err}"));
                        } else {
                            shared.hybrid_mode.store(hybrid, Ordering::Relaxed);
                        }
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(TrayCommand::SetPreset(preset)) => {
                        if let Err(err) = processor.set_preset(preset) {
                            log.warn(&format!("Failed to persist preset: {err}"));
                        } else {
                            shared.set_preset(preset);
                        }
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(TrayCommand::UndoLast) => {
                        if let Err(err) = processor.undo_last() {
                            log.warn(&format!("Undo failed: {err}"));
                        }
                        shared.can_undo.store(processor.has_undo_history(), Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(TrayCommand::CheckForUpdates) => {
                        if update_in_flight
                            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            spawn_tray_update_task(
                                Arc::clone(&update_in_flight),
                                Arc::clone(shared),
                                proxy.clone(),
                                data_dir.to_path_buf(),
                                cmd_tx.clone(),
                                Arc::clone(notifier),
                                Arc::clone(pending_relaunch),
                                log.clone(),
                            );
                        }
                    }
                    Ok(TrayCommand::Quit) | Err(_) => {
                        log.info("Tray quit requested; shutting down cleanly.");
                        break;
                    }
                }
            }
            recv(poll_tick) -> _ => {
                if lock.stop_requested() {
                    log.info("Stop signal received; shutting down cleanly.");
                    let _ = proxy.send_event(TrayLoopEvent::ExternalStop);
                    break;
                }
                let _ = processor.refresh_foreground_pause();
                if lock.take_undo_request() {
                    if let Err(err) = processor.undo_last() {
                        log.warn(&format!("External undo failed: {err}"));
                    }
                    shared
                        .can_undo
                        .store(processor.has_undo_history(), Ordering::Relaxed);
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                }
                if let Ok(mut history) = processor.undo_history.lock() {
                    let had_items = !history.is_empty();
                    if history.purge_expired() > 0 && had_items {
                        shared.can_undo.store(!history.is_empty(), Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                }
            }
        }
    }

    drop(lock);
}

#[allow(clippy::too_many_arguments)]
fn spawn_tray_update_task(
    in_flight: Arc<AtomicBool>,
    shared: Arc<TraySharedState>,
    proxy: tao::event_loop::EventLoopProxy<TrayLoopEvent>,
    data_dir: PathBuf,
    cmd_tx: crossbeam_channel::Sender<TrayCommand>,
    notifier: Arc<DesktopNotifier>,
    pending_relaunch: Arc<std::sync::Mutex<Option<PathBuf>>>,
    log: DaemonLog,
) {
    let _ = thread::Builder::new()
        .name("shuddhi-self-updater".to_owned())
        .spawn(move || {
            let current_exe = std::env::current_exe().ok();
            let method = current_exe.as_deref().map(detect_install_method);
            let is_nsis = matches!(method, Some(InstallMethod::WindowsNsis { .. }));

            shared.set_update_state(UpdateUiState::Checking);
            let _ = proxy.send_event(TrayLoopEvent::RefreshUi);

            let res = check_and_install_update(
                &data_dir,
                None,
                None,
                method.as_ref(),
                is_nsis,
                &[],
                |phase| {
                    let ui = match phase {
                        UpdatePhase::Checking => UpdateUiState::Checking,
                        UpdatePhase::Downloading {
                            version,
                            received_bytes,
                            total_bytes,
                        } => {
                            let pct = total_bytes
                                .filter(|&t| t > 0)
                                .map(|t| ((received_bytes.saturating_mul(100)) / t).min(100) as u8);
                            UpdateUiState::Downloading {
                                latest: version,
                                percent: pct,
                            }
                        }
                        UpdatePhase::Verifying { version }
                        | UpdatePhase::Installing { version } => {
                            UpdateUiState::Installing { latest: version }
                        }
                    };
                    shared.set_update_state(ui);
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                },
            );

            match res {
                Ok(summary) if !summary.upgraded => {
                    shared.set_update_state(UpdateUiState::UpToDate {
                        latest: summary.latest_version.clone(),
                    });
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    let _ = notifier.notify(&NotificationPayload::new(
                        format!("Shuddhi v{} is up to date", summary.current_version),
                        "You already have the latest verified release.",
                        Some("Automatic Protection Active".to_owned()),
                    ));
                }
                Ok(summary) => {
                    log.info(&format!(
                        "Self-update upgraded to v{} ({})",
                        summary.latest_version, summary.detail
                    ));
                    shared.set_update_state(UpdateUiState::Upgraded {
                        latest: summary.latest_version.clone(),
                    });
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    let _ = notifier.notify(&NotificationPayload::new(
                        format!("Upgraded to Shuddhi v{}", summary.latest_version),
                        "Restarting automatically with the new verified release.",
                        Some(if summary.used_cached_download {
                            "Installed from verified cache".to_owned()
                        } else {
                            "SHA-256 verified".to_owned()
                        }),
                    ));

                    if !is_nsis {
                        let relaunch_target = match method {
                            Some(InstallMethod::MacOsAppBundle { app_bundle, .. }) => {
                                Some(app_bundle)
                            }
                            _ => current_exe,
                        };
                        if let Some(target) = relaunch_target
                            && let Ok(mut guard) = pending_relaunch.lock()
                        {
                            *guard = Some(target);
                        }
                    }
                    let _ = cmd_tx.send(TrayCommand::Quit);
                    let _ = proxy.send_event(TrayLoopEvent::ExternalStop);
                }
                Err(err) => {
                    log.warn(&format!("Self-update failed: {err}"));
                    shared.set_update_state(UpdateUiState::Error {
                        summary: err.to_string(),
                    });
                    let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    let _ = notifier.notify(&NotificationPayload::new(
                        "Update check failed",
                        err.to_string(),
                        Some("Check internet access or retry later".to_owned()),
                    ));
                }
            }

            in_flight.store(false, Ordering::SeqCst);
        });
}

fn spawn_upgraded_instance(target: &Path) {
    #[cfg(target_os = "macos")]
    if target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        let _ = Command::new("open").arg("-n").arg(target).spawn();
        return;
    }

    let mut cmd = Command::new(target);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
}
