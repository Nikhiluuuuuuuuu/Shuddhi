use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded, select};
use url::Url;

use crate::core::config::{NotificationPolicy, PrivacyMode, RuntimeConfig};
use crate::core::error::Result;
use crate::core::model::{CleaningOutcome, TextCleaningOutcome};
use crate::core::text::UrlSpan;
use crate::core::text::url_scanner::replace_url_spans;
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::verifier::is_probable_shortlink;
use crate::platform::clipboard::{ClipboardBackend, SystemClipboard, spawn_clipboard_watcher};
use crate::platform::notifications::{
    DesktopNotifier, NotificationPayload, Notifier, extract_clean_host,
    format_cleaned_notification, middle_truncate,
};
use crate::platform::tray::{
    TrayCommand, TrayLoopEvent, TraySharedState, create_tray_event_loop, has_graphical_session,
    run_tray_event_loop,
};
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache, UndoHistory, UndoRecord};

use super::single_instance::InstanceLockGuard;

/// Lightweight bounded rotating diagnostic log file inside the local data directory.
#[derive(Debug, Clone)]
pub struct DaemonLog {
    path: PathBuf,
}

impl DaemonLog {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("shuddhi.log"),
        }
    }

    pub fn info(&self, msg: &str) {
        self.write_line("INFO", msg);
    }

    pub fn warn(&self, msg: &str) {
        self.write_line("WARN", msg);
    }

    fn write_line(&self, level: &str, msg: &str) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() > 512 * 1024 {
                let backup = self.path.with_extension("log.prev");
                let _ = fs::rename(&self.path, backup);
            }
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(file, "[{ts}] [{level}] {msg}");
        }
    }
}

#[derive(Debug, Clone)]
struct ProbeJob {
    expected_clipboard_text: String,
    report: CleaningOutcome,
}

/// Restores the most recent undo record back to the clipboard and saves a `UserUndoOverride`.
///
/// Time Complexity:  O(K) where K = removed parameters in the undone record + atomic JSON save
/// Space Complexity: O(N) serialized cache/history buffers
pub fn restore_last_undo(
    history: &mut UndoHistory,
    cache: &mut LearningCache,
    clipboard: &dyn ClipboardBackend,
) -> Result<Option<UndoRecord>> {
    let Some(record) = history.pop_latest() else {
        return Ok(None);
    };

    for key in &record.removed_keys {
        cache.record(
            &record.primary_host,
            key,
            LearnedVerdict::Functional,
            LearnedSource::UserUndoOverride,
            1.0,
        );
    }
    // Persist override BEFORE writing original text back to clipboard so any watcher cycle sees it.
    cache.save()?;
    history.save()?;
    clipboard.write_text(&record.original_text)?;
    Ok(Some(record))
}

/// Core stateful clipboard event processor decoupling intelligence/clipboard logic from OS event loops.
pub struct ClipboardProcessor<C: ClipboardBackend + 'static, N: Notifier + 'static> {
    engine: CleaningEngine,
    clipboard: Arc<C>,
    notifier: Arc<N>,
    undo_history: Arc<Mutex<UndoHistory>>,
    last_observed: Option<String>,
    last_written: Option<String>,
    paused: bool,
    probe_tx: Option<Sender<ProbeJob>>,
    log: Option<DaemonLog>,
}

impl<C: ClipboardBackend + 'static, N: Notifier + 'static> ClipboardProcessor<C, N> {
    pub fn new(
        engine: CleaningEngine,
        clipboard: Arc<C>,
        notifier: Arc<N>,
        undo_history: UndoHistory,
        enable_async_probe: bool,
        allow_local_http_probe: bool,
        log: Option<DaemonLog>,
    ) -> Self {
        let undo_shared = Arc::new(Mutex::new(undo_history));
        let probe_tx = if enable_async_probe {
            Some(spawn_probe_worker(
                engine.clone(),
                Arc::clone(&clipboard),
                Arc::clone(&notifier),
                allow_local_http_probe,
                log.clone(),
            ))
        } else {
            None
        };

        Self {
            engine,
            clipboard,
            notifier,
            undo_history: undo_shared,
            last_observed: None,
            last_written: None,
            paused: false,
            probe_tx,
            log,
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if let Some(ref log) = self.log {
            log.info(if paused {
                "Clipboard protection paused from system tray."
            } else {
                "Clipboard protection resumed from system tray."
            });
        }
    }

    pub fn set_privacy_mode(&mut self, mode: PrivacyMode) -> Result<()> {
        self.engine.config.privacy_mode = mode;
        self.engine.config.save()?;
        if let Some(ref log) = self.log {
            log.info(&format!("Updated privacy mode -> {mode:?}"));
        }
        Ok(())
    }

    pub fn has_undo_history(&self) -> bool {
        self.undo_history
            .lock()
            .map(|h| !h.is_empty())
            .unwrap_or(false)
    }

    /// Restores the last cleaned URL back to the clipboard and teaches Shuddhi an exception.
    pub fn undo_last(&mut self) -> Result<Option<UndoRecord>> {
        let mut history = self
            .undo_history
            .lock()
            .map_err(|_| std::io::Error::other("undo history lock poisoned"))
            .map_err(|source| crate::core::error::ShuddhiError::StorageIo {
                path: "undo_history".to_owned(),
                source,
            })?;
        let mut cache = self.engine.cache.write().map_err(|_| {
            crate::core::error::ShuddhiError::StorageCorruption {
                path: "learning_cache".to_owned(),
                reason: "learning cache lock poisoned".to_owned(),
            }
        })?;

        let restored = restore_last_undo(&mut history, &mut cache, self.clipboard.as_ref())?;
        drop(cache);
        drop(history);

        if let Some(ref record) = restored {
            self.last_written = Some(record.original_text.clone());
            self.last_observed = Some(record.original_text.clone());

            if self.engine.config.notification_policy != NotificationPolicy::Silent {
                let host = if record.primary_host.is_empty() {
                    "clipboard".to_owned()
                } else {
                    record.primary_host.clone()
                };
                let _ = self.notifier.notify(&NotificationPayload::new(
                    format!("Restored link · {host}"),
                    middle_truncate(&record.original_text, 64),
                    Some("Exception saved for this site".to_owned()),
                ));
            }
        }

        Ok(restored)
    }

    /// Reads the current clipboard once, runs the 5-layer pipeline, writes purified output,
    /// records Undo state, and pops a native notification if warranted.
    pub fn process_once(&mut self) -> Result<Option<TextCleaningOutcome>> {
        let Some(current) = self.clipboard.read_text()? else {
            return Ok(None);
        };

        if current.is_empty() || current.len() > self.engine.config.max_clipboard_bytes {
            return Ok(None);
        }

        // Prevent infinite loop from Shuddhi's own clipboard writes and duplicate OS notifications.
        if self.last_written.as_deref() == Some(current.as_str()) {
            self.last_observed = Some(current);
            return Ok(None);
        }
        if self.last_observed.as_deref() == Some(current.as_str()) {
            return Ok(None);
        }
        self.last_observed = Some(current.clone());

        if self.paused {
            return Ok(None);
        }

        if let Ok(mut cache) = self.engine.cache.write() {
            let _ = cache.reload_if_modified();
        }

        let outcome = self.engine.clean_text(&current);
        if outcome.urls_found == 0 {
            return Ok(Some(outcome));
        }

        let active_text = if outcome.changed {
            self.last_written = Some(outcome.cleaned_text.clone());
            self.last_observed = Some(outcome.cleaned_text.clone());
            self.clipboard.write_text(&outcome.cleaned_text)?;
            self.record_undo(&outcome);
            self.dispatch_cleaned_notification(&outcome);
            outcome.cleaned_text.clone()
        } else {
            if self.engine.config.notification_policy == NotificationPolicy::NotifyAlwaysForUrls {
                let raw_preview = outcome
                    .reports
                    .first()
                    .map(|r| r.cleaned_url.as_str())
                    .unwrap_or(&outcome.cleaned_text);
                let host = extract_clean_host(raw_preview).unwrap_or_else(|| "link".to_owned());
                let _ = self.notifier.notify(&NotificationPayload::new(
                    format!("Already clean · {host}"),
                    middle_truncate(raw_preview, 64),
                    Some("No trackers detected".to_owned()),
                ));
            }
            outcome.original_text.clone()
        };

        // Enqueue borderline/shortlink items for asynchronous Clean-Probe canonical verification.
        if self.engine.config.privacy_mode == PrivacyMode::BalancedHybrid {
            if let Some(ref tx) = self.probe_tx {
                for report in &outcome.reports {
                    let is_short = Url::parse(&report.cleaned_url)
                        .map(|u| is_probable_shortlink(&u))
                        .unwrap_or(false);
                    if !report.pending_probe_candidates.is_empty() || is_short {
                        let _ = tx.try_send(ProbeJob {
                            expected_clipboard_text: active_text.clone(),
                            report: report.clone(),
                        });
                    }
                }
            }
        }

        Ok(Some(outcome))
    }

    fn record_undo(&self, outcome: &TextCleaningOutcome) {
        let primary_host = outcome
            .reports
            .first()
            .and_then(|r| Url::parse(&r.cleaned_url).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();

        let removed_keys: Vec<String> = outcome
            .reports
            .iter()
            .flat_map(|r| r.removed_params.iter())
            .filter(|p| p.key != "wrapper")
            .map(|p| p.key.clone())
            .collect();

        if let Ok(mut history) = self.undo_history.lock() {
            history.push(
                outcome.original_text.clone(),
                outcome.cleaned_text.clone(),
                primary_host,
                removed_keys,
            );
            if let Err(err) = history.save() {
                if let Some(ref log) = self.log {
                    log.warn(&format!("Failed to persist undo history: {err}"));
                }
            }
        }
    }

    fn dispatch_cleaned_notification(&self, outcome: &TextCleaningOutcome) {
        if self.engine.config.notification_policy == NotificationPolicy::Silent {
            return;
        }
        let payload = format_cleaned_notification(outcome);
        if let Err(err) = self.notifier.notify(&payload) {
            if let Some(ref log) = self.log {
                log.warn(&format!("Notification dispatch skipped/failed: {err}"));
            }
        }
    }

    pub fn engine(&self) -> &CleaningEngine {
        &self.engine
    }
}

fn spawn_probe_worker<C: ClipboardBackend + 'static, N: Notifier + 'static>(
    engine: CleaningEngine,
    clipboard: Arc<C>,
    notifier: Arc<N>,
    allow_local_http: bool,
    log: Option<DaemonLog>,
) -> Sender<ProbeJob> {
    let (tx, rx) = bounded::<ProbeJob>(8);
    let _ = thread::Builder::new()
        .name("shuddhi-clean-probe".to_owned())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                let Some(improved_url) =
                    engine.verify_and_learn_async_targets(&job.report, allow_local_http)
                else {
                    continue;
                };

                let Ok(Some(current_clip)) = clipboard.read_text() else {
                    continue;
                };
                if current_clip != job.expected_clipboard_text {
                    continue;
                }

                let target_slice = &job.report.cleaned_url;
                let updated_clip = if let Some(idx) = current_clip.find(target_slice) {
                    replace_url_spans(
                        &current_clip,
                        &[(
                            UrlSpan {
                                start: idx,
                                end: idx + target_slice.len(),
                            },
                            improved_url.clone(),
                        )],
                    )
                } else {
                    continue;
                };

                if updated_clip != current_clip && clipboard.write_text(&updated_clip).is_ok() {
                    if let Some(ref l) = log {
                        l.info(&format!(
                            "Canonical verification refined URL -> {improved_url}"
                        ));
                    }
                    if engine.config.notification_policy != NotificationPolicy::Silent {
                        let host =
                            extract_clean_host(&improved_url).unwrap_or_else(|| "link".to_owned());
                        let _ = notifier.notify(&NotificationPayload::new(
                            format!("Deep-verified · {host}"),
                            middle_truncate(&improved_url, 64),
                            Some("Clean-Probe · Clipboard updated".to_owned()),
                        ));
                    }
                }
            }
        });
    tx
}

/// Runs Shuddhi's clipboard purifier with a cross-OS system tray icon (when a graphical desktop
/// is available) or falls back cleanly to headless daemon mode on terminal-only Linux hosts.
pub fn run_hidden_daemon(explicit_data_dir: Option<&Path>) -> Result<()> {
    let config = RuntimeConfig::load_or_default(explicit_data_dir)?;
    let data_dir = config.resolved_data_dir();
    let lock = InstanceLockGuard::acquire(&data_dir)?;
    let log = DaemonLog::new(&data_dir);
    log.info(&format!(
        "Shuddhi starting (PID {}, privacy={:?}, scope={:?})",
        std::process::id(),
        config.privacy_mode,
        config.clipboard_scope
    ));

    let initial_hybrid = config.privacy_mode == PrivacyMode::BalancedHybrid;
    let cache = LearningCache::load_or_create(&data_dir, config.cache_capacity)?;
    let undo = UndoHistory::load_or_create(&data_dir, config.undo_capacity)?;
    let initial_can_undo = !undo.is_empty();
    let engine = CleaningEngine::new(config, cache)?;

    let clipboard = Arc::new(SystemClipboard::new());
    let notifier = Arc::new(DesktopNotifier::new());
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

    if let Ok(Some(initial)) = clipboard.read_text() {
        processor.last_observed = Some(initial);
    }

    if !has_graphical_session() {
        log.info("No graphical display detected; running in headless daemon mode.");
        run_headless_loop(&lock, &log, &mut processor, &clip_rx);
        watcher_shutdown.stop();
        drop(lock);
        return Ok(());
    }

    let (event_loop, proxy) = create_tray_event_loop();
    let shared = Arc::new(TraySharedState::new(initial_hybrid, initial_can_undo));
    let (cmd_tx, cmd_rx) = bounded::<TrayCommand>(16);

    let worker_shared = Arc::clone(&shared);
    let worker_proxy = proxy.clone();
    let worker_log = log.clone();

    let worker_handle = thread::Builder::new()
        .name("shuddhi-clipboard-worker".to_owned())
        .spawn(move || {
            run_worker_loop(
                lock,
                worker_log,
                &mut processor,
                &clip_rx,
                &cmd_rx,
                &worker_shared,
                &worker_proxy,
            );
            watcher_shutdown.stop();
        })
        .map_err(|source| crate::core::error::ShuddhiError::StorageIo {
            path: "shuddhi-clipboard-worker".to_owned(),
            source,
        })?;

    run_tray_event_loop(event_loop, proxy, shared, cmd_tx, &data_dir, worker_handle)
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

fn run_worker_loop<C: ClipboardBackend + 'static, N: Notifier + 'static>(
    lock: InstanceLockGuard,
    log: DaemonLog,
    processor: &mut ClipboardProcessor<C, N>,
    clip_rx: &Receiver<()>,
    cmd_rx: &Receiver<TrayCommand>,
    shared: &TraySharedState,
    proxy: &tao::event_loop::EventLoopProxy<TrayLoopEvent>,
) {
    let poll_tick = crossbeam_channel::tick(Duration::from_millis(350));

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
                        shared.cleaned_count.fetch_add(1, Ordering::Relaxed);
                        shared.can_undo.store(processor.has_undo_history(), Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
                    }
                    Ok(_) => {}
                    Err(err) => log.warn(&format!("Clipboard cycle error: {err}")),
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
                    Ok(TrayCommand::UndoLast) => {
                        if let Err(err) = processor.undo_last() {
                            log.warn(&format!("Undo failed: {err}"));
                        }
                        shared.can_undo.store(processor.has_undo_history(), Ordering::Relaxed);
                        let _ = proxy.send_event(TrayLoopEvent::RefreshUi);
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
            }
        }
    }

    drop(lock);
}
