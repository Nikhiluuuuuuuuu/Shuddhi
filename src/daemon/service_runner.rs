use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded, select};
use url::Url;

use crate::core::config::{CleaningPreset, NotificationPolicy, PrivacyMode, RuntimeConfig};
use crate::core::error::Result;
use crate::core::model::{CleaningOutcome, TextCleaningOutcome};
use crate::core::text::UrlSpan;
use crate::core::text::url_scanner::replace_url_spans;
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::verifier::is_probable_shortlink;
use crate::platform::clipboard::{
    ClipboardBackend, SystemClipboard, clean_html_hyperlinks, spawn_clipboard_watcher,
};
use crate::platform::foreground_app::{active_foreground_app, is_sensitive_or_dev_app};
use crate::platform::hotkey::spawn_global_undo_hotkey;
use crate::platform::notifications::{
    DesktopNotifier, NotificationPayload, Notifier, extract_clean_host,
    format_cleaned_notification, middle_truncate,
};
use crate::platform::tray::{
    TrayCommand, TrayLoopEvent, TraySharedState, create_tray_event_loop, has_graphical_session,
    run_tray_event_loop,
};
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache, UndoHistory, UndoRecord};

use super::single_instance::{InstanceLockGuard, request_undo};

/// Lightweight bounded rotating diagnostic log file inside the local data directory.
///
/// Redacts raw URLs and parameter values by default (logging only 64-bit host hashes,
/// parameter key names, and decision scores) unless `debug_unsafe_raw` is opted into.
#[derive(Debug, Clone)]
pub struct DaemonLog {
    path: PathBuf,
    debug_unsafe_raw: bool,
}

impl DaemonLog {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_raw_logging(data_dir, false)
    }

    pub fn with_raw_logging(data_dir: &Path, debug_unsafe_raw: bool) -> Self {
        Self {
            path: data_dir.join("shuddhi.log"),
            debug_unsafe_raw,
        }
    }

    pub fn info(&self, msg: &str) {
        self.write_line("INFO", msg);
    }

    pub fn warn(&self, msg: &str) {
        self.write_line("WARN", msg);
    }

    pub fn log_probe_refinement(
        &self,
        original_cleaned: &str,
        improved_url: &str,
        extra_keys: &[String],
    ) {
        if self.debug_unsafe_raw {
            self.info(&format!(
                "Canonical verification refined URL -> {improved_url}"
            ));
        } else {
            let host_hash = Url::parse(improved_url)
                .ok()
                .and_then(|u| u.host_str().map(hash_host_for_log))
                .unwrap_or(0);
            let _ = original_cleaned;
            self.info(&format!(
                "Canonical verification refined link (host_hash={host_hash:016x}, stripped_keys=[{}])",
                extra_keys.join(",")
            ));
        }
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

/// Lightweight content digest (FNV-1a hash + byte length + optional OS sequence counter)
/// used for zero-retention loop suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClipboardDigest {
    text_hash: u64,
    text_len: usize,
    html_hash: Option<u64>,
    sequence: Option<u64>,
}

impl ClipboardDigest {
    fn from_parts(text: &str, html: Option<&str>, sequence: Option<u64>) -> Self {
        Self {
            text_hash: fnv1a_bytes(text.as_bytes()),
            text_len: text.len(),
            html_hash: html.map(|h| fnv1a_bytes(h.as_bytes())),
            sequence,
        }
    }

    fn matches_content(self, other: Self) -> bool {
        self.text_hash == other.text_hash
            && self.text_len == other.text_len
            && self.html_hash == other.html_hash
    }
}

#[derive(Clone)]
struct TrayUiBridge {
    shared: Arc<TraySharedState>,
    proxy: tao::event_loop::EventLoopProxy<TrayLoopEvent>,
}

impl TrayUiBridge {
    fn refresh(&self) {
        let _ = self.proxy.send_event(TrayLoopEvent::RefreshUi);
    }
}

/// Core stateful clipboard event processor decoupling intelligence/clipboard logic from OS event loops.
pub struct ClipboardProcessor<C: ClipboardBackend + 'static, N: Notifier + 'static> {
    engine: CleaningEngine,
    clipboard: Arc<C>,
    notifier: Arc<N>,
    undo_history: Arc<Mutex<UndoHistory>>,
    last_observed: Option<ClipboardDigest>,
    last_written: Arc<Mutex<Option<ClipboardDigest>>>,
    paused: bool,
    last_app_paused: Option<String>,
    foreground_probe: Box<dyn Fn() -> Option<String> + Send + Sync>,
    tray_bridge: Arc<Mutex<Option<TrayUiBridge>>>,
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
        let last_written = Arc::new(Mutex::new(None));
        let tray_bridge = Arc::new(Mutex::new(None));
        let probe_tx = if enable_async_probe {
            Some(spawn_probe_worker(
                engine.clone(),
                Arc::clone(&clipboard),
                Arc::clone(&notifier),
                Arc::clone(&undo_shared),
                Arc::clone(&last_written),
                Arc::clone(&tray_bridge),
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
            last_written,
            paused: false,
            last_app_paused: None,
            foreground_probe: Box::new(active_foreground_app),
            tray_bridge,
            probe_tx,
            log,
        }
    }

    /// Overrides foreground-app detection for deterministic testing without system window hooks.
    pub fn with_foreground_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn() -> Option<String> + Send + Sync + 'static,
    {
        self.foreground_probe = Box::new(probe);
        self
    }

    /// Attaches live tray UI state + wakeup proxy so worker and Clean-Probe updates reflect in real time.
    pub fn attach_tray(
        &self,
        shared: Arc<TraySharedState>,
        proxy: tao::event_loop::EventLoopProxy<TrayLoopEvent>,
    ) {
        if let Ok(mut guard) = self.tray_bridge.lock() {
            *guard = Some(TrayUiBridge { shared, proxy });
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

    pub fn set_preset(&mut self, preset: CleaningPreset) -> Result<()> {
        self.engine.config.apply_preset(preset);
        self.engine.config.save()?;
        if let Some(ref log) = self.log {
            log.info(&format!("Updated cleaning preset -> {preset:?}"));
        }
        Ok(())
    }

    /// Evaluates foreground application context and synchronizes automatic pausing for
    /// IDEs, terminals, API clients, and password managers.
    pub fn refresh_foreground_pause(&mut self) -> Option<String> {
        let next_paused = if self.engine.config.auto_pause_sensitive_apps {
            (self.foreground_probe)()
                .filter(|app| is_sensitive_or_dev_app(app, &self.engine.config.paused_apps))
        } else {
            None
        };

        if next_paused != self.last_app_paused {
            if let Some(ref app) = next_paused {
                if let Some(ref log) = self.log {
                    log.info(&format!(
                        "Auto-paused clipboard cleaning while focused app is '{app}'"
                    ));
                }
            } else if self.last_app_paused.is_some() {
                if let Some(ref log) = self.log {
                    log.info("Resumed clipboard cleaning after leaving paused app.");
                }
            }
            self.last_app_paused = next_paused.clone();
            if let Some(bridge) = self.tray_bridge.lock().ok().and_then(|g| g.clone()) {
                bridge.shared.set_paused_app(next_paused.clone());
                bridge.refresh();
            }
        }

        next_paused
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
            let seq = self.clipboard.sequence_number();
            let digest = ClipboardDigest::from_parts(&record.original_text, None, seq);
            if let Ok(mut guard) = self.last_written.lock() {
                *guard = Some(digest);
            }
            self.last_observed = Some(digest);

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

    /// Reads the current clipboard snapshot once, respects concealed password-manager markers,
    /// cleans plain text and HTML hyperlinks, writes purified output, and updates Undo state.
    pub fn process_once(&mut self) -> Result<Option<TextCleaningOutcome>> {
        let snapshot = self.clipboard.read_snapshot()?;
        if snapshot.skipped_sensitive {
            return Ok(None);
        }
        let Some(current) = snapshot.text else {
            return Ok(None);
        };

        if current.is_empty() || current.len() > self.engine.config.max_clipboard_bytes {
            return Ok(None);
        }

        let current_digest =
            ClipboardDigest::from_parts(&current, snapshot.html.as_deref(), snapshot.sequence);

        // Prevent infinite loop from Shuddhi's own clipboard writes via monotonic sequence + content digest.
        if let Some(written) = self.last_written.lock().ok().and_then(|g| *g) {
            if written.matches_content(current_digest)
                || (written.sequence.is_some()
                    && written.sequence == current_digest.sequence
                    && written.text_hash == current_digest.text_hash)
            {
                self.last_observed = Some(current_digest);
                return Ok(None);
            }
        }
        if let Some(observed) = self.last_observed {
            if observed.matches_content(current_digest) {
                return Ok(None);
            }
        }
        self.last_observed = Some(current_digest);

        if self.paused || self.refresh_foreground_pause().is_some() {
            return Ok(None);
        }

        // Closed feedback loop: if user re-copies the exact raw uncleaned text within 30s,
        // treat that as an implicit Undo and learn strong negative local priors on (eTLD+1, key).
        if let Some(rec) = self
            .undo_history
            .lock()
            .ok()
            .and_then(|h| h.find_recent_original(&current, 30).cloned())
        {
            if !rec.removed_keys.is_empty() {
                if let Ok(mut cache) = self.engine.cache.write() {
                    for key in &rec.removed_keys {
                        cache.record(
                            &rec.primary_host,
                            key,
                            LearnedVerdict::Functional,
                            LearnedSource::UserUndoOverride,
                            1.0,
                        );
                    }
                    let _ = cache.save();
                }
            }
            if self.engine.config.notification_policy != NotificationPolicy::Silent {
                let host = if rec.primary_host.is_empty() {
                    "link".to_owned()
                } else {
                    crate::core::text::extract_etld_plus_one(&rec.primary_host)
                };
                let _ = self.notifier.notify(&NotificationPayload::new(
                    format!("Preserved raw link · {host}"),
                    middle_truncate(&current, 64),
                    Some("Learned exception from quick re-copy".to_owned()),
                ));
            }
            return Ok(Some(TextCleaningOutcome {
                original_text: current.clone(),
                cleaned_text: current,
                changed: false,
                urls_found: 1,
                urls_cleaned: 0,
                total_params_removed: 0,
                reports: Vec::new(),
            }));
        }

        if let Ok(mut cache) = self.engine.cache.write() {
            let _ = cache.reload_if_modified();
        }

        let mut outcome = self.engine.clean_text(&current);
        let mut html_reports = Vec::new();
        let cleaned_html = snapshot.html.as_deref().and_then(|raw_html| {
            clean_html_hyperlinks(raw_html, |href_url| {
                let rep = self.engine.clean_url(href_url).ok()?;
                if rep.changed {
                    let cleaned = rep.cleaned_url.clone();
                    html_reports.push(rep);
                    Some(cleaned)
                } else {
                    None
                }
            })
        });

        let html_changed = cleaned_html.is_some();
        if outcome.urls_found == 0 && !html_changed {
            return Ok(Some(outcome));
        }

        if html_changed && !outcome.changed {
            outcome.changed = true;
            outcome.urls_found = outcome.urls_found.max(html_reports.len());
            outcome.urls_cleaned = outcome.urls_cleaned.max(html_reports.len());
            outcome.total_params_removed += html_reports
                .iter()
                .map(|r| r.removed_params.len())
                .sum::<usize>();
            if outcome.reports.is_empty() {
                outcome.reports = html_reports;
            }
        }

        let active_text = if outcome.changed {
            let out_html = cleaned_html.as_deref().or(snapshot.html.as_deref());
            self.clipboard
                .write_text_and_html(&outcome.cleaned_text, out_html)?;
            let next_seq = self.clipboard.sequence_number();
            let written_digest =
                ClipboardDigest::from_parts(&outcome.cleaned_text, out_html, next_seq);
            if let Ok(mut guard) = self.last_written.lock() {
                *guard = Some(written_digest);
            }
            self.last_observed = Some(written_digest);
            self.record_undo(&outcome);
            self.update_tray_on_outcome(&outcome);
            self.dispatch_cleaned_notification(&outcome);
            outcome.cleaned_text.clone()
        } else {
            self.update_tray_on_outcome(&outcome);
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

    fn update_tray_on_outcome(&self, outcome: &TextCleaningOutcome) {
        let Some(bridge) = self.tray_bridge.lock().ok().and_then(|g| g.clone()) else {
            return;
        };

        if outcome.changed {
            let params_removed = outcome.total_params_removed;
            let hops_removed = outcome
                .reports
                .iter()
                .map(|r| r.unwrapped_hops.len())
                .sum::<usize>();
            let bytes_saved = outcome
                .original_text
                .len()
                .saturating_sub(outcome.cleaned_text.len());
            let xray = format_xray_summary(outcome);
            bridge
                .shared
                .record_clean_stats(params_removed, hops_removed, bytes_saved, xray);
            bridge
                .shared
                .can_undo
                .store(self.has_undo_history(), Ordering::Relaxed);
            bridge.refresh();
        } else if let Some(guard_note) = detect_guardrail_xray(outcome) {
            bridge.shared.set_last_xray(guard_note);
            bridge.refresh();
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

struct ProbingFlagGuard {
    tray_bridge: Arc<Mutex<Option<TrayUiBridge>>>,
}

impl ProbingFlagGuard {
    fn begin(tray_bridge: Arc<Mutex<Option<TrayUiBridge>>>) -> Self {
        if let Some(bridge) = tray_bridge.lock().ok().and_then(|g| g.clone()) {
            bridge.shared.probing.store(true, Ordering::Relaxed);
            bridge.refresh();
        }
        Self { tray_bridge }
    }
}

impl Drop for ProbingFlagGuard {
    fn drop(&mut self) {
        if let Some(bridge) = self.tray_bridge.lock().ok().and_then(|g| g.clone()) {
            bridge.shared.probing.store(false, Ordering::Relaxed);
            bridge.refresh();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_probe_worker<C: ClipboardBackend + 'static, N: Notifier + 'static>(
    engine: CleaningEngine,
    clipboard: Arc<C>,
    notifier: Arc<N>,
    undo_history: Arc<Mutex<UndoHistory>>,
    last_written: Arc<Mutex<Option<ClipboardDigest>>>,
    tray_bridge: Arc<Mutex<Option<TrayUiBridge>>>,
    allow_local_http: bool,
    log: Option<DaemonLog>,
) -> Sender<ProbeJob> {
    let (tx, rx) = bounded::<ProbeJob>(8);
    let _ = thread::Builder::new()
        .name("shuddhi-clean-probe".to_owned())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                let _probe_guard = ProbingFlagGuard::begin(Arc::clone(&tray_bridge));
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

                if updated_clip != current_clip {
                    let digest = ClipboardDigest::from_parts(
                        &updated_clip,
                        None,
                        clipboard.sequence_number(),
                    );
                    if let Ok(mut guard) = last_written.lock() {
                        *guard = Some(digest);
                    }
                    if clipboard.write_text(&updated_clip).is_ok() {
                        if let Ok(mut guard) = last_written.lock() {
                            *guard = Some(ClipboardDigest::from_parts(
                                &updated_clip,
                                None,
                                clipboard.sequence_number(),
                            ));
                        }
                        let extra_keys =
                            diff_stripped_query_keys(&job.report.cleaned_url, &improved_url);
                        if let Ok(mut history) = undo_history.lock() {
                            let host = Url::parse(&improved_url)
                                .ok()
                                .and_then(|u| u.host_str().map(str::to_owned))
                                .unwrap_or_default();
                            history.push(
                                current_clip.clone(),
                                updated_clip.clone(),
                                host,
                                extra_keys.clone(),
                            );
                            let _ = history.save();
                        }
                        if let Some(ref l) = log {
                            l.log_probe_refinement(
                                &job.report.cleaned_url,
                                &improved_url,
                                &extra_keys,
                            );
                        }
                        if let Some(bridge) = tray_bridge.lock().ok().and_then(|g| g.clone()) {
                            let host = extract_clean_host(&improved_url)
                                .unwrap_or_else(|| "link".to_owned());
                            let hops_added = usize::from(
                                Url::parse(&job.report.cleaned_url)
                                    .map(|u| is_probable_shortlink(&u))
                                    .unwrap_or(false),
                            );
                            let saved_bytes = current_clip.len().saturating_sub(updated_clip.len());
                            let xray = if extra_keys.is_empty() {
                                format!("Verified · {host}")
                            } else {
                                format!("-{} verified · {host}", extra_keys.len())
                            };
                            bridge.shared.record_clean_stats(
                                extra_keys.len(),
                                hops_added,
                                saved_bytes,
                                xray,
                            );
                            bridge.refresh();
                        }
                        if engine.config.notification_policy != NotificationPolicy::Silent {
                            let host = extract_clean_host(&improved_url)
                                .unwrap_or_else(|| "link".to_owned());
                            let _ = notifier.notify(
                                &NotificationPayload::new(
                                    format!("Deep-verified · {host}"),
                                    middle_truncate(&improved_url, 64),
                                    Some("Clean-Probe · Clipboard updated".to_owned()),
                                )
                                .with_undo_action(),
                            );
                        }
                    }
                }
            }
        });
    tx
}

/// Runs Shuddhi's clipboard purifier with a cross-OS system tray icon (when a graphical desktop
/// is available) or falls back cleanly to headless daemon mode on terminal-only Linux hosts.
pub fn run_hidden_daemon(explicit_data_dir: Option<&Path>, debug_unsafe_raw: bool) -> Result<()> {
    let mut config = RuntimeConfig::load_or_default(explicit_data_dir)?;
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
    let cache = LearningCache::load_or_create(&data_dir, config.cache_capacity)?;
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
            );
            watcher_shutdown.stop();
            if let Some(guard) = hotkey_guard {
                guard.stop();
            }
        })
        .map_err(|source| crate::core::error::ShuddhiError::StorageIo {
            path: "shuddhi-clipboard-worker".to_owned(),
            source,
        })?;

    run_tray_event_loop(event_loop, proxy, shared, cmd_tx, &data_dir, worker_handle)
}

fn seed_initial_digest<N: Notifier + 'static>(
    clipboard: &Arc<SystemClipboard>,
    processor: &mut ClipboardProcessor<SystemClipboard, N>,
) {
    if let Ok(snap) = clipboard.read_snapshot() {
        if let Some(ref initial) = snap.text {
            processor.last_observed = Some(ClipboardDigest::from_parts(
                initial,
                snap.html.as_deref(),
                snap.sequence,
            ));
        }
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
        if lock.take_undo_request() {
            if let Err(err) = processor.undo_last() {
                log.warn(&format!("External undo failed: {err}"));
            }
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
                            shared.set_last_xray("Restored via global hotkey");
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

fn format_xray_summary(outcome: &TextCleaningOutcome) -> String {
    let mut keys: Vec<String> = Vec::new();
    for report in &outcome.reports {
        for param in &report.removed_params {
            if param.key != "wrapper" && !keys.iter().any(|k| k == &param.key) {
                keys.push(param.key.clone());
            }
        }
    }
    let host = outcome
        .reports
        .first()
        .and_then(|r| extract_clean_host(&r.cleaned_url))
        .unwrap_or_else(|| "link".to_owned());

    if !keys.is_empty() {
        let shown: Vec<&str> = keys.iter().take(2).map(String::as_str).collect();
        let extra = keys.len().saturating_sub(shown.len());
        let suffix = if extra > 0 {
            format!(", +{extra}")
        } else {
            String::new()
        };
        format!("-{} ({}{suffix}) · {host}", keys.len(), shown.join(", "))
    } else if outcome.reports.iter().any(|r| !r.unwrapped_hops.is_empty()) {
        format!("Unwrapped redirect · {host}")
    } else {
        format!("Cleaned · {host}")
    }
}

fn detect_guardrail_xray(outcome: &TextCleaningOutcome) -> Option<String> {
    for report in &outcome.reports {
        let host = extract_clean_host(&report.cleaned_url).unwrap_or_else(|| "link".to_owned());
        for kept in &report.kept_params {
            let reason = kept.reason.to_ascii_lowercase();
            if reason.contains("signature") || reason.contains("signed") {
                return Some(format!("Signed URL Protected · {host}"));
            }
            if reason.contains("oauth") || reason.contains("auth") {
                return Some(format!("Auth Token Protected · {host}"));
            }
        }
    }
    None
}

fn diff_stripped_query_keys(before_url: &str, after_url: &str) -> Vec<String> {
    let Ok(before) = Url::parse(before_url) else {
        return Vec::new();
    };
    let Ok(after) = Url::parse(after_url) else {
        return Vec::new();
    };
    let after_keys: Vec<String> = after
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let mut removed = Vec::new();
    for (k, _) in before.query_pairs() {
        let low = k.to_ascii_lowercase();
        if !after_keys.contains(&low)
            && !removed.iter().any(|r: &String| r.eq_ignore_ascii_case(&k))
        {
            removed.push(k.into_owned());
        }
    }
    removed
}

fn hash_host_for_log(host: &str) -> u64 {
    fnv1a_bytes(host.trim().to_ascii_lowercase().as_bytes())
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
