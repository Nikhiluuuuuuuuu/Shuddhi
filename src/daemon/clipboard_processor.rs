use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use crossbeam_channel::Sender;
use url::Url;

use crate::core::config::{CleaningPreset, NotificationPolicy, PrivacyMode};
use crate::core::error::Result;
use crate::core::model::{DecisionSource, PrivacyImpact, TextCleaningOutcome};
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::verifier::is_probable_shortlink;
use crate::platform::clipboard::{
    ClipboardBackend, clean_html_hyperlinks, inspect_html_hyperlink_spoofs,
};
use crate::platform::foreground_app::{active_foreground_app, is_sensitive_or_dev_app};
use crate::platform::notifications::{
    NotificationPayload, Notifier, extract_clean_host, format_cleaned_notification, middle_truncate,
};
use crate::platform::tray::{
    CleanedLinkEntry, DEMO_DIRTY_URL, PopoverChip, PopoverChipKind, TrayLoopEvent, TraySharedState,
};
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache, UndoHistory, UndoRecord};

use super::daemon_log::{DaemonLog, fnv1a_bytes};
use super::probe_worker::{ProbeJob, TrayUiBridge, spawn_probe_worker};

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
pub(crate) struct ClipboardDigest {
    pub text_hash: u64,
    pub text_len: usize,
    pub html_hash: Option<u64>,
    pub sequence: Option<u64>,
}

impl ClipboardDigest {
    pub(crate) fn from_parts(text: &str, html: Option<&str>, sequence: Option<u64>) -> Self {
        Self {
            text_hash: fnv1a_bytes(text.as_bytes()),
            text_len: text.len(),
            html_hash: html.map(|h| fnv1a_bytes(h.as_bytes())),
            sequence,
        }
    }

    pub(crate) fn matches_content(self, other: Self) -> bool {
        self.text_hash == other.text_hash
            && self.text_len == other.text_len
            && self.html_hash == other.html_hash
    }
}

/// Core stateful clipboard event processor decoupling intelligence/clipboard logic from OS event loops.
pub struct ClipboardProcessor<C: ClipboardBackend + 'static, N: Notifier + 'static> {
    pub(crate) engine: CleaningEngine,
    pub(crate) clipboard: Arc<C>,
    pub(crate) notifier: Arc<N>,
    pub(crate) undo_history: Arc<Mutex<UndoHistory>>,
    pub(crate) last_observed: Option<ClipboardDigest>,
    pub(crate) last_written: Arc<Mutex<Option<ClipboardDigest>>>,
    pub(crate) paused: bool,
    pub(crate) last_app_paused: Option<String>,
    pub(crate) foreground_probe: Box<dyn Fn() -> Option<String> + Send + Sync>,
    pub(crate) tray_bridge: Arc<Mutex<Option<TrayUiBridge>>>,
    pub(crate) probe_tx: Option<Sender<ProbeJob>>,
    pub(crate) log: Option<DaemonLog>,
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
            } else if self.last_app_paused.is_some()
                && let Some(ref log) = self.log
            {
                log.info("Resumed clipboard cleaning after leaving paused app.");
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

    /// Saves a persistent `(domain, key)` keep override from an X-Ray popover chip and restores the URL.
    pub fn undo_and_keep_param(
        &mut self,
        entry_id: u64,
        host: &str,
        key: &str,
        original_url: &str,
    ) -> Result<String> {
        {
            let mut cache = self.engine.cache.write().map_err(|_| {
                crate::core::error::ShuddhiError::StorageCorruption {
                    path: "learning_cache".to_owned(),
                    reason: "learning cache lock poisoned".to_owned(),
                }
            })?;
            cache.record(
                host,
                key,
                LearnedVerdict::Functional,
                LearnedSource::UserUndoOverride,
                1.0,
            );
            cache.save()?;
        }

        let recleaned = self.engine.clean_text(original_url);
        let restored = if recleaned
            .reports
            .iter()
            .any(|r| r.removed_params.iter().any(|p| p.key == key))
        {
            original_url.to_owned()
        } else {
            recleaned.cleaned_text
        };

        let seq = self.clipboard.sequence_number();
        let digest = ClipboardDigest::from_parts(&restored, None, seq);
        if let Ok(mut guard) = self.last_written.lock() {
            *guard = Some(digest);
        }
        self.last_observed = Some(digest);
        self.clipboard.write_text(&restored)?;

        if let Some(bridge) = self.tray_bridge.lock().ok().and_then(|g| g.clone()) {
            bridge.shared.mark_entry_undone(entry_id);
            bridge.shared.set_last_xray(format!("Kept ?{key} · {host}"));
            bridge.refresh();
        }

        if self.engine.config.notification_policy != NotificationPolicy::Silent {
            let _ = self.notifier.notify(&NotificationPayload::new(
                format!("Kept ?{key} · {host}"),
                middle_truncate(&restored, 64),
                Some("Saved exception to on-device memory".to_owned()),
            ));
        }

        Ok(restored)
    }

    /// Writes the sample onboarding link to the real clipboard and executes the live 5-layer cleaner.
    pub fn copy_demo_url(&mut self) -> Result<Option<TextCleaningOutcome>> {
        self.last_observed = None;
        if let Ok(mut guard) = self.last_written.lock() {
            *guard = None;
        }
        self.clipboard.write_text(DEMO_DIRTY_URL)?;
        self.process_once()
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
        if let Some(written) = self.last_written.lock().ok().and_then(|g| *g)
            && (written.matches_content(current_digest)
                || (written.sequence.is_some()
                    && written.sequence == current_digest.sequence
                    && written.text_hash == current_digest.text_hash))
        {
            self.last_observed = Some(current_digest);
            return Ok(None);
        }
        if let Some(observed) = self.last_observed
            && observed.matches_content(current_digest)
        {
            return Ok(None);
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
            if !rec.removed_keys.is_empty()
                && let Ok(mut cache) = self.engine.cache.write()
            {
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
                security_warnings: Vec::new(),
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

        let html_warnings = snapshot
            .html
            .as_deref()
            .map(inspect_html_hyperlink_spoofs)
            .unwrap_or_default();
        for w in html_warnings {
            if !outcome.security_warnings.contains(&w) {
                outcome.security_warnings.push(w);
            }
        }

        let html_changed = cleaned_html.is_some();
        if outcome.urls_found == 0 && !html_changed && outcome.security_warnings.is_empty() {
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
            if let Some(first_warn) = outcome.security_warnings.first() {
                if let Some(ref log) = self.log {
                    log.warn(&format!(
                        "Security advisory ({:?}): {}",
                        first_warn.kind, first_warn.summary
                    ));
                }
                if self.engine.config.notification_policy != NotificationPolicy::Silent {
                    let _ = self.notifier.notify(&NotificationPayload::new(
                        format!("Security warning · {}", first_warn.host),
                        first_warn.summary.clone(),
                        Some("Inspect before opening".to_owned()),
                    ));
                }
            } else if self.engine.config.notification_policy
                == NotificationPolicy::NotifyAlwaysForUrls
            {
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
        if self.engine.config.privacy_mode == PrivacyMode::BalancedHybrid
            && let Some(ref tx) = self.probe_tx
        {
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
            if let Err(err) = history.save()
                && let Some(ref log) = self.log
            {
                log.warn(&format!("Failed to persist undo history: {err}"));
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
            let entry = build_recent_entry(outcome, hops_removed, bytes_saved, None);
            bridge.shared.push_recent_entry(entry);
            bridge
                .shared
                .record_clean_stats(params_removed, hops_removed, bytes_saved, xray);
            bridge
                .shared
                .can_undo
                .store(self.has_undo_history(), Ordering::Relaxed);
            bridge.refresh();
        } else if let Some(first_warn) = outcome.security_warnings.first() {
            let msg = format!("Warning · {}", first_warn.host);
            let entry = build_recent_entry(outcome, 0, 0, Some(first_warn.summary.clone()));
            bridge.shared.push_recent_entry(entry);
            bridge.shared.set_last_xray(msg);
            bridge.refresh();
        } else if let Some(guard_note) = detect_guardrail_xray(outcome) {
            let entry = build_recent_entry(outcome, 0, 0, Some(guard_note.clone()));
            bridge.shared.push_recent_entry(entry);
            bridge.shared.set_last_xray(guard_note);
            bridge.refresh();
        }
    }

    fn dispatch_cleaned_notification(&self, outcome: &TextCleaningOutcome) {
        if self.engine.config.notification_policy == NotificationPolicy::Silent {
            return;
        }
        let payload = format_cleaned_notification(outcome);
        if let Err(err) = self.notifier.notify(&payload)
            && let Some(ref log) = self.log
        {
            log.warn(&format!("Notification dispatch skipped/failed: {err}"));
        }
    }

    pub fn engine(&self) -> &CleaningEngine {
        &self.engine
    }
}

fn format_xray_summary(outcome: &TextCleaningOutcome) -> String {
    let mut keys: Vec<String> = Vec::new();
    let mut identity_keys: Vec<String> = Vec::new();
    for report in &outcome.reports {
        for param in &report.removed_params {
            if param.key != "wrapper" && !keys.iter().any(|k| k == &param.key) {
                keys.push(param.key.clone());
                if param.privacy_impact == PrivacyImpact::IdentityLeak {
                    identity_keys.push(param.key.clone());
                }
            }
        }
    }
    let host = outcome
        .reports
        .first()
        .and_then(|r| extract_clean_host(&r.cleaned_url))
        .unwrap_or_else(|| "link".to_owned());

    if let Some(id_key) = identity_keys.first() {
        format!("Identity leak ({id_key}) · {host}")
    } else if !keys.is_empty() {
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

fn build_recent_entry(
    outcome: &TextCleaningOutcome,
    unwrapped_hops: usize,
    bytes_saved: usize,
    explicit_badge: Option<String>,
) -> CleanedLinkEntry {
    let mut chips = Vec::new();
    let mut has_identity_leak = false;

    for report in &outcome.reports {
        for param in &report.removed_params {
            if param.key == "wrapper"
                || chips
                    .iter()
                    .any(|c: &PopoverChip| c.key.eq_ignore_ascii_case(&param.key))
            {
                continue;
            }
            let kind = if param.privacy_impact == PrivacyImpact::IdentityLeak {
                has_identity_leak = true;
                PopoverChipKind::IdentityLeak
            } else {
                PopoverChipKind::Tracker
            };
            chips.push(PopoverChip {
                key: param.key.clone(),
                kind,
            });
        }
        for kept in &report.kept_params {
            if chips
                .iter()
                .any(|c: &PopoverChip| c.key.eq_ignore_ascii_case(&kept.key))
            {
                continue;
            }
            let kind = if kept.source == DecisionSource::Layer1Guardrail {
                PopoverChipKind::Guardrail
            } else {
                PopoverChipKind::Functional
            };
            chips.push(PopoverChip {
                key: kept.key.clone(),
                kind,
            });
        }
    }

    let first_url = outcome
        .reports
        .first()
        .map(|r| r.cleaned_url.as_str())
        .unwrap_or(&outcome.cleaned_text);
    let orig_url = outcome
        .reports
        .first()
        .map(|r| r.original_url.clone())
        .unwrap_or_else(|| outcome.original_text.clone());
    let host = extract_clean_host(first_url)
        .or_else(|| outcome.security_warnings.first().map(|w| w.host.clone()))
        .unwrap_or_else(|| "link".to_owned());

    let badge = explicit_badge.or_else(|| {
        if has_identity_leak {
            Some("Identity Leak Blocked".to_owned())
        } else if unwrapped_hops > 0 {
            Some(format!(
                "{unwrapped_hops} Redirect Hop{} Unwrapped",
                if unwrapped_hops == 1 { "" } else { "s" }
            ))
        } else {
            None
        }
    });

    CleanedLinkEntry {
        id: 0,
        host,
        original_url: orig_url,
        cleaned_url: first_url.to_owned(),
        chips,
        unwrapped_hops,
        bytes_saved,
        badge,
        undone: false,
    }
}

pub(crate) fn diff_stripped_query_keys(before_url: &str, after_url: &str) -> Vec<String> {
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
