use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

use crossbeam_channel::{Sender, bounded};
use url::Url;

use crate::core::config::NotificationPolicy;
use crate::core::model::CleaningOutcome;
use crate::core::text::UrlSpan;
use crate::core::text::url_scanner::replace_url_spans;
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::verifier::is_probable_shortlink;
use crate::platform::clipboard::ClipboardBackend;
use crate::platform::notifications::{
    NotificationPayload, Notifier, extract_clean_host, middle_truncate,
};
use crate::platform::tray::{
    CleanedLinkEntry, PopoverChip, PopoverChipKind, TrayLoopEvent, TraySharedState,
};
use crate::storage::UndoHistory;

use super::clipboard_processor::{ClipboardDigest, diff_stripped_query_keys};
use super::daemon_log::DaemonLog;

#[derive(Debug, Clone)]
pub(crate) struct ProbeJob {
    pub expected_clipboard_text: String,
    pub report: CleaningOutcome,
}

#[derive(Clone)]
pub(crate) struct TrayUiBridge {
    pub shared: Arc<TraySharedState>,
    pub proxy: tao::event_loop::EventLoopProxy<TrayLoopEvent>,
}

impl TrayUiBridge {
    pub(crate) fn refresh(&self) {
        let _ = self.proxy.send_event(TrayLoopEvent::RefreshUi);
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
        if let Some(bridge) = tray_bridge_clone(&self.tray_bridge) {
            bridge.shared.probing.store(false, Ordering::Relaxed);
            bridge.refresh();
        }
    }
}

fn tray_bridge_clone(tray_bridge: &Arc<Mutex<Option<TrayUiBridge>>>) -> Option<TrayUiBridge> {
    tray_bridge.lock().ok().and_then(|g| g.clone())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_probe_worker<C: ClipboardBackend + 'static, N: Notifier + 'static>(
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
                        if let Some(bridge) = tray_bridge_clone(&tray_bridge) {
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
                            bridge.shared.push_recent_entry(CleanedLinkEntry {
                                id: 0,
                                host: host.clone(),
                                original_url: job.report.cleaned_url.clone(),
                                cleaned_url: improved_url.clone(),
                                chips: extra_keys
                                    .iter()
                                    .map(|k| PopoverChip {
                                        key: k.clone(),
                                        kind: PopoverChipKind::Tracker,
                                    })
                                    .collect(),
                                unwrapped_hops: hops_added,
                                bytes_saved: saved_bytes,
                                badge: Some("Verified via Clean-Probe".to_owned()),
                                undone: false,
                            });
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
