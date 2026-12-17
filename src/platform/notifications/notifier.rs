use std::fmt;
use std::sync::{Arc, Mutex};

use url::Url;

use crate::core::error::Result;
use crate::core::model::TextCleaningOutcome;

/// Callback triggered when a user presses an inline notification action (such as Undo).
pub type UndoCallback = Arc<dyn Fn() + Send + Sync>;

/// Immutable desktop notification payload formatted cleanly for native OS notification centers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationPayload {
    pub title: String,
    pub body: String,
    pub attribution: Option<String>,
    pub include_undo_action: bool,
}

impl NotificationPayload {
    /// Constructs a notification payload with an optional compact attribution footer.
    pub fn new(
        title: impl Into<String>,
        body: impl Into<String>,
        attribution: Option<String>,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            attribution,
            include_undo_action: false,
        }
    }

    /// Enables an inline `Undo` action button on notification platforms that support actions.
    pub fn with_undo_action(mut self) -> Self {
        self.include_undo_action = true;
        self
    }
}

/// Cross-platform notification dispatcher abstraction.
pub trait Notifier: Send + Sync {
    fn notify(&self, payload: &NotificationPayload) -> Result<()>;
}

/// Native desktop toast dispatcher delegating cleanly to the active OS implementation.
#[derive(Default, Clone)]
pub struct DesktopNotifier {
    on_undo: Option<UndoCallback>,
}

impl fmt::Debug for DesktopNotifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopNotifier")
            .field("has_undo_handler", &self.on_undo.is_some())
            .finish()
    }
}

impl DesktopNotifier {
    pub fn new() -> Self {
        Self { on_undo: None }
    }

    /// Creates a desktop notifier wired to invoke `on_undo` when the user clicks
    /// the inline notification `Undo` action.
    pub fn with_undo_handler(on_undo: UndoCallback) -> Self {
        Self {
            on_undo: Some(on_undo),
        }
    }
}

impl Notifier for DesktopNotifier {
    fn notify(&self, payload: &NotificationPayload) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            crate::platform::notifications::windows_notify::send_toast(
                payload,
                self.on_undo.clone(),
            )
        }
        #[cfg(target_os = "macos")]
        {
            crate::platform::notifications::macos_notify::send_toast(payload)
        }
        #[cfg(target_os = "linux")]
        {
            crate::platform::notifications::linux_notify::send_toast(payload, self.on_undo.clone())
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = payload;
            Ok(())
        }
    }
}

/// Thread-safe recording notifier for deterministic integration testing.
#[derive(Debug, Clone, Default)]
pub struct RecordingNotifier {
    pub sent: Arc<Mutex<Vec<NotificationPayload>>>,
}

impl Notifier for RecordingNotifier {
    fn notify(&self, payload: &NotificationPayload) -> Result<()> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(payload.clone());
        }
        Ok(())
    }
}

/// Formats a crisp, genuinely useful notification summarizing bypassed hops, removed keys,
/// and the middle-truncated clean URL ready to paste.
///
/// Time Complexity:  O(R) where R = removed parameters and hops in outcome
/// Space Complexity: O(1) bounded preview strings
pub fn format_cleaned_notification(outcome: &TextCleaningOutcome) -> NotificationPayload {
    let mut keys: Vec<String> = Vec::new();
    let mut total_unique_keys = 0usize;
    let mut hop_hosts: Vec<String> = Vec::new();
    let mut total_hops = 0usize;
    let mut total_micros = 0u64;

    for report in &outcome.reports {
        total_micros = total_micros.saturating_add(report.elapsed_micros);
        total_hops += report.unwrapped_hops.len();
        for hop in &report.unwrapped_hops {
            let host = extract_hop_host(hop);
            if !host.is_empty() && hop_hosts.len() < 2 && !hop_hosts.contains(&host) {
                hop_hosts.push(host);
            }
        }
        for item in &report.removed_params {
            if item.key == "wrapper" {
                continue;
            }
            if !keys.contains(&item.key) {
                total_unique_keys += 1;
                if keys.len() < 3 {
                    keys.push(item.key.clone());
                }
            }
        }
    }

    let dest_host = outcome
        .reports
        .first()
        .and_then(|r| extract_clean_host(&r.cleaned_url))
        .unwrap_or_default();

    let tracker_count = outcome.total_params_removed;
    let title = if outcome.urls_cleaned > 1 {
        format!(
            "Cleaned {} links · {} removed",
            outcome.urls_cleaned,
            pluralize(tracker_count, "tracker")
        )
    } else if total_hops > 0 && !dest_host.is_empty() {
        format!(
            "Bypassed {} -> {dest_host}",
            pluralize(total_hops, "redirect")
        )
    } else if total_hops > 0 {
        format!("Bypassed {}", pluralize(total_hops, "redirect"))
    } else if !dest_host.is_empty() && tracker_count > 0 {
        format!(
            "Cleaned {dest_host} · {} stripped",
            pluralize(tracker_count, "tracker")
        )
    } else if !dest_host.is_empty() {
        format!("Cleaned {dest_host}")
    } else {
        "Cleaned clipboard link".to_owned()
    };

    let mut summary_parts: Vec<String> = Vec::new();
    if !hop_hosts.is_empty() {
        summary_parts.push(format!("Via {}", hop_hosts.join(" -> ")));
    }
    if !keys.is_empty() {
        let extra = total_unique_keys.saturating_sub(keys.len());
        let suffix = if extra > 0 {
            format!(", +{extra} more")
        } else {
            String::new()
        };
        summary_parts.push(format!("Removed: {}{suffix}", keys.join(", ")));
    } else if total_hops == 0 {
        summary_parts.push("Tracking segments stripped".to_owned());
    }

    let raw_preview = outcome
        .reports
        .first()
        .map(|r| r.cleaned_url.as_str())
        .unwrap_or(&outcome.cleaned_text);
    let url_preview = middle_truncate(raw_preview, 64);

    let body = if summary_parts.is_empty() {
        url_preview
    } else {
        format!("{}\n{url_preview}", summary_parts.join(" · "))
    };

    let attribution = Some(format!("{} · Ready to paste", format_elapsed(total_micros)));

    NotificationPayload::new(title, body, attribution).with_undo_action()
}

/// Extracts the human-readable intermediate hop host or proxy label from an unwrap audit string.
fn extract_hop_host(hop: &str) -> String {
    let trimmed = hop.trim();
    if trimmed.starts_with("amp") {
        return "Google AMP".to_owned();
    }
    if let Some((_, rhs)) = trimmed.rsplit_once(" from ") {
        if let Some(host) = extract_clean_host(rhs) {
            return host;
        }
    }
    if let Some((_, rhs)) = trimmed.rsplit_once(" -> ") {
        if let Some(host) = extract_clean_host(rhs) {
            return host;
        }
    }
    extract_clean_host(trimmed).unwrap_or_else(|| trimmed.to_owned())
}

/// Extracts a clean display host without leading `www.`.
pub fn extract_clean_host(raw: &str) -> Option<String> {
    if let Ok(parsed) = Url::parse(raw) {
        if let Some(host) = parsed.host_str() {
            return Some(host.strip_prefix("www.").unwrap_or(host).to_owned());
        }
    }
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.is_empty() {
        None
    } else {
        Some(
            host_part
                .strip_prefix("www.")
                .unwrap_or(host_part)
                .to_owned(),
        )
    }
}

/// Middle-truncates a URL or text string so both origin and destination path/ID stay readable.
///
/// Time Complexity:  O(min(N, max_chars))
/// Space Complexity: O(max_chars)
pub fn middle_truncate(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars || max_chars < 9 {
        return s.chars().take(max_chars).collect();
    }
    let head_len = (max_chars - 3) * 3 / 5;
    let tail_len = max_chars - 3 - head_len;
    let head: String = s.chars().take(head_len).collect();
    let tail: String = s.chars().skip(total - tail_len).collect();
    format!("{head}...{tail}")
}

fn pluralize(count: usize, singular: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {singular}s")
    }
}

fn format_elapsed(micros: u64) -> String {
    if micros < 1_000 {
        format!("{} µs", micros.max(1))
    } else {
        format!("{:.1} ms", micros as f64 / 1_000.0)
    }
}
