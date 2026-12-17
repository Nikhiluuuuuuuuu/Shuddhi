use std::process::Command;
use std::sync::Once;

use notify_rust::Notification;

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::NotificationPayload;

const MACOS_BUNDLE_ID: &str = "dev.shuddhi.agent";
static BUNDLE_ID_INIT: Once = Once::new();

/// Displays a native macOS notification banner branded strictly as `Shuddhi`,
/// registering the `dev.shuddhi.agent` bundle identifier when running inside a bundle
/// and falling back to `osascript` when invoked from an unbundled binary.
pub fn send_toast(payload: &NotificationPayload) -> Result<()> {
    BUNDLE_ID_INIT.call_once(|| {
        let _ = notify_rust::set_application(MACOS_BUNDLE_ID);
    });

    let subtitle = if payload.include_undo_action {
        "Cmd+Shift+Z or tray to Undo"
    } else {
        payload.attribution.as_deref().unwrap_or("Shuddhi")
    };

    if Notification::new()
        .summary(&payload.title)
        .subtitle(subtitle)
        .body(&payload.body)
        .appname("Shuddhi")
        .show()
        .is_ok()
    {
        return Ok(());
    }

    let script = format!(
        "display notification \"{}\" with title \"Shuddhi\" subtitle \"{}\"",
        escape_applescript(&payload.body),
        escape_applescript(&format!("{} - {}", payload.title, subtitle))
    );
    let status = Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .status()
        .map_err(|e| ShuddhiError::NotificationFailed(e.to_string()))?;

    if status.success() {
        Ok(())
    } else {
        Err(ShuddhiError::NotificationFailed(
            "osascript notification exited with error".to_owned(),
        ))
    }
}

fn escape_applescript(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " · ")
}
