use std::process::Command;

use notify_rust::Notification;

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::NotificationPayload;

/// Displays a native macOS notification banner branded strictly as `Shuddhi`,
/// falling back to `osascript` when invoked from outside an app bundle.
pub fn send_toast(payload: &NotificationPayload) -> Result<()> {
    if Notification::new()
        .summary(&payload.title)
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
        escape_applescript(&payload.title)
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
