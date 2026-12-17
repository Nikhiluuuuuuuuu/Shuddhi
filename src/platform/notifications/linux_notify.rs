use std::thread;

use notify_rust::{Hint, Notification, Timeout};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::icon_asset::ensure_brand_icon_file;
use crate::platform::notifications::{NotificationPayload, UndoCallback};

/// Displays a native freedesktop.org D-Bus desktop notification on Linux branded as `Shuddhi`.
///
/// Marks notifications as transient so cleaning events do not flood persistent notification
/// centers, and attaches an inline `Undo` D-Bus action when an undo callback is wired.
pub fn send_toast(payload: &NotificationPayload, on_undo: Option<UndoCallback>) -> Result<()> {
    let icon = ensure_brand_icon_file()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "shuddhi".to_owned());

    let mut notification = Notification::new();
    notification
        .appname("Shuddhi")
        .summary(&payload.title)
        .body(&payload.body)
        .icon(&icon)
        .hint(Hint::Transient(true))
        .timeout(Timeout::Milliseconds(4_000));

    let has_undo = payload.include_undo_action && on_undo.is_some();
    if has_undo {
        notification.action("undo", "Undo");
    }

    let handle = notification
        .show()
        .map_err(|e| ShuddhiError::NotificationFailed(e.to_string()))?;

    if let (true, Some(undo_cb)) = (has_undo, on_undo) {
        let _ = thread::Builder::new()
            .name("shuddhi-notify-action".to_owned())
            .spawn(move || {
                handle.wait_for_action(|action| {
                    if action == "undo" {
                        undo_cb();
                    }
                });
            });
    }

    Ok(())
}
