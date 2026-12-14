use notify_rust::{Notification, Timeout};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::NotificationPayload;
use crate::platform::notifications::icon_asset::ensure_brand_icon_file;

/// Displays a native freedesktop.org D-Bus desktop notification on Linux branded as `Shuddhi`.
pub fn send_toast(payload: &NotificationPayload) -> Result<()> {
    let icon = ensure_brand_icon_file()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "shuddhi".to_owned());

    Notification::new()
        .appname("Shuddhi")
        .summary(&payload.title)
        .body(&payload.body)
        .icon(&icon)
        .timeout(Timeout::Milliseconds(4_000))
        .show()
        .map(|_| ())
        .map_err(|e| ShuddhiError::NotificationFailed(e.to_string()))
}
