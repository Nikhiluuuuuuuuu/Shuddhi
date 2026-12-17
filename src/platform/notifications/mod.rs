pub mod icon_asset;
#[cfg(target_os = "linux")]
pub mod linux_notify;
#[cfg(target_os = "macos")]
pub mod macos_notify;
pub mod notifier;
#[cfg(target_os = "windows")]
pub mod windows_notify;

pub use icon_asset::ensure_brand_icon_file;
pub use notifier::{
    DesktopNotifier, NotificationPayload, Notifier, RecordingNotifier, UndoCallback,
    extract_clean_host, format_cleaned_notification, middle_truncate,
};
