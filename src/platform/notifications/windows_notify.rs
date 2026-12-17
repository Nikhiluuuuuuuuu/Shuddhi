use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;
use winrt_toast_reborn::content::action::ActivationType;
use winrt_toast_reborn::content::text::TextPlacement;
use winrt_toast_reborn::{Action, Text, Toast, ToastDuration, ToastManager};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::icon_asset::ensure_brand_icon_file;
use crate::platform::notifications::{NotificationPayload, UndoCallback};

pub const WINDOWS_AUMID: &str = "Shuddhi.App";
const LEGACY_WINDOWS_AUMID: &str = "Shuddhi.UrlPurifier";
static REGISTERED_AUMID: OnceLock<bool> = OnceLock::new();

/// Ensures `HKCU\Software\Classes\AppUserModelId\Shuddhi.App` is registered with
/// `DisplayName = "Shuddhi"` and our embedded brand `IconUri` so Windows 10/11 renders
/// native branded toast notifications without an MSIX package.
pub fn ensure_aumid_registered() -> bool {
    *REGISTERED_AUMID.get_or_init(|| {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let legacy_subkey = format!("Software\\Classes\\AppUserModelId\\{LEGACY_WINDOWS_AUMID}");
        let _ = hkcu.delete_subkey_all(&legacy_subkey);

        let subkey = format!("Software\\Classes\\AppUserModelId\\{WINDOWS_AUMID}");
        match hkcu.create_subkey(&subkey) {
            Ok((key, _)) => {
                let name_ok = key.set_value("DisplayName", &"Shuddhi").is_ok();
                let _ = key.set_value("IconBackgroundColor", &"00000000");
                if let Some(icon_path) = ensure_brand_icon_file() {
                    let _ = key.set_value("IconUri", &icon_path.display().to_string());
                }
                name_ok
            }
            Err(_) => false,
        }
    })
}

/// Removes HKCU AUMID registry entries during `shuddhi uninstall`.
pub fn remove_aumid_registration() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for aumid in [WINDOWS_AUMID, LEGACY_WINDOWS_AUMID] {
        let subkey = format!("Software\\Classes\\AppUserModelId\\{aumid}");
        let _ = hkcu.delete_subkey_all(&subkey);
    }
}

/// Displays a native Windows 10/11 Action Center toast notification.
pub fn send_toast(payload: &NotificationPayload, on_undo: Option<UndoCallback>) -> Result<()> {
    if ensure_aumid_registered() && show_with_aumid(WINDOWS_AUMID, payload, on_undo.clone()).is_ok()
    {
        return Ok(());
    }
    show_with_aumid(ToastManager::POWERSHELL_AUM_ID, payload, on_undo)
}

fn show_with_aumid(
    aumid: &str,
    payload: &NotificationPayload,
    on_undo: Option<UndoCallback>,
) -> Result<()> {
    let mut manager = ToastManager::new(aumid);
    let mut toast = Toast::new();
    let attribution = payload
        .attribution
        .as_deref()
        .unwrap_or("Protected locally");
    toast
        .duration(ToastDuration::Short)
        .text1(&payload.title)
        .text2(Text::new(&payload.body))
        .text3(Text::new(attribution).with_placement(TextPlacement::Attribution));

    if payload.include_undo_action && on_undo.is_some() {
        toast.action(
            Action::new("Undo", "undo", "").with_activation_type(ActivationType::Foreground),
        );
    }

    if let Some(undo_cb) = on_undo.filter(|_| payload.include_undo_action) {
        let handled = Arc::new(AtomicBool::new(false));
        manager = manager.on_activated(None, move |activated| {
            let is_undo = activated
                .as_ref()
                .map(|act| act.arg == "undo")
                .unwrap_or(false);
            if is_undo && !handled.swap(true, Ordering::SeqCst) {
                undo_cb();
            }
        });
    }

    manager
        .show(&toast)
        .map_err(|e| ShuddhiError::NotificationFailed(format!("{e:?}")))
}
