pub use crate::core::error::Result;
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
use crate::core::error::ShuddhiError;

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartStatus {
    Installed { detail: String },
    NotInstalled,
}

/// Registers the directory containing `shuddhi` on the user PATH when supported.
pub fn add_bin_dir_to_path(bin_dir: &Path) -> Result<bool> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::autostart::windows_startup::add_to_user_path(bin_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = bin_dir;
        Ok(false)
    }
}

/// Removes `bin_dir` from the user PATH when supported.
pub fn remove_bin_dir_from_path(bin_dir: &Path) -> Result<bool> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::autostart::windows_startup::remove_from_user_path(bin_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = bin_dir;
        Ok(false)
    }
}

/// Registers the single `shuddhi` binary to launch silently in the system tray on user login.
pub fn install_autostart(shuddhi_exe: &Path) -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::autostart::windows_startup::install(shuddhi_exe)
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::autostart::macos_launchd::install(shuddhi_exe)
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::autostart::linux_systemd::install(shuddhi_exe)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = shuddhi_exe;
        Err(ShuddhiError::PlatformUnsupported(
            "autostart not implemented on this OS".to_owned(),
        ))
    }
}

/// Unregisters auto-start integration for the current user.
pub fn uninstall_autostart() -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::autostart::windows_startup::uninstall()
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::autostart::macos_launchd::uninstall()
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::autostart::linux_systemd::uninstall()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(ShuddhiError::PlatformUnsupported(
            "autostart not implemented on this OS".to_owned(),
        ))
    }
}

/// Reports whether auto-start registration is currently active.
pub fn autostart_status() -> Result<AutostartStatus> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::autostart::windows_startup::status()
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::autostart::macos_launchd::status()
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform::autostart::linux_systemd::status()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(ShuddhiError::PlatformUnsupported(
            "autostart not implemented on this OS".to_owned(),
        ))
    }
}
