use std::env;
use std::path::Path;

use crate::core::config::RuntimeConfig;
use crate::core::error::Result;

use super::LinkBrokerStatus;
use super::discovery::{discover_system_browsers, resolve_browser_target};

/// Registers Shuddhi as an eligible per-user HTTP/HTTPS link broker on the host OS.
pub fn enable_link_broker(
    shuddhi_exe: &Path,
    cfg: &mut RuntimeConfig,
    browser: Option<&str>,
    args: &[String],
) -> Result<String> {
    let discovered = discover_system_browsers();
    let (target_browser, resolved_args) =
        resolve_browser_target("", cfg, browser, args, Some(shuddhi_exe), &discovered)?;
    cfg.broker_browser = Some(target_browser.display().to_string());
    if !resolved_args.is_empty() {
        cfg.broker_browser_args = resolved_args;
    }
    cfg.save()?;

    #[cfg(target_os = "windows")]
    {
        windows_broker::register(shuddhi_exe, &target_browser)
    }
    #[cfg(target_os = "linux")]
    {
        linux_broker::register(shuddhi_exe, &target_browser)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = shuddhi_exe;
        Ok(format!(
            "Configured macOS link broker target -> {}. Ensure Shuddhi.app is selected under System Settings > Desktop & Dock > Default web browser.",
            target_browser.display()
        ))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(crate::core::error::ShuddhiError::PlatformUnsupported(
            "link broker registration not implemented on this OS".to_owned(),
        ))
    }
}

/// Removes Shuddhi's OS HTTP/HTTPS link-broker registration cleanly.
pub fn disable_link_broker() -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        windows_broker::unregister()
    }
    #[cfg(target_os = "linux")]
    {
        linux_broker::unregister()
    }
    #[cfg(target_os = "macos")]
    {
        Ok("Restore your preferred browser in System Settings > Desktop & Dock > Default web browser.".to_owned())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok("Link broker not supported on this OS".to_owned())
    }
}

/// Inspects current OS HTTP/HTTPS link-broker registration and available target browsers.
pub fn link_broker_status(cfg: &RuntimeConfig) -> LinkBrokerStatus {
    let detected = discover_system_browsers();
    #[cfg(target_os = "windows")]
    let (registered, detail) = windows_broker::status();
    #[cfg(target_os = "linux")]
    let (registered, detail) = linux_broker::status();
    #[cfg(target_os = "macos")]
    let (registered, detail) = (
        false,
        "Managed via Shuddhi.app bundle CFBundleURLTypes in macOS Default Web Browser setting"
            .to_owned(),
    );
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let (registered, detail) = (false, "unsupported OS".to_owned());

    LinkBrokerStatus {
        os: env::consts::OS,
        registered,
        registration_detail: detail,
        configured_browser: cfg.broker_browser.clone(),
        configured_args: cfg.broker_browser_args.clone(),
        detected_browsers: detected,
    }
}

#[cfg(target_os = "windows")]
mod windows_broker {
    use std::path::Path;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

    use crate::core::error::{Result, ShuddhiError};

    const PROG_ID: &str = "ShuddhiLink";
    const CLASS_KEY: &str = r"Software\Classes\ShuddhiLink";
    const CLIENT_KEY: &str = r"Software\Clients\StartMenuInternet\ShuddhiLink";
    const REGISTERED_APPS: &str = r"Software\RegisteredApplications";

    pub fn register(shuddhi_exe: &Path, target_browser: &Path) -> Result<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let exe_str = shuddhi_exe.display().to_string();
        let open_cmd = format!("\"{exe_str}\" open \"%1\"");

        let (cls, _) = hkcu
            .create_subkey(CLASS_KEY)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        cls.set_value("", &"Shuddhi Clean Link Handler")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = cls.set_value("URL Protocol", &"");

        let (cmd_key, _) = cls
            .create_subkey(r"shell\open\command")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        cmd_key
            .set_value("", &open_cmd)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;

        let (client, _) = hkcu
            .create_subkey(CLIENT_KEY)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = client.set_value("", &"Shuddhi Link Broker");

        let (cap, _) = client
            .create_subkey("Capabilities")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = cap.set_value("ApplicationName", &"Shuddhi Link Broker");
        let _ = cap.set_value(
            "ApplicationDescription",
            &"Cleans trackers and wrappers before forwarding clicked HTTP/HTTPS links to your browser.",
        );
        let (assoc, _) = cap
            .create_subkey("URLAssociations")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = assoc.set_value("http", &PROG_ID);
        let _ = assoc.set_value("https", &PROG_ID);

        let (reg_apps, _) = hkcu
            .create_subkey(REGISTERED_APPS)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = reg_apps.set_value("ShuddhiLink", &format!(r"{CLIENT_KEY}\Capabilities"));

        Ok(format!(
            "Registered HKCU HTTP/HTTPS browser capability (target -> {}). Set 'Shuddhi Link Broker' as default in Windows Settings > Apps > Default apps to intercept clicks OS-wide.",
            target_browser.display()
        ))
    }

    pub fn unregister() -> Result<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(CLASS_KEY);
        let _ = hkcu.delete_subkey_all(CLIENT_KEY);
        if let Ok(reg_apps) = hkcu.open_subkey_with_flags(REGISTERED_APPS, winreg::enums::KEY_WRITE)
        {
            let _ = reg_apps.delete_value("ShuddhiLink");
        }
        Ok("Removed HKCU ShuddhiLink browser capability registration.".to_owned())
    }

    pub fn status() -> (bool, String) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey_with_flags(format!(r"{CLASS_KEY}\shell\open\command"), KEY_READ)
            && let Ok(cmd) = key.get_value::<String, _>("")
        {
            return (true, format!("Registered: {cmd}"));
        }
        (false, "Not registered in HKCU".to_owned())
    }
}

#[cfg(target_os = "linux")]
mod linux_broker {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::core::error::{Result, ShuddhiError};

    const DESKTOP_NAME: &str = "shuddhi-link-broker.desktop";

    fn desktop_file_path() -> Result<PathBuf> {
        let data_home = dirs::data_dir().ok_or_else(|| {
            ShuddhiError::PlatformUnsupported("could not resolve XDG data directory".to_owned())
        })?;
        Ok(data_home.join("applications").join(DESKTOP_NAME))
    }

    pub fn register(shuddhi_exe: &Path, target_browser: &Path) -> Result<String> {
        let path = desktop_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
                path: parent.display().to_string(),
                source,
            })?;
        }
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Shuddhi Link Broker\nExec=\"{}\" open %u\nIcon=shuddhi\nTerminal=false\nNoDisplay=true\nCategories=Network;WebBrowser;\nMimeType=x-scheme-handler/http;x-scheme-handler/https;\n",
            shuddhi_exe.display()
        );
        fs::write(&path, body).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;

        let xdg_ok = Command::new("xdg-settings")
            .args(["set", "default-web-browser", DESKTOP_NAME])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        Ok(format!(
            "Wrote {} (target -> {}, xdg-settings applied={xdg_ok}).",
            path.display(),
            target_browser.display()
        ))
    }

    pub fn unregister() -> Result<String> {
        let path = desktop_file_path()?;
        if path.is_file() {
            fs::remove_file(&path).map_err(|source| ShuddhiError::StorageIo {
                path: path.display().to_string(),
                source,
            })?;
            Ok(format!("Removed {}", path.display()))
        } else {
            Ok("Linux link-broker desktop file was not present.".to_owned())
        }
    }

    pub fn status() -> (bool, String) {
        let Ok(path) = desktop_file_path() else {
            return (false, "XDG data dir unavailable".to_owned());
        };
        if path.is_file() {
            (true, format!("Desktop handler at {}", path.display()))
        } else {
            (false, "Not registered".to_owned())
        }
    }
}
