use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::error::{Result, ShuddhiError};
use crate::platform::autostart::AutostartStatus;

const PLIST_LABEL: &str = "dev.shuddhi.agent";

fn plist_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| {
        ShuddhiError::PlatformUnsupported("could not resolve user home directory".to_owned())
    })?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{PLIST_LABEL}.plist")))
}

pub fn install(daemon_exe: &Path) -> Result<String> {
    let path = plist_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let escaped_exe = xml_escape(&daemon_exe.display().to_string());
    let plist_body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{PLIST_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    );

    fs::write(&path, plist_body).map_err(|source| ShuddhiError::StorageIo {
        path: path.display().to_string(),
        source,
    })?;

    let _ = Command::new("launchctl").arg("unload").arg(&path).status();
    let _ = Command::new("launchctl").arg("load").arg(&path).status();

    Ok(format!("Installed macOS LaunchAgent at {}", path.display()))
}

pub fn uninstall() -> Result<String> {
    let path = plist_path()?;
    if path.is_file() {
        let _ = Command::new("launchctl").arg("unload").arg(&path).status();
        fs::remove_file(&path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        Ok(format!("Removed macOS LaunchAgent {}", path.display()))
    } else {
        Ok("macOS LaunchAgent was not installed".to_owned())
    }
}

pub fn status() -> Result<AutostartStatus> {
    let path = plist_path()?;
    if path.is_file() {
        Ok(AutostartStatus::Installed {
            detail: path.display().to_string(),
        })
    } else {
        Ok(AutostartStatus::NotInstalled)
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
