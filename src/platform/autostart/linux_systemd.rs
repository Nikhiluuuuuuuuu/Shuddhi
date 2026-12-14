use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::error::{Result, ShuddhiError};
use crate::platform::autostart::AutostartStatus;

fn systemd_unit_path() -> Result<PathBuf> {
    let cfg = dirs::config_dir().ok_or_else(|| {
        ShuddhiError::PlatformUnsupported("could not resolve XDG config directory".to_owned())
    })?;
    Ok(cfg.join("systemd").join("user").join("shuddhi.service"))
}

fn xdg_autostart_path() -> Result<PathBuf> {
    let cfg = dirs::config_dir().ok_or_else(|| {
        ShuddhiError::PlatformUnsupported("could not resolve XDG config directory".to_owned())
    })?;
    Ok(cfg.join("autostart").join("shuddhi.desktop"))
}

pub fn install(daemon_exe: &Path) -> Result<String> {
    let exe_str = daemon_exe.display().to_string();

    let unit_path = systemd_unit_path()?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let unit_body = format!(
        "[Unit]\nDescription=Shuddhi Clipboard Privacy Tray\nAfter=graphical-session.target\nPartOf=graphical-session.target\n\n[Service]\nType=simple\nExecStart=\"{exe_str}\" daemon\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=graphical-session.target\n"
    );
    fs::write(&unit_path, unit_body).map_err(|source| ShuddhiError::StorageIo {
        path: unit_path.display().to_string(),
        source,
    })?;

    let systemctl_ok = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        && Command::new("systemctl")
            .args(["--user", "enable", "--now", "shuddhi.service"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    if systemctl_ok {
        return Ok(format!(
            "Installed and enabled systemd user unit at {}",
            unit_path.display()
        ));
    }

    // Fallback for non-systemd Linux desktops (XFCE, Sway, i3, Alpine, OpenRC).
    let desktop_path = xdg_autostart_path()?;
    if let Some(parent) = desktop_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }
    let desktop_body = format!(
        "[Desktop Entry]\nType=Application\nName=Shuddhi\nExec=\"{exe_str}\" daemon\nIcon=shuddhi\nTerminal=false\nHidden=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
    );
    fs::write(&desktop_path, desktop_body).map_err(|source| ShuddhiError::StorageIo {
        path: desktop_path.display().to_string(),
        source,
    })?;

    if let Some(data_home) = dirs::data_dir() {
        let icon_dest = data_home.join("icons/hicolor/256x256/apps/shuddhi.png");
        if let Some(parent) = icon_dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(
            &icon_dest,
            crate::platform::notifications::icon_asset::BRAND_ICON_PNG,
        );
    }

    Ok(format!(
        "Installed XDG autostart entry at {} (and systemd unit at {})",
        desktop_path.display(),
        unit_path.display()
    ))
}

pub fn uninstall() -> Result<String> {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "shuddhi.service"])
        .status();

    let unit_path = systemd_unit_path()?;
    if unit_path.is_file() {
        let _ = fs::remove_file(&unit_path);
    }
    let desktop_path = xdg_autostart_path()?;
    if desktop_path.is_file() {
        let _ = fs::remove_file(&desktop_path);
    }
    Ok("Removed Linux systemd user unit and XDG autostart entries".to_owned())
}

pub fn status() -> Result<AutostartStatus> {
    let unit_path = systemd_unit_path()?;
    let desktop_path = xdg_autostart_path()?;
    if unit_path.is_file() {
        Ok(AutostartStatus::Installed {
            detail: unit_path.display().to_string(),
        })
    } else if desktop_path.is_file() {
        Ok(AutostartStatus::Installed {
            detail: desktop_path.display().to_string(),
        })
    } else {
        Ok(AutostartStatus::NotInstalled)
    }
}
