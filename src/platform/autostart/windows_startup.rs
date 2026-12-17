use std::path::Path;

use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, RegType};
use winreg::{RegKey, RegValue};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::autostart::AutostartStatus;
use crate::platform::notifications::windows_notify;

const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const VALUE_NAME: &str = "Shuddhi";
const ENV_SUBKEY: &str = "Environment";

pub fn install(daemon_exe: &Path) -> Result<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(RUN_SUBKEY)
        .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry open failed: {e}")))?;

    let cmd = format!("\"{}\"", daemon_exe.display());
    key.set_value(VALUE_NAME, &cmd)
        .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry write failed: {e}")))?;

    let _ = windows_notify::ensure_aumid_registered();
    Ok(format!("Registered Windows HKCU Run entry -> {cmd}"))
}

pub fn uninstall() -> Result<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_WRITE) {
        let _ = key.delete_value(VALUE_NAME);
    }
    windows_notify::remove_aumid_registration();
    Ok("Removed Windows HKCU Run entry and AUMID registration".to_owned())
}

pub fn status() -> Result<AutostartStatus> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ) else {
        return Ok(AutostartStatus::NotInstalled);
    };
    match key.get_value::<String, _>(VALUE_NAME) {
        Ok(val) => Ok(AutostartStatus::Installed {
            detail: format!("HKCU\\{RUN_SUBKEY}\\{VALUE_NAME} = {val}"),
        }),
        Err(_) => Ok(AutostartStatus::NotInstalled),
    }
}

/// Safely adds `bin_dir` to User `HKCU\Environment\Path` without 1024-char truncation
/// and broadcasts `WM_SETTINGCHANGE` so new shells pick up `shuddhi` immediately.
pub fn add_to_user_path(bin_dir: &Path) -> Result<bool> {
    let target = normalize_dir_str(bin_dir);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (env_key, _) = hkcu
        .create_subkey(ENV_SUBKEY)
        .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("Environment key error: {e}")))?;

    let (current, vtype) = read_raw_path(&env_key);
    let mut parts: Vec<String> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    if parts.iter().any(|p| {
        p.trim_end_matches(['\\', '/'])
            .eq_ignore_ascii_case(&target)
    }) {
        return Ok(false);
    }

    parts.push(target);
    write_raw_path(&env_key, &parts.join(";"), vtype)?;
    broadcast_environment_change();
    Ok(true)
}

/// Removes `bin_dir` cleanly from User `HKCU\Environment\Path`.
pub fn remove_from_user_path(bin_dir: &Path) -> Result<bool> {
    let target = normalize_dir_str(bin_dir);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(env_key) = hkcu.open_subkey_with_flags(ENV_SUBKEY, KEY_READ | KEY_WRITE) else {
        return Ok(false);
    };

    let (current, vtype) = read_raw_path(&env_key);
    if current.is_empty() {
        return Ok(false);
    }

    let original_parts: Vec<&str> = current
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let kept: Vec<&str> = original_parts
        .iter()
        .copied()
        .filter(|p| {
            !p.trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(&target)
        })
        .collect();

    if kept.len() == original_parts.len() {
        return Ok(false);
    }

    write_raw_path(&env_key, &kept.join(";"), vtype)?;
    broadcast_environment_change();
    Ok(true)
}

fn normalize_dir_str(dir: &Path) -> String {
    dir.display()
        .to_string()
        .trim_end_matches(['\\', '/'])
        .to_owned()
}

fn read_raw_path(env_key: &RegKey) -> (String, RegType) {
    match env_key.get_raw_value("Path") {
        Ok(raw) => {
            let decoded = decode_utf16_reg(&raw.bytes);
            let vtype = match raw.vtype {
                RegType::REG_SZ => RegType::REG_SZ,
                _ => RegType::REG_EXPAND_SZ,
            };
            (decoded, vtype)
        }
        Err(_) => (String::new(), RegType::REG_EXPAND_SZ),
    }
}

fn write_raw_path(env_key: &RegKey, joined: &str, vtype: RegType) -> Result<()> {
    let mut bytes = Vec::with_capacity((joined.len() + 1) * 2);
    for unit in joined.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    let reg_val = RegValue { bytes, vtype };
    env_key
        .set_raw_value("Path", &reg_val)
        .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("Path registry write error: {e}")))
}

fn decode_utf16_reg(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    String::from_utf16_lossy(&u16s)
}

fn broadcast_environment_change() {
    const HWND_BROADCAST: isize = 0xFFFF;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;

    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: *const u16,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }

    let env_wide: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut unused: usize = 0;
    // SAFETY: Broadcasts standard null-terminated UTF-16 `"Environment"` setting change notification.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_wide.as_ptr(),
            SMTO_ABORTIFHUNG,
            2_000,
            &mut unused as *mut usize,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_registry_roundtrip_preserves_long_paths() {
        let sample = r"C:\Windows\System32;%LOCALAPPDATA%\Programs\Shuddhi;D:\Tools\Rust\bin";
        let mut bytes = Vec::new();
        for u in sample.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(decode_utf16_reg(&bytes), sample);
    }
}
