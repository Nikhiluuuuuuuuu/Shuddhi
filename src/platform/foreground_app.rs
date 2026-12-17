//! Cross-OS foreground application detection for context-aware automatic pausing
//! in IDEs, terminals, API clients, and password managers.

const DEFAULT_SENSITIVE_APPS: &[&str] = &[
    "code",
    "code - insiders",
    "codium",
    "cursor",
    "windsurf",
    "zed",
    "devenv",
    "idea",
    "idea64",
    "clion",
    "clion64",
    "rustrover",
    "rustrover64",
    "pycharm",
    "pycharm64",
    "goland",
    "webstorm",
    "rider",
    "sublime_text",
    "nvim",
    "vim",
    "windowsterminal",
    "wt",
    "powershell",
    "pwsh",
    "cmd",
    "alacritty",
    "wezterm",
    "wezterm-gui",
    "kitty",
    "iterm2",
    "terminal",
    "gnome-terminal",
    "konsole",
    "foot",
    "warp",
    "postman",
    "insomnia",
    "bruno",
    "hoppscotch",
    "1password",
    "bitwarden",
    "keepass",
    "keepassxc",
    "lastpass",
    "dashlane",
    "enpass",
    "nordpass",
];

/// Returns `true` when `app_name` belongs to an IDE, terminal, API client, or password manager
/// where automatic clipboard rewriting could disrupt code/credentials.
///
/// Time Complexity:  O(|app_name| + C) where C = default + custom app list length
/// Space Complexity: O(|app_name|)
pub fn is_sensitive_or_dev_app(app_name: &str, custom_apps: &[String]) -> bool {
    let norm = normalize_process_name(app_name);
    if norm.is_empty() {
        return false;
    }
    DEFAULT_SENSITIVE_APPS.contains(&norm.as_str())
        || custom_apps
            .iter()
            .any(|custom| normalize_process_name(custom) == norm)
}

fn normalize_process_name(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

/// Detects the current foreground window's executable/application name if available.
pub fn active_foreground_app() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        windows_impl::foreground_process_name()
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::foreground_app_name()
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::foreground_app_name()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use core::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub fn foreground_process_name() -> Option<String> {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return None;
            }
            let mut pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return None;
            }
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let mut size: u32 = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            let _ = CloseHandle(handle);
            if ok == 0 || size == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buf[..size as usize]);
            path.rsplit(['\\', '/']).next().map(str::to_owned)
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use core::ffi::{CStr, c_char, c_void};
    use std::ffi::CString;

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    pub fn foreground_app_name() -> Option<String> {
        unsafe {
            let cls_name = CString::new("NSWorkspace").ok()?;
            let cls = objc_getClass(cls_name.as_ptr());
            if cls.is_null() {
                return None;
            }
            let sel_shared = sel_registerName(CString::new("sharedWorkspace").ok()?.as_ptr());
            let sel_front = sel_registerName(CString::new("frontmostApplication").ok()?.as_ptr());
            let sel_name = sel_registerName(CString::new("localizedName").ok()?.as_ptr());
            let sel_utf8 = sel_registerName(CString::new("UTF8String").ok()?.as_ptr());

            let send_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                core::mem::transmute(objc_msgSend as *const c_void);
            let send_cstr: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char =
                core::mem::transmute(objc_msgSend as *const c_void);

            let ws = send_ptr(cls, sel_shared);
            if ws.is_null() {
                return None;
            }
            let app = send_ptr(ws, sel_front);
            if app.is_null() {
                return None;
            }
            let ns_name = send_ptr(app, sel_name);
            if ns_name.is_null() {
                return None;
            }
            let cstr = send_cstr(ns_name, sel_utf8);
            if cstr.is_null() {
                return None;
            }
            Some(CStr::from_ptr(cstr).to_string_lossy().into_owned())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::process::Command;

    pub fn foreground_app_name() -> Option<String> {
        // Fast X11 `_NET_ACTIVE_WINDOW` -> `_NET_WM_PID` -> `/proc/<pid>/comm` check without external deps when X11 is active.
        if std::env::var_os("DISPLAY").is_some() {
            if let Ok(out) = Command::new("xprop")
                .args(["-root", "_NET_ACTIVE_WINDOW"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(win_id) = text.split_whitespace().last() {
                    if win_id.starts_with("0x") && win_id != "0x0" {
                        if let Ok(pid_out) = Command::new("xprop")
                            .args(["-id", win_id, "_NET_WM_PID"])
                            .output()
                        {
                            let pid_text = String::from_utf8_lossy(&pid_out.stdout);
                            if let Some(pid_str) = pid_text.split('=').nth(1) {
                                let pid = pid_str.trim();
                                if pid.bytes().all(|b| b.is_ascii_digit()) && !pid.is_empty() {
                                    if let Ok(comm) =
                                        fs::read_to_string(format!("/proc/{pid}/comm"))
                                    {
                                        let trimmed = comm.trim();
                                        if !trimmed.is_empty() {
                                            return Some(trimmed.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_app_detector_matches_ides_terminals_and_password_managers() {
        assert!(is_sensitive_or_dev_app("Code.exe", &[]));
        assert!(is_sensitive_or_dev_app("WindowsTerminal.exe", &[]));
        assert!(is_sensitive_or_dev_app("1Password", &[]));
        assert!(is_sensitive_or_dev_app("Bitwarden.exe", &[]));
        assert!(is_sensitive_or_dev_app(
            "custom_client.exe",
            &["custom_client".to_owned()]
        ));
        assert!(!is_sensitive_or_dev_app("chrome.exe", &[]));
        assert!(!is_sensitive_or_dev_app("Discord.exe", &[]));
    }
}
