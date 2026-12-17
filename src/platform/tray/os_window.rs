use tao::dpi::PhysicalPosition;
use tao::window::{Window, WindowBuilder};

use super::theme::TrayUiTheme;
use super::view_model::{STATS_POPUP_HEIGHT, STATS_POPUP_WIDTH};

/// Platform-specific hidden owner window handle wrapped cleanly so `stats_popup` stays OS-agnostic.
pub struct OsOwnerHandle {
    #[cfg(target_os = "windows")]
    inner: Option<win32_popup::HiddenOwnerWindow>,
    #[cfg(not(target_os = "windows"))]
    _marker: (),
}

impl OsOwnerHandle {
    /// Creates an invisible platform owner handle (taskbarless Win32 `STATIC` owner on Windows).
    pub fn create() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: win32_popup::HiddenOwnerWindow::create(),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self { _marker: () }
        }
    }
}

/// Applies OS-specific taskbar-skip and owner attributes onto a `tao::window::WindowBuilder`.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn configure_builder_for_os(builder: WindowBuilder, owner: &OsOwnerHandle) -> WindowBuilder {
    #[cfg(target_os = "windows")]
    {
        use tao::platform::windows::WindowBuilderExtWindows;
        let mut b = builder
            .with_skip_taskbar(true)
            .with_undecorated_shadow(true);
        if let Some(ref own) = owner.inner {
            b = b.with_owner_window(own.hwnd());
        }
        b
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use tao::platform::unix::WindowBuilderExtUnix;
        let _ = owner;
        builder.with_skip_taskbar(true)
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = owner;
        builder
    }
}

/// Applies post-creation OS chrome attributes (Windows 11 Fluent 2 DWM rounded corners & border).
pub fn apply_post_build_chrome(window: &Window, theme: &TrayUiTheme) {
    #[cfg(target_os = "windows")]
    win32_popup::apply_fluent2_chrome(window, theme);
    #[cfg(not(target_os = "windows"))]
    let _ = (window, theme);
}

/// Applies OS window attributes immediately before showing the flyout.
pub fn apply_pre_show_chrome(window: &Window, theme: &TrayUiTheme) {
    #[cfg(target_os = "windows")]
    win32_popup::apply_fluent2_chrome(window, theme);
    #[cfg(not(target_os = "windows"))]
    let _ = (window, theme);
}

/// Applies OS window attributes immediately after showing the flyout so taskbar suppression persists.
pub fn apply_post_show_chrome(window: &Window, theme: &TrayUiTheme) {
    #[cfg(target_os = "windows")]
    {
        use tao::platform::windows::WindowExtWindows;
        win32_popup::apply_fluent2_chrome(window, theme);
        let _ = window.set_skip_taskbar(true);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use tao::platform::unix::WindowExtUnix;
        let _ = theme;
        let _ = window.set_skip_taskbar(true);
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = (window, theme);
    }
}

/// Positions the popup near the tray click anchor while clamping strictly inside active monitor work bounds.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn position_popup_near_anchor(window: &Window, anchor_phys: Option<PhysicalPosition<f64>>) {
    let monitor = window
        .current_monitor()
        .or_else(|| window.available_monitors().next());
    let Some(mon) = monitor else {
        return;
    };
    let mon_pos = mon.position();
    let mon_size = mon.size();
    let scale = mon.scale_factor().max(1.0);
    let win_w = (STATS_POPUP_WIDTH as f64 * scale).round() as i32;
    let win_h = (STATS_POPUP_HEIGHT as f64 * scale).round() as i32;
    let margin = (10.0 * scale).round() as i32;

    let (raw_x, raw_y) = if let Some(anchor) = anchor_phys {
        let ax = anchor.x.round() as i32;
        let ay = anchor.y.round() as i32;
        let prefer_x = ax - win_w / 2;
        let prefer_y = if ay > mon_pos.y + mon_size.height as i32 / 2 {
            ay - win_h - (24.0 * scale).round() as i32
        } else {
            ay + (20.0 * scale).round() as i32
        };
        (prefer_x, prefer_y)
    } else if cfg!(target_os = "windows") {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + mon_size.height as i32 - win_h - (52.0 * scale).round() as i32,
        )
    } else {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + (34.0 * scale).round() as i32,
        )
    };

    let min_x = mon_pos.x + margin;
    let max_x = (mon_pos.x + mon_size.width as i32 - win_w - margin).max(min_x);
    let min_y = mon_pos.y + margin;
    let max_y = (mon_pos.y + mon_size.height as i32 - win_h - margin).max(min_y);

    window.set_outer_position(PhysicalPosition::new(
        raw_x.clamp(min_x, max_x),
        raw_y.clamp(min_y, max_y),
    ));
}

#[cfg(any(target_os = "windows", test))]
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

#[cfg(any(target_os = "windows", test))]
const WS_EX_APPWINDOW: u32 = 0x0004_0000;

/// Clears `WS_EX_APPWINDOW` and enables `WS_EX_TOOLWINDOW` so Windows treats the
/// popup purely as a tray flyout rather than a taskbar tab or Alt+Tab window.
///
/// Time Complexity:  O(1) bitwise operation
/// Space Complexity: O(1)
#[cfg(any(target_os = "windows", test))]
#[inline]
pub const fn normalize_tool_window_ex_style(ex_style: u32) -> u32 {
    (ex_style & !WS_EX_APPWINDOW) | WS_EX_TOOLWINDOW
}

#[cfg(target_os = "windows")]
mod win32_popup {
    use core::ffi::c_void;

    use tao::platform::windows::WindowExtWindows;
    use tao::window::Window;

    use super::super::theme::{ThemeAppearance, TrayUiTheme};
    use super::{WS_EX_TOOLWINDOW, normalize_tool_window_ex_style};

    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const WS_POPUP: u32 = 0x8000_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    // Windows 11 DWM compositor attributes for native Fluent 2 corners & dark-mode borders.
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_ROUND: u32 = 2;

    const STATIC_CLASS: [u16; 7] = [
        b'S' as u16,
        b'T' as u16,
        b'A' as u16,
        b'T' as u16,
        b'I' as u16,
        b'C' as u16,
        0,
    ];
    const EMPTY_TITLE: [u16; 1] = [0];

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            hwnd_parent: isize,
            h_menu: isize,
            h_instance: isize,
            lp_param: *const c_void,
        ) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn GetWindowLongW(hwnd: isize, index: i32) -> i32;
        fn SetWindowLongW(hwnd: isize, index: i32, new_long: i32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    pub(super) struct HiddenOwnerWindow {
        hwnd: isize,
    }

    impl HiddenOwnerWindow {
        pub(super) fn create() -> Option<Self> {
            // SAFETY: Creates an invisible unshown STATIC popup tool window owned by no parent,
            // used strictly as a taskbarless Win32 owner for the tray flyout.
            let hwnd = unsafe {
                CreateWindowExW(
                    WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    STATIC_CLASS.as_ptr(),
                    EMPTY_TITLE.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    core::ptr::null(),
                )
            };
            (hwnd != 0).then_some(Self { hwnd })
        }

        pub(super) const fn hwnd(&self) -> isize {
            self.hwnd
        }
    }

    impl Drop for HiddenOwnerWindow {
        fn drop(&mut self) {
            if self.hwnd != 0 {
                // SAFETY: `self.hwnd` was created by `CreateWindowExW` and is dropped after the popup.
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
        }
    }

    pub(super) fn apply_fluent2_chrome(window: &Window, theme: &TrayUiTheme) {
        let hwnd = window.hwnd();
        if hwnd == 0 {
            return;
        }
        // SAFETY: `hwnd` is a live top-level HWND managed by `tao` on the UI thread; DwmSetWindowAttribute
        // safely ignores unsupported attributes on Windows 10 builds.
        unsafe {
            let current = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
            let updated = normalize_tool_window_ex_style(current);
            if updated != current {
                let _ = SetWindowLongW(hwnd, GWL_EXSTYLE, updated as i32);
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }

            let dark_flag: u32 = u32::from(theme.appearance == ThemeAppearance::Dark);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark_flag as *const u32).cast::<c_void>(),
                core::mem::size_of::<u32>() as u32,
            );
            let corner: u32 = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&corner as *const u32).cast::<c_void>(),
                core::mem::size_of::<u32>() as u32,
            );
            // Convert 0xRRGGBB -> COLORREF (0x00BBGGRR)
            let rgb = theme.window_border;
            let colorref = ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&colorref as *const u32).cast::<c_void>(),
                core::mem::size_of::<u32>() as u32,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_window_style_strips_appwindow_and_adds_toolwindow() {
        let initial = WS_EX_APPWINDOW | 0x0000_0008; // WS_EX_APPWINDOW | WS_EX_TOPMOST
        let updated = normalize_tool_window_ex_style(initial);
        assert_eq!(updated & WS_EX_APPWINDOW, 0);
        assert_ne!(updated & WS_EX_TOOLWINDOW, 0);
        assert_ne!(updated & 0x0000_0008, 0);
    }
}
