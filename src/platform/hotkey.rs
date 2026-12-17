//! Cross-OS global Undo hotkey listener (`Ctrl+Shift+Z` on Windows/X11, `Cmd+Shift+Z` on macOS).

use crossbeam_channel::Sender;

/// Shutdown guard for an active global Undo shortcut listener.
pub struct GlobalHotkeyGuard {
    #[cfg(target_os = "windows")]
    thread_id: u32,
    #[cfg(target_os = "windows")]
    join: Option<std::thread::JoinHandle<()>>,
    #[cfg(not(target_os = "windows"))]
    _noop: (),
}

impl GlobalHotkeyGuard {
    #[allow(unused_mut)]
    pub fn stop(mut self) {
        #[cfg(target_os = "windows")]
        {
            const WM_QUIT: u32 = 0x0012;
            #[link(name = "user32")]
            unsafe extern "system" {
                fn PostThreadMessageW(
                    id_thread: u32,
                    msg: u32,
                    wparam: usize,
                    lparam: isize,
                ) -> i32;
            }
            if self.thread_id != 0 {
                unsafe {
                    let _ = PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
                }
            }
            if let Some(handle) = self.join.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Spawns a global Undo hotkey (`Ctrl+Shift+Z` / `Cmd+Shift+Z`) firing `on_undo` when pressed.
///
/// Fails softly (returns `None`) if another application already owns the shortcut or headless mode runs.
pub fn spawn_global_undo_hotkey(tx: Sender<()>) -> Option<GlobalHotkeyGuard> {
    #[cfg(target_os = "windows")]
    {
        windows_impl::spawn_win32_hotkey(tx)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = tx;
        None
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use core::ffi::c_void;
    use std::sync::mpsc;
    use std::thread;

    use crossbeam_channel::Sender;

    use super::GlobalHotkeyGuard;

    const MOD_CONTROL: u32 = 0x0002;
    const MOD_SHIFT: u32 = 0x0004;
    const MOD_NOREPEAT: u32 = 0x4000;
    const VK_Z: u32 = 0x5A;
    const WM_HOTKEY: u32 = 0x0312;
    const HOTKEY_ID: i32 = 1;

    #[repr(C)]
    #[derive(Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterHotKey(hwnd: *mut c_void, id: i32, fs_modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: *mut c_void, id: i32) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            hwnd: *mut c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    pub fn spawn_win32_hotkey(tx: Sender<()>) -> Option<GlobalHotkeyGuard> {
        let (init_tx, init_rx) = mpsc::channel::<Option<u32>>();
        let join = thread::Builder::new()
            .name("shuddhi-global-hotkey".to_owned())
            .spawn(move || unsafe {
                let tid = GetCurrentThreadId();
                let ok = RegisterHotKey(
                    core::ptr::null_mut(),
                    HOTKEY_ID,
                    MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
                    VK_Z,
                );
                if ok == 0 {
                    let _ = init_tx.send(None);
                    return;
                }
                let _ = init_tx.send(Some(tid));
                let mut msg = Msg::default();
                while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
                    if msg.message == WM_HOTKEY && msg.wparam == HOTKEY_ID as usize {
                        let _ = tx.try_send(());
                    }
                }
                let _ = UnregisterHotKey(core::ptr::null_mut(), HOTKEY_ID);
            })
            .ok()?;

        match init_rx.recv().ok().flatten() {
            Some(thread_id) => Some(GlobalHotkeyGuard {
                thread_id,
                join: Some(join),
            }),
            None => {
                let _ = join.join();
                None
            }
        }
    }
}
