use std::thread;

use clipboard_rs::{ClipboardHandler, ClipboardWatcher, ClipboardWatcherContext, WatcherShutdown};
use crossbeam_channel::Sender;

use crate::core::error::{Result, ShuddhiError};

struct SignalHandler {
    tx: Sender<()>,
}

impl ClipboardHandler for SignalHandler {
    fn on_clipboard_change(&mut self) {
        // Non-blocking coalescing send: duplicate triggers merge cleanly in a bounded channel.
        let _ = self.tx.try_send(());
    }
}

/// Unified shutdown handle across Win32, Cocoa, Linux X11, and Linux Wayland data-control watchers.
pub enum ClipboardWatcherGuard {
    Native(WatcherShutdown),
    #[cfg(target_os = "linux")]
    Wayland(crate::platform::clipboard::wayland::WaylandWatcherHandle),
}

impl ClipboardWatcherGuard {
    pub fn stop(self) {
        match self {
            Self::Native(s) => s.stop(),
            #[cfg(target_os = "linux")]
            Self::Wayland(w) => w.stop(),
        }
    }
}

/// Spawns a native OS event-driven clipboard watcher thread returning its shutdown handle.
///
/// Uses Win32 `AddClipboardFormatListener` on Windows, `NSPasteboard` change-count monitoring
/// on macOS, native Wayland `ext-data-control-v1`/`zwlr-data-control-manager-v1` on Linux
/// Wayland sessions when available, and X11 `XFixes` elsewhere.
pub fn spawn_clipboard_watcher(tx: Sender<()>) -> Result<ClipboardWatcherGuard> {
    #[cfg(target_os = "linux")]
    if let Some(wayland_handle) =
        crate::platform::clipboard::wayland::try_spawn_wayland_watcher(tx.clone())
    {
        return Ok(ClipboardWatcherGuard::Wayland(wayland_handle));
    }

    let mut watcher: ClipboardWatcherContext<SignalHandler> = ClipboardWatcherContext::new()
        .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
    let shutdown = watcher
        .add_handler(SignalHandler { tx })
        .get_shutdown_channel();

    thread::Builder::new()
        .name("shuddhi-clipboard-watcher".to_owned())
        .spawn(move || {
            watcher.start_watch();
        })
        .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;

    Ok(ClipboardWatcherGuard::Native(shutdown))
}
