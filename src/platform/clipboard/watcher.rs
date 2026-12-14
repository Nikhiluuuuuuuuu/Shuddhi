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

/// Spawns a native OS event-driven clipboard watcher thread returning its shutdown handle.
///
/// Uses Win32 `AddClipboardFormatListener` on Windows, `NSPasteboard` change-count monitoring
/// on macOS, and X11/Wayland listeners on Linux.
pub fn spawn_clipboard_watcher(tx: Sender<()>) -> Result<WatcherShutdown> {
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

    Ok(shutdown)
}
