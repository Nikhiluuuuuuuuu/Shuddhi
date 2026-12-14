pub mod memory_clipboard;
pub mod watcher;

use std::thread;
use std::time::Duration;

use clipboard_rs::{Clipboard, ClipboardContext};

use crate::core::error::{Result, ShuddhiError};

pub use memory_clipboard::InMemoryClipboard;
pub use watcher::spawn_clipboard_watcher;

/// Deterministic cross-platform abstraction over system clipboard read/write access.
pub trait ClipboardBackend: Send + Sync {
    fn read_text(&self) -> Result<Option<String>>;
    fn write_text(&self, text: &str) -> Result<()>;
}

/// Native OS clipboard adapter backed by `clipboard-rs` (Win32, Cocoa, Linux X11/Wayland).
#[derive(Debug, Default)]
pub struct SystemClipboard;

impl SystemClipboard {
    pub fn new() -> Self {
        Self
    }
}

impl ClipboardBackend for SystemClipboard {
    fn read_text(&self) -> Result<Option<String>> {
        // Bounded retry handles transient clipboard lock contention (common on Windows when another app writes).
        for attempt in 0..4 {
            let ctx = ClipboardContext::new()
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
            match ctx.get_text() {
                Ok(text) => return Ok(Some(text)),
                Err(err) => {
                    if attempt == 3 {
                        let msg = err.to_string();
                        // Empty or non-text clipboard (e.g., copied screenshot) is normal, not fatal.
                        if msg.to_ascii_lowercase().contains("empty")
                            || msg.to_ascii_lowercase().contains("format")
                            || msg.to_ascii_lowercase().contains("not found")
                        {
                            return Ok(None);
                        }
                        return Err(ShuddhiError::ClipboardUnavailable(msg));
                    }
                    thread::sleep(Duration::from_millis(12));
                }
            }
        }
        Ok(None)
    }

    fn write_text(&self, text: &str) -> Result<()> {
        for attempt in 0..4 {
            let ctx = ClipboardContext::new()
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
            match ctx.set_text(text.to_owned()) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if attempt == 3 {
                        return Err(ShuddhiError::ClipboardUnavailable(err.to_string()));
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }
        Ok(())
    }
}
