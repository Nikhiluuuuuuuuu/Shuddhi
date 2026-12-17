pub mod html_cleaner;
pub mod memory_clipboard;
pub mod privacy_guard;
pub mod qr_scanner;
pub mod watcher;
pub mod wayland;

use std::thread;
use std::time::Duration;

use clipboard_rs::common::RustImage;
use clipboard_rs::{Clipboard, ClipboardContent, ClipboardContext, ContentFormat};

use crate::core::error::{Result, ShuddhiError};

pub use html_cleaner::{clean_html_hyperlinks, inspect_html_hyperlink_spoofs};
pub use memory_clipboard::InMemoryClipboard;
pub use privacy_guard::should_skip_clipboard_item;
pub use qr_scanner::{
    QrUrlDetection, RgbaImageFrame, decode_qr_urls_from_rgba, inspect_rgba_qr_urls,
};
pub use watcher::{ClipboardWatcherGuard, spawn_clipboard_watcher};
pub use wayland::{WaylandDataControlStatus, probe_wayland_data_control};

/// Snapshot of clipboard text, optional HTML companion, and OS change sequence counter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClipboardSnapshot {
    pub text: Option<String>,
    pub html: Option<String>,
    pub sequence: Option<u64>,
    pub skipped_sensitive: bool,
}

/// Deterministic cross-platform abstraction over system clipboard read/write access.
pub trait ClipboardBackend: Send + Sync {
    fn read_text(&self) -> Result<Option<String>>;
    fn write_text(&self, text: &str) -> Result<()>;

    fn read_snapshot(&self) -> Result<ClipboardSnapshot> {
        Ok(ClipboardSnapshot {
            text: self.read_text()?,
            html: None,
            sequence: self.sequence_number(),
            skipped_sensitive: false,
        })
    }

    fn write_text_and_html(&self, text: &str, html: Option<&str>) -> Result<()> {
        let _ = html;
        self.write_text(text)
    }

    fn sequence_number(&self) -> Option<u64> {
        None
    }

    /// Reads an RGBA bitmap from the clipboard strictly for non-destructive QR URL inspection
    /// when the clipboard holds an image instead of text.
    fn read_image_rgba(&self) -> Result<Option<RgbaImageFrame>> {
        Ok(None)
    }
}

/// Native OS clipboard adapter backed by `clipboard-rs` (Win32, Cocoa, Linux X11)
/// with Wayland `ext-data-control-v1` / `zwlr-data-control-manager-v1` support on Linux.
#[derive(Debug, Default)]
pub struct SystemClipboard;

impl SystemClipboard {
    pub fn new() -> Self {
        Self
    }
}

impl ClipboardBackend for SystemClipboard {
    fn read_text(&self) -> Result<Option<String>> {
        let snap = self.read_snapshot()?;
        if snap.skipped_sensitive {
            return Ok(None);
        }
        Ok(snap.text)
    }

    fn write_text(&self, text: &str) -> Result<()> {
        self.write_text_and_html(text, None)
    }

    fn read_snapshot(&self) -> Result<ClipboardSnapshot> {
        #[cfg(target_os = "linux")]
        if wayland::WaylandClipboardClient::is_available()
            && let Ok(Some((text, html, skipped))) =
                wayland::WaylandClipboardClient::read_selection_text_and_html()
        {
            if skipped {
                return Ok(ClipboardSnapshot {
                    skipped_sensitive: true,
                    ..Default::default()
                });
            }
            return Ok(ClipboardSnapshot {
                text: Some(text),
                html,
                sequence: None,
                skipped_sensitive: false,
            });
        }

        // Bounded retry handles transient clipboard lock contention (common on Windows when another app writes).
        for attempt in 0..4 {
            let ctx = ClipboardContext::new()
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;

            if let Ok(formats) = ctx.available_formats()
                && should_skip_clipboard_item(&formats, |fmt| ctx.get_buffer(fmt).ok())
            {
                return Ok(ClipboardSnapshot {
                    skipped_sensitive: true,
                    sequence: self.sequence_number(),
                    ..Default::default()
                });
            }

            let html = if ctx.has(ContentFormat::Html) {
                ctx.get_html().ok()
            } else {
                None
            };

            match ctx.get_text() {
                Ok(text) => {
                    return Ok(ClipboardSnapshot {
                        text: Some(text),
                        html,
                        sequence: self.sequence_number(),
                        skipped_sensitive: false,
                    });
                }
                Err(err) => {
                    if attempt == 3 {
                        let msg = err.to_string();
                        if msg.to_ascii_lowercase().contains("empty")
                            || msg.to_ascii_lowercase().contains("format")
                            || msg.to_ascii_lowercase().contains("not found")
                        {
                            return Ok(ClipboardSnapshot {
                                text: None,
                                html,
                                sequence: self.sequence_number(),
                                skipped_sensitive: false,
                            });
                        }
                        return Err(ShuddhiError::ClipboardUnavailable(msg));
                    }
                    thread::sleep(Duration::from_millis(12));
                }
            }
        }
        Ok(ClipboardSnapshot::default())
    }

    fn write_text_and_html(&self, text: &str, html: Option<&str>) -> Result<()> {
        #[cfg(target_os = "linux")]
        if wayland::WaylandClipboardClient::is_available()
            && wayland::WaylandClipboardClient::write_selection_text_and_html(text, html).is_ok()
        {
            return Ok(());
        }

        for attempt in 0..4 {
            let ctx = ClipboardContext::new()
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
            let res = if let Some(h) = html {
                ctx.set(vec![
                    ClipboardContent::Text(text.to_owned()),
                    ClipboardContent::Html(h.to_owned()),
                ])
            } else {
                ctx.set_text(text.to_owned())
            };
            match res {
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

    fn sequence_number(&self) -> Option<u64> {
        #[cfg(target_os = "windows")]
        {
            #[link(name = "user32")]
            unsafe extern "system" {
                fn GetClipboardSequenceNumber() -> u32;
            }
            // SAFETY: Side-effect-free Win32 O(1) sequence counter read.
            Some(unsafe { GetClipboardSequenceNumber() } as u64)
        }
        #[cfg(not(target_os = "windows"))]
        {
            None
        }
    }

    fn read_image_rgba(&self) -> Result<Option<RgbaImageFrame>> {
        let Ok(ctx) = ClipboardContext::new() else {
            return Ok(None);
        };
        if let Ok(formats) = ctx.available_formats()
            && should_skip_clipboard_item(&formats, |fmt| ctx.get_buffer(fmt).ok())
        {
            return Ok(None);
        }
        if !ctx.has(ContentFormat::Image) {
            return Ok(None);
        }
        let Ok(img) = ctx.get_image() else {
            return Ok(None);
        };
        let (width, height) = img.get_size();
        if width == 0 || height == 0 || width > 2048 || height > 2048 {
            return Ok(None);
        }
        let Ok(rgba_img) = img.to_rgba8() else {
            return Ok(None);
        };
        Ok(Some(RgbaImageFrame {
            width,
            height,
            rgba: rgba_img.into_raw(),
        }))
    }
}
