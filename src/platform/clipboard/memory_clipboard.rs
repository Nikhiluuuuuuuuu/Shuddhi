use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::clipboard::{ClipboardBackend, ClipboardSnapshot};

/// Authentic thread-safe in-memory clipboard state for deterministic integration testing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryClipboard {
    state: Arc<Mutex<InMemoryState>>,
    seq: Arc<AtomicU64>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    text: Option<String>,
    html: Option<String>,
    formats: Vec<String>,
    buffers: Vec<(String, Vec<u8>)>,
}

impl InMemoryClipboard {
    pub fn new(initial: Option<&str>) -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemoryState {
                text: initial.map(str::to_owned),
                html: None,
                formats: Vec::new(),
                buffers: Vec::new(),
            })),
            seq: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn set_html_and_text(&self, text: Option<&str>, html: Option<&str>) {
        if let Ok(mut g) = self.state.lock() {
            g.text = text.map(str::to_owned);
            g.html = html.map(str::to_owned);
            g.formats.clear();
            if text.is_some() {
                g.formats.push("text/plain".to_owned());
            }
            if html.is_some() {
                g.formats.push("text/html".to_owned());
            }
            self.seq.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn set_sensitive_marker(&self, format: &str, bytes: Option<&[u8]>) {
        if let Ok(mut g) = self.state.lock() {
            g.formats.push(format.to_owned());
            if let Some(b) = bytes {
                g.buffers.push((format.to_owned(), b.to_vec()));
            }
            self.seq.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn read_html(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| g.html.clone())
    }
}

impl ClipboardBackend for InMemoryClipboard {
    fn read_text(&self) -> Result<Option<String>> {
        self.state
            .lock()
            .map(|g| g.text.clone())
            .map_err(|_| ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned()))
    }

    fn write_text(&self, text: &str) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| {
            ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned())
        })?;
        guard.text = Some(text.to_owned());
        guard.html = None;
        guard.formats.clear();
        guard.buffers.clear();
        self.seq.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn read_snapshot(&self) -> Result<ClipboardSnapshot> {
        let guard = self.state.lock().map_err(|_| {
            ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned())
        })?;
        let skipped_sensitive =
            crate::platform::clipboard::privacy_guard::should_skip_clipboard_item(
                &guard.formats,
                |fmt| {
                    guard
                        .buffers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(fmt))
                        .map(|(_, v)| v.clone())
                },
            );
        if skipped_sensitive {
            return Ok(ClipboardSnapshot {
                text: None,
                html: None,
                sequence: Some(self.seq.load(Ordering::Acquire)),
                skipped_sensitive: true,
            });
        }
        Ok(ClipboardSnapshot {
            text: guard.text.clone(),
            html: guard.html.clone(),
            sequence: Some(self.seq.load(Ordering::Acquire)),
            skipped_sensitive: false,
        })
    }

    fn write_text_and_html(&self, text: &str, html: Option<&str>) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| {
            ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned())
        })?;
        guard.text = Some(text.to_owned());
        guard.html = html.map(str::to_owned);
        guard.formats.clear();
        guard.buffers.clear();
        self.seq.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn sequence_number(&self) -> Option<u64> {
        Some(self.seq.load(Ordering::Acquire))
    }
}
