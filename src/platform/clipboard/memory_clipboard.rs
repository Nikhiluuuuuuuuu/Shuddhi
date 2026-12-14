use std::sync::{Arc, Mutex};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::clipboard::ClipboardBackend;

/// Authentic thread-safe in-memory clipboard state for deterministic integration testing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryClipboard {
    content: Arc<Mutex<Option<String>>>,
}

impl InMemoryClipboard {
    pub fn new(initial: Option<&str>) -> Self {
        Self {
            content: Arc::new(Mutex::new(initial.map(str::to_owned))),
        }
    }
}

impl ClipboardBackend for InMemoryClipboard {
    fn read_text(&self) -> Result<Option<String>> {
        self.content
            .lock()
            .map(|g| g.clone())
            .map_err(|_| ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned()))
    }

    fn write_text(&self, text: &str) -> Result<()> {
        let mut guard = self.content.lock().map_err(|_| {
            ShuddhiError::ClipboardUnavailable("clipboard mutex poisoned".to_owned())
        })?;
        *guard = Some(text.to_owned());
        Ok(())
    }
}
