use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::error::{Result, ShuddhiError};

/// Single reversible cleaning event allowing instant clipboard restoration and negative feedback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub timestamp_epoch_secs: u64,
    pub original_text: String,
    pub cleaned_text: String,
    pub primary_host: String,
    pub removed_keys: Vec<String>,
}

/// Bounded FIFO/ring history of recent clipboard cleanings.
#[derive(Debug)]
pub struct UndoHistory {
    file_path: Option<PathBuf>,
    capacity: usize,
    records: VecDeque<UndoRecord>,
}

impl UndoHistory {
    pub fn in_memory(capacity: usize) -> Self {
        Self {
            file_path: None,
            capacity: capacity.max(1),
            records: VecDeque::with_capacity(capacity.min(128)),
        }
    }

    pub fn load_or_create(data_dir: &Path, capacity: usize) -> Result<Self> {
        let file_path = data_dir.join("undo_history.json");
        let mut history = Self {
            file_path: Some(file_path.clone()),
            capacity: capacity.max(1),
            records: VecDeque::new(),
        };
        if !file_path.is_file() {
            return Ok(history);
        }
        let raw = fs::read_to_string(&file_path).map_err(|source| ShuddhiError::StorageIo {
            path: file_path.display().to_string(),
            source,
        })?;
        let loaded: VecDeque<UndoRecord> =
            serde_json::from_str(&raw).map_err(|err| ShuddhiError::StorageCorruption {
                path: file_path.display().to_string(),
                reason: err.to_string(),
            })?;
        for rec in loaded.into_iter().take(history.capacity) {
            history.records.push_back(rec);
        }
        Ok(history)
    }

    /// Pushes a new reversible record in O(1) amortized time.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1) amortized (bounded by `capacity`)
    pub fn push(
        &mut self,
        original_text: String,
        cleaned_text: String,
        primary_host: String,
        removed_keys: Vec<String>,
    ) {
        if self.records.len() >= self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(UndoRecord {
            timestamp_epoch_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            original_text,
            cleaned_text,
            primary_host,
            removed_keys,
        });
    }

    /// Pops and returns the most recent undo record in O(1) time.
    pub fn pop_latest(&mut self) -> Option<UndoRecord> {
        self.records.pop_back()
    }

    pub fn latest(&self) -> Option<&UndoRecord> {
        self.records.back()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn save(&self) -> Result<()> {
        let Some(ref path) = self.file_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
                path: parent.display().to_string(),
                source,
            })?;
        }
        let encoded = serde_json::to_string_pretty(&self.records).map_err(|err| {
            ShuddhiError::StorageCorruption {
                path: path.display().to_string(),
                reason: err.to_string(),
            }
        })?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, encoded).map_err(|source| ShuddhiError::StorageIo {
            path: tmp.display().to_string(),
            source,
        })?;
        fs::rename(&tmp, path).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;
        Ok(())
    }
}
