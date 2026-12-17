use std::collections::VecDeque;
#[cfg(feature = "native-fs")]
use std::path::Path;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(feature = "native-fs")]
use crate::atomic_io::{
    exists_primary_or_backup, read_and_parse_with_backup, write_atomic_with_backup,
};
use crate::error::Result;
#[cfg(feature = "native-fs")]
use crate::error::ShuddhiError;
use crate::time_util::now_epoch_secs;

pub const DEFAULT_UNDO_TTL_SECS: u64 = 900;

/// Single reversible cleaning event allowing instant clipboard restoration and negative feedback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub timestamp_epoch_secs: u64,
    pub original_text: String,
    pub cleaned_text: String,
    pub primary_host: String,
    pub removed_keys: Vec<String>,
}

/// Bounded FIFO/ring history of recent clipboard cleanings with automatic TTL eviction.
///
/// Defaults to RAM-only (`file_path: None`) unless disk persistence is explicitly opted into,
/// preventing clipboard URLs from lingering on disk.
#[derive(Debug)]
pub struct UndoHistory {
    file_path: Option<PathBuf>,
    capacity: usize,
    ttl_secs: u64,
    records: VecDeque<UndoRecord>,
}

impl UndoHistory {
    pub fn in_memory(capacity: usize) -> Self {
        Self::in_memory_with_ttl(capacity, DEFAULT_UNDO_TTL_SECS)
    }

    pub fn in_memory_with_ttl(capacity: usize, ttl_secs: u64) -> Self {
        Self {
            file_path: None,
            capacity: capacity.max(1),
            ttl_secs,
            records: VecDeque::with_capacity(capacity.min(128)),
        }
    }

    #[cfg(feature = "native-fs")]
    pub fn load_or_create(data_dir: &Path, capacity: usize) -> Result<Self> {
        Self::load_or_create_with_ttl(data_dir, capacity, DEFAULT_UNDO_TTL_SECS)
    }

    #[cfg(feature = "native-fs")]
    pub fn load_or_create_with_ttl(
        data_dir: &Path,
        capacity: usize,
        ttl_secs: u64,
    ) -> Result<Self> {
        let file_path = data_dir.join("undo_history.json");
        let mut history = Self {
            file_path: Some(file_path.clone()),
            capacity: capacity.max(1),
            ttl_secs,
            records: VecDeque::new(),
        };
        if !exists_primary_or_backup(&file_path) {
            return Ok(history);
        }
        let loaded: VecDeque<UndoRecord> = read_and_parse_with_backup(&file_path, |raw| {
            serde_json::from_str::<VecDeque<UndoRecord>>(raw).map_err(|err| err.to_string())
        })?;
        for rec in loaded.into_iter().take(history.capacity) {
            history.records.push_back(rec);
        }
        history.purge_expired();
        Ok(history)
    }

    /// Removes records older than `ttl_secs` (when `ttl_secs > 0`).
    ///
    /// Time Complexity:  O(K) amortized over expired entries at the front of the queue
    /// Space Complexity: O(1)
    pub fn purge_expired(&mut self) -> usize {
        self.purge_expired_at(now_epoch_secs())
    }

    pub fn purge_expired_at(&mut self, now_secs: u64) -> usize {
        if self.ttl_secs == 0 {
            return 0;
        }
        let mut purged = 0usize;
        while let Some(front) = self.records.front() {
            if now_secs.saturating_sub(front.timestamp_epoch_secs) >= self.ttl_secs {
                self.records.pop_front();
                purged += 1;
            } else {
                break;
            }
        }
        purged
    }

    /// Pushes a new reversible record in O(1) amortized time after purging expired records.
    ///
    /// Time Complexity:  O(1) amortized
    /// Space Complexity: O(1) amortized (bounded by `capacity`)
    pub fn push(
        &mut self,
        original_text: String,
        cleaned_text: String,
        primary_host: String,
        removed_keys: Vec<String>,
    ) {
        self.push_at(
            original_text,
            cleaned_text,
            primary_host,
            removed_keys,
            now_epoch_secs(),
        );
    }

    pub fn push_at(
        &mut self,
        original_text: String,
        cleaned_text: String,
        primary_host: String,
        removed_keys: Vec<String>,
        timestamp_epoch_secs: u64,
    ) {
        self.purge_expired_at(timestamp_epoch_secs);
        if self.records.len() >= self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(UndoRecord {
            timestamp_epoch_secs,
            original_text,
            cleaned_text,
            primary_host,
            removed_keys,
        });
    }

    /// Finds the most recent non-expired record matching `original_text` within `window_secs`.
    pub fn find_recent_original(
        &self,
        original_text: &str,
        window_secs: u64,
    ) -> Option<&UndoRecord> {
        let now = now_epoch_secs();
        self.records.iter().rev().find(|rec| {
            now.saturating_sub(rec.timestamp_epoch_secs) <= window_secs
                && rec.original_text == original_text
        })
    }

    /// Pops and returns the most recent non-expired undo record in O(1) amortized time.
    pub fn pop_latest(&mut self) -> Option<UndoRecord> {
        self.purge_expired();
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

    pub fn is_persistent(&self) -> bool {
        self.file_path.is_some()
    }

    pub fn save(&self) -> Result<()> {
        #[cfg(not(feature = "native-fs"))]
        {
            Ok(())
        }
        #[cfg(feature = "native-fs")]
        {
            let Some(ref path) = self.file_path else {
                return Ok(());
            };
            let encoded = serde_json::to_string_pretty(&self.records).map_err(|err| {
                ShuddhiError::StorageCorruption {
                    path: path.display().to_string(),
                    reason: err.to_string(),
                }
            })?;
            write_atomic_with_backup(path, encoded.as_bytes())
        }
    }
}
