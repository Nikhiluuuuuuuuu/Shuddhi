use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::error::{Result, ShuddhiError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnedVerdict {
    Tracking,
    Functional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnedSource {
    CanonicalProbe,
    UserUndoOverride,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedEntry {
    pub host: String,
    pub key: String,
    pub verdict: LearnedVerdict,
    pub source: LearnedSource,
    pub confidence: f32,
    pub hits: u32,
    pub updated_epoch_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedCache {
    version: u32,
    entries: Vec<LearnedEntry>,
}

#[derive(Debug, Clone, Copy, Default)]
struct GlobalKeyConsensus {
    confirming_hosts: u32,
    has_functional_override: bool,
}

/// On-device O(1)-lookup self-learning store mapping `(host, param_key)` to verified verdicts
/// alongside a cross-host consensus index for generalizing verified trackers to unseen domains.
///
/// Prevents recurring network probes and instantly adapts to user Undo corrections
/// without manual per-tracker configuration files.
#[derive(Debug)]
pub struct LearningCache {
    file_path: Option<PathBuf>,
    capacity: usize,
    entries: HashMap<String, LearnedEntry>,
    consensus: HashMap<String, GlobalKeyConsensus>,
    last_modified: Option<SystemTime>,
}

impl LearningCache {
    /// Creates an in-memory-only cache (deterministic, zero disk side effects).
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    pub fn in_memory(capacity: usize) -> Self {
        Self {
            file_path: None,
            capacity: capacity.max(1),
            entries: HashMap::new(),
            consensus: HashMap::new(),
            last_modified: None,
        }
    }

    /// Loads or initializes the persistent cache inside `data_dir`.
    ///
    /// Time Complexity:  O(E) where E = persisted entry count
    /// Space Complexity: O(E)
    pub fn load_or_create(data_dir: &Path, capacity: usize) -> Result<Self> {
        let file_path = data_dir.join("learned_verdicts.json");
        let mut cache = Self {
            file_path: Some(file_path.clone()),
            capacity: capacity.max(1),
            entries: HashMap::new(),
            consensus: HashMap::new(),
            last_modified: None,
        };

        if !file_path.is_file() {
            return Ok(cache);
        }

        cache.reload_from_disk()?;
        Ok(cache)
    }

    /// Checks file mtime (<5 us syscall) and reloads entries if another process (e.g. `shuddhi undo`)
    /// modified `learned_verdicts.json`.
    pub fn reload_if_modified(&mut self) -> Result<()> {
        let Some(ref path) = self.file_path else {
            return Ok(());
        };
        if !path.is_file() {
            return Ok(());
        }
        let mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        if mtime.is_some() && mtime != self.last_modified {
            self.reload_from_disk()?;
        }
        Ok(())
    }

    fn reload_from_disk(&mut self) -> Result<()> {
        let Some(ref file_path) = self.file_path else {
            return Ok(());
        };
        let mtime = fs::metadata(file_path).ok().and_then(|m| m.modified().ok());
        let raw = fs::read_to_string(file_path).map_err(|source| ShuddhiError::StorageIo {
            path: file_path.display().to_string(),
            source,
        })?;
        let persisted: PersistedCache =
            serde_json::from_str(&raw).map_err(|err| ShuddhiError::StorageCorruption {
                path: file_path.display().to_string(),
                reason: err.to_string(),
            })?;

        self.entries.clear();
        for entry in persisted.entries.into_iter().take(self.capacity) {
            let composite = make_composite_key(&entry.host, &entry.key);
            self.entries.insert(composite, entry);
        }
        self.rebuild_consensus_index();
        self.last_modified = mtime;
        Ok(())
    }

    /// Looks up a learned verdict for `(host, key)` in O(1) average time.
    ///
    /// Time Complexity:  O(|host| + |key|) hashing, O(1) lookup
    /// Space Complexity: O(|host| + |key|)
    pub fn lookup(&self, host: &str, key: &str) -> Option<&LearnedEntry> {
        let composite = make_composite_key(host, key);
        self.entries.get(&composite)
    }

    /// Returns the number of independent domains confirming `key` as a canonical tracker
    /// when zero domains have marked it functional/undone.
    ///
    /// Time Complexity:  O(|key|) hashing, O(1) lookup
    /// Space Complexity: O(|key|)
    pub fn global_tracking_consensus(&self, key: &str) -> Option<u32> {
        if key.len() < 4 {
            return None;
        }
        let norm_key = key.to_ascii_lowercase();
        let entry = self.consensus.get(&norm_key)?;
        if !entry.has_functional_override && entry.confirming_hosts >= 2 {
            Some(entry.confirming_hosts)
        } else {
            None
        }
    }

    /// Inserts or updates a learned verdict, enforcing capacity bounds via eviction.
    ///
    /// Note: User Undo overrides take strict precedence over prior automated probe entries.
    ///
    /// Time Complexity:  O(1) amortized (O(C) when capacity C triggers victim scan)
    /// Space Complexity: O(1)
    pub fn record(
        &mut self,
        host: &str,
        key: &str,
        verdict: LearnedVerdict,
        source: LearnedSource,
        confidence: f32,
    ) {
        let norm_host = normalize_host(host);
        let norm_key = key.to_ascii_lowercase();
        if norm_host.is_empty() || norm_key.is_empty() {
            return;
        }
        let composite = format!("{norm_host}\0{norm_key}");
        let now = now_epoch_secs();

        if let Some(existing) = self.entries.get_mut(&composite) {
            // Never let automated probing overwrite an explicit user Undo override.
            if existing.source == LearnedSource::UserUndoOverride
                && source != LearnedSource::UserUndoOverride
            {
                return;
            }
            existing.verdict = verdict;
            existing.source = source;
            existing.confidence = confidence;
            existing.hits = existing.hits.saturating_add(1);
            existing.updated_epoch_secs = now;
            self.rebuild_consensus_index();
            return;
        }

        if self.entries.len() >= self.capacity {
            self.evict_one();
        }

        self.entries.insert(
            composite,
            LearnedEntry {
                host: norm_host,
                key: norm_key,
                verdict,
                source,
                confidence,
                hits: 1,
                updated_epoch_secs: now,
            },
        );
        self.rebuild_consensus_index();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn snapshot_entries(&self) -> Vec<LearnedEntry> {
        let mut list: Vec<LearnedEntry> = self.entries.values().cloned().collect();
        list.sort_by(|a, b| {
            b.updated_epoch_secs
                .cmp(&a.updated_epoch_secs)
                .then_with(|| a.host.cmp(&b.host))
        });
        list
    }

    pub fn clear(&mut self) -> Result<()> {
        self.entries.clear();
        self.consensus.clear();
        self.save()
    }

    /// Atomically persists the cache via temp-file write and rename.
    ///
    /// Time Complexity:  O(E log E) sorted deterministic serialization
    /// Space Complexity: O(E)
    pub fn save(&mut self) -> Result<()> {
        let Some(ref path) = self.file_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
                path: parent.display().to_string(),
                source,
            })?;
        }

        let payload = PersistedCache {
            version: 1,
            entries: self.snapshot_entries(),
        };
        let encoded = serde_json::to_string_pretty(&payload).map_err(|err| {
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
        self.last_modified = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        Ok(())
    }

    fn evict_one(&mut self) {
        let victim = self
            .entries
            .iter()
            .filter(|(_, v)| v.source != LearnedSource::UserUndoOverride)
            .min_by_key(|(_, v)| (v.hits, v.updated_epoch_secs))
            .or_else(|| {
                self.entries
                    .iter()
                    .min_by_key(|(_, v)| (v.hits, v.updated_epoch_secs))
            })
            .map(|(k, _)| k.clone());

        if let Some(k) = victim {
            self.entries.remove(&k);
        }
    }

    fn rebuild_consensus_index(&mut self) {
        self.consensus.clear();
        for entry in self.entries.values() {
            let norm_key = entry.key.to_ascii_lowercase();
            let slot = self.consensus.entry(norm_key).or_default();
            match entry.verdict {
                LearnedVerdict::Tracking if entry.source == LearnedSource::CanonicalProbe => {
                    slot.confirming_hosts = slot.confirming_hosts.saturating_add(1);
                }
                LearnedVerdict::Tracking => {}
                LearnedVerdict::Functional => {
                    slot.has_functional_override = true;
                }
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    let lower = host.trim().to_ascii_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_owned()
}

fn make_composite_key(host: &str, key: &str) -> String {
    format!("{}\0{}", normalize_host(host), key.to_ascii_lowercase())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
