use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::core::error::{Result, ShuddhiError};

/// Atomically writes `bytes` to `target` using temp-file flush (`sync_all`), `.bak` preservation,
/// and atomic rename so sudden OS power loss never leaves truncated JSON state.
///
/// Time Complexity:  O(|bytes|)
/// Space Complexity: O(1) auxiliary memory
pub fn write_atomic_with_backup(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let tmp_path = sibling_path(target, "tmp");
    {
        let mut tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| ShuddhiError::StorageIo {
                path: tmp_path.display().to_string(),
                source,
            })?;
        tmp_file
            .write_all(bytes)
            .map_err(|source| ShuddhiError::StorageIo {
                path: tmp_path.display().to_string(),
                source,
            })?;
        tmp_file
            .sync_all()
            .map_err(|source| ShuddhiError::StorageIo {
                path: tmp_path.display().to_string(),
                source,
            })?;
    }

    // Preserve the previous known-good state in a `.bak` sibling before replacing `target`.
    if target.is_file() {
        if let Ok(existing) = fs::read(target) {
            let bak_tmp = sibling_path(target, "bak.tmp");
            let bak_path = sibling_path(target, "bak");
            if let Ok(mut bak_file) = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&bak_tmp)
            {
                if bak_file.write_all(&existing).is_ok() && bak_file.sync_all().is_ok() {
                    drop(bak_file);
                    let _ = fs::rename(&bak_tmp, &bak_path);
                } else {
                    let _ = fs::remove_file(&bak_tmp);
                }
            }
        }
    }

    fs::rename(&tmp_path, target).map_err(|source| ShuddhiError::StorageIo {
        path: target.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if let Ok(dir_handle) = File::open(parent) {
            let _ = dir_handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = File::open(target).and_then(|f| f.sync_all());

    Ok(())
}

/// Reads and parses UTF-8 persistent state from `target`, automatically falling back to its `.bak`
/// sibling if the primary file is missing or fails validation/deserialization.
///
/// Time Complexity:  O(F) where F = file size
/// Space Complexity: O(F)
pub fn read_and_parse_with_backup<T, F>(target: &Path, mut parse: F) -> Result<T>
where
    F: FnMut(&str) -> std::result::Result<T, String>,
{
    let primary_err = match fs::read_to_string(target) {
        Ok(raw) => match parse(&raw) {
            Ok(parsed) => return Ok(parsed),
            Err(reason) => ShuddhiError::StorageCorruption {
                path: target.display().to_string(),
                reason,
            },
        },
        Err(source) => ShuddhiError::StorageIo {
            path: target.display().to_string(),
            source,
        },
    };

    let bak_path = sibling_path(target, "bak");
    if bak_path.is_file() {
        if let Ok(raw_bak) = fs::read_to_string(&bak_path) {
            if let Ok(parsed_bak) = parse(&raw_bak) {
                return Ok(parsed_bak);
            }
        }
    }

    Err(primary_err)
}

/// Returns `true` when either the primary file or its `.bak` recovery file exists on disk.
pub fn exists_primary_or_backup(target: &Path) -> bool {
    target.is_file() || sibling_path(target, "bak").is_file()
}

fn sibling_path(target: &Path, suffix: &str) -> PathBuf {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    target.with_file_name(format!("{name}.{suffix}"))
}
