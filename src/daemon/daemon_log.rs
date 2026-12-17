use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use url::Url;

/// Lightweight bounded rotating diagnostic log file inside the local data directory.
///
/// Redacts raw URLs and parameter values by default (logging only 64-bit host hashes,
/// parameter key names, and decision scores) unless `debug_unsafe_raw` is opted into.
#[derive(Debug, Clone)]
pub struct DaemonLog {
    path: PathBuf,
    debug_unsafe_raw: bool,
}

impl DaemonLog {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_raw_logging(data_dir, false)
    }

    pub fn with_raw_logging(data_dir: &Path, debug_unsafe_raw: bool) -> Self {
        Self {
            path: data_dir.join("shuddhi.log"),
            debug_unsafe_raw,
        }
    }

    pub fn info(&self, msg: &str) {
        self.write_line("INFO", msg);
    }

    pub fn warn(&self, msg: &str) {
        self.write_line("WARN", msg);
    }

    pub fn log_probe_refinement(
        &self,
        original_cleaned: &str,
        improved_url: &str,
        extra_keys: &[String],
    ) {
        if self.debug_unsafe_raw {
            self.info(&format!(
                "Canonical verification refined URL -> {improved_url}"
            ));
        } else {
            let host_hash = Url::parse(improved_url)
                .ok()
                .and_then(|u| u.host_str().map(hash_host_for_log))
                .unwrap_or(0);
            let _ = original_cleaned;
            self.info(&format!(
                "Canonical verification refined link (host_hash={host_hash:016x}, stripped_keys=[{}])",
                extra_keys.join(",")
            ));
        }
    }

    fn write_line(&self, level: &str, msg: &str) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len() > 512 * 1024
        {
            let backup = self.path.with_extension("log.prev");
            let _ = fs::rename(&self.path, backup);
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(file, "[{ts}] [{level}] {msg}");
        }
    }
}

fn hash_host_for_log(host: &str) -> u64 {
    fnv1a_bytes(host.trim().to_ascii_lowercase().as_bytes())
}

pub(crate) fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
