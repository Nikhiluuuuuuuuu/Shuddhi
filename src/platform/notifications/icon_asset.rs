use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Embedded PNG brand icon used for OS desktop notifications and runtime icon resolution.
pub const BRAND_ICON_PNG: &[u8] = include_bytes!("../../../assets/icons/shuddhi.png");

static CACHED_ICON_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Ensures the embedded `shuddhi.png` icon exists on disk in the user's local data directory
/// and returns its canonical path for native notification systems (Windows AUMID `IconUri`, Linux).
///
/// Time Complexity:  O(1) amortized via `OnceLock` (`O(B)` first-run write where `B` = 32 KB PNG).
/// Space Complexity: O(1) cached path buffer.
pub fn ensure_brand_icon_file() -> Option<PathBuf> {
    CACHED_ICON_PATH
        .get_or_init(|| {
            let base = dirs::data_local_dir().unwrap_or_else(std::env::temp_dir);
            let icon_path = base.join("shuddhi").join("icons").join("shuddhi.png");
            if let Some(parent) = icon_path.parent() {
                fs::create_dir_all(parent).ok()?;
            }
            let needs_write = fs::metadata(&icon_path)
                .map(|meta| meta.len() != BRAND_ICON_PNG.len() as u64)
                .unwrap_or(true);
            if needs_write {
                fs::write(&icon_path, BRAND_ICON_PNG).ok()?;
            }
            Some(icon_path)
        })
        .clone()
}
