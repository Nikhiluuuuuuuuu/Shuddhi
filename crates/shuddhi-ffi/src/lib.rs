uniffi::setup_scaffolding!();

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use shuddhi_core::config::{CleaningPreset, PrivacyMode, RuntimeConfig};
use shuddhi_core::model::PrivacyImpact;
use shuddhi_core::pipeline::{clean_text_with_cache, clean_url_with_cache};
use shuddhi_core::storage::LearningCache;

/// Error surface exported across Swift, Kotlin, and Python UniFFI boundaries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum ShuddhiFfiError {
    #[error("Invalid URL: {message}")]
    InvalidUrl { message: String },
}

/// Cleaning aggressiveness preset exposed across mobile & desktop FFI clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCleaningPreset {
    Conservative,
    Balanced,
    Strict,
    ShareReady,
}

impl From<FfiCleaningPreset> for CleaningPreset {
    fn from(value: FfiCleaningPreset) -> Self {
        match value {
            FfiCleaningPreset::Conservative => CleaningPreset::Conservative,
            FfiCleaningPreset::Balanced => CleaningPreset::Balanced,
            FfiCleaningPreset::Strict => CleaningPreset::Strict,
            FfiCleaningPreset::ShareReady => CleaningPreset::ShareReady,
        }
    }
}

/// Stripped parameter record exported over UniFFI.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRemovedParam {
    pub key: String,
    pub reason: String,
    pub is_identity_leak: bool,
}

/// Mobile-friendly URL purification result record exported cleanly to Swift & Kotlin.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCleaningResult {
    pub original_url: String,
    pub cleaned_url: String,
    pub changed: bool,
    pub removed_params: Vec<FfiRemovedParam>,
    pub unwrapped_hops: Vec<String>,
    pub security_warnings: Vec<String>,
    pub elapsed_micros: u64,
}

/// Mobile-friendly text purification result record for Share Sheet / clipboard text cleaning.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTextCleaningResult {
    pub original_text: String,
    pub cleaned_text: String,
    pub changed: bool,
    pub urls_found: u64,
    pub urls_cleaned: u64,
    pub total_params_removed: u64,
    pub security_warnings: Vec<String>,
}

fn build_offline_config(preset: FfiCleaningPreset) -> RuntimeConfig {
    let mut cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    cfg.apply_preset(preset.into());
    cfg
}

/// Returns the active Shuddhi FFI engine version string.
#[uniffi::export]
pub fn shuddhi_ffi_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Purifies a single URL offline in microseconds via pure `shuddhi-core`.
#[uniffi::export]
pub fn clean_url_mobile(
    raw_url: String,
    preset: FfiCleaningPreset,
) -> std::result::Result<FfiCleaningResult, ShuddhiFfiError> {
    let cfg = build_offline_config(preset);
    let cache = LearningCache::in_memory(1);
    let out = clean_url_with_cache(&cfg, &cache, &raw_url).map_err(|err| {
        ShuddhiFfiError::InvalidUrl {
            message: err.to_string(),
        }
    })?;

    Ok(FfiCleaningResult {
        original_url: out.original_url,
        cleaned_url: out.cleaned_url,
        changed: out.changed,
        removed_params: out
            .removed_params
            .into_iter()
            .map(|p| FfiRemovedParam {
                key: p.key,
                reason: p.reason,
                is_identity_leak: p.privacy_impact == PrivacyImpact::IdentityLeak,
            })
            .collect(),
        unwrapped_hops: out.unwrapped_hops,
        security_warnings: out
            .security_warnings
            .into_iter()
            .map(|w| w.summary)
            .collect(),
        elapsed_micros: out.elapsed_micros,
    })
}

/// Scans arbitrary text (Share Sheet snippets, messages) and cleans embedded URLs cleanly.
#[uniffi::export]
pub fn clean_text_mobile(raw_text: String, preset: FfiCleaningPreset) -> FfiTextCleaningResult {
    let cfg = build_offline_config(preset);
    let cache = LearningCache::in_memory(1);
    let out = clean_text_with_cache(&cfg, &cache, &raw_text);
    FfiTextCleaningResult {
        original_text: out.original_text,
        cleaned_text: out.cleaned_text,
        changed: out.changed,
        urls_found: out.urls_found as u64,
        urls_cleaned: out.urls_cleaned as u64,
        total_params_removed: out.total_params_removed as u64,
        security_warnings: out
            .security_warnings
            .into_iter()
            .map(|w| w.summary)
            .collect(),
    }
}

/// C-ABI JSON bridge returning a NUL-terminated JSON `CleaningOutcome` payload (caller frees with
/// `shuddhi_free_c_string`). Used by the lightweight Python SDK (`packages/python/shuddhi`).
///
/// # Safety
/// `raw_url` and optional `preset_cstr` must be valid NUL-terminated UTF-8 pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shuddhi_clean_url_json(
    raw_url: *const c_char,
    preset_cstr: *const c_char,
) -> *mut c_char {
    if raw_url.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: Caller guarantees valid NUL-terminated UTF-8 pointers.
    let url_str = unsafe { CStr::from_ptr(raw_url) }.to_string_lossy();
    let preset = if preset_cstr.is_null() {
        FfiCleaningPreset::Balanced
    } else {
        // SAFETY: Checked non-null pointer above.
        match unsafe { CStr::from_ptr(preset_cstr) }
            .to_string_lossy()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "conservative" => FfiCleaningPreset::Conservative,
            "strict" => FfiCleaningPreset::Strict,
            "share_ready" | "share-ready" => FfiCleaningPreset::ShareReady,
            _ => FfiCleaningPreset::Balanced,
        }
    };
    let cfg = build_offline_config(preset);
    let cache = LearningCache::in_memory(1);
    let payload = match clean_url_with_cache(&cfg, &cache, &url_str) {
        Ok(outcome) => serde_json::json!({
            "ok": true,
            "outcome": outcome
        }),
        Err(err) => serde_json::json!({
            "ok": false,
            "error": err.to_string()
        }),
    };
    let serialized = payload.to_string();
    CString::new(serialized)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// C-ABI JSON bridge cleaning embedded URLs inside arbitrary text (caller frees with
/// `shuddhi_free_c_string`).
///
/// # Safety
/// `raw_text` and optional `preset_cstr` must be valid NUL-terminated UTF-8 pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shuddhi_clean_text_json(
    raw_text: *const c_char,
    preset_cstr: *const c_char,
) -> *mut c_char {
    if raw_text.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: Caller guarantees valid NUL-terminated UTF-8 pointers.
    let text_str = unsafe { CStr::from_ptr(raw_text) }.to_string_lossy();
    let preset = if preset_cstr.is_null() {
        FfiCleaningPreset::Balanced
    } else {
        // SAFETY: Checked non-null pointer above.
        match unsafe { CStr::from_ptr(preset_cstr) }
            .to_string_lossy()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "conservative" => FfiCleaningPreset::Conservative,
            "strict" => FfiCleaningPreset::Strict,
            "share_ready" | "share-ready" => FfiCleaningPreset::ShareReady,
            _ => FfiCleaningPreset::Balanced,
        }
    };
    let cfg = build_offline_config(preset);
    let cache = LearningCache::in_memory(1);
    let outcome = clean_text_with_cache(&cfg, &cache, &text_str);
    let serialized = serde_json::json!({
        "ok": true,
        "outcome": outcome
    })
    .to_string();
    CString::new(serialized)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Frees a C string previously returned by `shuddhi_clean_url_json` or `shuddhi_clean_text_json`.
///
/// # Safety
/// Pointer must originate exclusively from a prior call to `shuddhi_clean_*_json` and never be double-freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shuddhi_free_c_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: Reclaims the `CString` allocated via `CString::into_raw`.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_ffi_cleans_social_links_and_preserves_signed_urls() {
        let cleaned = clean_url_mobile(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&si=SecretShareTok&utm_source=ios_share"
                .to_owned(),
            FfiCleaningPreset::Balanced,
        )
        .unwrap();
        assert!(cleaned.changed);
        assert_eq!(
            cleaned.cleaned_url,
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s"
        );
        assert!(
            cleaned
                .removed_params
                .iter()
                .any(|p| p.key == "si" && p.is_identity_leak)
        );

        let c_in = CString::new("https://example.org/p?id=42&utm_source=py").unwrap();
        let c_preset = CString::new("balanced").unwrap();
        // SAFETY: Valid C strings created immediately above.
        let c_out = unsafe { shuddhi_clean_url_json(c_in.as_ptr(), c_preset.as_ptr()) };
        assert!(!c_out.is_null());
        // SAFETY: Valid pointer returned by `shuddhi_clean_url_json`.
        let parsed: serde_json::Value = unsafe {
            let s = CStr::from_ptr(c_out).to_string_lossy().into_owned();
            shuddhi_free_c_string(c_out);
            serde_json::from_str(&s).unwrap()
        };
        assert_eq!(parsed["ok"], true);
        assert_eq!(
            parsed["outcome"]["cleaned_url"],
            "https://example.org/p?id=42"
        );
    }
}
