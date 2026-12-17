#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

use shuddhi_core::config::{CleaningPreset, PrivacyMode, RuntimeConfig};
use shuddhi_core::model::{CleaningOutcome, TextCleaningOutcome};
use shuddhi_core::pipeline::{clean_text_with_cache, clean_url_with_cache};
use shuddhi_core::storage::LearningCache;

/// Cleans a single URL using pure `shuddhi-core` logic in WebAssembly (zero network calls).
pub fn clean_url_native(
    raw_url: &str,
    preset_name: Option<&str>,
) -> Result<CleaningOutcome, String> {
    let mut config = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    if let Some(p) = preset_name {
        match p.trim().to_ascii_lowercase().as_str() {
            "conservative" => config.apply_preset(CleaningPreset::Conservative),
            "balanced" => config.apply_preset(CleaningPreset::Balanced),
            "strict" => config.apply_preset(CleaningPreset::Strict),
            "share_ready" | "share-ready" => config.apply_preset(CleaningPreset::ShareReady),
            _ => {}
        }
    }
    let cache = LearningCache::in_memory(1);
    clean_url_with_cache(&config, &cache, raw_url).map_err(|e| e.to_string())
}

/// Scans and cleans embedded HTTP/HTTPS URLs inside arbitrary text in WebAssembly.
pub fn clean_text_native(text: &str, preset_name: Option<&str>) -> TextCleaningOutcome {
    let mut config = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    if let Some(p) = preset_name {
        match p.trim().to_ascii_lowercase().as_str() {
            "conservative" => config.apply_preset(CleaningPreset::Conservative),
            "balanced" => config.apply_preset(CleaningPreset::Balanced),
            "strict" => config.apply_preset(CleaningPreset::Strict),
            "share_ready" | "share-ready" => config.apply_preset(CleaningPreset::ShareReady),
            _ => {}
        }
    }
    let cache = LearningCache::in_memory(1);
    clean_text_with_cache(&config, &cache, text)
}

#[wasm_bindgen]
pub fn shuddhi_wasm_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Fast zero-serialization convenience function returning either the cleaned URL string
/// or the original string unchanged when invalid/protected.
#[wasm_bindgen]
pub fn clean_url_string(raw_url: &str, preset: Option<String>) -> String {
    clean_url_native(raw_url, preset.as_deref())
        .map(|o| o.cleaned_url)
        .unwrap_or_else(|_| raw_url.to_owned())
}

/// Cleans a single URL and returns a JS object `{ cleaned_url, original_url, changed, removed_params, kept_params, security_warnings, ... }`.
#[wasm_bindgen]
pub fn clean_url(raw_url: &str, preset: Option<String>) -> Result<JsValue, JsValue> {
    let outcome =
        clean_url_native(raw_url, preset.as_deref()).map_err(|e| JsValue::from_str(&e))?;
    serde_wasm_bindgen::to_value(&outcome).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Scans arbitrary text and returns a JS object matching `TextCleaningOutcome`.
#[wasm_bindgen]
pub fn clean_text(text: &str, preset: Option<String>) -> Result<JsValue, JsValue> {
    let outcome = clean_text_native(text, preset.as_deref());
    serde_wasm_bindgen::to_value(&outcome).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Returns active decision-band thresholds `(uncertain_lower, strip_threshold)`.
#[wasm_bindgen]
pub fn active_thresholds() -> Vec<f32> {
    let cfg = RuntimeConfig::default();
    vec![cfg.uncertain_lower, cfg.strip_threshold]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_core_entry_points_clean_urls_and_preserve_signed_links() {
        let cleaned = clean_url_native(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=90s&si=ShareTok123&fbclid=IwAR2abc",
            None,
        )
        .unwrap();
        assert!(cleaned.changed);
        assert_eq!(
            cleaned.cleaned_url,
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=90s"
        );

        let share = clean_url_native(
            "https://www.amazon.com/Product-Title/dp/B09XS7JWHH?tag=site-20&th=1",
            Some("share_ready"),
        )
        .unwrap();
        assert_eq!(
            share.cleaned_url,
            "https://www.amazon.com/dp/B09XS7JWHH?th=1"
        );

        let text_out = clean_text_native(
            "Check https://example.org/post?utm_source=web&id=42 please.",
            None,
        );
        assert!(text_out.changed);
        assert_eq!(
            text_out.cleaned_text,
            "Check https://example.org/post?id=42 please."
        );
    }
}
