#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use shuddhi::cli::native_host::process_native_messaging_stream;
use shuddhi::core::config::{PrivacyMode, RuntimeConfig};
use shuddhi::engine::CleaningEngine;
use shuddhi::storage::LearningCache;

fuzz_target!(|data: &[u8]| {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        ..Default::default()
    };
    let cache = LearningCache::in_memory(16);
    if let Ok(engine) = CleaningEngine::with_rule_pack(cfg, cache, None) {
        let reader = Cursor::new(data);
        let mut writer = Vec::new();
        let _ = process_native_messaging_stream(reader, &mut writer, &engine);
    }
});
