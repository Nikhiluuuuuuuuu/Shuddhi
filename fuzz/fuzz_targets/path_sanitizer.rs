#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::intelligence::path_and_fragment::path_sanitizer::sanitize_path_segments;
use url::Url;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Ok(mut parsed) = Url::parse(&raw) {
        let _ = sanitize_path_segments(&mut parsed);
    }
});
