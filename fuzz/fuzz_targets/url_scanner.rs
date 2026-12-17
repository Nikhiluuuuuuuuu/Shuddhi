#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::core::text::url_scanner::{
    extract_standalone_url, replace_url_spans, scan_http_urls,
};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = extract_standalone_url(&text);
    let spans = scan_http_urls(&text);
    let replacements: Vec<_> = spans
        .into_iter()
        .map(|span| (span, "https://example.org/clean".to_owned()))
        .collect();
    let _ = replace_url_spans(&text, &replacements);
});
