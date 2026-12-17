#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::intelligence::verifier::canonical_parser::{
    extract_canonical_urls, parse_http_link_canonical,
};
use url::Url;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Ok(base) = Url::parse("https://example.org/post") {
        let _ = parse_http_link_canonical(&raw, &base);
        let _ = extract_canonical_urls(&raw, &base);
    }
});
