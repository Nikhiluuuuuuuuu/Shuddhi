#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi_core::text::hygiene::{
    inspect_host_homograph, social_identity_leak_explanation, strip_invisible_unicode_watermarks,
};

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let (clean, _) = strip_invisible_unicode_watermarks(&raw);
    let _ = inspect_host_homograph(&clean);
    if let Some((host, key)) = clean.split_once('?') {
        let _ = social_identity_leak_explanation(host, key);
    }
});
