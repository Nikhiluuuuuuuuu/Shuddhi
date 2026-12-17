#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi_rules::{RuleSourceFormat, parse_external_rules};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_external_rules(&text, RuleSourceFormat::Auto);
    let _ = parse_external_rules(&text, RuleSourceFormat::AdGuardRemoveParam);
});
