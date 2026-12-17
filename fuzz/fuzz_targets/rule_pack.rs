#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi_rules::RulePack;

fuzz_target!(|data: &[u8]| {
    let _ = RulePack::from_verified_bytes(data, None);
});
