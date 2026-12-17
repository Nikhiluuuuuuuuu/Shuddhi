#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi_core::config::{EnterprisePolicy, PortableRuleBundle};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = EnterprisePolicy::from_toml_str(&text);
    let _ = PortableRuleBundle::from_toml_str(&text);
    let _ = PortableRuleBundle::from_json_str(&text);
});
