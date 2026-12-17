#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi_probe::oblivious::decode_bhttp_response;

fuzz_target!(|data: &[u8]| {
    let _ = decode_bhttp_response(data);
});
