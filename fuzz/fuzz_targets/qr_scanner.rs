#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::platform::clipboard::qr_scanner::decode_qr_urls_from_rgba;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        let _ = decode_qr_urls_from_rgba(0, 0, data);
        return;
    }
    let width = ((data[0] as u32) | ((data[1] as u32 & 0x03) << 8)).clamp(16, 256);
    let height = ((data[2] as u32) | ((data[3] as u32 & 0x03) << 8)).clamp(16, 256);
    let _ = decode_qr_urls_from_rgba(width, height, &data[4..]);
});
