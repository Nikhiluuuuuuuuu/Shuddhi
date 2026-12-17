#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::intelligence::unwrapper::redirect_decoder::try_unwrap_redirect;
use shuddhi::intelligence::unwrapper::unwrap_url;
use url::Url;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Ok(parsed) = Url::parse(&raw) {
        let _ = try_unwrap_redirect(&parsed);
        let _ = unwrap_url(parsed, 10);
    }
});
