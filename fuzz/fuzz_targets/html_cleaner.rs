#![no_main]

use libfuzzer_sys::fuzz_target;
use shuddhi::platform::clipboard::html_cleaner::{
    clean_html_hyperlinks, inspect_html_hyperlink_spoofs,
};

fuzz_target!(|data: &[u8]| {
    let html = String::from_utf8_lossy(data);
    let _ = clean_html_hyperlinks(&html, |raw| Some(raw.trim().to_owned()));
    let _ = inspect_html_hyperlink_spoofs(&html);
});
