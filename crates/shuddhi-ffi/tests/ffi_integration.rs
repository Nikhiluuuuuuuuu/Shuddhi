use std::ffi::{CStr, CString};

use shuddhi_ffi::{
    FfiCleaningPreset, clean_text_mobile, clean_url_mobile, shuddhi_clean_text_json,
    shuddhi_clean_url_json, shuddhi_ffi_version, shuddhi_free_c_string,
};

#[test]
fn ffi_presets_protect_signed_urls_and_clean_social_trackers() {
    assert!(!shuddhi_ffi_version().is_empty());

    let signed = "https://artifacts.s3.amazonaws.com/releases/app.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261217%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261217T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=9f81a2b3c4d5e6f7&utm_source=portal";
    let res = clean_url_mobile(signed.to_owned(), FfiCleaningPreset::Strict)
        .expect("signed URL stays valid");
    assert!(!res.changed);
    assert_eq!(res.cleaned_url, signed);

    let amazon_raw = "https://www.amazon.com/Sony-Headphones/dp/B09XS7JWHH/ref=sr_1_2?th=1&tag=aff-20&fbclid=IwAR3x9k";
    let share_ready =
        clean_url_mobile(amazon_raw.to_owned(), FfiCleaningPreset::ShareReady).unwrap();
    assert!(share_ready.changed);
    assert_eq!(
        share_ready.cleaned_url,
        "https://www.amazon.com/dp/B09XS7JWHH?th=1"
    );

    let msg = "Open https://example.org/docs?id=99&utm_campaign=mobile and https://youtu.be/dQw4w9WgXcQ?si=AbCd1234";
    let txt = clean_text_mobile(msg.to_owned(), FfiCleaningPreset::Balanced);
    assert!(txt.changed);
    assert_eq!(txt.urls_found, 2);
    assert_eq!(txt.urls_cleaned, 2);
    assert_eq!(
        txt.cleaned_text,
        "Open https://example.org/docs?id=99 and https://youtu.be/dQw4w9WgXcQ"
    );
}

#[test]
fn c_abi_json_roundtrip_handles_errors_nulls_and_text_cleaning() {
    // Null pointers must return null safely without unwinding or dereferencing.
    // SAFETY: Explicitly testing documented null-pointer guards.
    unsafe {
        assert!(shuddhi_clean_url_json(std::ptr::null(), std::ptr::null()).is_null());
        assert!(shuddhi_clean_text_json(std::ptr::null(), std::ptr::null()).is_null());
        shuddhi_free_c_string(std::ptr::null_mut());
    }

    let bad_url = CString::new("not a url").unwrap();
    // SAFETY: `bad_url` is a valid NUL-terminated string.
    let err_ptr = unsafe { shuddhi_clean_url_json(bad_url.as_ptr(), std::ptr::null()) };
    assert!(!err_ptr.is_null());
    // SAFETY: Reclaiming pointer returned by `shuddhi_clean_url_json`.
    let err_json: serde_json::Value = unsafe {
        let raw = CStr::from_ptr(err_ptr).to_string_lossy().into_owned();
        shuddhi_free_c_string(err_ptr);
        serde_json::from_str(&raw).unwrap()
    };
    assert_eq!(err_json["ok"], false);
    assert!(err_json["error"].as_str().is_some_and(|s| !s.is_empty()));

    let text_in = CString::new("Look at https://example.com/item?id=7&gclid=Cj0KCQiA").unwrap();
    let preset_strict = CString::new("strict").unwrap();
    // SAFETY: Valid NUL-terminated C strings passed to C ABI.
    let txt_ptr = unsafe { shuddhi_clean_text_json(text_in.as_ptr(), preset_strict.as_ptr()) };
    assert!(!txt_ptr.is_null());
    // SAFETY: Reclaiming pointer returned by `shuddhi_clean_text_json`.
    let txt_json: serde_json::Value = unsafe {
        let raw = CStr::from_ptr(txt_ptr).to_string_lossy().into_owned();
        shuddhi_free_c_string(txt_ptr);
        serde_json::from_str(&raw).unwrap()
    };
    assert_eq!(txt_json["ok"], true);
    assert_eq!(
        txt_json["outcome"]["cleaned_text"],
        "Look at https://example.com/item?id=7"
    );
}
