# Shuddhi Mobile Companions (iOS & Android via Mozilla UniFFI)

Both iOS and Android apps share 100% of Shuddhi's `#![forbid(unsafe_code)]` Rust purification core through `crates/shuddhi-ffi` (`uniffi` 0.33).

## Generating Native Bindings

```bash
cargo build --release -p shuddhi-ffi --target aarch64-apple-ios
cargo build --release -p shuddhi-ffi --target aarch64-linux-android

# Generate Swift + Kotlin bindings from the compiled cdylib:
uniffi-bindgen generate --library target/release/libshuddhi_ffi.dylib --language swift --out-dir mobile/ios/Generated
uniffi-bindgen generate --library target/release/libshuddhi_ffi.so    --language kotlin --out-dir mobile/android/app/src/main/java
```

## Capabilities
- **iOS (`mobile/ios/`):** Share Sheet extension (`ShareViewController.swift`), Safari Web Extension handler (`SafariWebExtensionHandler.swift`), and Apple Shortcuts AppIntent (`CleanUrlIntent.swift`).
- **Android (`mobile/android/`):** Default HTTP/HTTPS Link Broker (`LinkBrokerActivity.kt`), Android Share Target (`ShareCleanActivity.kt`), and Quick Settings tile (`ShuddhiTileService.kt`).
