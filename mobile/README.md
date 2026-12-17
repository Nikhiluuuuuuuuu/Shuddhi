# Shuddhi Mobile Companions (Android & iOS via Mozilla UniFFI)

Both Android and iOS apps share 100% of Shuddhi's `#![forbid(unsafe_code)]` Rust purification core through `crates/shuddhi-ffi` (`uniffi 0.33.0`) and `tools/uniffi-bindgen`.

## Android (`mobile/android/`)

Complete Gradle Kotlin DSL Android application (`dev.shuddhi.android`, minSdk 26 / targetSdk 35) featuring:
- **`MainActivity.kt`:** Pure-black live URL cleaner, clipboard purifier, preset selector, and 1-tap Default Link Broker setup.
- **`LinkBrokerActivity.kt`:** Intercepts clicked HTTP/HTTPS links system-wide (with Android 11+ `<queries>` resolution & loop prevention) and opens the clean destination in your browser.
- **`ShareCleanActivity.kt` & `ShuddhiTileService.kt`:** Share Sheet cleaner and Quick Settings clipboard tile.

Build APK + JNI SDK locally (requires Android SDK/NDK + Rust Android targets + Gradle 8.10+):
```bash
./mobile/android/build_apk.sh 0.4.1
```

## iOS (`mobile/ios/`)

Complete SwiftPM (`Package.swift` exporting `ShuddhiKit`) + XcodeGen (`project.yml`) iOS 16+ project featuring:
- **`App/ShuddhiApp.swift` & `ContentView.swift`:** Pure-black SwiftUI URL purifier & Shortcuts guide.
- **`ShareExtension/ShareViewController.swift`:** Share Sheet cleaner.
- **`SafariExtension/SafariWebExtensionHandler.swift`:** Native Safari Web Extension bridge.
- **`Shortcuts/CleanUrlIntent.swift`:** Offline Apple Shortcuts `AppIntent` ("Clean Tracking URL").

Build XCFramework (`ShuddhiFFI.xcframework`), `Package.swift`, and unsigned `.ipa` on macOS:
```bash
./mobile/ios/build_ios.sh 0.4.1
```
