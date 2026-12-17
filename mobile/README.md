# Shuddhi Mobile Companions (Android & iOS via Mozilla UniFFI)

Both Android and iOS apps share 100% of Shuddhi's `#![forbid(unsafe_code)]` Rust purification core through `crates/shuddhi-ffi` (`uniffi 0.33.0`) and `tools/uniffi-bindgen`.

Both mobile apps run **100% automatically** with zero manual paste/copy inputs: the app UI surfaces only live protection **statistics** styled in each OS's latest native design language alongside a bottom-pinned **Check for Updates** button that verifies SHA-256 digests, caches downloads cleanly without redundant transfers, and triggers direct self-upgrades.

## Android (`mobile/android/`)

Jetpack Compose **Material 3 Expressive** application (`dev.shuddhi.android`, minSdk 26 / targetSdk 35, edge-to-edge + dynamic wallpaper colors) featuring:
- **`MainActivity.kt`:** Material 3 Expressive stats dashboard + bottom self-update CTA + automatic clipboard hygiene on focus + one-time `RoleManager.ROLE_BROWSER` prompt.
- **`LinkBrokerActivity.kt`:** Intercepts clicked HTTP/HTTPS links system-wide, purifies them locally via `shuddhi-ffi` in < 1 ms, updates `ShuddhiStatsStore`, and forwards cleanly to the user's browser.
- **`ShareCleanActivity.kt`, `ProcessTextCleanActivity.kt` & `ShuddhiTileService.kt`:** Automatic Share Sheet, text-selection menu, and Quick Settings clipboard tile cleaners.
- **`ShuddhiUpdateManager.kt`:** Checks GitHub Releases + `SHA256SUMS.txt`, caches verified APKs, and installs upgrades directly via Android `PackageInstaller`.

Build APK + JNI SDK locally (requires Android SDK/NDK + Rust Android targets + Gradle 8.10+):
```bash
./mobile/android/build_apk.sh 0.5.0
```

## iOS (`mobile/ios/`)

SwiftPM (`Package.swift` exporting `ShuddhiKit`) + XcodeGen (`project.yml`) iOS 16–26+ project with App Group (`group.dev.shuddhi.shared`) sharing across all targets:
- **`App/ContentView.swift` & `ShuddhiUpdater.swift`:** iOS 26 **Liquid Glass** (`GlassEffectContainer`, `.glassEffect`, `.buttonStyle(.glassProminent)` with `.ultraThinMaterial` fallback) showing only live stats and a bottom update/upgrade button.
- **`ShareExtension/ShareViewController.swift`:** Automatic Share Sheet cleaner updating shared App Group stats.
- **`SafariExtension/SafariWebExtensionHandler.swift`:** Safari Web Extension bridge with bundled MV3 DNR/JS shield assets.
- **`Shortcuts/CleanUrlIntent.swift`:** Offline Apple Shortcuts `AppIntent` ("Clean Tracking URL").

Build XCFramework (`ShuddhiFFI.xcframework`), `Package.swift`, and unsigned `.ipa` on macOS:
```bash
./mobile/ios/build_ios.sh 0.5.0
```
