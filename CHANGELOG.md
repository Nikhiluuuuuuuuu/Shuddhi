# Changelog

All notable changes to **Shuddhi** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-18

### Added
- **OS-Native Light/Dark UI Across Every Platform:**
  - Desktop tray & stats popup (`src/platform/tray/`): decomposed into `theme`, `diff_chips`, `view_model`, `renderer`, `os_window`, and `stats_popup`, rendering Light/Dark & accent-adaptive **Windows 11 Fluent 2** (DWM rounded corners + `SegUIVar`), **macOS Liquid Glass**, **Linux GNOME Libadwaita**, and **KDE Plasma 6 Breeze** with compact diff-chip badges (`-N params`, `-N hop`, `-bytes`).
  - **iOS (`mobile/ios/`):** Minimal **iOS 26 Liquid Glass** UI (`GlassEffectContainer`, `.glassEffect`, `.buttonStyle(.glassProminent)` with `.ultraThinMaterial` fallback) displaying solely live App Group (`group.dev.shuddhi.shared`) protection statistics, automatic activation clipboard cleaning, and a bottom-pinned `Check for Updates` CTA.
  - **Android (`mobile/android/`):** **Material 3 Expressive** Jetpack Compose UI with dynamic wallpaper colors, Adaptive/monochrome themed icons, ProGuard UniFFI/JNA keep rules, Robolectric activity flow tests, automatic focus/broker/Share/`PROCESS_TEXT` cleaning, and a bottom-pinned self-update CTA.
  - **Browser Extension (`packaging/browser-extension/`):** OS/Light-Dark adaptive (`data-os="win|mac|linux|android"`) stats popup without manual copy/paste controls, `16`/`32`/`48`/`128` px PNG icons, automatic copy/address-bar/click/redirect/beacon scrubbing, and separate store-compliant Chrome MV3 vs Firefox MV3 target packaging (`build_targets.mjs`) verified with E2E SPA/Gmail/Google Docs/GitHub tests (`tests/extension_verify.mjs`, `tests/extension_e2e.mjs`).
- **Cached SHA-256 Self-Updater (`src/updater/`, Mobile, Extension, CLI, Native Host):** Added `shuddhi update [--check] [--json]`, tray/popup update CTAs, `ShuddhiUpdater.swift`, and `ShuddhiUpdateManager.kt` (`PackageInstaller`) checking GitHub Releases, verifying `SHA256SUMS.txt`, caching verified downloads so repeat checks never re-download identical releases, and upgrading in-place.
- **Hardening, 12/12 Fuzz Targets, SDK Packaging & Empirical Benchmarks (`docs/BENCHMARKS.md`):** Added 3 missing fuzz targets (`qr_scanner`, `bhttp_oblivious`, `policy_sync`), new integration suites (`policy_sync_and_ffi_tests`, `qr_oblivious_and_redirect_tests`, `ffi_integration`), low-contrast/skewed/scaled `rqrr` QR resilience + tests, explicit BHTTP HTTPS privacy relay threat-model enforcement in `oblivious.rs`, self-contained platform Python wheel bundling (`packages/python/build_wheel.py`), conditional ESM/CJS `@shuddhi/wasm` runtime matrix, closed-loop `.github/workflows/nightly-rules.yml` PR automation, and 10,773-URL head-to-head benchmark documentation in `docs/BENCHMARKS.md`.

## [0.4.1] - 2026-12-17

### Added
- **Complete Android Gradle Project & Signed Release APK (`mobile/android/`):** Added full `settings.gradle.kts`, `build.gradle.kts`, `app/build.gradle.kts` (`minSdk 26`, `targetSdk 35`, `jna 5.15.0@aar`), launcher icon assets, `<queries>` package-visibility entries for Android 11+ `LinkBrokerActivity` resolution, a pure-black `MainActivity.kt` live URL purifier/broker activator, and `./mobile/android/build_apk.sh` generating `Shuddhi-0.4.1-android-universal.apk` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) plus `Shuddhi-0.4.1-android-ffi-sdk.zip`.
- **Complete iOS SwiftPM / Xcode Project & XCFramework (`mobile/ios/`):** Added `Package.swift` (`ShuddhiKit`), `project.yml` (`XcodeGen`), pure-black SwiftUI `ShuddhiApp.swift` + `ContentView.swift`, valid `Info.plist` files for the host app, Share Sheet extension, and Safari Web Extension, and `./mobile/ios/build_ios.sh` building `ShuddhiFFI.xcframework`, `Shuddhi-0.4.1-ios-unsigned.ipa`, and `Shuddhi-0.4.1-ios-xcframework-swift.zip`.
- **Pinned `tools/uniffi-bindgen` Tool & Complete Ecosystem Release Packaging:** Added standalone `tools/uniffi-bindgen` pinned to `uniffi =0.33.0`, added `packages/python/README.md` + `packages/npm/.npmignore` + `packaging/launchers/README.md` + extension `icons/icon128.png`, and expanded `.github/workflows/release.yml` to publish Android `.apk`/FFI SDK, iOS `.ipa`/`.xcframework`, ready-to-load Browser Extension `.zip` (with compiled WASM), `@shuddhi/wasm` `.tgz`, Python `.whl` + `.tar.gz`, cross-OS native `shuddhi_ffi` shared libs, and `Shuddhi-0.4.1-launchers.zip`.

## [0.4.0] - 2026-12-17

### Added
- **Universal Mobile, Python & npm SDKs (`crates/shuddhi-ffi`, `packages/`):** Added the 7th workspace crate `shuddhi-ffi` exposing Mozilla UniFFI (`0.33`) Swift/Kotlin bindings and C-ABI JSON entrypoints (`shuddhi_clean_url_json`, `shuddhi_clean_text_json`), alongside iOS Share Sheet / Safari Extension / Shortcuts companions (`mobile/ios/`), Android Link Broker / Share Target / Quick Settings tile (`mobile/android/`), the `shuddhi` Python SDK (`packages/python/`), and `@shuddhi/wasm` npm package (`packages/npm/`).
- **Zero-IP-Leak Oblivious Probing (`crates/shuddhi-probe/src/oblivious.rs`):** Added SOCKS5h/Tor/HTTP proxy support (`--proxy` with remote DNS deferral) and RFC 9292 BHTTP / RFC 9458 Oblivious HTTP relay (`--ohttp-relay`) so resolving cloaked shortlinks never leaks the user's IP to trackers.
- **Adversarial CNAME/ESP Unwrapping & Non-Destructive Clipboard QR Scanner:** Decodes offline JWT, Base64JSON (`eyJ`), Hex (`68747470`), ESP click gateways (`sendgrid.net`, `hubspotlinks.com`, `list-manage.com`, `substack.com/redirect`), and first-party CNAME trackers (`trk.*`, `links.*`, `email.*`); scans RGBA clipboard images up to `2048×2048` via `rqrr` (`src/platform/clipboard/qr_scanner.rs`) without overwriting images.
- **Cross-OS Smart Browser Router & Launchers:** Upgraded `link_broker` for Work / Personal / Ephemeral browser profile routing with automatic ephemeral isolation for suspicious homograph/shortlink warnings, added `shuddhi playground`, and shipped plugins for Raycast, Alfred, PowerToys Run, Rofi/Vicinae, and Git `prepare-commit-msg` hooks (`packaging/launchers/`).
- **Enterprise MDM Policy Layer & Portable Rule Sync:** Added read-only admin policy enforcement (`EnterprisePolicy` TOML + Windows `HKLM`/`HKCU` `Software\Policies\Shuddhi` Registry GPOs) and TOML/JSON rule-override export/import (`shuddhi sync`, `shuddhi policy`).
- **10,759-URL Benchmark, `proptest` Invariants, Playwright Oracle & 9/9 Fuzz Coverage:** Scaled `shuddhi-bench` to `10,759` stratified real-world URLs (**100.00% precision**, **100.00% recall**, **$F_{0.25} = 1.0000$**, **0.00% breakage**), added `proptest` mathematical invariants (idempotency, RFC 3986 validity, OAuth/SigV4 immutability, 100 KB linear bounds), added a headless Playwright + local-matrix DOM differential oracle (`.github/workflows/weekly-playwright-oracle.yml`), and added the 5 remaining `cargo-fuzz` targets (`html_cleaner`, `hygiene`, `rules_parser`, `rule_pack`, `native_host`).
- **Upgraded MV3 Extension Shield & Launch Packaging:** Expanded built-in `declarativeNetRequest` rules (`rules_dnr.json`), added `content_script.js` (`<a ping>` stripping, click-hijack `href` locking, `sendBeacon` scrub, hover badge) and pure-black `popup.{html,css,js}`, plus AUR `PKGBUILD`, `build_appimage.sh`, and macOS hardened-runtime `entitlements.plist`.

### Fixed & Changed
- **Windows Tray Taskbar-Tab Fix & Clippy Compliance:** Attached `StatsPopup` to a hidden Win32 `STATIC` tool-window owner (`with_skip_taskbar(true)` + `WS_EX_TOOLWINDOW & !WS_EX_APPWINDOW`) so clicking the tray icon opens cleanly as a floating stats box rather than a Windows taskbar tab, and fixed `clippy::items-after-test-module`.
- **macOS `@2x` Monochrome Template Icons & Notification Polish:** Added `36×36` (`18pt @2x`) pure-black anti-aliased Retina menu bar template icons, `NSUserNotificationAlertStyle = banner` in `Info.plist`, Undo shortcut subtitles in macOS notifications, and hardened-runtime signing in `build_pkg.sh`.

## [0.3.1] - 2026-12-17

### Changed
- **Compact Pure-Black Stats Tray Popup (`stats_popup.rs`):** Replaced the oversized multi-panel X-Ray/onboarding/history popover with a minimal `244×136` pure-black (`#000000`) stats box displaying solely live session stats (`Cleaned`, `Trackers`, `Hops`, `Saved`) and status indicator, dismissed automatically on focus loss, `Esc`, or tray click.
- **Crisp Native TrueType UI Typography (`fontdue`):** Replaced pixel-bitmap text rasterization with anti-aliased native OS UI fonts (`Segoe UI` on Windows, `SF Pro` / `Helvetica Neue` on macOS, `fontconfig` system sans-serif on Linux) rendered at full physical DPI scale with kerning.
- **Hot-Path Cleanup & Source Reorganization:** Removed tray history ring-buffer allocations, demo URL copy hooks, and per-param chip building from the clipboard hot path (`TraySharedState::record_clean_stats` now uses strictly lock-free atomics), lazily allocates the popup window only on user click, eliminated the orphan `src/intelligence/` shim directory in favor of `src/engine.rs`, and split large modules cleanly into `src/cli/handlers/` and `src/platform/link_broker/`.

## [0.3.0] - 2026-12-17

### Added
- **6-Crate Cargo Workspace & Reusable Pure-Rust Core:** Modularized Shuddhi into `shuddhi-core` (`#![forbid(unsafe_code)]`, `wasm32`-compatible), `shuddhi-rules`, `shuddhi-probe`, `shuddhi-wasm`, `shuddhi-bench`, and the thin desktop `shuddhi` binary (`src/daemon/` split into `runtime`, `clipboard_processor`, `probe_worker`, `daemon_log`, `single_instance`; `cleaning_pipeline` split into `engine`, `context_builder`, `param_evaluator`, `query_parser`, `share_canonicalizer`).
- **Deep Link Hygiene & Social-Graph Protection:** Strips zero-width watermarking characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`, `U+00AD`), warns on mixed-script & confusable Punycode IDN homographs, detects HTML clipboard visible-domain vs. `href` phishing mismatches, and classifies identity-leaking social share parameters (`PrivacyImpact::IdentityLeak`, e.g., YouTube/Spotify `si=`, Instagram `igsh=`, Reddit `share_id=`, Facebook `mibextid=`, X `s=`/`t=`, TikTok `_r=`).
- **Zero-Latency MV3 Browser Extension (`DNR` + `shuddhi-wasm`):** Added Chrome Manifest V3 `declarativeNetRequest` exporter (`shuddhi pack export-dnr` + bundled `rules_dnr.json`), `crates/shuddhi-wasm` compiled cleanly to `wasm32-unknown-unknown`, and bidirectional `dev.shuddhi.native` Native Messaging support for `record_override` and unified stats.
- **OS Default-Link Broker Mode:** Added `shuddhi open` and `shuddhi link-broker enable|disable|status|route` to register Shuddhi as an `http`/`https` click handler on Windows, macOS (`CFBundleURLTypes`), and Linux (`.desktop`), intercepting clicked links before browser launch, unwrapping/cleaning, and routing by domain/profile with recursion-loop protection.
- **Native X-Ray & 30-Second Onboarding Popover + `@2x` HiDPI Tray Icons:** Added borderless HiDPI-aware tray popover window (`src/platform/tray/popover.rs` over `softbuffer`) showing the last 5 cleaned links with color-coded diff chips, one-click **"Undo & Always Keep `?param` on `domain`"** chip overrides, app-aware auto-pause banners, `64x64` `@2x` Windows/Linux tray icons alongside macOS template masks, and a live interactive 30-second first-run demo.
- **URLBench Benchmark Suite & Nightly Rule-Pack CI:** Added `crates/shuddhi-bench` (`2,065` stratified real-world URLs achieving **100.00% precision**, **100.00% recall**, **$F_{0.25} = 1.0000$**, **0.00% breakage**, **34.0 µs p50 / 89.0 µs p99**) plus `.github/workflows/nightly-rules.yml`.

### Changed & Security
- **Audited Cryptography, Full Mozilla PSL & Standard Wayland Protocol:** Replaced custom Ed25519 verification with audited `ed25519-dalek` (`verify_strict` + weak-key rejection), replaced the truncated PSL suffix list with full `psl2` (`0.1.67`), and replaced raw Wayland wire socket code with `wl-clipboard-rs` + `wayland-client`.
- **Zero-Breakage Guardrail & Prior Refinements:** Widened Imgix signed URL (`s=`) hex detection (`16..=64` hex chars), added dedicated `figma.com` canvas/node prior protection (`node-id`, `t`, `page-id`, `viewport`, etc.), and protected branch/version `ref` selectors (`main`, `master`, `develop`, `trunk`, `HEAD`, `vX.Y.Z`) outside tracker contexts.

## [0.2.0] - 2026-12-17

### Added
- **Ed25519 Signed Binary Rule Packs & Offline Calibration:** Pure-Rust RFC 8032 Ed25519 signature verification (`SHUDDHI1` format), ClearURLs / Brave `clean-urls.json` / AdGuard `$removeparam` rule compiler (`shuddhi pack keygen|compile|verify|install`), $F_{0.25}$ asymmetric false-positive-weighted calibration (`shuddhi calibrate`), and four calibrated cleaning presets (`Conservative`, `Balanced`, `Strict`, `ShareReady` with Amazon `/dp/ASIN` canonical paths).
- **Mozilla Public Suffix List (`eTLD+1`) Normalization & Re-Copy Feedback Loop:** Domain priors and self-learning cache normalize across mobile/regional subdomains while isolating multi-tenant suffixes (`github.io`, `s3.*.amazonaws.com`), and re-copying an uncleaned URL within 30 seconds automatically records a negative `UserUndoOverride` prior.
- **Cross-OS Clipboard Privacy & Rich Link Protection:** Skips password-manager and concealed items (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `org.nspasteboard.ConcealedType` / `TransientType` / `AutoGeneratedType`, `com.agilebits.*`, `x-kde-passwordManagerHint = secret`, file drops), cleans `href` attributes inside rich `text/html` clipboard entries alongside plain text, and adds native Linux Wayland `ext-data-control-v1` / `zwlr-data-control-manager-v1` protocol support.
- **Tray Privacy Scorecard, X-Ray Diff, Notification Undo & Context Awareness:** Live session metrics (params stripped, redirect hops bypassed, bytes saved), last X-Ray inspection line, `Cleaning Preset` submenu, active probing status icon pulse + macOS menu bar template icon rendering, inline `Undo` actions on Windows WinRT toasts and transient Linux D-Bus notifications, global Undo hotkey (`Ctrl+Shift+Z` on Windows), and automatic pausing when focused in IDEs, terminals, API clients, or password managers.
- **CLI Tooling, Browser Native Messaging Companion & Supply-Chain Hardening:** Added `shuddhi doctor`, shell completion generator (`shuddhi completions bash|zsh|fish|pwsh`), `shuddhi clean -` stdin filter, length-prefixed JSON stdio `shuddhi native-host` plus MV3/Firefox browser companion under `packaging/browser-extension/`, `cargo-fuzz` harness targets (`fuzz/`), `deny.toml` license/advisory gates, CycloneDX SBOM & Sigstore provenance CI release steps, and Winget/Scoop/Homebrew Cask manifests.

### Changed
- **Crash-Safe Atomic Persistence & RAM-Only Default Undo:** Upgraded config, learning cache, and undo serialization to write-temp + `File::sync_all()` + `.bak` fallback recovery; `UndoHistory` now stays RAM-only by default with an automatic 15-minute TTL (`--persist-undo`, `--undo-ttl-secs`).
- **Redacted Diagnostic Logs:** `shuddhi.log` logs 64-bit host hashes and parameter key names by default unless `--debug-unsafe-raw` is passed.

### Security
- **Enforced `#![forbid(unsafe_code)]`** across `src/core/`, `src/intelligence/`, and `src/storage/`, isolating Win32/ObjC/Wayland FFI inside `src/platform/` and `src/daemon/`.
- **SSRF DNS Resolution & IPv4-Mapped IPv6 Defense:** `Clean-Probe` now resolves DNS hostnames via `ToSocketAddrs`, validates every resolved IP (blocking loopback, RFC 1918, CGNAT, link-local, ULA, and `::ffff:0:0/96` IPv4-mapped ranges) before connecting, and detects bot-challenge/WAF interstitials so bot blocks never poison `LearningCache`.
- **Expanded Cryptographic & Transactional Guardrails:** Immediate whole-URL short-circuit for signed CDN/API links (AWS SigV4/V2, GCS V4, Azure SAS, CloudFront `Policy`+`Expires`, Imgix `s=`, Cloudinary `s--...--`, BunnyCDN, Stripe webhooks, DocuSign) and state-changing action endpoints (`/logout`, `/activate`, `/confirm-email`, `/accept-invite`).

## [0.1.0] - 2026-12-14

### Added
- **Unified Single-Binary App & Cross-OS System Tray:** Single lightweight executable (`shuddhi` / `shuddhi.exe`) with custom icon, pause/resume toggle, Clean-Probe toggle, one-click Undo, session counter, and headless terminal fallback on Linux servers.
- **Native Desktop Notifications:** Branded strictly as `Shuddhi` via WinRT Action Center toasts (Windows), `UserNotifications` / `osascript` (macOS), and freedesktop.org D-Bus notifications (Linux), summarizing bypassed hops, removed parameter names, clean URL preview, and processing time.
- **5-Layer Zero-Config Local Intelligence Engine:**
  - **Layer 1 Zero-Breakage Guardrails:** Cryptographic HMAC/signature detection (`AWS SigV4/SigV2`, `GCS V4`, `Azure SAS`, `Imgix`, `Discord CDN`, `Meta CDN`, `googlevideo.com sig + expire / lsig / sparams`), OAuth 2.0 / OIDC / SAML handshakes, E2EE fragments (`#!`, `#key=`), transactional checkout/opt-out workflows, and functional state (`couponCode`, Grafana `var-*`, pagination, timestamps).
  - **Layer 2 Structural Unwrapper:** Multi-hop redirect unwrapping (`l.facebook.com`, `google.com/url`, `googleadservices`, Bing `ck/a`, Outlook SafeLinks, Proofpoint v1/v2/v3 with run-length reconstruction, Barracuda, Cisco Secure Email, AWS SES `/CL0/`, DuckDuckGo `/l/`, Rakuten LinkSynergy `murl=`, CJ Affiliate `/type/dlg/`, AWIN, Skimlinks, Disqus `:hash`) plus Google AMP proxy stripping and scheme-smuggling defenses (`javascript:`, `java%09script:`, `vbscript:`, `data:`, `file://`, `blob:`).
  - **Layer 3 Zero-Alloc 18-Feature ML Scorer:** Stack-tokenized key morphology, Shannon entropy, character-class transition rates, Unix epoch & telemetry tuple detection, prefix-family factor-graph propagation, and strict parsed-hostname domain priors (immune to `@` userinfo and `//` path spoofing).
  - **Layer 4 Black-Box Zero-UID Differential Oracle (Clean-Probe):** Privacy-preserving `BalancedHybrid` background verification with 64-bit Charikar `SimHash` structural comparison, WAF/authwall rejection, SSRF private-IP/intranet blocking, and zero tracker transmission.
  - **Layer 5 On-Device Self-Learning Memory:** Atomic JSON `(host, key)` persistence, cross-host canonical consensus, and instant `shuddhi undo` overrides.
- **Tolerant RFC & Dual-Zone Parsing:** Preserves UTF-8, Punycode, IPv6, valueless flags (`?verbose`), OData `$` params, array brackets, matrix `;color=` params (while stripping `;jsessionid=`), SPA `#/...?` hash-route queries, scroll-to-text highlights (`#:~:text=`), and unescaped spaces/pipes/brackets.
- **Native Installers & Packages Across All Platforms:** Windows NSIS setup EXE & portable ZIP (`x64`, `arm64`), macOS Universal `.pkg` & `.tar.gz` (`arm64` + `x64`), and Linux `.deb`, `.rpm`, and portable `.tar.gz` (`x64`, `arm64`).

[Unreleased]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Nikhiluuuuuuuuu/shuddhi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/tag/v0.1.0
