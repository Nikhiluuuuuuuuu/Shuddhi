<div align="center">

<img src="assets/icons/shuddhi.png" alt="Shuddhi Logo" width="112" height="112" />

# Shuddhi

### Automatic Cross-Platform URL Purifier, Default-Link Broker & Minimal Stats Tray Utility

**Purify links before clicking, in-browser at 0 ms, or system-wide on clipboard copy — across Windows, macOS, Linux, browsers, and terminals.**

[![CI](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml/badge.svg)](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Nikhiluuuuuuuuu/shuddhi?display_name=tag&color=2ea043)](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20WASM-lightgrey.svg)](#download--install)

[Download Latest Release](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest) · [URLBench Accuracy](#urlbench-verified-accuracy) · [CLI & Link Broker](#cli-usage) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

**Shuddhi** (*"purification"*) is an ultra-lightweight, `#![forbid(unsafe_code)]`-core Rust privacy platform spanning a zero-bloat system tray daemon with a compact pure-black **Stats Box** popup, an **OS Smart Link Broker** for pre-browser profile routing, a **Zero-IP-Leak OHTTP / SOCKS5h Prober**, **iOS / Android / Python / WASM SDKs**, and a **Manifest V3 (`DNR` + `WASM` + Content Shield) Browser Companion**.

Every time you copy, scan a QR code, or click a link, Shuddhi:
- Strips tracking & **social-graph identity-leaking tokens** (`utm_*`, `fbclid`, `gclid`, YouTube/Spotify `si=`, Instagram `igsh=`, Reddit `share_id=`, X `s=`/`t=`, TikTok `_r=`, LinkedIn `lipi`).
- Unwraps multi-layer redirect, CNAME bounce (`trk.*`, `links.*`), ESP (`SendGrid`, `HubSpot`, `Substack`, `Mailchimp`, `Proofpoint v1/v2/v3`, `Outlook SafeLinks`), JWT/Base64/Hex, and affiliate gateways plus Google AMP proxies offline.
- Scrubs invisible zero-width Unicode watermarks (`U+200B..U+200F`, `U+FEFF`, `U+00AD`), alerts on mixed-script/Punycode homographs, flags HTML `href` spoofs, and non-destructively inspects copied **QR code images**.
- Preserves **100% of signed CDN URLs, OAuth/OIDC/PKCE flows, transactional checkouts, Figma canvases, Git `ref=` links, coupons, and playback timestamps**.

---

## URLBench Verified Accuracy

Measured with `cargo run -p shuddhi-bench --release -- --fail-on-breakage` across **10,773 stratified real-world URLs** (signed S3/GCS/Azure/Imgix/Discord/Cloudinary links, OAuth/PKCE, Figma/GitHub SPAs, social identity leaks, regional e-commerce via full Mozilla PSL `eTLD+1`, CNAME/ESP bounce links, Medium Friend Links, and multi-hop redirects), verified alongside [BENCHMARKS.md](docs/BENCHMARKS.md) and our differential DOM oracle (`scripts/playwright_oracle/oracle.mjs`):

| Engine | Zero-Breakage Precision | Tracker Recall | $F_{0.25}$ | Breakage Rate | p50 Latency | p99 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Shuddhi v0.5.0** | **100.00%** | **100.00%** | **1.0000** | **0.00% (0)** | **63.5 µs** | **198.5 µs** |
| Static Blocklist Baseline | 87.34% | 45.60% | — | 9.37% | — | — |

---

## Why Shuddhi?

| Feature | Shuddhi v0.5.0 | Browser Extensions Only | Static Regex Scripts |
| :--- | :--- | :--- | :--- |
| **Everywhere capture** | Clipboard (text, HTML & QR images) + **Smart Link Broker** + **MV3 Chrome/Firefox DNR + WASM + Content Shield** + **UniFFI iOS/Android** + **Python/npm SDKs** | Browser tabs only | Manual terminal runs |
| **Zero-breakage & zero-IP probing** | `proptest` invariants, full `psl2`, $F_{0.25}$ abstention, **SOCKS5h / RFC 9292 BHTTP HTTPS Relay**, **12/12 `cargo-fuzz`** targets | Rule-list dependent | Frequently breaks links |
| **Enterprise policy & security** | `ed25519-dalek` packs, `wl-clipboard-rs` Wayland, MDM TOML + Windows GPO policies, TOML/JSON rule sync, IDE auto-pause, **cached SHA-256 self-updater** | Varies | None |
| **OS-Native Adaptive UX** | Light/Dark & accent-adaptive **Windows 11 Fluent 2**, **macOS 26 / iOS 26 Liquid Glass**, **Android Material 3 Expressive**, **Linux Libadwaita / Breeze** (`256×188` stats + diff chips + bottom update CTA) | None | None |

---

## Download & Install

Prebuilt native packages with SHA-256 checksums, CycloneDX SBOMs, and Sigstore build provenance attestations are published on [**GitHub Releases**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest):

| Operating System | Architecture | Installer / Package | Notes |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64` (64-bit) | [**`Shuddhi-Setup-0.5.0-windows-x64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-Setup-0.5.0-windows-x64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-windows-x64-portable.zip) | Per-user installer, Fluent 2 taskbarless stats popup (`SegUIVar`), cached in-place self-updater, `Ctrl+Shift+Z` & WinRT toast Undo, QR inspection, Smart Link Broker |
| **Windows 11 on ARM** | `ARM64` (`aarch64`) | [**`Shuddhi-Setup-0.5.0-windows-arm64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-Setup-0.5.0-windows-arm64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-windows-arm64-portable.zip) | Native ARM64 Windows binary, installer, tray & cached self-updater |
| **macOS 13+** | Universal (`Apple Silicon + Intel`) | [**`Shuddhi-Setup-0.5.0-macos-universal.pkg`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-Setup-0.5.0-macos-universal.pkg) / [`.tar.gz`](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-macos-universal.tar.gz) | Universal Mach-O bundle (`Shuddhi.app`, Liquid Glass UI, `36×36` Retina `@2x` monochrome template icon, hardened runtime, `CFBundleURLTypes` Broker) |
| **Debian / Ubuntu / Mint** | `amd64` (`x86_64`) | [**`shuddhi_0.5.0_linux_amd64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi_0.5.0_linux_amd64.deb) | Installs `/usr/bin/shuddhi`, GNOME Libadwaita / KDE Breeze tray popup, `systemd --user` (`graphical-session.target`), `wl-clipboard-rs` Wayland |
| **Debian / Ubuntu / ARM64** | `arm64` (`aarch64`) | [**`shuddhi_0.5.0_linux_arm64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi_0.5.0_linux_arm64.deb) | Native ARM64 `.deb` |
| **Fedora / RHEL / openSUSE** | `x86_64` / `aarch64` | [**`shuddhi-0.5.0-1.x86_64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-1.x86_64.rpm) / [**`aarch64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-1.aarch64.rpm) | Native RPM package with desktop entry and systemd user service |
| **Generic Linux / AUR / AppImage** | `x86_64` / `arm64` | [**`shuddhi-0.5.0-linux-x64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-linux-x64.tar.gz) / [**`arm64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-0.5.0-linux-arm64.tar.gz) | Extract & run `./install.sh`, or build via `packaging/linux/PKGBUILD` / `build_appimage.sh` |
| **Android 8+** | Universal (`arm64-v8a` / `armeabi-v7a` / `x86_64`) | [**`Shuddhi-0.5.0-android-universal.apk`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-android-universal.apk) / [JNI SDK](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-android-ffi-sdk.zip) | Material 3 Expressive stats UI + bottom `PackageInstaller` self-updater, Adaptive/monochrome icons, automatic Link Broker & Share Target |
| **iOS 16–26+** | `arm64` / Simulator | [**`Shuddhi-0.5.0-ios-unsigned.ipa`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-ios-unsigned.ipa) / [XCFramework + SwiftPM](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-ios-xcframework-swift.zip) | iOS 26 Liquid Glass stats UI + cached updater, App Group sync across Share Sheet, Safari Extension & Shortcuts |
| **Chrome / Edge / Brave / Firefox** | WebExtension (MV3 + WASM) | [**Chrome MV3 `.zip`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-chrome-extension.zip) · [**Firefox MV3 `.zip`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-firefox-extension.zip) | Separate store-compliant Chrome & Firefox builds (`16/32/48/128` PNGs), DNR + WASM + auto copy/address/click shield & OS-adaptive popup |
| **Python / npm / Launchers / FFI** | Cross-platform | [**Python `.whl`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest) · [**`@shuddhi/wasm` `.tgz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/shuddhi-wasm-0.5.0-npm.tgz) · [**Launchers `.zip`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.5.0/Shuddhi-0.5.0-launchers.zip) | Self-contained native-bundled Python platform wheels, conditional ESM/CJS `@shuddhi/wasm`, native `shuddhi_ffi` libs, and 5 launcher plugins |

### Quick Install Commands

```bash
# Linux (Debian / Ubuntu)
sudo apt install ./shuddhi_0.5.0_linux_amd64.deb
shuddhi install

# Linux (Fedora / RHEL)
sudo dnf install ./shuddhi-0.5.0-1.x86_64.rpm
shuddhi install

# Build Directly from Source (Requires Rust 1.88+)
cargo install --git https://github.com/Nikhiluuuuuuuuu/shuddhi --locked
```

---

## CLI Usage

```bash
# Clean a URL, paragraph, or stdin pipeline directly in the terminal
shuddhi clean "https://youtu.be/dQw4w9WgXcQ?si=ShareTok&t=42&utm_source=social"
# -> https://youtu.be/dQw4w9WgXcQ?t=42
echo "https://www.udemy.com/course/rust/?couponCode=FREE&fbclid=IwAR0x" | shuddhi clean -

# Explain every parameter (Layer 1..5 score, entropy, social identity leak, guardrail)
shuddhi explain "https://www.figma.com/design/abcXYZ/System?node-id=102-44&t=AbC&utm_source=slack"

# Manage the tray daemon & system health
shuddhi install                      # Register OS login autostart & start system tray
shuddhi start                        # Start hidden daemon & compact stats tray
shuddhi status                       # Inspect running PID, privacy mode, learned keys & undo count
shuddhi doctor                       # Verify clipboard, Wayland, autostart, storage & rule pack
shuddhi undo                         # Restore last cleaned clipboard URL and teach local exception
shuddhi stop                         # Stop background daemon cleanly

# OS Default-Link Broker (intercept clicks before the browser launches + route Work/Personal profiles)
shuddhi link-broker enable --browser "msedge.exe"
shuddhi link-broker route add "github.com" --browser "firefox.exe" --arg "-P" --arg "Work"
shuddhi link-broker status
shuddhi open "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%2F%3Futm_source%3Dfb"

# Presets, Ed25519 Rule Packs, MV3 DNR Export & Benchmarks
shuddhi config --preset share_ready  # conservative | balanced | strict | share_ready
shuddhi pack verify rules.shuddhi
shuddhi pack export-dnr --out packaging/browser-extension/rules_dnr.json
shuddhi completions pwsh             # bash | zsh | fish | pwsh
cargo run -p shuddhi-bench --release --locked -- --fail-on-breakage
```

---

## Browser Companion, Mobile SDKs & Launchers

- **Browser Extension ([`packaging/browser-extension/`](packaging/browser-extension/)):** Zero-millisecond `declarativeNetRequest` tracker blocking (`rules_dnr.json`), in-browser `shuddhi-wasm` engine, active `content_script.js` click-hijack `href` locking + `<a ping>` / `sendBeacon` scrub, pure-black extension popup, and bidirectional `dev.shuddhi.native` desktop sync.
- **Mobile & Cross-Language SDKs ([`crates/shuddhi-ffi/`](crates/shuddhi-ffi/), [`mobile/`](mobile/), [`packages/`](packages/)):** Mozilla UniFFI (`0.33`) + C-ABI JSON bindings powering iOS Share Sheet / Safari Extension / Shortcuts, Android Default Link Broker / Share Target / Quick Settings tile, the `shuddhi` Python package, and `@shuddhi/wasm` for npm.
- **Power-User Launchers ([`packaging/launchers/`](packaging/launchers/)):** Integrations for **Raycast**, **Alfred**, **PowerToys Run**, **Rofi / Vicinae**, and Git `prepare-commit-msg` hooks.

---

## Contributing & License

Contributions, bug reports, and real-world URL edge cases are warmly welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a PR, and check [CHANGELOG.md](CHANGELOG.md) for release history.

Released under the [MIT License](LICENSE).
