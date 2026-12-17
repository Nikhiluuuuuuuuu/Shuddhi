<div align="center">

<img src="assets/icons/shuddhi.png" alt="Shuddhi Logo" width="112" height="112" />

# Shuddhi

### Automatic Cross-Platform URL Purifier, Default-Link Broker & X-Ray Tray Utility

**Purify links before clicking, in-browser at 0 ms, or system-wide on clipboard copy — across Windows, macOS, Linux, browsers, and terminals.**

[![CI](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml/badge.svg)](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Nikhiluuuuuuuuu/shuddhi?display_name=tag&color=2ea043)](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20WASM-lightgrey.svg)](#download--install)

[Download Latest Release](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest) · [URLBench Accuracy](#urlbench-verified-accuracy) · [CLI & Link Broker](#cli-usage) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

**Shuddhi** (*"purification"*) is an ultra-lightweight, `#![forbid(unsafe_code)]`-core Rust privacy platform spanning a system tray daemon, an interactive **Cleaning X-Ray Popover UI**, an **OS Default-Link Broker** for pre-browser link cleaning, and a **Manifest V3 (`DNR` + `WASM`) Browser Companion**.

Every time you copy or click a link, Shuddhi:
- Strips tracking & **social-graph identity-leaking tokens** (`utm_*`, `fbclid`, `gclid`, YouTube/Spotify `si=`, Instagram `igsh=`, Reddit `share_id=`, X `s=`/`t=`, TikTok `_r=`, LinkedIn `lipi`) while labeling exactly what was blocked.
- Unwraps multi-layer redirect, email, and affiliate gateways (`Proofpoint v1/v2/v3`, `Outlook SafeLinks`, `l.facebook.com`, `google.com/url`, `AWIN`, `CJ`, `LinkSynergy`) and Google AMP proxies offline.
- Scrubs invisible zero-width Unicode watermarks (`U+200B..U+200F`, `U+FEFF`, `U+00AD`), warns on mixed-script/Punycode homograph spoofs, and flags HTML clipboard visible-domain vs. `href` phishing mismatches.
- Preserves **100% of signed CDN URLs, OAuth/OIDC/PKCE flows, transactional checkouts, Figma canvases, Git `ref=` links, coupons, and playback timestamps**.

---

## URLBench Verified Accuracy

Measured with `cargo run -p shuddhi-bench --release -- --fail-on-breakage` across **2,065 stratified real-world URLs** (signed S3/GCS/Azure/Imgix/Cloudinary links, OAuth/PKCE, Figma/GitHub SPAs, social identity leaks, regional e-commerce via full Mozilla PSL `eTLD+1`, and multi-hop redirects):

| Engine | Zero-Breakage Precision | Tracker Recall | $F_{0.25}$ | Breakage Rate | p50 Latency | p99 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Shuddhi v0.3.0** | **100.00%** | **100.00%** | **1.0000** | **0.00% (0)** | **34.0 µs** | **89.0 µs** |
| Static Blocklist Baseline | 93.83% | 51.04% | — | 6.05% | — | — |

---

## Why Shuddhi?

| Feature | Shuddhi v0.3.0 | Browser Extensions Only | Static Regex Scripts |
| :--- | :--- | :--- | :--- |
| **Everywhere capture** | Desktop Clipboard + **OS Default-Link Broker** + **MV3 DNR + WASM** Extension | Browser tabs only | Manual terminal runs |
| **Zero-breakage guardrails** | Calibrated $F_{0.25}$ abstention + full `psl2` + SigV4/GCS/Imgix/Figma/OAuth guards | Rule-list dependent | Frequently breaks links |
| **Audited cryptography & OS integration** | `ed25519-dalek` signed packs, `wl-clipboard-rs` Wayland, password-manager MIME skip, IDE auto-pause | Varies | None |
| **Interactive X-Ray & Undo** | 5-card tray X-Ray popover (`softbuffer`), 1-click **"Undo & Always Keep `?param`"**, 30s interactive onboarding | None | None |

---

## Download & Install

Prebuilt native packages with SHA-256 checksums, CycloneDX SBOMs, and Sigstore build provenance attestations are published on [**GitHub Releases**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest):

| Operating System | Architecture | Installer / Package | Notes |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64` (64-bit) | [**`Shuddhi-Setup-0.3.0-windows-x64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/Shuddhi-Setup-0.3.0-windows-x64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-windows-x64-portable.zip) | Per-user installer, HiDPI tray & X-Ray popover, `Ctrl+Shift+Z` Undo, WinRT toast Undo, optional Link Broker |
| **Windows 11 on ARM** | `ARM64` (`aarch64`) | [**`Shuddhi-Setup-0.3.0-windows-arm64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/Shuddhi-Setup-0.3.0-windows-arm64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-windows-arm64-portable.zip) | Native ARM64 Windows binary, installer, tray & notifications |
| **macOS 13+** | Universal (`Apple Silicon + Intel`) | [**`Shuddhi-Setup-0.3.0-macos-universal.pkg`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/Shuddhi-Setup-0.3.0-macos-universal.pkg) / [`.tar.gz`](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-macos-universal.tar.gz) | Universal Mach-O bundle (`Shuddhi.app`, `LSUIElement` monochrome template icon, `CFBundleURLTypes` Link Broker) |
| **Debian / Ubuntu / Mint** | `amd64` (`x86_64`) | [**`shuddhi_0.3.0_linux_amd64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi_0.3.0_linux_amd64.deb) | Installs `/usr/bin/shuddhi`, `systemd --user` (`graphical-session.target`), `wl-clipboard-rs` Wayland & XDG autostart |
| **Debian / Ubuntu / ARM64** | `arm64` (`aarch64`) | [**`shuddhi_0.3.0_linux_arm64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi_0.3.0_linux_arm64.deb) | Native ARM64 `.deb` |
| **Fedora / RHEL / openSUSE** | `x86_64` / `aarch64` | [**`shuddhi-0.3.0-1.x86_64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-1.x86_64.rpm) / [**`aarch64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-1.aarch64.rpm) | Native RPM package with desktop entry and systemd user service |
| **Generic Linux / Headless** | `x86_64` / `arm64` | [**`shuddhi-0.3.0-linux-x64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-linux-x64.tar.gz) / [**`arm64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.3.0/shuddhi-0.3.0-linux-arm64.tar.gz) | Extract & run `./install.sh` |

### Quick Install Commands

```bash
# Linux (Debian / Ubuntu)
sudo apt install ./shuddhi_0.3.0_linux_amd64.deb
shuddhi install

# Linux (Fedora / RHEL)
sudo dnf install ./shuddhi-0.3.0-1.x86_64.rpm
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

# Manage the tray daemon, X-Ray popover & system health
shuddhi install                      # Register OS login autostart & start system tray
shuddhi start                        # Start hidden daemon & X-Ray tray popover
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

## Browser Companion (MV3 DNR + WASM + Native Messaging)

Located under [`packaging/browser-extension/`](packaging/browser-extension/):
- **Zero-millisecond network blocking:** `rules_dnr.json` strips known trackers at Chrome/Edge/Brave `declarativeNetRequest` layer before packets leave the machine.
- **In-browser pure-Rust WASM cleaner:** `crates/shuddhi-wasm` cleans hover/copied links directly via WebAssembly inside `background.js`.
- **Shared desktop memory:** Connects optionally via `shuddhi native-host` (`dev.shuddhi.native`) so per-domain `"Always Keep"` exceptions and Privacy Scorecard stats stay synchronized with the desktop daemon.

---

## Contributing & License

Contributions, bug reports, and real-world URL edge cases are warmly welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a PR, and check [CHANGELOG.md](CHANGELOG.md) for release history.

Released under the [MIT License](LICENSE).
