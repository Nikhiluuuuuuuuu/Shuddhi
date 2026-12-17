<div align="center">

<img src="assets/icons/shuddhi.png" alt="Shuddhi Logo" width="112" height="112" />

# Shuddhi

### Automatic Cross-Platform URL Tracker Remover, Redirect Unwrapper & Privacy Tray Utility

**Clean copied links everywhere — browser, messaging apps, email clients, IDE, or terminal — in microseconds.**

[![CI](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml/badge.svg)](https://github.com/Nikhiluuuuuuuuu/shuddhi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Nikhiluuuuuuuuu/shuddhi?display_name=tag&color=2ea043)](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#download--install)

[Download Latest Release](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest) · [How It Works](#how-shuddhis-5-layer-intelligence-works) · [CLI Usage](#cli-usage) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

**Shuddhi** (*"purification"*) is an ultra-lightweight, open-source Rust utility that runs silently in your **Windows**, **macOS**, or **Linux (X11, Wayland & Headless)** system tray. Every time you copy a link from any app, Shuddhi automatically strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `si`, `igsh`, `cjevent`, `eBP`, etc.), unwraps multi-layer redirect/email/affiliate wrappers and Google AMP proxies, preserves cryptographic signatures and login links, writes the clean URL back to your clipboard, and pops a native notification showing exactly what was stripped.

Unlike browser-only extensions or brittle regex blocklists, Shuddhi works **system-wide across every desktop app** using a **5-layer on-device intelligence engine** — no manual tracker configs required.

---

## Why Shuddhi?

| Feature | Shuddhi | Browser Extensions (e.g., ClearURLs / uBlock) | Static CLI Regex Scripts |
| :--- | :--- | :--- | :--- |
| **System-wide protection** | Works in browsers, Discord, Slack, WhatsApp, Outlook, terminals, everywhere | Browser tabs only | Manual invocation only |
| **Unseen zero-day trackers** | Information-theoretic ML (`entropy`, `morphology`, factor graph, Clean-Probe) | Requires manual rule updates | Breaks or misses unknown keys |
| **Signed CDN / Auth protection** | Preserves AWS SigV4/V2, GCS V4, Azure SAS, `googlevideo` `sig+expire`, Discord & Meta HMAC, OAuth/SAML, Magic Links | Partial / varies by filter update | Easily breaks links (`token=`, `next=`, `v=`) |
| **Multi-hop redirect & email wrappers** | Recursively unwraps Proofpoint v1/v2/v3, Outlook SafeLinks, Cisco, Barracuda, SES `/CL0/`, Bing `ck/a`, LinkSynergy `murl`, CJ `/type/dlg/` | Partial | Rare |
| **Footprint & Speed** | Single ~2.2 MB native Rust binary, sub-millisecond hot path, nanosecond non-URL skip | Heavy browser JS runtime | Varies |

---

## Download & Install

Prebuilt native packages with SHA-256 verification are published on [**GitHub Releases**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/latest) for every major operating system and CPU architecture:

| Operating System | Architecture | Installer / Package | Notes |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64` (64-bit) | [**`Shuddhi-Setup-0.2.0-windows-x64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/Shuddhi-Setup-0.2.0-windows-x64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-windows-x64-portable.zip) | Per-user installer (no UAC needed), Start Menu app, User PATH CLI, autostart, global `Ctrl+Shift+Z` Undo & interactive WinRT toast Undo |
| **Windows 11 on ARM** | `ARM64` (`aarch64`) | [**`Shuddhi-Setup-0.2.0-windows-arm64.exe`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/Shuddhi-Setup-0.2.0-windows-arm64.exe) / [Portable ZIP](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-windows-arm64-portable.zip) | Native ARM64 Windows executable, installer, tray & interactive WinRT notifications |
| **macOS 12+** | Universal (`Apple Silicon M1–M4 + Intel x64`) | [**`Shuddhi-Setup-0.2.0-macos-universal.pkg`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/Shuddhi-Setup-0.2.0-macos-universal.pkg) / [`.tar.gz`](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-macos-universal.tar.gz) | Universal Mach-O binary (`Shuddhi.app`, `LSUIElement` monochrome template menu-bar tray, `LaunchAgent`, `shuddhi` CLI) |
| **Debian / Ubuntu / Mint / Pop!_OS** | `amd64` (`x86_64`) | [**`shuddhi_0.2.0_linux_amd64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi_0.2.0_linux_amd64.deb) | Installs `/usr/bin/shuddhi`, `systemd --user` service, native Wayland (`ext-data-control-v1`/`zwlr`), XDG autostart & transient D-Bus Undo toasts |
| **Debian / Ubuntu / Raspberry Pi** | `arm64` (`aarch64`) | [**`shuddhi_0.2.0_linux_arm64.deb`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi_0.2.0_linux_arm64.deb) | Native ARM64 `.deb` (compatible with both Ubuntu 24.04+ `libgtk-3-0t64` and older `libgtk-3-0`) |
| **Fedora / RHEL / openSUSE** | `x86_64` / `aarch64` | [**`shuddhi-0.2.0-1.x86_64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-1.x86_64.rpm) / [**`aarch64.rpm`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-1.aarch64.rpm) | Native RPM package with desktop entry and systemd user service |
| **Arch / NixOS / Generic Linux / Headless** | `x86_64` / `arm64` | [**`shuddhi-0.2.0-linux-x64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-linux-x64.tar.gz) / [**`arm64.tar.gz`**](https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v0.2.0/shuddhi-0.2.0-linux-arm64.tar.gz) | Extract & run `./install.sh` — works on Sway, Hyprland, i3, XFCE, GNOME, KDE, or terminal-only servers |

### Quick Install Commands

```bash
# Linux (Debian / Ubuntu)
sudo apt install ./shuddhi_0.2.0_linux_amd64.deb
shuddhi install

# Linux (Fedora / RHEL)
sudo dnf install ./shuddhi-0.2.0-1.x86_64.rpm
shuddhi install

# Linux Portable (Any Distro)
tar -xzf shuddhi-0.2.0-linux-x64.tar.gz && cd shuddhi-0.2.0-linux-x64 && ./install.sh

# Build Directly from Source (Requires Rust 1.88+)
cargo install --git https://github.com/Nikhiluuuuuuuuu/shuddhi --locked
```

---

## How Shuddhi's 5-Layer Intelligence Works

1. **Layer 1 — Zero-Breakage Survival Guardrails:** Protects AWS SigV4/SigV2, GCS V4, Azure SAS, Imgix, Discord & Meta CDN HMACs, YouTube `googlevideo` signed streams (`sig` + `expire`/`lsig`/`sparams`), OAuth/OIDC/SAML flows, E2EE `#!` / `#key=` fragments, Git `?ref=`, playback `?v=`/`?t=`, coupons (`couponCode`), template filters (`var-*`), transactional checkouts, and `/unsubscribe` verification links.
2. **Layer 2 — Structural Redirect & AMP Unwrapper:** Recursively unwraps Facebook/Instagram/Threads/Messenger bounces, Google `/url` & `aclk`, Bing `ck/a`, Outlook SafeLinks, Proofpoint v1/v2/v3 (with Base64 substitution recovery), Barracuda, Cisco Secure Email, AWS SES `/CL0/`, DuckDuckGo `/l/`, Rakuten LinkSynergy (`murl`), CJ Affiliate (`/type/dlg/`), AWIN, Skimlinks, Disqus `:hash`, and Google AMP proxies — while blocking `javascript:`, `java%09script:`, `vbscript:`, `data:`, `file://`, and `blob:` smuggling.
3. **Layer 3 — Compiled Zero-Alloc 18-Feature ML Scorer:** Evaluates stack-tokenized key morphology (`*_clid`, `utm_*`, `cjevent`, etc.), Shannon entropy, character transitions, click envelopes, Unix epoch timestamps, telemetry tuples, prefix-family factor-graph propagation, and strictly parsed-hostname domain priors (immune to `@` userinfo and `//` path spoofing).
4. **Layer 4 — Privacy-Preserving Black-Box Clean-Probe *(BalancedHybrid mode)*:** For ambiguous parameters or public shortlinks, strips suspect trackers **before** probing, uses 64-bit Charikar `SimHash` structural comparison + canonical link/title signals to confirm equivalence, and strictly blocks private/loopback/intranet hosts and signed/authenticated URLs.
5. **Layer 5 — On-Device Self-Learning Memory:** Atomically persists `(host, param)` verdicts locally and gives `shuddhi undo` overrides top precedence so automated heuristics never override your preferences.

Deep technical dive: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/INTELLIGENCE_RESEARCH.md](docs/INTELLIGENCE_RESEARCH.md)

---

## CLI Usage

```bash
# Clean a URL, text snippet, or stdin pipeline directly in the terminal
shuddhi clean "https://www.udemy.com/course/rust-systems/?couponCode=FREE2026&utm_source=ad&fbclid=IwAR0abc"
# -> https://www.udemy.com/course/rust-systems/?couponCode=FREE2026
echo "https://youtu.be/dQw4w9WgXcQ?si=8aF2k9LmP3qRsT&t=42" | shuddhi clean -

# Explain per-parameter decisions (Layer 1..5 scores, Shannon entropy, guardrail reasons)
shuddhi explain "https://youtu.be/dQw4w9WgXcQ?si=8aF2k9LmP3qRsT&t=42"

# Manage the hidden background tray daemon & diagnostics
shuddhi install             # Register OS login autostart & launch system tray
shuddhi start               # Start tray daemon without shell window
shuddhi status              # Inspect running PID, privacy mode, learned keys & undo count
shuddhi doctor              # Verify clipboard access, Wayland protocol, lock, storage & rule pack
shuddhi undo                # Restore last cleaned clipboard URL and teach per-host exception
shuddhi stop                # Stop background daemon
shuddhi uninstall           # Stop daemon and unregister autostart

# Privacy controls, presets, signed rule packs & shell completions
shuddhi config --preset balanced    # Conservative | Balanced | Strict | ShareReady
shuddhi config --privacy offline    # StrictOffline: 100% local, zero network probes ever
shuddhi config --privacy hybrid     # BalancedHybrid (default): local + zero-UID Clean-Probe
shuddhi memory list                 # Inspect locally learned domain/parameter verdicts
shuddhi pack verify rules.shuddhi   # Verify an Ed25519 signed ClearURLs/Brave/AdGuard rule pack
shuddhi completions pwsh            # Emit Bash / Zsh / Fish / PowerShell completions
```

---

## Contributing & License

Contributions, bug reports, and real-world URL edge cases are warmly welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a PR, and check [CHANGELOG.md](CHANGELOG.md) for release history.

Released under the [MIT License](LICENSE).
