# Shuddhi Architecture Specification (v0.5.0)

## 1. 7-Crate Cargo Workspace & Clean Boundaries

Shuddhi enforces `#![forbid(unsafe_code)]` across its core, rules, probe, and WASM crates (`shuddhi-core`, `shuddhi-rules`, `shuddhi-probe`, `shuddhi-wasm`) while cleanly isolating Mozilla UniFFI bindings (`shuddhi-ffi`), the 10k+ benchmark runner (`shuddhi-bench`), and OS platform APIs (Win32, Cocoa/CoreGraphics, X11/Wayland) inside `src/platform/` and `src/daemon/`:

```text
Cargo.toml                                 # 7-crate workspace (excludes standalone fuzz/ & tools/uniffi-bindgen/)
├── crates/
│   ├── shuddhi-core/                      # `#![forbid(unsafe_code)]`, native + wasm32 pure engine
│   │   ├── atomic_io.rs                   # Crash-safe write-temp -> sync_all -> .bak -> atomic rename
│   │   ├── config/                        # Validated `runtime_config`, MDM `EnterprisePolicy` (`policy.rs`), TOML/JSON `sync.rs`
│   │   ├── guardrails/                    # Layer 1: SigV4/GCS/Azure/CloudFront/Imgix/Cloudinary/Stripe/Figma/OAuth
│   │   ├── unwrapper/                     # Layer 2: Multi-hop redirect/Base64/JWT/Hex/ESP/CNAME/Proofpoint/SafeLinks/AMP
│   │   ├── features/                      # Layer 3a: Shannon entropy, key morphology, 18-feature stack vector
│   │   ├── classifier/                    # Layer 3b: Conformal 3-way scorer & F0.25 offline calibrator
│   │   ├── priors/                        # PSL eTLD+1 domain priors + external rule evaluator trait
│   │   ├── path_and_fragment/             # Path `/ref=...` & fragment `#utm_*` / `#:~:text=` sanitizers
│   │   ├── text/                          # `psl2` (full Mozilla PSL), Unicode hygiene, homographs, linear URL scanner
│   │   ├── storage/                       # Atomic LearningCache & bounded RAM-default UndoHistory (TTL)
│   │   └── pipeline/                      # Modular Layer 5 engine, context_builder, param_evaluator, share_canonicalizer
│   ├── shuddhi-rules/                     # `#![forbid(unsafe_code)]`, audited `ed25519-dalek`, ClearURLs/Brave/AdGuard compiler, MV3 DNR exporter
│   ├── shuddhi-probe/                     # `#![forbid(unsafe_code)]`, DNS/SSRF firewall, SOCKS5h + RFC 9292 BHTTP HTTPS privacy relay (`oblivious.rs`), SimHash Clean-Probe
│   ├── shuddhi-wasm/                      # `#![forbid(unsafe_code)]`, `wasm-bindgen` bindings for browser extension & npm
│   ├── shuddhi-ffi/                       # Mozilla UniFFI (`0.33`) + C-ABI JSON bridge for iOS/Android & Python SDK
│   └── shuddhi-bench/                     # 10,773-URL stratified URLBench & ClearURLs/AdGuard/Brave baseline comparator (+ Playwright differential oracle)
├── src/
│   ├── lib.rs & main.rs                   # Unified `shuddhi` desktop binary (Tray, Daemon, CLI, Native Host, Link Broker)
│   ├── engine.rs                          # Thread-safe `CleaningEngine` uniting cache, rule packs, and async verification
│   ├── updater/                           # Cached SHA-256 verified self-updater & pure-Rust ZIP/TAR.GZ extractor
│   ├── cli/
│   │   ├── args.rs, completions.rs, doctor.rs, native_host.rs
│   │   └── handlers/                      # Cohesive subcommand handlers (`service`, `clean`, `pack_broker`)
│   ├── daemon/                            # Split actors: `runtime`, `clipboard_processor`, `probe_worker`, `daemon_log`, `single_instance`
│   └── platform/
│       ├── policy_os.rs                   # Windows HKLM/HKCU `Software\Policies\Shuddhi` Registry & admin TOML policy loader
│       ├── autostart/                     # Windows HKCU Run + AUMID, macOS LaunchAgent, Linux systemd (`graphical-session.target`)
│       ├── clipboard/                     # Privacy MIME guards, HTML href cleaner/spoof check, `qr_scanner.rs` (`rqrr`), Win32/macOS/`wl-clipboard-rs`
│       ├── link_broker/                   # Smart Work/Personal/Ephemeral router (`discovery`, `registry`, suspicious warning isolation)
│       ├── notifications/                 # Native WinRT toasts (`Undo`), macOS banner + shortcut subtitle, Linux D-Bus transient alerts
│       ├── tray/                          # `theme` (Fluent 2 / Liquid Glass / Adwaita / Breeze), `diff_chips`, `view_model`, `renderer`, `os_window`, `stats_popup`
│       ├── foreground_app.rs              # Active IDE/terminal/password-manager focus detection for auto-pause
│       └── hotkey.rs                      # Global Undo shortcut listener (`Ctrl+Shift+Z` / `Cmd+Shift+Z`)
├── mobile/ & packages/                    # Android Gradle APK (`build_apk.sh`), iOS SwiftPM/Xcode/XCFramework (`build_ios.sh`), Python platform wheel builder (`build_wheel.py`), `@shuddhi/wasm` conditional ESM/CJS SDK
├── tools/uniffi-bindgen/                  # Pinned `uniffi =0.33.0` CLI generator for Kotlin & Swift bindings
└── fuzz/                                  # Standalone `cargo-fuzz` harness with 12/12 untrusted-input parser targets (incl. `qr_scanner`, `bhttp_oblivious`, `policy_sync`)
```

## 2. Complexity Guarantees

| Component | Time Complexity | Auxiliary Space Complexity |
| :--- | :--- | :--- |
| Unicode Hygiene & Watermark Scrubbing | $\mathcal{O}(N)$ over UTF-8 codepoints | $\mathcal{O}(N)$ only when stripped |
| PSL `eTLD+1` Normalization (`psl2`) | $\mathcal{O}(|host|)$ compiled trie lookup | $\mathcal{O}(|host|)$ |
| Linear URL Scanner (`scan_http_urls`) | $\mathcal{O}(N)$ over clipboard bytes | $\mathcal{O}(K)$ for $K$ spans |
| Feature Extraction & Classifier (`classify_parameter`) | $\mathcal{O}(|k| + |v|)$ | $\mathcal{O}(1)$ stack scratch |
| Full Local Pipeline (`clean_url_with_cache_and_pack`) | $\mathcal{O}(D \cdot |U| + P \cdot |V|)$ | $\mathcal{O}(|U| + P)$ |
| Self-Learning Lookup (`LearningCache::lookup`) | $\mathcal{O}(|h| + |k|)$ average | $\mathcal{O}(|h| + |k|)$ |
| Canonical Head Scanner (`extract_canonical_urls`) | $\mathcal{O}(\min(B, \text{64 KB}))$ | $\mathcal{O}(1)$ |
| OS-Native Tray Stats Popup (`render_stats_frame`) | $\mathcal{O}(W \cdot H)$ pixels (`256×188`) | $\mathcal{O}(W \cdot H)$ reused buffer |
