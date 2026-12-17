# Shuddhi Architecture Specification (v0.3.1)

## 1. 6-Crate Cargo Workspace & Clean Boundaries

Shuddhi enforces `#![forbid(unsafe_code)]` across all library, rule-compiler, probe, WASM, and benchmark crates (`shuddhi-core`, `shuddhi-rules`, `shuddhi-probe`, `shuddhi-wasm`, `shuddhi-bench`), strictly isolating OS platform APIs (Win32, Cocoa/CoreGraphics, X11/Wayland) inside `src/platform/` and `src/daemon/`:

```text
Cargo.toml                                 # 6-crate workspace (excludes standalone fuzz/)
├── crates/
│   ├── shuddhi-core/                      # `#![forbid(unsafe_code)]`, native + wasm32 pure engine
│   │   ├── atomic_io.rs                   # Crash-safe write-temp -> sync_all -> .bak -> atomic rename
│   │   ├── config/runtime_config.rs       # Validated PrivacyMode, CleaningPreset, DomainBrowserRule, Broker config
│   │   ├── guardrails/                    # Layer 1: SigV4/GCS/Azure/CloudFront/Imgix/Cloudinary/Stripe/Figma/OAuth
│   │   ├── unwrapper/                     # Layer 2: Multi-hop redirect/Base64/Proofpoint/SafeLinks/AMP unwrapper
│   │   ├── features/                      # Layer 3a: Shannon entropy, key morphology, 18-feature stack vector
│   │   ├── classifier/                    # Layer 3b: Conformal 3-way scorer & F0.25 offline calibrator
│   │   ├── priors/                        # PSL eTLD+1 domain priors + external rule evaluator trait
│   │   ├── path_and_fragment/             # Path `/ref=...` & fragment `#utm_*` / `#:~:text=` sanitizers
│   │   ├── text/                          # `psl2` (full Mozilla PSL), Unicode hygiene, homographs, linear URL scanner
│   │   ├── storage/                       # Atomic LearningCache & bounded RAM-default UndoHistory (TTL)
│   │   └── pipeline/                      # Modular Layer 5 engine, context_builder, param_evaluator, share_canonicalizer
│   ├── shuddhi-rules/                     # `#![forbid(unsafe_code)]`, audited `ed25519-dalek`, ClearURLs/Brave/AdGuard compiler, MV3 DNR exporter
│   ├── shuddhi-probe/                     # `#![forbid(unsafe_code)]`, DNS/SSRF firewall, 64 KB <head> parser, SimHash Clean-Probe
│   ├── shuddhi-wasm/                      # `#![forbid(unsafe_code)]`, `wasm-bindgen` bindings for browser extension
│   └── shuddhi-bench/                     # `#![forbid(unsafe_code)]`, 2,065-URL stratified URLBench & baseline comparator
├── src/
│   ├── lib.rs & main.rs                   # Unified `shuddhi` desktop binary (Tray, Daemon, CLI, Native Host, Link Broker)
│   ├── engine.rs                          # Thread-safe `CleaningEngine` uniting cache, rule packs, and async verification
│   ├── cli/
│   │   ├── args.rs, completions.rs, doctor.rs, native_host.rs
│   │   └── handlers/                      # Cohesive subcommand handlers (`service`, `clean`, `pack_broker`)
│   ├── daemon/                            # Split actors: `runtime`, `clipboard_processor`, `probe_worker`, `daemon_log`, `single_instance`
│   └── platform/
│       ├── autostart/                     # Windows HKCU Run + AUMID, macOS LaunchAgent, Linux systemd (`graphical-session.target`)
│       ├── clipboard/                     # Privacy MIME guards, HTML href cleaner/spoof check, Win32/macOS/wl-clipboard-rs Wayland
│       ├── link_broker/                   # Cohesive `discovery` & OS `registry` modules for HTTP/HTTPS click interception
│       ├── notifications/                 # Native WinRT toasts (`Undo`), macOS notifications, Linux D-Bus transient alerts
│       ├── tray/                          # `tao` + `tray-icon` `@2x` HiDPI icons + pure-black `softbuffer`+`fontdue` `stats_popup`
│       ├── foreground_app.rs              # Active IDE/terminal/password-manager focus detection for auto-pause
│       └── hotkey.rs                      # Global Undo shortcut listener (`Ctrl+Shift+Z` / `Cmd+Shift+Z`)
└── fuzz/                                  # Standalone `cargo-fuzz` harness over `shuddhi-core` and `shuddhi-probe`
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
| Compact Black Stats Popup (`render_stats_frame`) | $\mathcal{O}(W \cdot H)$ pixels (`244×136`) | $\mathcal{O}(W \cdot H)$ reused buffer |
