# Shuddhi Architecture Specification

## 1. Hierarchical Module Taxonomy

Shuddhi enforces strict separation between pure domain models, algorithmic intelligence layers, local persistence, OS platform adapters, hidden background execution, and CLI controls:

```text
src/
├── lib.rs                                 # Library crate (`#![forbid(unsafe_code)]` on core, intelligence, storage)
├── main.rs                                # Single `shuddhi` binary (GUI tray, CLI & stdio native-host)
├── core/
│   ├── atomic_io.rs                       # Crash-safe write-temp -> sync_all -> .bak -> atomic rename
│   ├── config/runtime_config.rs           # Validated PrivacyMode, CleaningPreset, ClipboardScope, NotificationPolicy
│   ├── error/shuddhi_error.rs             # Typed domain exception enum (`thiserror`)
│   ├── model/                             # Candidate context, audit trail, cleaning outcome structs
│   └── text/
│       ├── psl.rs                         # Mozilla Public Suffix List (eTLD+1) domain normalization
│       └── url_scanner.rs                 # Linear O(N) URL scanner supporting Markdown, Punycode & UTF-8 text
├── intelligence/
│   ├── guardrails/                        # Layer 1: Crypto signatures (SigV4/Imgix/Cloudinary/Stripe), OAuth, action links
│   ├── unwrapper/                         # Layer 2: Recursive URL/Base64/path redirect & Google AMP unwrapper
│   ├── features/                          # Layer 3a: Shannon entropy, morphology, value signatures, 18-dim vector
│   ├── classifier/                        # Layer 3b: Logistic + conformal scorer & offline F0.25 calibrator
│   ├── priors/                            # eTLD+1 domain priors + RFC 8032 Ed25519 signed `SHUDDHI1` rule packs
│   ├── path_and_fragment/                 # Path `/ref=...` & fragment `#utm_*` / `#:~:text=` sanitizers
│   ├── verifier/                          # Layer 4: DNS/SSRF guard, streaming <head> parser & Clean-Probe oracle
│   └── pipeline/cleaning_pipeline.rs      # Layer 5 orchestrator & async verification coordinator
├── storage/
│   ├── learning_cache.rs                  # Atomic O(1) `(eTLD+1, key)` self-learning store with bounded eviction
│   └── undo_history.rs                    # Bounded TTL ring buffer (RAM-only by default) for instant Undo & 30s re-copy learning
├── platform/
│   ├── clipboard/                         # Privacy MIME guards, HTML hyperlink cleaner, Wayland `ext-data-control-v1`, watcher
│   ├── notifications/                     # Native WinRT toasts (`Undo`), macOS bundle notifications, Linux transient D-Bus
│   ├── tray/                              # Cross-OS `tao` + `tray-icon` scorecard, X-Ray, presets & template icons
│   ├── foreground_app.rs                  # IDE/terminal/password-manager focus detection for auto-pause
│   ├── hotkey.rs                          # Global Undo hotkey listener (`Ctrl+Shift+Z`)
│   └── autostart/                         # Windows HKCU Run + AUMID, macOS LaunchAgent, Linux systemd/XDG
├── daemon/
│   ├── single_instance.rs                 # PID lockfile, stop & external undo sentinels
│   └── service_runner.rs                  # Clipboard worker + bounded Clean-Probe + redacted DaemonLog + tray bridge
└── cli/
    ├── args.rs                            # `clap` command definitions
    ├── completions.rs                     # Zero-dependency Bash/Zsh/Fish/PowerShell completions
    ├── doctor.rs                          # OS clipboard, Wayland, lock, storage & rule-pack diagnostics
    ├── native_host.rs                     # WebExtensions 4-byte LE JSON Native Messaging host (`dev.shuddhi.native`)
    └── handlers.rs                        # Subcommand dispatchers (`start`, `install`, `clean`, `pack`, `calibrate`, ...)
```

## 2. Complexity Guarantees

| Component | Time Complexity | Auxiliary Space Complexity |
| :--- | :--- | :--- |
| Linear URL Scanner (`scan_http_urls`) | $\mathcal{O}(N)$ over clipboard bytes | $\mathcal{O}(K)$ for $K$ spans |
| Entropy & Lexical Metrics (`compute_entropy_metrics`) | $\mathcal{O}(L)$ over value bytes | $\mathcal{O}(1)$ fixed 256-entry stack array |
| Feature Extraction & Classifier (`classify_parameter`) | $\mathcal{O}(|k| + |v|)$ | $\mathcal{O}(|k|)$ token scratch |
| Full Local Pipeline (`clean_url_with_cache`) | $\mathcal{O}(D \cdot |U| + P \cdot |V|)$ | $\mathcal{O}(|U| + P)$ |
| Self-Learning Lookup (`LearningCache::lookup`) | $\mathcal{O}(|h| + |k|)$ average | $\mathcal{O}(|h| + |k|)$ |
| Canonical Head Scanner (`extract_canonical_urls`) | $\mathcal{O}(\min(B, \text{64 KB}))$ | $\mathcal{O}(1)$ |
