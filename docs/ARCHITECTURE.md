# Shuddhi Architecture Specification

## 1. Hierarchical Module Taxonomy

Shuddhi enforces strict separation between pure domain models, algorithmic intelligence layers, local persistence, OS platform adapters, hidden background execution, and CLI controls:

```text
src/
├── lib.rs                                 # Library crate exports
├── main.rs                                # Single `shuddhi` binary (GUI tray + Win32 parent-console CLI)
├── core/
│   ├── config/runtime_config.rs           # Validated PrivacyMode, ClipboardScope, NotificationPolicy
│   ├── error/shuddhi_error.rs             # Typed domain exception enum (`thiserror`)
│   ├── model/                             # Candidate context, audit trail, cleaning outcome structs
│   └── text/url_scanner.rs                # Linear O(N) URL scanner supporting Markdown & UTF-8 text
├── intelligence/
│   ├── guardrails/                        # Layer 1: Crypto signatures, OAuth/SSO, core functional invariants
│   ├── unwrapper/                         # Layer 2: Recursive URL/Base64/path redirect & Google AMP unwrapper
│   ├── features/                          # Layer 3a: Shannon entropy, morphology, value signatures, 18-dim vector
│   ├── classifier/                        # Layer 3b: Compiled logistic + interaction tri-state scorer
│   ├── path_and_fragment/                 # Path `/ref=...` & fragment `#utm_*` / `#:~:text=` sanitizers
│   ├── verifier/                          # Layer 4: Streaming <head> canonical parser + SSRF-safe Clean-Probe
│   └── pipeline/cleaning_pipeline.rs      # Layer 5 orchestrator & async verification coordinator
├── storage/
│   ├── learning_cache.rs                  # Atomic O(1) `(host, key)` self-learning store with bounded eviction
│   └── undo_history.rs                    # Bounded ring buffer for instant reversible clipboard restoration
├── platform/
│   ├── clipboard/                         # `clipboard-rs` event watcher + retry-hardened RW + InMemoryClipboard
│   ├── notifications/                     # Native WinRT toasts (`Shuddhi`), macOS, Linux D-Bus + brand PNG
│   ├── tray/                              # Cross-OS `tao` + `tray-icon` menu & active/paused icons
│   └── autostart/                         # Windows HKCU Run + AUMID, macOS LaunchAgent, Linux systemd/XDG
├── daemon/
│   ├── single_instance.rs                 # PID lockfile & stop sentinel preventing duplicate tray instances
│   └── service_runner.rs                  # Clipboard worker + bounded Clean-Probe + tray bridge
└── cli/
    ├── args.rs                            # `clap` command definitions
    └── handlers.rs                        # Subcommand handlers (`start`, `stop`, `install`, `clean`, `explain`, `undo`, ...)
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
