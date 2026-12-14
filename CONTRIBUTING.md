# Contributing to Shuddhi

Thank you for helping make web links cleaner and more private for everyone.

## Development Prerequisites

- **Rust 1.85+** (`rustup toolchain install stable`)
- Platform desktop development headers on Linux (`ubuntu-latest` / Debian):
  ```bash
  sudo apt-get install -y libx11-dev libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev pkg-config libssl-dev libgtk-3-dev libayatana-appindicator3-dev libxdo-dev
  ```

## Local Workflow & Quality Gates

All pull requests must pass formatting, strict linting, and the full zero-mock unit and integration test suite:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Adding a URL Accuracy Test Case

When reporting or fixing a false positive (a functional link parameter stripped) or a missed tracker / redirect wrapper:

1. Inspect behavior first using:
   ```bash
   cargo run -- explain "https://example.com/path?param=value"
   ```
2. Add a deterministic case to `tests/fixtures/url_corpus.json` with exact `input`, `expected`, and `expect_changed`.
3. Prefer generalized morphological, cryptographic, structural, or factor-graph fixes before adding a domain prior. Always verify against existing collision traps in `url_corpus.json` and keep strict parsed-hostname scoping so `@` userinfo and `//` path confusion remain immune.

## Code Standards

- **Zero mocks in tests:** Use real local HTTP servers, in-memory clipboard/notifier backends, and temporary filesystem directories.
- **Keep hot paths allocation-free:** Reuse `crate::core::text::with_lower_ascii` and document Big-O time and auxiliary space complexity on public functions.
- **Cross-platform parity:** Avoid platform-specific assumptions in `src/intelligence/` and test Windows, macOS, and Linux impacts.
