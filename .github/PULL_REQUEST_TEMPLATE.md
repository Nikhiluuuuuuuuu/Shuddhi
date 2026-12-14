## Summary

- What does this change do?
- Why is this change needed?

## Checklist

- [ ] `cargo fmt --check` passes cleanly
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings
- [ ] `cargo test --all-targets` passes (zero mocks; real deterministic cases added in `tests/`)
- [ ] Preserved strict parsed-hostname scoping and signed/auth URL survival invariants
