# Changelog

All notable changes to **Shuddhi** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
