# Intelligence Research: Achieving Near-100% URL Cleaning Accuracy Without Brittle Tracker Configs

## 1. Why Static Filter Lists & Naive ML Both Fail Alone

Traditional URL cleaners (**ClearURLs**, **AdGuard `$removeparam`**, **Brave `query_filter`**) maintain thousands of manually curated regular expressions and per-domain allowlists/blocklists. While predictable on known advertising networks, static lists break down on two fronts:

1. **Zero-Day & Randomized Link Decoration:** Peer-reviewed measurement in *PURL: Safe and Effective Sanitization of Link Decoration* (33rd USENIX Security Symposium, 2024) found link decoration tracking on nearly **73%** of tested top sites, while static blocklists caused major breakage on **9%** of sites versus **1%** for cross-layer semantic approaches (at **98.74%** accuracy). Similarly, *Measuring UID Smuggling in the Wild* (ACM IMC 2022, Randall et al. / UCSD & Brave) showed **>8%** of cross-site navigations smuggle user IDs through URLs and bounce redirects, demonstrating that random-looking hex hashes or timestamps cannot be distinguished from tracking IDs by single-URL entropy alone.
2. **Context-Overloaded Keys & Real-World Breakage Modes:** Browser/filter engineering insights (Brave `Query Filter` + `Debouncing` `debounce.json`/`clean-urls.json`, Apple Safari *Link Tracking Protection*, Firefox ETP, AdGuard/uBlock `$removeparam`, W3C PrivacyCG *Navigational-Tracking Mitigations*) expose critical pitfalls:
   - `?v=dQw4w9WgXcQ` is a mandatory video ID on `youtube.com/watch`, while `?si=...` or `?pp=...` on YouTube is share/playback attribution (and `?pp=keep_me` on `evil.example\www.youtube.com/watch` must never trigger YouTube rules).
   - Multi-parameter HMAC CDNs—AWS SigV4 (`X-Amz-*`), GCS (`X-Goog-*`), Azure SAS (`sv`/`se`/`sig`), Imgix (`s`), **Discord CDN (`ex`, `is`, `hm`)**, and **Meta/Facebook CDN (`oh`, `oe`, `_nc_*`, `stp`)**—break with HTTP 403/404 if *any* sibling parameter is stripped.
   - Generic bounce unwrapping on arbitrary domains (e.g. `validator.example.com/check?url=...`) breaks validators, bookmarklets, and share intents, requiring explicit structural bounce verification and full-URL cycle sets (`A -> A -> target`).
   - Wildcard tracking prefixes (`ref_*`) falsely strip valid identifiers such as `ref_id=INV-2026-8841`, and naive consonant heuristics misclassify expressions such as `expr=a=b=c`.
   - Transactional workflows (`/unsubscribe?email=...&mkt_tok=...`, `/cart?checkout[email]=...`) require intent-aware preservation.

---

## 2. Shuddhi's 5-Layer Local Intelligence Pipeline

```
Copied Text / URL
  │
  ▼
[Layer 2: Structural Unwrapper] ──► Unwraps AMP caches & URL-in-URL / Base64 redirect bounces (sparing OAuth & web archive tools)
  │
  ▼
[Layer 1: Zero-Breakage Guardrails] ──► Protects AWS/GCS/Azure signatures, OAuth/OIDC handshakes, E2EE #fragments, core functional keys
  │
  ▼
[Layer 5: On-Device Learned Memory] ──► O(1) lookup for past Undo overrides & Canonical Probe proofs
  │
  ▼
[Layer 3: Zero-Alloc 18-Feature ML Scorer] ──► < 50 µs logistic + interaction scoring (entropy, stack-tokenized morphology, Unix epoch/telemetry tuples, path/item-detail context)
  ├── Tracking   (p >= 0.62) ──► Stripped immediately (< 1 ms fast path; Pass-2 O(1) cached sibling propagation)
  ├── Functional (p <  0.36) ──► Preserved immediately (if p >= 0.20 on resource paths, queued for discovery!)
  └── Uncertain  (0.36..0.62) ──► Preserved safely on fast path + queued for 1-RTT Batch Clean-Probe
  │
  ▼
[Layer 4: 1-RTT Batch Clean-Probe & Parallel Isolation] (BalancedHybrid mode only; SSRF/auth blocked)
  ├── Hop-by-hop shortlink unwrapping (strips trackers from 302 Location BEFORE next request!)
  ├── Batch request strips ALL suspect keys in 1 RTT -> verifies HTTP Link header, <link rel="canonical">, og:url, JSON-LD & title
  └── If batch fails -> `std::thread::scope` fans out parallel individual probes sharing keep-alive TLS -> isolates & teaches Layer 5
```

### Information-Theoretic & Morphological Signals (Layer 3)
For every candidate `(host, path, key, value)`:
- **Shannon Entropy:** $H(V) = -\sum p_b \log_2 p_b$ (bits/byte) and total information content $L \cdot H(V)$ in a single $\mathcal{O}(L)$ zero-allocation pass.
- **Character-Class Transition Rate:** Separates human words/slugs from Base64/random IDs.
- **Zero-Alloc Key Morphology:** Stack-tokenized `snake_case`, `kebab-case`, and `camelCase` slices detect universal tracking grammar (`*_clid`, `utm_*`, `mtm_*`, `hsa_*`, `*Log*Uid`/`*Log*Id`, etc.) without heap vector churn.
- **Value Structural Signatures:** Detects Meta/Google/LinkedIn click-ID envelopes (`IwAR`, `Cj0K`, `EAIaIQ`, `ACoA`, `urn:li:`), Unix epoch click timestamps, telemetry tuples (`a.b.c.d`, `k,v,t`), UUIDs, long hex digests, dense Base64 blobs, and PII email leaks.
- **Second-Order Context Interactions:** Couples path specificity (`path_has_terminal_id`, `is_item_detail_path` for `/dp/...` & `/item/...`), sibling tracking evidence, and key ambiguity to separate `?s=rust+async` (search) from `/status/1892341?s=20&t=...` (share sheet) and `/search?keywords=sony` from `/dp/B09...?keywords=sony`.

---

## 3. Privacy-Preserving Clean-Probe & Self-Correction

1. **Zero Tracker Leakage:** When Layer 4 tests suspect parameters, it **never sends the tracking parameters**. It probes ONLY the stripped candidate URL cleanly (no cookies) and inspects 4 canonical signals (`HTTP Link` header, `<link rel="canonical">`, `<meta property="og:url">`, JSON-LD `"url"`) plus error-title soft-404 guards.
2. **1-RTT Batch Verification + Parallel Isolation:** Probing multiple unknown parameters takes **1 single HTTP request** when all are non-functional, and falls back to `std::thread::scope` parallel isolation only when a mix of functional and tracking parameters occurs.
3. **Hop-by-Hop Shortlink Sanitization:** Unlike standard HTTP clients that blindly follow `302 Location: https://site.com?utm_source=...&fbclid=...`, Shuddhi disables auto-redirects (`max_redirects(0)`), purifies every `Location` (including `/CL0/` AWS SES path redirects) locally *before* making the next request, and enforces strict SSRF guards blocking private IPs, localhost, intranet hosts, and signed/authenticated URLs.
4. **Instant Self-Correction via Undo:** Running `shuddhi undo` restores the raw text to the clipboard and writes a `UserUndoOverride -> Functional` record into Layer 5 with highest precedence, guaranteeing automated probing never overrides user intent.

---

## 4. `v0.5.0` Transport, QR, & Empirical Benchmark Hardening

- **Transport-Level RFC 9292 Binary HTTP (`message/bhttp`) Relay (`shuddhi-probe/src/oblivious.rs`):** Encapsulates minimal zero-cookie GET/HEAD probes using Binary HTTP framing over TLS (`https://` required for all non-loopback relays) or SOCKS5h. This hides client IPs from origin servers; it is explicitly documented as transport-layer BHTTP relay forwarding (not client-side RFC 9458 HPKE asymmetric key encapsulation).
- **Resilient Clipboard QR Decoding (`rqrr` + Adaptive Contrast Pass):** Combines white-alpha compositing and an adaptive min-max contrast stretch fallback in `qr_scanner.rs`, verified across low-contrast, bilinear screenshot-scaled, and perspective-skewed QR captures before running `CleaningEngine`.
- **Verified Empirical Benchmark (`docs/BENCHMARKS.md`):** Validated across **10,773 stratified URLs** achieving **$F_{0.25} = 1.0000$**, **100.00% precision**, **100.00% recall**, **`0.00%` breakage (`0` breakages)**, and **`198.5 µs` p99 latency**, with nightly rule updates gated through signed Ed25519 verification, URLBench zero-breakage assertions, and the differential DOM oracle.
