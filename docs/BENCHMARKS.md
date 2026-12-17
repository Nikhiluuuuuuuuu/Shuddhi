# Shuddhi Empirical Benchmarks & Verification Methodology

## 1. Benchmark Architecture & Stratified Corpus (`shuddhi-bench`)

Shuddhi evaluates accuracy, zero-breakage safety, and latency deterministically across **10,773 stratified URLs** (`15,242` parameter-level decisions) combining:

1. Hand-curated fixtures in `tests/fixtures/url_corpus.json` (e-commerce variants across Amazon US/IN/DE/JP, Flipkart, AliExpress, eBay; OAuth2/PKCE & Microsoft Entra ID; AWS SigV4, GCS V4, Azure SAS, Discord CDN, Imgix, Cloudinary signed URLs; CNAME/JWT/Base64 email click wrappers; Medium Friend Links; IDN homographs; and SPA `#L10-L25` / `#json=` fragments).
2. Deterministic combinatorial generation across **9 isolated risk categories** inside `crates/shuddhi-bench/src/lib.rs`.
3. A local differential HTTP/DOM oracle (`scripts/playwright_oracle/oracle.mjs --mode local-matrix`) verifying HTTP status, `<title>`, `<h1>`, and normalized DOM text equivalence across `rawUrl` vs `cleanedUrl`.

**Scoring Metric:** Asymmetric $F_{0.25}$ weights precision $16\times$ heavier than recall ($\beta = 0.25$) because stripping a single legitimate functional, OAuth, or cryptographic signature parameter degrades site integrity far worse than missing an inert marketing query parameter.

---

## 2. Measured Results (10,773 Stratified URLs)

Measured with `cargo run -p shuddhi-bench --release --locked -- --fail-on-breakage --json` (`x86_64-pc-windows-msvc`, single-threaded timing loop):

| Engine / Baseline Model | Exact Full-URL Match | Precision | Recall | $F_{0.25}$ | Breakage Rate (Cases) | p50 / p95 / p99 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Shuddhi v0.5.0** | **10,773 / 10,773** | **100.00%** | **100.00%** | **1.0000** | **0.00% (0)** | **63.5 µs / 135.6 µs / 198.5 µs** |
| ClearURLs (Static Ruleset Model)* | 5,345 / 10,773 | 87.79% | 59.68% | 0.8542 | 25.36% (2,732) | — |
| AdGuard (`$removeparam` Model)* | 5,092 / 10,773 | 80.33% | 63.67% | 0.7912 | 33.34% (3,592) | — |
| Brave (Static `query_filter` Model)* | 5,345 / 10,773 | 87.82% | 59.54% | 0.8543 | 25.32% (2,728) | — |
| Naive UTM/ClickID Blocklist* | — | 87.34% | 45.60% | — | 9.37% | — |

*\*Note on comparison scope: Baseline engines are deterministic static-ruleset models implemented directly in `crates/shuddhi-bench/src/lib.rs` representing global/static ClearURLs, AdGuard `$removeparam`, and Brave `query_filter` parameter lists without Shuddhi's Layer 1 HMAC/OAuth guardrails, Medium Friend-Link capability preservation, Layer 2 multi-format redirect unwrappers, or Layer 3 entropy/morphology scoring.*

Total elapsed time across all `10,773` cases: **`1,364.26 ms`**.

---

## 3. Stratified Category Breakdown (Shuddhi v0.5.0)

| Category | Cases | Exact Pass | Breakage Cases | What It Verifies |
| :--- | ---: | ---: | ---: | :--- |
| `auth_oauth` | 1,004 | 1,004 | 0 | OAuth2 PKCE, Entra ID, SAML, state/nonce preservation while stripping UTM add-ons |
| `cname_and_esp_wrappers` | 1,000 | 1,000 | 0 | JWT, Base64-JSON, Hex, Substack, Safelinks, and CNAME email click unwrapping |
| `corpus_edge_cases` | 99 | 99 | 0 | Real-world corner cases (Medium Friend Links, Flipkart/Amazon/BestBuy, Unicode, fragments) |
| `crypto_signed` | 1,016 | 1,016 | 0 | Atomic short-circuit protection for AWS SigV4, GCS V4, Azure SAS, Discord, Imgix, Cloudinary |
| `ecommerce_regional` | 1,215 | 1,215 | 0 | Regional stores (`amazon.*`, `flipkart.com`, `ebay.co.uk`, `aliexpress.com`, `bestbuy.com`) |
| `mixed_functional_plus_trackers` | 3,000 | 3,000 | 0 | Multi-domain functional query keys alongside stacked tracking parameters |
| `redirect_unwrapper` | 1,221 | 1,221 | 0 | Multi-hop redirect chains, AMP caches, Rakuten/CJ/Proofpoint wrappers |
| `social_identity_leak` | 1,218 | 1,218 | 0 | YouTube `si`/`pp`, Spotify `si`, X `s`/`t`, Instagram `igsh`, Reddit `share_id`, LinkedIn `lipi` |
| `spa_and_idn_hygiene` | 1,000 | 1,000 | 0 | Zero-width watermark stripping, SPA `#` fragment retention, mixed-script homograph alerts |

---

## 4. Local Differential DOM Oracle (`local-matrix`)

Verified with `node scripts/playwright_oracle/oracle.mjs --mode local-matrix` (`5 / 5` passed, `0%` breakage rate under `http-dom-oracle`, full Chromium live-web matrix scheduled in `.github/workflows/weekly-playwright-oracle.yml`):

1. `ecommerce_variant_preserved_trackers_stripped` — functional `th=Midnight` preserved, status `200`, title & DOM identical.
2. `oauth_pkce_pure_preserved_atomically` — PKCE challenge & state untouched, status `200`.
3. `oauth_pkce_strips_marketing_keeps_handshake` — `utm_source=app` stripped while PKCE handshake parameters remain intact.
4. `aws_signed_url_protected_atomically` — signed payload returns HTTP `200` (`utm_source=portal` inside HMAC signature stays intact).
5. `mixed_functional_article_id_preserved` — functional `id=42` preserved while `utm_source`, `gclid`, and `mc_cid` strip cleanly.

---

## 5. Reproducing Locally

```bash
cargo run -p shuddhi-bench --release --locked -- --fail-on-breakage --json
node scripts/playwright_oracle/oracle.mjs --mode local-matrix
```
