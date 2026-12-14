# Security Policy

## Reporting a Vulnerability

Shuddhi operates directly on clipboard contents and, when `BalancedHybrid` mode is active, performs stripped Clean-Probe HTTP verification requests. If you discover a security or privacy vulnerability (such as SSRF bypass, scheme smuggling during redirect unwrapping, tracker leakage during Clean-Probe, or unsafe path handling), please report it privately rather than opening a public issue:

- **Email:** `nikhilsai384@gmail.com`
- **GitHub Security Advisories:** Use the **Security -> Advisories -> Report a vulnerability** tab on [`Nikhiluuuuuuuuu/shuddhi`](https://github.com/Nikhiluuuuuuuuu/shuddhi/security/advisories).

Please include a minimal reproduction URL or payload, affected OS/version, and expected vs. observed output.

## Built-In Security & Privacy Guarantees

- **Strict Scheme Allowlist:** Redirect unwrapping strictly allows only `http://` and `https://` destinations (`javascript:`, `java%09script:`, `vbscript:`, `data:`, `file://`, and `blob:` payloads are never promoted to top-level URLs).
- **Parsed-Hostname Rule Scoping:** Domain priors evaluate exclusively against parsed `url.host_str()`, blocking `https://victim.com@attacker.example` userinfo and `//` path confusion spoofing.
- **Zero-UID Clean-Probe (StrictOffline Available):** Clean-Probe never sends suspect tracking tokens, strips `Set-Cookie`/`Authorization`, blocks private/loopback/link-local/RFC1918/metadata IP ranges, and refuses authenticated, signed, or transactional endpoints.
