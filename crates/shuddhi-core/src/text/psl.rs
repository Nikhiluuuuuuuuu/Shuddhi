use std::net::IpAddr;

/// Result of splitting a normalized hostname into its `(registrable_domain, registrable_label, public_suffix)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtldParts {
    pub etld_plus_one: String,
    pub registrable_label: String,
    pub public_suffix: String,
}

/// Normalizes a host string to lowercase ASCII (with IDNA/Punycode support via Mozilla PSL),
/// stripping optional port brackets and trailing dot.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(|host|)
pub fn normalize_host_ascii(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('[')
        && let Some(end_bracket) = trimmed.find(']')
    {
        return trimmed[1..end_bracket].to_ascii_lowercase();
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.to_string();
    }
    // Strip optional `:port` on `host:port` (when not an IPv6 literal).
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    let clean = without_port.trim().trim_end_matches('.');
    if let Some(info) = psl2::analyze(clean) {
        return info.as_ascii().to_owned();
    }
    clean.to_ascii_lowercase()
}

/// Extracts the full Mozilla Public Suffix List `eTLD+1` (registrable domain) for `host`.
///
/// Handles all ICANN, wildcard (`*.ck`), negation (`!www.ck`), private multi-tenant
/// (`github.io`, `s3.amazonaws.com`, `cloudfront.net`), and IDNA/Punycode domains.
///
/// Time Complexity:  O(|host|) trie traversal with zero heap regex
/// Space Complexity: O(|host|)
pub fn extract_etld_plus_one(host: &str) -> String {
    let norm = normalize_host_ascii(host);
    if norm.is_empty() {
        return norm;
    }
    if norm.parse::<IpAddr>().is_ok() {
        return norm;
    }
    if let Some(parts) = split_etld_plus_one(&norm) {
        parts.etld_plus_one
    } else {
        norm
    }
}

/// Splits a host into `(etld_plus_one, registrable_label, public_suffix)` using Mozilla PSL (`psl2`).
///
/// Returns `None` for single-label hosts (`localhost`), IP literals, or bare public suffixes (`co.uk`).
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(|host|)
pub fn split_etld_plus_one(host: &str) -> Option<EtldParts> {
    let norm = normalize_host_ascii(host);
    if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
        return None;
    }

    let info = psl2::analyze(&norm)?;
    let reg_domain = info.registrable_domain()?;
    let registrable_label = reg_domain.split('.').next()?.to_owned();

    Some(EtldParts {
        etld_plus_one: reg_domain.to_owned(),
        registrable_label,
        public_suffix: info.suffix().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psl_etld_plus_one_handles_mobile_regional_tenants_wildcards_and_lookalikes() {
        assert_eq!(extract_etld_plus_one("m.youtube.com"), "youtube.com");
        assert_eq!(extract_etld_plus_one("www.amazon.co.uk"), "amazon.co.uk");
        assert_eq!(extract_etld_plus_one("l.instagram.com"), "instagram.com");
        assert_eq!(
            extract_etld_plus_one("myblog.github.io"),
            "myblog.github.io"
        );
        assert_eq!(
            extract_etld_plus_one("amazon.com.evil.example"),
            "evil.example"
        );
        assert_eq!(extract_etld_plus_one("127.0.0.1"), "127.0.0.1");
        assert_eq!(extract_etld_plus_one("localhost"), "localhost");

        // Full PSL rules: private suffixes (`cloudfront.net`, `s3.us-east-1.amazonaws.com`),
        // wildcard (`*.ck`), exception (`!www.ck`), and IDNA Punycode normalization.
        assert_eq!(
            extract_etld_plus_one("cdn.d111111abcdef8.cloudfront.net"),
            "d111111abcdef8.cloudfront.net"
        );
        assert_eq!(extract_etld_plus_one("sub.example.ck"), "sub.example.ck");
        assert_eq!(extract_etld_plus_one("a.www.ck"), "www.ck");
        assert_eq!(
            extract_etld_plus_one("Shop.Münich.example.de"),
            "example.de"
        );
        assert!(split_etld_plus_one("co.uk").is_none());
    }
}
