use std::net::IpAddr;

/// Result of splitting a normalized hostname into its `(registrable_domain, registrable_label, public_suffix)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtldParts {
    pub etld_plus_one: String,
    pub registrable_label: String,
    pub public_suffix: String,
}

/// Normalizes a host string to lowercase ASCII, stripping optional port brackets and trailing dot.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(|host|)
pub fn normalize_host_ascii(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('[') {
        if let Some(end_bracket) = trimmed.find(']') {
            return trimmed[1..end_bracket].to_ascii_lowercase();
        }
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.to_string();
    }
    // Strip optional `:port` on `host:port` (when not an IPv6 literal).
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    };
    without_port.to_ascii_lowercase()
}

/// Extracts the Public Suffix List `eTLD+1` (registrable domain) for `host`.
///
/// Examples:
/// - `m.youtube.com` -> `youtube.com`
/// - `www.amazon.co.uk` -> `amazon.co.uk`
/// - `l.instagram.com` -> `instagram.com`
/// - `myblog.github.io` -> `myblog.github.io`
/// - `amazon.com.evil.example` -> `evil.example`
/// - `127.0.0.1` / `localhost` -> unchanged
///
/// Time Complexity:  O(|host|)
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

/// Splits a host into `(etld_plus_one, registrable_label, public_suffix)` using Mozilla PSL rules.
///
/// Returns `None` for single-label hosts (`localhost`) or IP literals.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(|host|)
pub fn split_etld_plus_one(host: &str) -> Option<EtldParts> {
    let norm = normalize_host_ascii(host);
    if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
        return None;
    }

    let labels: Vec<&str> = norm.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }

    let suffix_len = match_public_suffix_label_count(&labels);
    if labels.len() <= suffix_len {
        let joined = labels.join(".");
        return Some(EtldParts {
            etld_plus_one: joined.clone(),
            registrable_label: labels[0].to_owned(),
            public_suffix: joined,
        });
    }

    let reg_idx = labels.len() - suffix_len - 1;
    let etld_plus_one = labels[reg_idx..].join(".");
    let registrable_label = labels[reg_idx].to_owned();
    let public_suffix = labels[reg_idx + 1..].join(".");

    Some(EtldParts {
        etld_plus_one,
        registrable_label,
        public_suffix,
    })
}

fn match_public_suffix_label_count(labels: &[&str]) -> usize {
    let n = labels.len();
    let last = labels[n - 1];
    let second = labels[n - 2];

    // Check 3-label and 4-label private / AWS / cloud public suffixes first.
    if n >= 4 {
        let fourth = labels[n - 4];
        let third = labels[n - 3];
        if is_four_label_public_suffix(fourth, third, second, last) {
            return 4;
        }
    }
    if n >= 3 {
        let third = labels[n - 3];
        if is_three_label_public_suffix(third, second, last) {
            return 3;
        }
    }

    // Check 2-label ICANN & multi-tenant PSL suffixes.
    if is_two_label_public_suffix(second, last) {
        return 2;
    }

    1
}

fn is_four_label_public_suffix(fourth: &str, third: &str, second: &str, last: &str) -> bool {
    matches!(
        (fourth, third, second, last),
        ("s3", _, "amazonaws", "com")
            | ("s3-website", _, "amazonaws", "com")
            | ("blob", "core", "windows", "net")
            | ("file", "core", "windows", "net")
    )
}

fn is_three_label_public_suffix(third: &str, second: &str, last: &str) -> bool {
    matches!(
        (third, second, last),
        ("s3", "amazonaws", "com")
            | ("execute-api", "amazonaws", "com")
            | ("azure", "edge", "net")
            | ("cdn", "ampproject", "org")
            | ("appspot", "l", "google")
            | ("co", "uk", "com")
            | ("nom", "za", "net")
    )
}

fn is_two_label_public_suffix(second: &str, last: &str) -> bool {
    // Explicit multi-tenant / private PSL suffixes isolating independent tenant origins.
    if matches!(
        (second, last),
        ("github", "io")
            | ("gitlab", "io")
            | ("bitbucket", "io")
            | ("pages", "dev")
            | ("workers", "dev")
            | ("vercel", "app")
            | ("netlify", "app")
            | ("herokuapp", "com")
            | ("fly", "dev")
            | ("onrender", "com")
            | ("appspot", "com")
            | ("web", "app")
            | ("firebaseapp", "com")
            | ("cloudfront", "net")
            | ("azurewebsites", "net")
            | ("readthedocs", "io")
            | ("glitch", "me")
            | ("replit", "dev")
            | ("blogspot", "com")
            | ("wordpress", "com")
            | ("eu", "org")
            | ("uk", "com")
            | ("us", "com")
            | ("de", "com")
            | ("jpn", "com")
            | ("eu", "com")
            | ("gb", "net")
            | ("uk", "net")
            | ("se", "net")
            | ("com", "be")
    ) {
        return true;
    }

    // Explicit recognized country-code second-level zones.
    if matches!(
        (second, last),
        ("co", "uk")
            | ("org", "uk")
            | ("ac", "uk")
            | ("gov", "uk")
            | ("ltd", "uk")
            | ("plc", "uk")
            | ("me", "uk")
            | ("net", "uk")
            | ("sch", "uk")
            | ("co", "jp")
            | ("ne", "jp")
            | ("or", "jp")
            | ("ac", "jp")
            | ("ad", "jp")
            | ("ed", "jp")
            | ("go", "jp")
            | ("gr", "jp")
            | ("lg", "jp")
            | ("co", "in")
            | ("net", "in")
            | ("org", "in")
            | ("ac", "in")
            | ("edu", "in")
            | ("gov", "in")
            | ("nic", "in")
            | ("res", "in")
            | ("com", "au")
            | ("net", "au")
            | ("org", "au")
            | ("edu", "au")
            | ("gov", "au")
            | ("asn", "au")
            | ("id", "au")
            | ("com", "br")
            | ("org", "br")
            | ("net", "br")
            | ("gov", "br")
            | ("edu", "br")
            | ("com", "cn")
            | ("net", "cn")
            | ("org", "cn")
            | ("gov", "cn")
            | ("edu", "cn")
            | ("com", "mx")
            | ("org", "mx")
            | ("gob", "mx")
            | ("edu", "mx")
            | ("net", "mx")
            | ("co", "kr")
            | ("ne", "kr")
            | ("or", "kr")
            | ("re", "kr")
            | ("pe", "kr")
            | ("go", "kr")
            | ("ac", "kr")
            | ("co", "nz")
            | ("net", "nz")
            | ("org", "nz")
            | ("govt", "nz")
            | ("ac", "nz")
            | ("co", "za")
            | ("org", "za")
            | ("net", "za")
            | ("gov", "za")
            | ("ac", "za")
            | ("co", "id")
            | ("or", "id")
            | ("ac", "id")
            | ("go", "id")
            | ("web", "id")
            | ("co", "th")
            | ("in", "th")
            | ("ac", "th")
            | ("go", "th")
            | ("or", "th")
            | ("co", "il")
            | ("org", "il")
            | ("ac", "il")
            | ("gov", "il")
            | ("co", "cr")
            | ("co", "ve")
            | ("com", "tr")
            | ("org", "tr")
            | ("net", "tr")
            | ("gov", "tr")
            | ("edu", "tr")
            | ("com", "ar")
            | ("org", "ar")
            | ("gov", "ar")
            | ("com", "sg")
            | ("org", "sg")
            | ("edu", "sg")
            | ("gov", "sg")
            | ("com", "tw")
            | ("org", "tw")
            | ("net", "tw")
            | ("edu", "tw")
            | ("gov", "tw")
            | ("com", "hk")
            | ("org", "hk")
            | ("edu", "hk")
            | ("gov", "hk")
            | ("net", "hk")
            | ("com", "sa")
            | ("com", "eg")
            | ("com", "co")
            | ("org", "co")
            | ("com", "pl")
            | ("org", "pl")
            | ("net", "pl")
            | ("edu", "pl")
            | ("gov", "pl")
            | ("com", "my")
            | ("org", "my")
            | ("edu", "my")
            | ("gov", "my")
            | ("com", "ph")
            | ("org", "ph")
            | ("gov", "ph")
            | ("com", "vn")
            | ("org", "vn")
            | ("gov", "vn")
            | ("com", "pe")
            | ("org", "pe")
            | ("com", "ng")
            | ("org", "ng")
            | ("gov", "ng")
            | ("com", "ua")
            | ("org", "ua")
            | ("net", "ua")
            | ("com", "ru")
            | ("org", "ru")
            | ("net", "ru")
            | ("com", "pk")
            | ("org", "pk")
            | ("com", "bd")
            | ("com", "gh")
            | ("co", "ke")
            | ("co", "tz")
            | ("co", "ug")
            | ("co", "zw")
            | ("com", "uy")
            | ("com", "ec")
            | ("com", "py")
            | ("com", "bo")
            | ("com", "gt")
            | ("com", "sv")
            | ("com", "hn")
            | ("com", "ni")
            | ("com", "pa")
            | ("com", "do")
            | ("com", "pr")
            | ("co", "ma")
            | ("com", "tn")
            | ("com", "dz")
            | ("com", "jo")
            | ("com", "kw")
            | ("com", "qa")
            | ("com", "bh")
            | ("com", "om")
            | ("com", "lb")
    ) {
        return true;
    }

    // Standard 2-char ccTLD institutional sub-zone fallback (e.g. `gov.xx`, `edu.xx`, `ac.xx`).
    last.len() == 2
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && matches!(
            second,
            "co" | "com" | "net" | "org" | "edu" | "gov" | "ac" | "mil" | "gob" | "govt"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psl_etld_plus_one_handles_mobile_regional_tenants_and_lookalikes() {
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
    }
}
