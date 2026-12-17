use url::Url;

use crate::intelligence::guardrails::auth_oauth::{
    url_has_auth_context, url_has_transactional_context,
};
use crate::intelligence::guardrails::crypto_signed::url_has_signed_context;
use crate::intelligence::unwrapper::redirect_decoder::is_structural_redirect_endpoint;

use super::clean_probe::is_probable_shortlink;

/// Identifies whether a URL is a safe candidate for cookieless, referer-free active hop resolution.
///
/// Covers public shortlinks AND unfamiliar short-code/bounce domains without maintaining exhaustive
/// host blacklists, while strictly excluding signed, authenticated, or transactional endpoints.
///
/// Time Complexity:  O(P + |path|)
/// Space Complexity: O(P)
pub fn is_blackbox_redirect_candidate(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() || url.path().contains("//") {
        return false;
    }
    if url_has_transactional_context(url.path()) {
        return false;
    }

    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context(&pairs) || url_has_auth_context(url.path(), &pairs) {
        return false;
    }

    if is_probable_shortlink(url) {
        return true;
    }

    let lower_host = host.to_ascii_lowercase();
    let path = url.path().trim_matches('/');
    if is_structural_redirect_endpoint(&lower_host, url.path()) {
        return true;
    }

    // Detect unfamiliar opaque shortlinks (`go.example.com/aB3d9`, `lnk.to/xyz`) via compact token shape.
    let shortener_sub = lower_host.starts_with("go.")
        || lower_host.starts_with("lnk.")
        || lower_host.starts_with("shr.")
        || lower_host.starts_with("trk.")
        || lower_host.starts_with("click.")
        || lower_host.starts_with("url.");
    let has_single_compact_code = !path.is_empty()
        && !path.contains('/')
        && (3..=16).contains(&path.len())
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && path
            .bytes()
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        && url.query().is_none();

    shortener_sub && has_single_compact_code
}

/// Extracts client-side soft redirects from `<meta http-equiv="refresh">` or static JS redirects
/// (`window.location.replace(...)`, `location.href = "..."`).
///
/// Time Complexity:  O(|html|) bounded head slice
/// Space Complexity: O(1) besides returned `Url`
pub fn extract_html_soft_redirect(html: &str, base_url: &Url) -> Option<Url> {
    let head = &html[..html.len().min(32_768)];
    let lower = head.to_ascii_lowercase();

    if let Some(meta_url) = extract_meta_refresh_url(head, &lower, base_url) {
        return Some(meta_url);
    }

    extract_static_js_redirect(head, &lower, base_url)
}

fn extract_meta_refresh_url(orig: &str, lower: &str, base_url: &Url) -> Option<Url> {
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("<meta") {
        let start = cursor + rel;
        let end = lower[start..].find('>')? + start;
        cursor = end + 1;
        let tag_low = &lower[start..end];
        let tag_orig = &orig[start..end];
        if !(tag_low.contains("http-equiv") && tag_low.contains("refresh")) {
            continue;
        }
        let content_pos = tag_low.find("content=")?;
        let val_start = content_pos + 8;
        let quote = *tag_orig.as_bytes().get(val_start)?;
        if !matches!(quote, b'"' | b'\'') {
            continue;
        }
        let rest = &tag_orig[val_start + 1..];
        let close = rest.find(quote as char)?;
        let content_val = &rest[..close];
        let content_low = content_val.to_ascii_lowercase();
        if let Some(url_idx) = content_low.find("url=") {
            let target_raw = content_val[url_idx + 4..]
                .trim()
                .trim_matches(|c| matches!(c, '\'' | '"'));
            if let Ok(resolved) = base_url.join(target_raw)
                && matches!(resolved.scheme(), "http" | "https")
                && &resolved != base_url
            {
                return Some(resolved);
            }
        }
    }
    None
}

fn extract_static_js_redirect(orig: &str, lower: &str, base_url: &Url) -> Option<Url> {
    for marker in [
        "window.location.replace(",
        "location.replace(",
        "window.location.assign(",
        "window.location.href=",
        "window.location.href =",
        "location.href=",
        "location.href =",
        "window.location=",
        "window.location =",
    ] {
        if let Some(pos) = lower.find(marker) {
            let after = orig[pos + marker.len()..].trim_start();
            let quote = after.bytes().next()?;
            if matches!(quote, b'"' | b'\'') {
                let rest = &after[1..];
                if let Some(end_q) = rest.find(quote as char) {
                    let candidate = rest[..end_q].trim();
                    if let Ok(resolved) = base_url.join(candidate)
                        && matches!(resolved.scheme(), "http" | "https")
                        && &resolved != base_url
                    {
                        return Some(resolved);
                    }
                }
            }
        }
    }
    None
}
