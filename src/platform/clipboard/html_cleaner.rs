use url::Url;

use crate::core::model::{SecurityWarning, SecurityWarningKind};
use crate::core::text::{extract_etld_plus_one, has_http_scheme_prefix};

/// Rewrites `href="..."` / `href='...'` URLs inside clipboard HTML payloads using `clean_url_fn`,
/// preserving formatting, tags, and link labels while properly HTML-encoding `&`.
///
/// Returns `Some(updated_html)` only if at least one `href` URL actually changed.
///
/// Time Complexity:  O(|html|) linear scan + O(U) per rewritten href
/// Space Complexity: O(|html|)
pub fn clean_html_hyperlinks<F>(html: &str, mut clean_url_fn: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let lower = html.to_ascii_lowercase();
    if !lower.contains("href") || !lower.contains("://") {
        return None;
    }

    let bytes = html.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    let mut changed_any = false;
    let mut i = 0usize;

    while i + 5 < lower_bytes.len() {
        // Match `href` preceded by whitespace (an attribute inside a tag).
        if &lower_bytes[i..i + 4] == b"href" && i > 0 && lower_bytes[i - 1].is_ascii_whitespace() {
            let mut j = i + 4;
            while j < lower_bytes.len() && lower_bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < lower_bytes.len() && lower_bytes[j] == b'=' {
                j += 1;
                while j < lower_bytes.len() && lower_bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    let val_start = j + 1;
                    if let Some(rel_end) = html[val_start..].find(quote as char) {
                        let val_end = val_start + rel_end;
                        let raw_attr = &html[val_start..val_end];
                        let decoded_url = decode_html_entities(raw_attr.trim());

                        if has_http_scheme_prefix(&decoded_url).is_some()
                            && let Some(cleaned) = clean_url_fn(&decoded_url)
                            && cleaned != decoded_url
                        {
                            let encoded = encode_html_attr(&cleaned);
                            out.push_str(&html[cursor..val_start]);
                            out.push_str(&encoded);
                            cursor = val_end;
                            changed_any = true;
                        }
                        i = val_end + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    if !changed_any {
        return None;
    }
    out.push_str(&html[cursor..]);
    Some(out)
}

/// Inspects HTML `<a href="...">visible</a>` anchors and emits `VisibleHrefMismatch` warnings
/// when anchor text presents a deceptive URL or domain whose `eTLD+1` mismatches the true `href` target.
///
/// Time Complexity:  O(|html|)
/// Space Complexity: O(|html|)
pub fn inspect_html_hyperlink_spoofs(html: &str) -> Vec<SecurityWarning> {
    let lower = html.to_ascii_lowercase();
    if !lower.contains("<a") || !lower.contains("href") {
        return Vec::new();
    }

    let mut warnings = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel_a) = lower[search_from..].find("<a") {
        let a_start = search_from + rel_a;
        let Some(next_ch) = html[a_start + 2..].chars().next() else {
            break;
        };
        if !next_ch.is_whitespace() {
            search_from = a_start + 2;
            continue;
        }
        let Some(rel_tag_end) = html[a_start..].find('>') else {
            break;
        };
        let tag_end = a_start + rel_tag_end;
        let attrs = &html[a_start..tag_end];
        let Some(rel_close) = lower[tag_end + 1..].find("</a>") else {
            search_from = tag_end + 1;
            continue;
        };
        let close_start = tag_end + 1 + rel_close;
        let inner_html = &html[tag_end + 1..close_start];
        search_from = close_start + 4;

        let Some(href_raw) = extract_href_attr(attrs) else {
            continue;
        };
        let href_url_str = decode_html_entities(href_raw.trim());
        let Ok(href_url) = Url::parse(&href_url_str) else {
            continue;
        };
        let Some(href_host) = href_url.host_str() else {
            continue;
        };
        let href_etld = extract_etld_plus_one(href_host);

        let visible_plain = strip_html_tags(inner_html);
        if let Some(claimed_host) = extract_visible_domain_claim(&visible_plain) {
            let claimed_etld = extract_etld_plus_one(&claimed_host);
            if !claimed_etld.is_empty() && !claimed_etld.eq_ignore_ascii_case(&href_etld) {
                let warn = SecurityWarning {
                    kind: SecurityWarningKind::VisibleHrefMismatch,
                    host: href_host.to_owned(),
                    summary: format!(
                        "Link label claims '{claimed_etld}' but href points to '{href_etld}'"
                    ),
                };
                if !warnings.contains(&warn) {
                    warnings.push(warn);
                }
            }
        }
    }

    warnings
}

fn extract_href_attr(attrs: &str) -> Option<&str> {
    let lower = attrs.to_ascii_lowercase();
    let bytes = attrs.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 5 < lower_bytes.len() {
        if &lower_bytes[i..i + 4] == b"href" && i > 0 && lower_bytes[i - 1].is_ascii_whitespace() {
            let mut j = i + 4;
            while j < lower_bytes.len() && lower_bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < lower_bytes.len() && lower_bytes[j] == b'=' {
                j += 1;
                while j < lower_bytes.len() && lower_bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j] as char;
                    let start = j + 1;
                    if let Some(end_rel) = attrs[start..].find(quote) {
                        return Some(&attrs[start..start + end_rel]);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn strip_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    decode_html_entities(&out)
}

fn extract_visible_domain_claim(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if has_http_scheme_prefix(trimmed).is_some()
        && let Ok(parsed) = Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        return Some(host.to_owned());
    }
    let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.contains('.')
        && !host_part.starts_with('.')
        && !host_part.ends_with('.')
        && host_part.len() >= 4
        && host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        let tld = host_part
            .split(':')
            .next()
            .unwrap_or(host_part)
            .rsplit('.')
            .next()
            .unwrap_or("");
        if tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Some(host_part.to_owned());
        }
    }
    None
}

fn decode_html_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn encode_html_attr(url: &str) -> String {
    let mut out = String::with_capacity(url.len() + 8);
    for ch in url.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_html_href_attributes_preserving_entities_and_labels() {
        let html = r#"<p>Read <a href="https://example.org/post?id=42&amp;utm_source=slack&amp;fbclid=IwAR123" target="_blank">this guide</a> or <a href='mailto:hi@example.org'>email</a>.</p>"#;
        let cleaned = clean_html_hyperlinks(html, |u| {
            if u == "https://example.org/post?id=42&utm_source=slack&fbclid=IwAR123" {
                Some("https://example.org/post?id=42".to_owned())
            } else {
                None
            }
        })
        .unwrap();

        assert_eq!(
            cleaned,
            r#"<p>Read <a href="https://example.org/post?id=42" target="_blank">this guide</a> or <a href='mailto:hi@example.org'>email</a>.</p>"#
        );
    }

    #[test]
    fn detects_visible_domain_versus_href_mismatch_without_flagging_matching_links() {
        let spoof = r#"<p>Verify at <a href="https://phish.evil.example/login">https://paypal.com/security</a></p>"#;
        let warnings = inspect_html_hyperlink_spoofs(spoof);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].kind, SecurityWarningKind::VisibleHrefMismatch);

        let safe = r#"<p><a href="https://docs.github.com/en/actions">github.com/en/actions</a> and <a href="https://example.org">click here</a></p>"#;
        assert!(inspect_html_hyperlink_spoofs(safe).is_empty());
    }
}
