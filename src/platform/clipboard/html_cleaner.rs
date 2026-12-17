use crate::core::text::has_http_scheme_prefix;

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

                        if has_http_scheme_prefix(&decoded_url).is_some() {
                            if let Some(cleaned) = clean_url_fn(&decoded_url) {
                                if cleaned != decoded_url {
                                    let encoded = encode_html_attr(&cleaned);
                                    out.push_str(&html[cursor..val_start]);
                                    out.push_str(&encoded);
                                    cursor = val_end;
                                    changed_any = true;
                                }
                            }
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
}
