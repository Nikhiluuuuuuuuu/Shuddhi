use url::Url;

use super::ascii_fast::{escape_tolerant_url_tail, has_http_scheme_prefix};
use super::hygiene::strip_invisible_unicode_watermarks;

/// Byte-indexed span of an HTTP/HTTPS URL inside arbitrary text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlSpan {
    pub start: usize,
    pub end: usize,
}

/// Checks if the entire trimmed text represents a single valid HTTP/HTTPS URL,
/// including pasted URLs containing unescaped spaces/pipes inside path/query values.
///
/// Time Complexity:  O(N) where N = text.len()
/// Space Complexity: O(N) for URL parsing buffer
pub fn extract_standalone_url(text: &str) -> Option<UrlSpan> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\n' | '\r')) {
        return None;
    }
    let _scheme_len = has_http_scheme_prefix(trimmed)?;

    let has_whitespace = trimmed.chars().any(char::is_whitespace);
    let (sanitized_trimmed, _) = strip_invisible_unicode_watermarks(trimmed);
    let trimmed_eval = sanitized_trimmed.as_str();
    let scheme_len_eval = has_http_scheme_prefix(trimmed_eval)?;
    if !has_whitespace {
        Url::parse(trimmed_eval).ok()?;
    } else {
        // Accept raw unescaped query/path spaces, brackets, and pipes only when the text does not
        // contain a second whitespace-delimited URL or pre-query sentence break.
        let after_scheme = &trimmed_eval[scheme_len_eval..];
        if has_whitespace_separated_http(after_scheme)
            || has_sentence_break_outside_query(trimmed_eval)
        {
            return None;
        }
        let path_or_query_start = after_scheme
            .find(['/', '?', '#'])
            .map(|i| scheme_len_eval + i)?;
        let first_ws = trimmed_eval.find(char::is_whitespace)?;
        let last_ws = trimmed_eval.rfind(char::is_whitespace)?;
        let after_last_ws_has_param = trimmed_eval[last_ws..].contains('=');
        let in_text_fragment = trimmed_eval[..last_ws].contains("#:~:text=");
        if first_ws < path_or_query_start || (!after_last_ws_has_param && !in_text_fragment) {
            return None;
        }
        let head = &trimmed_eval[..path_or_query_start];
        let tail = escape_tolerant_url_tail(&trimmed_eval[path_or_query_start..]);
        let candidate = format!("{head}{tail}");
        let parsed = Url::parse(&candidate).ok()?;
        let host = parsed.host_str()?;
        if !(host.contains('.') || host == "localhost" || host.contains(':')) {
            return None;
        }
    }

    let leading = text.len() - text.trim_start().len();
    Some(UrlSpan {
        start: leading,
        end: leading + trimmed.len(),
    })
}

/// Scans arbitrary text for all valid HTTP/HTTPS URLs in a single linear pass.
///
/// Handles Markdown balanced parentheses (`[label](https://en.wikipedia.org/wiki/Rust_(lang)?utm=1)`),
/// angle-bracket delimiters, and strips trailing sentence punctuation without regex overhead.
///
/// Time Complexity:  O(N) across text bytes (linear scan; bounded URL parse validation)
/// Space Complexity: O(K) where K is the number of discovered URL spans
pub fn scan_http_urls(text: &str) -> Vec<UrlSpan> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let scheme_len = match match_http_scheme_at(bytes, i) {
            Some(len) => len,
            None => {
                i += 1;
                continue;
            }
        };

        // Ensure scheme starts at a token boundary (start, whitespace, or delimiter like `(` `<` `"` `'`).
        if i > 0 && !is_valid_prefix_boundary(text[..i].chars().next_back()) {
            i += 1;
            continue;
        }

        let mut end = i + scheme_len;
        let mut paren_depth: i32 = 0;
        let mut bracket_depth: i32 = 0;

        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_whitespace() || matches!(b, b'<' | b'>' | b'"' | b'`' | b'\0') {
                break;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                if paren_depth == 0 {
                    // Closing delimiter of Markdown `[text](url)` or parenthetical remark.
                    break;
                }
                paren_depth -= 1;
            } else if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                if bracket_depth == 0 {
                    // Closing delimiter of bracket-wrapped URL `[https://...]`, whereas `c[0]=...` stays inside.
                    break;
                }
                bracket_depth -= 1;
            }
            end += 1;
        }

        // Trim trailing sentence punctuation (e.g. `https://a.com?x=1.`)
        while end > i + scheme_len {
            let last = bytes[end - 1];
            if matches!(last, b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'') {
                end -= 1;
            } else {
                break;
            }
        }

        if end > i + scheme_len {
            let raw_candidate = &text[i..end];
            let (clean_candidate, _) = strip_invisible_unicode_watermarks(raw_candidate);
            if let Ok(parsed) = Url::parse(&clean_candidate)
                && matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some()
            {
                spans.push(UrlSpan { start: i, end });
                i = end;
                continue;
            }
        }

        i += scheme_len;
    }

    spans
}

/// Replaces non-overlapping byte spans in a single sequential allocation.
///
/// Precondition: `replacements` must be strictly ascending and non-overlapping.
/// Time Complexity:  O(N + M) where N = text.len() and M = total replacement length
/// Space Complexity: O(N + M)
pub fn replace_url_spans(text: &str, replacements: &[(UrlSpan, String)]) -> String {
    if replacements.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (span, replacement) in replacements {
        if span.start < cursor || span.end > text.len() || span.start > span.end {
            continue;
        }
        out.push_str(&text[cursor..span.start]);
        out.push_str(replacement);
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn match_http_scheme_at(bytes: &[u8], idx: usize) -> Option<usize> {
    let rem = bytes.get(idx..)?;
    if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"https://") {
        Some(8)
    } else if rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"http://") {
        Some(7)
    } else {
        None
    }
}

fn is_valid_prefix_boundary(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => {
            c.is_whitespace()
                || matches!(
                    c,
                    '(' | '[' | '{' | '<' | '"' | '\'' | '`' | '=' | ':' | ',' | ';'
                )
        }
    }
}

fn has_whitespace_separated_http(after_scheme: &str) -> bool {
    let bytes = after_scheme.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_whitespace() {
            let rest = &bytes[idx + 1..];
            if (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"http://"))
                || (rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"https://"))
            {
                return true;
            }
        }
    }
    false
}

fn has_sentence_break_outside_query(trimmed: &str) -> bool {
    let query_start = trimmed.find('?');
    let mut search_from = 0usize;
    while let Some(rel) = trimmed[search_from..].find(". ") {
        let pos = search_from + rel;
        let in_query = query_start.is_some_and(|q| pos > q);
        if !in_query && !trimmed[pos + 2..].contains('=') {
            return true;
        }
        search_from = pos + 2;
    }
    false
}
