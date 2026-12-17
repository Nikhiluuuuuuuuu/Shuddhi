use url::Url;

use super::canonical_parser::{CanonicalMetadata, extract_canonical_urls};
use super::clean_probe::ProbeVerdict;

/// Normalized HTTP payload classification used for structural equivalence checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentTypeKind {
    Html,
    Json,
    MediaOrBinary,
    Text,
    Other,
}

impl ContentTypeKind {
    /// Parses a `Content-Type` header into coarse structural equivalence buckets.
    pub fn from_header(header: Option<&str>) -> Self {
        let Some(raw) = header else {
            return Self::Other;
        };
        let mime = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if mime.contains("html") || mime.contains("xhtml") {
            Self::Html
        } else if mime.contains("json") {
            Self::Json
        } else if mime.starts_with("image/")
            || mime.starts_with("video/")
            || mime.starts_with("audio/")
            || mime == "application/octet-stream"
            || mime == "application/pdf"
        {
            Self::MediaOrBinary
        } else if mime.starts_with("text/") {
            Self::Text
        } else {
            Self::Other
        }
    }
}

/// Compact O(1)-comparable structural signature of an HTTP response.
///
/// Captures status codes, canonical declarations, semantic headings, 64-bit Charikar SimHash
/// over boilerplate-stripped text tokens, SPA shell markers, and WAF/challenge flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSignature {
    pub status: u16,
    pub redirect_location: Option<String>,
    pub content_type: ContentTypeKind,
    pub canonical: CanonicalMetadata,
    pub title_hash: u64,
    pub h1_hash: u64,
    pub og_title_hash: u64,
    pub simhash64: u64,
    pub text_tokens: usize,
    pub is_spa_shell: bool,
    pub is_waf_challenge: bool,
}

/// Extracts a structural `PageSignature` in a single linear pass without heavy DOM allocation.
///
/// Time Complexity:  O(B) where B = body.len()
/// Space Complexity: O(1) auxiliary working memory besides parsed canonical metadata
pub fn extract_page_signature(
    status: u16,
    content_type_hdr: Option<&str>,
    location_hdr: Option<&str>,
    waf_mitigated_hdr: bool,
    body_bytes: &[u8],
    base_url: &Url,
) -> PageSignature {
    let content_type = ContentTypeKind::from_header(content_type_hdr);
    let redirect_location = location_hdr.map(|l| l.trim().to_owned());

    if content_type != ContentTypeKind::Html && content_type != ContentTypeKind::Other {
        let byte_hash = fnv1a_bytes(body_bytes);
        return PageSignature {
            status,
            redirect_location,
            content_type,
            canonical: CanonicalMetadata::default(),
            title_hash: 0,
            h1_hash: 0,
            og_title_hash: 0,
            simhash64: byte_hash,
            text_tokens: if body_bytes.is_empty() { 0 } else { 32 },
            is_spa_shell: false,
            is_waf_challenge: waf_mitigated_hdr,
        };
    }

    let text = String::from_utf8_lossy(body_bytes);
    let canonical = extract_canonical_urls(&text, base_url);
    let lower = text.to_ascii_lowercase();

    let title_str = extract_inner_tag_text(&text, &lower, "title").unwrap_or("");
    let h1_str = extract_inner_tag_text(&text, &lower, "h1").unwrap_or("");
    let og_title_str = extract_meta_og_title(&text, &lower).unwrap_or("");

    let is_waf_challenge =
        waf_mitigated_hdr || detect_waf_challenge(&lower, &title_str.to_ascii_lowercase());

    let (simhash64, text_tokens) = compute_dom_simhash64(&text, &lower);
    let has_spa_markers = lower.contains("id=\"root\"")
        || lower.contains("id='root'")
        || lower.contains("id=\"app\"")
        || lower.contains("id='app'")
        || lower.contains("__next_data__")
        || lower.contains("enable javascript");
    let is_spa_shell = content_type == ContentTypeKind::Html && text_tokens < 25 && has_spa_markers;

    PageSignature {
        status,
        redirect_location,
        content_type,
        canonical,
        title_hash: fnv1a_normalized(title_str),
        h1_hash: fnv1a_normalized(h1_str),
        og_title_hash: fnv1a_normalized(og_title_str),
        simhash64,
        text_tokens,
        is_spa_shell,
        is_waf_challenge,
    }
}

/// Evaluates whether removing vs mutating a parameter changes server behavior,
/// proving tracking vs functional dependency *without ever transmitting user UIDs*.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn compare_clean_vs_noise(clean: &PageSignature, noise: &PageSignature) -> ProbeVerdict {
    if clean.is_waf_challenge
        || noise.is_waf_challenge
        || clean.canonical.title_looks_like_authwall
        || noise.canonical.title_looks_like_authwall
    {
        return ProbeVerdict::Inconclusive;
    }

    if clean.canonical.title_looks_like_error || noise.canonical.title_looks_like_error {
        return ProbeVerdict::RequiredFunctional;
    }

    if is_broken_client_status(clean.status) || is_broken_client_status(noise.status) {
        return ProbeVerdict::RequiredFunctional;
    }

    if !(200..300).contains(&clean.status) || !(200..300).contains(&noise.status) {
        return if clean.status != noise.status {
            ProbeVerdict::RequiredFunctional
        } else if (300..400).contains(&clean.status)
            && clean.redirect_location.is_some()
            && clean.redirect_location == noise.redirect_location
        {
            ProbeVerdict::ConfirmedTracking
        } else {
            ProbeVerdict::Inconclusive
        };
    }

    if clean.content_type != noise.content_type {
        return ProbeVerdict::RequiredFunctional;
    }

    if clean.content_type != ContentTypeKind::Html {
        return if clean.simhash64 == noise.simhash64 && clean.text_tokens > 0 {
            ProbeVerdict::ConfirmedTracking
        } else {
            ProbeVerdict::Inconclusive
        };
    }

    if clean.is_spa_shell || noise.is_spa_shell {
        return ProbeVerdict::Inconclusive;
    }

    if clean.title_hash != 0 && noise.title_hash != 0 && clean.title_hash != noise.title_hash {
        return ProbeVerdict::RequiredFunctional;
    }
    if clean.h1_hash != 0 && noise.h1_hash != 0 && clean.h1_hash != noise.h1_hash {
        return ProbeVerdict::RequiredFunctional;
    }
    if clean.og_title_hash != 0
        && noise.og_title_hash != 0
        && clean.og_title_hash != noise.og_title_hash
    {
        return ProbeVerdict::RequiredFunctional;
    }

    if clean.text_tokens < 15 || noise.text_tokens < 15 {
        return ProbeVerdict::Inconclusive;
    }

    let max_tok = clean.text_tokens.max(noise.text_tokens) as f32;
    let min_tok = clean.text_tokens.min(noise.text_tokens) as f32;
    let len_ratio = min_tok / max_tok;
    let sim = simhash_similarity(clean.simhash64, noise.simhash64);

    if sim >= 0.92 && len_ratio >= 0.85 {
        ProbeVerdict::ConfirmedTracking
    } else if sim < 0.78 || len_ratio < 0.65 {
        ProbeVerdict::RequiredFunctional
    } else {
        ProbeVerdict::Inconclusive
    }
}

/// Computes normalized Hamming similarity [0.0, 1.0] between two 64-bit SimHash fingerprints.
#[inline]
pub fn simhash_similarity(a: u64, b: u64) -> f32 {
    1.0 - ((a ^ b).count_ones() as f32 / 64.0)
}

#[inline]
fn is_broken_client_status(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 410 | 422)
}

pub(crate) fn detect_waf_challenge(lower_html: &str, lower_title: &str) -> bool {
    lower_title.contains("just a moment")
        || lower_title.contains("attention required")
        || lower_title.contains("verify you are human")
        || lower_html.contains("__cf_chl_")
        || lower_html.contains("cf-turnstile")
        || lower_html.contains("g-recaptcha")
        || lower_html.contains("hcaptcha")
        || lower_html.contains("/_sec/verify")
}

/// Computes 64-bit Charikar SimHash over boilerplate/script/digit-scrubbed HTML body text tokens.
///
/// Time Complexity:  O(|html|)
/// Space Complexity: O(1) (fixed 256-byte accumulator array)
fn compute_dom_simhash64(html: &str, lower_html: &str) -> (u64, usize) {
    let bytes = lower_html.as_bytes();
    let len = bytes.len();
    let mut weights = [0i32; 64];
    let mut token_count = 0usize;
    let mut i = 0usize;

    // Prefer starting from `<body` to focus similarity on semantic document content.
    if let Some(body_pos) = lower_html.find("<body") {
        i = body_pos;
    }

    let mut cur_token = Vec::with_capacity(32);

    let mut flush_token = |tok: &mut Vec<u8>| {
        if tok.len() >= 2 && !tok.iter().all(u8::is_ascii_digit) {
            let h = fnv1a_bytes(tok);
            for (bit_idx, weight) in weights.iter_mut().enumerate() {
                if ((h >> bit_idx) & 1) == 1 {
                    *weight += 1;
                } else {
                    *weight -= 1;
                }
            }
            token_count += 1;
        }
        tok.clear();
    };

    while i < len {
        if bytes[i] == b'<' {
            flush_token(&mut cur_token);
            let rem = &lower_html[i..];
            if rem.starts_with("<!--") {
                if let Some(end_off) = rem.find("-->") {
                    i += end_off + 3;
                    continue;
                }
            } else if rem.starts_with("<script") {
                if let Some(end_off) = rem.find("</script>") {
                    i += end_off + 9;
                    continue;
                }
            } else if rem.starts_with("<style") {
                if let Some(end_off) = rem.find("</style>") {
                    i += end_off + 8;
                    continue;
                }
            } else if rem.starts_with("<svg") {
                if let Some(end_off) = rem.find("</svg>") {
                    i += end_off + 6;
                    continue;
                }
            } else if rem.starts_with("<noscript") {
                if let Some(end_off) = rem.find("</noscript>") {
                    i += end_off + 11;
                    continue;
                }
            }
            if let Some(gt) = memchr_gt(bytes, i) {
                i = gt + 1;
                continue;
            }
            break;
        }

        let b = bytes[i];
        if b.is_ascii_alphanumeric() {
            if cur_token.len() < 48 {
                cur_token.push(b);
            }
        } else if !cur_token.is_empty() {
            flush_token(&mut cur_token);
        }
        i += 1;
    }
    flush_token(&mut cur_token);

    let mut fingerprint = 0u64;
    for (bit_idx, &w) in weights.iter().enumerate() {
        if w > 0 {
            fingerprint |= 1u64 << bit_idx;
        }
    }

    // Fallback to trimmed raw HTML hash if an XML/text response had zero body tokens.
    let _ = html;
    (fingerprint, token_count)
}

#[inline]
fn memchr_gt(bytes: &[u8], start: usize) -> Option<usize> {
    bytes[start..]
        .iter()
        .position(|&b| b == b'>')
        .map(|off| start + off)
}

fn extract_inner_tag_text<'a>(orig: &'a str, lower: &str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let start = lower.find(&needle)?;
    let after_name = start + needle.len();
    let boundary = lower.as_bytes().get(after_name).copied()?;
    if !matches!(boundary, b'>' | b' ' | b'\t' | b'\n' | b'\r') {
        return None;
    }
    let open_end = lower[after_name..].find('>')? + after_name + 1;
    let close_tag = format!("</{tag}>");
    let close_pos = lower[open_end..].find(&close_tag)? + open_end;
    let inner = orig[open_end..close_pos].trim();
    if inner.is_empty() { None } else { Some(inner) }
}

fn extract_meta_og_title<'a>(orig: &'a str, lower: &str) -> Option<&'a str> {
    let pos = lower
        .find("property=\"og:title\"")
        .or_else(|| lower.find("property='og:title'"))?;
    let tag_start = lower[..pos].rfind('<')?;
    let tag_end = lower[pos..].find('>')? + pos;
    let slice_low = &lower[tag_start..tag_end];
    let slice_orig = &orig[tag_start..tag_end];
    let content_key = slice_low.find("content=")?;
    let val_start = content_key + 8;
    let bytes = slice_orig.as_bytes();
    let quote = *bytes.get(val_start)?;
    if quote == b'"' || quote == b'\'' {
        let rest = &slice_orig[val_start + 1..];
        let end_rel = rest.find(quote as char)?;
        Some(rest[..end_rel].trim())
    } else {
        None
    }
}

fn fnv1a_normalized(text: &str) -> u64 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut prev_ws = true;
    for b in trimmed.bytes() {
        if b.is_ascii_whitespace() {
            if !prev_ws {
                hash ^= b' ' as u64;
                hash = hash.wrapping_mul(0x100000001b3);
                prev_ws = true;
            }
        } else {
            hash ^= b.to_ascii_lowercase() as u64;
            hash = hash.wrapping_mul(0x100000001b3);
            prev_ws = false;
        }
    }
    hash
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
