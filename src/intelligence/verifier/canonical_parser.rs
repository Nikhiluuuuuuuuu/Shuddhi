use url::Url;

/// Canonical URL and page-health declarations extracted from HTTP headers and HTML `<head>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanonicalMetadata {
    pub link_canonical: Option<Url>,
    pub og_url: Option<Url>,
    pub json_ld_url: Option<Url>,
    pub title_looks_like_error: bool,
    pub title_looks_like_authwall: bool,
}

impl CanonicalMetadata {
    /// Returns the highest-precedence canonical URL discovered.
    pub fn best_canonical(&self) -> Option<&Url> {
        self.link_canonical
            .as_ref()
            .or(self.og_url.as_ref())
            .or(self.json_ld_url.as_ref())
    }
}

/// Parses an RFC 8288 HTTP `Link` response header for `rel="canonical"`.
///
/// Example: `Link: <https://example.com/post>; rel="canonical"`
///
/// Time Complexity:  O(|header_value|)
/// Space Complexity: O(|header_value|)
pub fn parse_http_link_canonical(header_value: &str, base_url: &Url) -> Option<Url> {
    for part in header_value.split(',') {
        let mut segments = part.split(';');
        let uri_part = segments.next()?.trim();
        let is_canonical = segments.any(|param| {
            let p = param.trim().to_ascii_lowercase();
            p == "rel=canonical"
                || p == "rel=\"canonical\""
                || p == "rel='canonical'"
                || (p.starts_with("rel=") && p.contains("canonical"))
        });
        if is_canonical && uri_part.starts_with('<') && uri_part.ends_with('>') {
            let inner = &uri_part[1..uri_part.len() - 1];
            if let Ok(resolved) = base_url.join(inner.trim()) {
                return Some(resolved);
            }
        }
    }
    None
}

/// Scans an HTML head slice in linear time for `<link rel="canonical">`, `<meta property="og:url">`,
/// `<script type="application/ld+json">` `"url"`, and soft-404 `<title>` indicators.
///
/// Stops scanning at `</head>` or `<body>` so large documents never incur full-DOM parsing cost.
///
/// Time Complexity:  O(B) where B = min(|html|, head_end)
/// Space Complexity: O(1) auxiliary working memory besides extracted URL strings
pub fn extract_canonical_urls(html: &str, base_url: &Url) -> CanonicalMetadata {
    let lower = html.to_ascii_lowercase();
    let head_slice_end = lower
        .find("</head>")
        .or_else(|| lower.find("<body"))
        .unwrap_or(html.len());
    let head_orig = &html[..head_slice_end];
    let head_low = &lower[..head_slice_end];

    let title = extract_title_lower(head_low);
    let mut meta = CanonicalMetadata {
        title_looks_like_error: title.map(is_error_title).unwrap_or(false),
        title_looks_like_authwall: title.map(is_authwall_title).unwrap_or(false),
        ..Default::default()
    };
    let mut cursor = 0usize;

    while let Some(rel_start) = head_low[cursor..].find('<') {
        let tag_start = cursor + rel_start;
        let Some(rel_end) = head_low[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + rel_end;
        let tag_orig = &head_orig[tag_start + 1..tag_end];
        let tag_low = &head_low[tag_start + 1..tag_end];
        cursor = tag_end + 1;

        let trimmed_low = tag_low.trim_start();
        if trimmed_low.starts_with("link")
            && is_tag_boundary(trimmed_low.as_bytes().get(4).copied())
            && meta.link_canonical.is_none()
            && has_attr_value(tag_orig, "rel", "canonical")
        {
            if let Some(href) = get_attr(tag_orig, "href") {
                if let Ok(resolved) = base_url.join(&decode_minimal_entities(&href)) {
                    meta.link_canonical = Some(resolved);
                }
            }
        } else if trimmed_low.starts_with("meta")
            && is_tag_boundary(trimmed_low.as_bytes().get(4).copied())
            && meta.og_url.is_none()
            && (has_attr_value(tag_orig, "property", "og:url")
                || has_attr_value(tag_orig, "name", "og:url"))
        {
            if let Some(content) = get_attr(tag_orig, "content") {
                if let Ok(resolved) = base_url.join(&decode_minimal_entities(&content)) {
                    meta.og_url = Some(resolved);
                }
            }
        } else if trimmed_low.starts_with("script")
            && is_tag_boundary(trimmed_low.as_bytes().get(6).copied())
            && meta.json_ld_url.is_none()
            && has_attr_value(tag_orig, "type", "application/ld+json")
        {
            if let Some(end_script) = head_low[cursor..].find("</script>") {
                let json_slice = &head_orig[cursor..cursor + end_script];
                if let Some(u) = extract_json_ld_url(json_slice, base_url) {
                    meta.json_ld_url = Some(u);
                }
                cursor += end_script + 9;
            }
        }

        if meta.link_canonical.is_some() && meta.og_url.is_some() {
            break;
        }
    }

    meta
}

fn extract_title_lower(head_low: &str) -> Option<&str> {
    let t_start = head_low.find("<title")?;
    let gt_rel = head_low[t_start..].find('>')?;
    let content_start = t_start + gt_rel + 1;
    let t_end_rel = head_low[content_start..].find("</title>")?;
    Some(&head_low[content_start..content_start + t_end_rel])
}

fn is_error_title(title: &str) -> bool {
    title.contains("404") || title.contains("not found") || title.contains("page not available")
}

fn is_authwall_title(title: &str) -> bool {
    title.contains("sign in")
        || title.contains("log in")
        || title.contains("access denied")
        || title.contains("just a moment")
        || title.contains("attention required")
        || title.contains("security check")
        || title.contains("captcha")
        || title.contains("verify you are human")
}

fn extract_json_ld_url(json_text: &str, base_url: &Url) -> Option<Url> {
    let trimmed = json_text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    find_url_field(&val).and_then(|s| base_url.join(s).ok())
}

fn find_url_field(val: &serde_json::Value) -> Option<&str> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(u) = map.get("url").and_then(|v| v.as_str()) {
                if u.starts_with("http://") || u.starts_with("https://") || u.starts_with('/') {
                    return Some(u);
                }
            }
            if let Some(u) = map
                .get("mainEntityOfPage")
                .and_then(|v| v.as_str().or_else(|| find_url_field(v)))
            {
                return Some(u);
            }
            None
        }
        serde_json::Value::Array(items) => items.iter().find_map(find_url_field),
        _ => None,
    }
}

fn is_tag_boundary(next: Option<u8>) -> bool {
    matches!(
        next,
        None | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
    )
}

fn has_attr_value(tag: &str, attr_name: &str, expected: &str) -> bool {
    match get_attr(tag, attr_name) {
        Some(val) => val
            .split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case(expected)),
        None => false,
    }
}

fn get_attr(tag: &str, attr_name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let val_str = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let slice = &tag[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &tag[val_start..i]
        };

        if name.eq_ignore_ascii_case(attr_name) {
            return Some(val_str.trim().to_owned());
        }
    }

    None
}

fn decode_minimal_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
}
