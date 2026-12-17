use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use url::Url;

use crate::guardrails::auth_oauth::url_has_auth_context;
use crate::text::with_lower_ascii;

const REDIRECT_CARRIER_KEYS: &[&str] = &[
    "url",
    "u",
    "q",
    "a",
    "adurl",
    "uddg",
    "ued",
    "murl",
    "dest",
    "destination",
    "target",
    "target_url",
    "redir",
    "redirect",
    "redirect_url",
    "to",
    "out",
    "link",
    "href",
    "goto",
    "r",
    "next",
    "continue",
    "url_to",
    "upn",
    "payload",
    "data",
    "encoded",
    "uri",
];

const REDIRECT_PATH_TOKENS: &[&str] = &[
    "l.php",
    "r",
    "cl0",
    "l0",
    "redir",
    "redirect",
    "out",
    "go",
    "away",
    "away.php",
    "cread.php",
    "click",
    "track",
    "bounce",
    "safelink",
    "jump",
    "exit",
    "linkprotect",
    "linkfilter",
];

const TOOL_OR_API_PATH_MARKERS: &[&str] = &[
    "/check",
    "/validate",
    "/validator",
    "/lint",
    "/render",
    "/screenshot",
    "/preview",
    "/proxy",
    "/fetch",
    "/measure",
    "/analyze",
    "/sharer",
    "/intent/",
    "/webhook",
    "/callback",
    "/oauth",
    "/translate",
    "/unsubscribe",
    "/opt-out",
    "/optout",
    "/activate",
    "/verify",
    "/confirm",
    "/login",
    "/signin",
    "/logout",
    "/reset-password",
];

const NON_WRAPPER_TOOL_HOSTS: &[&str] = &[
    "web.archive.org",
    "archive.is",
    "archive.ph",
    "archive.today",
    "archive.md",
    "webcache.googleusercontent.com",
    "validator.w3.org",
    "pagespeed.web.dev",
    "developers.google.com",
    "virustotal.com",
    "urlscan.io",
    "gtmetrix.com",
    "ssllabs.com",
];

/// Attempts to structurally unwrap a bounce/redirect wrapper URL without hardcoded provider configs.
///
/// Safety invariants:
/// - Never unwraps OAuth/SSO/login flows (`url_has_auth_context`).
/// - Never unwraps web archives, translators, or diagnostic web tools.
/// - Requires either a structural redirect endpoint/host or an unambiguously encoded URL carrier.
///
/// Time Complexity:  O(P * |V|) where P = parameter count, |V| = max value length
/// Space Complexity: O(|V|)
pub fn try_unwrap_redirect(url: &Url) -> Option<(Url, String)> {
    let raw_host = url.host_str()?;
    with_lower_ascii(raw_host, |host| try_unwrap_redirect_for_host(url, host))
}

fn try_unwrap_redirect_for_host(url: &Url, host: &str) -> Option<(Url, String)> {
    if is_protected_tool_host(host) {
        return None;
    }

    let path = url.path();
    let has_path_magic = path.contains("/RU=")
        || path.contains("/ru=")
        || path.contains("/v3/__")
        || path.contains("/type/dlg/")
        || path.contains(":%")
        || path.contains("://")
        || path.contains("%3a")
        || path.contains("%3A")
        || path.contains("aHR0c")
        || path.contains("/eyJ")
        || path.contains(".eyJ");
    if url.query().is_none() && !has_path_magic {
        return None;
    }

    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if url_has_auth_context(path, &pairs) {
        return None;
    }

    // Special structural pattern 1: Yahoo `/RU=https%3A%2F%2F.../RK=...` path-encoded redirector.
    if (host.contains("search.yahoo.") || path.contains("/RU=http"))
        && let Some(target) = extract_yahoo_ru_segment(path)
    {
        return Some((target, format!("redirect-path -> {host}")));
    }

    // Special structural pattern 1b: Proofpoint v3 (`/v3/__https://...__;!!...`).
    if let Some((target, via)) = extract_proofpoint_v3(url, host) {
        return Some((target, via));
    }

    let outer_scheme = url.scheme();
    let endpoint_looks_like_redirector = is_structural_redirect_endpoint(host, path);

    // Special structural pattern 2: Path-embedded click redirects (AWS SES `/CL0/...`,
    // Cisco Secure Email, or CJ Affiliate `/type/dlg/https://...`).
    if let Some((target, via)) =
        extract_path_embedded_url(url, host, endpoint_looks_like_redirector)
    {
        return Some((target, via));
    }

    if !endpoint_looks_like_redirector {
        return None;
    }

    for (raw_key, raw_val) in &pairs {
        let candidate = with_lower_ascii(raw_key, |key| {
            if !REDIRECT_CARRIER_KEYS.contains(&key) {
                return None;
            }
            // Scope specialized ad/search/affiliate bounce carrier keys cleanly to their ecosystems.
            if key == "adurl" && !host.contains("google") && !host.contains("doubleclick.") {
                return None;
            }
            if key == "uddg" && !host.ends_with("duckduckgo.com") {
                return None;
            }
            if key == "ued" && !host.ends_with("awin1.com") && !host.ends_with("zenaps.com") {
                return None;
            }
            if key == "murl"
                && !host.ends_with("linksynergy.com")
                && !host.contains("rakuten")
                && !host.starts_with("click.")
            {
                return None;
            }
            if matches!(key, "upn" | "payload" | "data" | "encoded" | "uri")
                && !is_cname_or_esp_bounce_host(host)
            {
                return None;
            }
            decode_embedded_http_url_with_scheme(raw_val, outer_scheme, host)
                .map(|target| (key.to_owned(), target))
        });

        if let Some((key, decoded_target)) = candidate {
            // Only skip exact self-loop (identical full URL), allowing same-host double bounces (`fb -> fb -> target`).
            if decoded_target.as_str() == url.as_str() {
                continue;
            }
            return Some((decoded_target, format!("unwrap({key}) from {host}")));
        }
    }

    None
}

fn is_protected_tool_host(host: &str) -> bool {
    NON_WRAPPER_TOOL_HOSTS.iter().any(|h| {
        host == *h
            || (host.len() > h.len()
                && host.ends_with(h)
                && host.as_bytes()[host.len() - h.len() - 1] == b'.')
    }) || host.starts_with("translate.google.")
}

/// Identifies redirect gateway URLs using explicit bounce host/path allowlists and tool exclusions.
///
/// Mirrors Brave Debouncing / W3C Navigational-Tracking rules: arbitrary endpoints such as validators,
/// screenshot APIs, and share intents (`validator.example.com/check?url=...`) MUST return `false`.
pub fn is_structural_redirect_endpoint(host: &str, path: &str) -> bool {
    with_lower_ascii(path, |lower_path| {
        if TOOL_OR_API_PATH_MARKERS
            .iter()
            .any(|m| lower_path.contains(m))
        {
            return false;
        }

        if matches!(
            host,
            "l.facebook.com"
                | "lm.facebook.com"
                | "l.instagram.com"
                | "l.messenger.com"
                | "l.threads.net"
                | "l.threads.com"
                | "slack-redir.net"
                | "disq.us"
                | "getpocket.com"
                | "redirectingat.com"
                | "go.redirectingat.com"
                | "awin1.com"
                | "www.awin1.com"
                | "click.linksynergy.com"
                | "linksynergy.com"
                | "anrdoezrs.net"
                | "www.anrdoezrs.net"
                | "dpbolvw.net"
                | "www.dpbolvw.net"
                | "jdoqocy.com"
                | "www.jdoqocy.com"
                | "kqzyfj.com"
                | "www.kqzyfj.com"
                | "tkqlhce.com"
                | "www.tkqlhce.com"
                | "emjcd.com"
                | "www.emjcd.com"
                | "ftjcfx.com"
                | "www.ftjcfx.com"
                | "tqlkg.com"
                | "www.tqlkg.com"
                | "yceml.net"
                | "www.yceml.net"
                | "vk.com"
                | "steamcommunity.com"
                | "duckduckgo.com"
                | "html.duckduckgo.com"
                | "www.googleadservices.com"
                | "googleadservices.com"
                | "t.umblr.com"
                | "href.li"
                | "exit.sc"
                | "gate.sc"
        ) || host.ends_with(".slack-redir.net")
            || host.ends_with(".awin1.com")
            || host.ends_with(".redirectingat.com")
            || host.ends_with(".googleadservices.com")
            || host.ends_with(".linksynergy.com")
            || host.ends_with(".anrdoezrs.net")
            || host.ends_with(".dpbolvw.net")
            || host.ends_with(".jdoqocy.com")
            || host.ends_with(".kqzyfj.com")
            || host.ends_with(".tkqlhce.com")
        {
            return match host {
                "getpocket.com" => lower_path.starts_with("/redirect"),
                "disq.us" => lower_path.starts_with("/url"),
                "awin1.com" | "www.awin1.com" => lower_path.starts_with("/cread.php"),
                "vk.com" => lower_path.starts_with("/away.php"),
                "steamcommunity.com" => lower_path.starts_with("/linkfilter"),
                "duckduckgo.com" | "html.duckduckgo.com" => {
                    lower_path == "/l" || lower_path.starts_with("/l/")
                }
                h if h.ends_with("googleadservices.com") => lower_path.starts_with("/pagead/aclk"),
                _ => true,
            };
        }

        if is_google_brand_host(host)
            && (lower_path == "/url" || lower_path == "/aclk" || lower_path.starts_with("/aclk/"))
        {
            return true;
        }

        if (host == "bing.com" || host.ends_with(".bing.com"))
            && (lower_path == "/ck/a" || lower_path.starts_with("/ck/a/"))
        {
            return true;
        }

        if host == "substack.com" || host.ends_with(".substack.com") {
            return lower_path.starts_with("/redirect");
        }

        if is_cname_or_esp_bounce_host(host)
            || host.starts_with("l.")
            || host.starts_with("lm.")
            || host.starts_with("away.")
            || host.starts_with("exit.")
            || host.starts_with("out.")
            || host.starts_with("click.")
            || host.starts_with("link.")
            || host.starts_with("redir.")
            || host.starts_with("redirect.")
            || host.starts_with("bounce.")
            || host.starts_with("urldefense.")
            || host.starts_with("linkprotect.")
            || host.contains(".cudasvc.")
            || host.contains("safelinks.protection.outlook.")
            || host.contains("statics.teams.cdn.office.")
            || host.contains("outgoing.")
            || host.contains("deref-")
            || host.contains("secure-web.cisco.")
            || lower_path.starts_with("/v2/url")
            || lower_path.starts_with("/v3/__")
            || lower_path.contains("/type/dlg/")
            || lower_path.starts_with("/ls/click")
            || lower_path.starts_with("/track/click")
        {
            return true;
        }

        lower_path
            .split('/')
            .filter(|seg| !seg.is_empty())
            .any(|seg| REDIRECT_PATH_TOKENS.contains(&seg))
    })
}

/// Identifies first-party CNAME click/bounce subdomains (`trk.`, `links.`, `email.`, etc.)
/// and known email service provider click-tracker domains.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(1)
pub fn is_cname_or_esp_bounce_host(host: &str) -> bool {
    if is_protected_tool_host(host) {
        return false;
    }
    let esp_hosts = [
        "sendgrid.net",
        "hubspotlinks.com",
        "list-manage.com",
        "mandrillapp.com",
        "customeriomail.com",
        "spgo.io",
        "mailgun.org",
        "brevo.com",
        "sendinblue.com",
        "cmail19.com",
        "cmail20.com",
        "exacttarget.com",
        "pardot.com",
        "marketo.com",
        "intercom-mail.com",
    ];
    if esp_hosts
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    {
        return true;
    }

    let label_count = host.split('.').count();
    label_count >= 3
        && [
            "trk.", "links.", "email.", "go.", "track.", "click.", "r.", "url.", "mail.", "em.",
            "nl.", "e.", "s.", "cta.", "post.",
        ]
        .iter()
        .any(|prefix| host.starts_with(prefix))
}

fn is_google_brand_host(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    let len = parts.len();
    (len >= 2 && parts[len - 2] == "google")
        || (len >= 3 && parts[len - 3] == "google" && matches!(parts[len - 2], "co" | "com"))
}

/// Returns true when a query key is a standard redirect destination carrier.
pub fn is_redirect_carrier_key(key: &str) -> bool {
    REDIRECT_CARRIER_KEYS.contains(&key.to_ascii_lowercase().as_str())
}

/// Returns true when a value visibly encodes an HTTP(S), script, data, file, or Base64URL destination payload.
///
/// Ensures blocked smuggling tests (`javascript:`, `java%09script:`, `java%00script:`, `vbscript:`, `data:`, `file://`)
/// and unrecognized gateway payloads are never destructively deleted by entropy scorers.
///
/// Time Complexity:  O(|raw|)
/// Space Complexity: O(1)
pub fn looks_like_url_payload(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 5 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("http%3a")
        || lower.starts_with("https%3a")
        || lower.starts_with("http-3a__")
        || lower.starts_with("https-3a__")
        || lower.starts_with("javascript:")
        || lower.starts_with("java%00script:")
        || lower.starts_with("java%09script:")
        || lower.starts_with("java%0ascript:")
        || lower.starts_with("java%0dscript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
        || lower.starts_with("file:")
        || lower.starts_with("68747470")
        || trimmed.starts_with("eyJ")
        || has_base64_http_signature(trimmed).is_some()
}

fn has_base64_http_signature(trimmed: &str) -> Option<usize> {
    if trimmed.starts_with("aHR0c") {
        return Some(0);
    }
    // Supports versioned Base64 carriers such as Bing `/ck/a?u=a1aHR0c...` (2-char version prefix).
    let bytes = trimmed.as_bytes();
    for offset in 1..=4 {
        if bytes.len() > offset + 5
            && trimmed.is_char_boundary(offset)
            && bytes[..offset].iter().all(u8::is_ascii_alphanumeric)
            && bytes[offset..].starts_with(b"aHR0c")
        {
            return Some(offset);
        }
    }
    None
}

fn decode_embedded_http_url_with_scheme(
    raw: &str,
    outer_scheme: &str,
    outer_host: &str,
) -> Option<Url> {
    let cleaned_raw = if outer_host == "disq.us" {
        strip_disqus_colon_hash_str(raw)
    } else {
        raw.to_owned()
    };

    if let Some(mut parsed) = decode_embedded_http_url(&cleaned_raw) {
        if outer_host == "disq.us"
            && let Some(trimmed_disqus) = strip_disqus_trailing_hash_url(&parsed)
        {
            parsed = trimmed_disqus;
        }
        return Some(parsed);
    }

    // Optional protocol-relative target resolution on explicit bounce gateways (`//example.org/page?id=7`).
    let pass1 = percent_decode_str(cleaned_raw.trim()).decode_utf8().ok()?;
    let candidate = pass1.trim();
    if candidate.starts_with("//") && !candidate.starts_with("///") {
        let authority = candidate[2..].split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('.') && !authority.contains(' ') {
            let resolved = format!("{outer_scheme}:{candidate}");
            if let Some(u) = parse_valid_http_url_with_entities(&resolved) {
                return Some(u);
            }
        }
    }

    None
}

fn strip_disqus_colon_hash_str(raw: &str) -> String {
    if let Some(pos) = raw.rfind(':') {
        let suffix = &raw[pos + 1..];
        if (6..=32).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && raw[..pos].contains('/')
        {
            return raw[..pos].to_owned();
        }
    }
    raw.to_owned()
}

fn strip_disqus_trailing_hash_url(url: &Url) -> Option<Url> {
    let full = url.as_str();
    let after_scheme = full.find("://").map(|i| i + 3).unwrap_or(0);
    let slash_after_host = full[after_scheme..].find('/').map(|i| after_scheme + i)?;
    if let Some(colon_pos) = full[slash_after_host..].rfind(':') {
        let split_at = slash_after_host + colon_pos;
        let suffix = &full[split_at + 1..];
        if (6..=32).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !suffix.contains('=')
        {
            return parse_valid_http_url(&full[..split_at]);
        }
    }
    None
}

fn decode_embedded_http_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(u) = parse_valid_http_url_with_entities(trimmed) {
        return Some(u);
    }

    // Proofpoint v2 encoding (`https-3A__example.com_path-3Fid-3D7` where `_` -> `/` and `-XX` -> `%XX`).
    let lower_trim = trimmed.to_ascii_lowercase();
    if (lower_trim.starts_with("https-3a__") || lower_trim.starts_with("http-3a__"))
        && let Some(u) = decode_proofpoint_v2(trimmed)
    {
        return Some(u);
    }

    // Percent-decode up to two passes in case of double-encoded bounce parameters (e.g. Proofpoint v1 `&amp;`).
    let pass1 = percent_decode_str(trimmed).decode_utf8().ok()?.into_owned();
    if let Some(u) = parse_valid_http_url_with_entities(&pass1) {
        return Some(u);
    }
    let pass2 = percent_decode_str(&pass1).decode_utf8().ok()?.into_owned();
    if let Some(u) = parse_valid_http_url_with_entities(&pass2) {
        return Some(u);
    }

    // Attempt Base64 / Base64URL, Base64JSON (`eyJ...`), JWT (`hdr.eyJ....sig`), and Hex decoding.
    if let Some(u) = decode_base64_http_target(trimmed)
        .or_else(|| decode_jwt_embedded_url(trimmed))
        .or_else(|| decode_base64_json_http_target(trimmed))
        .or_else(|| decode_hex_http_target(trimmed))
    {
        return Some(u);
    }
    if pass1 != trimmed
        && let Some(u) = decode_base64_http_target(pass1.trim())
            .or_else(|| decode_jwt_embedded_url(pass1.trim()))
            .or_else(|| decode_base64_json_http_target(pass1.trim()))
            .or_else(|| decode_hex_http_target(pass1.trim()))
    {
        return Some(u);
    }

    None
}

fn extract_json_redirect_target(bytes: &[u8]) -> Option<Url> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    for key in [
        "url",
        "u",
        "e",
        "target",
        "href",
        "dest",
        "destination",
        "redirect",
        "redirect_url",
        "to",
        "uri",
    ] {
        if let Some(raw_url) = obj.get(key).and_then(|v| v.as_str())
            && let Some(parsed) = parse_valid_http_url_with_entities(raw_url.trim())
        {
            return Some(parsed);
        }
    }
    None
}

fn decode_jwt_embedded_url(candidate: &str) -> Option<Url> {
    if !(16..=8192).contains(&candidate.len()) {
        return None;
    }
    let mut parts = candidate.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || header.is_empty() || payload.len() < 8 {
        return None;
    }
    let decoded = decode_any_base64(payload.trim_end_matches('='))?;
    extract_json_redirect_target(&decoded)
}

fn decode_base64_json_http_target(candidate: &str) -> Option<Url> {
    if !(8..=8192).contains(&candidate.len()) || !candidate.starts_with("eyJ") {
        return None;
    }
    let decoded = decode_any_base64(candidate.trim_end_matches('='))?;
    extract_json_redirect_target(&decoded)
}

fn decode_hex_http_target(candidate: &str) -> Option<Url> {
    let trimmed = candidate.trim();
    if trimmed.len() < 24 || trimmed.len() > 4096 || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let lower_prefix = trimmed.get(..8)?;
    if !lower_prefix.eq_ignore_ascii_case("68747470") {
        return None;
    }
    let bytes_in = trimmed.as_bytes();
    let mut decoded = Vec::with_capacity(trimmed.len() / 2);
    for pair in bytes_in.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        decoded.push((hi << 4) | lo);
    }
    let text = String::from_utf8(decoded).ok()?;
    parse_valid_http_url_with_entities(text.trim())
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_http_target(candidate: &str) -> Option<Url> {
    if !(12..=4096).contains(&candidate.len()) {
        return None;
    }
    let slice = match has_base64_http_signature(candidate) {
        Some(offset) => &candidate[offset..],
        None => candidate,
    };
    let unpadded = slice.trim_end_matches('=');
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
        for input in [slice, unpadded] {
            if let Ok(bytes) = engine.decode(input)
                && let Ok(decoded_str) = String::from_utf8(bytes)
                && let Some(u) = parse_valid_http_url_with_entities(decoded_str.trim())
            {
                return Some(u);
            }
        }
    }
    None
}

fn unescape_redirect_html_entities(candidate: &str) -> String {
    if !candidate.contains('&') {
        return candidate.to_owned();
    }
    candidate
        .replace("&amp;", "&")
        .replace("&AMP;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
}

fn parse_valid_http_url_with_entities(candidate: &str) -> Option<Url> {
    let normalized = unescape_redirect_html_entities(candidate);
    parse_valid_http_url(normalized.trim())
}

fn parse_valid_http_url(candidate: &str) -> Option<Url> {
    let parsed = Url::parse(candidate).ok()?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Some(parsed)
    } else {
        None
    }
}

fn extract_yahoo_ru_segment(path: &str) -> Option<Url> {
    for seg in path.split('/') {
        if let Some(encoded) = seg.strip_prefix("RU=") {
            let decoded = percent_decode_str(encoded).decode_utf8().ok()?;
            if let Some(parsed) = parse_valid_http_url_with_entities(decoded.trim()) {
                return Some(parsed);
            }
        }
    }
    None
}

/// Extracts URLs embedded inside path segments such as AWS SES `/CL0/https:%2F%2F.../1/...`,
/// CJ Affiliate `/type/dlg/https://...`, or redirect-endpoint Base64 segments (`/track/aHR0c...`).
fn extract_path_embedded_url(
    url: &Url,
    host: &str,
    endpoint_looks_like_redirector: bool,
) -> Option<(Url, String)> {
    // CJ Affiliate `/type/dlg/<destination_url>` preserves nested query parameters (`?cjevent=...`).
    if endpoint_looks_like_redirector {
        let full = url.as_str();
        if let Some(pos) = find_ascii_case_insensitive(full, "/type/dlg/") {
            let candidate = &full[pos + "/type/dlg/".len()..];
            if let Some(target) = decode_embedded_http_url(candidate) {
                let target_host_matches = target
                    .host_str()
                    .is_some_and(|th| th.eq_ignore_ascii_case(host));
                if !target_host_matches {
                    return Some((target, format!("unwrap-cj from {host}")));
                }
            }
        }
    }

    for seg in url.path().split('/').filter(|s| !s.is_empty()) {
        let matched = with_lower_ascii(seg, |lower| {
            lower.starts_with("https:%2f%2f")
                || lower.starts_with("http:%2f%2f")
                || lower.starts_with("https%3a%2f%2f")
                || lower.starts_with("http%3a%2f%2f")
        }) || (endpoint_looks_like_redirector
            && (seg.starts_with("aHR0c") || seg.starts_with("eyJ") || seg.contains(".eyJ")));

        if matched && let Some(target) = decode_embedded_http_url(seg) {
            let target_host_matches = target
                .host_str()
                .is_some_and(|th| th.eq_ignore_ascii_case(host));
            if !target_host_matches {
                return Some((target, format!("unwrap-path from {host}")));
            }
        }
    }
    None
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn decode_proofpoint_v2(raw: &str) -> Option<Url> {
    // Proofpoint v2 escapes `/` as `_` and `-` / special bytes as `-XX` (`-5F` = `_`, `-2D` = `-`).
    let slash_restored = raw.replace('_', "/");
    let bytes = slash_restored.as_bytes();
    let mut percent_encoded = String::with_capacity(slash_restored.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            percent_encoded.push('%');
            percent_encoded.push(bytes[i + 1] as char);
            percent_encoded.push(bytes[i + 2] as char);
            i += 3;
        } else {
            percent_encoded.push(bytes[i] as char);
            i += 1;
        }
    }
    let decoded = percent_decode_str(&percent_encoded).decode_utf8().ok()?;
    parse_valid_http_url_with_entities(decoded.trim())
}

fn extract_proofpoint_v3(url: &Url, host: &str) -> Option<(Url, String)> {
    // Search full serialized URL (`url.as_str()`) because `?` inside the embedded destination
    // splits `/v3/__https://...` between `url.path()` and `url.query()` before `__;` closes.
    let full = url.as_str();
    let start = full.find("/v3/__")?;
    let rest = &full[start + 6..];
    let end = rest.find("__;")?;
    let encoded_url = &rest[..end];
    let after_semi = &rest[end + 3..];
    let bang_end = after_semi.find("!!")?;
    let subs_b64 = &after_semi[..bang_end];

    let reconstructed = reconstruct_proofpoint_v3_url(encoded_url, subs_b64)?;
    if let Some(target) = decode_embedded_http_url(&reconstructed) {
        let target_host = target.host_str().unwrap_or("").to_ascii_lowercase();
        if target_host != host {
            return Some((target, format!("unwrap-v3 from {host}")));
        }
    }
    None
}

fn reconstruct_proofpoint_v3_url(encoded_url: &str, subs_b64: &str) -> Option<String> {
    if subs_b64.is_empty() {
        return Some(encoded_url.to_owned());
    }
    let decoded_bytes = decode_any_base64(subs_b64)?;
    let subs_str = String::from_utf8(decoded_bytes).ok()?;
    let subs_chars: Vec<char> = subs_str.chars().collect();
    let src_chars: Vec<char> = encoded_url.chars().collect();

    let mut out = String::with_capacity(encoded_url.len() + subs_chars.len());
    let mut sub_idx = 0usize;
    let mut i = 0usize;

    while i < src_chars.len() {
        if src_chars[i] == '*' {
            if src_chars.get(i + 1) == Some(&'*')
                && let Some(&run_ch) = src_chars.get(i + 2)
                && let Some(run_len) = proofpoint_run_length(run_ch)
            {
                for _ in 0..run_len {
                    out.push(*subs_chars.get(sub_idx)?);
                    sub_idx += 1;
                }
                i += 3;
                continue;
            }
            out.push(*subs_chars.get(sub_idx)?);
            sub_idx += 1;
            i += 1;
        } else {
            out.push(src_chars[i]);
            i += 1;
        }
    }

    Some(out)
}

fn decode_any_base64(raw: &str) -> Option<Vec<u8>> {
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
        if let Ok(bytes) = engine.decode(raw) {
            return Some(bytes);
        }
    }
    None
}

fn proofpoint_run_length(ch: char) -> Option<usize> {
    let idx = match ch {
        'A'..='Z' => (ch as u8 - b'A') as usize,
        'a'..='z' => (ch as u8 - b'a') as usize + 26,
        '0'..='9' => (ch as u8 - b'0') as usize + 52,
        '-' | '+' => 62,
        '_' | '/' => 63,
        _ => return None,
    };
    Some(idx + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwraps_cname_bounce_jwt_base64_json_and_hex_targets_safely() {
        // 1. Substack / ESP Base64URL JSON path redirector
        let substack = Url::parse(
            "https://substack.com/redirect/2/eyJlIjoiaHR0cHM6Ly9leGFtcGxlLm9yZy9hcnRpY2xlP3V0bV9zb3VyY2U9bmV3c2xldHRlciZpZD05In0",
        )
        .unwrap();
        let (target1, _) = try_unwrap_redirect(&substack).expect("unwrap substack base64 json");
        assert_eq!(
            target1.as_str(),
            "https://example.org/article?utm_source=newsletter&id=9"
        );

        // 2. First-party CNAME bounce tracker with JWT payload (`trk.acme.example`)
        let jwt_cname = Url::parse(
            "https://trk.acme.example/c?payload=eyJhbGciOiJub25lIn0.eyJ1cmwiOiJodHRwczovL2RvY3MuYWNtZS5leGFtcGxlL2d1aWRlP3V0bV9jYW1wYWlnbj1zcHJpbmcifQ.sig",
        )
        .unwrap();
        let (target2, _) = try_unwrap_redirect(&jwt_cname).expect("unwrap CNAME JWT redirect");
        assert_eq!(
            target2.as_str(),
            "https://docs.acme.example/guide?utm_campaign=spring"
        );

        // 3. CNAME hex-encoded redirect target (`68747470...`)
        let hex_target = "https://shop.acme.example/p?id=42"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let hex_url = Url::parse(&format!(
            "https://links.acme.example/click?data={hex_target}"
        ))
        .unwrap();
        let (target3, _) = try_unwrap_redirect(&hex_url).expect("unwrap hex CNAME target");
        assert_eq!(target3.as_str(), "https://shop.acme.example/p?id=42");

        // 4. Non-bounce regular API endpoint with `?data=` must NOT be unwrapped.
        let api_url = Url::parse(&format!(
            "https://api.acme.example/v1/export?data={hex_target}"
        ))
        .unwrap();
        assert!(try_unwrap_redirect(&api_url).is_none());
    }
}
