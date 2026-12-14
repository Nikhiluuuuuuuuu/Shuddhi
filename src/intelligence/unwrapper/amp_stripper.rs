use url::Url;

use crate::core::text::with_lower_ascii;

/// Strips Google AMP viewer and AMP Cache wrappers back to the direct publisher URL.
///
/// Supports:
/// - `https://www.google.<tld>/amp/s/<host>/<path>` -> `https://<host>/<path>`
/// - `https://www.google.<tld>/amp/<host>/<path>`   -> `http://<host>/<path>`
/// - `https://<label>.cdn.ampproject.org/c/s/<host>/<path>` -> `https://<host>/<path>`
/// - `https://<label>.cdn.ampproject.org/v/s/<host>/<path>` -> `https://<host>/<path>`
///
/// Time Complexity:  O(1) non-AMP reject, O(|U|) when unwrapping AMP
/// Space Complexity: O(|U|) only on AMP match
pub fn try_strip_amp(url: &Url) -> Option<Url> {
    let path = url.path();
    if !path.starts_with("/amp/")
        && !path.starts_with("/c/s/")
        && !path.starts_with("/v/s/")
        && !path.starts_with("/i/s/")
    {
        return None;
    }

    let raw_host = url.host_str()?;
    with_lower_ascii(raw_host, |host| {
        // Case 1: Google AMP viewer (`/amp/s/...` or `/amp/...`)
        if host == "google.com" || host.ends_with(".google.com") || host.contains(".google.") {
            if let Some(rest) = path.strip_prefix("/amp/s/") {
                return rebuild_target("https", rest, url.query(), url.fragment());
            }
            if let Some(rest) = path.strip_prefix("/amp/") {
                if rest.contains('.') && !rest.starts_with("s/") {
                    return rebuild_target("http", rest, url.query(), url.fragment());
                }
            }
        }

        // Case 2: AMP CDN Cache (`*.cdn.ampproject.org/{c,v}/s/<host>/<path>`)
        if host.ends_with(".cdn.ampproject.org") {
            for prefix in ["/c/s/", "/v/s/", "/i/s/"] {
                if let Some(rest) = path.strip_prefix(prefix) {
                    return rebuild_target("https", rest, url.query(), url.fragment());
                }
            }
        }

        None
    })
}

fn rebuild_target(
    scheme: &str,
    host_and_path: &str,
    query: Option<&str>,
    fragment: Option<&str>,
) -> Option<Url> {
    let candidate = host_and_path.trim_start_matches('/');
    if candidate.is_empty() || !candidate.contains('.') {
        return None;
    }
    let mut raw = format!("{scheme}://{candidate}");
    if let Some(q) = query {
        if !q.is_empty() {
            raw.push('?');
            raw.push_str(q);
        }
    }
    if let Some(f) = fragment {
        if !f.is_empty() {
            raw.push('#');
            raw.push_str(f);
        }
    }
    let mut parsed = Url::parse(&raw).ok()?;
    parsed.host_str()?;
    strip_trailing_amp_segment(&mut parsed);
    Some(parsed)
}

/// Strips a trailing `/amp/` or `/amp` suffix ONLY after unwrapping a Google/CDN AMP proxy.
fn strip_trailing_amp_segment(url: &mut Url) {
    let path = url.path().to_owned();
    let lower = path.to_ascii_lowercase();
    if (lower.ends_with("/amp/") && path.len() > 5) || (lower.ends_with("/amp") && path.len() > 4) {
        url.set_path(&path[..path.len() - 4]);
    }
}
