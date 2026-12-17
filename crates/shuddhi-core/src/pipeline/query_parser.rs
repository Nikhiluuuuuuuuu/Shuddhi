use url::Url;

use crate::features::analyze_key_morphology;
use crate::text::{escape_tolerant_url_tail, has_http_scheme_prefix, with_lower_ascii};

pub(crate) fn is_key_probe_eligible(key: &str) -> bool {
    with_lower_ascii(key, |lower| {
        !matches!(
            lower,
            "sk" | "token" | "pid" | "goods_id" | "email" | "a" | "c" | "u" | "feature"
        )
    })
}

pub(crate) fn parse_http_url_tolerantly(trimmed: &str) -> std::result::Result<Url, String> {
    if !trimmed.contains('\t')
        && let Ok(parsed) = Url::parse(trimmed)
    {
        if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
            return Ok(parsed);
        }
        return Err("only http/https URLs with valid host are supported".to_owned());
    }

    let Some(scheme_len) = has_http_scheme_prefix(trimmed) else {
        return Err("only http/https URLs with valid host are supported".to_owned());
    };

    let split_idx = trimmed[scheme_len..]
        .find(['/', '?', '#'])
        .map(|i| scheme_len + i)
        .unwrap_or(trimmed.len());
    let head = &trimmed[..split_idx];
    let escaped_tail = escape_tolerant_url_tail(&trimmed[split_idx..]);
    let candidate = format!("{head}{escaped_tail}");
    let parsed = Url::parse(&candidate).map_err(|err| err.to_string())?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Ok(parsed)
    } else {
        Err("only http/https URLs with valid host are supported".to_owned())
    }
}

pub(crate) fn parse_lossless_query_segments(
    raw_query: Option<&str>,
) -> (Vec<(&str, String, String)>, bool, &'static str) {
    let Some(q) = raw_query else {
        return (Vec::new(), false, "&");
    };
    let mut out = Vec::new();
    let mut repaired = false;

    let use_semicolon_cgi = !q.contains('&')
        && q.contains(';')
        && q.split(';')
            .filter(|s| !s.is_empty())
            .all(|s| s.contains('='))
        && q.split(';').filter(|s| !s.is_empty()).any(|s| {
            s.split_once('=')
                .is_some_and(|(k, _)| analyze_key_morphology(k).has_strong_tracking_grammar)
        });

    let delim_char = if use_semicolon_cgi { ';' } else { '&' };
    let delim_str = if use_semicolon_cgi { ";" } else { "&" };

    for raw_seg in q.split(delim_char).filter(|s| !s.is_empty()) {
        // Recover HTML-entity leaked prefixes (e.g. `&amp;page=2` -> `page=2`).
        let cleaned_seg = if let Some(stripped) = raw_seg.strip_prefix("amp;") {
            if !stripped.is_empty() {
                repaired = true;
                stripped
            } else {
                raw_seg
            }
        } else {
            raw_seg
        };

        // Recover malformed double-`?` parameter tails such as `?id=77?utm_source=mail`
        // without splitting encoded `%3F` values or full embedded URL values (`=http...`).
        let mut did_split_q = false;
        if cleaned_seg.contains('?') && !cleaned_seg.to_ascii_lowercase().contains("=http") {
            let q_parts: Vec<&str> = cleaned_seg.split('?').filter(|p| !p.is_empty()).collect();
            if q_parts.len() > 1
                && q_parts[0].contains('=')
                && q_parts[1..].iter().all(|p| p.contains('='))
                && q_parts[1..].iter().any(|p| {
                    p.split_once('=')
                        .is_some_and(|(k, _)| analyze_key_morphology(k).has_strong_tracking_grammar)
                })
            {
                repaired = true;
                did_split_q = true;
                for part in q_parts {
                    if let Some((k, v)) = url::form_urlencoded::parse(part.as_bytes()).next() {
                        out.push((part, k.into_owned(), v.into_owned()));
                    }
                }
            }
        }

        if !did_split_q
            && let Some((k, v)) = url::form_urlencoded::parse(cleaned_seg.as_bytes()).next()
        {
            out.push((cleaned_seg, k.into_owned(), v.into_owned()));
        }
    }
    (out, repaired, delim_str)
}

pub(crate) fn rebuild_lossless_query(
    segments: &[(&str, String, String)],
    kept_indices: &[usize],
    delim: &str,
) -> String {
    kept_indices
        .iter()
        .map(|&idx| escape_malformed_percent(segments[idx].0))
        .collect::<Vec<_>>()
        .join(delim)
}

pub(crate) fn escape_malformed_percent(raw_seg: &str) -> String {
    let bytes = raw_seg.as_bytes();
    let mut out = String::with_capacity(raw_seg.len() + 4);
    for (idx, ch) in raw_seg.char_indices() {
        if ch == '%' {
            let valid_hex = bytes.get(idx + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(idx + 2).is_some_and(u8::is_ascii_hexdigit);
            if !valid_hex {
                out.push_str("%25");
                continue;
            }
        }
        out.push(ch);
    }
    out
}

pub(crate) fn build_candidate_without_index(
    base: &Url,
    pairs: &[(String, String)],
    omit_idx: usize,
) -> String {
    let mut candidate = base.clone();
    let remaining: Vec<(&str, &str)> = pairs
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != omit_idx)
        .map(|(_, (k, v))| (k.as_str(), v.as_str()))
        .collect();
    if remaining.is_empty() {
        candidate.set_query(None);
    } else {
        candidate.query_pairs_mut().clear().extend_pairs(remaining);
    }
    candidate.into()
}

pub(crate) fn build_candidate_without_key(
    base: &Url,
    pairs: &[(String, String)],
    omit_key: &str,
) -> String {
    let mut candidate = base.clone();
    let remaining: Vec<(&str, &str)> = pairs
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case(omit_key))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if remaining.is_empty() {
        candidate.set_query(None);
    } else {
        candidate.query_pairs_mut().clear().extend_pairs(remaining);
    }
    candidate.into()
}
