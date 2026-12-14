use crate::core::text::with_lower_ascii;

/// Structural signature signals extracted from a query parameter's value string.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ValueSignature {
    pub is_known_click_envelope: bool,
    pub is_uuid: bool,
    pub is_long_hex: bool,
    pub is_dense_opaque_blob: bool,
    pub is_compact_mixed_id: bool,
    pub is_long_numeric_id: bool,
    pub is_unix_epoch_timestamp: bool,
    pub is_telemetry_tuple: bool,
    pub is_email_or_pii_leak: bool,
    pub is_boolean_or_unit_flag: bool,
    pub is_clean_small_integer: bool,
    pub is_clean_short_word: bool,
}

/// Classifies the structural encoding/format of a parameter value in O(L) time, O(1) space.
///
/// Time Complexity:  O(|value|)
/// Space Complexity: O(1)
pub fn analyze_value_signature(value: &str, shannon_entropy: f32) -> ValueSignature {
    let len = value.len();

    let is_known_click_envelope = value.starts_with("IwAR")
        || value.starts_with("IwZX")
        || value.starts_with("Cj0K")
        || value.starts_with("CjwK")
        || value.starts_with("EAIaIQ")
        || value.starts_with("PAQ")
        || value.starts_with("ACoA")
        || value.starts_with("0AAAA")
        || value.starts_with("AfmBO")
        || value.starts_with("urn:li:")
        || value.starts_with("v1:")
        || (value.starts_with("eyJ") && !is_three_part_jwt(value))
        || value.starts_with("H4sI")
        || value.starts_with("enc:");

    let is_uuid = check_uuid(value);
    let is_long_hex = (16..=128).contains(&len) && value.bytes().all(|b| b.is_ascii_hexdigit());
    let is_long_numeric_id = (14..=24).contains(&len) && value.bytes().all(|b| b.is_ascii_digit());

    let is_unix_epoch_timestamp = check_unix_timestamp(value);
    let is_clean_small_integer =
        (1..=7).contains(&len) && value.bytes().all(|b| b.is_ascii_digit());

    let is_clean_short_word = (1..=16).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b'_')
        && !is_long_hex;

    let has_mixed_b64_charset = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=' | b'+' | b'/'));
    let has_upper = value.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = value.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = value.bytes().any(|b| b.is_ascii_digit());

    let is_dense_opaque_blob = len >= 12
        && has_mixed_b64_charset
        && shannon_entropy >= 3.25
        && ((has_upper && has_lower) || (has_digit && (has_upper || has_lower)))
        && !value.contains(' ');

    let is_compact_mixed_id = (6..=11).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !is_media_duration(value)
        && ((has_upper && has_lower && has_digit)
            || ((has_upper || has_lower)
                && has_digit
                && count_class_transitions(value) >= 2
                && shannon_entropy >= 2.2));

    let is_telemetry_tuple = check_telemetry_tuple(value);
    let is_email_or_pii_leak = check_email_like(value);
    let is_boolean_or_unit_flag = with_lower_ascii(value, |lower_flag| {
        matches!(
            lower_flag,
            "0" | "1" | "true" | "false" | "yes" | "no" | "on" | "off"
        )
    });

    ValueSignature {
        is_known_click_envelope,
        is_uuid,
        is_long_hex,
        is_dense_opaque_blob,
        is_compact_mixed_id,
        is_long_numeric_id,
        is_unix_epoch_timestamp,
        is_telemetry_tuple,
        is_email_or_pii_leak,
        is_boolean_or_unit_flag,
        is_clean_small_integer,
        is_clean_short_word,
    }
}

fn is_media_duration(s: &str) -> bool {
    with_lower_ascii(s, |lower| {
        lower
            .strip_suffix('s')
            .map(|num| {
                !num.is_empty()
                    && num
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'h' | b'm'))
            })
            .unwrap_or(false)
    })
}

fn count_class_transitions(s: &str) -> usize {
    let mut prev: Option<u8> = None;
    let mut transitions = 0usize;
    for b in s.bytes() {
        let cls = if b.is_ascii_uppercase() {
            1
        } else if b.is_ascii_lowercase() {
            2
        } else if b.is_ascii_digit() {
            3
        } else {
            4
        };
        if let Some(p) = prev {
            if p != cls {
                transitions += 1;
            }
        }
        prev = Some(cls);
    }
    transitions
}

fn check_unix_timestamp(s: &str) -> bool {
    if !(s.len() == 10 || s.len() == 13) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Ok(num) = s.parse::<u64>() {
        (1_400_000_000..=2_200_000_000).contains(&num)
            || (1_400_000_000_000..=2_200_000_000_000).contains(&num)
    } else {
        false
    }
}

fn check_telemetry_tuple(s: &str) -> bool {
    if s.len() < 7 || s.len() > 160 || s.contains(' ') {
        return false;
    }
    let has_dot_quad = s.split('.').count() >= 4 && s.bytes().any(|b| b.is_ascii_digit());
    let has_comma_triple = s.split(',').count() >= 3;
    let has_at_tag = s.contains('@') && !check_email_like(s);

    // Hyphenated multi-segment numeric routing IDs (`711-53200-19255-0`), zero heap allocation.
    let mut dash_count = 0usize;
    let mut all_numeric_dash_parts = true;
    for part in s.split('-') {
        dash_count += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            all_numeric_dash_parts = false;
            break;
        }
    }
    let has_hyphen_routing_tuple = dash_count >= 4 && all_numeric_dash_parts;

    has_dot_quad || has_comma_triple || has_at_tag || has_hyphen_routing_tuple
}

fn check_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn check_email_like(s: &str) -> bool {
    if s.len() < 5 || s.len() > 128 || s.contains(' ') {
        return false;
    }
    if let Some((local, domain)) = s.split_once('@') {
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    } else {
        false
    }
}

/// Returns true if `value` is a 3-segment RFC 7519 compact JWT/JWS (`header.payload.signature`).
///
/// Prevents authentication magic-link or bearer JWT tokens from misclassifying as `eyJ` JSON click envelopes.
///
/// Time Complexity:  O(|value|)
/// Space Complexity: O(1)
pub fn is_three_part_jwt(value: &str) -> bool {
    if !value.starts_with("eyJ") || value.len() < 20 {
        return false;
    }
    let mut parts = value.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !header.is_empty()
        && !payload.is_empty()
        && is_b64url_segment(header)
        && is_b64url_segment(payload)
        && (sig.is_empty() || is_b64url_segment(sig))
}

#[inline]
fn is_b64url_segment(seg: &str) -> bool {
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}
