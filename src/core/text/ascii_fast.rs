const STACK_LOWER_BUF_CAP: usize = 96;

/// Applies `f` to the ASCII-lowercased form of `s` without heap allocation whenever possible.
///
/// Fast path:
/// - If `s` contains no uppercase ASCII byte, passes `s` directly with zero copy.
/// - If `s.len() <= 96`, lowercases into a fixed stack buffer (`O(1)` heap).
/// - Falls back to a single owned allocation only for inputs exceeding 96 bytes.
///
/// Time Complexity:  O(|s|)
/// Space Complexity: O(1) for |s| <= 96; O(|s|) fallback
#[inline]
pub fn with_lower_ascii<R>(s: &str, f: impl FnOnce(&str) -> R) -> R {
    let bytes = s.as_bytes();
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        return f(s);
    }

    if bytes.len() <= STACK_LOWER_BUF_CAP {
        let mut buf = [0u8; STACK_LOWER_BUF_CAP];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        // SAFETY: `to_ascii_lowercase()` modifies only 0x41..=0x5A -> 0x61..=0x7A,
        // preserving valid UTF-8 sequences byte-for-byte.
        let lowered = std::str::from_utf8(&buf[..bytes.len()]).unwrap_or("");
        return f(lowered);
    }

    let owned = s.to_ascii_lowercase();
    f(&owned)
}

/// Checks case-insensitively whether `s` starts with `https://` (`Some(8)`) or `http://` (`Some(7)`).
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1) zero allocation
#[inline]
pub fn has_http_scheme_prefix(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://") {
        Some(8)
    } else if b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://") {
        Some(7)
    } else {
        None
    }
}

/// Percent-escapes raw non-RFC path/query tail characters (` `, `\t`, `|`, `[`, `]`, `{`, `}`, `^`)
/// while leaving authority/host untouched.
///
/// Time Complexity:  O(|tail|)
/// Space Complexity: O(|tail|)
pub fn escape_tolerant_url_tail(tail: &str) -> String {
    let mut out = String::with_capacity(tail.len() + 8);
    for ch in tail.chars() {
        match ch {
            ' ' | '\t' => out.push_str("%20"),
            '|' => out.push_str("%7C"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '{' => out.push_str("%7B"),
            '}' => out.push_str("%7D"),
            '^' => out.push_str("%5E"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_lower_handles_fast_path_utf8_and_long_overflow() {
        assert_eq!(
            with_lower_ascii("already_lower", str::to_owned),
            "already_lower"
        );
        assert_eq!(with_lower_ascii("UTM_SOURCE", str::to_owned), "utm_source");
        assert_eq!(
            with_lower_ascii("BÜCHER.Example", str::to_owned),
            "bÜcher.example"
        );

        let long_key = "A".repeat(120);
        with_lower_ascii(&long_key, |lower| {
            assert_eq!(lower.len(), 120);
            assert!(lower.bytes().all(|b| b == b'a'));
        });
    }
}
