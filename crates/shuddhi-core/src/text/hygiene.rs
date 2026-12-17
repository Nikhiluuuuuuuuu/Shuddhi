use serde::{Deserialize, Serialize};
use unicode_script::{Script, UnicodeScript};

use crate::model::{PrivacyImpact, SecurityWarning, SecurityWarningKind};
use crate::text::with_lower_ascii;

/// Returns `true` if `ch` is an invisible zero-width watermark or directional spoofing codepoint
/// that should never remain inside a cleaned URL.
///
/// Covers ZWSP (`U+200B`), ZWNJ (`U+200C`), ZWJ (`U+200D`), LRM/RLM (`U+200E..=U+200F`),
/// word joiner (`U+2060`), soft hyphen (`U+00AD`), Mongolian vowel separator (`U+180E`),
/// invisible math/function chars (`U+2061..=U+2064`), bidi embeddings/overrides (`U+202A..=U+202E`,
/// `U+2066..=U+2069`), and BOM/ZWNBSP (`U+FEFF`).
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
#[inline]
pub fn is_invisible_watermark_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Removes invisible zero-width watermarking and bidi-override characters from `input`.
///
/// Zero-allocation fast path when no invisible watermark characters are present.
///
/// Time Complexity:  O(|input|)
/// Space Complexity: O(|input|) only when at least one character is removed; O(1) otherwise
pub fn strip_invisible_unicode_watermarks(input: &str) -> (String, usize) {
    if !input.chars().any(is_invisible_watermark_char) {
        return (input.to_owned(), 0);
    }
    let mut cleaned = String::with_capacity(input.len());
    let mut stripped = 0usize;
    for ch in input.chars() {
        if is_invisible_watermark_char(ch) {
            stripped += 1;
        } else {
            cleaned.push(ch);
        }
    }
    (cleaned, stripped)
}

/// Inspects a host (ASCII Punycode `xn--...` or Unicode) for IDN homograph and mixed-script spoofing.
///
/// Detects:
/// 1. Multiple distinct non-Common/Inherited scripts mixed inside a single DNS label
///    (e.g., Cyrillic `а` + Latin `pple` inside `аpple.com`).
/// 2. Confusable Cyrillic/Greek/Cherokee labels under ASCII/Latin TLDs (`xn--80ak6aa92e.com` -> `аррӏе.com`).
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(|host|)
pub fn inspect_host_homograph(host: &str) -> Option<SecurityWarning> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }

    let (unicode_host, _res) = idna::domain_to_unicode(trimmed);
    let mut has_punycode_label = false;
    let mut has_latin_label = false;
    let mut suspicious_non_latin_label: Option<&str> = None;

    for (raw_label, uni_label) in trimmed.split('.').zip(unicode_host.split('.')) {
        if raw_label
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
        {
            has_punycode_label = true;
        }

        let mut scripts: Vec<Script> = Vec::with_capacity(2);
        let mut all_confusable_cyrillic_or_greek = true;
        let mut has_alphabetic = false;

        for ch in uni_label.chars().filter(|c| c.is_alphabetic()) {
            has_alphabetic = true;
            let script = ch.script();
            if matches!(script, Script::Common | Script::Inherited | Script::Unknown) {
                continue;
            }
            if !scripts.contains(&script) {
                scripts.push(script);
            }
            if script != Script::Latin && !is_latin_lookalike(ch) {
                all_confusable_cyrillic_or_greek = false;
            }
        }

        if scripts.len() >= 2 {
            return Some(SecurityWarning {
                kind: SecurityWarningKind::MixedScriptHomograph,
                host: unicode_host.clone(),
                summary: format!(
                    "Mixed-script IDN homograph characters in '{trimmed}' (renders as '{unicode_host}')"
                ),
            });
        }

        if let Some(&only_script) = scripts.first() {
            if only_script == Script::Latin {
                has_latin_label = true;
            } else if has_alphabetic
                && matches!(
                    only_script,
                    Script::Cyrillic | Script::Greek | Script::Cherokee
                )
                && all_confusable_cyrillic_or_greek
            {
                suspicious_non_latin_label = Some(uni_label);
            }
        }
    }

    if let Some(confusable_label) = suspicious_non_latin_label
        && (has_latin_label || has_punycode_label)
    {
        return Some(SecurityWarning {
            kind: SecurityWarningKind::PunycodeSpoof,
            host: unicode_host.clone(),
            summary: format!(
                "Confusable IDN label '{confusable_label}' in '{trimmed}' mimics Latin ASCII characters (renders as '{unicode_host}')"
            ),
        });
    }

    None
}

/// Identifies parameters whose primary risk is social-graph identity leakage between sharer & viewer
/// (e.g., YouTube `si`, Instagram `igsh`, Spotify `si`, Reddit `share_id`, X `s`/`t`, LinkedIn `lipi`).
///
/// Time Complexity:  O(|host| + |key|)
/// Space Complexity: O(1)
pub fn social_identity_leak_explanation(host: &str, key: &str) -> Option<&'static str> {
    with_lower_ascii(key, |k| {
        if host.is_empty() {
            return None;
        }
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let is_youtube = h == "youtu.be"
            || h.ends_with(".youtu.be")
            || h == "youtube.com"
            || h.ends_with(".youtube.com")
            || h == "youtube-nocookie.com"
            || h.ends_with(".youtube-nocookie.com");
        if is_youtube && k == "si" {
            return Some("YouTube share ID (links sharer & recipient accounts)");
        }
        if (h.contains("instagram.") || h.contains("threads.")) && matches!(k, "igsh" | "igshid") {
            return Some(
                "Instagram share ID (links your personal profile to anyone opening this link)",
            );
        }
        if h.ends_with("spotify.com") && matches!(k, "si" | "dlsi") {
            return Some("Spotify share token (ties listener playback back to your account)");
        }
        if (h == "reddit.com" || h.ends_with(".reddit.com") || h == "redd.it")
            && matches!(k, "share_id" | "correlation_id" | "rdt")
        {
            return Some("Reddit share ID (links your account graph to viewers)");
        }
        if matches!(
            h.as_str(),
            "x.com"
                | "twitter.com"
                | "www.x.com"
                | "www.twitter.com"
                | "mobile.x.com"
                | "mobile.twitter.com"
        ) && matches!(k, "s" | "t")
        {
            return Some("X/Twitter share token (links sharer account & device client to viewer)");
        }
        if (h == "linkedin.com" || h.ends_with(".linkedin.com"))
            && matches!(k, "lipi" | "licu" | "trackingid" | "rcm")
        {
            return Some(
                "LinkedIn social-graph identifier (ties viewer clicks to your member profile)",
            );
        }
        if (h == "facebook.com" || h.ends_with(".facebook.com") || h == "fb.com" || h == "fb.watch")
            && matches!(k, "sfnsn" | "mibextid")
        {
            return Some("Facebook share-graph token (links sharer & recipient accounts)");
        }
        if (h == "tiktok.com" || h.ends_with(".tiktok.com"))
            && matches!(
                k,
                "sec_uid" | "share_app_id" | "u_code" | "checksum" | "_r" | "_t"
            )
        {
            return Some("TikTok sharer/device fingerprint (links viewers to your account)");
        }
        None
    })
}

/// Classifies privacy impact for an audited parameter record uniformly across pipeline layers.
pub fn infer_privacy_impact(host: &str, key: &str, is_functional: bool) -> PrivacyImpact {
    if is_functional {
        return PrivacyImpact::FunctionalPreserved;
    }
    if social_identity_leak_explanation(host, key).is_some() {
        return PrivacyImpact::IdentityLeak;
    }
    if key == "unicode_watermark" || key == "sharer_uid" {
        return PrivacyImpact::IdentityLeak;
    }
    PrivacyImpact::StandardTracker
}

fn is_latin_lookalike(ch: char) -> bool {
    matches!(
        ch,
        // Cyrillic lookalikes of ASCII Latin letters
        '\u{0430}' // а -> a
            | '\u{0410}' // А -> A
            | '\u{0412}' // В -> B
            | '\u{0435}' // е -> e
            | '\u{0415}' // Е -> E
            | '\u{0454}' // є
            | '\u{0456}' // і -> i
            | '\u{0406}' // І -> I
            | '\u{0458}' // ј -> j
            | '\u{0408}' // Ј -> J
            | '\u{041A}' // К -> K
            | '\u{043A}' // к -> k
            | '\u{041C}' // М -> M
            | '\u{041D}' // Н -> H
            | '\u{043E}' // о -> o
            | '\u{041E}' // О -> O
            | '\u{0440}' // р -> p
            | '\u{0420}' // Р -> P
            | '\u{0441}' // с -> c
            | '\u{0421}' // С -> C
            | '\u{0442}' // т -> t (lowercase resembles r/m; Т -> T)
            | '\u{0422}' // Т -> T
            | '\u{0443}' // у -> y
            | '\u{0445}' // х -> x
            | '\u{0425}' // Х -> X
            | '\u{0455}' // ѕ -> s
            | '\u{0405}' // Ѕ -> S
            | '\u{04CF}' // ӏ -> l
            | '\u{04C0}' // Ӏ -> I
            | '\u{04BB}' // һ -> h
            | '\u{0433}' // г
            // Greek lookalikes
            | '\u{0391}' // Α -> A
            | '\u{0392}' // Β -> B
            | '\u{0395}' // Ε -> E
            | '\u{0396}' // Ζ -> Z
            | '\u{0397}' // Η -> H
            | '\u{0399}' // Ι -> I
            | '\u{039A}' // Κ -> K
            | '\u{039C}' // Μ -> M
            | '\u{039D}' // Ν -> N
            | '\u{039F}' // Ο -> O
            | '\u{03A1}' // Ρ -> P
            | '\u{03A4}' // Τ -> T
            | '\u{03A5}' // Υ -> Y
            | '\u{03A7}' // Χ -> X
            | '\u{03B1}' // α -> a
            | '\u{03B5}' // ε -> e
            | '\u{03B9}' // ι -> i
            | '\u{03BA}' // κ -> k
            | '\u{03BD}' // ν -> v
            | '\u{03BF}' // ο -> o
            | '\u{03C1}' // ρ -> p
            | '\u{03C4}' // τ -> t
            | '\u{03C5}' // υ -> u
            | '\u{03C7}' // χ -> x
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HygieneCheck {
    Clean,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_zero_width_watermarks_without_corrupting_utf8() {
        let dirty = "https://ex\u{200B}ample.org/post\u{200D}?id=42\u{FEFF}";
        let (clean, count) = strip_invisible_unicode_watermarks(dirty);
        assert_eq!(clean, "https://example.org/post?id=42");
        assert_eq!(count, 3);

        let clean_input = "https://example.org/शुद्ध?q=rust";
        let (unchanged, zero) = strip_invisible_unicode_watermarks(clean_input);
        assert_eq!(unchanged, clean_input);
        assert_eq!(zero, 0);
    }

    #[test]
    fn detects_mixed_script_and_punycode_homographs_without_false_positives() {
        // Mixed Cyrillic 'а' inside Latin 'paypal.com'
        let mixed = inspect_host_homograph("p\u{0430}ypal.com").expect("mixed-script warning");
        assert_eq!(mixed.kind, SecurityWarningKind::MixedScriptHomograph);

        // Punycode all-Cyrillic spoof of 'apple.com' -> xn--80ak6aa92e.com
        let puny = inspect_host_homograph("xn--80ak6aa92e.com").expect("punycode spoof warning");
        assert_eq!(puny.kind, SecurityWarningKind::PunycodeSpoof);

        // Legitimate internationalized non-homograph domain must NOT false-positive.
        assert!(inspect_host_homograph("münich.de").is_none());
        assert!(inspect_host_homograph("президент.рф").is_none());
        assert!(inspect_host_homograph("github.com").is_none());
    }
}
