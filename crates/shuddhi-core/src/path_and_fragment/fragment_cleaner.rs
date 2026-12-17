use url::Url;

use crate::features::analyze_key_morphology_with_lower;
use crate::model::{
    ClassificationLabel, DecisionSource, ParamAuditRecord, PrivacyImpact, UrlLocation,
};
use crate::text::with_lower_ascii;

/// Cleans tracking tokens placed in URL `#fragments` while preserving E2EE keys and doc anchors.
///
/// Protects:
/// - Standard documentation anchors (`#installation`, `#section-2`)
/// - End-to-end encryption payloads (`#!...`, `#key=...`, `#k=...`, single opaque secret blobs)
///
/// Strips:
/// - Query-like tracking keys inside fragments (`#utm_source=...&fbclid=...`)
/// - Search highlight text fragments (`#:~:text=...`)
///
/// Time Complexity:  O(|fragment|)
/// Space Complexity: O(1) when untouched; O(|fragment|) when rebuilding
pub fn sanitize_fragment(url: &mut Url, strip_text_fragments: bool) -> Vec<ParamAuditRecord> {
    let mut removed = Vec::new();
    let Some(frag_ref) = url.fragment() else {
        return removed;
    };

    if frag_ref.is_empty() {
        // Strip dangling empty trailing `#` (`https://example.com/page#`).
        url.set_fragment(None);
        removed.push(ParamAuditRecord {
            key: "#".to_owned(),
            value_preview: String::new(),
            location: UrlLocation::FragmentParam,
            label: ClassificationLabel::Tracking,
            confidence: 0.99,
            entropy_bits: 0.0,
            source: DecisionSource::StructuralSanitizer,
            reason: "dangling empty fragment delimiter".to_owned(),
            privacy_impact: PrivacyImpact::StandardTracker,
        });
        return removed;
    }

    // Never touch E2EE hash-bang payloads (`#!...`) or standard plain-anchor fragments.
    if frag_ref.starts_with('!') {
        return removed;
    }

    // Fast exit for preserved scroll-to-text directives and plain anchors without allocating.
    if frag_ref.contains(":~:text=") {
        if !strip_text_fragments {
            return removed;
        }
    } else if !frag_ref.contains('=') {
        return removed;
    }

    let raw_fragment = frag_ref.to_owned();

    // Handle scroll-to-text directives (`#:~:text=...`) when `strip_text_fragments` is enabled.
    if let Some((prefix, text_frag)) = raw_fragment.split_once(":~:text=") {
        removed.push(ParamAuditRecord {
            key: ":~:text".to_owned(),
            value_preview: ParamAuditRecord::preview_value(text_frag, 28),
            location: UrlLocation::FragmentParam,
            label: ClassificationLabel::Tracking,
            confidence: 0.90,
            entropy_bits: 0.0,
            source: DecisionSource::StructuralSanitizer,
            reason: "browser text-highlight fragment".to_owned(),
            privacy_impact: PrivacyImpact::StandardTracker,
        });
        let cleaned_prefix = prefix.trim_end_matches('#');
        if cleaned_prefix.is_empty() {
            url.set_fragment(None);
        } else {
            url.set_fragment(Some(cleaned_prefix));
        }
        return removed;
    }

    let mut kept_pairs: Vec<(String, String)> = Vec::new();
    for part in raw_fragment.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            let is_tracker = with_lower_ascii(k, |lower_k| {
                // Explicitly protect E2EE/decryption fragment keys.
                if matches!(
                    lower_k,
                    "key"
                        | "k"
                        | "secret"
                        | "pw"
                        | "pass"
                        | "json"
                        | "code"
                        | "access_token"
                        | "id_token"
                ) {
                    return false;
                }
                let morph = analyze_key_morphology_with_lower(k, lower_k);
                morph.has_strong_tracking_grammar
                    || matches!(lower_k, "fbclid" | "gclid" | "igshid" | "xtor")
            });
            if is_tracker {
                removed.push(ParamAuditRecord {
                    key: k.to_owned(),
                    value_preview: ParamAuditRecord::preview_value(v, 28),
                    location: UrlLocation::FragmentParam,
                    label: ClassificationLabel::Tracking,
                    confidence: 0.95,
                    entropy_bits: 0.0,
                    source: DecisionSource::StructuralSanitizer,
                    reason: "fragment-embedded tracking parameter".to_owned(),
                    privacy_impact: PrivacyImpact::StandardTracker,
                });
            } else {
                kept_pairs.push((k.to_owned(), v.to_owned()));
            }
        } else if !part.is_empty() {
            kept_pairs.push((part.to_owned(), String::new()));
        }
    }

    if !removed.is_empty() {
        if kept_pairs.is_empty() {
            url.set_fragment(None);
        } else {
            let rebuilt: Vec<String> = kept_pairs
                .into_iter()
                .map(|(k, v)| if v.is_empty() { k } else { format!("{k}={v}") })
                .collect();
            url.set_fragment(Some(&rebuilt.join("&")));
        }
    }

    removed
}
