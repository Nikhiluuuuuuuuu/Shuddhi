use url::Url;

use crate::model::{
    ClassificationLabel, DecisionSource, ParamAuditRecord, PrivacyImpact, UrlLocation,
};
use crate::text::with_lower_ascii;

/// Sanitizes tracking segments embedded directly inside URL paths (e.g. `/dp/B08.../ref=sr_1_1`).
///
/// Only removes unmistakable path-level referral/tracking markers when preceded by a real resource path,
/// leaving REST API endpoints and anchor paths intact.
///
/// Time Complexity:  O(|path|)
/// Space Complexity: O(1) when no path-tracking markers exist; O(|path|) when rebuilding
pub fn sanitize_path_segments(url: &mut Url) -> Vec<ParamAuditRecord> {
    let raw_path_ref = url.path();
    let mut removed = Vec::new();

    // Stack Exchange sharer ID privacy rewrite (`/q/<qid>/<uid>` or `/a/<aid>/<uid>` -> `/q/<qid>` / `/a/<aid>`).
    let trusted_origin =
        url.username().is_empty() && url.password().is_none() && !raw_path_ref.contains("//");
    if trusted_origin && let Some(raw_host) = url.host_str() {
        let cleaned_se = with_lower_ascii(raw_host, |host| {
            if is_stack_exchange_host(host) {
                strip_stack_exchange_sharer_id(raw_path_ref)
            } else {
                None
            }
        });
        if let Some((cleaned_se_path, user_id)) = cleaned_se {
            removed.push(ParamAuditRecord {
                key: "sharer_uid".to_owned(),
                value_preview: ParamAuditRecord::preview_value(&user_id, 28),
                location: UrlLocation::PathSegment,
                label: ClassificationLabel::Tracking,
                confidence: 0.97,
                entropy_bits: 0.0,
                source: DecisionSource::StructuralSanitizer,
                reason: "Stack Exchange path-embedded sharer user ID".to_owned(),
                privacy_impact: PrivacyImpact::IdentityLeak,
            });
            url.set_path(&cleaned_se_path);
            return removed;
        }
    }

    // Zero-allocation fast exit when path contains no `=` segment or `;` matrix session marker.
    if !raw_path_ref.contains('=') && !raw_path_ref.contains(';') {
        return removed;
    }

    let raw_path = raw_path_ref.to_owned();
    let segments: Vec<&str> = raw_path.split('/').collect();
    if segments.len() <= 1 {
        return removed;
    }

    let mut kept: Vec<String> = Vec::with_capacity(segments.len());
    let mut has_resource_prefix = false;

    for (idx, &seg) in segments.iter().enumerate() {
        let is_tracking_path_seg = has_resource_prefix
            && with_lower_ascii(seg, |lower| {
                lower.starts_with("ref=")
                    || lower.starts_with("ref_=")
                    || lower.starts_with("utm_")
                    || lower.starts_with("fbclid=")
                    || lower.starts_with("gclid=")
            });

        if is_tracking_path_seg {
            let (k, v) = seg.split_once('=').unwrap_or((seg, ""));
            removed.push(ParamAuditRecord {
                key: k.to_owned(),
                value_preview: ParamAuditRecord::preview_value(v, 28),
                location: UrlLocation::PathSegment,
                label: ClassificationLabel::Tracking,
                confidence: 0.96,
                entropy_bits: 0.0,
                source: DecisionSource::StructuralSanitizer,
                reason: "path-embedded referral/tracking segment".to_owned(),
                privacy_impact: PrivacyImpact::StandardTracker,
            });
            continue;
        }

        // Preserve semantic matrix params (`;color=blue`) while stripping container session IDs (`;jsessionid=...`).
        if let Some((cleaned_seg, jsid_val)) = strip_jsessionid_matrix_param(seg) {
            removed.push(ParamAuditRecord {
                key: "jsessionid".to_owned(),
                value_preview: ParamAuditRecord::preview_value(&jsid_val, 28),
                location: UrlLocation::PathSegment,
                label: ClassificationLabel::Tracking,
                confidence: 0.96,
                entropy_bits: 0.0,
                source: DecisionSource::StructuralSanitizer,
                reason: "path-matrix container session identifier".to_owned(),
                privacy_impact: PrivacyImpact::StandardTracker,
            });
            if idx > 0 && !cleaned_seg.is_empty() {
                has_resource_prefix = true;
            }
            kept.push(cleaned_seg);
            continue;
        }

        if idx > 0 && !seg.is_empty() {
            has_resource_prefix = true;
        }
        kept.push(seg.to_owned());
    }

    if !removed.is_empty() {
        let mut rebuilt = kept.join("/");
        if rebuilt.is_empty() {
            rebuilt.push('/');
        }
        url.set_path(&rebuilt);
    }

    removed
}

fn strip_jsessionid_matrix_param(seg: &str) -> Option<(String, String)> {
    if !seg.contains(';') {
        return None;
    }
    let mut parts = seg.split(';');
    let base = parts.next()?;
    let mut kept_matrix = Vec::new();
    let mut removed_val: Option<String> = None;

    for matrix_part in parts {
        let lower = matrix_part.to_ascii_lowercase();
        if lower == "jsessionid" || lower.starts_with("jsessionid=") {
            let val = matrix_part.split_once('=').map(|(_, v)| v).unwrap_or("");
            removed_val = Some(val.to_owned());
        } else if !matrix_part.is_empty() {
            kept_matrix.push(matrix_part);
        }
    }

    let jsid = removed_val?;
    if kept_matrix.is_empty() {
        Some((base.to_owned(), jsid))
    } else {
        Some((format!("{base};{}", kept_matrix.join(";")), jsid))
    }
}

fn is_stack_exchange_host(host: &str) -> bool {
    matches!(
        host,
        "stackoverflow.com"
            | "superuser.com"
            | "serverfault.com"
            | "askubuntu.com"
            | "mathoverflow.net"
    ) || host.ends_with(".stackexchange.com")
}

fn strip_stack_exchange_sharer_id(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() == 3
        && matches!(parts[0], "q" | "a")
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && !parts[1].is_empty()
        && parts[2].bytes().all(|b| b.is_ascii_digit())
        && !parts[2].is_empty()
    {
        return Some((format!("/{}/{}", parts[0], parts[1]), parts[2].to_owned()));
    }
    None
}
