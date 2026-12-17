use std::collections::HashMap;

use url::Url;

use crate::features::{KeyMorphology, analyze_key_morphology};
use crate::guardrails::auth_oauth::{url_has_auth_context, url_has_transactional_context};
use crate::guardrails::crypto_signed::url_has_signed_context_with_url;
use crate::model::{
    ClassificationLabel, DecisionSource, ParamAuditRecord, PrivacyImpact, UrlContext, UrlLocation,
};
use crate::text::with_lower_ascii;
use crate::unwrapper::redirect_decoder::is_structural_redirect_endpoint;

pub(crate) fn build_url_context_with_morphs(
    url: &Url,
    pairs: &[(String, String)],
) -> (UrlContext, Vec<KeyMorphology>) {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path().to_owned();
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    let has_path_confusion = path.starts_with("//") || path.contains("//");
    let is_transactional_path = url_has_transactional_context(&path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let path_has_terminal_id = if segments.is_empty() {
        false
    } else if segments.len() >= 2 {
        true
    } else {
        let seg = segments[0];
        let is_nav = with_lower_ascii(seg, |lower| {
            matches!(
                lower,
                "search" | "index.html" | "home" | "login" | "watch" | "url" | "l" | "r"
            )
        });
        !is_nav && (seg.len() >= 6 || seg.bytes().any(|b| b.is_ascii_digit()))
    };

    let trusted_origin = !has_userinfo && !has_path_confusion;
    let is_item_detail_path = trusted_origin
        && with_lower_ascii(&path, |lower_path| {
            lower_path.contains("/dp/")
                || lower_path.contains("/gp/product/")
                || lower_path.contains("/itm/")
                || (lower_path.starts_with("/item/") && lower_path.ends_with(".html"))
                || lower_path.contains("/items/")
                || lower_path.contains("/products/")
                || lower_path.contains("/product/")
        });
    let is_canonical_entity_path =
        trusted_origin && (is_item_detail_path || has_canonical_entity_terminal(&segments));
    let is_redirect_gateway = is_structural_redirect_endpoint(&host, &path);

    let mut known_tracking_siblings = 0usize;
    let mut prefix_counts: HashMap<[u8; 2], usize> = HashMap::new();
    let mut active_tracking_stems: Vec<[u8; 3]> = Vec::new();
    let mut morphs = Vec::with_capacity(pairs.len());

    for (k, _) in pairs {
        let morph = analyze_key_morphology(k);
        if morph.has_strong_tracking_grammar {
            known_tracking_siblings += 1;
            record_active_stem_from_morph(&mut active_tracking_stems, &morph);
        }
        with_lower_ascii(k, |lower_k| {
            let trimmed = lower_k.trim_start_matches('_');
            let bytes = trimmed.as_bytes();
            if trimmed.len() >= 4
                && bytes[0].is_ascii_alphabetic()
                && bytes[1].is_ascii_alphabetic()
            {
                *prefix_counts.entry([bytes[0], bytes[1]]).or_insert(0) += 1;
            }
        });
        morphs.push(morph);
    }
    let shared_prefix_cohort_max = prefix_counts.values().copied().max().unwrap_or(0);
    let path_segment_count = segments.len();

    let ctx = UrlContext {
        host,
        path,
        has_userinfo,
        has_path_confusion,
        is_transactional_path,
        path_segment_count,
        path_has_terminal_id,
        is_canonical_entity_path,
        is_item_detail_path,
        is_redirect_gateway,
        total_query_params: pairs.len(),
        has_auth_context: url_has_auth_context(url.path(), pairs),
        has_signed_context: url_has_signed_context_with_url(url, pairs),
        known_tracking_siblings,
        shared_prefix_cohort_max,
        active_tracking_stems,
    };
    (ctx, morphs)
}

pub(crate) fn build_signed_audit_records(pairs: &[(String, String)]) -> Vec<ParamAuditRecord> {
    pairs
        .iter()
        .map(|(k, v)| ParamAuditRecord {
            key: k.clone(),
            value_preview: ParamAuditRecord::preview_value(v, 28),
            location: UrlLocation::QueryParam,
            label: ClassificationLabel::Functional,
            confidence: 0.99,
            entropy_bits: 0.0,
            source: DecisionSource::Layer1Guardrail,
            reason: "cryptographic signed URL protected atomically".to_owned(),
            privacy_impact: PrivacyImpact::FunctionalPreserved,
        })
        .collect()
}

pub(crate) fn has_canonical_entity_terminal(segments: &[&str]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    let Some(last) = segments.last().copied() else {
        return false;
    };
    let is_non_entity = with_lower_ascii(last, |lower| {
        matches!(
            lower,
            "search"
                | "index"
                | "index.html"
                | "home"
                | "status"
                | "login"
                | "auth"
                | "list"
                | "feed"
        )
    });
    if is_non_entity {
        return false;
    }
    let has_digit = last.bytes().any(|b| b.is_ascii_digit());
    let has_upper = last.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = last.bytes().any(|b| b.is_ascii_lowercase());
    (last.len() >= 6 && (has_digit || (has_upper && has_lower))) || last.len() >= 12
}

pub(crate) fn record_active_stem_from_morph(stems: &mut Vec<[u8; 3]>, morph: &KeyMorphology) {
    if let Some(stem) = morph.prefix_stem3
        && !stems.contains(&stem)
    {
        stems.push(stem);
    }
}
