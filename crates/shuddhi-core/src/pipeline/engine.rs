use crate::config::{CleaningPreset, ClipboardScope, RuntimeConfig};
use crate::error::{Result, ShuddhiError};
use crate::guardrails::crypto_signed::url_has_signed_context_with_url;
use crate::model::{
    ClassificationLabel, CleaningOutcome, DecisionSource, ParamAuditRecord, PrivacyImpact,
    SecurityWarning, TextCleaningOutcome, UrlLocation,
};
use crate::path_and_fragment::{sanitize_fragment, sanitize_path_segments};
use crate::priors::ExternalRuleEvaluator;
use crate::storage::LearningCache;
use crate::text::url_scanner::{extract_standalone_url, replace_url_spans, scan_http_urls};
use crate::text::{inspect_host_homograph, strip_invisible_unicode_watermarks};
use crate::time_util::ElapsedTimer;
use crate::unwrapper::unwrap_url;

use super::context_builder::build_signed_audit_records;
use super::param_evaluator::evaluate_query_parameters;
use super::query_parser::parse_http_url_tolerantly;
use super::share_canonicalizer::canonicalize_share_ready_path;

/// Pure, deterministic 5-layer local purification pass over a single URL.
///
/// Time Complexity:  O(D * |U| + P * |V|) where D = unwrap depth, P = query params, |V| = max value len
/// Space Complexity: O(|U| + P)
pub fn clean_url_with_cache(
    config: &RuntimeConfig,
    cache: &LearningCache,
    raw_url: &str,
) -> Result<CleaningOutcome> {
    clean_url_with_cache_and_pack(config, cache, None, raw_url)
}

/// Pure local purification pass over a single URL with an optional verified external rule evaluator.
///
/// Time Complexity:  O(D * |U| + P * |V|)
/// Space Complexity: O(|U| + P)
pub fn clean_url_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&dyn ExternalRuleEvaluator>,
    raw_url: &str,
) -> Result<CleaningOutcome> {
    let started = ElapsedTimer::start();
    let trimmed = raw_url.trim();
    let (dewatermarked, watermark_count) = strip_invisible_unicode_watermarks(trimmed);
    let parsed =
        parse_http_url_tolerantly(&dewatermarked).map_err(|reason| ShuddhiError::InvalidUrl {
            input: raw_url.to_owned(),
            reason,
        })?;

    let mut security_warnings: Vec<SecurityWarning> = Vec::new();
    if let Some(in_host) = parsed.host_str()
        && let Some(w) = inspect_host_homograph(in_host)
    {
        security_warnings.push(w);
    }

    // Abort whole-URL modification immediately if the incoming URL itself is cryptographically signed.
    let pre_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context_with_url(&parsed, &pre_pairs) {
        let kept_params = build_signed_audit_records(&pre_pairs);
        let original = trimmed.to_owned();
        let cleaned_url = if watermark_count > 0 {
            dewatermarked
        } else {
            original.clone()
        };
        let mut removed_params = Vec::new();
        if watermark_count > 0 {
            removed_params.push(build_watermark_record(watermark_count));
        }
        return Ok(CleaningOutcome {
            cleaned_url,
            original_url: original,
            changed: watermark_count > 0,
            removed_params,
            kept_params,
            unwrapped_hops: Vec::new(),
            pending_probe_candidates: Vec::new(),
            elapsed_micros: started.elapsed_micros(),
            security_warnings,
        });
    }

    // Layer 2: Structural redirect wrapper & AMP unwrapping.
    let (mut working, unwrapped_hops) = unwrap_url(parsed, config.max_unwrap_depth);

    let mut removed_params = Vec::new();
    if watermark_count > 0 {
        removed_params.push(build_watermark_record(watermark_count));
    }
    let mut kept_params = Vec::new();

    if !unwrapped_hops.is_empty() {
        removed_params.push(ParamAuditRecord {
            key: "wrapper".to_owned(),
            value_preview: unwrapped_hops.join(" -> "),
            location: UrlLocation::RedirectWrapper,
            label: ClassificationLabel::Tracking,
            confidence: 0.99,
            entropy_bits: 0.0,
            source: DecisionSource::Layer2Unwrapper,
            reason: "unwrapped redirect/AMP tracking hop".to_owned(),
            privacy_impact: PrivacyImpact::StandardTracker,
        });
    }

    if let Some(out_host) = working.host_str()
        && let Some(w) = inspect_host_homograph(out_host)
        && !security_warnings
            .iter()
            .any(|existing| existing.host == w.host)
    {
        security_warnings.push(w);
    }

    // Short-circuit whole-URL cleaning if the unwrapped target itself is cryptographically signed.
    let post_pairs: Vec<(String, String)> = working
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context_with_url(&working, &post_pairs) {
        kept_params.extend(build_signed_audit_records(&post_pairs));
        let changed = !unwrapped_hops.is_empty() || watermark_count > 0;
        let cleaned_url = if changed {
            working.into()
        } else {
            trimmed.to_owned()
        };
        return Ok(CleaningOutcome {
            original_url: trimmed.to_owned(),
            cleaned_url,
            changed,
            removed_params,
            kept_params,
            unwrapped_hops,
            pending_probe_candidates: Vec::new(),
            elapsed_micros: started.elapsed_micros(),
            security_warnings,
        });
    }

    let raw_query_owned = working.query().map(str::to_owned);
    let mut q_eval = evaluate_query_parameters(
        &mut working,
        raw_query_owned.as_deref(),
        config,
        cache,
        rule_pack,
    );
    removed_params.append(&mut q_eval.removed_params);
    kept_params.append(&mut q_eval.kept_params);

    // Path & fragment sanitization (`/ref=...`, `#utm_*`, optional `#:~:text=...`).
    let mut path_removed = sanitize_path_segments(&mut working);
    let share_ready_changed = if config.preset == CleaningPreset::ShareReady {
        canonicalize_share_ready_path(&mut working)
    } else {
        false
    };
    let mut frag_removed = sanitize_fragment(&mut working, config.strip_text_fragments);
    let path_or_frag_changed =
        !path_removed.is_empty() || !frag_removed.is_empty() || share_ready_changed;
    removed_params.append(&mut path_removed);
    removed_params.append(&mut frag_removed);

    let changed = watermark_count > 0
        || !unwrapped_hops.is_empty()
        || q_eval.query_changed
        || path_or_frag_changed;
    let cleaned_url = if changed {
        working.into()
    } else {
        trimmed.to_owned()
    };

    Ok(CleaningOutcome {
        original_url: trimmed.to_owned(),
        cleaned_url,
        changed,
        removed_params,
        kept_params,
        unwrapped_hops,
        pending_probe_candidates: q_eval.pending_probes,
        elapsed_micros: started.elapsed_micros(),
        security_warnings,
    })
}

fn build_watermark_record(count: usize) -> ParamAuditRecord {
    ParamAuditRecord {
        key: "unicode_watermark".to_owned(),
        value_preview: format!("{count} invisible codepoint(s)"),
        location: UrlLocation::UnicodeWatermark,
        label: ClassificationLabel::Tracking,
        confidence: 1.0,
        entropy_bits: 0.0,
        source: DecisionSource::StructuralSanitizer,
        reason: "stripped invisible zero-width Unicode watermark / bidi control characters"
            .to_owned(),
        privacy_impact: PrivacyImpact::IdentityLeak,
    }
}

/// Scans clipboard or arbitrary text and cleans every eligible HTTP/HTTPS URL.
///
/// Time Complexity:  O(N + sum(|U_i|))
/// Space Complexity: O(N)
pub fn clean_text_with_cache(
    config: &RuntimeConfig,
    cache: &LearningCache,
    text: &str,
) -> TextCleaningOutcome {
    clean_text_with_cache_and_pack(config, cache, None, text)
}

/// Scans clipboard or arbitrary text and cleans every eligible HTTP/HTTPS URL using an optional rule pack.
pub fn clean_text_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&dyn ExternalRuleEvaluator>,
    text: &str,
) -> TextCleaningOutcome {
    // Nanosecond fast exit for non-URL payloads.
    if !text.contains("://") {
        return TextCleaningOutcome {
            original_text: text.to_owned(),
            cleaned_text: text.to_owned(),
            changed: false,
            urls_found: 0,
            urls_cleaned: 0,
            total_params_removed: 0,
            reports: Vec::new(),
            security_warnings: Vec::new(),
        };
    }

    let spans = match config.clipboard_scope {
        ClipboardScope::StandaloneOnly => extract_standalone_url(text).into_iter().collect(),
        ClipboardScope::StandaloneAndEmbedded => {
            if let Some(standalone) = extract_standalone_url(text) {
                vec![standalone]
            } else {
                scan_http_urls(text)
            }
        }
    };

    if spans.is_empty() {
        return TextCleaningOutcome {
            original_text: text.to_owned(),
            cleaned_text: text.to_owned(),
            changed: false,
            urls_found: 0,
            urls_cleaned: 0,
            total_params_removed: 0,
            reports: Vec::new(),
            security_warnings: Vec::new(),
        };
    }

    let mut reports = Vec::with_capacity(spans.len());
    let mut replacements = Vec::new();
    let mut urls_cleaned = 0usize;
    let mut total_params_removed = 0usize;
    let mut security_warnings: Vec<SecurityWarning> = Vec::new();

    for span in spans {
        let slice = &text[span.start..span.end];
        if let Ok(outcome) = clean_url_with_cache_and_pack(config, cache, rule_pack, slice) {
            if outcome.changed {
                urls_cleaned += 1;
                total_params_removed += outcome.removed_params.len();
                replacements.push((span, outcome.cleaned_url.clone()));
            }
            for warn in &outcome.security_warnings {
                if !security_warnings.contains(warn) {
                    security_warnings.push(warn.clone());
                }
            }
            reports.push(outcome);
        }
    }

    let changed = !replacements.is_empty();
    let cleaned_text = if changed {
        replace_url_spans(text, &replacements)
    } else {
        text.to_owned()
    };

    TextCleaningOutcome {
        original_text: text.to_owned(),
        cleaned_text,
        changed,
        urls_found: reports.len(),
        urls_cleaned,
        total_params_removed,
        reports,
        security_warnings,
    }
}
