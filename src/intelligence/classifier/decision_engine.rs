use crate::core::config::RuntimeConfig;
use crate::core::model::{ClassificationLabel, UrlContext};
use crate::intelligence::features::{FeatureVector, KeyMorphology};

use super::scoring_weights::{BIAS, WEIGHTS, interaction_term};

/// Output of the Layer 3 statistical feature classifier.
#[derive(Debug, Clone)]
pub struct ClassifierDecision {
    pub label: ClassificationLabel,
    pub probability: f32,
    pub entropy_bits: f32,
    pub reason: String,
    pub features: FeatureVector,
}

/// Computes tracking probability via calibrated logistic scoring and tri-state thresholding.
///
/// Time Complexity:  O(|key| + |value|) for feature extraction + O(1) dot product
/// Space Complexity: O(1) zero heap token allocation
pub fn classify_parameter(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    param_index: usize,
    config: &RuntimeConfig,
) -> ClassifierDecision {
    let fv = FeatureVector::extract(ctx, key, value, param_index);
    score_extracted_vector(ctx, key, value, fv, config)
}

/// Evaluates tracking probability reusing a precomputed `KeyMorphology`.
///
/// Time Complexity:  O(|value|) for entropy/value signature + O(1) scoring
/// Space Complexity: O(1)
pub fn classify_parameter_with_morph(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    param_index: usize,
    config: &RuntimeConfig,
    key_morph: KeyMorphology,
) -> ClassifierDecision {
    let fv = FeatureVector::extract_with_morph(ctx, value, param_index, key_morph);
    score_extracted_vector(ctx, key, value, fv, config)
}

/// Fast Pass-2 re-evaluation reusing the already-extracted `FeatureVector` without re-scanning strings.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn reclassify_with_updated_context(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    mut fv: FeatureVector,
    config: &RuntimeConfig,
) -> ClassifierDecision {
    let sibling_boost = ((ctx.known_tracking_siblings as f32) / 3.0).clamp(0.0, 1.0);
    fv.values[17] = 0.5 * fv.position_ratio + 0.5 * sibling_boost;
    score_extracted_vector(ctx, key, value, fv, config)
}

fn score_extracted_vector(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    fv: FeatureVector,
    config: &RuntimeConfig,
) -> ClassifierDecision {
    let mut logit = BIAS;
    for (w, x) in WEIGHTS.iter().zip(fv.values.iter()) {
        logit += w * x;
    }
    logit += interaction_term(ctx, key, value, &fv);

    let prob = sigmoid(logit);

    let label = if prob >= config.strip_threshold {
        ClassificationLabel::Tracking
    } else if prob >= config.uncertain_lower {
        ClassificationLabel::Uncertain
    } else {
        ClassificationLabel::Functional
    };

    let reason = build_reason(&fv, label, prob);

    ClassifierDecision {
        label,
        probability: prob,
        entropy_bits: fv.raw_entropy_bits,
        reason,
        features: fv,
    }
}

#[inline]
fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z).exp())
}

fn build_reason(fv: &FeatureVector, label: ClassificationLabel, prob: f32) -> String {
    match label {
        ClassificationLabel::Tracking => {
            if fv.has_strong_tracking_grammar {
                format!("tracking key grammar (p={prob:.2})")
            } else if fv.is_known_click_envelope {
                format!("click-ID cryptographic payload (p={prob:.2})")
            } else if fv.is_email_or_pii_leak {
                format!("PII/email leakage token (p={prob:.2})")
            } else if fv.is_dense_opaque_blob {
                format!(
                    "high-entropy opaque token ({:.2} bits/char, p={prob:.2})",
                    fv.raw_entropy_bits
                )
            } else if fv.is_underscore_private {
                format!("underscore instrumentation parameter (p={prob:.2})")
            } else if fv.is_compact_mixed_id {
                format!("compact mixed-class attribution token (p={prob:.2})")
            } else {
                format!("morphological/contextual tracking signature (p={prob:.2})")
            }
        }
        ClassificationLabel::Uncertain => format!(
            "borderline token ({:.2} bits/char, p={prob:.2}); eligible for canonical probe",
            fv.raw_entropy_bits
        ),
        ClassificationLabel::Functional => {
            if fv.functional_root_score > 0.0 {
                format!("functional semantic key (p={prob:.2})")
            } else {
                format!("low-risk benign parameter (p={prob:.2})")
            }
        }
    }
}
