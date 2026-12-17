use crate::core::config::RuntimeConfig;
use crate::core::model::{ClassificationLabel, UrlContext};
use crate::intelligence::features::{FeatureVector, analyze_key_morphology};
use crate::intelligence::guardrails::evaluate_guardrails;
use crate::intelligence::priors::{DomainPriorAction, evaluate_domain_prior};
use crate::intelligence::unwrapper::redirect_decoder::is_structural_redirect_endpoint;
use crate::intelligence::unwrapper::unwrap_url;
use url::Url;

use super::decision_engine::classify_parameter_with_morph;
use super::scoring_weights::{BIAS, WEIGHTS, interaction_term};

/// Single labeled parameter observation extracted from a ground-truth URL corpus.
#[derive(Debug, Clone)]
pub struct CalibratedSample {
    pub features: FeatureVector,
    pub interaction_delta: f32,
    /// `true` when parameter is confirmed Tracking (should strip); `false` when Functional (must keep).
    pub is_tracking: bool,
}

/// Evaluation metrics emphasizing zero breakage via precision-weighted $F_{0.25}$.
#[derive(Debug, Clone, PartialEq)]
pub struct CalibrationReport {
    pub total_samples: usize,
    pub tracking_samples: usize,
    pub functional_samples: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub abstained_uncertain: usize,
    pub precision: f32,
    pub recall: f32,
    pub f0_25: f32,
    pub calibrated_bias: f32,
    pub calibrated_weights: [f32; 18],
    pub recommended_strip_threshold: f32,
    pub recommended_uncertain_lower: f32,
}

/// Extracts Layer-3 training samples from labeled `(raw_url, cleaned_expected_url)` pairs.
///
/// Only extracts parameters that reach Layer 3 (not already short-circuited by Layer 1 guardrails
/// or static domain priors), matching production inference semantics cleanly.
///
/// Time Complexity:  O(sum(|U_i|))
/// Space Complexity: O(M) where M = extracted Layer-3 parameters
pub fn extract_samples_from_corpus(pairs: &[(String, String)]) -> Vec<CalibratedSample> {
    let mut out = Vec::new();
    for (raw_url, expected_url) in pairs {
        let Ok(parsed_in) = Url::parse(raw_url.trim()) else {
            continue;
        };
        let Ok(parsed_exp) = Url::parse(expected_url.trim()) else {
            continue;
        };
        let (unwrapped, _) = unwrap_url(parsed_in, 10);
        let in_pairs: Vec<(String, String)> = unwrapped
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if in_pairs.is_empty() {
            continue;
        }
        let exp_keys: Vec<String> = parsed_exp
            .query_pairs()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();

        let host = unwrapped.host_str().unwrap_or("").to_ascii_lowercase();
        let path = unwrapped.path().to_owned();
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let morphs: Vec<_> = in_pairs
            .iter()
            .map(|(k, _)| analyze_key_morphology(k))
            .collect();
        let known_siblings = morphs
            .iter()
            .filter(|m| m.has_strong_tracking_grammar)
            .count();
        let mut active_stems = Vec::new();
        for m in &morphs {
            if m.has_strong_tracking_grammar {
                if let Some(st) = m.prefix_stem3 {
                    if !active_stems.contains(&st) {
                        active_stems.push(st);
                    }
                }
            }
        }

        let ctx = UrlContext {
            host: host.clone(),
            path: path.clone(),
            has_userinfo: !unwrapped.username().is_empty() || unwrapped.password().is_some(),
            has_path_confusion: path.contains("//"),
            is_transactional_path:
                crate::intelligence::guardrails::auth_oauth::url_has_transactional_context(&path),
            path_segment_count: segments.len(),
            path_has_terminal_id: segments.len() >= 2,
            is_canonical_entity_path: segments.len() >= 2,
            is_item_detail_path: path.contains("/dp/") || path.contains("/itm/"),
            is_redirect_gateway: is_structural_redirect_endpoint(&host, &path),
            total_query_params: in_pairs.len(),
            has_auth_context: crate::intelligence::guardrails::auth_oauth::url_has_auth_context(
                &path, &in_pairs,
            ),
            has_signed_context:
                crate::intelligence::guardrails::crypto_signed::url_has_signed_context_with_url(
                    &unwrapped, &in_pairs,
                ),
            known_tracking_siblings: known_siblings,
            shared_prefix_cohort_max: 0,
            active_tracking_stems: active_stems,
        };

        for (idx, ((k, v), morph)) in in_pairs.iter().zip(morphs.iter()).enumerate() {
            if matches!(
                evaluate_guardrails(&ctx, k, v),
                crate::intelligence::guardrails::GuardrailVerdict::Protect(_)
            ) {
                continue;
            }
            if let Some(prior) = evaluate_domain_prior(&ctx, k, v) {
                let _ = prior.action == DomainPriorAction::Protect;
                continue;
            }
            let fv = FeatureVector::extract_with_morph(&ctx, v, idx, *morph);
            let delta = interaction_term(&ctx, k, v, &fv);
            let is_tracking = !exp_keys.contains(&k.to_ascii_lowercase());
            out.push(CalibratedSample {
                features: fv,
                interaction_delta: delta,
                is_tracking,
            });
        }
    }
    out
}

/// Trains L2-regularized logistic weights with 20x asymmetric false-positive penalty
/// and searches conformal `(uncertain_lower, strip_threshold)` maximizing $F_{0.25}$ with
/// zero (or minimal) functional breakage.
///
/// Time Complexity:  O(epochs * M) where M = sample count
/// Space Complexity: O(M)
pub fn train_asymmetric_calibrated_model(
    samples: &[CalibratedSample],
    fp_cost_multiplier: f32,
    l2_lambda: f32,
    epochs: usize,
) -> CalibrationReport {
    let mut weights = WEIGHTS;
    let mut bias = BIAS;
    let lr = 0.04f32;
    let n = samples.len().max(1) as f32;

    for _ in 0..epochs {
        let mut grad_w = [0.0f32; 18];
        let mut grad_b = 0.0f32;

        for s in samples {
            let mut z = bias + s.interaction_delta;
            for i in 0..18 {
                z += weights[i] * s.features.values[i];
            }
            let p = 1.0 / (1.0 + (-z).exp());
            let y = if s.is_tracking { 1.0f32 } else { 0.0f32 };
            // Asymmetric risk: breaking a functional param (`y=0`, predicted `p>0`) is weighted `fp_cost_multiplier` times worse.
            let sample_weight = if s.is_tracking {
                1.0
            } else {
                fp_cost_multiplier
            };
            let err = sample_weight * (p - y);
            grad_b += err;
            for i in 0..18 {
                grad_w[i] += err * s.features.values[i];
            }
        }

        bias -= lr * (grad_b / n);
        for i in 0..18 {
            let reg = l2_lambda * (weights[i] - WEIGHTS[i]);
            weights[i] -= lr * ((grad_w[i] / n) + reg);
        }
    }

    // Search conformal upper strip threshold maximizing F_{0.25} (precision weighted 16x over recall).
    let mut best_strip = 0.72f32;
    let mut best_f025 = -1.0f32;
    let mut best_fp = usize::MAX;
    let mut best_metrics = (0usize, 0usize, 0usize);

    let probs: Vec<(f32, bool)> = samples
        .iter()
        .map(|s| {
            let mut z = bias + s.interaction_delta;
            for i in 0..18 {
                z += weights[i] * s.features.values[i];
            }
            (1.0 / (1.0 + (-z).exp()), s.is_tracking)
        })
        .collect();

    for step in 55..=98 {
        let th = (step as f32) / 100.0;
        let mut tp = 0usize;
        let mut fp = 0usize;
        let mut fn_ = 0usize;
        for &(p, is_trk) in &probs {
            if p >= th {
                if is_trk {
                    tp += 1;
                } else {
                    fp += 1;
                }
            } else if is_trk {
                fn_ += 1;
            }
        }
        let f025 = compute_f_beta(tp, fp, fn_, 0.25);
        if fp < best_fp || (fp == best_fp && f025 > best_f025) {
            best_fp = fp;
            best_f025 = f025;
            best_strip = th;
            best_metrics = (tp, fp, fn_);
        }
    }

    let uncertain_lower = (best_strip - 0.30).clamp(0.30, 0.55);
    let (tp, fp, fn_) = best_metrics;
    let abstained = probs
        .iter()
        .filter(|&&(p, _)| p >= uncertain_lower && p < best_strip)
        .count();
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f32 / (tp + fp) as f32
    };
    let recall = if tp + fn_ == 0 {
        1.0
    } else {
        tp as f32 / (tp + fn_) as f32
    };

    CalibrationReport {
        total_samples: samples.len(),
        tracking_samples: samples.iter().filter(|s| s.is_tracking).count(),
        functional_samples: samples.iter().filter(|s| !s.is_tracking).count(),
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn_,
        abstained_uncertain: abstained,
        precision,
        recall,
        f0_25: compute_f_beta(tp, fp, fn_, 0.25),
        calibrated_bias: bias,
        calibrated_weights: weights,
        recommended_strip_threshold: best_strip,
        recommended_uncertain_lower: uncertain_lower,
    }
}

/// Evaluates the active `decision_engine` thresholds on a labeled sample slice.
pub fn evaluate_active_decision_band(
    samples: &[CalibratedSample],
    config: &RuntimeConfig,
) -> (usize, usize, usize, f32) {
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    let dummy_ctx = UrlContext {
        host: "example.org".to_owned(),
        path: "/item/123".to_owned(),
        has_userinfo: false,
        has_path_confusion: false,
        is_transactional_path: false,
        path_segment_count: 2,
        path_has_terminal_id: true,
        is_canonical_entity_path: true,
        is_item_detail_path: false,
        is_redirect_gateway: false,
        total_query_params: 2,
        has_auth_context: false,
        has_signed_context: false,
        known_tracking_siblings: 0,
        shared_prefix_cohort_max: 0,
        active_tracking_stems: Vec::new(),
    };

    for s in samples {
        let mut z = BIAS + s.interaction_delta;
        for i in 0..18 {
            z += WEIGHTS[i] * s.features.values[i];
        }
        let p = 1.0 / (1.0 + (-z).exp());
        if p >= config.strip_threshold {
            if s.is_tracking {
                tp += 1;
            } else {
                fp += 1;
            }
        } else if s.is_tracking {
            fn_ += 1;
        }
    }
    let _ = classify_parameter_with_morph(
        &dummy_ctx,
        "utm_source",
        "x",
        0,
        config,
        analyze_key_morphology("utm_source"),
    )
    .label
        == ClassificationLabel::Tracking;
    (tp, fp, fn_, compute_f_beta(tp, fp, fn_, 0.25))
}

fn compute_f_beta(tp: usize, fp: usize, fn_: usize, beta: f32) -> f32 {
    if tp == 0 {
        return 0.0;
    }
    let b2 = beta * beta;
    let num = (1.0 + b2) * (tp as f32);
    let den = (1.0 + b2) * (tp as f32) + b2 * (fn_ as f32) + (fp as f32);
    if den <= 0.0 { 0.0 } else { num / den }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct FixtureItem {
        input: String,
        expected: String,
    }

    #[test]
    fn asymmetric_f025_trainer_eliminates_false_positives_on_real_corpus() {
        let raw = include_str!("../../../tests/fixtures/url_corpus.json");
        let items: Vec<FixtureItem> = serde_json::from_str(raw).unwrap();
        let pairs: Vec<(String, String)> =
            items.into_iter().map(|c| (c.input, c.expected)).collect();

        let samples = extract_samples_from_corpus(&pairs);
        assert!(samples.len() >= 20);

        let report = train_asymmetric_calibrated_model(&samples, 20.0, 0.05, 80);
        assert_eq!(
            report.false_positives, 0,
            "Asymmetric 20x precision trainer must achieve zero breakage"
        );
        assert!(
            report.f0_25 >= 0.85,
            "Expected high F0.25 precision-weighted score, got {}",
            report.f0_25
        );
    }
}
