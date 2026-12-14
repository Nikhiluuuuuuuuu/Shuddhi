use crate::core::model::UrlContext;

use super::entropy::compute_entropy_metrics;
use super::key_morphology::{KeyMorphology, analyze_key_morphology};
use super::value_signature::analyze_value_signature;

/// Fixed-width zero-allocation feature vector representing one URL query parameter candidate.
#[derive(Debug, Clone, Copy)]
pub struct FeatureVector {
    pub values: [f32; 18],
    pub position_ratio: f32,
    pub raw_entropy_bits: f32,
    pub has_strong_tracking_grammar: bool,
    pub is_underscore_private: bool,
    pub is_id_or_event_key: bool,
    pub is_cryptic_short_flag: bool,
    pub is_consonant_acronym: bool,
    pub prefix_stem3: Option<[u8; 3]>,
    pub is_ambiguous_carrier_key: bool,
    pub functional_root_score: f32,
    pub tracking_root_score: f32,
    pub is_dense_opaque_blob: bool,
    pub is_compact_mixed_id: bool,
    pub is_long_numeric_id: bool,
    pub is_known_click_envelope: bool,
    pub is_unix_epoch_timestamp: bool,
    pub is_telemetry_tuple: bool,
    pub is_email_or_pii_leak: bool,
    pub is_boolean_or_unit_flag: bool,
    pub is_clean_small_integer: bool,
    pub is_clean_short_word: bool,
    pub path_has_terminal_id: bool,
}

impl FeatureVector {
    /// Extracts all 18 normalized lexical, entropy, morphological, and structural context features.
    ///
    /// Time Complexity:  O(|key| + |value|)
    /// Space Complexity: O(1) stack scratch
    pub fn extract(ctx: &UrlContext, key: &str, value: &str, param_index: usize) -> Self {
        Self::extract_with_morph(ctx, value, param_index, analyze_key_morphology(key))
    }

    /// Extracts all 18 features reusing an already-computed `KeyMorphology`.
    ///
    /// Time Complexity:  O(|value|)
    /// Space Complexity: O(1) zero heap allocation
    pub fn extract_with_morph(
        ctx: &UrlContext,
        value: &str,
        param_index: usize,
        key_morph: KeyMorphology,
    ) -> Self {
        let entropy = compute_entropy_metrics(value);
        let sig = analyze_value_signature(value, entropy.shannon_bits_per_char);

        let position_ratio = if ctx.total_query_params > 1 {
            (param_index as f32) / ((ctx.total_query_params - 1) as f32)
        } else {
            0.5
        };

        let len_scaled = ((entropy.length as f32) / 64.0).clamp(0.0, 1.5);
        let info_scaled = (entropy.total_information_bits / 240.0).clamp(0.0, 1.5);
        let sibling_boost = ((ctx.known_tracking_siblings as f32) / 3.0).clamp(0.0, 1.0);

        let values = [
            key_morph.tracking_root_score,                              // 0
            key_morph.functional_root_score,                            // 1
            bool_f(key_morph.has_strong_tracking_grammar),              // 2
            bool_f(key_morph.is_ambiguous_carrier_key),                 // 3
            len_scaled,                                                 // 4
            (entropy.shannon_bits_per_char / 5.5).min(1.2),             // 5
            entropy.normalized_entropy,                                 // 6
            info_scaled,                                                // 7
            entropy.class_transition_rate,                              // 8
            entropy.digit_ratio,                                        // 9
            bool_f(sig.is_known_click_envelope),                        // 10
            bool_f(sig.is_uuid || sig.is_long_hex),                     // 11
            bool_f(sig.is_dense_opaque_blob || sig.is_telemetry_tuple), // 12
            bool_f(sig.is_email_or_pii_leak),                           // 13
            bool_f(sig.is_clean_small_integer),                         // 14
            bool_f(sig.is_clean_short_word),                            // 15
            bool_f(ctx.path_has_terminal_id),                           // 16
            0.5 * position_ratio + 0.5 * sibling_boost,                 // 17
        ];

        Self {
            values,
            position_ratio,
            raw_entropy_bits: entropy.shannon_bits_per_char,
            has_strong_tracking_grammar: key_morph.has_strong_tracking_grammar,
            is_underscore_private: key_morph.is_underscore_private,
            is_id_or_event_key: key_morph.is_id_or_event_key,
            is_cryptic_short_flag: key_morph.is_cryptic_short_flag,
            is_consonant_acronym: key_morph.is_consonant_acronym,
            prefix_stem3: key_morph.prefix_stem3,
            is_ambiguous_carrier_key: key_morph.is_ambiguous_carrier_key,
            functional_root_score: key_morph.functional_root_score,
            tracking_root_score: key_morph.tracking_root_score,
            is_dense_opaque_blob: sig.is_dense_opaque_blob,
            is_compact_mixed_id: sig.is_compact_mixed_id,
            is_long_numeric_id: sig.is_long_numeric_id,
            is_known_click_envelope: sig.is_known_click_envelope,
            is_unix_epoch_timestamp: sig.is_unix_epoch_timestamp,
            is_telemetry_tuple: sig.is_telemetry_tuple,
            is_email_or_pii_leak: sig.is_email_or_pii_leak,
            is_boolean_or_unit_flag: sig.is_boolean_or_unit_flag,
            is_clean_small_integer: sig.is_clean_small_integer,
            is_clean_short_word: sig.is_clean_short_word,
            path_has_terminal_id: ctx.path_has_terminal_id,
        }
    }
}

#[inline]
fn bool_f(flag: bool) -> f32 {
    if flag { 1.0 } else { 0.0 }
}
