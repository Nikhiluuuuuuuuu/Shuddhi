use url::Url;

use crate::classifier::{classify_parameter_with_morph, reclassify_with_updated_context};
use crate::config::{PrivacyMode, RuntimeConfig};
use crate::features::FeatureVector;
use crate::guardrails::{
    GuardrailVerdict, evaluate_functional_guardrails, evaluate_security_guardrails_with_morph,
};
use crate::model::{
    ClassificationLabel, DecisionSource, ParamAuditRecord, PendingProbeTarget, PrivacyImpact,
    UrlLocation,
};
use crate::priors::{DomainPriorAction, ExternalRuleEvaluator, evaluate_domain_prior};
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache};
use crate::text::{infer_privacy_impact, social_identity_leak_explanation};

use super::context_builder::{build_url_context_with_morphs, record_active_stem_from_morph};
use super::query_parser::{
    build_candidate_without_index, build_candidate_without_key, is_key_probe_eligible,
    parse_lossless_query_segments, rebuild_lossless_query,
};

pub(crate) struct QueryEvalOutput {
    pub query_changed: bool,
    pub removed_params: Vec<ParamAuditRecord>,
    pub kept_params: Vec<ParamAuditRecord>,
    pub pending_probes: Vec<PendingProbeTarget>,
}

/// Evaluates all query parameters across Guardrails, Undo overrides, Domain Priors, Signed Packs,
/// Learning Cache, Statistical Classifier, Cross-Host Consensus, and Pass-2 Sibling Propagation.
///
/// Time Complexity:  O(P * (|key| + |value|))
/// Space Complexity: O(P)
pub(crate) fn evaluate_query_parameters(
    working: &mut Url,
    raw_query: Option<&str>,
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&dyn ExternalRuleEvaluator>,
) -> QueryEvalOutput {
    let mut removed_params = Vec::new();
    let mut kept_params = Vec::new();
    let mut pending_probes = Vec::new();

    if raw_query.is_none() {
        return QueryEvalOutput {
            query_changed: false,
            removed_params,
            kept_params,
            pending_probes,
        };
    }

    let (raw_segments, segments_repaired, query_delim) = parse_lossless_query_segments(raw_query);
    let pairs: Vec<(String, String)> = raw_segments
        .iter()
        .map(|(_, k, v)| (k.clone(), v.clone()))
        .collect();

    let (mut ctx, morphs) = build_url_context_with_morphs(working, &pairs);
    let url_probe_eligible = config.privacy_mode == PrivacyMode::BalancedHybrid
        && !ctx.has_userinfo
        && !ctx.has_path_confusion
        && !ctx.is_transactional_path
        && !ctx.has_auth_context
        && !ctx.has_signed_context;

    let mut kept_indices = Vec::with_capacity(pairs.len());
    let mut pass1_layer3_kept: Vec<(usize, usize, FeatureVector)> = Vec::new();
    let mut total_detected_trackers = ctx.known_tracking_siblings;

    for (idx, (key, value)) in pairs.iter().enumerate() {
        let morph = morphs[idx];

        // Layer 1a: Cryptographic, OAuth, capability, opt-out & transactional safety guardrails.
        if let GuardrailVerdict::Protect(reason) =
            evaluate_security_guardrails_with_morph(&ctx, key, value, &morph)
        {
            kept_indices.push(idx);
            kept_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Functional,
                confidence: 0.99,
                entropy_bits: 0.0,
                source: DecisionSource::Layer1Guardrail,
                reason: reason.to_owned(),
                privacy_impact: PrivacyImpact::FunctionalPreserved,
            });
            continue;
        }

        // Layer 5a: Self-learned per-domain user override always takes precedence.
        let cached_entry = cache.lookup(&ctx.host, key);
        if let Some(learned) = cached_entry
            && learned.source == LearnedSource::UserUndoOverride
        {
            kept_indices.push(idx);
            kept_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Functional,
                confidence: learned.confidence,
                entropy_bits: 0.0,
                source: DecisionSource::Layer5UserUndoOverride,
                reason: "preserved by on-device self-learning memory".to_owned(),
                privacy_impact: PrivacyImpact::FunctionalPreserved,
            });
            continue;
        }

        // Layer 2.5a: Strictly parsed-hostname domain priors (immune to `@` userinfo & `//` path spoofing).
        if let Some(prior) = evaluate_domain_prior(&ctx, key, value) {
            match prior.action {
                DomainPriorAction::Protect => {
                    kept_indices.push(idx);
                    kept_params.push(ParamAuditRecord {
                        key: key.clone(),
                        value_preview: ParamAuditRecord::preview_value(value, 28),
                        location: UrlLocation::QueryParam,
                        label: ClassificationLabel::Functional,
                        confidence: 0.99,
                        entropy_bits: 0.0,
                        source: DecisionSource::Layer1Guardrail,
                        reason: prior.reason.to_owned(),
                        privacy_impact: PrivacyImpact::FunctionalPreserved,
                    });
                }
                DomainPriorAction::Strip => {
                    total_detected_trackers += 1;
                    record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                    let impact = infer_privacy_impact(&ctx.host, key, false);
                    let reason = social_identity_leak_explanation(&ctx.host, key)
                        .unwrap_or(prior.reason)
                        .to_owned();
                    removed_params.push(ParamAuditRecord {
                        key: key.clone(),
                        value_preview: ParamAuditRecord::preview_value(value, 28),
                        location: UrlLocation::QueryParam,
                        label: ClassificationLabel::Tracking,
                        confidence: 0.97,
                        entropy_bits: 0.0,
                        source: DecisionSource::StructuralSanitizer,
                        reason,
                        privacy_impact: impact,
                    });
                }
            }
            continue;
        }

        // Layer 2.5b: Verified Ed25519-signed delta rule pack (ClearURLs / Brave / AdGuard).
        if !ctx.has_userinfo
            && !ctx.has_path_confusion
            && let Some(pack_action) = rule_pack.and_then(|p| p.evaluate(&ctx.host, key))
        {
            match pack_action {
                DomainPriorAction::Protect => {
                    kept_indices.push(idx);
                    kept_params.push(ParamAuditRecord {
                        key: key.clone(),
                        value_preview: ParamAuditRecord::preview_value(value, 28),
                        location: UrlLocation::QueryParam,
                        label: ClassificationLabel::Functional,
                        confidence: 0.99,
                        entropy_bits: 0.0,
                        source: DecisionSource::Layer1Guardrail,
                        reason: "preserved by signed rule pack exception".to_owned(),
                        privacy_impact: PrivacyImpact::FunctionalPreserved,
                    });
                }
                DomainPriorAction::Strip => {
                    total_detected_trackers += 1;
                    record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                    let impact = infer_privacy_impact(&ctx.host, key, false);
                    let reason = social_identity_leak_explanation(&ctx.host, key)
                        .unwrap_or("stripped via signed delta rule pack")
                        .to_owned();
                    removed_params.push(ParamAuditRecord {
                        key: key.clone(),
                        value_preview: ParamAuditRecord::preview_value(value, 28),
                        location: UrlLocation::QueryParam,
                        label: ClassificationLabel::Tracking,
                        confidence: 0.98,
                        entropy_bits: 0.0,
                        source: DecisionSource::StructuralSanitizer,
                        reason,
                        privacy_impact: impact,
                    });
                }
            }
            continue;
        }

        // Layer 1b: Core universal functional state parameters (pagination, sort, search, timestamps, etc.).
        if let GuardrailVerdict::Protect(reason) = evaluate_functional_guardrails(&ctx, key, value)
        {
            kept_indices.push(idx);
            kept_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Functional,
                confidence: 0.99,
                entropy_bits: 0.0,
                source: DecisionSource::Layer1Guardrail,
                reason: reason.to_owned(),
                privacy_impact: PrivacyImpact::FunctionalPreserved,
            });
            continue;
        }

        // Layer 5b: Verified tracking verdict from on-device cache.
        if let Some(learned) = cached_entry
            && learned.verdict == LearnedVerdict::Tracking
        {
            total_detected_trackers += 1;
            record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
            removed_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Tracking,
                confidence: learned.confidence,
                entropy_bits: 0.0,
                source: DecisionSource::Layer5LearnedMemory,
                reason: "stripped via verified on-device canonical memory".to_owned(),
                privacy_impact: infer_privacy_impact(&ctx.host, key, false),
            });
            continue;
        }

        // Layer 3: Compiled morphological + Shannon entropy + contextual ML scorer (reuses `morph`).
        let decision = classify_parameter_with_morph(&ctx, key, value, idx, config, morph);

        // Honor automated `CanonicalProbe` Functional verdicts only when Layer 3 is NOT high-certainty tracking.
        if let Some(learned) = cached_entry
            && learned.verdict == LearnedVerdict::Functional
            && !decision.features.has_strong_tracking_grammar
            && decision.probability < 0.85
        {
            kept_indices.push(idx);
            kept_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Functional,
                confidence: learned.confidence,
                entropy_bits: decision.entropy_bits,
                source: DecisionSource::Layer5LearnedMemory,
                reason: "preserved by verified on-device canonical probe memory".to_owned(),
                privacy_impact: PrivacyImpact::FunctionalPreserved,
            });
            continue;
        }

        // Cross-host consensus promotion: strip unseen keys confirmed across >= 2 independent domains.
        if decision.label != ClassificationLabel::Tracking
            && decision.features.functional_root_score < 0.05
            && cache.global_tracking_consensus(key).is_some()
        {
            total_detected_trackers += 1;
            record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
            removed_params.push(ParamAuditRecord {
                key: key.clone(),
                value_preview: ParamAuditRecord::preview_value(value, 28),
                location: UrlLocation::QueryParam,
                label: ClassificationLabel::Tracking,
                confidence: 0.92,
                entropy_bits: decision.entropy_bits,
                source: DecisionSource::Layer5LearnedMemory,
                reason: "stripped via cross-site canonical consensus".to_owned(),
                privacy_impact: infer_privacy_impact(&ctx.host, key, false),
            });
            continue;
        }

        match decision.label {
            ClassificationLabel::Tracking => {
                total_detected_trackers += 1;
                record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                let impact = if decision.features.values[13] > 0.5 {
                    PrivacyImpact::IdentityLeak
                } else {
                    infer_privacy_impact(&ctx.host, key, false)
                };
                removed_params.push(ParamAuditRecord {
                    key: key.clone(),
                    value_preview: ParamAuditRecord::preview_value(value, 28),
                    location: UrlLocation::QueryParam,
                    label: ClassificationLabel::Tracking,
                    confidence: decision.probability,
                    entropy_bits: decision.entropy_bits,
                    source: DecisionSource::Layer3Classifier,
                    reason: decision.reason,
                    privacy_impact: impact,
                });
            }
            ClassificationLabel::Uncertain => {
                let kept_pos = kept_indices.len();
                kept_indices.push(idx);
                kept_params.push(ParamAuditRecord {
                    key: key.clone(),
                    value_preview: ParamAuditRecord::preview_value(value, 28),
                    location: UrlLocation::QueryParam,
                    label: ClassificationLabel::Uncertain,
                    confidence: decision.probability,
                    entropy_bits: decision.entropy_bits,
                    source: DecisionSource::Layer3Classifier,
                    reason: decision.reason,
                    privacy_impact: PrivacyImpact::FunctionalPreserved,
                });
                pass1_layer3_kept.push((idx, kept_pos, decision.features));

                if url_probe_eligible && is_key_probe_eligible(key) {
                    let stripped_candidate = build_candidate_without_index(working, &pairs, idx);
                    pending_probes.push(PendingProbeTarget {
                        host: ctx.host.clone(),
                        key: key.clone(),
                        stripped_candidate_url: stripped_candidate,
                    });
                }
            }
            ClassificationLabel::Functional => {
                let kept_pos = kept_indices.len();
                kept_indices.push(idx);
                kept_params.push(ParamAuditRecord {
                    key: key.clone(),
                    value_preview: ParamAuditRecord::preview_value(value, 28),
                    location: UrlLocation::QueryParam,
                    label: ClassificationLabel::Functional,
                    confidence: 1.0 - decision.probability,
                    entropy_bits: decision.entropy_bits,
                    source: DecisionSource::Layer3Classifier,
                    reason: decision.reason,
                    privacy_impact: PrivacyImpact::FunctionalPreserved,
                });
                pass1_layer3_kept.push((idx, kept_pos, decision.features));

                if url_probe_eligible
                    && is_key_probe_eligible(key)
                    && ctx.path_has_terminal_id
                    && decision.features.functional_root_score < 0.05
                    && decision.probability >= 0.20
                {
                    let stripped_candidate = build_candidate_without_index(working, &pairs, idx);
                    pending_probes.push(PendingProbeTarget {
                        host: ctx.host.clone(),
                        key: key.clone(),
                        stripped_candidate_url: stripped_candidate,
                    });
                }
            }
        }
    }

    // Pass 2: Re-evaluate Layer-3 kept ambiguous keys using Factor Graph prefix propagation & sibling context.
    if !pass1_layer3_kept.is_empty()
        && (total_detected_trackers > ctx.known_tracking_siblings
            || !ctx.active_tracking_stems.is_empty())
    {
        ctx.known_tracking_siblings = ctx.known_tracking_siblings.max(total_detected_trackers);
        let mut promoted_kept_positions = Vec::new();
        for (pair_idx, kept_pos, fv) in pass1_layer3_kept {
            let (ref key, ref value) = pairs[pair_idx];
            let recheck = reclassify_with_updated_context(&ctx, key, value, fv, config);
            if recheck.label == ClassificationLabel::Tracking {
                promoted_kept_positions.push(kept_pos);
                removed_params.push(ParamAuditRecord {
                    key: key.clone(),
                    value_preview: ParamAuditRecord::preview_value(value, 28),
                    location: UrlLocation::QueryParam,
                    label: ClassificationLabel::Tracking,
                    confidence: recheck.probability,
                    entropy_bits: recheck.entropy_bits,
                    source: DecisionSource::Layer3Classifier,
                    reason: format!("{} + sibling tracking context", recheck.reason),
                    privacy_impact: infer_privacy_impact(&ctx.host, key, false),
                });
            }
        }
        if !promoted_kept_positions.is_empty() {
            promoted_kept_positions.sort_unstable_by(|a, b| b.cmp(a));
            for pos in promoted_kept_positions {
                kept_indices.remove(pos);
                kept_params.remove(pos);
            }
            pending_probes.retain(|p| {
                !removed_params
                    .iter()
                    .any(|r| r.key.eq_ignore_ascii_case(&p.key))
            });
        }
    }

    let query_changed = kept_indices.len() != raw_segments.len() || segments_repaired;
    if query_changed {
        if kept_indices.is_empty() {
            working.set_query(None);
        } else {
            let rebuilt = rebuild_lossless_query(&raw_segments, &kept_indices, query_delim);
            working.set_query(Some(&rebuilt));
        }
    }

    // Zero-Tracker Probe Privacy Guarantee: rebuild every pending probe candidate strictly from `kept_indices`.
    if !pending_probes.is_empty() && query_changed {
        let kept_pairs: Vec<(String, String)> =
            kept_indices.iter().map(|&idx| pairs[idx].clone()).collect();
        for probe in &mut pending_probes {
            probe.stripped_candidate_url =
                build_candidate_without_key(working, &kept_pairs, &probe.key);
        }
    }

    QueryEvalOutput {
        query_changed,
        removed_params,
        kept_params,
        pending_probes,
    }
}
