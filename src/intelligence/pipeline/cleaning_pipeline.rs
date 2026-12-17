use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use url::Url;

use crate::core::config::{CleaningPreset, ClipboardScope, PrivacyMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::core::model::{
    ClassificationLabel, CleaningOutcome, DecisionSource, ParamAuditRecord, PendingProbeTarget,
    TextCleaningOutcome, UrlContext, UrlLocation,
};
use crate::core::text::url_scanner::{extract_standalone_url, replace_url_spans, scan_http_urls};
use crate::core::text::{escape_tolerant_url_tail, has_http_scheme_prefix, with_lower_ascii};
use crate::intelligence::classifier::{
    classify_parameter_with_morph, reclassify_with_updated_context,
};
use crate::intelligence::features::{FeatureVector, KeyMorphology, analyze_key_morphology};
use crate::intelligence::guardrails::auth_oauth::{
    url_has_auth_context, url_has_transactional_context,
};
use crate::intelligence::guardrails::crypto_signed::url_has_signed_context_with_url;
use crate::intelligence::guardrails::{
    GuardrailVerdict, evaluate_functional_guardrails, evaluate_security_guardrails_with_morph,
};
use crate::intelligence::path_and_fragment::{sanitize_fragment, sanitize_path_segments};
use crate::intelligence::priors::{DomainPriorAction, RulePack, evaluate_domain_prior};
use crate::intelligence::unwrapper::redirect_decoder::is_structural_redirect_endpoint;
use crate::intelligence::unwrapper::unwrap_url;
use crate::intelligence::verifier::{
    is_blackbox_redirect_candidate, resolve_shortlink_cleanly, verify_batch_and_isolate,
};
use crate::storage::{LearnedSource, LearnedVerdict, LearningCache};

/// Thread-safe orchestration facade binding configuration, self-learning memory, signed delta rule packs, and pipeline.
#[derive(Debug, Clone)]
pub struct CleaningEngine {
    pub config: RuntimeConfig,
    pub cache: Arc<RwLock<LearningCache>>,
    pub rule_pack: Arc<RwLock<Option<RulePack>>>,
}

impl CleaningEngine {
    pub fn new(config: RuntimeConfig, cache: LearningCache) -> Result<Self> {
        config.validate()?;
        let pack_path = config.rule_pack_path();
        let loaded_pack = if pack_path.is_file() {
            let expected_pk = config.parsed_pack_pubkey()?;
            RulePack::load_verified_file(&pack_path, expected_pk.as_ref()).ok()
        } else {
            None
        };
        Ok(Self {
            config,
            cache: Arc::new(RwLock::new(cache)),
            rule_pack: Arc::new(RwLock::new(loaded_pack)),
        })
    }

    /// Constructs an engine with an explicit verified `RulePack` (used in deterministic tests/CLI).
    pub fn with_rule_pack(
        config: RuntimeConfig,
        cache: LearningCache,
        pack: Option<RulePack>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            cache: Arc::new(RwLock::new(cache)),
            rule_pack: Arc::new(RwLock::new(pack)),
        })
    }

    /// Executes the fast local pipeline (< 1ms) on a single URL.
    pub fn clean_url(&self, raw_url: &str) -> Result<CleaningOutcome> {
        let guard = self.cache.read().map_err(|_| {
            ShuddhiError::ClipboardUnavailable("learning cache lock poisoned".to_owned())
        })?;
        let pack_guard = self.rule_pack.read().ok();
        let pack_ref = pack_guard.as_ref().and_then(|g| g.as_ref());
        clean_url_with_cache_and_pack(&self.config, &guard, pack_ref, raw_url)
    }

    /// Scans and cleans standalone or embedded URLs inside arbitrary text.
    pub fn clean_text(&self, text: &str) -> TextCleaningOutcome {
        match self.cache.read() {
            Ok(guard) => {
                let pack_guard = self.rule_pack.read().ok();
                let pack_ref = pack_guard.as_ref().and_then(|g| g.as_ref());
                clean_text_with_cache_and_pack(&self.config, &guard, pack_ref, text)
            }
            Err(_) => TextCleaningOutcome {
                original_text: text.to_owned(),
                cleaned_text: text.to_owned(),
                changed: false,
                urls_found: 0,
                urls_cleaned: 0,
                total_params_removed: 0,
                reports: Vec::new(),
            },
        }
    }

    /// Runs Layer 4 Clean-Probe verification for pending uncertain parameters or public shortlinks.
    ///
    /// Returns `Some(updated_url)` if network canonical verification discovered additional cleanups.
    pub fn verify_and_learn_async_targets(
        &self,
        outcome: &CleaningOutcome,
        allow_local_http: bool,
    ) -> Option<String> {
        if self.config.privacy_mode == PrivacyMode::StrictOffline {
            return None;
        }

        let mut working_url = Url::parse(&outcome.cleaned_url).ok()?;
        let mut modified = false;

        // 1. Hop-by-hop privacy-preserving redirect/shortlink unwrapping without external tracking leakage.
        let mut active_candidates: Vec<PendingProbeTarget> =
            outcome.pending_probe_candidates.clone();
        if is_blackbox_redirect_candidate(&working_url) {
            if let Ok((resolved, _trace)) =
                resolve_shortlink_cleanly(&working_url, &self.config, allow_local_http, |u| {
                    self.clean_url(u.as_str())
                        .and_then(|res| {
                            Url::parse(&res.cleaned_url).map_err(|e| ShuddhiError::InvalidUrl {
                                input: res.cleaned_url,
                                reason: e.to_string(),
                            })
                        })
                        .unwrap_or_else(|_| u.clone())
                })
            {
                if resolved != working_url {
                    if let Ok(recleaned) = self.clean_url(resolved.as_str()) {
                        if let Ok(parsed_recleaned) = Url::parse(&recleaned.cleaned_url) {
                            working_url = parsed_recleaned;
                            active_candidates = recleaned.pending_probe_candidates;
                        } else {
                            working_url = resolved;
                        }
                    } else {
                        working_url = resolved;
                    }
                    modified = true;
                }
            }
        }

        // 2. 1-RTT Batch Clean-Probe with Zero-UID SimHash Differential & parallel isolation.
        let batch_result = verify_batch_and_isolate(
            &working_url,
            &active_candidates,
            &self.config,
            allow_local_http,
        );

        let mut confirmed_keys: Vec<String> = Vec::new();
        if !batch_result.confirmed_tracking.is_empty()
            || !batch_result.required_functional.is_empty()
        {
            if let Ok(mut cache) = self.cache.write() {
                for (host, key) in &batch_result.confirmed_tracking {
                    cache.record(
                        host,
                        key,
                        LearnedVerdict::Tracking,
                        LearnedSource::CanonicalProbe,
                        0.95,
                    );
                    confirmed_keys.push(key.to_ascii_lowercase());
                }
                for (host, key) in &batch_result.required_functional {
                    cache.record(
                        host,
                        key,
                        LearnedVerdict::Functional,
                        LearnedSource::CanonicalProbe,
                        0.96,
                    );
                }
                let _ = cache.save();
            } else {
                for (_, key) in &batch_result.confirmed_tracking {
                    confirmed_keys.push(key.to_ascii_lowercase());
                }
            }
        }

        if !confirmed_keys.is_empty() {
            let kept: Vec<(String, String)> = working_url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .filter(|(k, _)| !confirmed_keys.contains(&k.to_ascii_lowercase()))
                .collect();
            if kept.is_empty() {
                working_url.set_query(None);
            } else {
                working_url.query_pairs_mut().clear().extend_pairs(kept);
            }
            modified = true;
        }

        if modified {
            Some(working_url.into())
        } else {
            None
        }
    }
}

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

/// Pure local purification pass over a single URL with an optional verified signed `RulePack`.
///
/// Time Complexity:  O(D * |U| + P * |V|)
/// Space Complexity: O(|U| + P)
pub fn clean_url_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&RulePack>,
    raw_url: &str,
) -> Result<CleaningOutcome> {
    let started = Instant::now();
    let trimmed = raw_url.trim();
    let parsed = parse_http_url_tolerantly(trimmed).map_err(|reason| ShuddhiError::InvalidUrl {
        input: raw_url.to_owned(),
        reason,
    })?;

    // Abort whole-URL modification immediately if the incoming URL itself is cryptographically signed.
    let pre_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context_with_url(&parsed, &pre_pairs) {
        let kept_params = build_signed_audit_records(&pre_pairs);
        let original = raw_url.trim().to_owned();
        return Ok(CleaningOutcome {
            cleaned_url: original.clone(),
            original_url: original,
            changed: false,
            removed_params: Vec::new(),
            kept_params,
            unwrapped_hops: Vec::new(),
            pending_probe_candidates: Vec::new(),
            elapsed_micros: started.elapsed().as_micros() as u64,
        });
    }

    // Layer 2: Structural redirect wrapper & AMP unwrapping.
    let (mut working, unwrapped_hops) = unwrap_url(parsed, config.max_unwrap_depth);

    let mut removed_params = Vec::new();
    let mut kept_params = Vec::new();
    let mut pending_probes = Vec::new();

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
        });
    }

    // Short-circuit whole-URL cleaning if the unwrapped target itself is cryptographically signed.
    let post_pairs: Vec<(String, String)> = working
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context_with_url(&working, &post_pairs) {
        kept_params.extend(build_signed_audit_records(&post_pairs));
        let changed = !unwrapped_hops.is_empty();
        let cleaned_url = if changed {
            working.into()
        } else {
            raw_url.trim().to_owned()
        };
        return Ok(CleaningOutcome {
            original_url: raw_url.trim().to_owned(),
            cleaned_url,
            changed,
            removed_params,
            kept_params,
            unwrapped_hops,
            pending_probe_candidates: Vec::new(),
            elapsed_micros: started.elapsed().as_micros() as u64,
        });
    }

    let raw_query_owned = working.query().map(str::to_owned);
    let mut query_changed = false;

    if raw_query_owned.is_some() {
        let (raw_segments, segments_repaired, query_delim) =
            parse_lossless_query_segments(raw_query_owned.as_deref());
        let pairs: Vec<(String, String)> = raw_segments
            .iter()
            .map(|(_, k, v)| (k.clone(), v.clone()))
            .collect();

        let (mut ctx, morphs) = build_url_context_with_morphs(&working, &pairs);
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
                });
                continue;
            }

            // Layer 5a: Self-learned per-domain user override always takes precedence.
            let cached_entry = cache.lookup(&ctx.host, key);
            if let Some(learned) = cached_entry {
                if learned.source == LearnedSource::UserUndoOverride {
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
                    });
                    continue;
                }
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
                        });
                    }
                    DomainPriorAction::Strip => {
                        total_detected_trackers += 1;
                        record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                        removed_params.push(ParamAuditRecord {
                            key: key.clone(),
                            value_preview: ParamAuditRecord::preview_value(value, 28),
                            location: UrlLocation::QueryParam,
                            label: ClassificationLabel::Tracking,
                            confidence: 0.97,
                            entropy_bits: 0.0,
                            source: DecisionSource::StructuralSanitizer,
                            reason: prior.reason.to_owned(),
                        });
                    }
                }
                continue;
            }

            // Layer 2.5b: Verified Ed25519-signed delta rule pack (ClearURLs / Brave / AdGuard).
            if !ctx.has_userinfo && !ctx.has_path_confusion {
                if let Some(pack_action) = rule_pack.and_then(|p| p.evaluate(&ctx.host, key)) {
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
                            });
                        }
                        DomainPriorAction::Strip => {
                            total_detected_trackers += 1;
                            record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                            removed_params.push(ParamAuditRecord {
                                key: key.clone(),
                                value_preview: ParamAuditRecord::preview_value(value, 28),
                                location: UrlLocation::QueryParam,
                                label: ClassificationLabel::Tracking,
                                confidence: 0.98,
                                entropy_bits: 0.0,
                                source: DecisionSource::StructuralSanitizer,
                                reason: "stripped via signed delta rule pack".to_owned(),
                            });
                        }
                    }
                    continue;
                }
            }

            // Layer 1b: Core universal functional state parameters (pagination, sort, search, timestamps, etc.).
            if let GuardrailVerdict::Protect(reason) =
                evaluate_functional_guardrails(&ctx, key, value)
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
                });
                continue;
            }

            // Layer 5b: Verified tracking verdict from on-device cache.
            if let Some(learned) = cached_entry {
                if learned.verdict == LearnedVerdict::Tracking {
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
                    });
                    continue;
                }
            }

            // Layer 3: Compiled morphological + Shannon entropy + contextual ML scorer (reuses `morph`).
            let decision = classify_parameter_with_morph(&ctx, key, value, idx, config, morph);

            // Honor automated `CanonicalProbe` Functional verdicts only when Layer 3 is NOT high-certainty tracking.
            if let Some(learned) = cached_entry {
                if learned.verdict == LearnedVerdict::Functional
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
                    });
                    continue;
                }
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
                });
                continue;
            }

            match decision.label {
                ClassificationLabel::Tracking => {
                    total_detected_trackers += 1;
                    record_active_stem_from_morph(&mut ctx.active_tracking_stems, &morph);
                    removed_params.push(ParamAuditRecord {
                        key: key.clone(),
                        value_preview: ParamAuditRecord::preview_value(value, 28),
                        location: UrlLocation::QueryParam,
                        label: ClassificationLabel::Tracking,
                        confidence: decision.probability,
                        entropy_bits: decision.entropy_bits,
                        source: DecisionSource::Layer3Classifier,
                        reason: decision.reason,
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
                    });
                    pass1_layer3_kept.push((idx, kept_pos, decision.features));

                    if url_probe_eligible && is_key_probe_eligible(key) {
                        let stripped_candidate =
                            build_candidate_without_index(&working, &pairs, idx);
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
                    });
                    pass1_layer3_kept.push((idx, kept_pos, decision.features));

                    // In Hybrid mode, even unfamiliar non-guardrail params on resource-addressed paths
                    // with non-trivial score (>= 0.20) are queued for 1-RTT Batch Clean-Probe discovery.
                    if url_probe_eligible
                        && is_key_probe_eligible(key)
                        && ctx.path_has_terminal_id
                        && decision.features.functional_root_score < 0.05
                        && decision.probability >= 0.20
                    {
                        let stripped_candidate =
                            build_candidate_without_index(&working, &pairs, idx);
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
                    });
                }
            }
            if !promoted_kept_positions.is_empty() {
                promoted_kept_positions.sort_unstable_by(|a, b| b.cmp(a));
                for pos in promoted_kept_positions {
                    kept_indices.remove(pos);
                    kept_params.remove(pos);
                }
                // Remove promoted keys from pending probes so we never probe already-stripped trackers.
                pending_probes.retain(|p| {
                    !removed_params
                        .iter()
                        .any(|r| r.key.eq_ignore_ascii_case(&p.key))
                });
            }
        }

        query_changed = kept_indices.len() != raw_segments.len() || segments_repaired;
        if query_changed {
            if kept_indices.is_empty() {
                working.set_query(None);
            } else {
                let rebuilt = rebuild_lossless_query(&raw_segments, &kept_indices, query_delim);
                working.set_query(Some(&rebuilt));
            }
        }

        // Zero-Tracker Probe Privacy Guarantee: rebuild every pending probe candidate strictly from
        // `kept_indices` (already stripped of all known & Factor-Graph-promoted tracking params) so no
        // tracking token can ever be sent during async verification.
        if !pending_probes.is_empty() && query_changed {
            let kept_pairs: Vec<(String, String)> =
                kept_indices.iter().map(|&idx| pairs[idx].clone()).collect();
            for probe in &mut pending_probes {
                probe.stripped_candidate_url =
                    build_candidate_without_key(&working, &kept_pairs, &probe.key);
            }
        }
    }

    // Path & fragment sanitization (`/ref=...`, `#utm_*`, optional `#:~:text=...`).
    let mut path_removed = sanitize_path_segments(&mut working);
    let mut share_ready_changed = false;
    if config.preset == CleaningPreset::ShareReady {
        share_ready_changed = canonicalize_share_ready_path(&mut working);
    }
    let mut frag_removed = sanitize_fragment(&mut working, config.strip_text_fragments);
    let path_or_frag_changed =
        !path_removed.is_empty() || !frag_removed.is_empty() || share_ready_changed;
    removed_params.append(&mut path_removed);
    removed_params.append(&mut frag_removed);

    let changed = !unwrapped_hops.is_empty() || query_changed || path_or_frag_changed;
    let cleaned_url = if changed {
        working.into()
    } else {
        raw_url.trim().to_owned()
    };

    Ok(CleaningOutcome {
        original_url: raw_url.trim().to_owned(),
        cleaned_url,
        changed,
        removed_params,
        kept_params,
        unwrapped_hops,
        pending_probe_candidates: pending_probes,
        elapsed_micros: started.elapsed().as_micros() as u64,
    })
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

/// Scans clipboard or arbitrary text and cleans every eligible HTTP/HTTPS URL using an optional `RulePack`.
pub fn clean_text_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&RulePack>,
    text: &str,
) -> TextCleaningOutcome {
    // Nanosecond fast exit for the vast majority of clipboard events (code, prose, passwords)
    // that cannot contain `http://` or `https://`.
    if !text.contains("://") {
        return TextCleaningOutcome {
            original_text: text.to_owned(),
            cleaned_text: text.to_owned(),
            changed: false,
            urls_found: 0,
            urls_cleaned: 0,
            total_params_removed: 0,
            reports: Vec::new(),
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
        };
    }

    let mut reports = Vec::with_capacity(spans.len());
    let mut replacements = Vec::new();
    let mut urls_cleaned = 0usize;
    let mut total_params_removed = 0usize;

    for span in spans {
        let slice = &text[span.start..span.end];
        if let Ok(outcome) = clean_url_with_cache_and_pack(config, cache, rule_pack, slice) {
            if outcome.changed {
                urls_cleaned += 1;
                total_params_removed += outcome.removed_params.len();
                replacements.push((span, outcome.cleaned_url.clone()));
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
    }
}

fn build_url_context_with_morphs(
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

fn build_signed_audit_records(pairs: &[(String, String)]) -> Vec<ParamAuditRecord> {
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
        })
        .collect()
}

fn is_key_probe_eligible(key: &str) -> bool {
    with_lower_ascii(key, |lower| {
        !matches!(
            lower,
            "sk" | "token" | "pid" | "goods_id" | "email" | "a" | "c" | "u" | "feature"
        )
    })
}

fn has_canonical_entity_terminal(segments: &[&str]) -> bool {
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

fn record_active_stem_from_morph(stems: &mut Vec<[u8; 3]>, morph: &KeyMorphology) {
    if let Some(stem) = morph.prefix_stem3 {
        if !stems.contains(&stem) {
            stems.push(stem);
        }
    }
}

fn parse_http_url_tolerantly(trimmed: &str) -> std::result::Result<Url, String> {
    if !trimmed.contains('\t') {
        if let Ok(parsed) = Url::parse(trimmed) {
            if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
                return Ok(parsed);
            }
            return Err("only http/https URLs with valid host are supported".to_owned());
        }
    }

    let Some(scheme_len) = has_http_scheme_prefix(trimmed) else {
        return Err("only http/https URLs with valid host are supported".to_owned());
    };

    let split_idx = trimmed[scheme_len..]
        .find(['/', '?', '#'])
        .map(|i| scheme_len + i)
        .unwrap_or(trimmed.len());
    let head = &trimmed[..split_idx];
    let escaped_tail = escape_tolerant_url_tail(&trimmed[split_idx..]);
    let candidate = format!("{head}{escaped_tail}");
    let parsed = Url::parse(&candidate).map_err(|err| err.to_string())?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Ok(parsed)
    } else {
        Err("only http/https URLs with valid host are supported".to_owned())
    }
}

fn parse_lossless_query_segments(
    raw_query: Option<&str>,
) -> (Vec<(&str, String, String)>, bool, &'static str) {
    let Some(q) = raw_query else {
        return (Vec::new(), false, "&");
    };
    let mut out = Vec::new();
    let mut repaired = false;

    let use_semicolon_cgi = !q.contains('&')
        && q.contains(';')
        && q.split(';')
            .filter(|s| !s.is_empty())
            .all(|s| s.contains('='))
        && q.split(';').filter(|s| !s.is_empty()).any(|s| {
            s.split_once('=')
                .is_some_and(|(k, _)| analyze_key_morphology(k).has_strong_tracking_grammar)
        });

    let delim_char = if use_semicolon_cgi { ';' } else { '&' };
    let delim_str = if use_semicolon_cgi { ";" } else { "&" };

    for raw_seg in q.split(delim_char).filter(|s| !s.is_empty()) {
        // Recover HTML-entity leaked prefixes (e.g. `&amp;page=2` -> `page=2`).
        let cleaned_seg = if let Some(stripped) = raw_seg.strip_prefix("amp;") {
            if !stripped.is_empty() {
                repaired = true;
                stripped
            } else {
                raw_seg
            }
        } else {
            raw_seg
        };

        // Recover malformed double-`?` parameter tails such as `?id=77?utm_source=mail`
        // without splitting encoded `%3F` values or full embedded URL values (`=http...`).
        let mut did_split_q = false;
        if cleaned_seg.contains('?') && !cleaned_seg.to_ascii_lowercase().contains("=http") {
            let q_parts: Vec<&str> = cleaned_seg.split('?').filter(|p| !p.is_empty()).collect();
            if q_parts.len() > 1
                && q_parts[0].contains('=')
                && q_parts[1..].iter().all(|p| p.contains('='))
                && q_parts[1..].iter().any(|p| {
                    p.split_once('=')
                        .is_some_and(|(k, _)| analyze_key_morphology(k).has_strong_tracking_grammar)
                })
            {
                repaired = true;
                did_split_q = true;
                for part in q_parts {
                    if let Some((k, v)) = url::form_urlencoded::parse(part.as_bytes()).next() {
                        out.push((part, k.into_owned(), v.into_owned()));
                    }
                }
            }
        }

        if !did_split_q {
            if let Some((k, v)) = url::form_urlencoded::parse(cleaned_seg.as_bytes()).next() {
                out.push((cleaned_seg, k.into_owned(), v.into_owned()));
            }
        }
    }
    (out, repaired, delim_str)
}

fn rebuild_lossless_query(
    segments: &[(&str, String, String)],
    kept_indices: &[usize],
    delim: &str,
) -> String {
    kept_indices
        .iter()
        .map(|&idx| escape_malformed_percent(segments[idx].0))
        .collect::<Vec<_>>()
        .join(delim)
}

fn escape_malformed_percent(raw_seg: &str) -> String {
    let bytes = raw_seg.as_bytes();
    let mut out = String::with_capacity(raw_seg.len() + 4);
    for (idx, ch) in raw_seg.char_indices() {
        if ch == '%' {
            let valid_hex = bytes.get(idx + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(idx + 2).is_some_and(u8::is_ascii_hexdigit);
            if !valid_hex {
                out.push_str("%25");
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn build_candidate_without_index(
    base: &Url,
    pairs: &[(String, String)],
    omit_idx: usize,
) -> String {
    let mut candidate = base.clone();
    let remaining: Vec<(&str, &str)> = pairs
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != omit_idx)
        .map(|(_, (k, v))| (k.as_str(), v.as_str()))
        .collect();
    if remaining.is_empty() {
        candidate.set_query(None);
    } else {
        candidate.query_pairs_mut().clear().extend_pairs(remaining);
    }
    candidate.into()
}

fn build_candidate_without_key(base: &Url, pairs: &[(String, String)], omit_key: &str) -> String {
    let mut candidate = base.clone();
    let remaining: Vec<(&str, &str)> = pairs
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case(omit_key))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if remaining.is_empty() {
        candidate.set_query(None);
    } else {
        candidate.query_pairs_mut().clear().extend_pairs(remaining);
    }
    candidate.into()
}

/// Shortens verbose canonical paths in `ShareReady` mode (e.g., `/Product-Title/dp/ASIN` -> `/dp/ASIN`).
fn canonicalize_share_ready_path(url: &mut Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() || url.path().contains("//") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if !crate::intelligence::priors::domain_priors::host_is_brand_domain(host, "amazon") {
        return false;
    }
    let path = url.path().to_owned();
    if let Some(dp_pos) = path.find("/dp/") {
        if dp_pos > 0 {
            let after_dp = &path[dp_pos + 4..];
            let asin = after_dp.split('/').next().unwrap_or("");
            if asin.len() == 10 && asin.bytes().all(|b| b.is_ascii_alphanumeric()) {
                let short_path = format!("/dp/{asin}");
                if short_path != path {
                    url.set_path(&short_path);
                    return true;
                }
            }
        }
    }
    false
}
