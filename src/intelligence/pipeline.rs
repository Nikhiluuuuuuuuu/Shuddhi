use std::sync::{Arc, RwLock};

use url::Url;

use shuddhi_core::config::{PrivacyMode, RuntimeConfig};
use shuddhi_core::error::{Result, ShuddhiError};
use shuddhi_core::model::{CleaningOutcome, PendingProbeTarget, TextCleaningOutcome};
use shuddhi_core::priors::ExternalRuleEvaluator;
use shuddhi_core::storage::{LearnedSource, LearnedVerdict, LearningCache};
use shuddhi_probe::{
    is_blackbox_redirect_candidate, resolve_shortlink_cleanly, verify_batch_and_isolate,
};
use shuddhi_rules::RulePack;

pub use shuddhi_core::pipeline::{clean_text_with_cache, clean_url_with_cache};

/// Clean a single URL with an optional verified signed `RulePack`.
pub fn clean_url_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&RulePack>,
    raw_url: &str,
) -> Result<CleaningOutcome> {
    let pack_eval = rule_pack.map(|p| p as &dyn ExternalRuleEvaluator);
    shuddhi_core::pipeline::clean_url_with_cache_and_pack(config, cache, pack_eval, raw_url)
}

/// Scans clipboard or arbitrary text and cleans every eligible HTTP/HTTPS URL with an optional `RulePack`.
pub fn clean_text_with_cache_and_pack(
    config: &RuntimeConfig,
    cache: &LearningCache,
    rule_pack: Option<&RulePack>,
    text: &str,
) -> TextCleaningOutcome {
    let pack_eval = rule_pack.map(|p| p as &dyn ExternalRuleEvaluator);
    shuddhi_core::pipeline::clean_text_with_cache_and_pack(config, cache, pack_eval, text)
}

/// Thread-safe orchestration facade binding configuration, self-learning memory, signed delta rule packs, and verification.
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
                security_warnings: Vec::new(),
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

        let mut active_candidates: Vec<PendingProbeTarget> =
            outcome.pending_probe_candidates.clone();
        if is_blackbox_redirect_candidate(&working_url)
            && let Ok((resolved, _trace)) =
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
            && resolved != working_url
        {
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
