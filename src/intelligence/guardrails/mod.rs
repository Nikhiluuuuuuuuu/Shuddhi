pub mod auth_oauth;
pub mod crypto_signed;
pub mod functional_state;

use crate::core::model::UrlContext;
use crate::intelligence::features::KeyMorphology;

/// Outcome of Layer 1 survival guardrail evaluation for a query parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardrailVerdict {
    /// Parameter is essential or cryptographically bound and MUST NOT be stripped.
    Protect(&'static str),
    /// No guardrail veto applies; proceed to downstream intelligence layers.
    AllowEvaluation,
}

/// Evaluates security, cryptographic, auth, transactional, and capability-token guardrails
/// that always outrank domain-level heuristics and ML scoring.
///
/// Time Complexity:  O(|key| + |value| + |path|)
/// Space Complexity: O(1)
pub fn evaluate_security_guardrails(ctx: &UrlContext, key: &str, value: &str) -> GuardrailVerdict {
    if let Some(reason) = crypto_signed::check_signed_param(ctx, key) {
        return GuardrailVerdict::Protect(reason);
    }
    if let Some(reason) = auth_oauth::check_auth_param(ctx, key) {
        return GuardrailVerdict::Protect(reason);
    }
    if let Some(reason) = functional_state::check_capability_or_workflow_param(ctx, key, value) {
        return GuardrailVerdict::Protect(reason);
    }
    GuardrailVerdict::AllowEvaluation
}

/// Variant of `evaluate_security_guardrails` reusing a precomputed `KeyMorphology`.
pub fn evaluate_security_guardrails_with_morph(
    ctx: &UrlContext,
    key: &str,
    value: &str,
    morph: &KeyMorphology,
) -> GuardrailVerdict {
    if let Some(reason) = crypto_signed::check_signed_param(ctx, key) {
        return GuardrailVerdict::Protect(reason);
    }
    if let Some(reason) = auth_oauth::check_auth_param(ctx, key) {
        return GuardrailVerdict::Protect(reason);
    }
    if let Some(reason) =
        functional_state::check_capability_or_workflow_param_with_morph(ctx, key, value, morph)
    {
        return GuardrailVerdict::Protect(reason);
    }
    GuardrailVerdict::AllowEvaluation
}

/// Evaluates generic functional-state guardrails (pagination, sort, search, timestamps, etc.).
///
/// Time Complexity:  O(|key| + |value| + |path|)
/// Space Complexity: O(1)
pub fn evaluate_functional_guardrails(
    ctx: &UrlContext,
    key: &str,
    value: &str,
) -> GuardrailVerdict {
    if let Some(reason) = functional_state::check_functional_param(ctx, key, value) {
        return GuardrailVerdict::Protect(reason);
    }
    GuardrailVerdict::AllowEvaluation
}

/// Evaluates all Layer 1 zero-breakage safety invariants for a parameter.
///
/// Time Complexity:  O(|key| + |value|)
/// Space Complexity: O(1)
pub fn evaluate_guardrails(ctx: &UrlContext, key: &str, value: &str) -> GuardrailVerdict {
    if let GuardrailVerdict::Protect(reason) = evaluate_security_guardrails(ctx, key, value) {
        return GuardrailVerdict::Protect(reason);
    }
    evaluate_functional_guardrails(ctx, key, value)
}
