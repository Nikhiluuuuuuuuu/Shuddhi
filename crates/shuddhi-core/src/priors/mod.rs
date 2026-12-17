pub mod domain_priors;

use crate::model::UrlContext;

pub use domain_priors::{DomainPriorAction, DomainPriorDecision, evaluate_domain_prior};

/// Abstraction over optional external/signed rule packs evaluated alongside built-in domain priors.
pub trait ExternalRuleEvaluator {
    fn evaluate(&self, host: &str, key: &str) -> Option<DomainPriorAction>;
}

/// Evaluates domain prior and optional external rule evaluator uniformly.
pub fn evaluate_external_prior(
    ctx: &UrlContext,
    key: &str,
    evaluator: Option<&dyn ExternalRuleEvaluator>,
) -> Option<DomainPriorAction> {
    if ctx.has_userinfo || ctx.has_path_confusion {
        return None;
    }
    evaluator.and_then(|pack| pack.evaluate(&ctx.host, key))
}
