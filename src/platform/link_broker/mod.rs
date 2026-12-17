mod discovery;
mod registry;

use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde::Serialize;
use url::Url;

use crate::core::config::RuntimeConfig;
use crate::core::error::{Result, ShuddhiError};
use crate::core::model::CleaningOutcome;
use crate::engine::CleaningEngine;

pub use discovery::{discover_system_browsers, resolve_browser_target};
pub use registry::{disable_link_broker, enable_link_broker, link_broker_status};

/// Discovered native browser installation eligible as a Link Broker handoff target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserCandidate {
    pub name: String,
    pub path: PathBuf,
    pub default_args: Vec<String>,
}

/// Deterministic launch plan returned after cleaning an HTTP/HTTPS URL in Default-Link Broker mode.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkBrokerPlan {
    pub original_url: String,
    pub cleaned_url: String,
    pub changed: bool,
    pub browser: PathBuf,
    pub args: Vec<String>,
    pub outcome: CleaningOutcome,
}

/// Current OS link-broker registration and configured browser state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkBrokerStatus {
    pub os: &'static str,
    pub registered: bool,
    pub registration_detail: String,
    pub configured_browser: Option<String>,
    pub configured_args: Vec<String>,
    pub detected_browsers: Vec<BrowserCandidate>,
}

/// Validates and plans a cleaned URL handoff to the configured or discovered browser.
///
/// Rejects non-`http`/`https` schemes and refuses any browser target resolving back to `shuddhi`
/// itself so OS Default-Link Broker mode cannot enter an infinite self-launch loop.
///
/// Time Complexity:  O(|U| + P + R_domains)
/// Space Complexity: O(|U| + A)
pub fn plan_cleaned_open(
    raw_url: &str,
    cfg: &RuntimeConfig,
    engine: &CleaningEngine,
    browser_override: Option<&str>,
    extra_args: &[String],
    discovered: &[BrowserCandidate],
) -> Result<LinkBrokerPlan> {
    let trimmed = raw_url.trim();
    let parsed_in = Url::parse(trimmed).map_err(|e| ShuddhiError::InvalidUrl {
        input: raw_url.to_owned(),
        reason: e.to_string(),
    })?;
    if !matches!(parsed_in.scheme(), "http" | "https") || parsed_in.host_str().is_none() {
        return Err(ShuddhiError::InvalidUrl {
            input: raw_url.to_owned(),
            reason: "link broker strictly permits http/https URLs only".to_owned(),
        });
    }

    let outcome = engine.clean_url(trimmed)?;
    let cleaned_parsed =
        Url::parse(&outcome.cleaned_url).map_err(|e| ShuddhiError::InvalidUrl {
            input: outcome.cleaned_url.clone(),
            reason: e.to_string(),
        })?;
    let host = cleaned_parsed.host_str().unwrap_or("");

    let current_exe = env::current_exe().ok();
    let (browser, mut args) = resolve_browser_target(
        host,
        cfg,
        browser_override,
        extra_args,
        current_exe.as_deref(),
        discovered,
    )?;

    if args.is_empty() && !extra_args.is_empty() {
        args.extend(extra_args.iter().cloned());
    }

    Ok(LinkBrokerPlan {
        original_url: trimmed.to_owned(),
        cleaned_url: outcome.cleaned_url.clone(),
        changed: outcome.changed,
        browser,
        args,
        outcome,
    })
}

/// Cleans `raw_url` synchronously (<1 ms) and launches the target browser detached.
pub fn execute_cleaned_open(
    raw_url: &str,
    cfg: &RuntimeConfig,
    engine: &CleaningEngine,
    browser_override: Option<&str>,
    extra_args: &[String],
    dry_run: bool,
) -> Result<LinkBrokerPlan> {
    let discovered = discover_system_browsers();
    let plan = plan_cleaned_open(
        raw_url,
        cfg,
        engine,
        browser_override,
        extra_args,
        &discovered,
    )?;

    if dry_run {
        return Ok(plan);
    }

    Command::new(&plan.browser)
        .args(&plan.args)
        .arg(&plan.cleaned_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| ShuddhiError::StorageIo {
            path: plan.browser.display().to_string(),
            source,
        })?;

    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::DomainBrowserRule;
    use crate::storage::LearningCache;

    #[test]
    fn link_broker_cleans_url_routes_domain_profiles_and_prevents_recursion() {
        let temp_browser = std::env::temp_dir().join("shuddhi_fake_browser_test.bin");
        let mut cfg = RuntimeConfig {
            broker_browser: Some(temp_browser.display().to_string()),
            broker_browser_args: vec!["--profile-directory=Personal".to_owned()],
            broker_domain_profiles: vec![DomainBrowserRule {
                domain: "work.example.com".to_owned(),
                browser: Some(temp_browser.display().to_string()),
                args: vec!["--profile-directory=Work".to_owned()],
            }],
            ..Default::default()
        };
        let discovered = vec![BrowserCandidate {
            name: "Example Browser".to_owned(),
            path: temp_browser.clone(),
            default_args: Vec::new(),
        }];
        let engine = CleaningEngine::new(cfg.clone(), LearningCache::in_memory(16)).unwrap();

        let personal = plan_cleaned_open(
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fdocs.example.org%2Fpost%3Futm_source%3Dslack&h=AT1",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert_eq!(personal.cleaned_url, "https://docs.example.org/post");
        assert!(personal.changed);
        assert_eq!(personal.args, vec!["--profile-directory=Personal"]);

        let work = plan_cleaned_open(
            "https://portal.work.example.com/issue?utm_medium=email",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert_eq!(work.cleaned_url, "https://portal.work.example.com/issue");
        assert_eq!(work.args, vec!["--profile-directory=Work"]);

        assert!(
            plan_cleaned_open(
                "file:///C:/Windows/System32/calc.exe",
                &cfg,
                &engine,
                None,
                &[],
                &discovered,
            )
            .is_err()
        );
        cfg.broker_browser = Some("shuddhi".to_owned());
        assert!(
            plan_cleaned_open(
                "https://example.org/?utm_source=1",
                &cfg,
                &engine,
                None,
                &[],
                &discovered,
            )
            .is_err()
        );
    }
}
