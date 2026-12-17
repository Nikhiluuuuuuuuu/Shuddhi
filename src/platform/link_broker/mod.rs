mod discovery;
mod registry;

use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde::Serialize;
use shuddhi_probe::is_probable_shortlink;
use url::Url;

use crate::core::config::{BrowserProfileMode, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::core::model::CleaningOutcome;
use crate::engine::CleaningEngine;

pub use discovery::{
    ResolvedBrowserTarget, discover_system_browsers, resolve_browser_target,
    resolve_browser_target_with_context,
};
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
    pub profile_mode: BrowserProfileMode,
    pub ephemeral: bool,
    pub route_reason: String,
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
    let suspicious_target = cfg.broker_route_suspicious_ephemeral
        && (!outcome.security_warnings.is_empty() || is_probable_shortlink(&cleaned_parsed));
    let resolved = resolve_browser_target_with_context(
        host,
        suspicious_target,
        cfg,
        browser_override,
        extra_args,
        current_exe.as_deref(),
        discovered,
    )?;

    Ok(LinkBrokerPlan {
        original_url: trimmed.to_owned(),
        cleaned_url: outcome.cleaned_url.clone(),
        changed: outcome.changed,
        browser: resolved.path,
        args: resolved.args,
        profile_mode: resolved.profile_mode,
        ephemeral: resolved.ephemeral,
        route_reason: resolved.route_reason,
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
                ..Default::default()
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

        // Suspicious shortlink or IDN homograph auto-routes to ephemeral/incognito window.
        let chrome_exe = std::env::temp_dir().join("chrome.exe");
        cfg.broker_browser = Some(chrome_exe.display().to_string());
        cfg.broker_browser_args.clear();
        let short_plan = plan_cleaned_open(
            "https://bit.ly/3xShuddhi?utm_source=email",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert!(short_plan.ephemeral);
        assert_eq!(short_plan.profile_mode, BrowserProfileMode::Ephemeral);
        assert!(short_plan.args.iter().any(|a| a == "--incognito"));

        // Work/Personal smart mode routing automatically adds profile flags.
        cfg.broker_domain_profiles.push(DomainBrowserRule {
            domain: "github.com".to_owned(),
            browser: Some(chrome_exe.display().to_string()),
            profile_mode: Some(BrowserProfileMode::Work),
            ..Default::default()
        });
        let work_lane = plan_cleaned_open(
            "https://github.com/Nikhiluuuuuuuuu/shuddhi?utm_source=notif",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert_eq!(work_lane.profile_mode, BrowserProfileMode::Work);
        assert!(
            work_lane
                .args
                .iter()
                .any(|a| a == "--profile-directory=Work")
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
