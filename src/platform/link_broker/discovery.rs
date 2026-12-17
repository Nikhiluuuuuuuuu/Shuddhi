use std::env;
use std::path::{Path, PathBuf};

use crate::core::config::{BrowserProfileMode, DomainBrowserRule, RuntimeConfig};
use crate::core::error::{Result, ShuddhiError};
use crate::priors::domain_priors::host_is_or_subdomain;

use super::BrowserCandidate;

/// Fully resolved smart-router destination (binary, CLI profile/private flags, and lane metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBrowserTarget {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub profile_mode: BrowserProfileMode,
    pub ephemeral: bool,
    pub route_reason: String,
}

/// Discovers locally installed web browsers safely without invoking any generic `open` / `xdg-open`
/// OS URL dispatcher (guaranteeing zero self-invocation loops when Shuddhi is default handler).
///
/// Time Complexity:  O(C) bounded constant check across standard OS install locations
/// Space Complexity: O(C)
pub fn discover_system_browsers() -> Vec<BrowserCandidate> {
    let mut found = Vec::new();
    #[cfg(target_os = "windows")]
    {
        let roots: Vec<PathBuf> = [
            env::var_os("PROGRAMFILES").map(PathBuf::from),
            env::var_os("PROGRAMFILES(X86)").map(PathBuf::from),
            env::var_os("LOCALAPPDATA").map(PathBuf::from),
        ]
        .into_iter()
        .flatten()
        .collect();

        let candidates: &[(&str, &str)] = &[
            ("Google Chrome", r"Google\Chrome\Application\chrome.exe"),
            ("Mozilla Firefox", r"Mozilla Firefox\firefox.exe"),
            (
                "Brave",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ),
            ("Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
            ("Vivaldi", r"Vivaldi\Application\vivaldi.exe"),
            ("LibreWolf", r"LibreWolf\librewolf.exe"),
        ];
        for &(name, rel) in candidates {
            for root in &roots {
                let p = root.join(rel);
                if p.is_file() && !found.iter().any(|c: &BrowserCandidate| c.path == p) {
                    found.push(BrowserCandidate {
                        name: name.to_owned(),
                        path: p,
                        default_args: Vec::new(),
                    });
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let candidates: &[(&str, &str)] = &[
            (
                "Google Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            (
                "Mozilla Firefox",
                "/Applications/Firefox.app/Contents/MacOS/firefox",
            ),
            (
                "Brave",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            ("Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
            (
                "Microsoft Edge",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            ("Safari", "/Applications/Safari.app/Contents/MacOS/Safari"),
        ];
        for &(name, abs) in candidates {
            let p = PathBuf::from(abs);
            if p.is_file() {
                found.push(BrowserCandidate {
                    name: name.to_owned(),
                    path: p,
                    default_args: Vec::new(),
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let candidates: &[(&str, &str)] = &[
            ("Mozilla Firefox", "firefox"),
            ("Google Chrome", "google-chrome"),
            ("Chromium", "chromium"),
            ("Chromium", "chromium-browser"),
            ("Brave", "brave-browser"),
            ("Microsoft Edge", "microsoft-edge"),
            ("LibreWolf", "librewolf"),
            ("Vivaldi", "vivaldi"),
        ];
        for &(name, bin) in candidates {
            if let Some(p) = find_executable_in_path(bin)
                && !found.iter().any(|c: &BrowserCandidate| c.path == p)
            {
                found.push(BrowserCandidate {
                    name: name.to_owned(),
                    path: p,
                    default_args: Vec::new(),
                });
            }
        }
    }

    found
}

/// Resolves target browser binary path + CLI profile arguments with self-recursion guard.
pub fn resolve_browser_target(
    host: &str,
    cfg: &RuntimeConfig,
    browser_override: Option<&str>,
    extra_args: &[String],
    current_exe: Option<&Path>,
    discovered: &[BrowserCandidate],
) -> Result<(PathBuf, Vec<String>)> {
    let resolved = resolve_browser_target_with_context(
        host,
        false,
        cfg,
        browser_override,
        extra_args,
        current_exe,
        discovered,
    )?;
    Ok((resolved.path, resolved.args))
}

/// Resolves target browser binary + Work/Personal/Ephemeral profile flags with smart routing.
///
/// Time Complexity:  O(R_domains + A)
/// Space Complexity: O(A)
pub fn resolve_browser_target_with_context(
    host: &str,
    force_ephemeral: bool,
    cfg: &RuntimeConfig,
    browser_override: Option<&str>,
    extra_args: &[String],
    current_exe: Option<&Path>,
    discovered: &[BrowserCandidate],
) -> Result<ResolvedBrowserTarget> {
    let mut selected_spec: Option<String> = browser_override.map(str::to_owned);
    let mut selected_args: Vec<String> = Vec::new();
    let mut matched_rule: Option<&DomainBrowserRule> = None;

    for rule in &cfg.broker_domain_profiles {
        if !rule.domain.is_empty() && host_is_or_subdomain(host, &rule.domain) {
            if selected_spec.is_none() {
                selected_spec = rule.browser.clone();
            }
            if selected_args.is_empty() {
                selected_args = rule.args.clone();
            }
            matched_rule = Some(rule);
            break;
        }
    }

    if selected_spec.is_none() {
        selected_spec = cfg.broker_browser.clone();
    }
    if selected_args.is_empty() && !cfg.broker_browser_args.is_empty() {
        selected_args = cfg.broker_browser_args.clone();
    }

    let resolved_path = if let Some(spec) = selected_spec {
        resolve_spec_to_path(&spec, discovered)?
    } else if let Some(first) = discovered.first() {
        first.path.clone()
    } else {
        return Err(ShuddhiError::PlatformUnsupported(
            "no target browser configured or discovered; run `shuddhi link-broker enable --browser <path>`"
                .to_owned(),
        ));
    };

    ensure_not_self_recursion(&resolved_path, current_exe)?;

    let mut lane_mode = matched_rule
        .and_then(|r| r.profile_mode)
        .unwrap_or(BrowserProfileMode::Normal);
    let mut ephemeral = force_ephemeral
        || matched_rule.is_some_and(|r| r.ephemeral)
        || lane_mode == BrowserProfileMode::Ephemeral;
    if ephemeral && force_ephemeral {
        lane_mode = BrowserProfileMode::Ephemeral;
    }

    let explicit_profile_in_args = selected_args
        .iter()
        .any(|a| a.starts_with("--profile-directory") || a == "-P" || a.starts_with("-P="));
    let explicit_private_in_args = selected_args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--incognito" | "--inprivate" | "--private-window" | "--private"
        )
    });

    if let Some(rule) = matched_rule {
        let mut derived = profile_flags_for_browser(
            &resolved_path,
            if explicit_profile_in_args {
                None
            } else {
                rule.profile_mode
            },
            if explicit_profile_in_args {
                None
            } else {
                rule.profile_name.as_deref()
            },
            ephemeral && !explicit_private_in_args,
        );
        selected_args.append(&mut derived);
    } else if ephemeral && !explicit_private_in_args {
        let mut priv_flags = profile_flags_for_browser(&resolved_path, None, None, true);
        selected_args.append(&mut priv_flags);
    }

    if !extra_args.is_empty() {
        for arg in extra_args {
            if !selected_args.contains(arg) {
                selected_args.push(arg.clone());
            }
        }
    }

    if force_ephemeral {
        ephemeral = true;
    }

    let route_reason = if force_ephemeral {
        "suspicious shortlink or IDN homograph warning routed to ephemeral window".to_owned()
    } else if let Some(rule) = matched_rule {
        format!(
            "matched smart domain rule '{}' ({lane_mode:?})",
            rule.domain
        )
    } else {
        "default browser profile".to_owned()
    };

    Ok(ResolvedBrowserTarget {
        path: resolved_path,
        args: selected_args,
        profile_mode: lane_mode,
        ephemeral,
        route_reason,
    })
}

fn profile_flags_for_browser(
    browser_path: &Path,
    mode: Option<BrowserProfileMode>,
    profile_name: Option<&str>,
    ephemeral: bool,
) -> Vec<String> {
    let stem = browser_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_firefox = stem.contains("firefox") || stem.contains("librewolf");
    let is_edge = stem.contains("msedge") || stem.contains("edge");
    let is_safari = stem.contains("safari");

    let mut flags = Vec::new();
    let resolved_name: Option<&str> = profile_name.or(match mode {
        Some(BrowserProfileMode::Work) => Some("Work"),
        Some(BrowserProfileMode::Personal) => Some("Personal"),
        _ => None,
    });

    if let Some(name) = resolved_name.filter(|s| !s.trim().is_empty()) {
        if is_firefox {
            flags.push("-P".to_owned());
            flags.push(name.trim().to_owned());
        } else if !is_safari {
            flags.push(format!("--profile-directory={}", name.trim()));
        }
    }

    if ephemeral {
        if is_firefox {
            flags.push("--private-window".to_owned());
        } else if is_edge {
            flags.push("--inprivate".to_owned());
        } else if !is_safari {
            flags.push("--incognito".to_owned());
        }
    }
    flags
}

fn resolve_spec_to_path(spec: &str, discovered: &[BrowserCandidate]) -> Result<PathBuf> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ShuddhiError::InvalidConfiguration {
            field: "broker_browser".to_owned(),
            reason: "browser specification cannot be empty".to_owned(),
        });
    }

    let p = Path::new(trimmed);
    if p.is_file() || p.is_absolute() {
        return Ok(p.to_path_buf());
    }

    let low = trimmed.to_ascii_lowercase();
    if let Some(matched) = discovered.iter().find(|c| {
        c.name.to_ascii_lowercase().contains(&low)
            || c.path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(&low))
    }) {
        return Ok(matched.path.clone());
    }

    if let Some(in_path) = find_executable_in_path(trimmed) {
        return Ok(in_path);
    }

    Ok(PathBuf::from(trimmed))
}

fn ensure_not_self_recursion(candidate: &Path, current_exe: Option<&Path>) -> Result<()> {
    let stem = candidate
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem == "shuddhi" || matches!(stem.as_str(), "xdg-open" | "open") {
        return Err(ShuddhiError::ProbeRejected {
            reason: format!(
                "refusing browser target '{}' to prevent infinite OS link-broker recursion",
                candidate.display()
            ),
        });
    }
    if let Some(self_exe) = current_exe {
        let same_exact = candidate == self_exe;
        let same_canon = candidate
            .canonicalize()
            .ok()
            .zip(self_exe.canonicalize().ok())
            .is_some_and(|(a, b)| a == b);
        if same_exact || same_canon {
            return Err(ShuddhiError::ProbeRejected {
                reason: "refusing self-invocation of shuddhi as its own browser target".to_owned(),
            });
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn find_executable_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(target_os = "windows")]
        if !bin.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}
