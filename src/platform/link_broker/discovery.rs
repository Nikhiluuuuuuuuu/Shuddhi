use std::env;
use std::path::{Path, PathBuf};

use crate::core::config::RuntimeConfig;
use crate::core::error::{Result, ShuddhiError};
use crate::priors::domain_priors::host_is_or_subdomain;

use super::BrowserCandidate;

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
    let mut selected_spec: Option<String> = browser_override.map(str::to_owned);
    let mut selected_args: Vec<String> = Vec::new();

    if selected_spec.is_none() {
        for rule in &cfg.broker_domain_profiles {
            if !rule.domain.is_empty() && host_is_or_subdomain(host, &rule.domain) {
                selected_spec = rule.browser.clone();
                selected_args = rule.args.clone();
                break;
            }
        }
    }

    if selected_spec.is_none() {
        selected_spec = cfg.broker_browser.clone();
    }
    if selected_args.is_empty() && !cfg.broker_browser_args.is_empty() {
        selected_args = cfg.broker_browser_args.clone();
    }
    if !extra_args.is_empty() {
        selected_args.extend(extra_args.iter().cloned());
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
    Ok((resolved_path, selected_args))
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
