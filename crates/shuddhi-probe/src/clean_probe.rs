use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::thread;
use std::time::Duration;

use ureq::Agent;
use ureq::tls::{TlsConfig, TlsProvider};
use url::{Host, Url};

use shuddhi_core::config::RuntimeConfig;
use shuddhi_core::error::{Result, ShuddhiError};
use shuddhi_core::guardrails::auth_oauth::{
    url_has_action_verb_query, url_has_auth_context, url_has_transactional_context,
};
use shuddhi_core::guardrails::crypto_signed::url_has_signed_context_with_url;
use shuddhi_core::model::PendingProbeTarget;

use super::canonical_parser::parse_http_link_canonical;
use super::equivalence::{
    PageSignature, compare_clean_vs_noise, detect_waf_challenge, extract_page_signature,
};
use super::redirect_oracle::extract_html_soft_redirect;

/// Result of Clean-Probe canonical differential verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Stripped candidate returned HTTP 200 and canonical link confirmed omission of suspect key.
    ConfirmedTracking,
    /// Stripped candidate returned 4xx or canonical still depends on suspect key.
    RequiredFunctional,
    /// Network timeout, non-HTML payload, or missing canonical declaration.
    Inconclusive,
}

/// Outcome of 1-RTT batch Clean-Probe with optional parallel isolation fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchProbeOutcome {
    pub confirmed_tracking: Vec<(String, String)>,
    pub required_functional: Vec<(String, String)>,
}

const PUBLIC_SHORTLINK_HOSTS: &[&str] = &[
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "ow.ly",
    "rb.gy",
    "is.gd",
    "v.gd",
    "buff.ly",
    "lnkd.in",
    "amzn.to",
    "a.co",
    "goo.gl",
    "dlvr.it",
    "ift.tt",
    "shorturl.at",
    "trib.al",
    "nyti.ms",
    "wapo.st",
    "redd.it",
    "aka.ms",
    "youtu.be",
    "g.co",
    "fb.me",
];

/// Checks whether a host is a dedicated public URL shortener (excluding content-direct `youtu.be`).
///
/// Time Complexity:  O(1) bounded constant list check
/// Space Complexity: O(1)
pub fn is_probable_shortlink(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if lower == "youtu.be" {
        return false;
    }
    PUBLIC_SHORTLINK_HOSTS.contains(&lower.as_str()) && !url.path().is_empty() && url.path() != "/"
}

/// Enforces strict SSRF and privacy boundaries before issuing any Clean-Probe request.
///
/// Time Complexity:  O(|url|)
/// Space Complexity: O(P)
pub fn validate_public_probe_url(url: &Url, allow_local_http: bool) -> Result<()> {
    if !allow_local_http && url.scheme() != "https" {
        return Err(ShuddhiError::ProbeRejected {
            reason: "only HTTPS URLs are eligible for public clean-probe verification".to_owned(),
        });
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ShuddhiError::ProbeRejected {
            reason: "unsupported URL scheme".to_owned(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ShuddhiError::ProbeRejected {
            reason: "URLs containing user credentials are never probed".to_owned(),
        });
    }

    match url.host() {
        Some(Host::Domain(domain)) => {
            let d = domain.to_ascii_lowercase();
            if !allow_local_http
                && (d == "localhost"
                    || d.ends_with(".localhost")
                    || d.ends_with(".local")
                    || d.ends_with(".internal")
                    || d.ends_with(".lan")
                    || d.ends_with(".home")
                    || !d.contains('.'))
            {
                return Err(ShuddhiError::ProbeRejected {
                    reason: format!("private/intranet hostname '{d}' blocked"),
                });
            }
        }
        Some(Host::Ipv4(ip)) => {
            if !allow_local_http && is_non_public_ipv4(ip) {
                return Err(ShuddhiError::ProbeRejected {
                    reason: format!("non-public IPv4 address '{ip}' blocked"),
                });
            }
        }
        Some(Host::Ipv6(ip)) => {
            if !allow_local_http && is_non_public_ipv6(ip) {
                return Err(ShuddhiError::ProbeRejected {
                    reason: format!("non-public IPv6 address '{ip}' blocked"),
                });
            }
        }
        None => {
            return Err(ShuddhiError::ProbeRejected {
                reason: "missing URL host".to_owned(),
            });
        }
    }

    if url_has_transactional_context(url.path()) {
        return Err(ShuddhiError::ProbeRejected {
            reason: "transactional or single-use endpoints are never probed".to_owned(),
        });
    }

    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if url_has_signed_context_with_url(url, &pairs)
        || url_has_auth_context(url.path(), &pairs)
        || url_has_action_verb_query(&pairs)
    {
        return Err(ShuddhiError::ProbeRejected {
            reason: "signed, authenticated, or state-changing URLs are never probed".to_owned(),
        });
    }

    Ok(())
}

/// Validates a resolved IP address against private, loopback, link-local, CGNAT, and mapped-IPv4 ranges.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn validate_resolved_ip(ip: IpAddr, allow_local_http: bool) -> Result<()> {
    if allow_local_http {
        return Ok(());
    }
    let blocked = match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    };
    if blocked {
        return Err(ShuddhiError::ProbeRejected {
            reason: format!("DNS resolved to non-public IP address '{ip}'"),
        });
    }
    Ok(())
}

/// Performs DNS resolution prior to outbound connection to prevent DNS-rebinding SSRF against
/// loopback, RFC 1918, link-local metadata (`169.254.169.254`), or ULA targets.
fn verify_public_dns_resolution(url: &Url, allow_local_http: bool) -> Result<()> {
    if allow_local_http {
        return Ok(());
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return Ok(());
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = (domain, port)
        .to_socket_addrs()
        .map_err(|e| ShuddhiError::ProbeNetwork(format!("DNS resolution failed: {e}")))?;

    let mut saw_any = false;
    for sock_addr in addrs {
        saw_any = true;
        validate_resolved_ip(sock_addr.ip(), false)?;
    }
    if !saw_any {
        return Err(ShuddhiError::ProbeRejected {
            reason: format!("DNS returned zero addresses for '{domain}'"),
        });
    }
    Ok(())
}

/// Probes ONLY the candidate **stripped** URL (and when canonical tags are absent, compares
/// `U_clean` against synthetic zero-UID `U_noise` using 64-bit DOM SimHash + heading equivalence).
///
/// Time Complexity:  O(B) bounded by `config.max_probe_html_bytes`
/// Space Complexity: O(B)
pub fn verify_stripped_candidate(
    stripped_url: &Url,
    suspect_key: &str,
    config: &RuntimeConfig,
    allow_local_http: bool,
) -> Result<ProbeVerdict> {
    let agent = build_probe_agent(config, allow_local_http);
    verify_candidate_with_agent(
        &agent,
        stripped_url,
        &[suspect_key],
        config,
        allow_local_http,
    )
    .map(|(verdict, _)| verdict)
}

/// Ultra-fast 1-RTT Batch Clean-Probe with Zero-UID Differential SimHash & Parallel Isolation.
///
/// 1. Strips ALL suspect keys in ONE request (`batch_stripped_url`) — zero tracking tokens transmitted!
/// 2. If server confirms HTTP 200 and canonical omits ALL suspect keys -> returns ALL as Tracking in 1 RTT.
/// 3. If HTTP 200 lacks canonical tags, fans out synthetic Zero-UID differential controls
///    (`k = __shuddhi_probe_0`) in parallel to measure `SimHash64` + heading/schema equivalence.
/// 4. If batch probe breaks (`4xx` / soft-404), fans out clean per-key isolation probes in parallel.
///
/// Time Complexity:  O(1) RTT in common batch-confirm case; O(1) parallel RTT in differential/mixed case
/// Space Complexity: O(K * B) bounded by max 8 parallel targets
pub fn verify_batch_and_isolate(
    base_url: &Url,
    targets: &[PendingProbeTarget],
    config: &RuntimeConfig,
    allow_local_http: bool,
) -> BatchProbeOutcome {
    let mut outcome = BatchProbeOutcome::default();
    if targets.is_empty() {
        return outcome;
    }

    let capped_targets = &targets[..targets.len().min(8)];
    let agent = build_probe_agent(config, allow_local_http);
    let suspect_keys: Vec<&str> = capped_targets.iter().map(|t| t.key.as_str()).collect();

    if capped_targets.len() == 1 {
        let t = &capped_targets[0];
        if let Ok(u) = Url::parse(&t.stripped_candidate_url) {
            match verify_candidate_with_agent(&agent, &u, &suspect_keys, config, allow_local_http) {
                Ok((ProbeVerdict::ConfirmedTracking, _)) => {
                    outcome
                        .confirmed_tracking
                        .push((t.host.clone(), t.key.clone()));
                }
                Ok((ProbeVerdict::RequiredFunctional, _)) => {
                    outcome
                        .required_functional
                        .push((t.host.clone(), t.key.clone()));
                }
                _ => {}
            }
        }
        return outcome;
    }

    // Step 1: 1-RTT batch probe stripping ALL suspect keys at once.
    let batch_url = build_url_omitting_keys(base_url, &suspect_keys);
    match fetch_probe_observation(&agent, &batch_url, config, allow_local_http) {
        Ok(ProbeObservation::HeaderCanonical(canon)) => {
            if evaluate_canonical_match(&batch_url, &canon, &suspect_keys)
                == ProbeVerdict::ConfirmedTracking
            {
                for t in capped_targets {
                    outcome
                        .confirmed_tracking
                        .push((t.host.clone(), t.key.clone()));
                }
                return outcome;
            }
        }
        Ok(ProbeObservation::Body(sig_clean)) => {
            if sig_clean.is_waf_challenge || sig_clean.canonical.title_looks_like_authwall {
                return outcome;
            }
            if !sig_clean.canonical.title_looks_like_error && (200..300).contains(&sig_clean.status)
            {
                if let Some(canon_url) = sig_clean.canonical.best_canonical() {
                    if evaluate_canonical_match(&batch_url, canon_url, &suspect_keys)
                        == ProbeVerdict::ConfirmedTracking
                    {
                        for t in capped_targets {
                            outcome
                                .confirmed_tracking
                                .push((t.host.clone(), t.key.clone()));
                        }
                        return outcome;
                    }
                } else if !sig_clean.is_spa_shell {
                    // Canonical tags absent on HTTP 200 HTML -> Zero-UID synthetic differential controls
                    // verify whether each key alters status, headings, schema, or SimHash64.
                    let sig_clean_ref = &sig_clean;
                    let diff_verdicts: Vec<ProbeVerdict> = thread::scope(|s| {
                        let handles: Vec<_> = capped_targets
                            .iter()
                            .map(|t| {
                                let agent_ref = &agent;
                                let noise_url = build_url_with_synthetic_param(
                                    &batch_url,
                                    &t.key,
                                    "__shuddhi_probe_0",
                                );
                                s.spawn(move || {
                                    let Ok(ProbeObservation::Body(sig_noise)) =
                                        fetch_probe_observation(
                                            agent_ref,
                                            &noise_url,
                                            config,
                                            allow_local_http,
                                        )
                                    else {
                                        return ProbeVerdict::Inconclusive;
                                    };
                                    compare_clean_vs_noise(sig_clean_ref, &sig_noise)
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().unwrap_or(ProbeVerdict::Inconclusive))
                            .collect()
                    });
                    for (t, v) in capped_targets.iter().zip(diff_verdicts) {
                        match v {
                            ProbeVerdict::ConfirmedTracking => outcome
                                .confirmed_tracking
                                .push((t.host.clone(), t.key.clone())),
                            ProbeVerdict::RequiredFunctional => outcome
                                .required_functional
                                .push((t.host.clone(), t.key.clone())),
                            ProbeVerdict::Inconclusive => {}
                        }
                    }
                    return outcome;
                }
            }
        }
        Err(_) => {}
    }

    // Step 2: Parallel fan-out via `std::thread::scope` to isolate required vs tracking params in 1 extra RTT.
    let verdicts: Vec<Option<ProbeVerdict>> = thread::scope(|s| {
        let handles: Vec<_> = capped_targets
            .iter()
            .map(|t| {
                let agent_ref = &agent;
                s.spawn(move || {
                    let u = Url::parse(&t.stripped_candidate_url).ok()?;
                    verify_candidate_with_agent(
                        agent_ref,
                        &u,
                        &[t.key.as_str()],
                        config,
                        allow_local_http,
                    )
                    .ok()
                    .map(|(v, _)| v)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(None))
            .collect()
    });

    for (t, v) in capped_targets.iter().zip(verdicts) {
        match v {
            Some(ProbeVerdict::ConfirmedTracking) => outcome
                .confirmed_tracking
                .push((t.host.clone(), t.key.clone())),
            Some(ProbeVerdict::RequiredFunctional) => outcome
                .required_functional
                .push((t.host.clone(), t.key.clone())),
            _ => {}
        }
    }

    // Dead/authwalled base URL guard: if stripping EVERY combination still returned 404/error
    // and zero params resolved cleanly, the path itself is inaccessible rather than param-dependent.
    if capped_targets.len() >= 2
        && outcome.confirmed_tracking.is_empty()
        && outcome.required_functional.len() == capped_targets.len()
    {
        outcome.required_functional.clear();
    }

    outcome
}

enum ProbeObservation {
    HeaderCanonical(Url),
    Body(Box<PageSignature>),
}

fn fetch_probe_observation(
    agent: &Agent,
    probe_url: &Url,
    config: &RuntimeConfig,
    allow_local_http: bool,
) -> Result<ProbeObservation> {
    validate_public_probe_url(probe_url, allow_local_http)?;
    let relay_url = parse_ohttp_relay_url(config, allow_local_http)?;
    let remote_proxy_dns = probe_uses_remote_dns(config, relay_url.is_some());
    if !remote_proxy_dns {
        verify_public_dns_resolution(probe_url, allow_local_http)?;
    }

    if let Some(ref relay) = relay_url {
        let bhttp = super::oblivious::execute_via_ohttp_relay(
            agent,
            relay,
            probe_url,
            "GET",
            Some("text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"),
            config,
        )?;
        let header_canonical = if (200..300).contains(&bhttp.status) {
            bhttp
                .headers_named("Link")
                .find_map(|hdr| parse_http_link_canonical(hdr, probe_url))
        } else {
            None
        };
        if let Some(canon_url) = header_canonical {
            return Ok(ProbeObservation::HeaderCanonical(canon_url));
        }
        let waf_mitigated =
            bhttp.header("cf-mitigated").is_some() || bhttp.header("x-amzn-waf-action").is_some();
        let sig = extract_page_signature(
            bhttp.status,
            bhttp.header("Content-Type"),
            bhttp.header("Location"),
            waf_mitigated,
            &bhttp.body,
            probe_url,
        );
        return Ok(ProbeObservation::Body(Box::new(sig)));
    }

    let response = agent
        .get(probe_url.as_str())
        .header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
        .header(
            "User-Agent",
            "Mozilla/5.0 (compatible; ShuddhiCleanProbe/0.4)",
        )
        .call()
        .map_err(|e| ShuddhiError::ProbeNetwork(e.to_string()))?;

    let status = response.status().as_u16();
    let header_canonical = if (200..300).contains(&status) {
        response
            .headers()
            .get_all("Link")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|hdr| parse_http_link_canonical(hdr, probe_url))
    } else {
        None
    };

    if let Some(canon_url) = header_canonical {
        return Ok(ProbeObservation::HeaderCanonical(canon_url));
    }

    let content_type_hdr = response
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let location_hdr = response
        .headers()
        .get("Location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let waf_mitigated = response.headers().get("cf-mitigated").is_some()
        || response.headers().get("x-amzn-waf-action").is_some();

    let is_binary_or_media = content_type_hdr.as_deref().is_some_and(|ct| {
        let low = ct.to_ascii_lowercase();
        low.starts_with("image/") || low.starts_with("video/") || low.starts_with("audio/")
    });
    let read_cap = if is_binary_or_media {
        4096u64
    } else {
        config.max_probe_html_bytes as u64
    };

    let mut reader = response.into_body().into_reader().take(read_cap);
    let mut bytes = Vec::with_capacity(8192);
    reader
        .read_to_end(&mut bytes)
        .map_err(|e| ShuddhiError::ProbeNetwork(e.to_string()))?;

    let sig = extract_page_signature(
        status,
        content_type_hdr.as_deref(),
        location_hdr.as_deref(),
        waf_mitigated,
        &bytes,
        probe_url,
    );
    Ok(ProbeObservation::Body(Box::new(sig)))
}

fn verify_candidate_with_agent(
    agent: &Agent,
    stripped_url: &Url,
    omitted_keys: &[&str],
    config: &RuntimeConfig,
    allow_local_http: bool,
) -> Result<(ProbeVerdict, Option<Url>)> {
    match fetch_probe_observation(agent, stripped_url, config, allow_local_http)? {
        ProbeObservation::HeaderCanonical(canon_url) => Ok((
            evaluate_canonical_match(stripped_url, &canon_url, omitted_keys),
            Some(canon_url),
        )),
        ProbeObservation::Body(sig_clean) => {
            if sig_clean.is_waf_challenge || sig_clean.canonical.title_looks_like_authwall {
                return Ok((ProbeVerdict::Inconclusive, None));
            }
            if sig_clean.canonical.title_looks_like_error
                || matches!(sig_clean.status, 400 | 401 | 403 | 404 | 410 | 422)
            {
                return Ok((ProbeVerdict::RequiredFunctional, None));
            }
            if !(200..300).contains(&sig_clean.status) {
                return Ok((ProbeVerdict::Inconclusive, None));
            }
            if let Some(canon_url) = sig_clean.canonical.best_canonical() {
                return Ok((
                    evaluate_canonical_match(stripped_url, canon_url, omitted_keys),
                    Some(canon_url.clone()),
                ));
            }
            if omitted_keys.len() == 1 && !sig_clean.is_spa_shell {
                let noise_url = build_url_with_synthetic_param(
                    stripped_url,
                    omitted_keys[0],
                    "__shuddhi_probe_0",
                );
                if let Ok(ProbeObservation::Body(sig_noise)) =
                    fetch_probe_observation(agent, &noise_url, config, allow_local_http)
                {
                    return Ok((compare_clean_vs_noise(&sig_clean, &sig_noise), None));
                }
            }
            Ok((ProbeVerdict::Inconclusive, None))
        }
    }
}

fn build_url_with_synthetic_param(base: &Url, key: &str, value: &str) -> Url {
    let mut out = base.clone();
    out.query_pairs_mut().append_pair(key, value);
    out
}

fn evaluate_canonical_match(
    stripped_url: &Url,
    canon_url: &Url,
    omitted_keys: &[&str],
) -> ProbeVerdict {
    let same_site = canonical_matches_site(stripped_url, canon_url);
    let canon_omits_all = !canon_url
        .query_pairs()
        .any(|(ck, _)| omitted_keys.iter().any(|ok| ck.eq_ignore_ascii_case(ok)));

    if same_site && canon_omits_all {
        ProbeVerdict::ConfirmedTracking
    } else if !canon_omits_all {
        ProbeVerdict::RequiredFunctional
    } else {
        ProbeVerdict::Inconclusive
    }
}

fn build_url_omitting_keys(base: &Url, omit_keys: &[&str]) -> Url {
    let mut out = base.clone();
    let kept: Vec<(String, String)> = base
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .filter(|(k, _)| !omit_keys.iter().any(|ok| k.eq_ignore_ascii_case(ok)))
        .collect();
    if kept.is_empty() {
        out.set_query(None);
    } else {
        out.query_pairs_mut().clear().extend_pairs(kept);
    }
    out
}

/// Resolves a public shortlink hop-by-hop, sanitizing every intermediate `Location` header
/// locally *before* touching the next hop so tracking tokens are never leaked.
///
/// Time Complexity:  O(H * |U|) where H = max_unwrap_depth
/// Space Complexity: O(|U|)
pub fn resolve_shortlink_cleanly<F>(
    start_url: &Url,
    config: &RuntimeConfig,
    allow_local_http: bool,
    mut local_clean: F,
) -> Result<(Url, Vec<String>)>
where
    F: FnMut(&Url) -> Url,
{
    let agent = build_probe_agent(config, allow_local_http);
    let relay_url = parse_ohttp_relay_url(config, allow_local_http)?;
    let remote_proxy_dns = probe_uses_remote_dns(config, relay_url.is_some());
    let mut current = local_clean(start_url);
    let mut visited = HashSet::with_capacity(config.max_unwrap_depth + 1);
    visited.insert(current.as_str().to_owned());
    let mut trace = Vec::new();

    for _ in 0..config.max_unwrap_depth {
        validate_public_probe_url(&current, allow_local_http)?;
        if !remote_proxy_dns {
            verify_public_dns_resolution(&current, allow_local_http)?;
        }

        let (status, location_hdr, content_type_hdr, waf_mitigated, body_bytes) =
            if let Some(ref relay) = relay_url {
                let bhttp = super::oblivious::execute_via_ohttp_relay(
                    &agent, relay, &current, "HEAD", None, config,
                )?;
                let bhttp = if matches!(bhttp.status, 405 | 501)
                    || ((200..300).contains(&bhttp.status)
                        && bhttp
                            .header("Content-Type")
                            .is_some_and(|ct| ct.to_ascii_lowercase().contains("html")))
                {
                    super::oblivious::execute_via_ohttp_relay(
                        &agent, relay, &current, "GET", None, config,
                    )?
                } else {
                    bhttp
                };
                (
                    bhttp.status,
                    bhttp.header("Location").map(str::to_owned),
                    bhttp.header("Content-Type").map(str::to_owned),
                    bhttp.header("cf-mitigated").is_some()
                        || bhttp.header("x-amzn-waf-action").is_some(),
                    Some(bhttp.body),
                )
            } else {
                let response = agent
                    .head(current.as_str())
                    .header(
                        "User-Agent",
                        "Mozilla/5.0 (compatible; ShuddhiShortlink/0.4)",
                    )
                    .call();

                let response = match response {
                    Ok(resp)
                        if matches!(resp.status().as_u16(), 405 | 501)
                            || ((200..300).contains(&resp.status().as_u16())
                                && resp
                                    .headers()
                                    .get("Content-Type")
                                    .and_then(|v| v.to_str().ok())
                                    .is_some_and(|ct| {
                                        ct.to_ascii_lowercase().contains("html")
                                    })) =>
                    {
                        agent
                            .get(current.as_str())
                            .header(
                                "User-Agent",
                                "Mozilla/5.0 (compatible; ShuddhiShortlink/0.4)",
                            )
                            .call()
                            .map_err(|e| ShuddhiError::ProbeNetwork(e.to_string()))?
                    }
                    Ok(resp) => resp,
                    Err(e) => return Err(ShuddhiError::ProbeNetwork(e.to_string())),
                };

                let status = response.status().as_u16();
                let location_hdr = response
                    .headers()
                    .get("Location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let content_type_hdr = response
                    .headers()
                    .get("Content-Type")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let waf_mitigated = response.headers().get("cf-mitigated").is_some()
                    || response.headers().get("x-amzn-waf-action").is_some();
                let body_bytes = if (200..300).contains(&status)
                    && !waf_mitigated
                    && content_type_hdr
                        .as_deref()
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("html"))
                {
                    let mut reader = response.into_body().into_reader().take(32_768);
                    let mut bytes = Vec::with_capacity(4096);
                    let _ = reader.read_to_end(&mut bytes);
                    Some(bytes)
                } else {
                    None
                };
                (
                    status,
                    location_hdr,
                    content_type_hdr,
                    waf_mitigated,
                    body_bytes,
                )
            };

        let next_raw = if (300..400).contains(&status) {
            location_hdr.and_then(|loc| current.join(loc.trim()).ok())
        } else if (200..300).contains(&status) {
            if waf_mitigated {
                break;
            }
            let content_type_is_html = content_type_hdr
                .as_deref()
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("html"));
            if content_type_is_html && let Some(bytes) = body_bytes {
                let head = String::from_utf8_lossy(&bytes);
                let lower_head = head.to_ascii_lowercase();
                if detect_waf_challenge(&lower_head, &lower_head) {
                    break;
                }
                extract_html_soft_redirect(&head, &current)
            } else {
                None
            }
        } else {
            None
        };

        let Some(raw_next) = next_raw else {
            break;
        };
        let cleaned_next = local_clean(&raw_next);
        if !visited.insert(cleaned_next.as_str().to_owned()) {
            break;
        }
        trace.push(format!(
            "shortlink-hop -> {}",
            cleaned_next.host_str().unwrap_or("")
        ));
        current = cleaned_next;
    }

    Ok((current, trace))
}

fn build_probe_agent(config: &RuntimeConfig, allow_local_http: bool) -> Agent {
    let explicit_proxy = config
        .probe_proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| ureq::Proxy::new(raw).ok());
    let proxy = if explicit_proxy.is_some() {
        explicit_proxy
    } else if allow_local_http {
        None
    } else {
        ureq::Proxy::try_from_env()
    };
    Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .build(),
        )
        .proxy(proxy)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(config.probe_timeout_ms)))
        .timeout_connect(Some(Duration::from_millis(
            config.probe_timeout_ms.min(1000),
        )))
        .build()
        .into()
}

fn parse_ohttp_relay_url(config: &RuntimeConfig, allow_local_http: bool) -> Result<Option<Url>> {
    let Some(raw) = config
        .probe_ohttp_relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let parsed = Url::parse(raw).map_err(|err| ShuddhiError::InvalidConfiguration {
        field: "probe_ohttp_relay_url".to_owned(),
        reason: err.to_string(),
    })?;
    if !allow_local_http && parsed.scheme() != "https" {
        return Err(ShuddhiError::ProbeRejected {
            reason: "OHTTP relay requires HTTPS outside local test mode".to_owned(),
        });
    }
    if !allow_local_http {
        verify_public_dns_resolution(&parsed, false)?;
    }
    Ok(Some(parsed))
}

fn probe_uses_remote_dns(config: &RuntimeConfig, has_ohttp_relay: bool) -> bool {
    if has_ohttp_relay {
        return true;
    }
    config
        .probe_proxy_url
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|p| {
            p.starts_with("socks5h://")
                || p.starts_with("socks4a://")
                || p.starts_with("http://")
                || p.starts_with("https://")
        })
}

fn canonical_matches_site(probed: &Url, canonical: &Url) -> bool {
    let probed_host = probed.host_str().unwrap_or("").to_ascii_lowercase();
    let canon_host = canonical.host_str().unwrap_or("").to_ascii_lowercase();
    let p_base = probed_host.strip_prefix("www.").unwrap_or(&probed_host);
    let c_base = canon_host.strip_prefix("www.").unwrap_or(&canon_host);
    if p_base != c_base {
        return false;
    }
    let p_path = probed.path().trim_end_matches('/');
    let c_path = canonical.path().trim_end_matches('/');
    !(!p_path.is_empty() && c_path.is_empty())
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || octets[0] >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let segs = ip.segments();
    let seg0 = segs[0];
    // Unique local (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), discard (100::/64), doc (2001:db8::/32).
    (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
        || (seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (seg0 == 0x2001 && segs[1] == 0x0db8)
}
