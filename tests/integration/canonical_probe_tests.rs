use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use url::Url;

use shuddhi::core::config::RuntimeConfig;
use shuddhi::core::model::PendingProbeTarget;
use shuddhi::intelligence::verifier::{
    ProbeVerdict, resolve_shortlink_cleanly, validate_public_probe_url, validate_resolved_ip,
    verify_batch_and_isolate, verify_stripped_candidate,
};

fn spawn_local_http_server(
    handler: impl Fn(&str) -> (u16, Vec<(&'static str, String)>, String) + Send + Sync + 'static,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    let _ = reader.read_line(&mut request_line);
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    // Drain headers
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }

                    let (status, headers, body) = handler(&path);
                    let status_text = match status {
                        200 => "OK",
                        302 => "Found",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let mut resp =
                        format!("HTTP/1.1 {status} {status_text}\r\nConnection: close\r\n");
                    for (k, v) in headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://{addr}"), stop, handle)
}

#[test]
fn clean_probe_verifies_canonical_without_ever_sending_suspect_tracker() {
    let saw_forbidden_tracker = Arc::new(AtomicBool::new(false));
    let tracker_flag = Arc::clone(&saw_forbidden_tracker);

    let (base, stop, handle) = spawn_local_http_server(move |path| {
        if path.contains("mystery_trk") {
            tracker_flag.store(true, Ordering::SeqCst);
        }
        if path == "/article/rust-2026" {
            (
                200,
                vec![("Content-Type", "text/html".to_owned())],
                "<html><head><link rel=\"canonical\" href=\"/article/rust-2026\"></head><body>Ok</body></html>".to_owned(),
            )
        } else if path == "/needs-param" {
            (404, vec![], "Missing required query id".to_owned())
        } else {
            (404, vec![], "Not Found".to_owned())
        }
    });

    let cfg = RuntimeConfig::default();
    let stripped = Url::parse(&format!("{base}/article/rust-2026")).unwrap();
    let verdict = verify_stripped_candidate(&stripped, "mystery_trk", &cfg, true).unwrap();
    assert_eq!(verdict, ProbeVerdict::ConfirmedTracking);
    assert!(
        !saw_forbidden_tracker.load(Ordering::SeqCst),
        "Clean-Probe MUST NEVER transmit the suspect tracking parameter!"
    );

    let required_stripped = Url::parse(&format!("{base}/needs-param")).unwrap();
    let req_verdict = verify_stripped_candidate(&required_stripped, "doc_id", &cfg, true).unwrap();
    assert_eq!(req_verdict, ProbeVerdict::RequiredFunctional);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn shortlink_resolver_strips_location_trackers_before_following_next_hop() {
    let saw_utm_at_destination = Arc::new(AtomicBool::new(false));
    let utm_flag = Arc::clone(&saw_utm_at_destination);

    let (base, stop, handle) = spawn_local_http_server(move |path| {
        if path == "/s/abc" {
            (
                302,
                vec![(
                    "Location",
                    "/final-post?utm_source=shortener&fbclid=IwAR123".to_owned(),
                )],
                String::new(),
            )
        } else {
            if path.contains("utm_source") || path.contains("fbclid") {
                utm_flag.store(true, Ordering::SeqCst);
            }
            (
                200,
                vec![],
                "<html><head></head><body>Hi</body></html>".to_owned(),
            )
        }
    });

    let cfg = RuntimeConfig::default();
    let start = Url::parse(&format!("{base}/s/abc")).unwrap();
    let (resolved, hops) = resolve_shortlink_cleanly(&start, &cfg, true, |u| {
        let mut cleaned = u.clone();
        let kept: Vec<(String, String)> = cleaned
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .filter(|(k, _)| k != "utm_source" && k != "fbclid")
            .collect();
        if kept.is_empty() {
            cleaned.set_query(None);
        } else {
            cleaned.query_pairs_mut().clear().extend_pairs(kept);
        }
        cleaned
    })
    .unwrap();

    assert_eq!(resolved.as_str(), format!("{base}/final-post"));
    assert_eq!(hops.len(), 1);
    assert!(
        !saw_utm_at_destination.load(Ordering::SeqCst),
        "Destination server must NEVER receive the tracking query from the 302 Location!"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn ssrf_and_privacy_gate_blocks_private_intranet_and_signed_targets() {
    for blocked in [
        "http://example.com/article",
        "https://localhost/secret",
        "https://127.0.0.1/admin",
        "https://192.168.1.10/router",
        "https://10.0.0.5/internal",
        "https://172.16.0.1/metrics",
        "https://[::1]/local",
        "https://wiki.internal/page",
        "https://user:pass@example.com/private",
        "https://bucket.s3.amazonaws.com/doc?X-Amz-Signature=deadbeef",
        "https://account.example.org/logout?next=%2F",
        "https://account.example.org/activate?code=abc123",
        "https://mail.example.org/preferences?action=unsubscribe&token=xyz",
        "https://res.cloudinary.com/demo/image/upload/s--AbCdEf12_x--/sample.jpg",
    ] {
        let u = Url::parse(blocked).unwrap();
        assert!(
            validate_public_probe_url(&u, false).is_err(),
            "Expected SSRF/privacy gate to block '{blocked}'"
        );
    }

    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    ] {
        assert!(
            validate_resolved_ip(blocked_ip, false).is_err(),
            "Expected resolved IP gate to block '{blocked_ip}'"
        );
    }

    assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), false).is_ok());
    assert!(
        validate_resolved_ip(
            IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 0x0248
            )),
            false
        )
        .is_ok()
    );
}

#[test]
fn batch_clean_probe_discovers_multiple_unseen_trackers_in_single_rtt_via_link_header() {
    let request_count = Arc::new(AtomicUsize::new(0));
    let count_ref = Arc::clone(&request_count);

    let (base, stop, handle) = spawn_local_http_server(move |path| {
        count_ref.fetch_add(1, Ordering::SeqCst);
        if path == "/posts/zero-config-discovery" {
            (
                200,
                vec![(
                    "Link",
                    "</posts/zero-config-discovery>; rel=\"canonical\"".to_owned(),
                )],
                "<html><head></head><body>OK</body></html>".to_owned(),
            )
        } else {
            (404, vec![], "Not found".to_owned())
        }
    });

    let cfg = RuntimeConfig::default();
    let base_url = Url::parse(&format!(
        "{base}/posts/zero-config-discovery?xyz_a=12&mystery_b=9f"
    ))
    .unwrap();
    let targets = vec![
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "xyz_a".to_owned(),
            stripped_candidate_url: format!("{base}/posts/zero-config-discovery?mystery_b=9f"),
        },
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "mystery_b".to_owned(),
            stripped_candidate_url: format!("{base}/posts/zero-config-discovery?xyz_a=12"),
        },
    ];

    let batch = verify_batch_and_isolate(&base_url, &targets, &cfg, true);
    assert_eq!(batch.confirmed_tracking.len(), 2);
    assert_eq!(
        request_count.load(Ordering::SeqCst),
        1,
        "Expected 1-RTT single request to verify all unseen trackers simultaneously"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn parallel_isolation_keeps_required_unknown_param_and_strips_unknown_tracker() {
    let (base, stop, handle) = spawn_local_http_server(move |path| {
        if path == "/catalog/widget?item_code=77" {
            (
                200,
                vec![("Content-Type", "text/html".to_owned())],
                "<html><head><script type=\"application/ld+json\">{\"url\":\"/catalog/widget?item_code=77\"}</script></head></html>".to_owned(),
            )
        } else {
            (
                404,
                vec![],
                "<html><head><title>404 Not Found</title></head></html>".to_owned(),
            )
        }
    });

    let cfg = RuntimeConfig::default();
    let base_url = Url::parse(&format!(
        "{base}/catalog/widget?item_code=77&unknown_trk=k92"
    ))
    .unwrap();
    let targets = vec![
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "item_code".to_owned(),
            stripped_candidate_url: format!("{base}/catalog/widget?unknown_trk=k92"),
        },
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "unknown_trk".to_owned(),
            stripped_candidate_url: format!("{base}/catalog/widget?item_code=77"),
        },
    ];

    let batch = verify_batch_and_isolate(&base_url, &targets, &cfg, true);
    assert!(
        batch
            .confirmed_tracking
            .iter()
            .any(|(_, k)| k == "unknown_trk")
    );
    assert!(
        batch
            .required_functional
            .iter()
            .any(|(_, k)| k == "item_code")
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn authwall_and_dead_slug_never_poison_clean_probe_as_functional() {
    // Case A: Authwall / login page returns HTTP 200 "Sign In" -> MUST remain Inconclusive
    let (auth_base, stop_a, handle_a) = spawn_local_http_server(move |_| {
        (
            200,
            vec![("Content-Type", "text/html".to_owned())],
            "<html><head><title>Sign In | Platform</title></head><body>Login required</body></html>"
                .to_owned(),
        )
    });
    let cfg = RuntimeConfig::default();
    let auth_stripped = Url::parse(&format!("{auth_base}/posts/private-123")).unwrap();
    let auth_verdict = verify_stripped_candidate(&auth_stripped, "rcm", &cfg, true).unwrap();
    assert_eq!(auth_verdict, ProbeVerdict::Inconclusive);
    stop_a.store(true, Ordering::Relaxed);
    let _ = handle_a.join();

    // Case B: Dead 404 slug fails for ALL parameter combinations in batch isolation -> Inconclusive
    let (dead_base, stop_b, handle_b) = spawn_local_http_server(move |_| {
        (
            404,
            vec![("Content-Type", "text/html".to_owned())],
            "<html><head><title>404 Not Found</title></head></html>".to_owned(),
        )
    });
    let dead_url = Url::parse(&format!("{dead_base}/posts/nonexistent?alpha=1&beta=2")).unwrap();
    let dead_targets = vec![
        PendingProbeTarget {
            host: dead_url.host_str().unwrap().to_owned(),
            key: "alpha".to_owned(),
            stripped_candidate_url: format!("{dead_base}/posts/nonexistent?beta=2"),
        },
        PendingProbeTarget {
            host: dead_url.host_str().unwrap().to_owned(),
            key: "beta".to_owned(),
            stripped_candidate_url: format!("{dead_base}/posts/nonexistent?alpha=1"),
        },
    ];
    let dead_batch = verify_batch_and_isolate(&dead_url, &dead_targets, &cfg, true);
    assert!(dead_batch.confirmed_tracking.is_empty());
    assert!(dead_batch.required_functional.is_empty());
    stop_b.store(true, Ordering::Relaxed);
    let _ = handle_b.join();
}

#[test]
fn canonical_free_page_proves_unseen_trackers_via_zero_uid_simhash_differential() {
    let leaked_user_token = Arc::new(AtomicBool::new(false));
    let leak_flag = Arc::clone(&leaked_user_token);

    let (base, stop, handle) = spawn_local_http_server(move |path| {
        if path.contains("SECRET_USER_UID_999") {
            leak_flag.store(true, Ordering::SeqCst);
        }
        if path.starts_with("/article/black-box-research") {
            // No <link rel="canonical"> or og:url anywhere — pure DOM text equivalence check!
            // If `doc_tab` is mutated away from absent, heading changes; `x_ab` has zero effect.
            if path.contains("doc_tab=__shuddhi_probe_0") {
                (
                    200,
                    vec![("Content-Type", "text/html".to_owned())],
                    "<html><head><title>Error Tab | Docs</title></head><body><h1>Unknown Section Tab</h1><p>Selected tab does not exist on this article documentation endpoint.</p></body></html>".to_owned(),
                )
            } else {
                (
                    200,
                    vec![("Content-Type", "text/html".to_owned())],
                    "<html><head><title>Distributed Privacy Architecture</title></head><body><h1>Black-Box Differential Verification</h1><p>Shuddhi verifies URL parameters using structural text similarity hashing without sending user tracking tokens across the network during probing.</p></body></html>".to_owned(),
                )
            }
        } else {
            (404, vec![], "Not found".to_owned())
        }
    });

    let cfg = RuntimeConfig::default();
    let base_url = Url::parse(&format!(
        "{base}/article/black-box-research?x_ab=SECRET_USER_UID_999&doc_tab=overview"
    ))
    .unwrap();
    let targets = vec![
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "x_ab".to_owned(),
            stripped_candidate_url: format!("{base}/article/black-box-research?doc_tab=overview"),
        },
        PendingProbeTarget {
            host: base_url.host_str().unwrap().to_owned(),
            key: "doc_tab".to_owned(),
            stripped_candidate_url: format!("{base}/article/black-box-research"),
        },
    ];

    let batch = verify_batch_and_isolate(&base_url, &targets, &cfg, true);
    assert!(
        batch.confirmed_tracking.iter().any(|(_, k)| k == "x_ab"),
        "Expected SimHash64 differential to prove `x_ab` as tracking without canonical tags"
    );
    assert!(
        batch
            .required_functional
            .iter()
            .any(|(_, k)| k == "doc_tab"),
        "Expected mutated heading divergence to prove `doc_tab` as functional"
    );
    assert!(
        !leaked_user_token.load(Ordering::SeqCst),
        "Zero-UID probe MUST NEVER transmit the user's original tracking token!"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn blackbox_oracle_discovers_hmac_cdn_403_and_blocks_waf_and_transactional_urls() {
    // 1. Unknown CDN returns 403 without Cloudflare WAF headers when signature param is omitted -> RequiredFunctional.
    let (cdn_base, stop_cdn, h_cdn) = spawn_local_http_server(move |_| {
        (
            403,
            vec![("Content-Type", "text/plain".to_owned())],
            "Forbidden: signature mismatch".to_owned(),
        )
    });
    let cfg = RuntimeConfig::default();
    let cdn_url = Url::parse(&format!("{cdn_base}/media/photo.png")).unwrap();
    let cdn_verdict = verify_stripped_candidate(&cdn_url, "hmac_tok", &cfg, true).unwrap();
    assert_eq!(cdn_verdict, ProbeVerdict::RequiredFunctional);
    stop_cdn.store(true, Ordering::Relaxed);
    let _ = h_cdn.join();

    // 2. Cloudflare/Turnstile WAF challenge 403 -> MUST remain Inconclusive (never poison cache!).
    let (waf_base, stop_waf, h_waf) = spawn_local_http_server(move |_| {
        (
            403,
            vec![
                ("Content-Type", "text/html".to_owned()),
                ("cf-mitigated", "challenge".to_owned()),
            ],
            "<html><head><title>Just a moment...</title></head><body>cf-turnstile</body></html>"
                .to_owned(),
        )
    });
    let waf_url = Url::parse(&format!("{waf_base}/posts/example")).unwrap();
    let waf_verdict = verify_stripped_candidate(&waf_url, "mystery", &cfg, true).unwrap();
    assert_eq!(waf_verdict, ProbeVerdict::Inconclusive);
    stop_waf.store(true, Ordering::Relaxed);
    let _ = h_waf.join();

    // 3. Transactional / single-use unsubscribe endpoint MUST be rejected before any HTTP call.
    let unsub = Url::parse("https://news.example.com/unsubscribe?email=a%40b.com").unwrap();
    assert!(validate_public_probe_url(&unsub, false).is_err());

    // 4. Meta-refresh HTML soft bounce resolves and cleans destination URL cleanly.
    let (bounce_base, stop_b, h_b) = spawn_local_http_server(move |path| {
        if path == "/go/99" {
            (
                200,
                vec![("Content-Type", "text/html".to_owned())],
                "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/dest?utm_source=meta&id=42\"></head></html>".to_owned(),
            )
        } else {
            (
                200,
                vec![("Content-Type", "text/plain".to_owned())],
                "Ok".to_owned(),
            )
        }
    });
    let start_bounce = Url::parse(&format!("{bounce_base}/go/99")).unwrap();
    let (resolved, hops) = resolve_shortlink_cleanly(&start_bounce, &cfg, true, |u| {
        let mut out = u.clone();
        let kept: Vec<(String, String)> = u
            .query_pairs()
            .filter(|(k, _)| k != "utm_source")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if kept.is_empty() {
            out.set_query(None);
        } else {
            out.query_pairs_mut().clear().extend_pairs(kept);
        }
        out
    })
    .unwrap();
    assert_eq!(resolved.as_str(), format!("{bounce_base}/dest?id=42"));
    assert_eq!(hops.len(), 1);
    stop_b.store(true, Ordering::Relaxed);
    let _ = h_b.join();
}
