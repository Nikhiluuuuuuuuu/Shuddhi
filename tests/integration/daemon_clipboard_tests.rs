use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shuddhi::core::config::{NotificationPolicy, PrivacyMode, RuntimeConfig};
use shuddhi::daemon::ClipboardProcessor;
use shuddhi::intelligence::pipeline::CleaningEngine;
use shuddhi::platform::clipboard::{ClipboardBackend, InMemoryClipboard};
use shuddhi::platform::notifications::RecordingNotifier;
use shuddhi::storage::{LearnedSource, LearnedVerdict, LearningCache, UndoHistory};

#[test]
fn daemon_processor_cleans_clipboard_notifies_once_and_prevents_self_write_loop() {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };

    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let clipboard = Arc::new(InMemoryClipboard::new(Some(
        "https://docs.example.org/guide?utm_source=slack&fbclid=IwAR999",
    )));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    // Pass 1: cleans URL, writes back to clipboard, sends 1 notification
    let first = processor.process_once().unwrap().expect("processed URL");
    assert!(first.changed);
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some("https://docs.example.org/guide")
    );
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);
    let note = notifier.sent.lock().unwrap()[0].clone();
    assert!(
        !note.title.contains("Shuddhi"),
        "Notification title must not duplicate app name: {}",
        note.title
    );
    assert!(
        note.title.contains("docs.example.org") && note.title.contains("2 trackers stripped"),
        "Unexpected notification title: {}",
        note.title
    );
    assert!(
        note.body.contains("utm_source") && note.body.contains("fbclid"),
        "Expected removed keys in notification body: {}",
        note.body
    );
    assert!(
        note.attribution
            .as_deref()
            .unwrap_or("")
            .contains("Ready to paste"),
        "Expected concise attribution line: {:?}",
        note.attribution
    );

    // Pass 2: OS fires clipboard-changed event from our own write -> MUST be ignored cleanly
    let second = processor.process_once().unwrap();
    assert!(second.is_none());
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);

    // Pass 3: User copies an already-clean URL -> NotifyOnCleaned stays silent
    clipboard
        .write_text("https://docs.example.org/clean?page=2")
        .unwrap();
    let third = processor
        .process_once()
        .unwrap()
        .expect("checked clean URL");
    assert!(!third.changed);
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);
}

#[test]
fn daemon_hot_reloads_undo_override_from_disk_before_reprocessing() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_dir: PathBuf = std::env::temp_dir().join(format!("shuddhi_hot_reload_{nanos}"));
    fs::create_dir_all(&temp_dir).unwrap();

    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        data_dir: Some(temp_dir.clone()),
        ..Default::default()
    };

    let daemon_cache = LearningCache::load_or_create(&temp_dir, cfg.cache_capacity).unwrap();
    let engine = CleaningEngine::new(cfg.clone(), daemon_cache).unwrap();
    let clipboard = Arc::new(InMemoryClipboard::new(None));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::load_or_create(&temp_dir, cfg.undo_capacity).unwrap();

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    // Simulate external `shuddhi undo` writing a UserUndoOverride to disk & restoring clipboard.
    thread::sleep(Duration::from_millis(20));
    let mut external_cache = LearningCache::load_or_create(&temp_dir, cfg.cache_capacity).unwrap();
    external_cache.record(
        "shop.example.org",
        "utm_source",
        LearnedVerdict::Functional,
        LearnedSource::UserUndoOverride,
        1.0,
    );
    external_cache.save().unwrap();

    let restored = "https://shop.example.org/item?utm_source=receipt";
    clipboard.write_text(restored).unwrap();
    let outcome = processor
        .process_once()
        .unwrap()
        .expect("processed restored url");
    assert!(
        !outcome.changed,
        "Daemon must honor UserUndoOverride from disk immediately!"
    );
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(restored));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn daemon_async_clean_probe_refines_borderline_url_and_learns_permanently() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req = String::new();
                    let _ = reader.read_line(&mut req);
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let body = if path == "/guide/rust-daemon" {
                        "<html><head><link rel=\"canonical\" href=\"/guide/rust-daemon\"></head></html>"
                    } else {
                        ""
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::BalancedHybrid,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };

    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let url = format!("http://{addr}/guide/rust-daemon?nav_ctx=p2x4");
    let clipboard = Arc::new(InMemoryClipboard::new(Some(&url)));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        true,
        true,
        None,
    )
    .with_foreground_probe(|| None);

    // Fast pass preserves borderline param immediately while queuing async Clean-Probe
    let fast = processor.process_once().unwrap().unwrap();
    assert!(!fast.changed);
    assert!(!fast.reports[0].pending_probe_candidates.is_empty());

    // Wait up to 1.5s for background Clean-Probe worker to verify canonical and refine clipboard
    let expected_clean = format!("http://{addr}/guide/rust-daemon");
    let mut refined = false;
    for _ in 0..30 {
        if clipboard.read_text().unwrap().as_deref() == Some(expected_clean.as_str()) {
            refined = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        refined,
        "Expected background Clean-Probe to refine clipboard URL"
    );
    assert_eq!(notifier.sent.lock().unwrap().len(), 1);

    // Confirm Layer 5 learned `(host, nav_ctx) -> Tracking` permanently
    let learned = processor
        .engine()
        .cache
        .read()
        .unwrap()
        .lookup(&addr.ip().to_string(), "nav_ctx")
        .is_some();
    assert!(learned);

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn daemon_pause_and_undo_preserve_user_clipboard_without_loops() {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };

    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let clipboard = Arc::new(InMemoryClipboard::new(Some(
        "https://click.redditmail.com/CL0/https:%2F%2Fwww.reddit.com%2Fr%2Frust%2F%3Futm_source%3Dmail/1/abc",
    )));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    let cleaned = processor.process_once().unwrap().expect("cleaned redirect");
    assert!(cleaned.changed);
    {
        let notes = notifier.sent.lock().unwrap();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].title.contains("Bypassed 1 redirect -> reddit.com"));
        assert!(notes[0].body.contains("Via click.redditmail.com"));
        assert!(notes[0].body.contains("Removed: utm_source"));
    }

    // Pause protection: clipboard URL copied while paused stays untouched even after resume.
    processor.set_paused(true);
    let paused_url = "https://example.org/raw?utm_campaign=keep_while_paused";
    clipboard.write_text(paused_url).unwrap();
    assert!(processor.process_once().unwrap().is_none());
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(paused_url));

    processor.set_paused(false);
    assert!(processor.process_once().unwrap().is_none());
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(paused_url));

    // Undo restores the prior cleaned entry and teaches an exception without re-cleaning it.
    let restored = processor
        .undo_last()
        .unwrap()
        .expect("restored undo record");
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some(restored.original_text.as_str())
    );
    assert!(processor.process_once().unwrap().is_none());
}

#[test]
fn recopying_raw_url_within_30s_records_negative_prior_across_etld_subdomains() {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };
    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let raw_url = "https://m.shop.example.co.uk/product/42?utm_source=social";
    let clipboard = Arc::new(InMemoryClipboard::new(Some(raw_url)));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    // 1. Initial copy cleans `utm_source`.
    let first = processor.process_once().unwrap().unwrap();
    assert!(first.changed);
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some("https://m.shop.example.co.uk/product/42")
    );

    // 2. User immediately re-copies the exact raw uncleaned URL within 30s -> triggers negative prior.
    clipboard.write_text(raw_url).unwrap();
    let second = processor.process_once().unwrap().unwrap();
    assert!(!second.changed);
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(raw_url));

    // 3. Learned UserUndoOverride applies on desktop subdomain `www.shop.example.co.uk` via eTLD+1!
    let desktop_url = "https://www.shop.example.co.uk/product/99?utm_source=social";
    clipboard.write_text(desktop_url).unwrap();
    let third = processor.process_once().unwrap().unwrap();
    assert!(!third.changed);
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(desktop_url));
}

#[test]
fn password_manager_concealed_clipboard_is_skipped_and_rich_html_links_are_cleaned() {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };
    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let raw_secret_url = "https://vault.example.org/login?token=supersecret&utm_source=pw";
    let clipboard = Arc::new(InMemoryClipboard::new(Some(raw_secret_url)));
    clipboard.set_sensitive_marker("ExcludeClipboardContentFromMonitorProcessing", None);
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    // 1. Sensitive password manager clipboard item MUST be ignored cleanly.
    assert!(processor.process_once().unwrap().is_none());
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some(raw_secret_url)
    );
    assert_eq!(notifier.sent.lock().unwrap().len(), 0);

    // 2. Copied rich HTML hyperlink with non-URL plain text label cleans `href` while preserving label.
    clipboard.set_html_and_text(
        Some("Read this article"),
        Some(r#"<a href="https://example.org/post?id=7&amp;utm_source=slack&amp;fbclid=IwAR1">Read this article</a>"#),
    );
    let html_res = processor.process_once().unwrap().unwrap();
    assert!(html_res.changed);
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some("Read this article")
    );
    assert_eq!(
        clipboard.read_html().as_deref(),
        Some(r#"<a href="https://example.org/post?id=7">Read this article</a>"#)
    );
}

#[test]
fn foreground_sensitive_app_auto_pauses_cleaning_and_resumes_in_browser() {
    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        auto_pause_sensitive_apps: true,
        ..Default::default()
    };
    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let ide_url = "https://example.org/api/v1?utm_source=devtest";
    let clipboard = Arc::new(InMemoryClipboard::new(Some(ide_url)));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let focused_app = Arc::new(std::sync::Mutex::new(Some("Code.exe".to_owned())));
    let probe_app = Arc::clone(&focused_app);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(move || probe_app.lock().ok().and_then(|g| g.clone()));

    // Focused in VS Code -> must auto-pause and leave copied URL untouched.
    assert!(processor.process_once().unwrap().is_none());
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(ide_url));

    // Even after switching back to Firefox, the URL copied while in VS Code stays observed/untouched.
    *focused_app.lock().unwrap() = Some("firefox.exe".to_owned());
    assert!(processor.process_once().unwrap().is_none());
    assert_eq!(clipboard.read_text().unwrap().as_deref(), Some(ide_url));

    // Copying a fresh URL inside Firefox cleans normally and enables toast Undo action.
    clipboard
        .write_text("https://example.org/news?utm_source=firefox&id=9")
        .unwrap();
    let cleaned = processor.process_once().unwrap().unwrap();
    assert!(cleaned.changed);
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some("https://example.org/news?id=9")
    );
    let notes = notifier.sent.lock().unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].include_undo_action);
}

#[test]
fn daemon_detects_visible_domain_versus_href_spoof_in_html_clipboard() {
    use shuddhi::core::model::SecurityWarningKind;

    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };
    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let clipboard = Arc::new(InMemoryClipboard::new(None));
    clipboard.set_html_and_text(
        Some("https://paypal.com/security"),
        Some(r#"<a href="https://evil-phish.example/auth">https://paypal.com/security</a>"#),
    );
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    let out = processor
        .process_once()
        .unwrap()
        .expect("processed HTML spoof check");
    assert_eq!(out.security_warnings.len(), 1);
    assert_eq!(
        out.security_warnings[0].kind,
        SecurityWarningKind::VisibleHrefMismatch
    );
    let notes = notifier.sent.lock().unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].title.contains("Security warning"));
}

#[test]
fn popover_xray_ring_buffer_demo_copy_and_undo_keep_param_work_end_to_end() {
    use shuddhi::platform::tray::{
        CleanedLinkEntry, DEMO_DIRTY_URL, PopoverChip, PopoverChipKind, TraySharedState,
    };

    let shared = TraySharedState::new(false, false).with_onboarding(true);
    for idx in 0..7 {
        shared.push_recent_entry(CleanedLinkEntry {
            id: 0,
            host: format!("host-{idx}.example"),
            original_url: format!("https://host-{idx}.example/?utm_source=x"),
            cleaned_url: format!("https://host-{idx}.example/"),
            chips: vec![PopoverChip {
                key: "utm_source".to_owned(),
                kind: PopoverChipKind::Tracker,
            }],
            unwrapped_hops: 0,
            bytes_saved: 12,
            badge: None,
            undone: false,
        });
    }
    let retained = shared.recent_entries();
    assert_eq!(retained.len(), 5, "Popover feed must keep newest 5 entries");
    assert_eq!(retained[0].host, "host-6.example");
    assert_eq!(retained[4].host, "host-2.example");
    assert!(!shared.onboarding_demo_cleaned());

    let cfg = RuntimeConfig {
        privacy_mode: PrivacyMode::StrictOffline,
        notification_policy: NotificationPolicy::NotifyOnCleaned,
        ..Default::default()
    };
    let engine = CleaningEngine::new(cfg, LearningCache::in_memory(64)).unwrap();
    let clipboard = Arc::new(InMemoryClipboard::new(None));
    let notifier = Arc::new(RecordingNotifier::default());
    let undo = UndoHistory::in_memory(16);

    let mut processor = ClipboardProcessor::new(
        engine,
        Arc::clone(&clipboard),
        Arc::clone(&notifier),
        undo,
        false,
        false,
        None,
    )
    .with_foreground_probe(|| None);

    // Live interactive onboarding copy + clean
    let demo_out = processor.copy_demo_url().unwrap().expect("demo cleaned");
    assert!(demo_out.changed);
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some("https://youtu.be/dQw4w9WgXcQ?t=42")
    );
    shared.push_recent_entry(CleanedLinkEntry {
        id: 0,
        host: "youtu.be".to_owned(),
        original_url: DEMO_DIRTY_URL.to_owned(),
        cleaned_url: demo_out.cleaned_text.clone(),
        chips: vec![],
        unwrapped_hops: 0,
        bytes_saved: 32,
        badge: None,
        undone: false,
    });
    assert!(shared.onboarding_demo_cleaned());

    // Undo & Always Keep `?si` on `youtu.be` via popover chip action
    let restored = processor
        .undo_and_keep_param(1, "youtu.be", "si", DEMO_DIRTY_URL)
        .unwrap();
    assert!(
        restored.contains("si=demoShareTok99") && !restored.contains("utm_source="),
        "Expected ?si kept while unrelated trackers stay stripped: {restored}"
    );
    assert_eq!(
        clipboard.read_text().unwrap().as_deref(),
        Some(restored.as_str())
    );

    // Subsequent clean on same host must honor permanent exception for `si`
    let follow_up = processor
        .engine()
        .clean_url("https://youtu.be/abc999?si=keepme&fbclid=IwAR01")
        .unwrap();
    assert_eq!(follow_up.cleaned_url, "https://youtu.be/abc999?si=keepme");
}
