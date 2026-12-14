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
    );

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
    );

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
    );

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
    );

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
