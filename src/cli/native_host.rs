use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::core::error::{Result, ShuddhiError};
use crate::engine::CleaningEngine;
use crate::storage::{LearnedSource, LearnedVerdict};

/// Hard frame cap (1 MiB) protecting against corrupted or malicious Native Messaging headers.
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1_048_576;

#[derive(Debug, Deserialize)]
struct NativeRequest {
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Debug, Serialize)]
struct NativeUrlResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    ok: bool,
    changed: bool,
    original: String,
    cleaned: String,
    removed_params: Vec<String>,
    unwrapped_hops: Vec<String>,
}

#[derive(Debug, Serialize)]
struct NativeTextResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    ok: bool,
    changed: bool,
    cleaned: String,
    urls_found: usize,
    urls_cleaned: usize,
}

#[derive(Debug, Serialize)]
struct NativeErrorResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<serde_json::Value>,
    ok: bool,
    error: String,
}

/// Processes WebExtensions / Chrome 4-byte little-endian length-prefixed Native Messaging
/// frames from `reader` and writes JSON responses to `writer` until EOF.
///
/// Time Complexity:  O(F * |payload|) where F is frame count processed sequentially
/// Space Complexity: O(max(|payload|)) bounded strictly by `MAX_NATIVE_MESSAGE_BYTES`
pub fn process_native_messaging_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    engine: &CleaningEngine,
) -> Result<()> {
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(source) => {
                return Err(ShuddhiError::StorageIo {
                    path: "native-host:stdin".to_owned(),
                    source,
                });
            }
        }

        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > MAX_NATIVE_MESSAGE_BYTES {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "native_message_length".to_owned(),
                reason: format!(
                    "frame length {frame_len} outside valid range 1..={MAX_NATIVE_MESSAGE_BYTES}"
                ),
            });
        }

        let mut payload = vec![0u8; frame_len];
        reader
            .read_exact(&mut payload)
            .map_err(|source| ShuddhiError::StorageIo {
                path: "native-host:stdin".to_owned(),
                source,
            })?;

        let response_bytes = match serde_json::from_slice::<NativeRequest>(&payload) {
            Ok(req) => handle_request(engine, req)?,
            Err(err) => serde_json::to_vec(&NativeErrorResponse {
                id: None,
                ok: false,
                error: format!("invalid JSON request: {err}"),
            })
            .map_err(|e| ShuddhiError::StorageCorruption {
                path: "native-host:json".to_owned(),
                reason: e.to_string(),
            })?,
        };

        let out_len = u32::try_from(response_bytes.len()).map_err(|_| {
            ShuddhiError::InvalidConfiguration {
                field: "native_response_length".to_owned(),
                reason: "serialized response exceeds u32 frame limit".to_owned(),
            }
        })?;
        writer
            .write_all(&out_len.to_le_bytes())
            .and_then(|_| writer.write_all(&response_bytes))
            .and_then(|_| writer.flush())
            .map_err(|source| ShuddhiError::StorageIo {
                path: "native-host:stdout".to_owned(),
                source,
            })?;
    }
}

fn handle_request(engine: &CleaningEngine, req: NativeRequest) -> Result<Vec<u8>> {
    let bytes = match req.action.as_deref() {
        Some("record_override") => {
            let (Some(host), Some(key)) = (req.host.as_deref(), req.key.as_deref()) else {
                return serde_json::to_vec(&NativeErrorResponse {
                    id: req.id,
                    ok: false,
                    error: "record_override requires 'host' and 'key'".to_owned(),
                })
                .map_err(|err| ShuddhiError::StorageCorruption {
                    path: "native-host:json".to_owned(),
                    reason: err.to_string(),
                });
            };
            if let Ok(mut cache) = engine.cache.write() {
                cache.record(
                    host,
                    key,
                    LearnedVerdict::Functional,
                    LearnedSource::UserUndoOverride,
                    1.0,
                );
                let _ = cache.save();
            }
            serde_json::to_vec(&serde_json::json!({
                "id": req.id,
                "ok": true,
                "saved_override": { "host": host, "key": key }
            }))
        }
        Some("get_stats") => {
            let entries = engine
                .cache
                .read()
                .map(|c| c.snapshot_entries())
                .unwrap_or_default();
            serde_json::to_vec(&serde_json::json!({
                "id": req.id,
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "learned_count": entries.len(),
                "overrides": entries.iter().filter(|e| e.source == LearnedSource::UserUndoOverride).map(|e| (&e.host, &e.key)).collect::<Vec<_>>()
            }))
        }
        Some("check_update") => {
            let dir = engine.config.resolved_data_dir();
            match crate::updater::check_for_update(&dir, None, None, None) {
                Ok(crate::updater::UpdateCheckOutcome::UpToDate { current, latest }) => {
                    serde_json::to_vec(&serde_json::json!({
                        "id": req.id,
                        "ok": true,
                        "update_available": false,
                        "current_version": current,
                        "latest_version": latest,
                    }))
                }
                Ok(crate::updater::UpdateCheckOutcome::UpdateAvailable {
                    current,
                    latest,
                    asset,
                    cached_path,
                    ..
                }) => serde_json::to_vec(&serde_json::json!({
                    "id": req.id,
                    "ok": true,
                    "update_available": true,
                    "current_version": current,
                    "latest_version": latest,
                    "asset_name": asset.name,
                    "cached": cached_path.is_some(),
                })),
                Err(err) => serde_json::to_vec(&NativeErrorResponse {
                    id: req.id,
                    ok: false,
                    error: err.to_string(),
                }),
            }
        }
        Some("check_and_install_update") => {
            let dir = engine.config.resolved_data_dir();
            match crate::updater::check_and_install_update(
                &dir,
                None,
                None,
                None,
                true,
                &[],
                |_| {},
            ) {
                Ok(summary) => serde_json::to_vec(&serde_json::json!({
                    "id": req.id,
                    "ok": true,
                    "summary": summary,
                })),
                Err(err) => serde_json::to_vec(&NativeErrorResponse {
                    id: req.id,
                    ok: false,
                    error: err.to_string(),
                }),
            }
        }
        _ => {
            if let Some(ref url) = req.url {
                match engine.clean_url(url) {
                    Ok(rep) => serde_json::to_vec(&NativeUrlResponse {
                        id: req.id,
                        ok: true,
                        changed: rep.changed,
                        original: rep.original_url,
                        cleaned: rep.cleaned_url,
                        removed_params: rep.removed_params.into_iter().map(|p| p.key).collect(),
                        unwrapped_hops: rep.unwrapped_hops,
                    }),
                    Err(err) => serde_json::to_vec(&NativeErrorResponse {
                        id: req.id,
                        ok: false,
                        error: err.to_string(),
                    }),
                }
            } else if let Some(ref text) = req.text {
                let outcome = engine.clean_text(text);
                serde_json::to_vec(&NativeTextResponse {
                    id: req.id,
                    ok: true,
                    changed: outcome.changed,
                    cleaned: outcome.cleaned_text,
                    urls_found: outcome.urls_found,
                    urls_cleaned: outcome.urls_cleaned,
                })
            } else {
                serde_json::to_vec(&NativeErrorResponse {
                    id: req.id,
                    ok: false,
                    error: "request must provide 'url', 'text', or 'action'".to_owned(),
                })
            }
        }
    };

    bytes.map_err(|err| ShuddhiError::StorageCorruption {
        path: "native-host:json".to_owned(),
        reason: err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::core::config::RuntimeConfig;
    use crate::engine::CleaningEngine;
    use crate::storage::LearningCache;

    use super::*;

    fn frame(json: &str) -> Vec<u8> {
        let bytes = json.as_bytes();
        let mut out = Vec::with_capacity(4 + bytes.len());
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn native_messaging_protocol_cleans_urls_and_enforces_frame_bounds() {
        let engine =
            CleaningEngine::new(RuntimeConfig::default(), LearningCache::in_memory(64)).unwrap();

        let mut input = Vec::new();
        input.extend(frame(
            r#"{"id":1,"url":"https://shop.example.org/item?sku=99&utm_source=browser&fbclid=abc"}"#,
        ));
        input.extend(frame(
            r#"{"id":2,"text":"See https://example.org/doc?ref_src=x right now"}"#,
        ));

        let mut output = Vec::new();
        process_native_messaging_stream(Cursor::new(input), &mut output, &engine).unwrap();

        // Parse 2 length-prefixed responses
        let mut pos = 0usize;
        let len1 = u32::from_le_bytes(output[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let v1: serde_json::Value = serde_json::from_slice(&output[pos..pos + len1]).unwrap();
        pos += len1;
        assert_eq!(v1["id"], 1);
        assert_eq!(v1["ok"], true);
        assert_eq!(v1["changed"], true);
        assert_eq!(v1["cleaned"], "https://shop.example.org/item?sku=99");

        let len2 = u32::from_le_bytes(output[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let v2: serde_json::Value = serde_json::from_slice(&output[pos..pos + len2]).unwrap();
        assert_eq!(v2["id"], 2);
        assert_eq!(v2["ok"], true);
        assert_eq!(v2["urls_found"], 1);

        // Reject oversized malicious header immediately without allocation bomb.
        let mut bad_frame = Vec::new();
        bad_frame.extend_from_slice(&(MAX_NATIVE_MESSAGE_BYTES as u32 + 1).to_le_bytes());
        let mut sink = Vec::new();
        assert!(
            process_native_messaging_stream(Cursor::new(bad_frame), &mut sink, &engine).is_err()
        );
    }
}
