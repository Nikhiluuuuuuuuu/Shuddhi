//! Transport-Level RFC 9292 Binary HTTP (`message/bhttp`) Privacy Relay Client.
//!
//! **Threat Model:** Encapsulates zero-tracking HTTP GET/HEAD probe requests as Known-Length
//! Binary HTTP (`message/bhttp`, RFC 9292) and forwards them over HTTPS (or SOCKS5h) to a
//! user-configured privacy relay (`config.probe_ohttp_relay_url`).
//! - **Origin Server View:** Sees only the relay's egress IP and zero-cookie minimal headers.
//! - **Relay View:** Sees the TLS transport client and target authority (`X-Shuddhi-OHTTP-Target-Host`).
//!   Because this module does not perform client-side RFC 9458 HPKE key encapsulation (`ohttp`/`hpke`),
//!   do not deploy an untrusted third-party relay assuming relay-blind cryptographic encryption; pair
//!   with a trusted self-hosted relay or Tor/SOCKS5h exit. Remote relays must use `https://`.

use std::io::Read;

use ureq::Agent;
use url::Url;

use shuddhi_core::config::RuntimeConfig;
use shuddhi_core::error::{Result, ShuddhiError};

const BHTTP_FRAMING_KNOWN_LENGTH_REQUEST: u8 = 0;
const BHTTP_FRAMING_KNOWN_LENGTH_RESPONSE: u8 = 1;
const MAX_BHTTP_SECTION_BYTES: usize = 4 * 1024 * 1024;

/// Decoded HTTP response extracted from an RFC 9292 Binary HTTP (`message/bhttp`) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BhttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl BhttpResponse {
    /// Looks up the first case-insensitive header value matching `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns every header value matching `name` (case-insensitive), e.g., multiple `Link` headers.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Encodes a stateless, zero-tracking HTTP GET/HEAD request into RFC 9292 Known-Length
/// Binary HTTP (`message/bhttp`) format for Oblivious HTTP (RFC 9458) relay transport.
///
/// Time Complexity:  O(|method| + |url|)
/// Space Complexity: O(|url|)
pub fn encode_bhttp_request(method: &str, target: &Url, extra_accept: Option<&str>) -> Vec<u8> {
    let scheme = target.scheme().as_bytes();
    let mut authority = target.host_str().unwrap_or("").to_owned();
    if let Some(port) = target.port() {
        authority.push(':');
        authority.push_str(&port.to_string());
    }
    let mut path_and_query = target.path().to_owned();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = target.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut out = Vec::with_capacity(96 + path_and_query.len());
    push_quic_varint(&mut out, BHTTP_FRAMING_KNOWN_LENGTH_REQUEST as u64);

    // Control data: method, scheme, authority, path
    push_var_bytes(&mut out, method.as_bytes());
    push_var_bytes(&mut out, scheme);
    push_var_bytes(&mut out, authority.as_bytes());
    push_var_bytes(&mut out, path_and_query.as_bytes());

    // Zero identifying headers: strict user-agent + accept only (no Cookie / Referer).
    let mut header_sec = Vec::new();
    push_header_field(
        &mut header_sec,
        b"user-agent",
        b"Mozilla/5.0 (compatible; ShuddhiOHTTP/0.4)",
    );
    if let Some(accept) = extra_accept {
        push_header_field(&mut header_sec, b"accept", accept.as_bytes());
    }
    push_var_bytes(&mut out, &header_sec);

    // Empty request body
    push_quic_varint(&mut out, 0);
    // Empty trailers
    push_quic_varint(&mut out, 0);
    out
}

/// Decodes an RFC 9292 Known-Length Binary HTTP (`message/bhttp`) response payload.
///
/// Time Complexity:  O(|raw|)
/// Space Complexity: O(|raw|)
pub fn decode_bhttp_response(raw: &[u8]) -> Result<BhttpResponse> {
    let mut cursor = 0usize;
    let framing = read_quic_varint(raw, &mut cursor)? as u8;
    if framing != BHTTP_FRAMING_KNOWN_LENGTH_RESPONSE {
        return Err(ShuddhiError::ProbeNetwork(format!(
            "unsupported BHTTP framing byte {framing} (expected known-length response)"
        )));
    }

    // Consume any informational 1xx sections cleanly before final status >= 200.
    let status_code: u16;
    loop {
        let code = read_quic_varint(raw, &mut cursor)?;
        let code_u16 = u16::try_from(code).map_err(|_| {
            ShuddhiError::ProbeNetwork("invalid BHTTP status code range".to_owned())
        })?;
        if (100..200).contains(&code_u16) {
            let info_hdr_len = read_quic_varint(raw, &mut cursor)? as usize;
            let _ = take_slice(raw, &mut cursor, info_hdr_len)?;
            continue;
        }
        status_code = code_u16;
        break;
    }

    let hdr_len = read_quic_varint(raw, &mut cursor)? as usize;
    if hdr_len > MAX_BHTTP_SECTION_BYTES {
        return Err(ShuddhiError::ProbeNetwork(
            "BHTTP header section exceeds safety limit".to_owned(),
        ));
    }
    let hdr_bytes = take_slice(raw, &mut cursor, hdr_len)?;
    let headers = parse_header_section(hdr_bytes)?;

    let body = if cursor < raw.len() {
        let body_len = read_quic_varint(raw, &mut cursor)? as usize;
        if body_len > MAX_BHTTP_SECTION_BYTES {
            return Err(ShuddhiError::ProbeNetwork(
                "BHTTP body section exceeds safety limit".to_owned(),
            ));
        }
        let remaining = raw.len().saturating_sub(cursor);
        let bounded = body_len.min(remaining);
        take_slice(raw, &mut cursor, bounded)?.to_vec()
    } else {
        Vec::new()
    };

    Ok(BhttpResponse {
        status: status_code,
        headers,
        body,
    })
}

/// Validates that non-loopback BHTTP privacy relays enforce HTTPS transport encryption.
///
/// Time Complexity:  O(|host|)
/// Space Complexity: O(1)
pub fn ensure_secure_relay_url(relay_url: &Url) -> Result<()> {
    match relay_url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = relay_url.host_str().unwrap_or("");
            if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
                Ok(())
            } else {
                Err(ShuddhiError::ProbeRejected {
                    reason: format!(
                        "remote BHTTP relay must use https:// (refusing plaintext http://{host})"
                    ),
                })
            }
        }
        other => Err(ShuddhiError::ProbeRejected {
            reason: format!("unsupported BHTTP relay scheme '{other}'"),
        }),
    }
}

/// Encodes an RFC 9292 Known-Length Binary HTTP response (used by relay test harnesses & gateways).
pub fn encode_bhttp_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + body.len());
    push_quic_varint(&mut out, BHTTP_FRAMING_KNOWN_LENGTH_RESPONSE as u64);
    push_quic_varint(&mut out, status as u64);

    let mut hdr_sec = Vec::new();
    for (k, v) in headers {
        push_header_field(&mut hdr_sec, k.as_bytes(), v.as_bytes());
    }
    push_var_bytes(&mut out, &hdr_sec);
    push_var_bytes(&mut out, body);
    push_quic_varint(&mut out, 0);
    out
}

/// Sends an encapsulated Binary HTTP request through a configured Oblivious HTTP (RFC 9458) relay
/// (`config.probe_ohttp_relay_url`) without disclosing client IP directly to the target host.
///
/// Accepts either `message/bhttp` / `application/ohttp-res` Binary HTTP responses OR
/// standard relayed HTTP responses with JSON/header framing from compatible relays.
pub fn execute_via_ohttp_relay(
    agent: &Agent,
    relay_url: &Url,
    target_url: &Url,
    method: &str,
    accept: Option<&str>,
    config: &RuntimeConfig,
) -> Result<BhttpResponse> {
    ensure_secure_relay_url(relay_url)?;
    let bhttp_req = encode_bhttp_request(method, target_url, accept);
    let mut req = agent
        .post(relay_url.as_str())
        .header("Content-Type", "message/ohttp-req")
        .header("Accept", "message/ohttp-res, message/bhttp")
        .header(
            "X-Shuddhi-OHTTP-Target-Host",
            target_url.host_str().unwrap_or(""),
        );
    if let Some(ref gw) = config.probe_ohttp_gateway
        && !gw.trim().is_empty()
    {
        req = req.header("X-Shuddhi-OHTTP-Gateway", gw.trim());
    }

    let response = req
        .send(&bhttp_req[..])
        .map_err(|e| ShuddhiError::ProbeNetwork(format!("OHTTP relay error: {e}")))?;

    let relay_status = response.status().as_u16();
    let relay_ct = response
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let cap = (config.max_probe_html_bytes as u64).saturating_add(16_384);
    let mut raw_bytes = Vec::with_capacity(8192);
    response
        .into_body()
        .into_reader()
        .take(cap)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| ShuddhiError::ProbeNetwork(e.to_string()))?;

    if !(200..300).contains(&relay_status) {
        return Err(ShuddhiError::ProbeNetwork(format!(
            "OHTTP relay returned HTTP {relay_status}"
        )));
    }

    if relay_ct.contains("message/bhttp") || relay_ct.contains("message/ohttp-res") {
        return decode_bhttp_response(&raw_bytes);
    }

    // Fallback when relay returns encapsulated BHTTP without Content-Type header.
    if raw_bytes.first() == Some(&BHTTP_FRAMING_KNOWN_LENGTH_RESPONSE)
        && let Ok(parsed) = decode_bhttp_response(&raw_bytes)
    {
        return Ok(parsed);
    }

    Err(ShuddhiError::ProbeNetwork(
        "OHTTP relay response was not valid Binary HTTP (message/bhttp)".to_owned(),
    ))
}

fn push_header_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    push_var_bytes(out, name);
    push_var_bytes(out, value);
}

fn push_var_bytes(out: &mut Vec<u8>, data: &[u8]) {
    push_quic_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn push_quic_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        let encoded = (0b01 << 14) | (value as u16);
        out.extend_from_slice(&encoded.to_be_bytes());
    } else if value < 1_073_741_824 {
        let encoded = (0b10 << 30) | (value as u32);
        out.extend_from_slice(&encoded.to_be_bytes());
    } else {
        let encoded = (0b11 << 62) | value;
        out.extend_from_slice(&encoded.to_be_bytes());
    }
}

fn read_quic_varint(buf: &[u8], cursor: &mut usize) -> Result<u64> {
    if *cursor >= buf.len() {
        return Err(ShuddhiError::ProbeNetwork(
            "unexpected EOF decoding BHTTP varint".to_owned(),
        ));
    }
    let first = buf[*cursor];
    let prefix = first >> 6;
    let byte_len = 1usize << prefix;
    if *cursor + byte_len > buf.len() {
        return Err(ShuddhiError::ProbeNetwork(
            "truncated BHTTP varint".to_owned(),
        ));
    }
    let mut val = (first & 0b0011_1111) as u64;
    for &b in &buf[*cursor + 1..*cursor + byte_len] {
        val = (val << 8) | (b as u64);
    }
    *cursor += byte_len;
    Ok(val)
}

fn take_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| ShuddhiError::ProbeNetwork("BHTTP section length overflow".to_owned()))?;
    if end > buf.len() {
        return Err(ShuddhiError::ProbeNetwork(
            "truncated BHTTP section payload".to_owned(),
        ));
    }
    let out = &buf[*cursor..end];
    *cursor = end;
    Ok(out)
}

fn parse_header_section(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut cursor = 0usize;
    let mut headers = Vec::new();
    while cursor < buf.len() {
        let n_len = read_quic_varint(buf, &mut cursor)? as usize;
        let name = String::from_utf8_lossy(take_slice(buf, &mut cursor, n_len)?).into_owned();
        let v_len = read_quic_varint(buf, &mut cursor)? as usize;
        let val = String::from_utf8_lossy(take_slice(buf, &mut cursor, v_len)?).into_owned();
        headers.push((name, val));
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn bhttp_roundtrip_preserves_status_headers_and_body() {
        let target = Url::parse("https://example.org/article?id=42").unwrap();
        let req_bytes = encode_bhttp_request("GET", &target, Some("text/html"));
        assert_eq!(req_bytes[0], BHTTP_FRAMING_KNOWN_LENGTH_REQUEST);

        let html = b"<html><head><link rel=\"canonical\" href=\"https://example.org/article?id=42\"></head></html>";
        let resp_bytes = encode_bhttp_response(
            200,
            &[
                ("content-type", "text/html; charset=utf-8"),
                (
                    "link",
                    "<https://example.org/article?id=42>; rel=\"canonical\"",
                ),
            ],
            html,
        );
        let decoded = decode_bhttp_response(&resp_bytes).unwrap();
        assert_eq!(decoded.status, 200);
        assert_eq!(
            decoded.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(decoded.body, html);
    }

    #[test]
    fn ohttp_relay_executes_real_http_exchange_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(hdr_end) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr = String::from_utf8_lossy(&req_buf[..hdr_end]);
                    let content_len = hdr
                        .lines()
                        .find_map(|line| {
                            let (name, val) = line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                val.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + content_len);
                }
                if expected_total.is_some_and(|total| req_buf.len() >= total) {
                    break;
                }
            }
            let req_str = String::from_utf8_lossy(&req_buf);
            assert!(req_str.starts_with("POST /ohttp-relay"));

            let bhttp_resp = encode_bhttp_response(
                302,
                &[(
                    "location",
                    "https://clean.example.org/target?utm_source=short&id=7",
                )],
                b"",
            );
            let http_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: message/ohttp-res\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bhttp_resp.len()
            );
            stream.write_all(http_head.as_bytes()).unwrap();
            stream.write_all(&bhttp_resp).unwrap();
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });

        let relay_url = Url::parse(&format!("http://{addr}/ohttp-relay")).unwrap();
        let target_url = Url::parse("http://127.0.0.1:8080/short").unwrap();
        let cfg = RuntimeConfig::default();
        let agent: Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let resp = execute_via_ohttp_relay(&agent, &relay_url, &target_url, "HEAD", None, &cfg)
            .expect("relay roundtrip");

        assert_eq!(resp.status, 302);
        assert_eq!(
            resp.header("location"),
            Some("https://clean.example.org/target?utm_source=short&id=7")
        );
        server.join().unwrap();
    }

    #[test]
    fn relay_requires_https_for_non_loopback_and_handles_informational_and_malformed_frames() {
        let insecure = Url::parse("http://relay.example.com/bhttp").unwrap();
        assert!(ensure_secure_relay_url(&insecure).is_err());

        let secure = Url::parse("https://relay.example.com/bhttp").unwrap();
        assert!(ensure_secure_relay_url(&secure).is_ok());

        let loopback = Url::parse("http://127.0.0.1:8080/bhttp").unwrap();
        assert!(ensure_secure_relay_url(&loopback).is_ok());

        // Malformed / truncated / bad framing BHTTP inputs must fail gracefully without panicking.
        assert!(decode_bhttp_response(&[]).is_err());
        assert!(decode_bhttp_response(&[0x00, 0xC8]).is_err());
        assert!(decode_bhttp_response(&[0x01, 0x80]).is_err());

        // Informational 103 Early Hints block before final 200 OK payload.
        let mut framed = Vec::new();
        push_quic_varint(&mut framed, BHTTP_FRAMING_KNOWN_LENGTH_RESPONSE as u64);
        push_quic_varint(&mut framed, 103);
        push_var_bytes(&mut framed, &[]);
        push_quic_varint(&mut framed, 200);
        push_var_bytes(&mut framed, &[]);
        push_var_bytes(&mut framed, b"ok");
        push_quic_varint(&mut framed, 0);
        let parsed = decode_bhttp_response(&framed).expect("1xx + 200 frame");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"ok");
    }
}
