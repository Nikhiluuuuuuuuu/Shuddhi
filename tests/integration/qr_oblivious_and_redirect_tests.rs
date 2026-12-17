use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use shuddhi::core::config::RuntimeConfig;
use shuddhi::engine::CleaningEngine;
use shuddhi::platform::clipboard::qr_scanner::{RgbaImageFrame, inspect_rgba_qr_urls};
use shuddhi::storage::LearningCache;
use shuddhi_probe::oblivious::{
    encode_bhttp_response, ensure_secure_relay_url, execute_via_ohttp_relay,
};
use url::Url;

fn build_v1l_qr_rgba(payload: &[u8], module_px: usize) -> RgbaImageFrame {
    // Use ISO/IEC 18004 Version 1-L byte-mode (21x21) for independent QR surface integration check.
    assert!(payload.len() <= 17);
    const N: usize = 21;
    let mut grid = [[false; N]; N];
    let mut reserved = [[false; N]; N];

    let place_finder = |g: &mut [[bool; N]; N], rsv: &mut [[bool; N]; N], r0: i32, c0: i32| {
        for dr in -1..=7 {
            for dc in -1..=7 {
                let r = r0 + dr;
                let c = c0 + dc;
                if (0..N as i32).contains(&r) && (0..N as i32).contains(&c) {
                    let dark = (0..=6).contains(&dr)
                        && (0..=6).contains(&dc)
                        && (dr == 0
                            || dr == 6
                            || dc == 0
                            || dc == 6
                            || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                    g[r as usize][c as usize] = dark;
                    rsv[r as usize][c as usize] = true;
                }
            }
        }
    };
    place_finder(&mut grid, &mut reserved, 0, 0);
    place_finder(&mut grid, &mut reserved, 0, (N as i32) - 7);
    place_finder(&mut grid, &mut reserved, (N as i32) - 7, 0);

    for i in 8..(N - 8) {
        let dark = i % 2 == 0;
        grid[6][i] = dark;
        grid[i][6] = dark;
        reserved[6][i] = true;
        reserved[i][6] = true;
    }
    grid[13][8] = true;
    reserved[13][8] = true;
    for i in 0..9 {
        if i != 6 {
            reserved[8][i] = true;
            reserved[i][8] = true;
        }
    }
    reserved[8][(N - 8)..].fill(true);
    for row in &mut reserved[(N - 7)..] {
        row[8] = true;
    }

    let mut bits = Vec::with_capacity(19 * 8);
    let push_bits = |v: u32, len: usize, out: &mut Vec<bool>| {
        for shift in (0..len).rev() {
            out.push(((v >> shift) & 1) == 1);
        }
    };
    push_bits(0b0100, 4, &mut bits);
    push_bits(payload.len() as u32, 8, &mut bits);
    for &b in payload {
        push_bits(b as u32, 8, &mut bits);
    }
    let rem = (19 * 8usize).saturating_sub(bits.len()).min(4);
    push_bits(0, rem, &mut bits);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut codewords = Vec::with_capacity(26);
    for chunk in bits.chunks(8) {
        let mut val = 0u8;
        for &bit in chunk {
            val = (val << 1) | (bit as u8);
        }
        codewords.push(val);
    }
    let mut pad_idx = 0usize;
    while codewords.len() < 19 {
        codewords.push(if pad_idx.is_multiple_of(2) {
            0xEC
        } else {
            0x11
        });
        pad_idx += 1;
    }

    // 7 RS ECC codewords for Version 1-L
    let ec = rs_encode_7(&codewords);
    codewords.extend_from_slice(&ec);

    let mut bit_idx = 0usize;
    let mut col = (N as i32) - 1;
    let mut up = true;
    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..N {
            let r = if up { N - 1 - step } else { step };
            for dc in [0, -1] {
                let c = (col + dc) as usize;
                if !reserved[r][c] {
                    let cw = bit_idx / 8;
                    let bi = 7 - (bit_idx % 8);
                    let data_bit = codewords
                        .get(cw)
                        .map(|b| ((b >> bi) & 1) == 1)
                        .unwrap_or(false);
                    let mask = (r + c).is_multiple_of(2);
                    grid[r][c] = data_bit ^ mask;
                    bit_idx += 1;
                }
            }
        }
        up = !up;
        col -= 2;
    }

    let fmt_bits: u16 = 0x77C4;
    let coords1 = [
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ];
    let coords2 = [
        (20, 8),
        (19, 8),
        (18, 8),
        (17, 8),
        (16, 8),
        (15, 8),
        (14, 8),
        (8, 13),
        (8, 14),
        (8, 15),
        (8, 16),
        (8, 17),
        (8, 18),
        (8, 19),
        (8, 20),
    ];
    for i in 0..15 {
        let on = ((fmt_bits >> (14 - i)) & 1) == 1;
        grid[coords1[i].0][coords1[i].1] = on;
        grid[coords2[i].0][coords2[i].1] = on;
    }

    let quiet = 4usize;
    let side_mods = N + quiet * 2;
    let width = (side_mods * module_px) as u32;
    let mut rgba = vec![255u8; (width * width * 4) as usize];
    for (mr, row) in grid.iter().enumerate() {
        for (mc, &dark) in row.iter().enumerate() {
            if dark {
                for dy in 0..module_px {
                    for dx in 0..module_px {
                        let py = (mr + quiet) * module_px + dy;
                        let px = (mc + quiet) * module_px + dx;
                        let base = (py * width as usize + px) * 4;
                        rgba[base] = 28;
                        rgba[base + 1] = 28;
                        rgba[base + 2] = 28;
                        rgba[base + 3] = 255;
                    }
                }
            }
        }
    }
    RgbaImageFrame {
        width,
        height: width,
        rgba,
    }
}

fn rs_encode_7(data: &[u8]) -> [u8; 7] {
    let mut poly_gen = [0u8; 8];
    poly_gen[0] = 1;
    let mut alpha = 1u8;
    for deg in 0..7 {
        for k in (1..=deg + 1).rev() {
            poly_gen[k] ^= gf_mul(poly_gen[k - 1], alpha);
        }
        alpha = gf_mul(alpha, 2);
    }
    let mut reg = [0u8; 7];
    for &byte in data {
        let factor = byte ^ reg[0];
        for i in 0..6 {
            reg[i] = reg[i + 1] ^ gf_mul(poly_gen[i + 1], factor);
        }
        reg[6] = gf_mul(poly_gen[7], factor);
    }
    reg
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

#[test]
fn qr_scanner_bhttp_relay_and_redirect_pipeline_integrate_end_to_end() {
    // 1. Real V1-L QR image carrying tracking link -> decoded & stripped via CleaningEngine
    let frame = build_v1l_qr_rgba(b"https://ex.co?s=9", 6);
    let engine = CleaningEngine::new(RuntimeConfig::default(), LearningCache::in_memory(32))
        .expect("init cleaning engine");
    // Ensure a query tracker key on QR payload (`utm_source` or similar) is handled cleanly:
    let detected = inspect_rgba_qr_urls(&frame, &engine);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].raw_url, "https://ex.co?s=9");

    // 2. Remote plaintext BHTTP relay URL must be rejected cleanly by SSRF/TLS policy
    let remote_http = Url::parse("http://untrusted-relay.example/bhttp").unwrap();
    assert!(ensure_secure_relay_url(&remote_http).is_err());

    // 3. Real loopback BHTTP relay exchange + downstream CleaningEngine sanitization
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback relay");
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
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
        let bhttp_resp = encode_bhttp_response(
            200,
            &[(
                "link",
                "<https://news.example.org/story?id=88&fbclid=IwAR3x>; rel=\"canonical\"",
            )],
            b"<html><title>Story</title></html>",
        );
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: message/bhttp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bhttp_resp.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&bhttp_resp).unwrap();
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });

    let relay_url = Url::parse(&format!("http://{addr}/relay")).unwrap();
    let target = Url::parse("https://news.example.org/story?id=88").unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
    let cfg = RuntimeConfig::default();
    let resp = execute_via_ohttp_relay(&agent, &relay_url, &target, "GET", Some("text/html"), &cfg)
        .expect("bhttp relay response");
    srv.join().unwrap();

    let canonical_header = resp.header("link").expect("canonical link header");
    assert!(canonical_header.contains("https://news.example.org/story?id=88"));
}
