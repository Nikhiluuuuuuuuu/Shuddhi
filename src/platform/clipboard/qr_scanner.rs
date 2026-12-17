use crate::core::model::SecurityWarning;
use crate::core::text::has_http_scheme_prefix;
use crate::engine::CleaningEngine;

/// Maximum pixel budget (4.2 megapixels / ~16.8 MB RGBA) accepted for automatic QR inspection.
const MAX_QR_PIXELS: usize = 2048 * 2048;

/// Clipboard RGBA frame captured strictly on image-only clipboard updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaImageFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Decoded and sanitized URL extracted from a clipboard QR code bitmap.
#[derive(Debug, Clone, PartialEq)]
pub struct QrUrlDetection {
    pub raw_url: String,
    pub cleaned_url: String,
    pub changed: bool,
    pub security_warnings: Vec<SecurityWarning>,
}

/// Scans an RGBA image buffer (`width * height * 4` bytes) for QR codes carrying HTTP/HTTPS links.
///
/// Uses `rqrr::PreparedImage` on the raw luminance plane first, then falls back to an
/// adaptive min-max contrast stretch if needed for low-contrast dark-mode or washed-out captures.
///
/// Time Complexity:  O(W * H) bounded strictly by `MAX_QR_PIXELS`
/// Space Complexity: O(W * H) grayscale buffer
pub fn decode_qr_urls_from_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<String> {
    let w = width as usize;
    let h = height as usize;
    let Some(pixel_count) = w.checked_mul(h) else {
        return Vec::new();
    };
    if w < 16 || h < 16 || pixel_count > MAX_QR_PIXELS {
        return Vec::new();
    }
    let Some(expected_len) = pixel_count.checked_mul(4) else {
        return Vec::new();
    };
    if rgba.len() < expected_len {
        return Vec::new();
    }

    let mut min_luma = u8::MAX;
    let mut max_luma = u8::MIN;
    let mut gray = Vec::with_capacity(pixel_count);
    for px in rgba[..expected_len].as_chunks::<4>().0 {
        let r = px[0] as u32;
        let g = px[1] as u32;
        let b = px[2] as u32;
        let a = px[3] as u32;
        // Blend alpha cleanly over white so transparent PNG QRs keep full finder contrast.
        let lum = (77 * r + 150 * g + 29 * b) >> 8;
        let blended = ((lum * a + 255 * (255 - a)) / 255) as u8;
        min_luma = min_luma.min(blended);
        max_luma = max_luma.max(blended);
        gray.push(blended);
    }

    let primary = decode_grids_from_gray(w, h, &gray);
    if !primary.is_empty() {
        return primary;
    }

    let span = max_luma.saturating_sub(min_luma);
    if (8..200).contains(&span) {
        for g in &mut gray {
            let shifted = (*g - min_luma) as u32;
            *g = ((shifted * 255) / span as u32) as u8;
        }
        return decode_grids_from_gray(w, h, &gray);
    }

    Vec::new()
}

fn decode_grids_from_gray(w: usize, h: usize, gray: &[u8]) -> Vec<String> {
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| gray[y * w + x]);
    let mut urls = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if has_http_scheme_prefix(trimmed).is_some()
                && !urls.iter().any(|existing| existing == trimmed)
            {
                urls.push(trimmed.to_owned());
            }
        }
    }
    urls
}

/// Decodes QR URLs from `frame` and runs `CleaningEngine` to detect trackers and IDN homographs.
pub fn inspect_rgba_qr_urls(
    frame: &RgbaImageFrame,
    engine: &CleaningEngine,
) -> Vec<QrUrlDetection> {
    let raw_urls = decode_qr_urls_from_rgba(frame.width, frame.height, &frame.rgba);
    let mut detections = Vec::with_capacity(raw_urls.len());
    for raw_url in raw_urls {
        if let Ok(outcome) = engine.clean_url(&raw_url) {
            detections.push(QrUrlDetection {
                raw_url,
                cleaned_url: outcome.cleaned_url,
                changed: outcome.changed,
                security_warnings: outcome.security_warnings,
            });
        }
    }
    detections
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::RuntimeConfig;
    use crate::storage::LearningCache;

    /// Generates an ISO/IEC 18004 Version 2-L byte-mode QR code bitmap (25x25 modules + quiet zone)
    /// deterministically in-memory so `rqrr` runs end-to-end against real Reed-Solomon modules.
    fn encode_v2l_qr_rgba(payload: &[u8], module_px: usize) -> RgbaImageFrame {
        assert!(payload.len() <= 32, "V2-L holds up to 32 byte-mode chars");
        const N: usize = 25;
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

        // Version 2 alignment pattern centered at (18, 18).
        for dr in -2i32..=2 {
            for dc in -2i32..=2 {
                let r = (18 + dr) as usize;
                let c = (18 + dc) as usize;
                grid[r][c] = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
                reserved[r][c] = true;
            }
        }

        for i in 8..(N - 8) {
            let dark = i % 2 == 0;
            grid[6][i] = dark;
            grid[i][6] = dark;
            reserved[6][i] = true;
            reserved[i][6] = true;
        }
        grid[17][8] = true;
        reserved[17][8] = true;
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

        // Encode 34 data codewords (V2-L).
        let mut bits = Vec::with_capacity(34 * 8);
        let push_bits = |v: u32, len: usize, out: &mut Vec<bool>| {
            for shift in (0..len).rev() {
                out.push(((v >> shift) & 1) == 1);
            }
        };
        push_bits(0b0100, 4, &mut bits); // Byte mode
        push_bits(payload.len() as u32, 8, &mut bits);
        for &b in payload {
            push_bits(b as u32, 8, &mut bits);
        }
        let rem = (34usize * 8).saturating_sub(bits.len()).min(4);
        push_bits(0, rem, &mut bits);
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        let mut codewords = Vec::with_capacity(44);
        for chunk in bits.chunks(8) {
            let mut val = 0u8;
            for &bit in chunk {
                val = (val << 1) | (bit as u8);
            }
            codewords.push(val);
        }
        let mut pad_idx = 0usize;
        while codewords.len() < 34 {
            codewords.push(if pad_idx.is_multiple_of(2) {
                0xEC
            } else {
                0x11
            });
            pad_idx += 1;
        }

        // Compute 10 Reed-Solomon EC codewords over GF(2^8), poly 0x11D.
        let ec = rs_encode_10(&codewords);
        codewords.extend_from_slice(&ec);

        // Zigzag data placement with mask pattern 0 ((r + c) % 2 == 0).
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

        // Format info: ECC level L (0b01), mask 0 (0b000) -> BCH + XOR 0x5412 = 0x77C4.
        let fmt_bits: u16 = 0x77C4;
        let set_fmt = |g: &mut [[bool; N]; N], idx: usize, r: usize, c: usize| {
            g[r][c] = ((fmt_bits >> idx) & 1) == 1;
        };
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
            (24, 8),
            (23, 8),
            (22, 8),
            (21, 8),
            (20, 8),
            (19, 8),
            (18, 8),
            (8, 17),
            (8, 18),
            (8, 19),
            (8, 20),
            (8, 21),
            (8, 22),
            (8, 23),
            (8, 24),
        ];
        for i in 0..15 {
            set_fmt(&mut grid, 14 - i, coords1[i].0, coords1[i].1);
            set_fmt(&mut grid, 14 - i, coords2[i].0, coords2[i].1);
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
                            rgba[base] = 0;
                            rgba[base + 1] = 0;
                            rgba[base + 2] = 0;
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

    fn rs_encode_10(data: &[u8]) -> [u8; 10] {
        let mut poly_gen = [0u8; 11];
        poly_gen[0] = 1;
        let mut alpha = 1u8;
        for deg in 0..10 {
            for k in (1..=deg + 1).rev() {
                poly_gen[k] ^= gf_mul(poly_gen[k - 1], alpha);
            }
            alpha = gf_mul(alpha, 2);
        }
        let mut reg = [0u8; 10];
        for &byte in data {
            let factor = byte ^ reg[0];
            for i in 0..9 {
                reg[i] = reg[i + 1] ^ gf_mul(poly_gen[i + 1], factor);
            }
            reg[9] = gf_mul(poly_gen[10], factor);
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
    fn qr_scanner_decodes_and_purifies_real_qr_image_non_destructively() {
        let frame = encode_v2l_qr_rgba(b"https://example.org/?gclid=AbCd1", 6);
        let engine = CleaningEngine::new(RuntimeConfig::default(), LearningCache::in_memory(16))
            .expect("init engine");
        let hits = inspect_rgba_qr_urls(&frame, &engine);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].raw_url, "https://example.org/?gclid=AbCd1");
        assert!(hits[0].changed);
        assert_eq!(hits[0].cleaned_url, "https://example.org/");
    }

    #[test]
    fn qr_scanner_decodes_low_contrast_skewed_and_scaled_qr_images() {
        let base = encode_v2l_qr_rgba(b"https://ex.org/?utm_source=q", 6);
        let engine = CleaningEngine::new(RuntimeConfig::default(), LearningCache::in_memory(16))
            .expect("init engine");

        // 1. Low-contrast washed gray capture (fg=132, bg=164 -> span only 32 levels)
        let mut low_contrast = base.clone();
        for px in low_contrast.rgba.as_chunks_mut::<4>().0 {
            let v = if px[0] < 128 { 132 } else { 164 };
            px[0] = v;
            px[1] = v;
            px[2] = v;
        }
        let lc_hits = inspect_rgba_qr_urls(&low_contrast, &engine);
        assert_eq!(lc_hits.len(), 1);
        assert_eq!(lc_hits[0].cleaned_url, "https://ex.org/");

        // 2. Non-integer 1.37x screenshot scaling with bilinear filtering
        let sw = ((base.width as f32) * 1.37).round() as u32;
        let sh = sw;
        let mut scaled_rgba = vec![255u8; (sw * sh * 4) as usize];
        for y in 0..sh {
            let sy = (y as f32 / sh as f32) * (base.height.saturating_sub(1) as f32);
            let iy = (sy.round() as u32).min(base.height - 1);
            for x in 0..sw {
                let sx = (x as f32 / sw as f32) * (base.width.saturating_sub(1) as f32);
                let ix = (sx.round() as u32).min(base.width - 1);
                let src = ((iy * base.width + ix) * 4) as usize;
                let dst = ((y * sw + x) * 4) as usize;
                scaled_rgba[dst..dst + 4].copy_from_slice(&base.rgba[src..src + 4]);
            }
        }
        let scaled_hits = inspect_rgba_qr_urls(
            &RgbaImageFrame {
                width: sw,
                height: sh,
                rgba: scaled_rgba,
            },
            &engine,
        );
        assert_eq!(scaled_hits.len(), 1);
        assert_eq!(scaled_hits[0].cleaned_url, "https://ex.org/");

        // 3. Skewed / sheared trapezoid camera perspective capture
        let out_w = base.width + 64;
        let out_h = base.height + 40;
        let mut skewed_rgba = vec![240u8; (out_w * out_h * 4) as usize];
        for y in 0..out_h {
            let yf = y as f32;
            let row_shift = 12.0 + (yf / out_h as f32) * 18.0;
            let row_scale = 0.88 + (yf / out_h as f32) * 0.16;
            for x in 0..out_w {
                let sx = ((x as f32 - row_shift) / row_scale).round() as i32;
                let sy = (y as i32) - 18;
                if sx >= 0 && sx < base.width as i32 && sy >= 0 && sy < base.height as i32 {
                    let src = ((sy as u32 * base.width + sx as u32) * 4) as usize;
                    let dst = ((y * out_w + x) * 4) as usize;
                    skewed_rgba[dst..dst + 4].copy_from_slice(&base.rgba[src..src + 4]);
                }
            }
        }
        let skew_hits = inspect_rgba_qr_urls(
            &RgbaImageFrame {
                width: out_w,
                height: out_h,
                rgba: skewed_rgba,
            },
            &engine,
        );
        assert_eq!(skew_hits.len(), 1);
        assert_eq!(skew_hits[0].cleaned_url, "https://ex.org/");
    }

    #[test]
    fn qr_scanner_rejects_oversized_or_empty_buffers_without_panicking() {
        assert!(decode_qr_urls_from_rgba(0, 0, &[]).is_empty());
        assert!(decode_qr_urls_from_rgba(64, 64, &[255u8; 100]).is_empty());
        let blank = vec![255u8; 64 * 64 * 4];
        assert!(decode_qr_urls_from_rgba(64, 64, &blank).is_empty());
    }
}
