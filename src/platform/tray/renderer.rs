use std::collections::HashMap;
use std::path::PathBuf;

use fontdue::{Font, FontSettings, Metrics};

use super::diff_chips::DiffChipKind;
use super::theme::TrayUiTheme;
use super::view_model::{STATS_POPUP_HEIGHT, STATS_POPUP_WIDTH, StatsViewModel, StatusTone};

/// Font cache holding native OS sans-serif UI fonts (Segoe UI Variable / SF Pro / Adwaita Sans)
/// plus rasterized glyph alpha masks.
pub struct UiFontPack {
    regular: Option<Font>,
    semibold: Option<Font>,
    glyph_cache: HashMap<(bool, char, u32), (Metrics, Vec<u8>)>,
}

impl UiFontPack {
    /// Loads native system UI fonts (Windows 11 Segoe UI Variable / Segoe UI, macOS SF, Linux fontconfig).
    ///
    /// Time Complexity:  O(1) probing bounded OS font paths once at popup creation
    /// Space Complexity: O(F) font bytes parsed once + bounded glyph cache
    pub fn load_system_default() -> Self {
        let regular = load_first_valid_font(&regular_font_candidates());
        let semibold = load_first_valid_font(&semibold_font_candidates())
            .or_else(|| load_first_valid_font(&regular_font_candidates()));
        Self {
            regular,
            semibold,
            glyph_cache: HashMap::with_capacity(128),
        }
    }

    fn rasterize_cached(&mut self, bold: bool, ch: char, px: f32) -> Option<(Metrics, &[u8])> {
        let key_px = (px * 4.0).round() as u32;
        if !self.glyph_cache.contains_key(&(bold, ch, key_px)) {
            let font = if bold {
                self.semibold.as_ref().or(self.regular.as_ref())?
            } else {
                self.regular.as_ref().or(self.semibold.as_ref())?
            };
            let entry = font.rasterize(ch, px);
            self.glyph_cache.insert((bold, ch, key_px), entry);
        }
        self.glyph_cache
            .get(&(bold, ch, key_px))
            .map(|(m, buf)| (*m, buf.as_slice()))
    }

    pub fn measure_text(&self, bold: bool, text: &str, px: f32) -> f32 {
        let Some(font) = (if bold {
            self.semibold.as_ref().or(self.regular.as_ref())
        } else {
            self.regular.as_ref().or(self.semibold.as_ref())
        }) else {
            return 0.0;
        };
        let mut width = 0.0f32;
        let mut prev: Option<char> = None;
        for ch in text.chars() {
            if let Some(p) = prev
                && let Some(kern) = font.horizontal_kern(p, ch, px)
            {
                width += kern;
            }
            width += font.metrics(ch, px).advance_width;
            prev = Some(ch);
        }
        width
    }

    fn line_ascent(&self, bold: bool, px: f32) -> f32 {
        let font = if bold {
            self.semibold.as_ref().or(self.regular.as_ref())
        } else {
            self.regular.as_ref().or(self.semibold.as_ref())
        };
        font.and_then(|f| f.horizontal_line_metrics(px))
            .map(|lm| lm.ascent)
            .unwrap_or(px * 0.8)
    }

    fn kern(&self, bold: bool, left: char, right: char, px: f32) -> f32 {
        let font = if bold {
            self.semibold.as_ref().or(self.regular.as_ref())
        } else {
            self.regular.as_ref().or(self.semibold.as_ref())
        };
        font.and_then(|f| f.horizontal_kern(left, right, px))
            .unwrap_or(0.0)
    }
}

/// Rasterizes the OS-native stats popup frame into `pixels`.
///
/// Time Complexity:  O(W * H) over canvas pixels (sub-millisecond at 256x178 logical px)
/// Space Complexity: O(W * H) reused frame buffer
#[allow(clippy::too_many_arguments)]
pub fn render_stats_frame(
    pixels: &mut Vec<u32>,
    phys_w: u32,
    phys_h: u32,
    scale: f32,
    vm: &StatsViewModel,
    theme: &TrayUiTheme,
    hover_update_btn: bool,
    fonts: &mut UiFontPack,
) {
    let total = (phys_w as usize).saturating_mul(phys_h as usize);
    pixels.resize(total, theme.window_bg);
    pixels.fill(theme.window_bg);

    let mut canvas = PixelCanvas {
        buf: pixels,
        phys_w: phys_w as i32,
        phys_h: phys_h as i32,
        scale,
    };

    let w = STATS_POPUP_WIDTH as f32;
    let h = STATS_POPUP_HEIGHT as f32;
    let pad = 12.0;

    // 1px outer frame hairline + subtle top specular edge on Liquid Glass / Fluent 2
    canvas.stroke_rounded_rect(0.0, 0.0, w, h, 0.0, theme.window_border);
    if let Some(specular) = theme.window_top_specular {
        canvas.fill_rect(1.0, 1.0, w - 2.0, 1.0, specular);
    }

    // Header: Live status dot + brand + OS status pill
    let dot_color = match vm.status_tone {
        StatusTone::Active => theme.dot_active,
        StatusTone::Verifying => theme.dot_verifying,
        StatusTone::AutoPaused => theme.dot_auto_paused,
        StatusTone::Paused => theme.dot_paused,
    };

    canvas.fill_circle(pad + 4.5, 19.5, 3.4, dot_color);
    canvas.draw_text(
        fonts,
        true,
        "Shuddhi",
        pad + 13.0,
        11.5,
        13.0,
        theme.text_primary,
    );

    let status_px = 11.0 * scale;
    let status_w = fonts.measure_text(false, vm.status_label, status_px) / scale;
    canvas.draw_text(
        fonts,
        false,
        vm.status_label,
        (w - pad - status_w).max(pad + 86.0),
        13.0,
        11.0,
        theme.text_secondary,
    );

    canvas.fill_rect(pad, 35.0, w - pad * 2.0, 1.0, theme.divider);

    // 2x2 Elevated Metric Cards
    let gap = 6.0;
    let tile_w = (w - pad * 2.0 - gap) * 0.5;
    let tile_h = 38.0;
    let row1_y = 41.0;
    let row2_y = row1_y + tile_h + gap;
    let positions = [
        (pad, row1_y),
        (pad + tile_w + gap, row1_y),
        (pad, row2_y),
        (pad + tile_w + gap, row2_y),
    ];

    for ((tx, ty), tile) in positions.iter().zip(vm.tiles.iter()) {
        canvas.fill_rounded_rect(*tx, *ty, tile_w, tile_h, theme.card_radius, theme.card_bg);
        canvas.stroke_rounded_rect(
            *tx,
            *ty,
            tile_w,
            tile_h,
            theme.card_radius,
            theme.card_border,
        );
        canvas.draw_text(
            fonts,
            false,
            tile.label,
            *tx + 10.0,
            *ty + 5.0,
            10.0,
            theme.text_muted,
        );
        canvas.draw_text(
            fonts,
            true,
            &tile.value,
            *tx + 10.0,
            *ty + 17.5,
            14.5,
            theme.text_primary,
        );
    }

    // Compact Inline Telemetry Diff-Chip Strip
    let chip_y = row2_y + tile_h + 6.0;
    let chip_h = 16.0;
    let mut chip_x = pad;
    let max_right = w - pad;
    for chip in &vm.diff_chips {
        let txt_w = fonts.measure_text(true, &chip.label, 9.5 * scale) / scale;
        let chip_w = txt_w + 12.0;
        if chip_x + chip_w > max_right {
            break;
        }
        let (chip_bg, chip_border, chip_fg) = match chip.kind {
            DiffChipKind::SecurityAlert => (
                theme.button_hover_bg,
                theme.dot_auto_paused,
                theme.dot_auto_paused,
            ),
            DiffChipKind::RemovedParam => (theme.card_bg, theme.accent, theme.accent),
            DiffChipKind::BypassedHop => (theme.card_bg, theme.dot_verifying, theme.text_secondary),
            DiffChipKind::BytesSaved | DiffChipKind::CleanBadge => {
                (theme.card_bg, theme.card_border, theme.text_secondary)
            }
        };
        canvas.fill_rounded_rect(chip_x, chip_y, chip_w, chip_h, theme.button_radius, chip_bg);
        canvas.stroke_rounded_rect(
            chip_x,
            chip_y,
            chip_w,
            chip_h,
            theme.button_radius,
            chip_border,
        );
        canvas.draw_text(
            fonts,
            true,
            &chip.label,
            chip_x + 6.0,
            chip_y + 3.0,
            9.5,
            chip_fg,
        );
        chip_x += chip_w + 5.0;
    }

    // Bottom Action Footer: Version + Check for Updates CTA
    let footer_sep_y = chip_y + chip_h + 5.0;
    canvas.fill_rect(pad, footer_sep_y, w - pad * 2.0, 1.0, theme.divider);

    let btn = vm.update_button_rect;
    canvas.draw_text(
        fonts,
        false,
        &vm.version_label,
        pad + 2.0,
        btn.y + 6.5,
        11.0,
        theme.text_muted,
    );

    let (btn_bg, btn_border, btn_fg) = if vm.update_button_accented {
        (theme.accent, theme.accent, theme.accent_text)
    } else if hover_update_btn && vm.update_button_enabled {
        (theme.button_hover_bg, theme.accent, theme.text_primary)
    } else {
        (theme.button_bg, theme.button_border, theme.text_primary)
    };

    canvas.fill_rounded_rect(btn.x, btn.y, btn.w, btn.h, theme.button_radius, btn_bg);
    canvas.stroke_rounded_rect(btn.x, btn.y, btn.w, btn.h, theme.button_radius, btn_border);

    let lbl_px = 11.0 * scale;
    let lbl_w = fonts.measure_text(true, &vm.update_button_label, lbl_px) / scale;
    let lbl_x = btn.x + ((btn.w - lbl_w).max(8.0) * 0.5);
    canvas.draw_text(
        fonts,
        true,
        &vm.update_button_label,
        lbl_x,
        btn.y + 6.5,
        11.0,
        btn_fg,
    );
}

fn load_first_valid_font(candidates: &[PathBuf]) -> Option<Font> {
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path)
            && let Ok(font) = Font::from_bytes(
                bytes,
                FontSettings {
                    collection_index: 0,
                    scale: 40.0,
                    load_substitutions: false,
                },
            )
        {
            return Some(font);
        }
    }
    None
}

fn regular_font_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut out = Vec::new();
        let win_dir = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let fonts = win_dir.join("Fonts");
        // Windows 11 Fluent 2 variable system font first, then Segoe UI.
        out.push(fonts.join("SegUIVar.ttf"));
        out.push(fonts.join("segoeui.ttf"));
        out.push(fonts.join("arial.ttf"));
        out
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            PathBuf::from("/System/Library/Fonts/SFNS.ttf"),
            PathBuf::from("/System/Library/Fonts/SFNSRounded.ttf"),
            PathBuf::from("/System/Library/Fonts/HelveticaNeue.ttc"),
            PathBuf::from("/System/Library/Fonts/Helvetica.ttc"),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Some(matched) = fc_match_font("sans-serif") {
            out.push(matched);
        }
        for p in [
            "/usr/share/fonts/adwaita-sans-fonts/AdwaitaSans-Regular.ttf",
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/cantarell/Cantarell-Regular.otf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
        ] {
            out.push(PathBuf::from(p));
        }
        out
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

fn semibold_font_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut out = Vec::new();
        let win_dir = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let fonts = win_dir.join("Fonts");
        out.push(fonts.join("seguisb.ttf"));
        out.push(fonts.join("segoeuib.ttf"));
        out.push(fonts.join("SegUIVar.ttf"));
        out.push(fonts.join("arialbd.ttf"));
        out
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            PathBuf::from("/System/Library/Fonts/SFNS.ttf"),
            PathBuf::from("/System/Library/Fonts/HelveticaNeue.ttc"),
            PathBuf::from("/System/Library/Fonts/Helvetica.ttc"),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Some(matched) = fc_match_font("sans-serif:weight=demibold") {
            out.push(matched);
        }
        for p in [
            "/usr/share/fonts/adwaita-sans-fonts/AdwaitaSans-SemiBold.ttf",
            "/usr/share/fonts/truetype/inter/Inter-SemiBold.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
            "/usr/share/fonts/truetype/cantarell/Cantarell-Bold.otf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        ] {
            out.push(PathBuf::from(p));
        }
        out
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn fc_match_font(pattern: &str) -> Option<PathBuf> {
    let output = std::process::Command::new("fc-match")
        .args(["-f", "%{file}", pattern])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path_str = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

struct PixelCanvas<'a> {
    buf: &'a mut [u32],
    phys_w: i32,
    phys_h: i32,
    scale: f32,
}

impl<'a> PixelCanvas<'a> {
    #[inline]
    fn px(&self, v: f32) -> i32 {
        (v * self.scale).round() as i32
    }

    #[inline]
    fn blend_pixel(&mut self, x: i32, y: i32, rgb: u32, alpha: u8) {
        if x < 0 || y < 0 || x >= self.phys_w || y >= self.phys_h || alpha == 0 {
            return;
        }
        let idx = (y * self.phys_w + x) as usize;
        if alpha == 255 {
            self.buf[idx] = rgb & 0x00FF_FFFF;
            return;
        }
        let a = alpha as u32;
        let inv = 255 - a;
        let bg = self.buf[idx];
        let r = (((rgb >> 16) & 0xFF) * a + ((bg >> 16) & 0xFF) * inv + 127) / 255;
        let g = (((rgb >> 8) & 0xFF) * a + ((bg >> 8) & 0xFF) * inv + 127) / 255;
        let b = ((rgb & 0xFF) * a + (bg & 0xFF) * inv + 127) / 255;
        self.buf[idx] = (r << 16) | (g << 8) | b;
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: u32) {
        let x0 = self.px(x).clamp(0, self.phys_w);
        let y0 = self.px(y).clamp(0, self.phys_h);
        let x1 = self.px(x + w).clamp(0, self.phys_w);
        let y1 = self.px(y + h).clamp(0, self.phys_h);
        let c = color & 0x00FF_FFFF;
        for py in y0..y1 {
            let row = (py * self.phys_w) as usize;
            self.buf[row + x0 as usize..row + x1 as usize].fill(c);
        }
    }

    fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, color: u32) {
        let pcx = cx * self.scale;
        let pcy = cy * self.scale;
        let pr = r * self.scale;
        let x0 = (pcx - pr - 1.0).floor() as i32;
        let y0 = (pcy - pr - 1.0).floor() as i32;
        let x1 = (pcx + pr + 1.0).ceil() as i32;
        let y1 = (pcy + pr + 1.0).ceil() as i32;
        for py in y0.max(0)..y1.min(self.phys_h) {
            let dy = py as f32 + 0.5 - pcy;
            for px in x0.max(0)..x1.min(self.phys_w) {
                let dx = px as f32 + 0.5 - pcx;
                let dist = (dx * dx + dy * dy).sqrt() - pr;
                if dist <= -0.5 {
                    self.blend_pixel(px, py, color, 255);
                } else if dist < 0.5 {
                    let cov = ((0.5 - dist).clamp(0.0, 1.0) * 255.0).round() as u8;
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    fn fill_rounded_rect(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: u32) {
        let x0 = (x * self.scale).floor() as i32;
        let y0 = (y * self.scale).floor() as i32;
        let x1 = ((x + w) * self.scale).ceil() as i32;
        let y1 = ((y + h) * self.scale).ceil() as i32;
        let lx0 = x * self.scale;
        let ly0 = y * self.scale;
        let lx1 = (x + w) * self.scale;
        let ly1 = (y + h) * self.scale;
        let r = (radius * self.scale).min(((lx1 - lx0).min(ly1 - ly0)) * 0.5);

        for py in y0.max(0)..y1.min(self.phys_h) {
            let fy = py as f32 + 0.5;
            for px in x0.max(0)..x1.min(self.phys_w) {
                let fx = px as f32 + 0.5;
                let sd = signed_dist_rounded(fx, fy, lx0, ly0, lx1, ly1, r);
                if sd <= -0.5 {
                    self.blend_pixel(px, py, color, 255);
                } else if sd < 0.5 {
                    let cov = ((0.5 - sd).clamp(0.0, 1.0) * 255.0).round() as u8;
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    fn stroke_rounded_rect(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: u32) {
        let t = self.scale.max(1.0);
        let x0 = (x * self.scale).floor() as i32;
        let y0 = (y * self.scale).floor() as i32;
        let x1 = ((x + w) * self.scale).ceil() as i32;
        let y1 = ((y + h) * self.scale).ceil() as i32;
        let lx0 = x * self.scale;
        let ly0 = y * self.scale;
        let lx1 = (x + w) * self.scale;
        let ly1 = (y + h) * self.scale;
        let r = (radius * self.scale).min(((lx1 - lx0).min(ly1 - ly0)) * 0.5);

        for py in y0.max(0)..y1.min(self.phys_h) {
            let fy = py as f32 + 0.5;
            for px in x0.max(0)..x1.min(self.phys_w) {
                let fx = px as f32 + 0.5;
                let sd = signed_dist_rounded(fx, fy, lx0, ly0, lx1, ly1, r);
                if sd <= 0.35 && sd >= -t - 0.35 {
                    let cov = if sd > -t && sd < 0.0 {
                        220
                    } else {
                        ((0.5 - (sd.abs()).min((sd + t).abs())).clamp(0.0, 1.0) * 200.0).round()
                            as u8
                    };
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_text(
        &mut self,
        fonts: &mut UiFontPack,
        bold: bool,
        text: &str,
        x: f32,
        y: f32,
        logical_px: f32,
        color: u32,
    ) {
        let px = logical_px * self.scale;
        let ascent = fonts.line_ascent(bold, px);
        let baseline_y = y * self.scale + ascent;
        let mut pen_x = x * self.scale;
        let mut prev: Option<char> = None;

        for ch in text.chars() {
            if let Some(p) = prev {
                pen_x += fonts.kern(bold, p, ch, px);
            }
            let Some((metrics, bitmap)) = fonts.rasterize_cached(bold, ch, px) else {
                break;
            };
            let gx = pen_x.round() as i32 + metrics.xmin;
            let gy = (baseline_y - metrics.ymin as f32 - metrics.height as f32).round() as i32;

            for row in 0..metrics.height {
                for col in 0..metrics.width {
                    let raw = bitmap[row * metrics.width + col];
                    if raw > 0 {
                        let cov = (((raw as f32 / 255.0).powf(0.85)) * 255.0).round() as u8;
                        self.blend_pixel(gx + col as i32, gy + row as i32, color, cov);
                    }
                }
            }

            pen_x += metrics.advance_width;
            prev = Some(ch);
        }
    }
}

#[inline]
fn signed_dist_rounded(fx: f32, fy: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> f32 {
    let cx = fx.clamp(x0 + r, x1 - r);
    let cy = fy.clamp(y0 + r, y1 - r);
    let in_corner = (fx < x0 + r || fx > x1 - r) && (fy < y0 + r || fy > y1 - r);
    if in_corner {
        ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt() - r
    } else {
        let d_h = (x0 - fx).max(fx - x1);
        let d_v = (y0 - fy).max(fy - y1);
        d_h.max(d_v)
    }
}
