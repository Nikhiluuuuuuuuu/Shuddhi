use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::rc::Rc;

use fontdue::{Font, FontSettings, Metrics};
use softbuffer::{Context, Surface};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{ElementState, WindowEvent};
use tao::event_loop::EventLoopWindowTarget;
use tao::keyboard::KeyCode;
use tao::window::{Window, WindowBuilder, WindowId};

use crate::core::error::{Result, ShuddhiError};

use super::tray_app::{TrayLoopEvent, TraySharedState};

pub const STATS_POPUP_WIDTH: u32 = 244;
pub const STATS_POPUP_HEIGHT: u32 = 136;

// Pure black OLED palette
const BG_PURE_BLACK: u32 = 0x000000;
const BG_TILE: u32 = 0x0A0A0A;
const BORDER_OUTER: u32 = 0x222222;
const BORDER_TILE: u32 = 0x1D1D1D;
const DIVIDER_COLOR: u32 = 0x171717;

const TEXT_WHITE: u32 = 0xFAFAFA;
const TEXT_STATUS: u32 = 0xA3A3A3;
const TEXT_LABEL: u32 = 0x737373;

const DOT_ACTIVE: u32 = 0x22C55E;
const DOT_VERIFYING: u32 = 0xE5E5E5;
const DOT_AUTO_PAUSED: u32 = 0xF59E0B;
const DOT_PAUSED: u32 = 0x525252;

/// Immutable stats snapshot rendered by the popup box.
#[derive(Debug, Clone)]
pub struct StatsSnapshot {
    pub manual_paused: bool,
    pub probing: bool,
    pub paused_app: Option<String>,
    pub cleaned_count: usize,
    pub trackers_blocked: usize,
    pub hops_bypassed: usize,
    pub bytes_stripped: usize,
}

impl StatsSnapshot {
    pub fn from_shared(shared: &TraySharedState) -> Self {
        use std::sync::atomic::Ordering;
        Self {
            manual_paused: shared.paused.load(Ordering::Relaxed),
            probing: shared.probing.load(Ordering::Relaxed),
            paused_app: shared.paused_app(),
            cleaned_count: shared.cleaned_count.load(Ordering::Relaxed),
            trackers_blocked: shared.trackers_blocked.load(Ordering::Relaxed),
            hops_bypassed: shared.hops_bypassed.load(Ordering::Relaxed),
            bytes_stripped: shared.bytes_stripped.load(Ordering::Relaxed),
        }
    }
}

/// Font cache holding native OS sans-serif UI fonts (Segoe UI / SF Pro / system sans) + rasterized glyphs.
pub struct UiFontPack {
    regular: Option<Font>,
    semibold: Option<Font>,
    glyph_cache: HashMap<(bool, char, u32), (Metrics, Vec<u8>)>,
}

impl UiFontPack {
    /// Loads native system UI fonts (Windows Segoe UI, macOS SF/HelveticaNeue, Linux fontconfig).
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
            glyph_cache: HashMap::with_capacity(96),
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

    fn measure_text(&self, bold: bool, text: &str, px: f32) -> f32 {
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

/// Compact pure-black native stats popup window toggled from the tray icon.
pub struct StatsPopup {
    window: Rc<Window>,
    surface: Surface<Rc<Window>, Rc<Window>>,
    fonts: UiFontPack,
    visible: bool,
    pixels: Vec<u32>,
    // Drop the hidden owner last so Windows never destroys the owned popup prematurely.
    #[cfg(target_os = "windows")]
    _owner: Option<win32_popup::HiddenOwnerWindow>,
}

impl StatsPopup {
    /// Creates a hidden compact stats window ready for instant tray toggle.
    pub fn create(target: &EventLoopWindowTarget<TrayLoopEvent>) -> Result<Self> {
        #[cfg(target_os = "windows")]
        let owner = win32_popup::HiddenOwnerWindow::create();

        let builder = WindowBuilder::new()
            .with_title("Shuddhi")
            .with_inner_size(LogicalSize::new(
                STATS_POPUP_WIDTH as f64,
                STATS_POPUP_HEIGHT as f64,
            ))
            .with_resizable(false)
            .with_decorations(false)
            .with_always_on_top(true)
            .with_visible(false);

        #[cfg(target_os = "windows")]
        let builder = {
            use tao::platform::windows::WindowBuilderExtWindows;
            let mut b = builder
                .with_skip_taskbar(true)
                .with_undecorated_shadow(false);
            if let Some(ref own) = owner {
                b = b.with_owner_window(own.hwnd());
            }
            b
        };

        #[cfg(any(
            target_os = "linux",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        let builder = {
            use tao::platform::unix::WindowBuilderExtUnix;
            builder.with_skip_taskbar(true)
        };

        let window = builder.build(target).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to create stats popup: {err}"))
        })?;
        #[cfg(target_os = "windows")]
        win32_popup::enforce_tool_window(&window);

        let window = Rc::new(window);
        let context = Context::new(Rc::clone(&window)).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to init softbuffer context: {err}"))
        })?;
        let surface = Surface::new(&context, Rc::clone(&window)).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to create stats surface: {err}"))
        })?;

        Ok(Self {
            window,
            surface,
            fonts: UiFontPack::load_system_default(),
            visible: false,
            pixels: Vec::new(),
            #[cfg(target_os = "windows")]
            _owner: owner,
        })
    }

    pub fn id(&self) -> WindowId {
        self.window.id()
    }

    pub fn toggle(&mut self, anchor_phys: Option<PhysicalPosition<f64>>) {
        if self.visible {
            self.hide();
        } else {
            self.show_anchored(anchor_phys);
        }
    }

    pub fn show_anchored(&mut self, anchor_phys: Option<PhysicalPosition<f64>>) {
        position_popup_near_anchor(&self.window, anchor_phys);
        #[cfg(target_os = "windows")]
        win32_popup::enforce_tool_window(&self.window);
        self.window.set_visible(true);
        #[cfg(target_os = "windows")]
        {
            use tao::platform::windows::WindowExtWindows;
            win32_popup::enforce_tool_window(&self.window);
            let _ = self.window.set_skip_taskbar(true);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            use tao::platform::unix::WindowExtUnix;
            let _ = self.window.set_skip_taskbar(true);
        }
        self.window.set_focus();
        self.visible = true;
        self.window.request_redraw();
    }

    pub fn hide(&mut self) {
        self.window.set_visible(false);
        self.visible = false;
    }

    pub fn request_redraw(&self) {
        if self.visible {
            self.window.request_redraw();
        }
    }

    pub fn handle_window_event(&mut self, event: &WindowEvent<'_>) {
        match event {
            WindowEvent::CloseRequested | WindowEvent::Focused(false) => self.hide(),
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed
                    && event.physical_key == KeyCode::Escape =>
            {
                self.hide();
            }
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } if self.visible => {
                self.window.request_redraw();
            }
            _ => {}
        }
    }

    /// Renders the compact pure-black stats popup cleanly into `softbuffer`.
    pub fn render(&mut self, shared: &TraySharedState) -> Result<()> {
        if !self.visible {
            return Ok(());
        }

        let size = self.window.inner_size();
        if size.width == 0 || size.height == 0 {
            return Ok(());
        }
        let scale = (size.width as f32 / STATS_POPUP_WIDTH as f32).clamp(1.0, 4.0);
        let width_nz = NonZeroU32::new(size.width).expect("non-zero width");
        let height_nz = NonZeroU32::new(size.height).expect("non-zero height");

        self.surface.resize(width_nz, height_nz).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("softbuffer resize failed: {err}"))
        })?;

        let snap = StatsSnapshot::from_shared(shared);
        render_stats_frame(
            &mut self.pixels,
            size.width,
            size.height,
            scale,
            &snap,
            &mut self.fonts,
        );

        let mut buffer = self.surface.buffer_mut().map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("softbuffer buffer_mut failed: {err}"))
        })?;
        let copy_len = buffer.len().min(self.pixels.len());
        buffer[..copy_len].copy_from_slice(&self.pixels[..copy_len]);
        buffer.present().map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("softbuffer present failed: {err}"))
        })?;

        Ok(())
    }
}

/// Rasterizes the compact pure-black stats box into `pixels`.
///
/// Time Complexity:  O(W * H) over canvas pixels (sub-millisecond at 244x136 logical px)
/// Space Complexity: O(W * H) reused frame buffer
pub fn render_stats_frame(
    pixels: &mut Vec<u32>,
    phys_w: u32,
    phys_h: u32,
    scale: f32,
    snap: &StatsSnapshot,
    fonts: &mut UiFontPack,
) {
    let total = (phys_w as usize).saturating_mul(phys_h as usize);
    pixels.resize(total, BG_PURE_BLACK);
    pixels.fill(BG_PURE_BLACK);

    let mut canvas = PixelCanvas {
        buf: pixels,
        phys_w: phys_w as i32,
        phys_h: phys_h as i32,
        scale,
    };

    let w = STATS_POPUP_WIDTH as f32;
    let h = STATS_POPUP_HEIGHT as f32;
    let pad = 12.0;

    // 1px outer hairline border
    canvas.stroke_rounded_rect(0.0, 0.0, w, h, 0.0, BORDER_OUTER);

    // Status dot + title + right-aligned status
    let (status_label, dot_color) = if snap.manual_paused {
        ("Paused", DOT_PAUSED)
    } else if snap.paused_app.is_some() {
        ("Auto-Paused", DOT_AUTO_PAUSED)
    } else if snap.probing {
        ("Verifying", DOT_VERIFYING)
    } else {
        ("Active", DOT_ACTIVE)
    };

    canvas.fill_circle(pad + 4.0, 19.5, 3.2, dot_color);
    canvas.draw_text(fonts, true, "Shuddhi", pad + 12.0, 11.5, 13.0, TEXT_WHITE);

    let status_px = 11.0 * scale;
    let status_w = fonts.measure_text(false, status_label, status_px) / scale;
    canvas.draw_text(
        fonts,
        false,
        status_label,
        (w - pad - status_w).max(pad + 80.0),
        13.0,
        11.0,
        TEXT_STATUS,
    );

    // Hairline horizontal rule
    canvas.fill_rect(pad, 35.0, w - pad * 2.0, 1.0, DIVIDER_COLOR);

    // Compact 2x2 Pure-Black Stats Grid
    let gap = 7.0;
    let tile_w = (w - pad * 2.0 - gap) * 0.5;
    let tile_h = 39.0;
    let row1_y = 43.0;
    let row2_y = row1_y + tile_h + gap;

    let tiles = [
        (pad, row1_y, "Cleaned", snap.cleaned_count.to_string()),
        (
            pad + tile_w + gap,
            row1_y,
            "Trackers",
            snap.trackers_blocked.to_string(),
        ),
        (pad, row2_y, "Hops", snap.hops_bypassed.to_string()),
        (
            pad + tile_w + gap,
            row2_y,
            "Saved",
            format_compact_bytes(snap.bytes_stripped),
        ),
    ];

    for (tx, ty, label, value) in &tiles {
        canvas.fill_rounded_rect(*tx, *ty, tile_w, tile_h, 5.0, BG_TILE);
        canvas.stroke_rounded_rect(*tx, *ty, tile_w, tile_h, 5.0, BORDER_TILE);
        canvas.draw_text(fonts, false, label, *tx + 9.0, *ty + 5.5, 10.0, TEXT_LABEL);
        canvas.draw_text(fonts, true, value, *tx + 9.0, *ty + 18.0, 14.5, TEXT_WHITE);
    }
}

fn format_compact_bytes(bytes: usize) -> String {
    if bytes < 1_024 {
        format!("{bytes} B")
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1_024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    }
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
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local_fonts = PathBuf::from(local).join(r"Microsoft\Windows\Fonts");
            out.push(local_fonts.join("Inter-Regular.ttf"));
        }
        let win_dir = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let fonts = win_dir.join("Fonts");
        out.push(fonts.join("segoeui.ttf"));
        out.push(fonts.join("arial.ttf"));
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
        if let Some(matched) = fc_match_font("sans-serif") {
            out.push(matched);
        }
        for p in [
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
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
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let local_fonts = PathBuf::from(local).join(r"Microsoft\Windows\Fonts");
            out.push(local_fonts.join("Inter-SemiBold.ttf"));
            out.push(local_fonts.join("Inter-Bold.ttf"));
        }
        let win_dir = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let fonts = win_dir.join("Fonts");
        out.push(fonts.join("seguisb.ttf"));
        out.push(fonts.join("segoeuib.ttf"));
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
            "/usr/share/fonts/truetype/inter/Inter-SemiBold.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-M.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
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

fn position_popup_near_anchor(window: &Window, anchor_phys: Option<PhysicalPosition<f64>>) {
    let monitor = window
        .current_monitor()
        .or_else(|| window.available_monitors().next());
    let Some(mon) = monitor else {
        return;
    };
    let mon_pos = mon.position();
    let mon_size = mon.size();
    let scale = mon.scale_factor().max(1.0);
    let win_w = (STATS_POPUP_WIDTH as f64 * scale).round() as i32;
    let win_h = (STATS_POPUP_HEIGHT as f64 * scale).round() as i32;
    let margin = (10.0 * scale).round() as i32;

    let (raw_x, raw_y) = if let Some(anchor) = anchor_phys {
        let ax = anchor.x.round() as i32;
        let ay = anchor.y.round() as i32;
        let prefer_x = ax - win_w / 2;
        let prefer_y = if ay > mon_pos.y + mon_size.height as i32 / 2 {
            ay - win_h - (24.0 * scale).round() as i32
        } else {
            ay + (20.0 * scale).round() as i32
        };
        (prefer_x, prefer_y)
    } else if cfg!(target_os = "windows") {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + mon_size.height as i32 - win_h - (52.0 * scale).round() as i32,
        )
    } else {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + (34.0 * scale).round() as i32,
        )
    };

    let min_x = mon_pos.x + margin;
    let max_x = (mon_pos.x + mon_size.width as i32 - win_w - margin).max(min_x);
    let min_y = mon_pos.y + margin;
    let max_y = (mon_pos.y + mon_size.height as i32 - win_h - margin).max(min_y);

    window.set_outer_position(PhysicalPosition::new(
        raw_x.clamp(min_x, max_x),
        raw_y.clamp(min_y, max_y),
    ));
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

#[cfg(any(target_os = "windows", test))]
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

#[cfg(any(target_os = "windows", test))]
const WS_EX_APPWINDOW: u32 = 0x0004_0000;

/// Clears `WS_EX_APPWINDOW` and enables `WS_EX_TOOLWINDOW` so Windows treats the
/// popup purely as a tray flyout rather than a taskbar tab or Alt+Tab window.
///
/// Time Complexity:  O(1) bitwise operation
/// Space Complexity: O(1)
#[cfg(any(target_os = "windows", test))]
#[inline]
const fn normalize_tool_window_ex_style(ex_style: u32) -> u32 {
    (ex_style & !WS_EX_APPWINDOW) | WS_EX_TOOLWINDOW
}

#[cfg(target_os = "windows")]
mod win32_popup {
    use core::ffi::c_void;

    use tao::platform::windows::WindowExtWindows;
    use tao::window::Window;

    use super::{WS_EX_TOOLWINDOW, normalize_tool_window_ex_style};

    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const WS_POPUP: u32 = 0x8000_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    // Null-terminated UTF-16 "STATIC" built-in Win32 class name.
    const STATIC_CLASS: [u16; 7] = [
        b'S' as u16,
        b'T' as u16,
        b'A' as u16,
        b'T' as u16,
        b'I' as u16,
        b'C' as u16,
        0,
    ];
    const EMPTY_TITLE: [u16; 1] = [0];

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            hwnd_parent: isize,
            h_menu: isize,
            h_instance: isize,
            lp_param: *const c_void,
        ) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn GetWindowLongW(hwnd: isize, index: i32) -> i32;
        fn SetWindowLongW(hwnd: isize, index: i32, new_long: i32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }

    pub(super) struct HiddenOwnerWindow {
        hwnd: isize,
    }

    impl HiddenOwnerWindow {
        pub(super) fn create() -> Option<Self> {
            // SAFETY: Creates an invisible unshown STATIC popup tool window owned by no parent,
            // used strictly as a taskbarless Win32 owner for the tray flyout.
            let hwnd = unsafe {
                CreateWindowExW(
                    WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    STATIC_CLASS.as_ptr(),
                    EMPTY_TITLE.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    core::ptr::null(),
                )
            };
            (hwnd != 0).then_some(Self { hwnd })
        }

        pub(super) const fn hwnd(&self) -> isize {
            self.hwnd
        }
    }

    impl Drop for HiddenOwnerWindow {
        fn drop(&mut self) {
            if self.hwnd != 0 {
                // SAFETY: `self.hwnd` was created by `CreateWindowExW` and is dropped after the popup.
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
        }
    }

    pub(super) fn enforce_tool_window(window: &Window) {
        let hwnd = window.hwnd();
        if hwnd == 0 {
            return;
        }
        // SAFETY: `hwnd` is a live top-level HWND managed by `tao` on the UI thread.
        unsafe {
            let current = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
            let updated = normalize_tool_window_ex_style(current);
            if updated != current {
                let _ = SetWindowLongW(hwnd, GWL_EXSTYLE, updated as i32);
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_black_stats_popup_renders_pure_black_theme_with_zero_history_bloat() {
        let mut fonts = UiFontPack::load_system_default();
        let snap = StatsSnapshot {
            manual_paused: false,
            probing: false,
            paused_app: None,
            cleaned_count: 14,
            trackers_blocked: 38,
            hops_bypassed: 5,
            bytes_stripped: 2_150,
        };
        let mut pixels = Vec::new();
        render_stats_frame(
            &mut pixels,
            STATS_POPUP_WIDTH,
            STATS_POPUP_HEIGHT,
            1.0,
            &snap,
            &mut fonts,
        );

        assert_eq!(
            pixels.len(),
            (STATS_POPUP_WIDTH * STATS_POPUP_HEIGHT) as usize
        );
        // Interior canvas background away from tiles/borders must be pure #000000 black
        assert_eq!(
            pixels[(8 * STATS_POPUP_WIDTH + 200) as usize],
            BG_PURE_BLACK
        );
        // Top-left tile interior is pure dark neutral #0A0A0A
        assert_eq!(pixels[(50 * STATS_POPUP_WIDTH + 100) as usize], BG_TILE);
    }

    #[test]
    fn tool_window_style_strips_appwindow_and_adds_toolwindow() {
        let initial = WS_EX_APPWINDOW | 0x0000_0008; // WS_EX_APPWINDOW | WS_EX_TOPMOST
        let updated = normalize_tool_window_ex_style(initial);
        assert_eq!(updated & WS_EX_APPWINDOW, 0);
        assert_ne!(updated & WS_EX_TOOLWINDOW, 0);
        assert_ne!(updated & 0x0000_0008, 0);
    }
}
