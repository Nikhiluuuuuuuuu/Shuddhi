use std::num::NonZeroU32;
use std::rc::Rc;

use crossbeam_channel::Sender;
use softbuffer::{Context, Surface};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{ElementState, MouseButton, WindowEvent};
use tao::event_loop::EventLoopWindowTarget;
use tao::keyboard::KeyCode;
use tao::window::{Window, WindowBuilder, WindowId};

use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::middle_truncate;

use super::icons::active_logo_rgba;
use super::tray_app::{
    CleanedLinkEntry, DEMO_DIRTY_URL, PopoverChipKind, TrayCommand, TrayLoopEvent, TraySharedState,
};

pub const POPOVER_LOGICAL_WIDTH: u32 = 460;
pub const POPOVER_LOGICAL_HEIGHT: u32 = 576;

const BG_CANVAS: u32 = 0x0F172A;
const BG_HEADER: u32 = 0x131D33;
const BG_CARD: u32 = 0x182338;
const BG_CARD_ALT: u32 = 0x1E293B;
const BG_BANNER_WARN: u32 = 0x332411;
const BG_BANNER_OK: u32 = 0x0E2F26;
const BG_BTN: u32 = 0x23324C;
const BG_BTN_HOVER: u32 = 0x2F4468;
const BG_BTN_PRIMARY: u32 = 0x0E7490;
const BG_BTN_PRIMARY_HOVER: u32 = 0x0891B2;

const BORDER_SUBTLE: u32 = 0x2C3B55;
const BORDER_ACCENT: u32 = 0x22D3EE;
const BORDER_WARN: u32 = 0xF59E0B;
const BORDER_OK: u32 = 0x10B981;

const TEXT_PRIMARY: u32 = 0xF8FAFC;
const TEXT_SECONDARY: u32 = 0x94A3B8;
const TEXT_MUTED: u32 = 0x64748B;
const TEXT_ACCENT: u32 = 0x22D3EE;
const TEXT_GREEN: u32 = 0x34D399;
const TEXT_RED: u32 = 0xFCA5A5;
const TEXT_AMBER: u32 = 0xFCD34D;

const CHIP_RED_BG: u32 = 0x3B1820;
const CHIP_RED_BORDER: u32 = 0xEF4444;
const CHIP_AMBER_BG: u32 = 0x3A2711;
const CHIP_AMBER_BORDER: u32 = 0xF59E0B;
const CHIP_GREEN_BG: u32 = 0x103328;
const CHIP_GREEN_BORDER: u32 = 0x10B981;

/// Logical bounding rectangle inside the X-Ray popover canvas.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LogicalRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LogicalRect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

/// Interactive action bound to clickable chips and buttons in the X-Ray popover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopoverAction {
    Close,
    TogglePause,
    ToggleOnboarding,
    CopyDemoUrl,
    DismissOnboarding,
    UndoLast,
    UndoAndKeepParam {
        entry_id: u64,
        host: String,
        key: String,
        original_url: String,
    },
}

#[derive(Debug, Clone)]
pub struct HitTarget {
    pub rect: LogicalRect,
    pub action: PopoverAction,
}

/// Native borderless HUD window displaying live X-Ray cleaning diffs, scorecard, and 30s onboarding.
pub struct PopoverWindow {
    window: Rc<Window>,
    surface: Surface<Rc<Window>, Rc<Window>>,
    visible: bool,
    cursor_logical: Option<(f32, f32)>,
    hits: Vec<HitTarget>,
    pixels: Vec<u32>,
}

impl PopoverWindow {
    /// Constructs a lazily displayed softbuffer surface over a borderless `tao` window.
    ///
    /// Time Complexity:  O(1) window & context allocation
    /// Space Complexity: O(W * H) backing pixel vector
    pub fn create(
        target: &EventLoopWindowTarget<TrayLoopEvent>,
        initially_visible: bool,
    ) -> Result<Self> {
        let window = WindowBuilder::new()
            .with_title("Shuddhi X-Ray")
            .with_inner_size(LogicalSize::new(
                POPOVER_LOGICAL_WIDTH as f64,
                POPOVER_LOGICAL_HEIGHT as f64,
            ))
            .with_resizable(false)
            .with_decorations(false)
            .with_always_on_top(true)
            .with_visible(false)
            .build(target)
            .map_err(|err| {
                ShuddhiError::PlatformUnsupported(format!("failed to create popover window: {err}"))
            })?;

        let window = Rc::new(window);
        let context = Context::new(Rc::clone(&window)).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to init softbuffer context: {err}"))
        })?;
        let surface = Surface::new(&context, Rc::clone(&window)).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to create popover surface: {err}"))
        })?;

        let mut popover = Self {
            window,
            surface,
            visible: false,
            cursor_logical: None,
            hits: Vec::with_capacity(32),
            pixels: Vec::new(),
        };

        if initially_visible {
            popover.show_anchored(None);
        }

        Ok(popover)
    }

    pub fn id(&self) -> WindowId {
        self.window.id()
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }

    /// Shows and positions the popover cleanly near `anchor_phys` or the primary corner work area.
    pub fn show_anchored(&mut self, anchor_phys: Option<PhysicalPosition<f64>>) {
        position_window_near_anchor(&self.window, anchor_phys);
        self.window.set_visible(true);
        self.window.set_focus();
        self.visible = true;
        self.window.request_redraw();
    }

    pub fn hide(&mut self) {
        self.window.set_visible(false);
        self.visible = false;
        self.cursor_logical = None;
    }

    pub fn toggle(&mut self, anchor_phys: Option<PhysicalPosition<f64>>) {
        if self.visible {
            self.hide();
        } else {
            self.show_anchored(anchor_phys);
        }
    }

    pub fn request_redraw(&self) {
        if self.visible {
            self.window.request_redraw();
        }
    }

    /// Dispatches `tao::event::WindowEvent` for the popover surface.
    pub fn handle_window_event(
        &mut self,
        event: &WindowEvent<'_>,
        shared: &TraySharedState,
        cmd_tx: &Sender<TrayCommand>,
    ) {
        match event {
            WindowEvent::CloseRequested => self.hide(),
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed
                    && event.physical_key == KeyCode::Escape =>
            {
                self.hide();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let scale = self.window.scale_factor().max(1.0) as f32;
                self.cursor_logical = Some((position.x as f32 / scale, position.y as f32 / scale));
                if self.visible {
                    self.window.request_redraw();
                }
            }
            WindowEvent::CursorLeft { .. } => {
                self.cursor_logical = None;
                if self.visible {
                    self.window.request_redraw();
                }
            }
            WindowEvent::MouseInput {
                state: ElementState::Released,
                button: MouseButton::Left,
                ..
            } => {
                if let Some((lx, ly)) = self.cursor_logical
                    && let Some(hit) = self
                        .hits
                        .iter()
                        .rev()
                        .find(|region| region.rect.contains(lx, ly))
                {
                    let action = hit.action.clone();
                    self.execute_action(action, shared, cmd_tx);
                }
            }
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } if self.visible => {
                self.window.request_redraw();
            }
            _ => {}
        }
    }

    fn execute_action(
        &mut self,
        action: PopoverAction,
        shared: &TraySharedState,
        cmd_tx: &Sender<TrayCommand>,
    ) {
        match action {
            PopoverAction::Close => self.hide(),
            PopoverAction::TogglePause => {
                let _ = cmd_tx.send(TrayCommand::TogglePause);
            }
            PopoverAction::ToggleOnboarding => {
                let current = shared.onboarding_active();
                shared.set_onboarding_active(!current);
                if !current {
                    shared.set_onboarding_demo_cleaned(false);
                }
                self.window.request_redraw();
            }
            PopoverAction::CopyDemoUrl => {
                let _ = cmd_tx.send(TrayCommand::CopyDemoUrl);
            }
            PopoverAction::DismissOnboarding => {
                let _ = cmd_tx.send(TrayCommand::DismissOnboarding);
                shared.set_onboarding_active(false);
                shared.set_onboarding_demo_cleaned(false);
                self.window.request_redraw();
            }
            PopoverAction::UndoLast => {
                let _ = cmd_tx.send(TrayCommand::UndoLast);
            }
            PopoverAction::UndoAndKeepParam {
                entry_id,
                host,
                key,
                original_url,
            } => {
                let _ = cmd_tx.send(TrayCommand::UndoAndKeepParam {
                    entry_id,
                    host,
                    key,
                    original_url,
                });
            }
        }
    }

    /// Renders a crisp DPI-aware software frame directly into `softbuffer`.
    ///
    /// Time Complexity:  O(W * H) rasterization + single SHM/GDI/CoreGraphics present
    /// Space Complexity: O(W * H) reused frame buffer
    pub fn render(&mut self, shared: &TraySharedState) -> Result<()> {
        if !self.visible {
            return Ok(());
        }

        let size = self.window.inner_size();
        if size.width == 0 || size.height == 0 {
            return Ok(());
        }
        let scale = (size.width as f32 / POPOVER_LOGICAL_WIDTH as f32).clamp(1.0, 4.0);
        let width_nz = NonZeroU32::new(size.width).expect("non-zero width");
        let height_nz = NonZeroU32::new(size.height).expect("non-zero height");

        self.surface.resize(width_nz, height_nz).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("softbuffer resize failed: {err}"))
        })?;

        let snapshot = PopoverSnapshot::from_shared(shared);
        self.hits = render_popover_frame(
            &mut self.pixels,
            size.width,
            size.height,
            scale,
            &snapshot,
            self.cursor_logical,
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

/// Immutable view of `TraySharedState` rendered by a frame (also directly unit-testable).
#[derive(Debug, Clone)]
pub struct PopoverSnapshot {
    pub manual_paused: bool,
    pub probing: bool,
    pub paused_app: Option<String>,
    pub cleaned_count: usize,
    pub trackers_blocked: usize,
    pub hops_bypassed: usize,
    pub bytes_stripped: usize,
    pub can_undo: bool,
    pub onboarding_active: bool,
    pub onboarding_demo_cleaned: bool,
    pub recent: Vec<CleanedLinkEntry>,
}

impl PopoverSnapshot {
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
            can_undo: shared.can_undo.load(Ordering::Relaxed),
            onboarding_active: shared.onboarding_active(),
            onboarding_demo_cleaned: shared.onboarding_demo_cleaned(),
            recent: shared.recent_entries(),
        }
    }
}

/// Rasterizes the full Shuddhi X-Ray & Onboarding popover into `pixels` and returns click regions.
///
/// Time Complexity:  O(W * H) over canvas pixels
/// Space Complexity: O(W * H) buffer reuse + O(C) hit targets for visible chips/buttons
pub fn render_popover_frame(
    pixels: &mut Vec<u32>,
    phys_w: u32,
    phys_h: u32,
    scale: f32,
    snap: &PopoverSnapshot,
    cursor_logical: Option<(f32, f32)>,
) -> Vec<HitTarget> {
    let total = (phys_w as usize).saturating_mul(phys_h as usize);
    pixels.resize(total, BG_CANVAS);
    pixels.fill(BG_CANVAS);

    let mut canvas = PixelCanvas {
        buf: pixels,
        phys_w: phys_w as i32,
        phys_h: phys_h as i32,
        scale,
    };
    let mut hits = Vec::with_capacity(28);

    let w = POPOVER_LOGICAL_WIDTH as f32;
    let h = POPOVER_LOGICAL_HEIGHT as f32;
    let pad = 14.0;

    // Outer frame border
    canvas.stroke_rounded_rect(0.0, 0.0, w, h, 0.0, BORDER_SUBTLE);

    // Header band (52 px)
    canvas.fill_rect(1.0, 1.0, w - 2.0, 50.0, BG_HEADER);
    canvas.fill_rect(1.0, 51.0, w - 2.0, 1.0, BORDER_SUBTLE);

    // Blit embedded logo icon (26x26) in header
    let (icon_rgba, icon_dim) = active_logo_rgba();
    canvas.blit_rgba(icon_rgba, icon_dim, icon_dim, 14.0, 13.0, 26.0, 26.0);

    canvas.draw_text("Shuddhi X-Ray", 48.0, 13.0, 2.0, TEXT_PRIMARY);

    let (status_txt, status_bg, status_fg) = if snap.manual_paused {
        ("PAUSED", CHIP_AMBER_BG, TEXT_AMBER)
    } else if snap.paused_app.is_some() {
        ("AUTO-PAUSED", CHIP_AMBER_BG, TEXT_AMBER)
    } else if snap.probing {
        ("VERIFYING", BG_BTN_PRIMARY, TEXT_ACCENT)
    } else {
        ("ACTIVE", CHIP_GREEN_BG, TEXT_GREEN)
    };
    canvas.fill_rounded_rect(48.0, 32.0, 82.0, 14.0, 4.0, status_bg);
    canvas.draw_text(status_txt, 53.0, 35.5, 1.0, status_fg);
    canvas.draw_text("v0.3.0", 136.0, 35.5, 1.0, TEXT_MUTED);

    // Header action buttons: [Pause/Resume], [Demo], [X]
    let pause_rect = LogicalRect::new(w - 154.0, 14.0, 68.0, 24.0);
    let pause_hover = cursor_logical.is_some_and(|(x, y)| pause_rect.contains(x, y));
    canvas.fill_rounded_rect(
        pause_rect.x,
        pause_rect.y,
        pause_rect.w,
        pause_rect.h,
        6.0,
        if pause_hover { BG_BTN_HOVER } else { BG_BTN },
    );
    canvas.draw_text(
        if snap.manual_paused {
            "Resume"
        } else {
            "Pause"
        },
        pause_rect.x + 12.0,
        pause_rect.y + 8.5,
        1.0,
        TEXT_PRIMARY,
    );
    hits.push(HitTarget {
        rect: pause_rect,
        action: PopoverAction::TogglePause,
    });

    let demo_rect = LogicalRect::new(w - 80.0, 14.0, 42.0, 24.0);
    let demo_hover = cursor_logical.is_some_and(|(x, y)| demo_rect.contains(x, y));
    canvas.fill_rounded_rect(
        demo_rect.x,
        demo_rect.y,
        demo_rect.w,
        demo_rect.h,
        6.0,
        if demo_hover { BG_BTN_HOVER } else { BG_BTN },
    );
    canvas.draw_text(
        "Demo",
        demo_rect.x + 8.0,
        demo_rect.y + 8.5,
        1.0,
        TEXT_ACCENT,
    );
    hits.push(HitTarget {
        rect: demo_rect,
        action: PopoverAction::ToggleOnboarding,
    });

    let close_rect = LogicalRect::new(w - 32.0, 14.0, 22.0, 24.0);
    let close_hover = cursor_logical.is_some_and(|(x, y)| close_rect.contains(x, y));
    canvas.fill_rounded_rect(
        close_rect.x,
        close_rect.y,
        close_rect.w,
        close_rect.h,
        6.0,
        if close_hover { CHIP_RED_BG } else { BG_BTN },
    );
    canvas.draw_text(
        "×",
        close_rect.x + 8.0,
        close_rect.y + 8.0,
        1.0,
        TEXT_PRIMARY,
    );
    hits.push(HitTarget {
        rect: close_rect,
        action: PopoverAction::Close,
    });

    let mut y = 62.0;

    // App-aware auto-pause banner when focused in IDE/terminal/password manager
    if let Some(ref app) = snap.paused_app {
        let banner_h = 28.0;
        canvas.fill_rounded_rect(pad, y, w - pad * 2.0, banner_h, 6.0, BG_BANNER_WARN);
        canvas.stroke_rounded_rect(pad, y, w - pad * 2.0, banner_h, 6.0, BORDER_WARN);
        let msg = middle_truncate(&format!("Paused while {app} is active"), 52);
        canvas.draw_text(&msg, pad + 10.0, y + 10.0, 1.0, TEXT_AMBER);
        y += banner_h + 8.0;
    }

    // Local-only Privacy Scorecard strip
    let score_h = 38.0;
    canvas.fill_rounded_rect(pad, y, w - pad * 2.0, score_h, 7.0, BG_CARD);
    canvas.stroke_rounded_rect(pad, y, w - pad * 2.0, score_h, 7.0, BORDER_SUBTLE);
    let cols = [
        ("Links", snap.cleaned_count.to_string(), TEXT_PRIMARY),
        ("Trackers", snap.trackers_blocked.to_string(), TEXT_RED),
        ("Hops", snap.hops_bypassed.to_string(), TEXT_ACCENT),
        (
            "Saved",
            format_compact_bytes(snap.bytes_stripped),
            TEXT_GREEN,
        ),
    ];
    let col_w = (w - pad * 2.0) / 4.0;
    for (idx, (label, val, color)) in cols.iter().enumerate() {
        let cx = pad + idx as f32 * col_w + 10.0;
        canvas.draw_text(label, cx, y + 6.0, 1.0, TEXT_MUTED);
        canvas.draw_text(val, cx, y + 20.0, 1.2, *color);
    }
    y += score_h + 10.0;

    // 30-Second Interactive Onboarding Card (first launch or toggled via "Demo")
    if snap.onboarding_active {
        let card_h = 98.0;
        let (bg, border) = if snap.onboarding_demo_cleaned {
            (BG_BANNER_OK, BORDER_OK)
        } else {
            (BG_CARD_ALT, BORDER_ACCENT)
        };
        canvas.fill_rounded_rect(pad, y, w - pad * 2.0, card_h, 8.0, bg);
        canvas.stroke_rounded_rect(pad, y, w - pad * 2.0, card_h, 8.0, border);

        if snap.onboarding_demo_cleaned {
            canvas.draw_text(
                "✓ Live Purification Verified!",
                pad + 10.0,
                y + 10.0,
                1.2,
                TEXT_GREEN,
            );
            canvas.draw_text(
                "Stripped -si, -utm_source, -fbclid • Preserved t=42",
                pad + 10.0,
                y + 30.0,
                1.0,
                TEXT_PRIMARY,
            );
            canvas.draw_text(
                "Try any link in your browser, Slack, or Discord.",
                pad + 10.0,
                y + 46.0,
                1.0,
                TEXT_SECONDARY,
            );
            let done_rect = LogicalRect::new(pad + 10.0, y + 64.0, 118.0, 24.0);
            let hover = cursor_logical.is_some_and(|(cx, cy)| done_rect.contains(cx, cy));
            canvas.fill_rounded_rect(
                done_rect.x,
                done_rect.y,
                done_rect.w,
                done_rect.h,
                5.0,
                if hover {
                    BG_BTN_PRIMARY_HOVER
                } else {
                    BG_BTN_PRIMARY
                },
            );
            canvas.draw_text(
                "Finish Tour",
                done_rect.x + 18.0,
                done_rect.y + 8.0,
                1.0,
                TEXT_PRIMARY,
            );
            hits.push(HitTarget {
                rect: done_rect,
                action: PopoverAction::DismissOnboarding,
            });
        } else {
            canvas.draw_text(
                "30-Second Quick Check",
                pad + 10.0,
                y + 10.0,
                1.2,
                TEXT_ACCENT,
            );
            canvas.draw_text(
                "Click below to copy a dirty sample link via clipboard:",
                pad + 10.0,
                y + 27.0,
                1.0,
                TEXT_SECONDARY,
            );
            canvas.draw_text(
                &middle_truncate(DEMO_DIRTY_URL, 66),
                pad + 10.0,
                y + 42.0,
                1.0,
                TEXT_PRIMARY,
            );

            let copy_rect = LogicalRect::new(pad + 10.0, y + 64.0, 168.0, 24.0);
            let copy_hover = cursor_logical.is_some_and(|(cx, cy)| copy_rect.contains(cx, cy));
            canvas.fill_rounded_rect(
                copy_rect.x,
                copy_rect.y,
                copy_rect.w,
                copy_rect.h,
                5.0,
                if copy_hover {
                    BG_BTN_PRIMARY_HOVER
                } else {
                    BG_BTN_PRIMARY
                },
            );
            canvas.draw_text(
                "Copy Dirty Test Link →",
                copy_rect.x + 12.0,
                copy_rect.y + 8.0,
                1.0,
                TEXT_PRIMARY,
            );
            hits.push(HitTarget {
                rect: copy_rect,
                action: PopoverAction::CopyDemoUrl,
            });

            let skip_rect = LogicalRect::new(pad + 188.0, y + 64.0, 66.0, 24.0);
            let skip_hover = cursor_logical.is_some_and(|(cx, cy)| skip_rect.contains(cx, cy));
            canvas.fill_rounded_rect(
                skip_rect.x,
                skip_rect.y,
                skip_rect.w,
                skip_rect.h,
                5.0,
                if skip_hover { BG_BTN_HOVER } else { BG_BTN },
            );
            canvas.draw_text(
                "Dismiss",
                skip_rect.x + 10.0,
                skip_rect.y + 8.0,
                1.0,
                TEXT_SECONDARY,
            );
            hits.push(HitTarget {
                rect: skip_rect,
                action: PopoverAction::DismissOnboarding,
            });
        }
        y += card_h + 10.0;
    }

    // Recent Cleaned Links Section Header
    canvas.draw_text(
        "RECENT X-RAY ACTIVITY (LAST 5 · CLICK RED CHIP TO KEEP)",
        pad,
        y,
        1.0,
        TEXT_MUTED,
    );
    y += 14.0;

    let footer_y = h - 42.0;
    if snap.recent.is_empty() {
        let empty_h = (footer_y - y - 8.0).clamp(72.0, 120.0);
        canvas.fill_rounded_rect(pad, y, w - pad * 2.0, empty_h, 8.0, BG_CARD);
        canvas.stroke_rounded_rect(pad, y, w - pad * 2.0, empty_h, 8.0, BORDER_SUBTLE);
        canvas.draw_text(
            "Copy any URL anywhere on your system.",
            pad + 14.0,
            y + 24.0,
            1.1,
            TEXT_PRIMARY,
        );
        canvas.draw_text(
            "Trackers, social-graph IDs & wrappers appear here live.",
            pad + 14.0,
            y + 44.0,
            1.0,
            TEXT_SECONDARY,
        );
    } else {
        for entry in snap.recent.iter().take(5) {
            let has_badge = entry.badge.is_some();
            let card_h = if has_badge || !entry.chips.is_empty() {
                68.0
            } else {
                50.0
            };
            if y + card_h > footer_y - 6.0 {
                break;
            }
            canvas.fill_rounded_rect(pad, y, w - pad * 2.0, card_h, 7.0, BG_CARD);
            canvas.stroke_rounded_rect(
                pad,
                y,
                w - pad * 2.0,
                card_h,
                7.0,
                if entry.undone {
                    BORDER_OK
                } else {
                    BORDER_SUBTLE
                },
            );

            // Top row: Host + Bytes/Hops or Undone tag
            let host_label = middle_truncate(&entry.host, 28);
            canvas.draw_text(&host_label, pad + 10.0, y + 8.0, 1.1, TEXT_PRIMARY);

            let right_meta = if entry.undone {
                "KEPT BY USER".to_owned()
            } else if entry.unwrapped_hops > 0 {
                format!("{} hop · -{}B", entry.unwrapped_hops, entry.bytes_saved)
            } else if entry.bytes_saved > 0 {
                format!("-{}B", entry.bytes_saved)
            } else {
                "protected".to_owned()
            };
            let meta_color = if entry.undone { TEXT_GREEN } else { TEXT_MUTED };
            let meta_w = right_meta.chars().count() as f32 * 6.0;
            canvas.draw_text(
                &right_meta,
                (w - pad - 10.0 - meta_w).max(pad + 180.0),
                y + 9.0,
                1.0,
                meta_color,
            );

            // Cleaned URL preview row
            canvas.draw_text(
                &middle_truncate(&entry.cleaned_url, 64),
                pad + 10.0,
                y + 24.0,
                1.0,
                TEXT_SECONDARY,
            );

            // Color-coded diff & guardrail chips row
            let mut chip_x = pad + 10.0;
            let chip_y = y + 41.0;
            if let Some(ref badge) = entry.badge
                && entry.chips.is_empty()
            {
                let b_txt = middle_truncate(badge, 48);
                let bw = (b_txt.chars().count() as f32 * 6.0 + 14.0).min(w - pad * 2.0 - 20.0);
                canvas.fill_rounded_rect(chip_x, chip_y, bw, 18.0, 4.0, CHIP_AMBER_BG);
                canvas.stroke_rounded_rect(chip_x, chip_y, bw, 18.0, 4.0, CHIP_AMBER_BORDER);
                canvas.draw_text(&b_txt, chip_x + 7.0, chip_y + 5.0, 1.0, TEXT_AMBER);
            } else {
                for chip in entry.chips.iter().take(4) {
                    let chip_text = match chip.kind {
                        PopoverChipKind::Tracker => {
                            format!("× -{}", middle_truncate(&chip.key, 12))
                        }
                        PopoverChipKind::IdentityLeak => {
                            format!("! -{} (keep)", middle_truncate(&chip.key, 10))
                        }
                        PopoverChipKind::Functional => {
                            format!("+{}", middle_truncate(&chip.key, 12))
                        }
                        PopoverChipKind::Guardrail => {
                            format!("✓ {}", middle_truncate(&chip.key, 12))
                        }
                    };
                    let cw = chip_text.chars().count() as f32 * 6.0 + 12.0;
                    if chip_x + cw > w - pad - 10.0 {
                        break;
                    }
                    let chip_rect = LogicalRect::new(chip_x, chip_y, cw, 18.0);
                    let hovered = cursor_logical.is_some_and(|(cx, cy)| chip_rect.contains(cx, cy));
                    let (bg, border, fg) = match chip.kind {
                        PopoverChipKind::Tracker => (
                            if hovered {
                                CHIP_RED_BORDER
                            } else {
                                CHIP_RED_BG
                            },
                            CHIP_RED_BORDER,
                            if hovered { TEXT_PRIMARY } else { TEXT_RED },
                        ),
                        PopoverChipKind::IdentityLeak => (
                            if hovered {
                                CHIP_AMBER_BORDER
                            } else {
                                CHIP_AMBER_BG
                            },
                            CHIP_AMBER_BORDER,
                            if hovered { BG_CANVAS } else { TEXT_AMBER },
                        ),
                        PopoverChipKind::Functional => {
                            (CHIP_GREEN_BG, CHIP_GREEN_BORDER, TEXT_GREEN)
                        }
                        PopoverChipKind::Guardrail => {
                            (CHIP_AMBER_BG, CHIP_AMBER_BORDER, TEXT_AMBER)
                        }
                    };
                    canvas.fill_rounded_rect(
                        chip_rect.x,
                        chip_rect.y,
                        chip_rect.w,
                        chip_rect.h,
                        4.0,
                        bg,
                    );
                    canvas.stroke_rounded_rect(
                        chip_rect.x,
                        chip_rect.y,
                        chip_rect.w,
                        chip_rect.h,
                        4.0,
                        border,
                    );
                    canvas.draw_text(&chip_text, chip_rect.x + 6.0, chip_rect.y + 5.0, 1.0, fg);

                    if matches!(
                        chip.kind,
                        PopoverChipKind::Tracker | PopoverChipKind::IdentityLeak
                    ) && !entry.undone
                    {
                        hits.push(HitTarget {
                            rect: chip_rect,
                            action: PopoverAction::UndoAndKeepParam {
                                entry_id: entry.id,
                                host: entry.host.clone(),
                                key: chip.key.clone(),
                                original_url: entry.original_url.clone(),
                            },
                        });
                    }
                    chip_x += cw + 6.0;
                }
            }

            y += card_h + 7.0;
        }
    }

    // Footer bar
    canvas.fill_rect(1.0, footer_y, w - 2.0, 1.0, BORDER_SUBTLE);
    canvas.fill_rect(1.0, footer_y + 1.0, w - 2.0, h - footer_y - 2.0, BG_HEADER);

    let undo_rect = LogicalRect::new(pad, footer_y + 8.0, 128.0, 26.0);
    let undo_hover = snap.can_undo && cursor_logical.is_some_and(|(x, y)| undo_rect.contains(x, y));
    canvas.fill_rounded_rect(
        undo_rect.x,
        undo_rect.y,
        undo_rect.w,
        undo_rect.h,
        6.0,
        if undo_hover { BG_BTN_HOVER } else { BG_BTN },
    );
    canvas.draw_text(
        "Undo Last Clean",
        undo_rect.x + 14.0,
        undo_rect.y + 9.0,
        1.0,
        if snap.can_undo {
            TEXT_PRIMARY
        } else {
            TEXT_MUTED
        },
    );
    if snap.can_undo {
        hits.push(HitTarget {
            rect: undo_rect,
            action: PopoverAction::UndoLast,
        });
    }

    canvas.draw_text(
        "100% On-Device · Esc to hide",
        w - 196.0,
        footer_y + 17.0,
        1.0,
        TEXT_MUTED,
    );

    hits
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

fn position_window_near_anchor(window: &Window, anchor_phys: Option<PhysicalPosition<f64>>) {
    let monitor = window
        .current_monitor()
        .or_else(|| window.available_monitors().next());
    let Some(mon) = monitor else {
        return;
    };
    let mon_pos = mon.position();
    let mon_size = mon.size();
    let scale = mon.scale_factor().max(1.0);
    let win_w = (POPOVER_LOGICAL_WIDTH as f64 * scale).round() as i32;
    let win_h = (POPOVER_LOGICAL_HEIGHT as f64 * scale).round() as i32;
    let margin = (14.0 * scale).round() as i32;

    let (raw_x, raw_y) = if let Some(anchor) = anchor_phys {
        let ax = anchor.x.round() as i32;
        let ay = anchor.y.round() as i32;
        let prefer_x = ax - win_w / 2;
        let prefer_y = if ay > mon_pos.y + mon_size.height as i32 / 2 {
            ay - win_h - (28.0 * scale).round() as i32
        } else {
            ay + (24.0 * scale).round() as i32
        };
        (prefer_x, prefer_y)
    } else if cfg!(target_os = "windows") {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + mon_size.height as i32 - win_h - (54.0 * scale).round() as i32,
        )
    } else {
        (
            mon_pos.x + mon_size.width as i32 - win_w - margin,
            mon_pos.y + (36.0 * scale).round() as i32,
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
                let dx = if fx < lx0 + r {
                    lx0 + r - fx
                } else if fx > lx1 - r {
                    fx - (lx1 - r)
                } else {
                    0.0
                };
                let dy = if fy < ly0 + r {
                    ly0 + r - fy
                } else if fy > ly1 - r {
                    fy - (ly1 - r)
                } else {
                    0.0
                };
                if dx == 0.0 || dy == 0.0 {
                    if fx >= lx0 && fx <= lx1 && fy >= ly0 && fy <= ly1 {
                        self.blend_pixel(px, py, color, 255);
                    }
                } else {
                    let dist = (dx * dx + dy * dy).sqrt() - r;
                    if dist <= -0.5 {
                        self.blend_pixel(px, py, color, 255);
                    } else if dist < 0.5 {
                        let cov = ((0.5 - dist).clamp(0.0, 1.0) * 255.0).round() as u8;
                        self.blend_pixel(px, py, color, cov);
                    }
                }
            }
        }
    }

    fn stroke_rounded_rect(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: u32) {
        let t = (self.scale * 0.85).max(1.0);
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
                if sd <= 0.4 && sd >= -t - 0.4 {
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
    fn blit_rgba(
        &mut self,
        src: &[u8],
        src_w: u32,
        src_h: u32,
        dst_x: f32,
        dst_y: f32,
        dst_w: f32,
        dst_h: f32,
    ) {
        let x0 = self.px(dst_x).max(0);
        let y0 = self.px(dst_y).max(0);
        let x1 = self.px(dst_x + dst_w).min(self.phys_w);
        let y1 = self.px(dst_y + dst_h).min(self.phys_h);
        let dw = (x1 - x0).max(1) as f32;
        let dh = (y1 - y0).max(1) as f32;
        for py in y0..y1 {
            let sy = (((py - y0) as f32 / dh) * src_h as f32).min((src_h - 1) as f32) as usize;
            for px in x0..x1 {
                let sx = (((px - x0) as f32 / dw) * src_w as f32).min((src_w - 1) as f32) as usize;
                let off = (sy * src_w as usize + sx) * 4;
                if off + 3 < src.len() {
                    let rgb = ((src[off] as u32) << 16)
                        | ((src[off + 1] as u32) << 8)
                        | (src[off + 2] as u32);
                    self.blend_pixel(px, py, rgb, src[off + 3]);
                }
            }
        }
    }

    fn draw_text(&mut self, text: &str, x: f32, y: f32, text_scale: f32, color: u32) {
        let step_px = (6.0 * text_scale * self.scale).round().max(5.0);
        let px_unit = (text_scale * self.scale).max(1.0);
        let ox = self.px(x);
        let oy = self.px(y);

        for (idx, ch) in text.chars().enumerate() {
            let gx0 = ox + (idx as f32 * step_px).round() as i32;
            let (rows, descender) = glyph_5x7(ch);
            let gy_base = oy
                + if descender {
                    (1.2 * px_unit).round() as i32
                } else {
                    0
                };
            for (row_idx, row_bits) in rows.iter().enumerate() {
                if *row_bits == 0 {
                    continue;
                }
                let py0 = gy_base + (row_idx as f32 * px_unit).round() as i32;
                let py1 = gy_base + ((row_idx + 1) as f32 * px_unit).round() as i32;
                for col in 0..5 {
                    if (row_bits & (1 << (4 - col))) != 0 {
                        let px0 = gx0 + (col as f32 * px_unit).round() as i32;
                        let px1 = gx0 + ((col + 1) as f32 * px_unit).round() as i32;
                        for py in py0..py1.max(py0 + 1) {
                            for px in px0..px1.max(px0 + 1) {
                                self.blend_pixel(px, py, color, 255);
                            }
                        }
                    }
                }
            }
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

/// Returns `(5x7 bitmask rows, descender_shift)` for printable ASCII plus HUD symbols (`· → ✓ × • …`).
pub(crate) fn glyph_5x7(ch: char) -> ([u8; 7], bool) {
    let desc = matches!(ch, 'g' | 'j' | 'p' | 'q' | 'y');
    let rows = match ch {
        ' ' => [0, 0, 0, 0, 0, 0, 0],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '"' => [0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '*' => [0x00, 0x0A, 0x04, 0x1F, 0x04, 0x0A, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        ';' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        '\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '^' => [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '`' => [0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x09, 0x08, 0x1E, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x15, 0x11],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x11, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '{' => [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '}' => [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        '·' | '•' => [0x00, 0x00, 0x00, 0x0C, 0x0C, 0x00, 0x00],
        '→' => [0x00, 0x04, 0x02, 0x1F, 0x02, 0x04, 0x00],
        '✓' => [0x00, 0x01, 0x02, 0x02, 0x14, 0x08, 0x00],
        '×' => [0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x00],
        '—' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '…' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00],
        _ => [0x0E, 0x11, 0x02, 0x04, 0x00, 0x04, 0x00],
    };
    (rows, desc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::tray::PopoverChip;

    #[test]
    fn popover_frame_renders_chips_onboarding_and_clickable_targets() {
        let snap = PopoverSnapshot {
            manual_paused: false,
            probing: false,
            paused_app: Some("Code.exe".to_owned()),
            cleaned_count: 3,
            trackers_blocked: 7,
            hops_bypassed: 1,
            bytes_stripped: 184,
            can_undo: true,
            onboarding_active: true,
            onboarding_demo_cleaned: false,
            recent: vec![CleanedLinkEntry {
                id: 1,
                host: "youtu.be".to_owned(),
                original_url: "https://youtu.be/dQw4w9WgXcQ?si=abc&utm_source=x#t=42".to_owned(),
                cleaned_url: "https://youtu.be/dQw4w9WgXcQ#t=42".to_owned(),
                chips: vec![
                    PopoverChip {
                        key: "si".to_owned(),
                        kind: PopoverChipKind::IdentityLeak,
                    },
                    PopoverChip {
                        key: "utm_source".to_owned(),
                        kind: PopoverChipKind::Tracker,
                    },
                ],
                unwrapped_hops: 0,
                bytes_saved: 24,
                badge: Some("Identity Leak Blocked".to_owned()),
                undone: false,
            }],
        };

        let mut pixels = Vec::new();
        let hits = render_popover_frame(
            &mut pixels,
            POPOVER_LOGICAL_WIDTH,
            POPOVER_LOGICAL_HEIGHT,
            1.0,
            &snap,
            None,
        );

        assert_eq!(
            pixels.len(),
            (POPOVER_LOGICAL_WIDTH * POPOVER_LOGICAL_HEIGHT) as usize
        );
        assert!(hits.iter().any(|h| h.action == PopoverAction::CopyDemoUrl));
        assert!(hits.iter().any(|h| {
            matches!(
                &h.action,
                PopoverAction::UndoAndKeepParam { key, host, .. }
                if key == "utm_source" && host == "youtu.be"
            )
        }));
        assert!(hits.iter().any(|h| h.action == PopoverAction::UndoLast));
    }

    #[test]
    fn bitmap_glyphs_cover_all_printable_ascii() {
        for byte in 0x21u8..=0x7Eu8 {
            let (rows, _) = glyph_5x7(byte as char);
            assert!(
                rows.iter().any(|&r| r != 0),
                "missing glyph bitmap for ASCII {byte:#x} ('{}')",
                byte as char
            );
        }
    }
}
