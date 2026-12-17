use std::num::NonZeroU32;
use std::rc::Rc;

use softbuffer::{Context, Surface};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{ElementState, MouseButton, WindowEvent};
use tao::event_loop::EventLoopWindowTarget;
use tao::keyboard::KeyCode;
use tao::window::{CursorIcon, Window, WindowBuilder, WindowId};

use crate::core::error::{Result, ShuddhiError};

use super::os_window::{
    OsOwnerHandle, apply_post_build_chrome, apply_post_show_chrome, apply_pre_show_chrome,
    configure_builder_for_os, position_popup_near_anchor,
};
use super::renderer::{UiFontPack, render_stats_frame};
use super::theme::TrayUiTheme;
use super::tray_app::{TrayCommand, TrayLoopEvent, TraySharedState};
use super::view_model::{STATS_POPUP_HEIGHT, STATS_POPUP_WIDTH, StatsSnapshot, StatsViewModel};

/// Compact OS-native stats & self-update popup window toggled from the tray icon.
pub struct StatsPopup {
    window: Rc<Window>,
    surface: Surface<Rc<Window>, Rc<Window>>,
    fonts: UiFontPack,
    theme: TrayUiTheme,
    visible: bool,
    hover_update_btn: bool,
    cursor_logical: Option<(f32, f32)>,
    pixels: Vec<u32>,
    // Keep OS owner handle alive after popup drop so flyout teardown stays clean.
    _owner: OsOwnerHandle,
}

impl StatsPopup {
    /// Creates a hidden compact stats window styled after the active OS design language.
    pub fn create(target: &EventLoopWindowTarget<TrayLoopEvent>) -> Result<Self> {
        let owner = OsOwnerHandle::create();
        let theme = TrayUiTheme::detect_current_os();

        let builder = configure_builder_for_os(
            WindowBuilder::new()
                .with_title("Shuddhi")
                .with_inner_size(LogicalSize::new(
                    STATS_POPUP_WIDTH as f64,
                    STATS_POPUP_HEIGHT as f64,
                ))
                .with_resizable(false)
                .with_decorations(false)
                .with_always_on_top(true)
                .with_visible(false),
            &owner,
        );

        let window = builder.build(target).map_err(|err| {
            ShuddhiError::PlatformUnsupported(format!("failed to create stats popup: {err}"))
        })?;
        apply_post_build_chrome(&window, &theme);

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
            theme,
            visible: false,
            hover_update_btn: false,
            cursor_logical: None,
            pixels: Vec::new(),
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
        self.theme = TrayUiTheme::detect_current_os();
        position_popup_near_anchor(&self.window, anchor_phys);
        apply_pre_show_chrome(&self.window, &self.theme);
        self.window.set_visible(true);
        apply_post_show_chrome(&self.window, &self.theme);
        self.window.set_focus();
        self.visible = true;
        self.window.request_redraw();
    }

    pub fn hide(&mut self) {
        self.hover_update_btn = false;
        self.cursor_logical = None;
        self.window.set_visible(false);
        self.visible = false;
    }

    pub fn request_redraw(&self) {
        if self.visible {
            self.window.request_redraw();
        }
    }

    /// Processes native popup window input and returns `Some(TrayCommand::CheckForUpdates)`
    /// when the user clicks the bottom update CTA button.
    pub fn handle_window_event(
        &mut self,
        event: &WindowEvent<'_>,
        shared: &TraySharedState,
    ) -> Option<TrayCommand> {
        match event {
            WindowEvent::CloseRequested | WindowEvent::Focused(false) => {
                self.hide();
                None
            }
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed
                    && event.physical_key == KeyCode::Escape =>
            {
                self.hide();
                None
            }
            WindowEvent::CursorMoved { position, .. } if self.visible => {
                let scale = self.window.scale_factor().max(1.0) as f32;
                let lx = position.x as f32 / scale;
                let ly = position.y as f32 / scale;
                self.cursor_logical = Some((lx, ly));
                let snap = StatsSnapshot::from_shared(shared);
                let vm = StatsViewModel::from_snapshot(&snap);
                let inside = vm.update_button_rect.contains(lx, ly) && vm.update_button_enabled;
                if inside != self.hover_update_btn {
                    self.hover_update_btn = inside;
                    self.window.set_cursor_icon(if inside {
                        CursorIcon::Hand
                    } else {
                        CursorIcon::Default
                    });
                    self.window.request_redraw();
                }
                None
            }
            WindowEvent::CursorLeft { .. } if self.visible => {
                if self.hover_update_btn {
                    self.hover_update_btn = false;
                    self.cursor_logical = None;
                    self.window.set_cursor_icon(CursorIcon::Default);
                    self.window.request_redraw();
                }
                None
            }
            WindowEvent::MouseInput {
                state: ElementState::Released,
                button: MouseButton::Left,
                ..
            } if self.visible => {
                let (lx, ly) = self.cursor_logical?;
                let snap = StatsSnapshot::from_shared(shared);
                let vm = StatsViewModel::from_snapshot(&snap);
                if vm.update_button_enabled && vm.update_button_rect.contains(lx, ly) {
                    return Some(TrayCommand::CheckForUpdates);
                }
                None
            }
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } if self.visible => {
                self.window.request_redraw();
                None
            }
            _ => None,
        }
    }

    /// Renders the OS-adaptive stats popup cleanly into `softbuffer`.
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
        let vm = StatsViewModel::from_snapshot(&snap);
        render_stats_frame(
            &mut self.pixels,
            size.width,
            size.height,
            scale,
            &vm,
            &self.theme,
            self.hover_update_btn,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::tray::diff_chips::RecentCleanDiff;
    use crate::platform::tray::theme::{OsDesignLanguage, ThemeAppearance};
    use crate::platform::tray::view_model::UpdateUiState;

    #[test]
    fn os_design_language_themes_render_distinct_fluent2_liquid_glass_and_adwaita_palettes() {
        let mut fonts = UiFontPack::load_system_default();
        let snap = StatsSnapshot {
            manual_paused: false,
            probing: false,
            paused_app: None,
            cleaned_count: 14,
            trackers_blocked: 38,
            hops_bypassed: 5,
            bytes_stripped: 2_150,
            update_state: UpdateUiState::Idle,
            recent_diff: Some(RecentCleanDiff {
                host: "example.org".to_owned(),
                removed_keys: vec!["utm_source".to_owned(), "fbclid".to_owned()],
                hops_removed: 1,
                bytes_saved: 64,
                security_warning_count: 0,
            }),
        };
        let vm = StatsViewModel::from_snapshot(&snap);

        for (lang, app) in [
            (OsDesignLanguage::WindowsFluent2, ThemeAppearance::Dark),
            (OsDesignLanguage::WindowsFluent2, ThemeAppearance::Light),
            (OsDesignLanguage::MacOsLiquidGlass, ThemeAppearance::Dark),
            (OsDesignLanguage::MacOsLiquidGlass, ThemeAppearance::Light),
            (OsDesignLanguage::LinuxLibadwaita, ThemeAppearance::Dark),
            (OsDesignLanguage::LinuxKdeBreeze, ThemeAppearance::Dark),
        ] {
            let theme = TrayUiTheme::for_platform(lang, app);
            let mut pixels = Vec::new();
            render_stats_frame(
                &mut pixels,
                STATS_POPUP_WIDTH,
                STATS_POPUP_HEIGHT,
                1.0,
                &vm,
                &theme,
                false,
                &mut fonts,
            );

            assert_eq!(
                pixels.len(),
                (STATS_POPUP_WIDTH * STATS_POPUP_HEIGHT) as usize
            );
            assert_eq!(
                pixels[(8 * STATS_POPUP_WIDTH + 210) as usize],
                theme.window_bg
            );
            assert_eq!(
                pixels[(52 * STATS_POPUP_WIDTH + 100) as usize],
                theme.card_bg
            );
        }

        let win_dark =
            TrayUiTheme::for_platform(OsDesignLanguage::WindowsFluent2, ThemeAppearance::Dark);
        let mac_dark =
            TrayUiTheme::for_platform(OsDesignLanguage::MacOsLiquidGlass, ThemeAppearance::Dark);
        let linux_dark =
            TrayUiTheme::for_platform(OsDesignLanguage::LinuxLibadwaita, ThemeAppearance::Dark);
        assert_ne!(win_dark.window_bg, mac_dark.window_bg);
        assert_ne!(mac_dark.outer_radius, win_dark.outer_radius);
        assert_ne!(linux_dark.accent, win_dark.accent);
    }

    #[test]
    fn update_button_rect_hit_tests_cleanly() {
        let snap = StatsSnapshot {
            manual_paused: false,
            probing: false,
            paused_app: None,
            cleaned_count: 1,
            trackers_blocked: 2,
            hops_bypassed: 0,
            bytes_stripped: 42,
            update_state: UpdateUiState::Idle,
            recent_diff: None,
        };
        let vm = StatsViewModel::from_snapshot(&snap);
        assert!(vm.update_button_enabled);
        let r = vm.update_button_rect;
        assert!(r.contains(r.x + r.w * 0.5, r.y + r.h * 0.5));
        assert!(!r.contains(10.0, 10.0));
    }
}
