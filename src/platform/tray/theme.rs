/// Operating-system design language rendered by the desktop tray popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsDesignLanguage {
    /// Windows 11 Fluent 2 Design System (layered Mica/Acrylic cards, 8px/6px radii, Segoe UI Variable).
    WindowsFluent2,
    /// macOS Liquid Glass (frosted layered glass cards, specular top rim, pill controls, SF Pro).
    MacOsLiquidGlass,
    /// Linux GNOME Libadwaita (flat layered cards, 12px/10px radii, Adwaita blue/green, Adwaita Sans/Inter).
    LinuxLibadwaita,
    /// Linux KDE Plasma 6 Breeze (crisp 6px cards, Plasma sky-blue focus borders, Noto Sans).
    LinuxKdeBreeze,
}

/// Active OS light or dark appearance preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeAppearance {
    Dark,
    Light,
}

/// Semantic UI color, elevation, and geometry tokens calibrated per OS design language.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrayUiTheme {
    pub language: OsDesignLanguage,
    pub appearance: ThemeAppearance,
    pub window_bg: u32,
    pub window_border: u32,
    pub window_top_specular: Option<u32>,
    pub card_bg: u32,
    pub card_border: u32,
    pub divider: u32,
    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    pub accent: u32,
    pub accent_text: u32,
    pub button_bg: u32,
    pub button_hover_bg: u32,
    pub button_border: u32,
    pub dot_active: u32,
    pub dot_verifying: u32,
    pub dot_auto_paused: u32,
    pub dot_paused: u32,
    pub outer_radius: f32,
    pub card_radius: f32,
    pub button_radius: f32,
}

impl TrayUiTheme {
    /// Detects the active host OS, desktop environment, and Light/Dark appearance dynamically.
    ///
    /// Time Complexity:  O(1) bounded registry / defaults / desktop config check
    /// Space Complexity: O(1)
    pub fn detect_current_os() -> Self {
        let language = detect_design_language();
        let appearance = detect_appearance();
        #[cfg(target_os = "windows")]
        {
            let mut theme = Self::for_platform(language, appearance);
            if let Some(win_accent) = read_windows_accent_rgb(appearance) {
                theme.accent = win_accent;
                theme.accent_text = contrasting_text_for_rgb(win_accent);
            }
            theme
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::for_platform(language, appearance)
        }
    }

    /// Returns deterministic design-language tokens for any `(OsDesignLanguage, ThemeAppearance)` pair.
    ///
    /// Time Complexity:  O(1)
    /// Space Complexity: O(1)
    pub const fn for_platform(language: OsDesignLanguage, appearance: ThemeAppearance) -> Self {
        match (language, appearance) {
            (OsDesignLanguage::WindowsFluent2, ThemeAppearance::Dark) => Self {
                language,
                appearance,
                window_bg: 0x202020,
                window_border: 0x3A3A3A,
                window_top_specular: Some(0x474747),
                card_bg: 0x2B2B2B,
                card_border: 0x3C3C3C,
                divider: 0x323232,
                text_primary: 0xFFFFFF,
                text_secondary: 0xD0D0D0,
                text_muted: 0x9E9E9E,
                accent: 0x60CDFF,
                accent_text: 0x0A1924,
                button_bg: 0x2F2F2F,
                button_hover_bg: 0x3A3A3A,
                button_border: 0x4A4A4A,
                dot_active: 0x6CCB5F,
                dot_verifying: 0x60CDFF,
                dot_auto_paused: 0xFCE100,
                dot_paused: 0x7A7A7A,
                outer_radius: 8.0,
                card_radius: 6.0,
                button_radius: 4.0,
            },
            (OsDesignLanguage::WindowsFluent2, ThemeAppearance::Light) => Self {
                language,
                appearance,
                window_bg: 0xF3F3F3,
                window_border: 0xDCDCDC,
                window_top_specular: Some(0xFFFFFF),
                card_bg: 0xFFFFFF,
                card_border: 0xE5E5E5,
                divider: 0xE5E5E5,
                text_primary: 0x1B1B1B,
                text_secondary: 0x5A5A5A,
                text_muted: 0x717171,
                accent: 0x0067C0,
                accent_text: 0xFFFFFF,
                button_bg: 0xFFFFFF,
                button_hover_bg: 0xF5F5F5,
                button_border: 0xD1D1D1,
                dot_active: 0x0F7B0F,
                dot_verifying: 0x0067C0,
                dot_auto_paused: 0x9D5D00,
                dot_paused: 0x8A8A8A,
                outer_radius: 8.0,
                card_radius: 6.0,
                button_radius: 4.0,
            },
            (OsDesignLanguage::MacOsLiquidGlass, ThemeAppearance::Dark) => Self {
                language,
                appearance,
                window_bg: 0x18181B,
                window_border: 0x36363C,
                window_top_specular: Some(0x52525B),
                card_bg: 0x242429,
                card_border: 0x3F3F46,
                divider: 0x2E2E34,
                text_primary: 0xFFFFFF,
                text_secondary: 0xC7C7CC,
                text_muted: 0x8E8E93,
                accent: 0x0A84FF,
                accent_text: 0xFFFFFF,
                button_bg: 0x2C2C32,
                button_hover_bg: 0x3A3A42,
                button_border: 0x52525A,
                dot_active: 0x30D158,
                dot_verifying: 0x64D2FF,
                dot_auto_paused: 0xFF9F0A,
                dot_paused: 0x636366,
                outer_radius: 14.0,
                card_radius: 10.0,
                button_radius: 11.0,
            },
            (OsDesignLanguage::MacOsLiquidGlass, ThemeAppearance::Light) => Self {
                language,
                appearance,
                window_bg: 0xF5F5F7,
                window_border: 0xD2D2D7,
                window_top_specular: Some(0xFFFFFF),
                card_bg: 0xFFFFFF,
                card_border: 0xE2E2E7,
                divider: 0xE5E5EA,
                text_primary: 0x1D1D1F,
                text_secondary: 0x515154,
                text_muted: 0x86868B,
                accent: 0x007AFF,
                accent_text: 0xFFFFFF,
                button_bg: 0xFFFFFF,
                button_hover_bg: 0xEFEFF4,
                button_border: 0xD1D1D6,
                dot_active: 0x28CD41,
                dot_verifying: 0x007AFF,
                dot_auto_paused: 0xFF9500,
                dot_paused: 0x8E8E93,
                outer_radius: 14.0,
                card_radius: 10.0,
                button_radius: 11.0,
            },
            (OsDesignLanguage::LinuxLibadwaita, ThemeAppearance::Dark) => Self {
                language,
                appearance,
                window_bg: 0x1E1E1E,
                window_border: 0x36363A,
                window_top_specular: Some(0x454549),
                card_bg: 0x2B2B2E,
                card_border: 0x3B3B40,
                divider: 0x323236,
                text_primary: 0xFFFFFF,
                text_secondary: 0xC0C0C4,
                text_muted: 0x929297,
                accent: 0x3584E4,
                accent_text: 0xFFFFFF,
                button_bg: 0x333337,
                button_hover_bg: 0x3F3F44,
                button_border: 0x4A4A50,
                dot_active: 0x33D17A,
                dot_verifying: 0x62A0EA,
                dot_auto_paused: 0xFFA348,
                dot_paused: 0x77767B,
                outer_radius: 12.0,
                card_radius: 10.0,
                button_radius: 8.0,
            },
            (OsDesignLanguage::LinuxLibadwaita, ThemeAppearance::Light) => Self {
                language,
                appearance,
                window_bg: 0xFAFAFB,
                window_border: 0xD9D9DC,
                window_top_specular: Some(0xFFFFFF),
                card_bg: 0xFFFFFF,
                card_border: 0xE2E2E6,
                divider: 0xE5E5E8,
                text_primary: 0x2E3436,
                text_secondary: 0x5E6367,
                text_muted: 0x7A7F84,
                accent: 0x1C71D8,
                accent_text: 0xFFFFFF,
                button_bg: 0xFFFFFF,
                button_hover_bg: 0xF0F0F2,
                button_border: 0xCDCED2,
                dot_active: 0x26A269,
                dot_verifying: 0x1C71D8,
                dot_auto_paused: 0xE66100,
                dot_paused: 0x77767B,
                outer_radius: 12.0,
                card_radius: 10.0,
                button_radius: 8.0,
            },
            (OsDesignLanguage::LinuxKdeBreeze, ThemeAppearance::Dark) => Self {
                language,
                appearance,
                window_bg: 0x1B1E20,
                window_border: 0x31363B,
                window_top_specular: None,
                card_bg: 0x232629,
                card_border: 0x3B4045,
                divider: 0x31363B,
                text_primary: 0xEFF0F1,
                text_secondary: 0xBDC3C7,
                text_muted: 0x7F8C8D,
                accent: 0x3DAEE9,
                accent_text: 0x0E161B,
                button_bg: 0x2A2E32,
                button_hover_bg: 0x31363B,
                button_border: 0x4D545B,
                dot_active: 0x27AE60,
                dot_verifying: 0x3DAEE9,
                dot_auto_paused: 0xF67400,
                dot_paused: 0x7F8C8D,
                outer_radius: 6.0,
                card_radius: 5.0,
                button_radius: 4.0,
            },
            (OsDesignLanguage::LinuxKdeBreeze, ThemeAppearance::Light) => Self {
                language,
                appearance,
                window_bg: 0xEFF0F1,
                window_border: 0xBDC3C7,
                window_top_specular: None,
                card_bg: 0xFCFCFC,
                card_border: 0xD5D9DC,
                divider: 0xD5D9DC,
                text_primary: 0x232629,
                text_secondary: 0x4D545B,
                text_muted: 0x7F8C8D,
                accent: 0x2980B9,
                accent_text: 0xFFFFFF,
                button_bg: 0xFCFCFC,
                button_hover_bg: 0xE3E6E8,
                button_border: 0xBDC3C7,
                dot_active: 0x27AE60,
                dot_verifying: 0x2980B9,
                dot_auto_paused: 0xF67400,
                dot_paused: 0x7F8C8D,
                outer_radius: 6.0,
                card_radius: 5.0,
                button_radius: 4.0,
            },
        }
    }
}

fn detect_design_language() -> OsDesignLanguage {
    #[cfg(target_os = "windows")]
    {
        OsDesignLanguage::WindowsFluent2
    }
    #[cfg(target_os = "macos")]
    {
        OsDesignLanguage::MacOsLiquidGlass
    }
    #[cfg(target_os = "linux")]
    {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_uppercase();
        if desktop.contains("KDE") || std::env::var_os("KDE_FULL_SESSION").is_some() {
            OsDesignLanguage::LinuxKdeBreeze
        } else {
            OsDesignLanguage::LinuxLibadwaita
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        OsDesignLanguage::LinuxLibadwaita
    }
}

fn detect_appearance() -> ThemeAppearance {
    #[cfg(target_os = "windows")]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        {
            if let Ok(sys_light) = key.get_value::<u32, _>("SystemUsesLightTheme") {
                return if sys_light != 0 {
                    ThemeAppearance::Light
                } else {
                    ThemeAppearance::Dark
                };
            }
            if let Ok(app_light) = key.get_value::<u32, _>("AppsUseLightTheme") {
                return if app_light != 0 {
                    ThemeAppearance::Light
                } else {
                    ThemeAppearance::Dark
                };
            }
        }
        ThemeAppearance::Dark
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.trim().eq_ignore_ascii_case("Dark") {
                return ThemeAppearance::Dark;
            }
        }
        ThemeAppearance::Light
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "color-scheme"])
            .output()
            && out.status.success()
        {
            let val = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if val.contains("prefer-dark") {
                return ThemeAppearance::Dark;
            }
            if val.contains("prefer-light") {
                return ThemeAppearance::Light;
            }
        }
        if let Ok(gtk) = std::env::var("GTK_THEME")
            && gtk.to_ascii_lowercase().contains("dark")
        {
            return ThemeAppearance::Dark;
        }
        if let Some(cfg) = dirs::config_dir()
            && let Ok(kdeglobals) = std::fs::read_to_string(cfg.join("kdeglobals"))
        {
            let low = kdeglobals.to_ascii_lowercase();
            if low.contains("breezedark") || low.contains("dark") {
                return ThemeAppearance::Dark;
            }
        }
        ThemeAppearance::Dark
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        ThemeAppearance::Dark
    }
}

#[cfg(target_os = "windows")]
fn read_windows_accent_rgb(appearance: ThemeAppearance) -> Option<u32> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey(r"Software\Microsoft\Windows\DWM").ok()?;
    let abgr = key.get_value::<u32, _>("AccentColor").ok()?;
    let r = abgr & 0xFF;
    let g = (abgr >> 8) & 0xFF;
    let b = (abgr >> 16) & 0xFF;
    let rgb = (r << 16) | (g << 8) | b;
    // Reject near-black / near-white accent colors that lose contrast against Fluent surfaces.
    let lum = (77 * r + 150 * g + 29 * b) >> 8;
    match appearance {
        ThemeAppearance::Dark if lum < 90 => None,
        ThemeAppearance::Light if lum > 175 => None,
        _ => Some(rgb),
    }
}

#[cfg(target_os = "windows")]
fn contrasting_text_for_rgb(rgb: u32) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    let lum = (77 * r + 150 * g + 29 * b) >> 8;
    if lum > 150 { 0x111111 } else { 0xFFFFFF }
}
