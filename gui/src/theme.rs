//! Usque-inspired visual design system with Sky Blue accents for `rcore-gui` (Iced 0.14 + `tiny-skia`).
//!
//! Deep obsidian matte canvas (`#0E0E10` dark / `#F5F4F1` warm stone light),
//! elevated instrument cards (`#17171B` / `#FFFFFF`, `18px` corner radius, crisp `1px` hairlines),
//! crisp Sky Blue accent (`#38BDF8` / `#0284C7`), Emerald connected indicator (`#4ADE9C` / `#128257`),
//! Sky-Cyan Download (`#7DD3FC`) & Violet Upload (`#C4A5FF`), and shadow-free overlays (`tiny-skia` safe).
//! Window-level translucency + native frosted blur behind the window are handled cleanly by
//! the OS compositor in `window_fx.rs`.

use iced::widget::{button, container};
use iced::{Background, Border, Color, Shadow, Theme};

fn is_light(theme: &Theme) -> bool {
    matches!(theme, Theme::Light)
}

// =========================================================================
// Semantic Palette Tokens (Usque Sky Dark & Warm Light)
// =========================================================================

pub fn accent(light: bool) -> Color {
    if light {
        Color::from_rgb(0.008, 0.518, 0.780) // #0284C7 Sky Blue
    } else {
        Color::from_rgb(0.220, 0.741, 0.973) // #38BDF8 Sky Blue
    }
}

fn accent_soft(light: bool) -> Color {
    if light {
        Color::from_rgb(0.878, 0.949, 0.996) // #E0F2FE Soft Sky Wash
    } else {
        Color::from_rgb(0.047, 0.145, 0.212) // #0C2536 Deep Sky Wash
    }
}

pub fn success(light: bool) -> Color {
    if light {
        Color::from_rgb(0.071, 0.510, 0.341) // #128257
    } else {
        Color::from_rgb(0.290, 0.871, 0.612) // #4ADE9C
    }
}

pub fn caution(light: bool) -> Color {
    if light {
        Color::from_rgb(0.631, 0.361, 0.000) // #A15C00
    } else {
        Color::from_rgb(0.949, 0.698, 0.298) // #F2B24C
    }
}

pub fn danger(light: bool) -> Color {
    if light {
        Color::from_rgb(0.702, 0.149, 0.118) // #B3261E
    } else {
        Color::from_rgb(0.980, 0.480, 0.450) // #FA7A73
    }
}

pub fn inbound(light: bool) -> Color {
    if light {
        Color::from_rgb(0.031, 0.569, 0.698) // #0891B2
    } else {
        Color::from_rgb(0.490, 0.827, 0.988) // #7DD3FC
    }
}

pub fn outbound(light: bool) -> Color {
    if light {
        Color::from_rgb(0.478, 0.298, 0.788) // #7A4CC9
    } else {
        Color::from_rgb(0.769, 0.647, 1.000) // #C4A5FF
    }
}

pub fn text_primary(light: bool) -> Color {
    if light {
        Color::from_rgb(0.110, 0.106, 0.094) // #1C1B18
    } else {
        Color::from_rgb(0.925, 0.918, 0.902) // #ECEAE6
    }
}

pub fn text_muted(light: bool) -> Color {
    if light {
        Color::from_rgb(0.365, 0.353, 0.322) // #5D5A52
    } else {
        Color::from_rgb(0.620, 0.608, 0.584) // #9E9B95
    }
}

fn hairline(light: bool) -> Color {
    if light {
        Color::from_rgb(0.894, 0.882, 0.855) // #E4E1DA
    } else {
        Color::from_rgb(0.165, 0.165, 0.184) // #2A2A2F
    }
}

pub fn hairline_strong(light: bool) -> Color {
    if light {
        Color::from_rgb(0.812, 0.792, 0.749) // #CFCABF
    } else {
        Color::from_rgb(0.235, 0.235, 0.263) // #3C3C43
    }
}

// =========================================================================
// Surfaces & Cards
// =========================================================================

/// Root window canvas (`#0E0E10` dark / `#F5F4F1` light).
/// Native OS compositor applies window translucency + frosted blur cleanly over this canvas.
pub fn app_surface(theme: &Theme, _opacity: f32) -> container::Style {
    let bg = if is_light(theme) {
        Color::from_rgb(0.961, 0.957, 0.945) // #F5F4F1
    } else {
        Color::from_rgb(0.055, 0.055, 0.063) // #0E0E10
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

/// Left navigation rail surface.
pub fn rail_surface(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.937, 0.929, 0.910) // #EFECE8
    } else {
        Color::from_rgb(0.067, 0.067, 0.078) // #111114
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

/// Elevated Usque instrument card (`18px` corner radius + crisp `1px` hairline border).
pub fn card(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::WHITE
    } else {
        Color::from_rgb(0.090, 0.090, 0.106) // #17171B
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 18.0.into(),
        },
        ..Default::default()
    }
}

/// Nested inset card (`12px` radius) inside a section or modal.
pub fn sub_card(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.976, 0.973, 0.961) // #F9F8F5
    } else {
        Color::from_rgb(0.071, 0.071, 0.082) // #121215
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

/// Compact rounded square icon badge (`8px` radius) used in TUN / System Proxy / GeoShield rows.
pub fn icon_badge(theme: &Theme, active: bool) -> container::Style {
    let light = is_light(theme);
    let (bg, border) = if active {
        (
            accent_soft(light),
            Color::from_rgba(accent(light).r, accent(light).g, accent(light).b, 0.35),
        )
    } else if light {
        (Color::from_rgb(0.949, 0.941, 0.922), hairline(true))
    } else {
        (Color::from_rgb(0.125, 0.125, 0.145), hairline(false))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 7.0.into(),
        },
        ..Default::default()
    }
}

/// Soft pill chip (e.g. protocol / core / GeoShield status chip).
pub fn status_chip(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(
            color.r, color.g, color.b, 0.14,
        ))),
        border: Border {
            color: Color::from_rgba(color.r, color.g, color.b, 0.42),
            width: 1.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_surface(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::WHITE
    } else {
        Color::from_rgb(0.086, 0.086, 0.102) // #16161A
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 14.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_header(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.957, 0.953, 0.937)
    } else {
        Color::from_rgb(0.114, 0.114, 0.133)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn sub_info_bar(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.937, 0.973, 0.996)
    } else {
        Color::from_rgb(0.075, 0.114, 0.145)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn progress_track(theme: &Theme) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.890, 0.878, 0.847)
    } else {
        Color::from_rgb(0.145, 0.145, 0.165)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn progress_fill(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_row(
    theme: &Theme,
    idx: usize,
    selected: bool,
    running_this: bool,
    _opacity: f32,
) -> container::Style {
    let light = is_light(theme);
    let bg = if running_this {
        if light {
            Color::from_rgb(0.894, 0.965, 0.929)
        } else {
            Color::from_rgb(0.075, 0.184, 0.137)
        }
    } else if selected {
        if light {
            Color::from_rgb(0.910, 0.961, 0.996)
        } else {
            Color::from_rgb(0.051, 0.141, 0.204)
        }
    } else if idx % 2 == 0 {
        if light {
            Color::WHITE
        } else {
            Color::from_rgb(0.086, 0.086, 0.102)
        }
    } else if light {
        Color::from_rgb(0.976, 0.973, 0.961)
    } else {
        Color::from_rgb(0.102, 0.102, 0.120)
    };

    let border_color = if running_this {
        success(light)
    } else if selected {
        accent(light)
    } else {
        Color::from_rgba(
            hairline(light).r,
            hairline(light).g,
            hairline(light).b,
            0.55,
        )
    };

    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_color,
            width: if running_this || selected { 1.0 } else { 0.5 },
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn terminal_box(theme: &Theme, _opacity: f32) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.973, 0.969, 0.957)
    } else {
        Color::from_rgb(0.067, 0.067, 0.078)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline(light),
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn unlock_badge(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(
            color.r, color.g, color.b, 0.16,
        ))),
        border: Border {
            color: Color::from_rgba(color.r, color.g, color.b, 0.65),
            width: 1.0,
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

pub fn popup_menu(theme: &Theme) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::WHITE
    } else {
        Color::from_rgb(0.114, 0.114, 0.133)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline_strong(light),
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn modal_backdrop(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.62))),
        ..Default::default()
    }
}

pub fn modal_card(theme: &Theme) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::WHITE
    } else {
        Color::from_rgb(0.102, 0.102, 0.118)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: hairline_strong(light),
            width: 1.0,
            radius: 18.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn selected_card(theme: &Theme) -> container::Style {
    let light = is_light(theme);
    let bg = if light {
        Color::from_rgb(0.910, 0.965, 0.996)
    } else {
        Color::from_rgb(0.055, 0.133, 0.192)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: accent(light),
            width: 1.25,
            radius: 14.0.into(),
        },
        ..Default::default()
    }
}

// =========================================================================
// Buttons & Controls
// =========================================================================

/// Left navigation rail destination item (matches Usque's warm Ember active highlight).
pub fn nav_rail_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        accent_soft(light)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.898, 0.890, 0.867)
                } else {
                    Color::from_rgb(0.125, 0.125, 0.145)
                }
            }
            _ => Color::TRANSPARENT,
        }
    };
    let text_color = if active {
        text_primary(light)
    } else {
        text_muted(light)
    };
    let border_col = if active {
        Color::from_rgba(accent(light).r, accent(light).g, accent(light).b, 0.28)
    } else {
        Color::TRANSPARENT
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: if active { 1.0 } else { 0.0 },
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Zero-chrome transparent button wrapper for custom canvas widgets (Hero Ring, Pill Switches).
pub fn transparent_button(_theme: &Theme, _status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: Color::WHITE,
        border: Border::default(),
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Warm Ember text link button (`Manage proxies >`, `Switch server >`).
pub fn link_button(theme: &Theme, status: button::Status) -> button::Style {
    let light = is_light(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => accent_soft(light),
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: accent(light),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Primary Sky Blue CTA button or secondary subtle instrument pill.
pub fn action_pill(theme: &Theme, status: button::Status, accent_on: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if accent_on {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.012, 0.412, 0.631) // #0369A1
                } else {
                    Color::from_rgb(0.361, 0.800, 0.976) // #5CCCF9
                }
            }
            _ => accent(light),
        }
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.910, 0.902, 0.878)
                } else {
                    Color::from_rgb(0.180, 0.180, 0.208)
                }
            }
            _ => {
                if light {
                    Color::from_rgb(0.957, 0.953, 0.937)
                } else {
                    Color::from_rgb(0.133, 0.133, 0.153)
                }
            }
        }
    };
    let text_color = if accent_on {
        if light {
            Color::WHITE
        } else {
            Color::from_rgb(0.024, 0.118, 0.180) // Deep midnight sky ink
        }
    } else {
        text_primary(light)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: if accent_on {
                Color::TRANSPARENT
            } else {
                hairline_strong(light)
            },
            width: if accent_on { 0.0 } else { 1.0 },
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Segmented tab / group tab button with Usque Ember highlight when active.
pub fn tab_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        accent_soft(light)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.918, 0.910, 0.886)
                } else {
                    Color::from_rgb(0.141, 0.141, 0.161)
                }
            }
            _ => {
                if light {
                    Color::from_rgb(0.961, 0.957, 0.945)
                } else {
                    Color::from_rgb(0.102, 0.102, 0.118)
                }
            }
        }
    };
    let text_color = if active {
        accent(light)
    } else {
        text_muted(light)
    };
    let border_col = if active {
        Color::from_rgba(accent(light).r, accent(light).g, accent(light).b, 0.45)
    } else {
        hairline(light)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Compact pill selector (`1m`, `2m`, `5m`, `10m`, log filters, quick profiles).
pub fn range_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        accent_soft(light)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.910, 0.902, 0.878)
                } else {
                    Color::from_rgb(0.155, 0.155, 0.180)
                }
            }
            _ => Color::TRANSPARENT,
        }
    };
    let text_color = if active {
        accent(light)
    } else {
        text_muted(light)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: if active {
                Color::from_rgba(accent(light).r, accent(light).g, accent(light).b, 0.50)
            } else {
                hairline(light)
            },
            width: 1.0,
            radius: 9.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Menu item inside floating context menus and group dropdowns.
pub fn menu_item(theme: &Theme, status: button::Status, danger_item: bool) -> button::Style {
    let light = is_light(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if danger_item {
                Color::from_rgba(danger(light).r, danger(light).g, danger(light).b, 0.22)
            } else {
                accent_soft(light)
            }
        }
        _ => Color::TRANSPARENT,
    };
    let text_color = if danger_item {
        danger(light)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => accent(light),
            _ => text_primary(light),
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Interactive row strip inside a card (e.g. `Connection details >` footer inside Hero Card).
pub fn card_footer_button(theme: &Theme, status: button::Status) -> button::Style {
    let light = is_light(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if light {
                Color::from_rgb(0.957, 0.953, 0.937)
            } else {
                Color::from_rgb(0.125, 0.125, 0.145)
            }
        }
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: text_primary(light),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}
