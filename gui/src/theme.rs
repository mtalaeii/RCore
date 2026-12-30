//! Throne 1.4.1 / KDE Breeze Dark & Light visual styling for `rcore-gui` (Iced 0.14).
//! Crisp charcoal matte surfaces (`#1B1E20`, `#232629`, `#151719`), subtle 1px borders,
//! raised toolbar buttons, flat group/bottom tabs, floating dropdown & context menus,
//! and clean table row highlights.

use iced::widget::{button, container};
use iced::{Background, Border, Color, Shadow, Theme};

fn is_light(theme: &Theme) -> bool {
    matches!(theme, Theme::Light)
}

fn clamp_alpha(_opacity: f32, _mult: f32) -> f32 {
    // Window-level translucency is applied cleanly by the native OS compositor
    // (Wayland wp_alpha_modifier_v1 / X11 _NET_WM_WINDOW_OPACITY / Win32 WS_EX_LAYERED),
    // keeping tiny-skia text and surfaces razor sharp without dark-blending artifacts.
    1.0
}

pub fn app_surface(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.96);
    let bg = if is_light(theme) {
        Color::from_rgba(0.94, 0.95, 0.96, a)
    } else {
        Color::from_rgba(0.095, 0.106, 0.118, a) // Translucent Throne charcoal glass
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

pub fn toolbar_surface(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.92);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(0.96, 0.97, 0.98, a), Color::from_rgba(0.75, 0.78, 0.82, 0.75))
    } else {
        (Color::from_rgba(0.130, 0.142, 0.156, a), Color::from_rgba(0.26, 0.28, 0.31, 0.70))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_surface(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.72);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(1.0, 1.0, 1.0, a), Color::from_rgba(0.75, 0.78, 0.82, 0.75))
    } else {
        (Color::from_rgba(0.075, 0.084, 0.094, a), Color::from_rgba(0.26, 0.28, 0.31, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

pub fn panel(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.82);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(1.0, 1.0, 1.0, a), Color::from_rgba(0.76, 0.79, 0.84, 0.75))
    } else {
        (Color::from_rgba(0.112, 0.124, 0.138, a), Color::from_rgba(0.26, 0.28, 0.31, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

pub fn status_bar(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.92);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(0.93, 0.94, 0.96, a), Color::from_rgba(0.76, 0.79, 0.84, 0.75))
    } else {
        (Color::from_rgba(0.114, 0.125, 0.138, a), Color::from_rgba(0.24, 0.26, 0.29, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_header(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.92);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(0.92, 0.93, 0.95, a), Color::from_rgba(0.76, 0.79, 0.84, 0.75))
    } else {
        (Color::from_rgba(0.145, 0.160, 0.178, a), Color::from_rgba(0.26, 0.28, 0.31, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

/// Throne-style subscription info banner directly above the server table header.
pub fn sub_info_bar(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.88);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(0.95, 0.96, 0.98, a), Color::from_rgba(0.76, 0.79, 0.84, 0.75))
    } else {
        (Color::from_rgba(0.120, 0.132, 0.146, a), Color::from_rgba(0.26, 0.28, 0.31, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn progress_track(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.86, 0.88, 0.91), Color::from_rgb(0.74, 0.77, 0.82))
    } else {
        (Color::from_rgb(0.086, 0.094, 0.104), Color::from_rgb(0.255, 0.275, 0.298))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 3.0.into(),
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
            radius: 2.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_row(
    theme: &Theme,
    idx: usize,
    selected: bool,
    running_this: bool,
    opacity: f32,
) -> container::Style {
    let light = is_light(theme);
    let a_row = clamp_alpha(opacity, 0.56);
    let a_hi = clamp_alpha(opacity, 0.82);
    let bg = if running_this {
        if light {
            Color::from_rgba(0.84, 0.95, 0.88, a_hi)
        } else {
            Color::from_rgba(0.102, 0.245, 0.175, a_hi)
        }
    } else if selected {
        if light {
            Color::from_rgba(0.82, 0.90, 0.98, a_hi)
        } else {
            Color::from_rgba(0.145, 0.295, 0.440, a_hi)
        }
    } else if idx % 2 == 0 {
        if light {
            Color::from_rgba(1.0, 1.0, 1.0, a_row)
        } else {
            Color::from_rgba(0.086, 0.094, 0.106, a_row)
        }
    } else if light {
        Color::from_rgba(0.95, 0.96, 0.98, a_row)
    } else {
        Color::from_rgba(0.115, 0.126, 0.140, a_row)
    };

    let border_color = if running_this {
        Color::from_rgb(0.22, 0.78, 0.44)
    } else if selected {
        Color::from_rgb(0.24, 0.56, 0.88)
    } else if light {
        Color::from_rgba(0.85, 0.87, 0.90, 0.50)
    } else {
        Color::from_rgba(0.20, 0.22, 0.25, 0.45)
    };

    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn terminal_box(theme: &Theme, opacity: f32) -> container::Style {
    let a = clamp_alpha(opacity, 0.76);
    let (bg, border) = if is_light(theme) {
        (Color::from_rgba(0.97, 0.97, 0.98, a), Color::from_rgba(0.76, 0.79, 0.84, 0.75))
    } else {
        (Color::from_rgba(0.068, 0.075, 0.084, a), Color::from_rgba(0.24, 0.26, 0.29, 0.65))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    }
}

/// Compact pill badge for unlocked AI / streaming services (GPT, CLD, GEM, YT, NF, SPT, TT, GH).
pub fn unlock_badge(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(
            color.r, color.g, color.b, 0.20,
        ))),
        border: Border {
            color: Color::from_rgba(color.r, color.g, color.b, 0.75),
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

pub fn popup_menu(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.98, 0.98, 0.99), Color::from_rgb(0.62, 0.66, 0.72))
    } else {
        (Color::from_rgb(0.118, 0.130, 0.145), Color::from_rgb(0.320, 0.350, 0.388))
    };
    // Avoid `Shadow` blur_radius > 0 on `tiny-skia`: iced_tiny_skia composites blurred
    // container shadows over stacked popups on damage redraws.
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.5,
            radius: 5.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn modal_backdrop(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.58))),
        ..Default::default()
    }
}

pub fn modal_card(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::WHITE, Color::from_rgb(0.62, 0.66, 0.72))
    } else {
        (Color::from_rgb(0.133, 0.145, 0.157), Color::from_rgb(0.340, 0.370, 0.405))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.5,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn selected_card(theme: &Theme) -> container::Style {
    let bg = if is_light(theme) {
        Color::from_rgb(0.92, 0.98, 0.94)
    } else {
        Color::from_rgb(0.102, 0.175, 0.145)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: Color::from_rgb(0.22, 0.78, 0.44),
            width: 1.5,
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

/// Throne raised top-toolbar button (`Program ▾`, `Settings ▾`, `Groups ▾`, `Routing ▾`, `Tools ▾`).
pub fn toolbar_button(theme: &Theme, status: button::Status, open: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if open {
        if light {
            Color::from_rgb(0.80, 0.87, 0.96)
        } else {
            Color::from_rgb(0.165, 0.290, 0.430)
        }
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.87, 0.89, 0.92)
                } else {
                    Color::from_rgb(0.227, 0.247, 0.270)
                }
            }
            _ => {
                if light {
                    Color::from_rgb(0.93, 0.94, 0.96)
                } else {
                    Color::from_rgb(0.180, 0.196, 0.212) // #2E3236
                }
            }
        }
    };
    let border_col = if open {
        Color::from_rgb(0.24, 0.56, 0.88)
    } else if light {
        Color::from_rgb(0.76, 0.79, 0.84)
    } else {
        Color::from_rgb(0.275, 0.298, 0.325)
    };
    let text_color = if light {
        Color::from_rgb(0.12, 0.14, 0.18)
    } else {
        Color::from_rgb(0.90, 0.92, 0.95)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: 1.0,
            radius: 5.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Balanced Start (emerald) / Stop (coral) toolbar button matching `toolbar_button` geometry.
pub fn power_button(theme: &Theme, status: button::Status, running: bool) -> button::Style {
    let light = is_light(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if running {
                if light {
                    Color::from_rgb(0.96, 0.84, 0.85)
                } else {
                    Color::from_rgb(0.32, 0.16, 0.18)
                }
            } else if light {
                Color::from_rgb(0.82, 0.94, 0.86)
            } else {
                Color::from_rgb(0.14, 0.28, 0.19)
            }
        }
        _ => {
            if running {
                if light {
                    Color::from_rgb(0.97, 0.90, 0.91)
                } else {
                    Color::from_rgb(0.24, 0.15, 0.17)
                }
            } else if light {
                Color::from_rgb(0.88, 0.96, 0.90)
            } else {
                Color::from_rgb(0.13, 0.22, 0.17)
            }
        }
    };
    let border_col = if running {
        Color::from_rgb(0.88, 0.34, 0.36)
    } else {
        Color::from_rgb(0.22, 0.76, 0.40)
    };
    let text_color = if light {
        Color::from_rgb(0.12, 0.14, 0.18)
    } else {
        Color::from_rgb(0.92, 0.95, 0.97)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: 1.0,
            radius: 5.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Flat tab button for Group tabs (`Default`, `Nima`, ...) and bottom tabs (`Logs`, `Diagnostics`, `Traffic Graph`).
pub fn tab_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        if light {
            Color::WHITE
        } else {
            Color::from_rgb(0.180, 0.196, 0.212)
        }
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.88, 0.90, 0.93)
                } else {
                    Color::from_rgb(0.155, 0.169, 0.184)
                }
            }
            _ => {
                if light {
                    Color::from_rgb(0.93, 0.94, 0.96)
                } else {
                    Color::from_rgb(0.125, 0.137, 0.149)
                }
            }
        }
    };
    let text_color = if active {
        if light {
            Color::from_rgb(0.08, 0.10, 0.14)
        } else {
            Color::WHITE
        }
    } else if light {
        Color::from_rgb(0.32, 0.36, 0.42)
    } else {
        Color::from_rgb(0.72, 0.76, 0.80)
    };
    let border_col = if active {
        if light {
            Color::from_rgb(0.65, 0.70, 0.78)
        } else {
            Color::from_rgb(0.30, 0.33, 0.36)
        }
    } else if light {
        Color::from_rgb(0.82, 0.84, 0.88)
    } else {
        Color::from_rgb(0.20, 0.215, 0.231)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: border_col,
            width: 1.0,
            radius: 3.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Time-range pill button (`1m`, `2m`, `5m`, `10m`) in Throne's Traffic Graph panel.
pub fn range_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        Color::from_rgb(0.165, 0.365, 0.560)
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.86, 0.89, 0.94)
                } else {
                    Color::from_rgb(0.20, 0.22, 0.24)
                }
            }
            _ => Color::TRANSPARENT,
        }
    };
    let text_color = if active {
        Color::WHITE
    } else if light {
        Color::from_rgb(0.22, 0.26, 0.32)
    } else {
        Color::from_rgb(0.75, 0.79, 0.84)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: if active {
                Color::from_rgb(0.24, 0.56, 0.88)
            } else if light {
                Color::from_rgb(0.78, 0.80, 0.85)
            } else {
                Color::from_rgb(0.25, 0.27, 0.30)
            },
            width: 1.0,
            radius: 4.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Menu item button inside Throne's floating dropdowns and row context menu.
pub fn menu_item(theme: &Theme, status: button::Status, danger: bool) -> button::Style {
    let light = is_light(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if danger {
                Color::from_rgb(0.55, 0.18, 0.20)
            } else if light {
                Color::from_rgb(0.82, 0.90, 0.98)
            } else {
                Color::from_rgb(0.165, 0.310, 0.455) // KDE Breeze hover highlight
            }
        }
        _ => Color::TRANSPARENT,
    };
    let text_color = match status {
        button::Status::Hovered | button::Status::Pressed if danger => Color::WHITE,
        _ if danger => Color::from_rgb(0.95, 0.46, 0.46),
        _ if light => Color::from_rgb(0.12, 0.14, 0.18),
        _ => Color::from_rgb(0.90, 0.92, 0.95),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 3.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Compact inline action pill in the selected-row quick action strip.
pub fn action_pill(theme: &Theme, status: button::Status, accent: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if accent {
        match status {
            button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.18, 0.62, 0.34),
            _ => Color::from_rgb(0.14, 0.50, 0.28),
        }
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.84, 0.87, 0.92)
                } else {
                    Color::from_rgb(0.24, 0.26, 0.29)
                }
            }
            _ => {
                if light {
                    Color::from_rgb(0.92, 0.93, 0.95)
                } else {
                    Color::from_rgb(0.175, 0.192, 0.208)
                }
            }
        }
    };
    let text_color = if accent {
        Color::WHITE
    } else if light {
        Color::from_rgb(0.14, 0.16, 0.20)
    } else {
        Color::from_rgb(0.86, 0.89, 0.92)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: if accent {
                Color::from_rgb(0.22, 0.78, 0.44)
            } else if light {
                Color::from_rgb(0.76, 0.79, 0.84)
            } else {
                Color::from_rgb(0.26, 0.28, 0.31)
            },
            width: 1.0,
            radius: 4.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}
