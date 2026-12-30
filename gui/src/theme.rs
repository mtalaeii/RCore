//! Throne 1.4.1 / KDE Breeze Dark & Light visual styling for `rcore-gui` (Iced 0.14).
//! Crisp charcoal matte surfaces (`#1B1E20`, `#232629`, `#151719`), subtle 1px borders,
//! raised toolbar buttons, flat group/bottom tabs, floating dropdown & context menus,
//! and clean table row highlights.

use iced::widget::{button, container};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

fn is_light(theme: &Theme) -> bool {
    matches!(theme, Theme::Light)
}

pub fn app_surface(theme: &Theme) -> container::Style {
    let bg = if is_light(theme) {
        Color::from_rgb(0.94, 0.95, 0.96)
    } else {
        Color::from_rgb(0.106, 0.118, 0.125) // #1B1E20 Throne matte charcoal
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

pub fn toolbar_surface(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.96, 0.97, 0.98), Color::from_rgb(0.80, 0.82, 0.85))
    } else {
        (Color::from_rgb(0.137, 0.149, 0.161), Color::from_rgb(0.220, 0.235, 0.251)) // #232629 / #383C40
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

pub fn table_surface(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::WHITE, Color::from_rgb(0.78, 0.80, 0.84))
    } else {
        (Color::from_rgb(0.082, 0.090, 0.098), Color::from_rgb(0.220, 0.235, 0.251)) // #151719
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 2.0.into(),
        },
        ..Default::default()
    }
}

pub fn panel(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::WHITE, Color::from_rgb(0.78, 0.80, 0.84))
    } else {
        (Color::from_rgb(0.118, 0.129, 0.141), Color::from_rgb(0.220, 0.235, 0.251)) // #1E2124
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

pub fn status_bar(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.93, 0.94, 0.96), Color::from_rgb(0.78, 0.80, 0.84))
    } else {
        (Color::from_rgb(0.122, 0.133, 0.145), Color::from_rgb(0.200, 0.215, 0.231))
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

pub fn table_header(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.92, 0.93, 0.95), Color::from_rgb(0.78, 0.80, 0.84))
    } else {
        (Color::from_rgb(0.149, 0.165, 0.180), Color::from_rgb(0.235, 0.251, 0.270)) // #262A2E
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
pub fn sub_info_bar(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.95, 0.96, 0.98), Color::from_rgb(0.78, 0.80, 0.84))
    } else {
        (Color::from_rgb(0.125, 0.137, 0.149), Color::from_rgb(0.220, 0.235, 0.251)) // #202326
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

pub fn table_row(theme: &Theme, idx: usize, selected: bool, running_this: bool) -> container::Style {
    let light = is_light(theme);
    let bg = if running_this {
        if light {
            Color::from_rgb(0.84, 0.95, 0.88)
        } else {
            Color::from_rgb(0.102, 0.215, 0.155) // subtle active green
        }
    } else if selected {
        if light {
            Color::from_rgb(0.82, 0.90, 0.98)
        } else {
            Color::from_rgb(0.145, 0.275, 0.410) // KDE Breeze Dark selection blue
        }
    } else if idx % 2 == 0 {
        if light {
            Color::WHITE
        } else {
            Color::from_rgb(0.086, 0.094, 0.102)
        }
    } else if light {
        Color::from_rgb(0.965, 0.970, 0.978)
    } else {
        Color::from_rgb(0.102, 0.112, 0.122)
    };

    let border_color = if running_this {
        Color::from_rgb(0.22, 0.78, 0.44)
    } else if selected {
        Color::from_rgb(0.24, 0.56, 0.88)
    } else if light {
        Color::from_rgb(0.90, 0.91, 0.93)
    } else {
        Color::from_rgb(0.145, 0.157, 0.173)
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

pub fn terminal_box(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.97, 0.97, 0.98), Color::from_rgb(0.80, 0.82, 0.85))
    } else {
        (Color::from_rgb(0.075, 0.082, 0.090), Color::from_rgb(0.200, 0.215, 0.231))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 2.0.into(),
        },
        ..Default::default()
    }
}

pub fn popup_menu(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.98, 0.98, 0.99), Color::from_rgb(0.72, 0.75, 0.80))
    } else {
        (Color::from_rgb(0.110, 0.122, 0.133), Color::from_rgb(0.255, 0.275, 0.298))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 5.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.55),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 14.0,
        },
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
        (Color::WHITE, Color::from_rgb(0.72, 0.75, 0.80))
    } else {
        (Color::from_rgb(0.133, 0.145, 0.157), Color::from_rgb(0.275, 0.298, 0.325))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.65),
            offset: Vector::new(0.0, 8.0),
            blur_radius: 24.0,
        },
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

/// Throne circular Start (green) / Stop (red) button in the toolbar.
pub fn power_button(theme: &Theme, status: button::Status, running: bool) -> button::Style {
    let light = is_light(theme);
    let base_bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            if running {
                Color::from_rgb(0.45, 0.16, 0.18)
            } else {
                Color::from_rgb(0.15, 0.36, 0.20)
            }
        }
        _ => {
            if light {
                Color::from_rgb(0.90, 0.92, 0.95)
            } else {
                Color::from_rgb(0.185, 0.200, 0.220)
            }
        }
    };
    let ring = if running {
        Color::from_rgb(0.90, 0.32, 0.32)
    } else {
        Color::from_rgb(0.20, 0.76, 0.32)
    };
    button::Style {
        background: Some(Background::Color(base_bg)),
        text_color: ring,
        border: Border {
            color: ring,
            width: 2.0,
            radius: 22.0.into(),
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
