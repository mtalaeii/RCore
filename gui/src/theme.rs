//! Custom visual styling helpers giving `rcore-gui` a polished
//! Throne + NekoRay + v2rayN desktop appearance (obsidian surfaces, subtle
//! borders, zebra table rows, protocol chips, and dark terminal console).

use iced::widget::{button, container};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

fn is_light(theme: &Theme) -> bool {
    matches!(theme, Theme::Light)
}

pub fn app_surface(theme: &Theme) -> container::Style {
    let bg = if is_light(theme) {
        Color::from_rgb(0.94, 0.95, 0.97)
    } else {
        Color::from_rgb(0.063, 0.078, 0.110) // #10141C obsidian
    };
    container::Style {
        background: Some(Background::Color(bg)),
        ..Default::default()
    }
}

pub fn sidebar(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.97, 0.98, 0.99), Color::from_rgb(0.84, 0.87, 0.92))
    } else {
        (Color::from_rgb(0.078, 0.098, 0.137), Color::from_rgb(0.145, 0.184, 0.255))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn panel(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::WHITE, Color::from_rgb(0.84, 0.87, 0.92))
    } else {
        (Color::from_rgb(0.090, 0.114, 0.157), Color::from_rgb(0.157, 0.200, 0.278))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if is_light(theme) { 0.06 } else { 0.22 }),
            offset: Vector::new(0.0, 2.0),
            blur_radius: 8.0,
        },
        ..Default::default()
    }
}

pub fn selected_card(theme: &Theme) -> container::Style {
    let bg = if is_light(theme) {
        Color::from_rgb(0.93, 0.98, 0.96)
    } else {
        Color::from_rgb(0.085, 0.145, 0.145)
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: Color::from_rgb(0.20, 0.83, 0.60),
            width: 1.5,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn terminal_box(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.95, 0.96, 0.98), Color::from_rgb(0.82, 0.85, 0.90))
    } else {
        (Color::from_rgb(0.047, 0.059, 0.082), Color::from_rgb(0.145, 0.184, 0.255))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_header(theme: &Theme) -> container::Style {
    let (bg, border) = if is_light(theme) {
        (Color::from_rgb(0.92, 0.94, 0.97), Color::from_rgb(0.82, 0.85, 0.90))
    } else {
        (Color::from_rgb(0.114, 0.145, 0.200), Color::from_rgb(0.175, 0.220, 0.305))
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

pub fn table_row(theme: &Theme, idx: usize, selected: bool, connected: bool) -> container::Style {
    let light = is_light(theme);
    let bg = if selected && connected {
        if light {
            Color::from_rgb(0.88, 0.97, 0.93)
        } else {
            Color::from_rgb(0.082, 0.165, 0.145)
        }
    } else if selected {
        if light {
            Color::from_rgb(0.90, 0.94, 1.0)
        } else {
            Color::from_rgb(0.115, 0.160, 0.245)
        }
    } else if idx % 2 == 0 {
        if light {
            Color::from_rgb(0.985, 0.99, 1.0)
        } else {
            Color::from_rgb(0.082, 0.102, 0.141)
        }
    } else if light {
        Color::from_rgb(0.955, 0.965, 0.98)
    } else {
        Color::from_rgb(0.098, 0.122, 0.169)
    };

    let border_color = if selected && connected {
        Color::from_rgb(0.20, 0.83, 0.60)
    } else if selected {
        Color::from_rgb(0.38, 0.65, 0.98)
    } else {
        Color::TRANSPARENT
    };

    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_color,
            width: if selected { 1.0 } else { 0.0 },
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

pub fn protocol_chip(proto: &str) -> container::Style {
    let (bg, border) = match proto.to_ascii_lowercase().as_str() {
        "vless" => (
            Color::from_rgba(0.55, 0.36, 0.96, 0.20),
            Color::from_rgba(0.65, 0.48, 0.98, 0.65),
        ),
        "vmess" => (
            Color::from_rgba(0.23, 0.51, 0.96, 0.20),
            Color::from_rgba(0.38, 0.65, 0.98, 0.65),
        ),
        "trojan" => (
            Color::from_rgba(0.96, 0.62, 0.04, 0.20),
            Color::from_rgba(0.98, 0.75, 0.14, 0.65),
        ),
        "ss" | "shadowsocks" => (
            Color::from_rgba(0.08, 0.72, 0.65, 0.20),
            Color::from_rgba(0.18, 0.83, 0.75, 0.65),
        ),
        "wireguard" | "wg" => (
            Color::from_rgba(0.13, 0.77, 0.37, 0.20),
            Color::from_rgba(0.29, 0.87, 0.50, 0.65),
        ),
        "hysteria2" | "hy2" => (
            Color::from_rgba(0.96, 0.25, 0.37, 0.20),
            Color::from_rgba(0.98, 0.44, 0.52, 0.65),
        ),
        _ => (
            Color::from_rgba(0.58, 0.64, 0.72, 0.20),
            Color::from_rgba(0.58, 0.64, 0.72, 0.55),
        ),
    };
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..Default::default()
    }
}

pub fn nav_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let light = is_light(theme);
    let bg = if active {
        if light {
            Color::from_rgb(0.23, 0.51, 0.96)
        } else {
            Color::from_rgb(0.18, 0.34, 0.62)
        }
    } else {
        match status {
            button::Status::Hovered | button::Status::Pressed => {
                if light {
                    Color::from_rgb(0.88, 0.91, 0.96)
                } else {
                    Color::from_rgb(0.13, 0.17, 0.24)
                }
            }
            _ => Color::TRANSPARENT,
        }
    };
    let text_color = if active {
        Color::WHITE
    } else if light {
        Color::from_rgb(0.15, 0.20, 0.28)
    } else {
        Color::from_rgb(0.78, 0.83, 0.91)
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: if active {
                Color::from_rgb(0.38, 0.65, 0.98)
            } else {
                Color::TRANSPARENT
            },
            width: if active { 1.0 } else { 0.0 },
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
    }
}
