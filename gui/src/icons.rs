//! Usque-inspired minimalist vector icons, Ember pill switches, and Hero Connection Ring
//! rendered purely via `iced::widget::canvas` (`tiny-skia` anti-aliased strokes, zero font/SVG deps).

use std::f32::consts::TAU;

use iced::mouse;
use iced::widget::canvas::stroke::{LineCap, LineJoin, Style as StrokeStyle};
use iced::widget::canvas::{self, Frame, Path, Program, Stroke};
use iced::{Color, Element, Length, Pixels, Point, Rectangle, Renderer, Size, Theme};

use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavGlyph {
    Brand,
    Home,
    Profiles,
    Activity,
    Proxy,
    Settings,
    Tun,
    SysProxy,
    Shield,
    Details,
    Filter,
}

struct VectorIconCanvas {
    glyph: NavGlyph,
    color: Color,
}

impl<Message> Program<Message> for VectorIconCanvas {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let sx = bounds.width / 24.0;
        let sy = bounds.height / 24.0;
        let s = sx.min(sy);
        let pt = |x: f32, y: f32| Point::new(x * sx, y * sy);
        let stroke = |col: Color, width: f32| Stroke {
            style: StrokeStyle::Solid(col),
            width: width * s,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        let col = self.color;

        match self.glyph {
            NavGlyph::Brand => {
                // Minimalist Usque-inspired Ember ring + inner shield spark
                frame.stroke(&Path::circle(pt(12.0, 12.0), 9.2 * s), stroke(col, 2.2));
                let inner = Path::new(|b| {
                    b.move_to(pt(8.0, 9.2));
                    b.line_to(pt(12.0, 16.4));
                    b.line_to(pt(16.0, 9.2));
                });
                frame.stroke(&inner, stroke(col, 2.2));
                frame.fill(&Path::circle(pt(12.0, 7.2), 1.6 * s), col);
            }
            NavGlyph::Home => {
                // Crisp Lucide-style house outline
                let roof = Path::new(|b| {
                    b.move_to(pt(3.5, 11.2));
                    b.line_to(pt(12.0, 4.2));
                    b.line_to(pt(20.5, 11.2));
                });
                let walls = Path::new(|b| {
                    b.move_to(pt(5.8, 10.2));
                    b.line_to(pt(5.8, 19.2));
                    b.line_to(pt(18.2, 19.2));
                    b.line_to(pt(18.2, 10.2));
                });
                let door = Path::new(|b| {
                    b.move_to(pt(9.8, 19.2));
                    b.line_to(pt(9.8, 13.8));
                    b.line_to(pt(14.2, 13.8));
                    b.line_to(pt(14.2, 19.2));
                });
                frame.stroke(&roof, stroke(col, 1.9));
                frame.stroke(&walls, stroke(col, 1.9));
                frame.stroke(&door, stroke(col, 1.7));
            }
            NavGlyph::Profiles => {
                // Stacked layers (matching Usque Profiles icon)
                let top = Path::new(|b| {
                    b.move_to(pt(12.0, 4.2));
                    b.line_to(pt(20.2, 8.6));
                    b.line_to(pt(12.0, 13.0));
                    b.line_to(pt(3.8, 8.6));
                    b.close();
                });
                let mid = Path::new(|b| {
                    b.move_to(pt(3.8, 12.6));
                    b.line_to(pt(12.0, 16.8));
                    b.line_to(pt(20.2, 12.6));
                });
                let bot = Path::new(|b| {
                    b.move_to(pt(3.8, 16.2));
                    b.line_to(pt(12.0, 20.4));
                    b.line_to(pt(20.2, 16.2));
                });
                frame.stroke(&top, stroke(col, 1.8));
                frame.stroke(&mid, stroke(col, 1.8));
                frame.stroke(&bot, stroke(col, 1.8));
            }
            NavGlyph::Activity => {
                // Sleek pulse / telemetry waveform
                let wave = Path::new(|b| {
                    b.move_to(pt(3.2, 12.5));
                    b.line_to(pt(7.2, 12.5));
                    b.line_to(pt(9.6, 5.8));
                    b.line_to(pt(14.2, 18.4));
                    b.line_to(pt(16.8, 12.5));
                    b.line_to(pt(20.8, 12.5));
                });
                frame.stroke(&wave, stroke(col, 2.0));
            }
            NavGlyph::Proxy => {
                // Branching nodes (matching Usque Proxy / Routing icon)
                frame.stroke(&Path::circle(pt(6.2, 6.5), 2.3 * s), stroke(col, 1.8));
                frame.stroke(&Path::circle(pt(17.8, 6.5), 2.3 * s), stroke(col, 1.8));
                frame.stroke(&Path::circle(pt(12.0, 18.0), 2.3 * s), stroke(col, 1.8));
                let link1 = Path::new(|b| {
                    b.move_to(pt(7.4, 8.6));
                    b.line_to(pt(11.0, 15.8));
                });
                let link2 = Path::new(|b| {
                    b.move_to(pt(16.6, 8.6));
                    b.line_to(pt(13.0, 15.8));
                });
                frame.stroke(&link1, stroke(col, 1.8));
                frame.stroke(&link2, stroke(col, 1.8));
            }
            NavGlyph::Settings => {
                // Crisp gear icon (inner circle + 8 radial teeth)
                frame.stroke(&Path::circle(pt(12.0, 12.0), 3.3 * s), stroke(col, 1.8));
                frame.stroke(&Path::circle(pt(12.0, 12.0), 6.8 * s), stroke(col, 1.7));
                for i in 0..8 {
                    let a = (i as f32) * (TAU / 8.0);
                    let x0 = 12.0 + a.cos() * 6.8;
                    let y0 = 12.0 + a.sin() * 6.8;
                    let x1 = 12.0 + a.cos() * 9.5;
                    let y1 = 12.0 + a.sin() * 9.5;
                    frame.stroke(&Path::line(pt(x0, y0), pt(x1, y1)), stroke(col, 2.1));
                }
            }
            NavGlyph::Tun => {
                // Network interface / RJ45 tunnel port (matches Usque TUN icon!)
                let box_p = Path::new(|b| {
                    b.move_to(pt(4.5, 5.5));
                    b.line_to(pt(19.5, 5.5));
                    b.line_to(pt(19.5, 16.5));
                    b.line_to(pt(15.5, 16.5));
                    b.line_to(pt(15.5, 19.0));
                    b.line_to(pt(8.5, 19.0));
                    b.line_to(pt(8.5, 16.5));
                    b.line_to(pt(4.5, 16.5));
                    b.close();
                });
                frame.stroke(&box_p, stroke(col, 1.8));
                for px in [8.2f32, 10.7, 13.3, 15.8] {
                    frame.stroke(&Path::line(pt(px, 5.8), pt(px, 9.6)), stroke(col, 1.6));
                }
            }
            NavGlyph::SysProxy => {
                // Desktop monitor + proxy link dot (matches Usque System Proxy icon!)
                let mon = Path::new(|b| {
                    b.move_to(pt(4.0, 5.5));
                    b.line_to(pt(20.0, 5.5));
                    b.line_to(pt(20.0, 15.5));
                    b.line_to(pt(4.0, 15.5));
                    b.close();
                });
                frame.stroke(&mon, stroke(col, 1.8));
                frame.stroke(&Path::line(pt(12.0, 15.5), pt(12.0, 19.0)), stroke(col, 1.8));
                frame.stroke(&Path::line(pt(8.2, 19.0), pt(15.8, 19.0)), stroke(col, 1.8));
                frame.fill(&Path::circle(pt(12.0, 10.5), 1.8 * s), col);
            }
            NavGlyph::Shield => {
                // GeoShield crisp protective shield + check mark
                let shield = Path::new(|b| {
                    b.move_to(pt(12.0, 3.8));
                    b.line_to(pt(19.2, 6.6));
                    b.line_to(pt(19.2, 12.2));
                    b.line_to(pt(12.0, 20.2));
                    b.line_to(pt(4.8, 12.2));
                    b.line_to(pt(4.8, 6.6));
                    b.close();
                });
                let chk = Path::new(|b| {
                    b.move_to(pt(8.6, 11.8));
                    b.line_to(pt(11.1, 14.3));
                    b.line_to(pt(15.6, 9.4));
                });
                frame.stroke(&shield, stroke(col, 1.8));
                frame.stroke(&chk, stroke(col, 1.8));
            }
            NavGlyph::Details => {
                // 3 horizontal sliders (matching Usque Connection Details icon)
                let rows = [(7.0f32, 9.5f32), (12.0, 15.0), (17.0, 10.5)];
                for (y, kx) in rows {
                    frame.stroke(&Path::line(pt(4.0, y), pt(20.0, y)), stroke(col, 1.7));
                    frame.fill(&Path::circle(pt(kx, y), 2.1 * s), col);
                }
            }
            NavGlyph::Filter => {
                let funnel = Path::new(|b| {
                    b.move_to(pt(4.5, 5.5));
                    b.line_to(pt(19.5, 5.5));
                    b.line_to(pt(13.8, 12.4));
                    b.line_to(pt(13.8, 18.5));
                    b.line_to(pt(10.2, 16.8));
                    b.line_to(pt(10.2, 12.4));
                    b.close();
                });
                frame.stroke(&funnel, stroke(col, 1.8));
            }
        }

        vec![frame.into_geometry()]
    }
}

pub fn nav_icon<'a, Message: 'a>(glyph: NavGlyph, color: Color, size: f32) -> Element<'a, Message> {
    iced::widget::canvas(VectorIconCanvas { glyph, color })
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .into()
}

pub fn filter_icon<'a, Message: 'a>(is_light: bool) -> Element<'a, Message> {
    nav_icon(NavGlyph::Filter, theme::text_muted(is_light), 15.0)
}

// =========================================================================
// Usque Pill Toggle Switch (Ember Orange ON / Matte Track OFF)
// =========================================================================

struct PillSwitchCanvas {
    enabled: bool,
    is_light: bool,
}

impl<Message> Program<Message> for PillSwitchCanvas {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let w = bounds.width;
        let h = bounds.height;
        let r = h * 0.5;

        let track_color = if self.enabled {
            theme::accent(self.is_light)
        } else if self.is_light {
            Color::from_rgb(0.855, 0.843, 0.812)
        } else {
            Color::from_rgb(0.165, 0.165, 0.188)
        };
        let border_color = if self.enabled {
            Color::TRANSPARENT
        } else {
            theme::hairline_strong(self.is_light)
        };

        // Capsule track built from left circle + center rect + right circle
        frame.fill(&Path::circle(Point::new(r, r), r), track_color);
        frame.fill(&Path::circle(Point::new(w - r, r), r), track_color);
        frame.fill_rectangle(Point::new(r, 0.0), Size::new((w - h).max(0.0), h), track_color);

        if !self.enabled {
            let outline = Path::new(|b| {
                b.move_to(Point::new(r, 0.75));
                b.line_to(Point::new(w - r, 0.75));
                b.move_to(Point::new(r, h - 0.75));
                b.line_to(Point::new(w - r, h - 0.75));
            });
            frame.stroke(
                &outline,
                Stroke::default().with_color(border_color).with_width(1.2),
            );
        }

        let thumb_r = if self.enabled { r - 3.2 } else { r - 4.2 };
        let thumb_x = if self.enabled { w - r } else { r };
        let thumb_color = if self.enabled {
            if self.is_light {
                Color::WHITE
            } else {
                Color::from_rgb(0.024, 0.118, 0.180) // Deep sky ink on bright sky blue track
            }
        } else if self.is_light {
            Color::WHITE
        } else {
            Color::from_rgb(0.365, 0.365, 0.400)
        };
        frame.fill(&Path::circle(Point::new(thumb_x, r), thumb_r), thumb_color);

        vec![frame.into_geometry()]
    }
}

pub fn pill_switch<'a, Message: 'a>(enabled: bool, is_light: bool) -> Element<'a, Message> {
    iced::widget::canvas(PillSwitchCanvas { enabled, is_light })
        .width(Length::Fixed(38.0))
        .height(Length::Fixed(21.0))
        .into()
}

// =========================================================================
// Usque Hero Connection Ring (60 radial bezel ticks + glowing emerald ring + center button)
// =========================================================================

struct ConnectionRingCanvas {
    connected: bool,
    is_light: bool,
}

impl<Message> Program<Message> for ConnectionRingCanvas {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let side = bounds.width.min(bounds.height);
        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        let center = Point::new(cx, cy);

        let outer_r = side * 0.47;
        let inner_tick_r = side * 0.43;
        let ring_r = side * 0.388;
        let disc_r = side * 0.250;

        let active_col = theme::success(self.is_light);
        let track_col = if self.is_light {
            Color::from_rgb(0.847, 0.831, 0.796) // #D8D4CB
        } else {
            Color::from_rgb(0.208, 0.208, 0.231) // #35353B
        };

        // 60 radial bezel ticks around the outer perimeter
        for i in 0..60 {
            let angle = (i as f32) * (TAU / 60.0) - (TAU * 0.25);
            let major = i % 5 == 0;
            let r0 = if major { inner_tick_r - 2.0 } else { inner_tick_r };
            let r1 = outer_r;
            let p0 = Point::new(cx + angle.cos() * r0, cy + angle.sin() * r0);
            let p1 = Point::new(cx + angle.cos() * r1, cy + angle.sin() * r1);
            let tick_col = if self.connected {
                let alpha = if major { 0.88 } else { 0.55 };
                Color::from_rgba(active_col.r, active_col.g, active_col.b, alpha)
            } else {
                track_col
            };
            frame.stroke(
                &Path::line(p0, p1),
                Stroke {
                    style: StrokeStyle::Solid(tick_col),
                    width: if major { 1.8 } else { 1.2 },
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                },
            );
        }

        // Glowing concentric inner ring
        if self.connected {
            let glow_outer = Color::from_rgba(active_col.r, active_col.g, active_col.b, 0.14);
            let glow_mid = Color::from_rgba(active_col.r, active_col.g, active_col.b, 0.28);
            frame.stroke(
                &Path::circle(center, ring_r),
                Stroke::default().with_color(glow_outer).with_width(10.0),
            );
            frame.stroke(
                &Path::circle(center, ring_r),
                Stroke::default().with_color(glow_mid).with_width(5.0),
            );
            frame.stroke(
                &Path::circle(center, ring_r),
                Stroke::default().with_color(active_col).with_width(2.4),
            );
        } else {
            frame.stroke(
                &Path::circle(center, ring_r),
                Stroke::default().with_color(track_col).with_width(2.0),
            );
        }

        // Center circular action disc
        let disc_bg = if self.is_light {
            Color::from_rgb(0.953, 0.945, 0.925)
        } else {
            Color::from_rgb(0.137, 0.137, 0.161) // #232329
        };
        let disc_border = if self.connected {
            Color::from_rgba(active_col.r, active_col.g, active_col.b, 0.42)
        } else {
            theme::hairline_strong(self.is_light)
        };
        frame.fill(&Path::circle(center, disc_r), disc_bg);
        frame.stroke(
            &Path::circle(center, disc_r),
            Stroke::default().with_color(disc_border).with_width(1.2),
        );

        // Centered minimalist power / disconnect glyph inside disc
        let icon_col = if self.connected {
            theme::text_primary(self.is_light)
        } else {
            theme::accent(self.is_light)
        };
        let ic_y = cy - 11.0;
        let ic_r = 9.2;
        // Power ring arc (broken at top)
        let arc = Path::new(|b| {
            let steps = 28;
            let start_a = -TAU * 0.25 + 0.52;
            let end_a = TAU * 0.75 - 0.52;
            for step in 0..=steps {
                let t = step as f32 / steps as f32;
                let a = start_a + (end_a - start_a) * t;
                let p = Point::new(cx + a.cos() * ic_r, ic_y + a.sin() * ic_r);
                if step == 0 {
                    b.move_to(p);
                } else {
                    b.line_to(p);
                }
            }
        });
        frame.stroke(
            &arc,
            Stroke {
                style: StrokeStyle::Solid(icon_col),
                width: 2.2,
                line_cap: LineCap::Round,
                ..Stroke::default()
            },
        );
        frame.stroke(
            &Path::line(Point::new(cx, ic_y - ic_r - 2.0), Point::new(cx, ic_y - 1.5)),
            Stroke {
                style: StrokeStyle::Solid(icon_col),
                width: 2.2,
                line_cap: LineCap::Round,
                ..Stroke::default()
            },
        );
        if self.connected {
            // Subtle slash indicating disconnect action on click
            frame.stroke(
                &Path::line(
                    Point::new(cx - 10.5, ic_y - 9.0),
                    Point::new(cx + 10.5, ic_y + 9.0),
                ),
                Stroke {
                    style: StrokeStyle::Solid(icon_col),
                    width: 2.0,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                },
            );
        }

        // Action label below glyph inside center disc
        let label = if self.connected { "Disconnect" } else { "Connect" };
        let approx_w = (label.len() as f32) * 6.5;
        frame.fill_text(canvas::Text {
            content: label.to_string(),
            position: Point::new(cx - approx_w * 0.5, cy + 8.5),
            color: theme::text_primary(self.is_light),
            size: Pixels(12.5),
            ..canvas::Text::default()
        });

        vec![frame.into_geometry()]
    }
}

pub fn connection_ring<'a, Message: 'a>(connected: bool, is_light: bool) -> Element<'a, Message> {
    iced::widget::canvas(ConnectionRingCanvas {
        connected,
        is_light,
    })
    .width(Length::Fixed(208.0))
    .height(Length::Fixed(208.0))
    .into()
}
