//! Minimalist colored vector toolbar icons (matching Throne 1.4.7's sleek icon bar)
//! rendered via `iced::widget::canvas` (`tiny-skia` anti-aliased strokes, zero font/SVG deps).

use iced::mouse;
use iced::widget::canvas::stroke::{LineCap, LineJoin, Style as StrokeStyle};
use iced::widget::canvas::{self, Frame, Path, Program, Stroke};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarGlyph {
    Program,
    Settings,
    Groups,
    Routing,
    Tools,
    Start,
    Stop,
    Filter,
}

struct ToolbarIconCanvas {
    glyph: ToolbarGlyph,
    is_light: bool,
}

impl<Message> Program<Message> for ToolbarIconCanvas {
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
        let sx = w / 24.0;
        let sy = h / 24.0;
        let pt = |x: f32, y: f32| Point::new(x * sx, y * sy);

        let stroke = |color: Color, width: f32| Stroke {
            style: StrokeStyle::Solid(color),
            width: width * sx.min(sy),
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };

        match self.glyph {
            ToolbarGlyph::Program => {
                // Crisp 3-line menu icon (silver/white in dark, charcoal in light)
                let col = if self.is_light {
                    Color::from_rgb(0.20, 0.24, 0.30)
                } else {
                    Color::from_rgb(0.84, 0.87, 0.92)
                };
                for y in [6.5f32, 12.0, 17.5] {
                    frame.stroke(&Path::line(pt(4.5, y), pt(19.5, y)), stroke(col, 2.1));
                }
            }
            ToolbarGlyph::Settings => {
                // Throne lavender/purple equalizer sliders
                let col = if self.is_light {
                    Color::from_rgb(0.48, 0.34, 0.85)
                } else {
                    Color::from_rgb(0.67, 0.56, 0.96)
                };
                let rows = [(6.5f32, 10.0f32), (12.0, 15.5), (17.5, 9.0)];
                for (y, kx) in rows {
                    frame.stroke(&Path::line(pt(4.0, y), pt(20.0, y)), stroke(col, 1.8));
                    frame.fill(&Path::circle(pt(kx, y), 2.3 * sx.min(sy)), col);
                }
            }
            ToolbarGlyph::Groups => {
                // Throne warm amber/gold stacked folders
                let col = if self.is_light {
                    Color::from_rgb(0.76, 0.48, 0.08)
                } else {
                    Color::from_rgb(0.95, 0.68, 0.22)
                };
                let folder = Path::new(|b| {
                    b.move_to(pt(4.0, 7.5));
                    b.line_to(pt(9.5, 7.5));
                    b.line_to(pt(11.3, 9.8));
                    b.line_to(pt(19.5, 9.8));
                    b.line_to(pt(19.5, 18.2));
                    b.line_to(pt(4.0, 18.2));
                    b.close();
                });
                frame.stroke(&folder, stroke(col, 1.9));
                // Subtle back-tab accent
                let back = Path::new(|b| {
                    b.move_to(pt(7.0, 5.2));
                    b.line_to(pt(14.0, 5.2));
                    b.line_to(pt(15.6, 7.2));
                });
                frame.stroke(&back, stroke(col, 1.6));
            }
            ToolbarGlyph::Routing => {
                // Throne emerald-green S-route with start/end nodes
                let col = if self.is_light {
                    Color::from_rgb(0.10, 0.62, 0.38)
                } else {
                    Color::from_rgb(0.24, 0.84, 0.54)
                };
                let route = Path::new(|b| {
                    b.move_to(pt(9.5, 6.5));
                    b.line_to(pt(16.5, 6.5));
                    b.line_to(pt(16.5, 12.0));
                    b.line_to(pt(7.5, 12.0));
                    b.line_to(pt(7.5, 17.5));
                    b.line_to(pt(14.5, 17.5));
                });
                frame.stroke(&route, stroke(col, 2.0));
                frame.stroke(&Path::circle(pt(7.0, 6.5), 2.3 * sx.min(sy)), stroke(col, 1.8));
                frame.fill(&Path::circle(pt(17.0, 17.5), 2.5 * sx.min(sy)), col);
            }
            ToolbarGlyph::Tools => {
                // Throne rose/coral diagonal wrench
                let col = if self.is_light {
                    Color::from_rgb(0.76, 0.24, 0.48)
                } else {
                    Color::from_rgb(0.95, 0.46, 0.66)
                };
                // Wrench handle
                frame.stroke(&Path::line(pt(6.0, 18.0), pt(14.5, 9.5)), stroke(col, 2.4));
                // Open wrench head (C-arc approximated with clean segments)
                let head = Path::new(|b| {
                    b.move_to(pt(13.2, 6.2));
                    b.line_to(pt(15.6, 5.2));
                    b.line_to(pt(17.8, 6.4));
                    b.line_to(pt(15.5, 8.7));
                    b.line_to(pt(17.2, 10.4));
                    b.line_to(pt(19.4, 8.2));
                    b.line_to(pt(19.8, 10.6));
                    b.line_to(pt(17.8, 12.6));
                    b.line_to(pt(14.8, 12.2));
                });
                frame.stroke(&head, stroke(col, 1.8));
            }
            ToolbarGlyph::Start => {
                // Crisp centered emerald play triangle matching the toolbar button style
                let col = if self.is_light {
                    Color::from_rgb(0.10, 0.62, 0.30)
                } else {
                    Color::from_rgb(0.24, 0.84, 0.44)
                };
                let tri = Path::new(|b| {
                    b.move_to(pt(7.8, 5.4));
                    b.line_to(pt(18.6, 12.0));
                    b.line_to(pt(7.8, 18.6));
                    b.close();
                });
                frame.fill(&tri, col);
                frame.stroke(&tri, stroke(col, 1.4));
            }
            ToolbarGlyph::Stop => {
                // Crisp centered coral-red stop square matching the toolbar button style
                let col = if self.is_light {
                    Color::from_rgb(0.78, 0.20, 0.24)
                } else {
                    Color::from_rgb(0.95, 0.38, 0.40)
                };
                let sq = Path::new(|b| {
                    b.move_to(pt(6.5, 6.5));
                    b.line_to(pt(17.5, 6.5));
                    b.line_to(pt(17.5, 17.5));
                    b.line_to(pt(6.5, 17.5));
                    b.close();
                });
                frame.fill(&sq, col);
                frame.stroke(&sq, stroke(col, 1.4));
            }
            ToolbarGlyph::Filter => {
                let col = if self.is_light {
                    Color::from_rgb(0.28, 0.34, 0.42)
                } else {
                    Color::from_rgb(0.76, 0.80, 0.86)
                };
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

pub fn toolbar_icon<'a, Message: 'a>(glyph: ToolbarGlyph, is_light: bool) -> Element<'a, Message> {
    iced::widget::canvas(ToolbarIconCanvas { glyph, is_light })
        .width(Length::Fixed(20.0))
        .height(Length::Fixed(20.0))
        .into()
}

pub fn filter_icon<'a, Message: 'a>(is_light: bool) -> Element<'a, Message> {
    iced::widget::canvas(ToolbarIconCanvas {
        glyph: ToolbarGlyph::Filter,
        is_light,
    })
    .width(Length::Fixed(15.0))
    .height(Length::Fixed(15.0))
    .into()
}
