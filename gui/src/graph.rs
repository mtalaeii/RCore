//! Throne-faithful real-time Traffic Graph (`iced::widget::canvas`) with
//! selectable `1m | 2m | 5m | 10m` windows, Y-axis speed ticks (`KiB/s` / `MiB/s`),
//! X-axis wall-clock timestamps, solid blue `↓ Down` + dashed sky `↑ Up` series,
//! and Throne's diagonal hatched `Stopped` overlay when disconnected.

use std::collections::VecDeque;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use iced::mouse;
use iced::widget::canvas::{self, Frame, LineDash, Path, Program, Stroke};
use iced::{Color, Pixels, Point, Rectangle, Renderer, Size, Theme};

const MAX_HISTORY_SECS: usize = 600; // 10 minutes at 1 sample/sec

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphWindow {
    OneMin,
    TwoMin,
    FiveMin,
    TenMin,
}

impl GraphWindow {
    pub const ALL: [GraphWindow; 4] = [
        GraphWindow::OneMin,
        GraphWindow::TwoMin,
        GraphWindow::FiveMin,
        GraphWindow::TenMin,
    ];

    pub fn seconds(self) -> usize {
        match self {
            Self::OneMin => 60,
            Self::TwoMin => 120,
            Self::FiveMin => 300,
            Self::TenMin => 600,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::OneMin => "1m",
            Self::TwoMin => "2m",
            Self::FiveMin => "5m",
            Self::TenMin => "10m",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TrafficPoint {
    pub down_bps: f64,
    pub up_bps: f64,
    pub running: bool,
    pub epoch_secs: u64,
}

pub struct TrafficTracker {
    pub history: VecDeque<TrafficPoint>,
    pub current_down_bps: f64,
    pub current_up_bps: f64,
    pub total_down: u64,
    pub total_up: u64,
    last_sample: Option<(u64, u64, Instant)>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl TrafficTracker {
    pub fn new() -> Self {
        let now = now_epoch_secs();
        let mut history = VecDeque::with_capacity(MAX_HISTORY_SECS);
        for i in (0..MAX_HISTORY_SECS).rev() {
            history.push_back(TrafficPoint {
                down_bps: 0.0,
                up_bps: 0.0,
                running: false,
                epoch_secs: now.saturating_sub(i as u64),
            });
        }
        Self {
            history,
            current_down_bps: 0.0,
            current_up_bps: 0.0,
            total_down: 0,
            total_up: 0,
            last_sample: None,
        }
    }

    pub fn reset_session(&mut self) {
        self.total_down = 0;
        self.total_up = 0;
        self.current_down_bps = 0.0;
        self.current_up_bps = 0.0;
        self.last_sample = None;
    }

    /// Sample live OS network bytes (every ~1s) and return delta `(d_down, d_up)`.
    pub fn sample(&mut self, running: bool, tun_active: bool, core_pid: Option<u32>) -> (u64, u64) {
        let epoch = now_epoch_secs();
        if !running {
            self.last_sample = None;
            self.current_down_bps = 0.0;
            self.current_up_bps = 0.0;
            self.push_point(0.0, 0.0, false, epoch);
            return (0, 0);
        }

        let now = Instant::now();
        let Some((rx_bytes, tx_bytes)) = read_os_net_bytes(tun_active, core_pid) else {
            self.push_point(0.0, 0.0, true, epoch);
            return (0, 0);
        };

        if let Some((prev_rx, prev_tx, prev_t)) = self.last_sample {
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt >= 0.2 {
                let d_rx = rx_bytes.saturating_sub(prev_rx);
                let d_tx = tx_bytes.saturating_sub(prev_tx);
                self.total_down = self.total_down.saturating_add(d_rx);
                self.total_up = self.total_up.saturating_add(d_tx);
                self.current_down_bps = (d_rx as f64) / dt;
                self.current_up_bps = (d_tx as f64) / dt;
                self.push_point(self.current_down_bps, self.current_up_bps, true, epoch);
                self.last_sample = Some((rx_bytes, tx_bytes, now));
                return (d_rx, d_tx);
            }
        } else {
            self.last_sample = Some((rx_bytes, tx_bytes, now));
            self.push_point(0.0, 0.0, true, epoch);
        }
        (0, 0)
    }

    fn push_point(&mut self, down_bps: f64, up_bps: f64, running: bool, epoch_secs: u64) {
        if self.history.len() >= MAX_HISTORY_SECS {
            self.history.pop_front();
        }
        self.history.push_back(TrafficPoint {
            down_bps,
            up_bps,
            running,
            epoch_secs,
        });
    }
}

pub fn format_speed(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        format!("{:.2} MiB/s", bps / (1024.0 * 1024.0))
    } else if bps >= 1024.0 {
        format!("{:.2} KiB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

fn format_axis_speed(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        let v = bps / (1024.0 * 1024.0);
        if (v - v.round()).abs() < 0.05 {
            format!("{:.0} MiB/s", v)
        } else {
            format!("{:.2} MiB/s", v)
        }
    } else if bps >= 1024.0 {
        let v = bps / 1024.0;
        if (v - v.round()).abs() < 0.05 {
            format!("{:.0} KiB/s", v)
        } else {
            format!("{:.2} KiB/s", v)
        }
    } else {
        format!("{:.0} B/s", bps)
    }
}

pub fn format_total_bytes(b: u64) -> String {
    let f = b as f64;
    if f >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GiB", f / (1024.0 * 1024.0 * 1024.0))
    } else if f >= 1024.0 * 1024.0 {
        format!("{:.2} MiB", f / (1024.0 * 1024.0))
    } else if f >= 1024.0 {
        format!("{:.1} KiB", f / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn format_hms(epoch_secs: u64) -> String {
    let secs_day = epoch_secs % 86_400;
    let h = secs_day / 3600;
    let m = (secs_day % 3600) / 60;
    let s = secs_day % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(target_os = "linux")]
fn read_os_net_bytes(tun_active: bool, _core_pid: Option<u32>) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/dev").ok()?;
    let mut tun_totals: Option<(u64, u64)> = None;
    let mut wan_rx = 0u64;
    let mut wan_tx = 0u64;

    for line in text.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let rx: u64 = cols[0].parse().unwrap_or(0);
        let tx: u64 = cols[8].parse().unwrap_or(0);
        if iface == "rcore0" || iface.starts_with("tun") {
            tun_totals = Some((rx, tx));
        } else if iface != "lo" && !iface.starts_with("docker") && !iface.starts_with("veth") {
            wan_rx = wan_rx.saturating_add(rx);
            wan_tx = wan_tx.saturating_add(tx);
        }
    }

    if tun_active {
        if let Some((rx, tx)) = tun_totals {
            return Some((tx, rx));
        }
    }
    Some((wan_rx, wan_tx))
}

#[cfg(windows)]
fn read_os_net_bytes(_tun_active: bool, core_pid: Option<u32>) -> Option<(u64, u64)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, OpenProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let pid = core_pid?;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut counters: IO_COUNTERS = std::mem::zeroed();
        let ok = GetProcessIoCounters(h, &mut counters);
        CloseHandle(h);
        if ok != 0 {
            Some((counters.ReadTransferCount / 2, counters.WriteTransferCount / 2))
        } else {
            None
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn read_os_net_bytes(_tun_active: bool, _core_pid: Option<u32>) -> Option<(u64, u64)> {
    None
}

/// Throne-style Traffic Graph canvas program.
pub struct SpeedGraph<'a> {
    pub history: &'a VecDeque<TrafficPoint>,
    pub window: GraphWindow,
    pub is_light: bool,
    pub opacity: f32,
}

impl<'a, Message> Program<Message> for SpeedGraph<'a> {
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
        if w < 40.0 || h < 40.0 {
            return vec![frame.into_geometry()];
        }

        // Translucent background matching the glassmorphic window
        let bg_a = (self.opacity.clamp(0.35, 1.0) * 0.62).clamp(0.22, 0.94);
        let bg = if self.is_light {
            Color::from_rgba(0.97, 0.975, 0.985, bg_a)
        } else {
            Color::from_rgba(0.075, 0.084, 0.094, bg_a)
        };
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), bg);

        let pad_top = 12.0f32;
        let pad_bottom = 24.0f32;
        let pad_left = 10.0f32;
        let pad_right = 12.0f32;
        let plot_w = (w - pad_left - pad_right).max(1.0);
        let plot_h = (h - pad_top - pad_bottom).max(1.0);
        let bottom_y = pad_top + plot_h;

        let count = self.window.seconds().min(self.history.len()).max(2);
        let start_idx = self.history.len().saturating_sub(count);
        let slice: Vec<TrafficPoint> = self.history.iter().skip(start_idx).copied().collect();

        // Peak scale (minimum 1 KiB/s like Throne's `1 KiB/s`, `0.75 KiB/s`, `0.5 KiB/s`, `0.25 KiB/s`)
        let mut peak = 1024.0f64;
        for pt in &slice {
            if pt.down_bps > peak {
                peak = pt.down_bps;
            }
            if pt.up_bps > peak {
                peak = pt.up_bps;
            }
        }
        if peak > 1024.0 {
            peak *= 1.15;
        }

        let grid_color = if self.is_light {
            Color::from_rgba(0.15, 0.18, 0.24, 0.12)
        } else {
            Color::from_rgba(0.60, 0.64, 0.70, 0.14)
        };
        let axis_text = if self.is_light {
            Color::from_rgb(0.35, 0.39, 0.45)
        } else {
            Color::from_rgb(0.56, 0.60, 0.65)
        };

        // Horizontal gridlines & Y-axis labels (100%, 75%, 50%, 25%, 0%)
        for step in 0..=4 {
            let frac = step as f32 / 4.0;
            let y = pad_top + plot_h * frac;
            let line = Path::line(Point::new(pad_left, y), Point::new(w - pad_right, y));
            frame.stroke(
                &line,
                Stroke::default().with_color(grid_color).with_width(1.0),
            );
            if step < 4 {
                let speed_val = peak * (1.0 - frac as f64);
                frame.fill_text(canvas::Text {
                    content: format_axis_speed(speed_val),
                    position: Point::new(pad_left + 4.0, y + 2.0),
                    color: axis_text,
                    size: Pixels(10.5),
                    ..canvas::Text::default()
                });
            }
        }

        // X-axis timestamp ticks (3 evenly spaced timestamps like Throne: 00:05:00, 00:05:30, 00:06:00)
        for tick in 1..=3 {
            let ratio = tick as f32 / 4.0;
            let x = pad_left + plot_w * ratio;
            let idx = ((slice.len() - 1) as f32 * ratio).round() as usize;
            let ts = slice.get(idx).map(|p| p.epoch_secs).unwrap_or(0);
            let tick_line = Path::line(Point::new(x, bottom_y), Point::new(x, bottom_y + 4.0));
            frame.stroke(
                &tick_line,
                Stroke::default().with_color(grid_color).with_width(1.0),
            );
            frame.fill_text(canvas::Text {
                content: format_hms(ts),
                position: Point::new((x - 24.0).max(pad_left), bottom_y + 6.0),
                color: axis_text,
                size: Pixels(10.5),
                ..canvas::Text::default()
            });
        }

        // Detect contiguous "Stopped" spans (Throne diagonal hatched overlay!)
        let mut i = 0usize;
        let n = slice.len();
        let hatch_color = if self.is_light {
            Color::from_rgba(0.25, 0.28, 0.34, 0.14)
        } else {
            Color::from_rgba(0.62, 0.66, 0.72, 0.18)
        };
        let stopped_bg = if self.is_light {
            Color::from_rgba(0.40, 0.44, 0.50, 0.06)
        } else {
            Color::from_rgba(0.05, 0.06, 0.07, 0.38)
        };
        while i < n {
            if !slice[i].running {
                let start = i;
                while i < n && !slice[i].running {
                    i += 1;
                }
                let end = i - 1;
                let x0 = pad_left + plot_w * (start as f32 / (n - 1) as f32);
                let x1 = pad_left + plot_w * (end as f32 / (n - 1) as f32);
                let span_w = (x1 - x0).max(2.0);
                frame.fill_rectangle(
                    Point::new(x0, pad_top),
                    Size::new(span_w, plot_h),
                    stopped_bg,
                );
                // Diagonal 45-degree hatch lines clipped cleanly to [x0..x1, pad_top..bottom_y]
                let step = 8.0f32;
                let mut offset = -plot_h;
                while offset < span_w {
                    let p0_x = x0 + offset;
                    let p0_y = bottom_y;
                    let p1_x = x0 + offset + plot_h;
                    let p1_y = pad_top;

                    // Clip line (p0 -> p1, slope -1) to [x0, x1]
                    let mut ax = p0_x;
                    let mut ay = p0_y;
                    let mut bx = p1_x;
                    let mut by = p1_y;
                    if ax < x0 {
                        let d = x0 - ax;
                        ax = x0;
                        ay -= d;
                    }
                    if bx > x1 {
                        let d = bx - x1;
                        bx = x1;
                        by += d;
                    }
                    if ax <= bx && ay >= pad_top && by <= bottom_y {
                        let hatch = Path::line(Point::new(ax, ay), Point::new(bx, by));
                        frame.stroke(
                            &hatch,
                            Stroke::default().with_color(hatch_color).with_width(1.0),
                        );
                    }
                    offset += step;
                }
                if span_w > 70.0 {
                    frame.fill_text(canvas::Text {
                        content: "Stopped".into(),
                        position: Point::new(x0 + span_w * 0.5 - 24.0, pad_top + plot_h * 0.5 - 7.0),
                        color: if self.is_light {
                            Color::from_rgb(0.32, 0.36, 0.42)
                        } else {
                            Color::from_rgb(0.76, 0.79, 0.84)
                        },
                        size: Pixels(12.0),
                        ..canvas::Text::default()
                    });
                }
            } else {
                i += 1;
            }
        }

        // Draw live Download (solid Throne blue) and Upload (dashed sky blue) over running spans
        let down_color = Color::from_rgb(0.24, 0.58, 0.94);
        let down_fill = Color::from_rgba(0.24, 0.58, 0.94, 0.18);
        let up_color = Color::from_rgb(0.55, 0.78, 0.98);

        let mut seg_start = 0usize;
        while seg_start < n {
            if !slice[seg_start].running {
                seg_start += 1;
                continue;
            }
            let mut seg_end = seg_start;
            while seg_end + 1 < n && slice[seg_end + 1].running {
                seg_end += 1;
            }
            if seg_end > seg_start {
                let down_pts: Vec<Point> = (seg_start..=seg_end)
                    .map(|idx| {
                        let x = pad_left + plot_w * (idx as f32 / (n - 1) as f32);
                        let r = (slice[idx].down_bps / peak).clamp(0.0, 1.0) as f32;
                        Point::new(x, bottom_y - r * plot_h)
                    })
                    .collect();
                let up_pts: Vec<Point> = (seg_start..=seg_end)
                    .map(|idx| {
                        let x = pad_left + plot_w * (idx as f32 / (n - 1) as f32);
                        let r = (slice[idx].up_bps / peak).clamp(0.0, 1.0) as f32;
                        Point::new(x, bottom_y - r * plot_h)
                    })
                    .collect();

                // Shaded area under Download
                let area = Path::new(|b| {
                    b.move_to(Point::new(down_pts[0].x, bottom_y));
                    for p in &down_pts {
                        b.line_to(*p);
                    }
                    b.line_to(Point::new(down_pts[down_pts.len() - 1].x, bottom_y));
                    b.close();
                });
                frame.fill(&area, down_fill);

                // Solid Download curve
                let d_line = Path::new(|b| {
                    b.move_to(down_pts[0]);
                    for p in &down_pts[1..] {
                        b.line_to(*p);
                    }
                });
                frame.stroke(
                    &d_line,
                    Stroke::default().with_color(down_color).with_width(2.0),
                );

                // Dashed Upload curve (matching Throne's `-- ↑ Up` legend!)
                let u_line = Path::new(|b| {
                    b.move_to(up_pts[0]);
                    for p in &up_pts[1..] {
                        b.line_to(*p);
                    }
                });
                frame.stroke(
                    &u_line,
                    Stroke {
                        width: 1.7,
                        style: canvas::stroke::Style::Solid(up_color),
                        line_dash: LineDash {
                            segments: &[5.0, 4.0],
                            offset: 0,
                        },
                        ..Stroke::default()
                    },
                );
            }
            seg_start = seg_end + 1;
        }

        vec![frame.into_geometry()]
    }
}
