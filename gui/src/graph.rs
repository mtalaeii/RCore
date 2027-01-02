//! Usque-inspired real-time Traffic Graph (`iced::widget::canvas`) with smooth interpolated
//! Cyan Download (`#7FCEE8`) and Violet Upload (`#C4A5FF`) curves, translucent area wash,
//! glowing terminal dots, dashed peak scale guide, and `1m | 2m | 5m | 10m` selectable windows.

use std::collections::VecDeque;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use iced::mouse;
use iced::widget::canvas::stroke::{LineCap, LineJoin, Style as StrokeStyle};
use iced::widget::canvas::{self, Frame, LineDash, Path, Program, Stroke};
use iced::{Color, Pixels, Point, Rectangle, Renderer, Size, Theme};

use crate::theme;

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

    pub fn subtitle(self) -> &'static str {
        match self {
            Self::OneMin => "Last 60 seconds",
            Self::TwoMin => "Last 2 minutes",
            Self::FiveMin => "Last 5 minutes",
            Self::TenMin => "Last 10 minutes",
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
        format!("{:.1} MB/s", bps / (1024.0 * 1024.0))
    } else if bps >= 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

fn format_axis_speed(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        let v = bps / (1024.0 * 1024.0);
        if (v - v.round()).abs() < 0.08 {
            format!("{:.0} MB/s", v)
        } else {
            format!("{:.1} MB/s", v)
        }
    } else if bps >= 1024.0 {
        let v = bps / 1024.0;
        if (v - v.round()).abs() < 0.08 {
            format!("{:.0} KB/s", v)
        } else {
            format!("{:.1} KB/s", v)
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

#[cfg(target_os = "macos")]
fn read_os_net_bytes(tun_active: bool, _core_pid: Option<u32>) -> Option<(u64, u64)> {
    use std::process::{Command, Stdio};
    let out = Command::new("/usr/sbin/netstat")
        .args(["-ibn"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut seen_ifaces = std::collections::HashSet::new();
    let mut tun_rx = 0u64;
    let mut tun_tx = 0u64;
    let mut wan_rx = 0u64;
    let mut wan_tx = 0u64;

    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // `<Link#N>` lines have 11 columns: Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        // (or 10 columns when Address is absent). Check Network column starts with `<Link#`.
        if cols.len() < 10 || !cols[2].starts_with("<Link#") {
            continue;
        }
        let iface = cols[0];
        if !seen_ifaces.insert(iface.to_string()) {
            continue;
        }
        let (ibytes, obytes) = if cols.len() >= 11 {
            (
                cols[6].parse::<u64>().unwrap_or(0),
                cols[9].parse::<u64>().unwrap_or(0),
            )
        } else {
            (
                cols[5].parse::<u64>().unwrap_or(0),
                cols[8].parse::<u64>().unwrap_or(0),
            )
        };
        if iface.starts_with("utun") {
            tun_rx = tun_rx.saturating_add(ibytes);
            tun_tx = tun_tx.saturating_add(obytes);
        } else if iface.starts_with("en") {
            wan_rx = wan_rx.saturating_add(ibytes);
            wan_tx = wan_tx.saturating_add(obytes);
        }
    }

    if tun_active && (tun_rx > 0 || tun_tx > 0) {
        Some((tun_tx, tun_rx))
    } else {
        Some((wan_rx, wan_tx))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn read_os_net_bytes(_tun_active: bool, _core_pid: Option<u32>) -> Option<(u64, u64)> {
    None
}

/// Smooth a polyline using 2 passes of Chaikin corner-cutting (exact quadratic B-spline)
/// using only `move_to`/`line_to` so it renders identically across all `iced`/`tiny-skia` builds.
fn smooth_points(pts: &[Point]) -> Vec<Point> {
    if pts.len() < 3 {
        return pts.to_vec();
    }
    let mut cur = pts.to_vec();
    for _ in 0..2 {
        let mut next = Vec::with_capacity(cur.len() * 2);
        next.push(cur[0]);
        for pair in cur.windows(2) {
            let a = pair[0];
            let b = pair[1];
            next.push(Point::new(a.x * 0.75 + b.x * 0.25, a.y * 0.75 + b.y * 0.25));
            next.push(Point::new(a.x * 0.25 + b.x * 0.75, a.y * 0.25 + b.y * 0.75));
        }
        next.push(*cur.last().unwrap());
        cur = next;
    }
    cur
}

/// Build a smooth curve path through a series of points.
fn build_smooth_line(pts: &[Point]) -> Path {
    let smoothed = smooth_points(pts);
    Path::new(|b| {
        if smoothed.is_empty() {
            return;
        }
        b.move_to(smoothed[0]);
        for p in &smoothed[1..] {
            b.line_to(*p);
        }
    })
}

/// Build a smooth closed area path under `pts` down to `bottom_y`.
fn build_smooth_area(pts: &[Point], bottom_y: f32) -> Path {
    let smoothed = smooth_points(pts);
    Path::new(|b| {
        if smoothed.is_empty() {
            return;
        }
        b.move_to(Point::new(smoothed[0].x, bottom_y));
        for p in &smoothed {
            b.line_to(*p);
        }
        if let Some(&last) = smoothed.last() {
            b.line_to(Point::new(last.x, bottom_y));
        }
        b.close();
    })
}

/// Usque-style smooth Traffic Graph canvas program.
pub struct SpeedGraph<'a> {
    pub history: &'a VecDeque<TrafficPoint>,
    pub window: GraphWindow,
    pub is_light: bool,
    pub opacity: f32,
    pub font_scale: f32,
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

        let _ = self.opacity;
        let bg = if self.is_light {
            Color::WHITE
        } else {
            Color::from_rgb(0.090, 0.090, 0.106) // matches Usque card surface #17171B
        };
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), bg);

        let fs = self.font_scale.clamp(0.75, 1.75);
        let pad_top = (20.0 * fs.max(1.0)).round();
        let pad_bottom = 12.0f32;
        let pad_left = 8.0f32;
        let pad_right = 12.0f32;
        let plot_w = (w - pad_left - pad_right).max(1.0);
        let plot_h = (h - pad_top - pad_bottom).max(1.0);
        let bottom_y = pad_top + plot_h;

        let count = self.window.seconds().min(self.history.len()).max(2);
        let start_idx = self.history.len().saturating_sub(count);
        let slice: Vec<TrafficPoint> = self.history.iter().skip(start_idx).copied().collect();
        let any_running = slice.iter().any(|p| p.running);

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
            peak *= 1.18;
        }

        let grid_col = if self.is_light {
            Color::from_rgba(0.35, 0.34, 0.30, 0.18)
        } else {
            Color::from_rgba(0.60, 0.59, 0.56, 0.18)
        };
        let label_col = theme::text_muted(self.is_light);

        // Top dashed peak reference line + peak label (matches Usque's `1 MB/s` dashed rule!)
        frame.fill_text(canvas::Text {
            content: format_axis_speed(peak),
            position: Point::new(pad_left, 2.0),
            color: label_col,
            size: Pixels(11.0 * fs),
            ..canvas::Text::default()
        });
        frame.stroke(
            &Path::line(Point::new(pad_left, pad_top), Point::new(w - pad_right, pad_top)),
            Stroke {
                width: 1.0,
                style: StrokeStyle::Solid(grid_col),
                line_dash: LineDash {
                    segments: &[4.0, 4.0],
                    offset: 0,
                },
                ..Stroke::default()
            },
        );
        // Subtle mid dashed line
        let mid_y = pad_top + plot_h * 0.5;
        frame.stroke(
            &Path::line(Point::new(pad_left, mid_y), Point::new(w - pad_right, mid_y)),
            Stroke {
                width: 0.8,
                style: StrokeStyle::Solid(Color::from_rgba(grid_col.r, grid_col.g, grid_col.b, 0.08)),
                line_dash: LineDash {
                    segments: &[3.0, 5.0],
                    offset: 0,
                },
                ..Stroke::default()
            },
        );
        // Crisp baseline
        frame.stroke(
            &Path::line(Point::new(pad_left, bottom_y), Point::new(w - pad_right, bottom_y)),
            Stroke::default().with_color(grid_col).with_width(1.0),
        );

        if !any_running {
            let msg = "Disconnected — connect a profile to view live throughput";
            let approx_w = (msg.len() as f32) * 5.8 * fs;
            frame.fill_text(canvas::Text {
                content: msg.into(),
                position: Point::new((w - approx_w).max(pad_left) * 0.5, pad_top + plot_h * 0.45),
                color: label_col,
                size: Pixels(11.5 * fs),
                ..canvas::Text::default()
            });
            return vec![frame.into_geometry()];
        }

        let down_col = theme::inbound(self.is_light);
        let up_col = theme::outbound(self.is_light);
        let down_fill = Color::from_rgba(down_col.r, down_col.g, down_col.b, if self.is_light { 0.14 } else { 0.11 });
        let up_fill = Color::from_rgba(up_col.r, up_col.g, up_col.b, if self.is_light { 0.10 } else { 0.08 });

        let n = slice.len();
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

                // Soft area washes under both smooth curves
                frame.fill(&build_smooth_area(&down_pts, bottom_y), down_fill);
                frame.fill(&build_smooth_area(&up_pts, bottom_y), up_fill);

                // Smooth Download curve (Cyan)
                frame.stroke(
                    &build_smooth_line(&down_pts),
                    Stroke {
                        width: 2.1,
                        style: StrokeStyle::Solid(down_col),
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        ..Stroke::default()
                    },
                );

                // Smooth Upload curve (Violet)
                frame.stroke(
                    &build_smooth_line(&up_pts),
                    Stroke {
                        width: 1.9,
                        style: StrokeStyle::Solid(up_col),
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        ..Stroke::default()
                    },
                );

                // Glowing terminal dots at the latest sample (matches Usque's chart!)
                if seg_end == n - 1 {
                    if let Some(&dp) = down_pts.last() {
                        frame.fill(
                            &Path::circle(dp, 6.5),
                            Color::from_rgba(down_col.r, down_col.g, down_col.b, 0.25),
                        );
                        frame.fill(&Path::circle(dp, 3.2), down_col);
                    }
                    if let Some(&up) = up_pts.last() {
                        frame.fill(
                            &Path::circle(up, 6.0),
                            Color::from_rgba(up_col.r, up_col.g, up_col.b, 0.25),
                        );
                        frame.fill(&Path::circle(up, 3.0), up_col);
                    }
                }
            }
            seg_start = seg_end + 1;
        }

        vec![frame.into_geometry()]
    }
}
