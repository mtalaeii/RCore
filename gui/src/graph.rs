//! Real-time traffic speed tracker and `iced::widget::canvas` dual-line area graph
//! (Download in emerald green, Upload in sky blue — Throne / v2rayN / NekoRay style).

use std::collections::VecDeque;
use std::time::Instant;

use iced::mouse;
use iced::widget::canvas::{self, Frame, Path, Program, Stroke};
use iced::{Color, Pixels, Point, Rectangle, Renderer, Size, Theme};

const GRAPH_POINTS: usize = 60;

pub struct TrafficTracker {
    pub down_history: VecDeque<f64>,
    pub up_history: VecDeque<f64>,
    pub current_down_bps: f64,
    pub current_up_bps: f64,
    pub total_down: u64,
    pub total_up: u64,
    last_sample: Option<(u64, u64, Instant)>,
}

impl TrafficTracker {
    pub fn new() -> Self {
        let mut down_history = VecDeque::with_capacity(GRAPH_POINTS);
        let mut up_history = VecDeque::with_capacity(GRAPH_POINTS);
        for _ in 0..GRAPH_POINTS {
            down_history.push_back(0.0);
            up_history.push_back(0.0);
        }
        Self {
            down_history,
            up_history,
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
        for v in &mut self.down_history {
            *v = 0.0;
        }
        for v in &mut self.up_history {
            *v = 0.0;
        }
    }

    /// Sample live OS network bytes (every ~1s) while the proxy core is running.
    pub fn sample(&mut self, running: bool, tun_active: bool, core_pid: Option<u32>) {
        if !running {
            self.last_sample = None;
            self.current_down_bps = 0.0;
            self.current_up_bps = 0.0;
            self.push_point(0.0, 0.0);
            return;
        }

        let now = Instant::now();
        let Some((rx_bytes, tx_bytes)) = read_os_net_bytes(tun_active, core_pid) else {
            self.push_point(0.0, 0.0);
            return;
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
                self.push_point(self.current_down_bps, self.current_up_bps);
                self.last_sample = Some((rx_bytes, tx_bytes, now));
            }
        } else {
            self.last_sample = Some((rx_bytes, tx_bytes, now));
            self.push_point(0.0, 0.0);
        }
    }

    fn push_point(&mut self, down: f64, up: f64) {
        if self.down_history.len() >= GRAPH_POINTS {
            self.down_history.pop_front();
        }
        if self.up_history.len() >= GRAPH_POINTS {
            self.up_history.pop_front();
        }
        self.down_history.push_back(down);
        self.up_history.push_back(up);
    }

    pub fn peak_bps(&self) -> f64 {
        let mut peak = 16.0 * 1024.0; // minimum 16 KB/s visual scale
        for &v in self.down_history.iter().chain(self.up_history.iter()) {
            if v > peak {
                peak = v;
            }
        }
        peak * 1.15
    }
}

pub fn format_speed(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        format!("{:.2} MB/s", bps / (1024.0 * 1024.0))
    } else if bps >= 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

pub fn format_total_bytes(b: u64) -> String {
    let f = b as f64;
    if f >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GB", f / (1024.0 * 1024.0 * 1024.0))
    } else if f >= 1024.0 * 1024.0 {
        format!("{:.2} MB", f / (1024.0 * 1024.0))
    } else if f >= 1024.0 {
        format!("{:.1} KB", f / 1024.0)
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
            // For a TUN device, packets written to TUN (tx from kernel POV) are inbound downloads,
            // and packets read from TUN (rx from kernel POV) are outbound uploads.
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
            // Core proxies traffic bidirectionally; divide by 2 to approximate single-leg throughput.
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

/// Iced `Canvas` program rendering the dual-series live Download/Upload speed graph.
pub struct SpeedGraph<'a> {
    pub down: &'a VecDeque<f64>,
    pub up: &'a VecDeque<f64>,
    pub peak_bps: f64,
    pub is_light: bool,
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
        if w < 20.0 || h < 20.0 {
            return vec![frame.into_geometry()];
        }

        // Background
        let bg = if self.is_light {
            Color::from_rgb(0.95, 0.96, 0.98)
        } else {
            Color::from_rgb(0.055, 0.070, 0.100)
        };
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), bg);

        let pad_top = 18.0f32;
        let pad_bottom = 8.0f32;
        let pad_x = 6.0f32;
        let plot_w = (w - pad_x * 2.0).max(1.0);
        let plot_h = (h - pad_top - pad_bottom).max(1.0);
        let bottom_y = pad_top + plot_h;

        // Horizontal subtle gridlines (0%, 33%, 66%, 100%)
        let grid_color = if self.is_light {
            Color::from_rgba(0.15, 0.20, 0.30, 0.12)
        } else {
            Color::from_rgba(0.50, 0.60, 0.80, 0.13)
        };
        for step in 0..=3 {
            let y = pad_top + plot_h * (step as f32 / 3.0);
            let line = Path::line(Point::new(pad_x, y), Point::new(w - pad_x, y));
            frame.stroke(&line, Stroke::default().with_color(grid_color).with_width(1.0));
        }

        // Vertical subtle gridlines
        for step in 1..6 {
            let x = pad_x + plot_w * (step as f32 / 6.0);
            let line = Path::line(Point::new(x, pad_top), Point::new(x, bottom_y));
            frame.stroke(&line, Stroke::default().with_color(grid_color).with_width(1.0));
        }

        // Draw series helper
        let draw_series = |frame: &mut Frame,
                           data: &VecDeque<f64>,
                           stroke_color: Color,
                           fill_color: Color,
                           line_w: f32| {
            let n = data.len();
            if n < 2 {
                return;
            }
            let peak = self.peak_bps.max(1.0);
            let pts: Vec<Point> = data
                .iter()
                .enumerate()
                .map(|(i, &val)| {
                    let x = pad_x + plot_w * (i as f32 / (n - 1) as f32);
                    let ratio = (val / peak).clamp(0.0, 1.0) as f32;
                    let y = bottom_y - ratio * plot_h;
                    Point::new(x, y)
                })
                .collect();

            let area = Path::new(|b| {
                b.move_to(Point::new(pts[0].x, bottom_y));
                for p in &pts {
                    b.line_to(*p);
                }
                b.line_to(Point::new(pts[pts.len() - 1].x, bottom_y));
                b.close();
            });
            frame.fill(&area, fill_color);

            let line = Path::new(|b| {
                b.move_to(pts[0]);
                for p in &pts[1..] {
                    b.line_to(*p);
                }
            });
            frame.stroke(
                &line,
                Stroke::default().with_color(stroke_color).with_width(line_w),
            );

            // Glow dot at latest sample
            if let Some(&last) = pts.last() {
                frame.fill(&Path::circle(last, 3.0), stroke_color);
            }
        };

        // Upload (sky blue) behind Download (emerald green)
        draw_series(
            &mut frame,
            self.up,
            Color::from_rgb(0.38, 0.65, 0.98),
            Color::from_rgba(0.38, 0.65, 0.98, 0.16),
            1.7,
        );
        draw_series(
            &mut frame,
            self.down,
            Color::from_rgb(0.20, 0.83, 0.60),
            Color::from_rgba(0.20, 0.83, 0.60, 0.22),
            2.1,
        );

        // Peak scale label (top-left)
        let label_color = if self.is_light {
            Color::from_rgb(0.35, 0.40, 0.48)
        } else {
            Color::from_rgb(0.58, 0.66, 0.78)
        };
        frame.fill_text(canvas::Text {
            content: format!("Peak {}", format_speed(self.peak_bps)),
            position: Point::new(8.0, 3.0),
            color: label_color,
            size: Pixels(10.0),
            ..canvas::Text::default()
        });

        vec![frame.into_geometry()]
    }
}
