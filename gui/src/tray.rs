//! Cross-platform Throne-style System Tray / Taskbar icon & context menu.
//!
//! - **Linux**: Pure-Rust StatusNotifierItem (`ksni` over D-Bus) — zero GTK/C deps,
//!   works natively on KDE Plasma 5/6 (Wayland & X11), GNOME AppIndicator, XFCE, Waybar.
//! - **Windows**: Native Win32 notification-area icon (`tray-icon`) with context menu.
//! - Supports dynamic color-coded crown icon (Stopped = slate gray, Connected = emerald green,
//!   TUN = electric blue), left-click Show Window, close-to-tray, and clean complete Exit.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::profile::RoutingMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Stopped,
    ConnectedProxy,
    ConnectedTun,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayState {
    pub running: bool,
    pub system_proxy: bool,
    pub system_tun: bool,
    pub allow_lan: bool,
    pub routing_mode: RoutingMode,
    pub active_profile: Option<String>,
}

impl TrayState {
    pub fn icon_state(&self) -> TrayIconState {
        if !self.running {
            TrayIconState::Stopped
        } else if self.system_tun {
            TrayIconState::ConnectedTun
        } else {
            TrayIconState::ConnectedProxy
        }
    }

    pub fn tooltip(&self) -> String {
        if self.running {
            let mode = if self.system_tun {
                "TUN"
            } else if self.system_proxy {
                "System Proxy"
            } else {
                "Proxy"
            };
            match &self.active_profile {
                Some(name) => format!("rcore-gui — {name} ({mode})"),
                None => format!("rcore-gui — Running ({mode})"),
            }
        } else {
            "rcore-gui — Stopped".into()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ToggleConnect,
    ToggleSystemProxy,
    ToggleTun,
    ToggleAllowLan,
    SelectRouting(RoutingMode),
    RestartCore,
    Exit,
}

/// Generate a crisp 32x32 Throne-style crown RGBA icon for both the window taskbar icon
/// and the OS system tray icon.
pub fn build_app_icon_rgba(state: TrayIconState) -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    let mut buf = vec![0u8; W * H * 4];

    let (primary, shade, highlight): ([u8; 3], [u8; 3], [u8; 3]) = match state {
        TrayIconState::Stopped => ([142, 150, 160], [92, 100, 110], [186, 194, 204]),
        TrayIconState::ConnectedProxy => ([42, 212, 112], [24, 148, 76], [110, 240, 162]),
        TrayIconState::ConnectedTun => ([56, 156, 255], [30, 104, 204], [122, 194, 255]),
    };

    // Crown geometry in [0..32) x [0..32):
    // 3 sharp peaks: left (x=4, y=9), center (x=16, y=5), right (x=27, y=9),
    // two valleys at (x=10.5, y=18) and (x=21.5, y=18), solid base down to y=26.
    for y in 0..H {
        for x in 0..W {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;

            if !(4.0..=28.0).contains(&fx) || !(5.0..=27.0).contains(&fy) {
                continue;
            }

            // Left/right outer tapered edges (slightly narrower at base like Throne's crown)
            let t_y = ((fy - 9.0) / 18.0).clamp(0.0, 1.0);
            let left_edge = 3.5 + t_y * 2.3;
            let right_edge = 28.5 - t_y * 2.3;
            if fx < left_edge || fx > right_edge {
                continue;
            }

            // Top silhouette y(x): piecewise-linear between the 3 peaks & 2 valleys
            let top_y = if fx <= 10.5 {
                // Left peak (4.0, 9.0) -> left valley (10.5, 17.5)
                9.0 + ((fx - 4.0) / 6.5).clamp(0.0, 1.0) * 8.5
            } else if fx <= 16.0 {
                // Left valley (10.5, 17.5) -> center peak (16.0, 5.5)
                17.5 - ((fx - 10.5) / 5.5).clamp(0.0, 1.0) * 12.0
            } else if fx <= 21.5 {
                // Center peak (16.0, 5.5) -> right valley (21.5, 17.5)
                5.5 + ((fx - 16.0) / 5.5).clamp(0.0, 1.0) * 12.0
            } else {
                // Right valley (21.5, 17.5) -> right peak (28.0, 9.0)
                17.5 - ((fx - 21.5) / 6.5).clamp(0.0, 1.0) * 8.5
            };

            if fy < top_y || fy > 26.5 {
                continue;
            }

            // Subtle geometric shading: right facet slightly darker, base band slightly brighter
            let rgb = if fy >= 23.2 {
                highlight
            } else if fx > 16.0 && fy < 23.2 {
                shade
            } else {
                primary
            };

            // Soft anti-aliased edge on top & bottom boundaries
            let alpha_top = (fy - top_y).clamp(0.0, 1.0);
            let alpha_bot = (26.5 - fy).clamp(0.0, 1.0);
            let alpha = (alpha_top.min(alpha_bot) * 255.0).round() as u8;

            let idx = (y * W + x) * 4;
            buf[idx] = rgb[0];
            buf[idx + 1] = rgb[1];
            buf[idx + 2] = rgb[2];
            buf[idx + 3] = alpha;
        }
    }

    buf
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use ksni::blocking::{Handle, TrayMethods};
    use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
    use ksni::{Icon, MenuItem, Tray};

    fn rgba_to_argb(rgba: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(rgba.len());
        for px in rgba.chunks_exact(4) {
            out.push(px[3]); // A
            out.push(px[0]); // R
            out.push(px[1]); // G
            out.push(px[2]); // B
        }
        out
    }

    #[derive(Debug)]
    struct LinuxTray {
        state: TrayState,
        queue: Arc<Mutex<VecDeque<TrayAction>>>,
    }

    impl LinuxTray {
        fn push(&self, act: TrayAction) {
            if let Ok(mut q) = self.queue.lock() {
                q.push_back(act);
            }
        }
    }

    impl Tray for LinuxTray {
        fn id(&self) -> String {
            "rcore-gui".into()
        }

        fn title(&self) -> String {
            self.state.tooltip()
        }

        fn icon_pixmap(&self) -> Vec<Icon> {
            let rgba = build_app_icon_rgba(self.state.icon_state());
            vec![Icon {
                width: 32,
                height: 32,
                data: rgba_to_argb(&rgba),
            }]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            self.push(TrayAction::ShowWindow);
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let routing_items: Vec<MenuItem<Self>> = RoutingMode::ALL
                .iter()
                .copied()
                .map(|mode| {
                    CheckmarkItem {
                        label: mode.to_string(),
                        checked: self.state.routing_mode == mode,
                        activate: Box::new(move |this: &mut Self| {
                            this.push(TrayAction::SelectRouting(mode));
                        }),
                        ..Default::default()
                    }
                    .into()
                })
                .collect();

            vec![
                StandardItem {
                    label: "Show Window".into(),
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::ShowWindow);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: if self.state.running {
                        "Disconnect".into()
                    } else {
                        "Connect".into()
                    },
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::ToggleConnect);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                CheckmarkItem {
                    label: "System Proxy".into(),
                    checked: self.state.system_proxy,
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::ToggleSystemProxy);
                    }),
                    ..Default::default()
                }
                .into(),
                CheckmarkItem {
                    label: "Tun Mode".into(),
                    checked: self.state.system_tun,
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::ToggleTun);
                    }),
                    ..Default::default()
                }
                .into(),
                CheckmarkItem {
                    label: "Allow other devices to connect".into(),
                    checked: self.state.allow_lan,
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::ToggleAllowLan);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                SubMenu {
                    label: "Select Routing".into(),
                    submenu: routing_items,
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Restart Core".into(),
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::RestartCore);
                    }),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "Exit".into(),
                    activate: Box::new(|this: &mut Self| {
                        this.push(TrayAction::Exit);
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub struct PlatformTray {
        handle: Handle<LinuxTray>,
        queue: Arc<Mutex<VecDeque<TrayAction>>>,
        last_state: TrayState,
    }

    impl PlatformTray {
        pub fn spawn(initial: TrayState) -> Option<Self> {
            let queue = Arc::new(Mutex::new(VecDeque::new()));
            let tray = LinuxTray {
                state: initial.clone(),
                queue: queue.clone(),
            };
            let handle = tray.spawn().ok()?;
            Some(Self {
                handle,
                queue,
                last_state: initial,
            })
        }

        pub fn update(&mut self, state: TrayState) {
            if state == self.last_state {
                return;
            }
            self.last_state = state.clone();
            let _ = self.handle.update(move |t| {
                t.state = state;
            });
        }

        pub fn poll_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            if let Ok(mut q) = self.queue.lock() {
                while let Some(act) = q.pop_front() {
                    out.push(act);
                }
            }
            out
        }

        pub fn shutdown(self) {
            let _ = self.handle.shutdown();
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct PlatformTray {
        tray: TrayIcon,
        show_item: MenuItem,
        connect_item: MenuItem,
        sysproxy_item: CheckMenuItem,
        tun_item: CheckMenuItem,
        lan_item: CheckMenuItem,
        routing_items: Vec<(RoutingMode, CheckMenuItem)>,
        restart_item: MenuItem,
        exit_item: MenuItem,
        last_state: TrayState,
    }

    impl PlatformTray {
        pub fn spawn(initial: TrayState) -> Option<Self> {
            let menu = Menu::new();
            let show_item = MenuItem::new("Show Window", true, None);
            let connect_item = MenuItem::new(
                if initial.running { "Disconnect" } else { "Connect" },
                true,
                None,
            );
            let sysproxy_item =
                CheckMenuItem::new("System Proxy", true, initial.system_proxy, None);
            let tun_item = CheckMenuItem::new("Tun Mode", true, initial.system_tun, None);
            let lan_item = CheckMenuItem::new(
                "Allow other devices to connect",
                true,
                initial.allow_lan,
                None,
            );

            let routing_sub = Submenu::new("Select Routing", true);
            let mut routing_items = Vec::new();
            for mode in RoutingMode::ALL {
                let item = CheckMenuItem::new(
                    mode.to_string(),
                    true,
                    initial.routing_mode == mode,
                    None,
                );
                let _ = routing_sub.append(&item);
                routing_items.push((mode, item));
            }

            let restart_item = MenuItem::new("Restart Core", true, None);
            let exit_item = MenuItem::new("Exit", true, None);

            let _ = menu.append(&show_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&connect_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&sysproxy_item);
            let _ = menu.append(&tun_item);
            let _ = menu.append(&lan_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&routing_sub);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&restart_item);
            let _ = menu.append(&exit_item);

            let rgba = build_app_icon_rgba(initial.icon_state());
            let icon = Icon::from_rgba(rgba, 32, 32).ok()?;
            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(initial.tooltip())
                .with_icon(icon)
                .build()
                .ok()?;

            Some(Self {
                tray,
                show_item,
                connect_item,
                sysproxy_item,
                tun_item,
                lan_item,
                routing_items,
                restart_item,
                exit_item,
                last_state: initial,
            })
        }

        pub fn update(&mut self, state: TrayState) {
            if state == self.last_state {
                return;
            }
            if state.icon_state() != self.last_state.icon_state() {
                let rgba = build_app_icon_rgba(state.icon_state());
                if let Ok(icon) = Icon::from_rgba(rgba, 32, 32) {
                    let _ = self.tray.set_icon(Some(icon));
                }
            }
            let _ = self.tray.set_tooltip(Some(state.tooltip()));
            self.connect_item
                .set_text(if state.running { "Disconnect" } else { "Connect" });
            self.sysproxy_item.set_checked(state.system_proxy);
            self.tun_item.set_checked(state.system_tun);
            self.lan_item.set_checked(state.allow_lan);
            for (mode, item) in &self.routing_items {
                item.set_checked(*mode == state.routing_mode);
            }
            self.last_state = state;
        }

        pub fn poll_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                match ev {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        out.push(TrayAction::ShowWindow);
                    }
                    _ => {}
                }
            }
            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                if &ev.id == self.show_item.id() {
                    out.push(TrayAction::ShowWindow);
                } else if &ev.id == self.connect_item.id() {
                    out.push(TrayAction::ToggleConnect);
                } else if &ev.id == self.sysproxy_item.id() {
                    out.push(TrayAction::ToggleSystemProxy);
                } else if &ev.id == self.tun_item.id() {
                    out.push(TrayAction::ToggleTun);
                } else if &ev.id == self.lan_item.id() {
                    out.push(TrayAction::ToggleAllowLan);
                } else if &ev.id == self.restart_item.id() {
                    out.push(TrayAction::RestartCore);
                } else if &ev.id == self.exit_item.id() {
                    out.push(TrayAction::Exit);
                } else if let Some((mode, _)) = self
                    .routing_items
                    .iter()
                    .find(|(_, it)| it.id() == &ev.id)
                {
                    out.push(TrayAction::SelectRouting(*mode));
                }
            }
            out
        }

        pub fn shutdown(self) {
            drop(self.tray);
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::*;

    pub struct PlatformTray;

    impl PlatformTray {
        pub fn spawn(_initial: TrayState) -> Option<Self> {
            None
        }
        pub fn update(&mut self, _state: TrayState) {}
        pub fn poll_actions(&self) -> Vec<TrayAction> {
            Vec::new()
        }
        pub fn shutdown(self) {}
    }
}

pub struct TrayController {
    inner: imp::PlatformTray,
}

impl TrayController {
    pub fn spawn(initial: TrayState) -> Option<Self> {
        imp::PlatformTray::spawn(initial).map(|inner| Self { inner })
    }

    pub fn update(&mut self, state: TrayState) {
        self.inner.update(state);
    }

    pub fn poll_actions(&self) -> Vec<TrayAction> {
        self.inner.poll_actions()
    }

    pub fn shutdown(self) {
        self.inner.shutdown();
    }
}
