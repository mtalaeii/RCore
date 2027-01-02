//! Cross-platform Throne-style System Tray / Taskbar icon & context menu.
//!
//! - **Linux**: Pure-Rust StatusNotifierItem (`ksni` over D-Bus) — zero GTK/C deps,
//!   works natively on KDE Plasma 5/6 (Wayland & X11), GNOME AppIndicator, XFCE, Waybar.
//! - **Windows**: Native Win32 notification-area icon (`tray-icon`) with context menu.
//! - Supports dynamic color-coded crown icon (Stopped = slate gray, Connected = emerald green,
//!   TUN = electric blue), left-click Show Window, close-to-tray, and clean complete Exit.

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
#[cfg(target_os = "linux")]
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

const ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
const ICON_32_RGBA: &[u8] = include_bytes!("../assets/icon_32.rgba");

/// Returns the crisp 64x64 RGBA application icon (converted from the custom V2/Rust shield artwork).
pub fn build_window_icon_rgba() -> Vec<u8> {
    ICON_64_RGBA.to_vec()
}

/// Returns the 32x32 RGBA system tray icon based on the custom app icon, with a live
/// bottom-right status dot when connected (green = Proxy, blue = TUN).
pub fn build_app_icon_rgba(state: TrayIconState) -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    let mut buf = ICON_32_RGBA.to_vec();

    let dot_color: Option<[u8; 3]> = match state {
        TrayIconState::Stopped => None,
        TrayIconState::ConnectedProxy => Some([42, 224, 114]),
        TrayIconState::ConnectedTun => Some([56, 162, 255]),
    };

    if let Some(rgb) = dot_color {
        let cx = 25.0f32;
        let cy = 25.0f32;
        let r_inner = 4.6f32;
        let r_outer = 6.2f32;
        for y in 18..H {
            for x in 18..W {
                let dx = (x as f32 + 0.5) - cx;
                let dy = (y as f32 + 0.5) - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist <= r_outer {
                    let idx = (y * W + x) * 4;
                    if dist <= r_inner {
                        buf[idx] = rgb[0];
                        buf[idx + 1] = rgb[1];
                        buf[idx + 2] = rgb[2];
                        buf[idx + 3] = 255;
                    } else {
                        // Crisp dark ring around the status dot for high contrast
                        buf[idx] = 16;
                        buf[idx + 1] = 19;
                        buf[idx + 2] = 24;
                        buf[idx + 3] = 255;
                    }
                }
            }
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
