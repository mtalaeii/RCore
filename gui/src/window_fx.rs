//! Native OS window transparency & desktop icon integration for `rcore-gui`.
//!
//! - **Linux Desktop Icon (KDE Plasma Wayland / GNOME / X11)**: auto-installs
//!   `~/.local/share/icons/hicolor/128x128/apps/rcore-gui.png` and
//!   `~/.local/share/applications/rcore-gui.desktop` (matching `application_id = "rcore-gui"`)
//!   before the window opens so KDE Plasma displays our custom icon instead of the generic
//!   Wayland "W" placeholder.
//! - **True Window Transparency without `wgpu` RAM overhead**:
//!   - **Linux Wayland**: native `wp_alpha_modifier_v1` via `dlopen("libwayland-client.so.0")`
//!     (works on `tiny-skia` / `softbuffer` `Xrgb8888` surfaces in KDE Plasma 6 KWin, Sway,
//!     Hyprland, GNOME 47+, etc.).
//!   - **Linux X11**: native `_NET_WM_WINDOW_OPACITY` via `dlopen("libX11.so.6")`.
//!   - **Windows 10/11**: native `WS_EX_LAYERED` + `SetLayeredWindowAttributes(LWA_ALPHA)`.

use iced::{window, Task};

#[cfg(target_os = "linux")]
const ICON_128_PNG: &[u8] = include_bytes!("../assets/icon_128.png");

/// Ensure `~/.local/share/applications/rcore-gui.desktop` and the matching 128x128 PNG icon
/// exist on Linux so Wayland compositors (especially KDE Plasma KWin) resolve our custom
/// application icon instead of showing the generic Wayland "W" icon.
pub fn ensure_desktop_icon() {
    #[cfg(target_os = "linux")]
    {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|h| std::path::PathBuf::from(h).join(".local").join("share"))
            });
        let Some(data_home) = data_home else {
            return;
        };

        let icon_dir = data_home
            .join("icons")
            .join("hicolor")
            .join("128x128")
            .join("apps");
        let icon_path = icon_dir.join("rcore-gui.png");
        let apps_dir = data_home.join("applications");
        let desktop_path = apps_dir.join("rcore-gui.desktop");

        let mut changed = false;

        if std::fs::create_dir_all(&icon_dir).is_ok() {
            let needs_icon = std::fs::metadata(&icon_path)
                .map(|m| m.len() != ICON_128_PNG.len() as u64)
                .unwrap_or(true);
            if needs_icon && std::fs::write(&icon_path, ICON_128_PNG).is_ok() {
                changed = true;
            }
        }

        if std::fs::create_dir_all(&apps_dir).is_ok() {
            let exe_path = std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "rcore-gui".into());
            let exec_line = if exe_path.contains(' ') {
                format!("\"{exe_path}\"")
            } else {
                exe_path
            };
            let icon_str = icon_path.to_string_lossy();
            let desktop_content = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=rcore-gui\n\
                 Comment=Pure-Rust Multi-Core Proxy Client\n\
                 Exec={exec_line}\n\
                 Icon={icon_str}\n\
                 Terminal=false\n\
                 Categories=Network;Utility;\n\
                 StartupWMClass=rcore-gui\n"
            );
            let existing = std::fs::read_to_string(&desktop_path).unwrap_or_default();
            if existing != desktop_content
                && std::fs::write(&desktop_path, &desktop_content).is_ok()
            {
                changed = true;
            }
        }

        if changed {
            // Refresh KDE Plasma's sycoca cache once so KWin picks up the new .desktop icon
            // immediately on the very first launch (before Iced maps the Wayland window).
            for tool in ["kbuildsycoca6", "kbuildsycoca5"] {
                if let Ok(status) = std::process::Command::new(tool)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                {
                    if status.success() {
                        break;
                    }
                }
            }
        }
    }
}

/// Release cached native Wayland opacity modifier objects cleanly before closing the window.
pub fn reset_window_opacity_state() {
    #[cfg(target_os = "linux")]
    linux_impl::reset_wayland_state();
}

/// Apply native compositor window opacity (`0.45..=1.0`) to the Iced window.
pub fn apply_window_opacity(id: window::Id, opacity: f32) -> Task<Option<String>> {
    let clamped = opacity.clamp(0.45, 1.0);
    window::run(id, move |win| {
        #[cfg(target_os = "linux")]
        {
            linux_impl::apply_opacity(win, clamped)
        }
        #[cfg(windows)]
        {
            windows_impl::apply_opacity(win, clamped)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (win, clamped);
            None
        }
    })
}

#[cfg(windows)]
mod windows_impl {
    use iced::window::raw_window_handle::RawWindowHandle;
    use iced::window::Window;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetLayeredWindowAttributes, SetWindowLongW, GWL_EXSTYLE, LWA_ALPHA,
        WS_EX_LAYERED,
    };

    pub fn apply_opacity(win: &dyn Window, opacity: f32) -> Option<String> {
        let wh = win.window_handle().ok()?;
        let RawWindowHandle::Win32(h) = wh.as_raw() else {
            return None;
        };
        let hwnd = h.hwnd.get() as HWND;
        let alpha = (opacity * 255.0).round().clamp(115.0, 255.0) as u8;
        unsafe {
            let ex = GetWindowLongW(hwnd, GWL_EXSTYLE);
            if alpha < 255 {
                if (ex & (WS_EX_LAYERED as i32)) == 0 {
                    SetWindowLongW(hwnd, GWL_EXSTYLE, ex | (WS_EX_LAYERED as i32));
                }
                SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA);
            } else if (ex & (WS_EX_LAYERED as i32)) != 0 {
                SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
                SetWindowLongW(hwnd, GWL_EXSTYLE, ex & !(WS_EX_LAYERED as i32));
            }
        }
        Some(format!(
            "Win32 layered window opacity ({:.0}%)",
            (opacity * 100.0).round()
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::{c_char, c_int, c_ulong, c_void, CStr};
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use iced::window::raw_window_handle::{RawDisplayHandle, RawWindowHandle};
    use iced::window::Window;

    pub fn apply_opacity(win: &dyn Window, opacity: f32) -> Option<String> {
        let dh = win.display_handle().ok()?;
        let wh = win.window_handle().ok()?;
        match (dh.as_raw(), wh.as_raw()) {
            (RawDisplayHandle::Wayland(d), RawWindowHandle::Wayland(w)) => {
                if set_wayland_opacity(d.display.as_ptr(), w.surface.as_ptr(), opacity) {
                    Some(format!(
                        "Wayland wp_alpha_modifier_v1 opacity ({:.0}%)",
                        (opacity * 100.0).round()
                    ))
                } else {
                    None
                }
            }
            (RawDisplayHandle::Xlib(d), RawWindowHandle::Xlib(w)) => {
                let disp = d.display?.as_ptr();
                if set_x11_opacity(disp, w.window, opacity) {
                    Some(format!(
                        "X11 _NET_WM_WINDOW_OPACITY ({:.0}%)",
                        (opacity * 100.0).round()
                    ))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    // =========================================================================
    // Linux Wayland: wp_alpha_modifier_v1 via dlopen("libwayland-client.so.0")
    // =========================================================================

    #[repr(C)]
    struct WlMessage {
        name: *const c_char,
        signature: *const c_char,
        types: *const *const WlInterface,
    }
    unsafe impl Sync for WlMessage {}

    #[repr(C)]
    struct WlInterface {
        name: *const c_char,
        version: c_int,
        method_count: c_int,
        methods: *const WlMessage,
        event_count: c_int,
        events: *const WlMessage,
    }
    unsafe impl Sync for WlInterface {}

    #[repr(C)]
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    union WlArgument {
        i: i32,
        u: u32,
        f: i32,
        s: *const c_char,
        o: *mut c_void,
        n: u32,
        a: *mut c_void,
        h: i32,
    }

    #[repr(C)]
    struct WlRegistryListener {
        global: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *const c_char, u32),
        global_remove: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
    }

    #[repr(transparent)]
    struct SyncInterfacePtrs<const N: usize>([*const WlInterface; N]);
    unsafe impl<const N: usize> Sync for SyncInterfacePtrs<N> {}

    static NULL_TYPES_1: SyncInterfacePtrs<1> = SyncInterfacePtrs([ptr::null()]);
    static SURFACE_REQ_TYPES: SyncInterfacePtrs<2> =
        SyncInterfacePtrs([&WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE, ptr::null()]);

    static WP_ALPHA_MODIFIER_SURFACE_METHODS: [WlMessage; 2] = [
        WlMessage {
            name: b"destroy\0".as_ptr().cast(),
            signature: b"\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
        WlMessage {
            name: b"set_multiplier\0".as_ptr().cast(),
            signature: b"u\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
    ];

    static WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE: WlInterface = WlInterface {
        name: b"wp_alpha_modifier_surface_v1\0".as_ptr().cast(),
        version: 1,
        method_count: 2,
        methods: WP_ALPHA_MODIFIER_SURFACE_METHODS.as_ptr(),
        event_count: 0,
        events: ptr::null(),
    };

    static WP_ALPHA_MODIFIER_METHODS: [WlMessage; 2] = [
        WlMessage {
            name: b"destroy\0".as_ptr().cast(),
            signature: b"\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
        WlMessage {
            name: b"get_surface\0".as_ptr().cast(),
            signature: b"no\0".as_ptr().cast(),
            types: SURFACE_REQ_TYPES.0.as_ptr(),
        },
    ];

    static WP_ALPHA_MODIFIER_V1_INTERFACE: WlInterface = WlInterface {
        name: b"wp_alpha_modifier_v1\0".as_ptr().cast(),
        version: 1,
        method_count: 2,
        methods: WP_ALPHA_MODIFIER_METHODS.as_ptr(),
        event_count: 0,
        events: ptr::null(),
    };

    struct WlApi {
        display_create_queue: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        event_queue_destroy: unsafe extern "C" fn(*mut c_void),
        display_roundtrip_queue: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
        display_flush: unsafe extern "C" fn(*mut c_void) -> c_int,
        proxy_create_wrapper: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        proxy_wrapper_destroy: unsafe extern "C" fn(*mut c_void),
        proxy_set_queue: unsafe extern "C" fn(*mut c_void, *mut c_void),
        proxy_add_listener:
            unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> c_int,
        proxy_marshal_array_flags: unsafe extern "C" fn(
            *mut c_void,
            u32,
            *const WlInterface,
            u32,
            u32,
            *mut WlArgument,
        ) -> *mut c_void,
        proxy_get_version: unsafe extern "C" fn(*mut c_void) -> u32,
        proxy_destroy: unsafe extern "C" fn(*mut c_void),
        wl_registry_interface: *const WlInterface,
    }
    unsafe impl Send for WlApi {}
    unsafe impl Sync for WlApi {}

    struct WaylandAlphaState {
        display_ptr: usize,
        surface_ptr: usize,
        manager: usize,
        alpha_surface: usize,
    }

    static WL_API: OnceLock<Option<WlApi>> = OnceLock::new();
    static WAYLAND_ALPHA: OnceLock<Mutex<Option<WaylandAlphaState>>> = OnceLock::new();

    pub fn reset_wayland_state() {
        let Some(wl) = get_wl_api() else {
            return;
        };
        let Some(lock) = WAYLAND_ALPHA.get() else {
            return;
        };
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if let Some(old) = guard.take() {
            unsafe {
                let mut dummy = [WlArgument { u: 0 }];
                (wl.proxy_marshal_array_flags)(
                    old.alpha_surface as *mut c_void,
                    0, // destroy
                    ptr::null(),
                    1,
                    1, // WL_MARSHAL_FLAG_DESTROY
                    dummy.as_mut_ptr(),
                );
                (wl.proxy_marshal_array_flags)(
                    old.manager as *mut c_void,
                    0, // destroy
                    ptr::null(),
                    1,
                    1, // WL_MARSHAL_FLAG_DESTROY
                    dummy.as_mut_ptr(),
                );
                (wl.display_flush)(old.display_ptr as *mut c_void);
            }
        }
    }

    unsafe fn load_sym<T: Copy>(lib: *mut c_void, name: &'static [u8]) -> Option<T> {
        let p = libc::dlsym(lib, name.as_ptr().cast());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    fn get_wl_api() -> Option<&'static WlApi> {
        WL_API
            .get_or_init(|| unsafe {
                let lib = libc::dlopen(
                    b"libwayland-client.so.0\0".as_ptr().cast(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if lib.is_null() {
                    return None;
                }
                let reg_iface =
                    libc::dlsym(lib, b"wl_registry_interface\0".as_ptr().cast()) as *const WlInterface;
                if reg_iface.is_null() {
                    return None;
                }
                Some(WlApi {
                    display_create_queue: load_sym(lib, b"wl_display_create_queue\0")?,
                    event_queue_destroy: load_sym(lib, b"wl_event_queue_destroy\0")?,
                    display_roundtrip_queue: load_sym(lib, b"wl_display_roundtrip_queue\0")?,
                    display_flush: load_sym(lib, b"wl_display_flush\0")?,
                    proxy_create_wrapper: load_sym(lib, b"wl_proxy_create_wrapper\0")?,
                    proxy_wrapper_destroy: load_sym(lib, b"wl_proxy_wrapper_destroy\0")?,
                    proxy_set_queue: load_sym(lib, b"wl_proxy_set_queue\0")?,
                    proxy_add_listener: load_sym(lib, b"wl_proxy_add_listener\0")?,
                    proxy_marshal_array_flags: load_sym(lib, b"wl_proxy_marshal_array_flags\0")?,
                    proxy_get_version: load_sym(lib, b"wl_proxy_get_version\0")?,
                    proxy_destroy: load_sym(lib, b"wl_proxy_destroy\0")?,
                    wl_registry_interface: reg_iface,
                })
            })
            .as_ref()
    }

    unsafe extern "C" fn on_registry_global(
        data: *mut c_void,
        _registry: *mut c_void,
        name: u32,
        interface: *const c_char,
        _version: u32,
    ) {
        if interface.is_null() || data.is_null() {
            return;
        }
        if CStr::from_ptr(interface).to_bytes() == b"wp_alpha_modifier_v1" {
            *(data as *mut Option<u32>) = Some(name);
        }
    }

    unsafe extern "C" fn on_registry_global_remove(
        _data: *mut c_void,
        _registry: *mut c_void,
        _name: u32,
    ) {
    }

    fn set_wayland_opacity(display: *mut c_void, surface: *mut c_void, opacity: f32) -> bool {
        if display.is_null() || surface.is_null() {
            return false;
        }
        let Some(wl) = get_wl_api() else {
            return false;
        };
        let lock = WAYLAND_ALPHA.get_or_init(|| Mutex::new(None));
        let Ok(mut guard) = lock.lock() else {
            return false;
        };

        let factor = ((opacity.clamp(0.45, 1.0) as f64) * (u32::MAX as f64))
            .round()
            .clamp(0.0, u32::MAX as f64) as u32;

        unsafe {
            // Fast path: reuse existing wp_alpha_modifier_surface_v1 for this surface
            if let Some(ref st) = *guard {
                if st.display_ptr == display as usize && st.surface_ptr == surface as usize {
                    let mut args = [WlArgument { u: factor }];
                    (wl.proxy_marshal_array_flags)(
                        st.alpha_surface as *mut c_void,
                        1, // set_multiplier
                        ptr::null(),
                        1,
                        0,
                        args.as_mut_ptr(),
                    );
                    let surf_ver = (wl.proxy_get_version)(surface).max(1);
                    let mut dummy = [WlArgument { u: 0 }];
                    (wl.proxy_marshal_array_flags)(
                        surface,
                        6, // wl_surface::commit
                        ptr::null(),
                        surf_ver,
                        0,
                        dummy.as_mut_ptr(),
                    );
                    (wl.display_flush)(display);
                    return true;
                }
            }

            // Surface changed (e.g. window re-shown): destroy stale modifier objects first
            if let Some(old) = guard.take() {
                let mut dummy = [WlArgument { u: 0 }];
                // WL_MARSHAL_FLAG_DESTROY = 1
                (wl.proxy_marshal_array_flags)(
                    old.alpha_surface as *mut c_void,
                    0, // destroy
                    ptr::null(),
                    1,
                    1,
                    dummy.as_mut_ptr(),
                );
                (wl.proxy_marshal_array_flags)(
                    old.manager as *mut c_void,
                    0, // destroy
                    ptr::null(),
                    1,
                    1,
                    dummy.as_mut_ptr(),
                );
            }

            // Create an isolated event queue so our registry roundtrip never touches winit's queue
            let queue = (wl.display_create_queue)(display);
            if queue.is_null() {
                return false;
            }
            let disp_wrapper = (wl.proxy_create_wrapper)(display);
            if disp_wrapper.is_null() {
                (wl.event_queue_destroy)(queue);
                return false;
            }
            (wl.proxy_set_queue)(disp_wrapper, queue);

            // wl_display::get_registry (opcode 1)
            let mut reg_args = [WlArgument { n: 0 }];
            let registry = (wl.proxy_marshal_array_flags)(
                disp_wrapper,
                1,
                wl.wl_registry_interface,
                1,
                0,
                reg_args.as_mut_ptr(),
            );
            if registry.is_null() {
                (wl.proxy_wrapper_destroy)(disp_wrapper);
                (wl.event_queue_destroy)(queue);
                return false;
            }

            let mut found_global: Option<u32> = None;
            let listener = WlRegistryListener {
                global: on_registry_global,
                global_remove: on_registry_global_remove,
            };
            (wl.proxy_add_listener)(
                registry,
                (&listener as *const WlRegistryListener).cast(),
                (&mut found_global as *mut Option<u32>).cast(),
            );
            let rt = (wl.display_roundtrip_queue)(display, queue);

            let Some(global_name) = (if rt >= 0 { found_global } else { None }) else {
                (wl.proxy_destroy)(registry);
                (wl.proxy_wrapper_destroy)(disp_wrapper);
                (wl.event_queue_destroy)(queue);
                return false;
            };

            // wl_registry::bind (opcode 0, signature "usun")
            let mut bind_args = [
                WlArgument { u: global_name },
                WlArgument {
                    s: b"wp_alpha_modifier_v1\0".as_ptr().cast(),
                },
                WlArgument { u: 1 },
                WlArgument { n: 0 },
            ];
            let manager = (wl.proxy_marshal_array_flags)(
                registry,
                0,
                &WP_ALPHA_MODIFIER_V1_INTERFACE,
                1,
                0,
                bind_args.as_mut_ptr(),
            );

            // Detach registry & temp queue cleanly after binding
            if manager.is_null() {
                (wl.proxy_destroy)(registry);
                (wl.proxy_wrapper_destroy)(disp_wrapper);
                (wl.event_queue_destroy)(queue);
                return false;
            }

            // wp_alpha_modifier_v1::get_surface (opcode 1, signature "no")
            let mut get_args = [WlArgument { n: 0 }, WlArgument { o: surface }];
            let alpha_surface = (wl.proxy_marshal_array_flags)(
                manager,
                1,
                &WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE,
                1,
                0,
                get_args.as_mut_ptr(),
            );

            // Move long-lived proxies back to default queue before destroying our private queue
            (wl.proxy_set_queue)(manager, ptr::null_mut());
            if !alpha_surface.is_null() {
                (wl.proxy_set_queue)(alpha_surface, ptr::null_mut());
            }
            (wl.proxy_destroy)(registry);
            (wl.proxy_wrapper_destroy)(disp_wrapper);
            (wl.event_queue_destroy)(queue);

            if alpha_surface.is_null() {
                let mut dummy = [WlArgument { u: 0 }];
                (wl.proxy_marshal_array_flags)(manager, 0, ptr::null(), 1, 1, dummy.as_mut_ptr());
                return false;
            }

            // wp_alpha_modifier_surface_v1::set_multiplier (opcode 1) + wl_surface::commit (opcode 6)
            let mut set_args = [WlArgument { u: factor }];
            (wl.proxy_marshal_array_flags)(
                alpha_surface,
                1,
                ptr::null(),
                1,
                0,
                set_args.as_mut_ptr(),
            );
            let surf_ver = (wl.proxy_get_version)(surface).max(1);
            let mut dummy = [WlArgument { u: 0 }];
            (wl.proxy_marshal_array_flags)(
                surface,
                6,
                ptr::null(),
                surf_ver,
                0,
                dummy.as_mut_ptr(),
            );
            (wl.display_flush)(display);

            *guard = Some(WaylandAlphaState {
                display_ptr: display as usize,
                surface_ptr: surface as usize,
                manager: manager as usize,
                alpha_surface: alpha_surface as usize,
            });
            true
        }
    }

    // =========================================================================
    // Linux X11: _NET_WM_WINDOW_OPACITY via dlopen("libX11.so.6")
    // =========================================================================

    struct X11Api {
        intern_atom: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_ulong,
        change_property: unsafe extern "C" fn(
            *mut c_void,
            c_ulong,
            c_ulong,
            c_ulong,
            c_int,
            c_int,
            *const u8,
            c_int,
        ) -> c_int,
        flush: unsafe extern "C" fn(*mut c_void) -> c_int,
    }
    unsafe impl Send for X11Api {}
    unsafe impl Sync for X11Api {}

    static X11_API: OnceLock<Option<X11Api>> = OnceLock::new();

    fn get_x11_api() -> Option<&'static X11Api> {
        X11_API
            .get_or_init(|| unsafe {
                let lib = libc::dlopen(
                    b"libX11.so.6\0".as_ptr().cast(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if lib.is_null() {
                    return None;
                }
                Some(X11Api {
                    intern_atom: load_sym(lib, b"XInternAtom\0")?,
                    change_property: load_sym(lib, b"XChangeProperty\0")?,
                    flush: load_sym(lib, b"XFlush\0")?,
                })
            })
            .as_ref()
    }

    fn set_x11_opacity(display: *mut c_void, window: c_ulong, opacity: f32) -> bool {
        if display.is_null() || window == 0 {
            return false;
        }
        let Some(x11) = get_x11_api() else {
            return false;
        };
        let cardinal: c_ulong = ((opacity.clamp(0.45, 1.0) as f64) * (u32::MAX as f64))
            .round()
            .clamp(0.0, u32::MAX as f64) as c_ulong;
        unsafe {
            let atom = (x11.intern_atom)(
                display,
                b"_NET_WM_WINDOW_OPACITY\0".as_ptr().cast(),
                0,
            );
            if atom == 0 {
                return false;
            }
            // XA_CARDINAL = 6, format = 32, PropModeReplace = 0
            (x11.change_property)(
                display,
                window,
                atom,
                6,
                32,
                0,
                (&cardinal as *const c_ulong).cast(),
                1,
            );
            (x11.flush)(display);
        }
        true
    }
}
