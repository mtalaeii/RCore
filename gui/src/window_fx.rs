//! Native OS window transparency, frosted background blur & desktop icon integration
//! for `rcore-gui` — with zero `wgpu`/Vulkan RAM overhead.
//!
//! - **Linux Desktop Icon (KDE Plasma Wayland / GNOME / X11)**: auto-installs
//!   `~/.local/share/icons/hicolor/128x128/apps/rcore-gui.png` and
//!   `~/.local/share/applications/rcore-gui.desktop` (matching `application_id = "rcore-gui"`)
//!   before the window opens so KDE Plasma displays our custom icon instead of the generic
//!   Wayland "W" placeholder.
//! - **True Window Transparency + Background Blur without `wgpu` RAM overhead**:
//!   - **Linux Wayland**: native `wp_alpha_modifier_v1` (opacity) + `org_kde_kwin_blur_manager`
//!     (KDE Plasma KWin frosted blur behind window) via `dlopen("libwayland-client.so.0")`.
//!   - **Linux X11**: native `_NET_WM_WINDOW_OPACITY` + `_KDE_NET_WM_BLUR_BEHIND_REGION`
//!     via `dlopen("libX11.so.6")` (works on KWin X11 & Picom).
//!   - **Windows 10/11**: native `DwmSetWindowAttribute` (`DWMWA_USE_IMMERSIVE_DARK_MODE`,
//!     `DWMWA_WINDOW_CORNER_PREFERENCE`, `DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_TRANSIENTWINDOW`),
//!     `DwmExtendFrameIntoClientArea`, `SetWindowCompositionAttribute(ACCENT_ENABLE_ACRYLICBLURBEHIND)`,
//!     and `WS_EX_LAYERED` + `SetLayeredWindowAttributes(LWA_ALPHA)` opacity.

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

/// Release cached native Wayland opacity & blur proxies cleanly before closing the window.
pub fn reset_window_opacity_state() {
    #[cfg(target_os = "linux")]
    linux_impl::reset_wayland_state();
}

/// Apply native compositor window opacity (`0.45..=1.0`) and optional frosted background blur
/// to the Iced window across Linux Wayland, Linux X11, and Windows 10/11.
pub fn apply_window_effects(
    id: window::Id,
    opacity: f32,
    blur: bool,
    is_light: bool,
) -> Task<Option<String>> {
    let clamped = opacity.clamp(0.45, 1.0);
    window::run(id, move |win| {
        #[cfg(target_os = "linux")]
        {
            let _ = is_light;
            linux_impl::apply_effects(win, clamped, blur)
        }
        #[cfg(windows)]
        {
            windows_impl::apply_effects(win, clamped, blur, is_light)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (win, clamped, blur, is_light);
            None
        }
    })
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;

    use iced::window::raw_window_handle::RawWindowHandle;
    use iced::window::Window;
    use windows_sys::Win32::Foundation::{BOOL, HWND};
    use windows_sys::Win32::Graphics::Dwm::{
        DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMSBT_NONE, DWMSBT_TRANSIENTWINDOW,
        DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows_sys::Win32::UI::Controls::MARGINS;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetLayeredWindowAttributes, SetWindowLongW, GWL_EXSTYLE, LWA_ALPHA,
        WS_EX_LAYERED,
    };

    #[repr(C)]
    struct AccentPolicy {
        accent_state: u32,
        accent_flags: u32,
        gradient_color: u32,
        animation_id: u32,
    }

    #[repr(C)]
    struct WindowCompositionAttribData {
        attrib: u32,
        pv_data: *mut c_void,
        cb_data: usize,
    }

    type SetWindowCompositionAttributeFn =
        unsafe extern "system" fn(HWND, *mut WindowCompositionAttribData) -> BOOL;

    const WCA_ACCENT_POLICY: u32 = 19;
    const ACCENT_DISABLED: u32 = 0;
    const ACCENT_ENABLE_BLURBEHIND: u32 = 3;
    const ACCENT_ENABLE_ACRYLICBLURBEHIND: u32 = 4;

    unsafe fn apply_accent_policy(hwnd: HWND, enable_blur: bool, opacity: f32, is_light: bool) -> bool {
        let user32 = GetModuleHandleA(b"user32.dll\0".as_ptr());
        if user32.is_null() {
            return false;
        }
        let Some(proc_addr) =
            GetProcAddress(user32, b"SetWindowCompositionAttribute\0".as_ptr())
        else {
            return false;
        };
        let set_wca: SetWindowCompositionAttributeFn = std::mem::transmute(proc_addr);

        if !enable_blur {
            let mut policy = AccentPolicy {
                accent_state: ACCENT_DISABLED,
                accent_flags: 0,
                gradient_color: 0,
                animation_id: 0,
            };
            let mut data = WindowCompositionAttribData {
                attrib: WCA_ACCENT_POLICY,
                pv_data: (&mut policy as *mut AccentPolicy).cast(),
                cb_data: std::mem::size_of::<AccentPolicy>(),
            };
            return set_wca(hwnd, &mut data) != 0;
        }

        // ABGR tint matching Usque Dark (#0E0E10) or Usque Light (#F5F4F1)
        let tint_alpha = ((opacity * 0.85) * 255.0).round().clamp(96.0, 230.0) as u32;
        let bgr: u32 = if is_light { 0x00F1_F4F5 } else { 0x0010_0E0E };
        let gradient = (tint_alpha << 24) | bgr;

        let mut policy = AccentPolicy {
            accent_state: ACCENT_ENABLE_ACRYLICBLURBEHIND,
            accent_flags: 2,
            gradient_color: gradient,
            animation_id: 0,
        };
        let mut data = WindowCompositionAttribData {
            attrib: WCA_ACCENT_POLICY,
            pv_data: (&mut policy as *mut AccentPolicy).cast(),
            cb_data: std::mem::size_of::<AccentPolicy>(),
        };
        if set_wca(hwnd, &mut data) != 0 {
            return true;
        }
        // Fallback to classic Win10 blur-behind if Acrylic is unsupported
        policy.accent_state = ACCENT_ENABLE_BLURBEHIND;
        set_wca(hwnd, &mut data) != 0
    }

    pub fn apply_effects(win: &dyn Window, opacity: f32, blur: bool, is_light: bool) -> Option<String> {
        let wh = win.window_handle().ok()?;
        let RawWindowHandle::Win32(h) = wh.as_raw() else {
            return None;
        };
        let hwnd = h.hwnd.get() as HWND;
        let want_blur = blur && opacity < 0.995;
        let alpha = (opacity * 255.0).round().clamp(115.0, 255.0) as u8;

        unsafe {
            // Sync Windows 10/11 titlebar theme & Win11 rounded corners
            let dark_mode: i32 = if is_light { 0 } else { 1 };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&dark_mode as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
            let corner: i32 = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                (&corner as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );

            // Extend glass frame & apply Windows 11 Acrylic backdrop + Win10/11 AccentPolicy blur
            let margins = if want_blur {
                MARGINS {
                    cxLeftWidth: -1,
                    cxRightWidth: -1,
                    cyTopHeight: -1,
                    cyBottomHeight: -1,
                }
            } else {
                MARGINS {
                    cxLeftWidth: 0,
                    cxRightWidth: 0,
                    cyTopHeight: 0,
                    cyBottomHeight: 0,
                }
            };
            let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);

            let backdrop: i32 = if want_blur {
                DWMSBT_TRANSIENTWINDOW
            } else {
                DWMSBT_NONE
            };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE as u32,
                (&backdrop as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
            let blur_ok = apply_accent_policy(hwnd, want_blur, opacity, is_light);

            // Apply smooth window-level alpha over tiny-skia/softbuffer surface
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

            let blur_tag = if want_blur && blur_ok {
                " + DWM Acrylic blur"
            } else if want_blur {
                " + DWM backdrop"
            } else {
                ""
            };
            Some(format!(
                "Win32 layered opacity ({:.0}%){blur_tag}",
                (opacity * 100.0).round()
            ))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::{c_char, c_int, c_ulong, c_void, CStr};
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use iced::window::raw_window_handle::{RawDisplayHandle, RawWindowHandle};
    use iced::window::Window;

    pub fn apply_effects(win: &dyn Window, opacity: f32, blur: bool) -> Option<String> {
        let dh = win.display_handle().ok()?;
        let wh = win.window_handle().ok()?;
        match (dh.as_raw(), wh.as_raw()) {
            (RawDisplayHandle::Wayland(d), RawWindowHandle::Wayland(w)) => {
                let (alpha_ok, blur_ok) =
                    set_wayland_effects(d.display.as_ptr(), w.surface.as_ptr(), opacity, blur);
                if alpha_ok || blur_ok {
                    let blur_str = if blur && opacity < 0.995 && blur_ok {
                        " + KWin blur"
                    } else {
                        ""
                    };
                    Some(format!(
                        "Wayland opacity ({:.0}%){blur_str}",
                        (opacity * 100.0).round()
                    ))
                } else {
                    None
                }
            }
            (RawDisplayHandle::Xlib(d), RawWindowHandle::Xlib(w)) => {
                let disp = d.display?.as_ptr();
                let (alpha_ok, blur_ok) = set_x11_effects(disp, w.window, opacity, blur);
                if alpha_ok || blur_ok {
                    let blur_str = if blur && opacity < 0.995 && blur_ok {
                        " + X11 blur-behind"
                    } else {
                        ""
                    };
                    Some(format!(
                        "X11 opacity ({:.0}%){blur_str}",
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
    // Linux Wayland: wp_alpha_modifier_v1 + org_kde_kwin_blur_manager
    // via dlopen("libwayland-client.so.0")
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
    static ALPHA_SURFACE_REQ_TYPES: SyncInterfacePtrs<2> =
        SyncInterfacePtrs([&WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE, ptr::null()]);
    static BLUR_CREATE_REQ_TYPES: SyncInterfacePtrs<2> =
        SyncInterfacePtrs([&ORG_KDE_KWIN_BLUR_INTERFACE, ptr::null()]);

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
            types: ALPHA_SURFACE_REQ_TYPES.0.as_ptr(),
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

    // KDE Plasma KWin blur protocol: org_kde_kwin_blur_manager (v1) + org_kde_kwin_blur (v1)
    static ORG_KDE_KWIN_BLUR_METHODS: [WlMessage; 3] = [
        WlMessage {
            name: b"commit\0".as_ptr().cast(),
            signature: b"\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
        WlMessage {
            name: b"set_region\0".as_ptr().cast(),
            signature: b"?o\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
        WlMessage {
            name: b"release\0".as_ptr().cast(),
            signature: b"\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
    ];

    static ORG_KDE_KWIN_BLUR_INTERFACE: WlInterface = WlInterface {
        name: b"org_kde_kwin_blur\0".as_ptr().cast(),
        version: 1,
        method_count: 3,
        methods: ORG_KDE_KWIN_BLUR_METHODS.as_ptr(),
        event_count: 0,
        events: ptr::null(),
    };

    static ORG_KDE_KWIN_BLUR_MANAGER_METHODS: [WlMessage; 2] = [
        WlMessage {
            name: b"create\0".as_ptr().cast(),
            signature: b"no\0".as_ptr().cast(),
            types: BLUR_CREATE_REQ_TYPES.0.as_ptr(),
        },
        WlMessage {
            name: b"unset\0".as_ptr().cast(),
            signature: b"o\0".as_ptr().cast(),
            types: NULL_TYPES_1.0.as_ptr(),
        },
    ];

    static ORG_KDE_KWIN_BLUR_MANAGER_INTERFACE: WlInterface = WlInterface {
        name: b"org_kde_kwin_blur_manager\0".as_ptr().cast(),
        version: 1,
        method_count: 2,
        methods: ORG_KDE_KWIN_BLUR_MANAGER_METHODS.as_ptr(),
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

    struct WaylandFxState {
        display_ptr: usize,
        surface_ptr: usize,
        alpha_manager: Option<usize>,
        alpha_surface: Option<usize>,
        blur_manager: Option<usize>,
        blur_surface: Option<usize>,
    }

    static WL_API: OnceLock<Option<WlApi>> = OnceLock::new();
    static WAYLAND_FX: OnceLock<Mutex<Option<WaylandFxState>>> = OnceLock::new();

    unsafe fn destroy_wayland_state(wl: &WlApi, old: WaylandFxState) {
        let mut dummy = [WlArgument { u: 0 }];
        if let Some(a_surf) = old.alpha_surface {
            (wl.proxy_marshal_array_flags)(
                a_surf as *mut c_void,
                0, // wp_alpha_modifier_surface_v1::destroy
                ptr::null(),
                1,
                1, // WL_MARSHAL_FLAG_DESTROY
                dummy.as_mut_ptr(),
            );
        }
        if let Some(a_mgr) = old.alpha_manager {
            (wl.proxy_marshal_array_flags)(
                a_mgr as *mut c_void,
                0, // wp_alpha_modifier_v1::destroy
                ptr::null(),
                1,
                1,
                dummy.as_mut_ptr(),
            );
        }
        if let Some(b_surf) = old.blur_surface {
            (wl.proxy_marshal_array_flags)(
                b_surf as *mut c_void,
                2, // org_kde_kwin_blur::release
                ptr::null(),
                1,
                1, // WL_MARSHAL_FLAG_DESTROY
                dummy.as_mut_ptr(),
            );
        }
        if let Some(b_mgr) = old.blur_manager {
            // org_kde_kwin_blur_manager v1 has no protocol destroy request; destroy client proxy
            (wl.proxy_destroy)(b_mgr as *mut c_void);
        }
    }

    pub fn reset_wayland_state() {
        let Some(wl) = get_wl_api() else {
            return;
        };
        let Some(lock) = WAYLAND_FX.get() else {
            return;
        };
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if let Some(old) = guard.take() {
            let disp = old.display_ptr as *mut c_void;
            unsafe {
                destroy_wayland_state(wl, old);
                (wl.display_flush)(disp);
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

    struct RegistryGlobals {
        alpha_global: Option<u32>,
        blur_global: Option<u32>,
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
        let globals = &mut *(data as *mut RegistryGlobals);
        match CStr::from_ptr(interface).to_bytes() {
            b"wp_alpha_modifier_v1" => globals.alpha_global = Some(name),
            b"org_kde_kwin_blur_manager" => globals.blur_global = Some(name),
            _ => {}
        }
    }

    unsafe extern "C" fn on_registry_global_remove(
        _data: *mut c_void,
        _registry: *mut c_void,
        _name: u32,
    ) {
    }

    unsafe fn apply_blur_on_state(
        wl: &WlApi,
        st: &mut WaylandFxState,
        surface: *mut c_void,
        want_blur: bool,
    ) -> bool {
        let Some(bm_ptr) = st.blur_manager else {
            return false;
        };
        let bm = bm_ptr as *mut c_void;
        if want_blur {
            let b_surf = match st.blur_surface {
                Some(p) => p as *mut c_void,
                None => {
                    let mut create_args = [WlArgument { n: 0 }, WlArgument { o: surface }];
                    let created = (wl.proxy_marshal_array_flags)(
                        bm,
                        0, // org_kde_kwin_blur_manager::create
                        &ORG_KDE_KWIN_BLUR_INTERFACE,
                        1,
                        0,
                        create_args.as_mut_ptr(),
                    );
                    if created.is_null() {
                        return false;
                    }
                    (wl.proxy_set_queue)(created, ptr::null_mut());
                    st.blur_surface = Some(created as usize);
                    created
                }
            };
            // region = NULL -> blur entire surface behind window
            let mut region_args = [WlArgument { o: ptr::null_mut() }];
            (wl.proxy_marshal_array_flags)(
                b_surf,
                1, // org_kde_kwin_blur::set_region
                ptr::null(),
                1,
                0,
                region_args.as_mut_ptr(),
            );
            let mut dummy = [WlArgument { u: 0 }];
            (wl.proxy_marshal_array_flags)(
                b_surf,
                0, // org_kde_kwin_blur::commit
                ptr::null(),
                1,
                0,
                dummy.as_mut_ptr(),
            );
            true
        } else {
            if let Some(old_bs) = st.blur_surface.take() {
                let mut dummy = [WlArgument { u: 0 }];
                (wl.proxy_marshal_array_flags)(
                    old_bs as *mut c_void,
                    2, // org_kde_kwin_blur::release
                    ptr::null(),
                    1,
                    1, // WL_MARSHAL_FLAG_DESTROY
                    dummy.as_mut_ptr(),
                );
            }
            let mut unset_args = [WlArgument { o: surface }];
            (wl.proxy_marshal_array_flags)(
                bm,
                1, // org_kde_kwin_blur_manager::unset
                ptr::null(),
                1,
                0,
                unset_args.as_mut_ptr(),
            );
            true
        }
    }

    unsafe fn commit_surface(wl: &WlApi, display: *mut c_void, surface: *mut c_void) {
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
    }

    fn set_wayland_effects(
        display: *mut c_void,
        surface: *mut c_void,
        opacity: f32,
        blur: bool,
    ) -> (bool, bool) {
        if display.is_null() || surface.is_null() {
            return (false, false);
        }
        let Some(wl) = get_wl_api() else {
            return (false, false);
        };
        let lock = WAYLAND_FX.get_or_init(|| Mutex::new(None));
        let Ok(mut guard) = lock.lock() else {
            return (false, false);
        };

        let factor = ((opacity.clamp(0.45, 1.0) as f64) * (u32::MAX as f64))
            .round()
            .clamp(0.0, u32::MAX as f64) as u32;
        let want_blur = blur && opacity < 0.995;

        unsafe {
            // Fast path: reuse bound Wayland globals for this surface
            if let Some(ref mut st) = *guard {
                if st.display_ptr == display as usize && st.surface_ptr == surface as usize {
                    let mut alpha_ok = false;
                    if let Some(a_surf) = st.alpha_surface {
                        let mut args = [WlArgument { u: factor }];
                        (wl.proxy_marshal_array_flags)(
                            a_surf as *mut c_void,
                            1, // set_multiplier
                            ptr::null(),
                            1,
                            0,
                            args.as_mut_ptr(),
                        );
                        alpha_ok = true;
                    }
                    let blur_ok = apply_blur_on_state(wl, st, surface, want_blur);
                    commit_surface(wl, display, surface);
                    return (alpha_ok, blur_ok);
                }
            }

            // Surface changed (e.g. window re-shown from tray): destroy stale proxies first
            if let Some(old) = guard.take() {
                destroy_wayland_state(wl, old);
            }

            // Isolated Wayland queue so our registry roundtrip never touches winit's queue
            let queue = (wl.display_create_queue)(display);
            if queue.is_null() {
                return (false, false);
            }
            let disp_wrapper = (wl.proxy_create_wrapper)(display);
            if disp_wrapper.is_null() {
                (wl.event_queue_destroy)(queue);
                return (false, false);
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
                return (false, false);
            }

            let mut globals = RegistryGlobals {
                alpha_global: None,
                blur_global: None,
            };
            let listener = WlRegistryListener {
                global: on_registry_global,
                global_remove: on_registry_global_remove,
            };
            (wl.proxy_add_listener)(
                registry,
                (&listener as *const WlRegistryListener).cast(),
                (&mut globals as *mut RegistryGlobals).cast(),
            );
            let rt = (wl.display_roundtrip_queue)(display, queue);
            if rt < 0 || (globals.alpha_global.is_none() && globals.blur_global.is_none()) {
                (wl.proxy_destroy)(registry);
                (wl.proxy_wrapper_destroy)(disp_wrapper);
                (wl.event_queue_destroy)(queue);
                return (false, false);
            }

            // Bind wp_alpha_modifier_v1 if advertised
            let mut alpha_manager: Option<usize> = None;
            let mut alpha_surface: Option<usize> = None;
            if let Some(name) = globals.alpha_global {
                let mut bind_args = [
                    WlArgument { u: name },
                    WlArgument {
                        s: b"wp_alpha_modifier_v1\0".as_ptr().cast(),
                    },
                    WlArgument { u: 1 },
                    WlArgument { n: 0 },
                ];
                let mgr = (wl.proxy_marshal_array_flags)(
                    registry,
                    0,
                    &WP_ALPHA_MODIFIER_V1_INTERFACE,
                    1,
                    0,
                    bind_args.as_mut_ptr(),
                );
                if !mgr.is_null() {
                    let mut get_args = [WlArgument { n: 0 }, WlArgument { o: surface }];
                    let a_surf = (wl.proxy_marshal_array_flags)(
                        mgr,
                        1, // get_surface
                        &WP_ALPHA_MODIFIER_SURFACE_V1_INTERFACE,
                        1,
                        0,
                        get_args.as_mut_ptr(),
                    );
                    (wl.proxy_set_queue)(mgr, ptr::null_mut());
                    if !a_surf.is_null() {
                        (wl.proxy_set_queue)(a_surf, ptr::null_mut());
                        alpha_manager = Some(mgr as usize);
                        alpha_surface = Some(a_surf as usize);
                    } else {
                        let mut dummy = [WlArgument { u: 0 }];
                        (wl.proxy_marshal_array_flags)(mgr, 0, ptr::null(), 1, 1, dummy.as_mut_ptr());
                    }
                }
            }

            // Bind org_kde_kwin_blur_manager if advertised (KDE Plasma KWin)
            let mut blur_manager: Option<usize> = None;
            if let Some(name) = globals.blur_global {
                let mut bind_args = [
                    WlArgument { u: name },
                    WlArgument {
                        s: b"org_kde_kwin_blur_manager\0".as_ptr().cast(),
                    },
                    WlArgument { u: 1 },
                    WlArgument { n: 0 },
                ];
                let b_mgr = (wl.proxy_marshal_array_flags)(
                    registry,
                    0,
                    &ORG_KDE_KWIN_BLUR_MANAGER_INTERFACE,
                    1,
                    0,
                    bind_args.as_mut_ptr(),
                );
                if !b_mgr.is_null() {
                    (wl.proxy_set_queue)(b_mgr, ptr::null_mut());
                    blur_manager = Some(b_mgr as usize);
                }
            }

            (wl.proxy_destroy)(registry);
            (wl.proxy_wrapper_destroy)(disp_wrapper);
            (wl.event_queue_destroy)(queue);

            let mut st = WaylandFxState {
                display_ptr: display as usize,
                surface_ptr: surface as usize,
                alpha_manager,
                alpha_surface,
                blur_manager,
                blur_surface: None,
            };

            let mut alpha_ok = false;
            if let Some(a_surf) = st.alpha_surface {
                let mut set_args = [WlArgument { u: factor }];
                (wl.proxy_marshal_array_flags)(
                    a_surf as *mut c_void,
                    1, // set_multiplier
                    ptr::null(),
                    1,
                    0,
                    set_args.as_mut_ptr(),
                );
                alpha_ok = true;
            }

            let blur_ok = apply_blur_on_state(wl, &mut st, surface, want_blur);
            commit_surface(wl, display, surface);

            *guard = Some(st);
            (alpha_ok, blur_ok)
        }
    }

    // =========================================================================
    // Linux X11: _NET_WM_WINDOW_OPACITY + _KDE_NET_WM_BLUR_BEHIND_REGION
    // via dlopen("libX11.so.6")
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
        delete_property: unsafe extern "C" fn(*mut c_void, c_ulong, c_ulong) -> c_int,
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
                    delete_property: load_sym(lib, b"XDeleteProperty\0")?,
                    flush: load_sym(lib, b"XFlush\0")?,
                })
            })
            .as_ref()
    }

    fn set_x11_effects(display: *mut c_void, window: c_ulong, opacity: f32, blur: bool) -> (bool, bool) {
        if display.is_null() || window == 0 {
            return (false, false);
        }
        let Some(x11) = get_x11_api() else {
            return (false, false);
        };
        let cardinal: c_ulong = ((opacity.clamp(0.45, 1.0) as f64) * (u32::MAX as f64))
            .round()
            .clamp(0.0, u32::MAX as f64) as c_ulong;
        let want_blur = blur && opacity < 0.995;
        unsafe {
            let mut alpha_ok = false;
            let opacity_atom = (x11.intern_atom)(
                display,
                b"_NET_WM_WINDOW_OPACITY\0".as_ptr().cast(),
                0,
            );
            if opacity_atom != 0 {
                // XA_CARDINAL = 6, format = 32, PropModeReplace = 0
                (x11.change_property)(
                    display,
                    window,
                    opacity_atom,
                    6,
                    32,
                    0,
                    (&cardinal as *const c_ulong).cast(),
                    1,
                );
                alpha_ok = true;
            }

            let mut blur_ok = false;
            let blur_atom = (x11.intern_atom)(
                display,
                b"_KDE_NET_WM_BLUR_BEHIND_REGION\0".as_ptr().cast(),
                0,
            );
            if blur_atom != 0 {
                if want_blur {
                    let zero: c_ulong = 0;
                    (x11.change_property)(
                        display,
                        window,
                        blur_atom,
                        6, // XA_CARDINAL
                        32,
                        0, // PropModeReplace
                        (&zero as *const c_ulong).cast(),
                        1,
                    );
                } else {
                    (x11.delete_property)(display, window, blur_atom);
                }
                blur_ok = true;
            }

            (x11.flush)(display);
            (alpha_ok, blur_ok)
        }
    }
}
