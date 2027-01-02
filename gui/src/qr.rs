//! Pure-Rust QR code encoding, Iced `canvas` vector rendering, PNG export,
//! image-file QR decoding, and cross-platform screen QR scanning (Linux & Windows).
//!
//! Zero C dependencies, zero retained raster buffers when modal closes (zero memory leaks).

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use iced::mouse;
use iced::widget::canvas::{self, Frame, Program};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

#[derive(Debug, Clone)]
pub struct QrMatrix {
    pub width: usize,
    pub dark: Vec<bool>,
}

/// Encode a share link or subscription URL into a boolean QR module matrix.
pub fn encode_qr(payload: &str) -> Result<QrMatrix> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        bail!("nothing to encode as QR code");
    }
    let code = qrcode::QrCode::new(trimmed.as_bytes())
        .map_err(|e| anyhow!("payload too large or invalid for QR code: {e}"))?;
    let width = code.width();
    let dark = code
        .to_colors()
        .into_iter()
        .map(|c| c == qrcode::Color::Dark)
        .collect();
    Ok(QrMatrix { width, dark })
}

struct QrCanvas<'a> {
    matrix: &'a QrMatrix,
}

impl<'a, Message> Program<Message> for QrCanvas<'a> {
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
        let side_px = bounds.width.min(bounds.height);
        let ox = (bounds.width - side_px) * 0.5;
        let oy = (bounds.height - side_px) * 0.5;

        // Crisp white quiet-zone background (standard 4-module border)
        frame.fill_rectangle(Point::new(ox, oy), Size::new(side_px, side_px), Color::WHITE);

        let n = self.matrix.width;
        if n == 0 || self.matrix.dark.len() < n * n {
            return vec![frame.into_geometry()];
        }

        let quiet = 4usize;
        let total = (n + quiet * 2) as f32;
        let cell = side_px / total;
        // Slight +0.35px overlap avoids subpixel hairline seams under software rendering
        let draw_cell = cell + 0.35;
        let dark_col = Color::from_rgb(0.05, 0.06, 0.08);

        for y in 0..n {
            let row_off = y * n;
            let py = oy + (y + quiet) as f32 * cell;
            for x in 0..n {
                if self.matrix.dark[row_off + x] {
                    let px = ox + (x + quiet) as f32 * cell;
                    frame.fill_rectangle(
                        Point::new(px, py),
                        Size::new(draw_cell, draw_cell),
                        dark_col,
                    );
                }
            }
        }

        vec![frame.into_geometry()]
    }
}

/// Render a crisp vector QR widget inside the Iced UI.
pub fn qr_canvas<'a, Message: 'a>(matrix: &'a QrMatrix) -> Element<'a, Message> {
    iced::widget::canvas(QrCanvas { matrix })
        .width(Length::Fixed(280.0))
        .height(Length::Fixed(280.0))
        .into()
}

/// Export a QR code matrix to a crisp ~512px PNG image with standard 4-module white quiet zone.
pub fn export_qr_png(matrix: &QrMatrix, path: &Path) -> Result<()> {
    let n = matrix.width;
    if n == 0 || matrix.dark.len() < n * n {
        bail!("empty QR matrix");
    }
    let quiet = 4usize;
    let total_mods = n + quiet * 2;
    let scale = (512 / total_mods).max(6);
    let img_side = (total_mods * scale) as u32;

    let img = image::GrayImage::from_fn(img_side, img_side, |px, py| {
        let mx = (px as usize) / scale;
        let my = (py as usize) / scale;
        if mx >= quiet && mx < quiet + n && my >= quiet && my < quiet + n {
            let qx = mx - quiet;
            let qy = my - quiet;
            if matrix.dark[qy * n + qx] {
                return image::Luma([12u8]);
            }
        }
        image::Luma([255u8])
    });

    img.save(path)
        .with_context(|| format!("saving QR PNG to {}", path.display()))?;
    Ok(())
}

/// Decode all QR codes found inside a PNG/JPEG/WebP/BMP image byte buffer.
pub fn decode_qr_from_bytes(bytes: &[u8]) -> Result<Vec<String>> {
    let gray = image::load_from_memory(bytes)
        .context("decoding image file")?
        .to_luma8();
    let (w, h) = gray.dimensions();
    let out = decode_qr_from_luma(w as usize, h as usize, gray.as_raw());
    if out.is_empty() {
        bail!("no QR code detected in image");
    }
    Ok(out)
}

/// Decode all QR codes found in a raw 8-bit grayscale luminance buffer (`w * h` bytes).
pub fn decode_qr_from_luma(w: usize, h: usize, luma: &[u8]) -> Vec<String> {
    if w == 0 || h == 0 || luma.len() < w * h {
        return Vec::new();
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * w + x]);
    let grids = prepared.detect_grids();
    let mut found = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() && !found.contains(&trimmed) {
                found.push(trimmed);
            }
        }
    }
    found
}

/// Capture the current screen and decode any visible QR code(s).
pub fn scan_screen_qr() -> Result<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        linux_scan_screen()
    }
    #[cfg(target_os = "macos")]
    {
        macos_scan_screen()
    }
    #[cfg(windows)]
    {
        windows_scan_screen()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        bail!("screen QR scanning is only supported on Linux, macOS, and Windows; use 'Import QR from Image...' instead")
    }
}

#[cfg(target_os = "macos")]
fn macos_scan_screen() -> Result<Vec<String>> {
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let tmp_path = std::env::temp_dir().join(format!(
        "rcore-qr-scan-{}-{ts}.png",
        std::process::id()
    ));
    let p_str = tmp_path.to_string_lossy().to_string();

    let status = Command::new("/usr/sbin/screencapture")
        .args(["-x", &p_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("running macOS screencapture")?;
    if !status.success() || !tmp_path.exists() {
        let _ = std::fs::remove_file(&tmp_path);
        bail!("macOS screencapture failed (grant Screen Recording permission in System Settings -> Privacy & Security, or use 'Import QR from Image...')");
    }
    let read_res = std::fs::read(&tmp_path).context("reading captured screenshot");
    let _ = std::fs::remove_file(&tmp_path);
    let bytes = read_res?;
    decode_qr_from_bytes(&bytes)
}

#[cfg(target_os = "linux")]
fn linux_scan_screen() -> Result<Vec<String>> {
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let tmp_path = std::env::temp_dir().join(format!(
        "rcore-qr-scan-{}-{ts}.png",
        std::process::id()
    ));
    let p_str = tmp_path.to_string_lossy().to_string();

    // Try KDE Spectacle (Wayland/X11), wlroots grim, GNOME screenshot, scrot, and ImageMagick import.
    let tools: [(&str, Vec<&str>); 5] = [
        ("spectacle", vec!["-b", "-n", "-f", "-o", &p_str]),
        ("grim", vec![&p_str]),
        ("gnome-screenshot", vec!["-f", &p_str]),
        ("scrot", vec![&p_str]),
        ("import", vec!["-window", "root", &p_str]),
    ];

    let mut captured = false;
    for (bin, args) in &tools {
        let _ = std::fs::remove_file(&tmp_path);
        if let Ok(status) = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if status.success() && tmp_path.exists() {
                captured = true;
                break;
            }
        }
    }

    if !captured {
        let _ = std::fs::remove_file(&tmp_path);
        bail!(
            "no Linux screenshot tool found (tried spectacle, grim, gnome-screenshot, scrot, import); use 'Import QR from Image...' instead"
        );
    }

    let read_res = std::fs::read(&tmp_path).context("reading captured screenshot");
    let _ = std::fs::remove_file(&tmp_path);
    let bytes = read_res?;
    decode_qr_from_bytes(&bytes)
}

#[cfg(windows)]
fn windows_scan_screen() -> Result<Vec<String>> {
    use std::mem;
    use std::ptr;
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
    };

    unsafe {
        let w = GetSystemMetrics(SM_CXSCREEN);
        let h = GetSystemMetrics(SM_CYSCREEN);
        if w <= 0 || h <= 0 {
            bail!("failed to query screen dimensions");
        }
        let hdc_screen = GetDC(ptr::null_mut());
        if hdc_screen.is_null() {
            bail!("GetDC failed");
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            ReleaseDC(ptr::null_mut(), hdc_screen);
            bail!("CreateCompatibleDC failed");
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, w, h);
        if hbm.is_null() {
            DeleteDC(hdc_mem);
            ReleaseDC(ptr::null_mut(), hdc_screen);
            bail!("CreateCompatibleBitmap failed");
        }
        let old = SelectObject(hdc_mem, hbm);
        let blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, 0, 0, SRCCOPY);

        let mut bmi: BITMAPINFO = mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let pixel_count = (w as usize) * (h as usize);
        let mut bgra = vec![0u8; pixel_count * 4];
        let lines = if blt_ok != 0 {
            GetDIBits(
                hdc_mem,
                hbm,
                0,
                h as u32,
                bgra.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        SelectObject(hdc_mem, old);
        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(ptr::null_mut(), hdc_screen);

        if blt_ok == 0 || lines == 0 {
            bail!("Windows screen capture failed");
        }

        let mut luma = Vec::with_capacity(pixel_count);
        for px in bgra.chunks_exact(4) {
            let b = px[0] as u32;
            let g = px[1] as u32;
            let r = px[2] as u32;
            luma.push(((r * 77 + g * 150 + b * 29) >> 8) as u8);
        }
        drop(bgra);

        let found = decode_qr_from_luma(w as usize, h as usize, &luma);
        if found.is_empty() {
            bail!("no QR code detected on screen");
        }
        Ok(found)
    }
}
