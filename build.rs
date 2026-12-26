//! Optional Windows build script (zero external crates):
//! - Embeds `windows/rcore.manifest` (Win10/11 compatibility + `asInvoker`) on MSVC.
//! - Compiles and links `windows/rcore.rc` (`VERSIONINFO` metadata) when `rc.exe` is available.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=windows/rcore.manifest");
    println!("cargo:rerun-if-changed=windows/rcore.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let manifest = manifest_dir.join("windows").join("rcore.manifest");
    if manifest.is_file() {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", manifest.display());
    }

    let rc_file = manifest_dir.join("windows").join("rcore.rc");
    if rc_file.is_file() {
        if let Ok(out_dir) = env::var("OUT_DIR") {
            let res_file = PathBuf::from(out_dir).join("rcore.res");
            let status = Command::new("rc.exe")
                .arg("/nologo")
                .arg("/fo")
                .arg(&res_file)
                .arg(&rc_file)
                .status();
            if matches!(status, Ok(s) if s.success()) && res_file.is_file() {
                println!("cargo:rustc-link-arg-bins={}", res_file.display());
            }
        }
    }
}
