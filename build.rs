use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_wintun)");
    println!("cargo::rerun-if-changed=assets/wintun/amd64/wintun.dll");
    println!("cargo::rerun-if-changed=assets/tiny-vpn.ico");
    println!("cargo::rerun-if-changed=assets/tiny-vpn-gui.manifest");
    println!("cargo::rerun-if-changed=assets/tiny-vpn-gui.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_os == "windows" && target_arch == "x86_64" {
        if Path::new("assets/wintun/amd64/wintun.dll").is_file() {
            println!("cargo::rustc-cfg=has_embedded_wintun");
        }

        if env::var_os("CARGO_FEATURE_GUI").is_some() {
            let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
            let res_path = out_dir.join("tiny-vpn-gui.res");
            let rc_path = Path::new("assets/tiny-vpn-gui.rc");

            let windres = ["x86_64-w64-mingw32-windres", "windres"]
                .into_iter()
                .find(|bin| Command::new(bin).arg("--version").output().is_ok())
                .expect("windres (x86_64-w64-mingw32-windres) is required to build Windows GUI resources");

            let status = Command::new(windres)
                .args([
                    "-O",
                    "coff",
                    "-i",
                    rc_path.to_str().unwrap(),
                    "-o",
                    res_path.to_str().unwrap(),
                ])
                .status()
                .expect("failed to invoke windres");

            assert!(status.success(), "windres failed with status {status}");
            println!(
                "cargo::rustc-link-arg-bin=tiny-vpn-gui={}",
                res_path.display()
            );
        }
    }
}
