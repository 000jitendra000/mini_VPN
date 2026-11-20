use std::env;
use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_wintun)");
    println!("cargo::rerun-if-changed=assets/wintun/amd64/wintun.dll");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_os == "windows" && target_arch == "x86_64" {
        if Path::new("assets/wintun/amd64/wintun.dll").is_file() {
            println!("cargo::rustc-cfg=has_embedded_wintun");
        }
    }
}
