//! Builds the library that takes the connections of a program to its proxy on
//! macOS (`src/warden/macos_proxy/library/dialer.rs`), for mcp-writ to carry.

use std::path::Path;
use std::process::Command;

fn main() {
    const SOURCE: &str = "src/warden/macos_proxy/library";
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={SOURCE}");
    let var = |name: &str| std::env::var(name).expect("cargo sets it");
    if var("CARGO_CFG_TARGET_OS") != "macos" {
        return;
    }
    let library = Path::new(&var("OUT_DIR")).join("dialer.dylib");
    let built = Command::new(var("RUSTC"))
        .args(["--edition=2024", "--crate-type=cdylib", "-O"])
        .args(["-Cpanic=abort", "-Cstrip=symbols", "--target"])
        .args([&var("TARGET"), "-o"])
        .arg(&library)
        .arg(Path::new(SOURCE).join("dialer.rs"))
        .output()
        .expect("run rustc");
    if built.status.success() {
        return;
    }
    let errors = String::from_utf8_lossy(&built.stderr);
    // Other systems can check the code for macOS, but not link it.
    assert!(!var("HOST").contains("apple"), "{errors}");
    println!("cargo:warning=built without the library for programs that know no proxy");
    std::fs::write(&library, []).expect("write to OUT_DIR");
}
