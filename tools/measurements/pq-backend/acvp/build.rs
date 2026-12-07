//! Records the compiler version and the target, which the runner prints
//! at the head of its output.

use std::process::Command;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let output = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("rustc --version");
    let version = String::from_utf8(output.stdout).expect("UTF-8");
    println!("cargo::rustc-env=PQ_ACVP_RUSTC_VERSION={}", version.trim());
    println!(
        "cargo::rustc-env=PQ_ACVP_TARGET={}",
        std::env::var("TARGET").expect("TARGET")
    );
    println!("cargo::rerun-if-env-changed=RUSTC");
}
