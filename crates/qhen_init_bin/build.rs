//! Builds the static aarch64-unknown-linux-musl PID 1 qhen_init binary and exports QHEN_INIT_BIN.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const WATCHED_PATHS: &[&str] = &[
    "../../android/qhen_init/Cargo.toml",
    "../../android/qhen_init/build.rs",
    "../../android/qhen_init/src",
    "../../Cargo.toml",
    "../../Cargo.lock",
];

fn watch_workspace_crates(crates_dir: &Path) {
    println!("cargo:rerun-if-changed={}", crates_dir.display());
    let Ok(entries) = fs::read_dir(crates_dir) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if dir.file_name().is_some_and(|name| name == "qhen_init_bin") {
            continue;
        }
        for rel in ["Cargo.toml", "build.rs", "src", "data"] {
            let candidate = dir.join(rel);
            if candidate.exists() {
                println!("cargo:rerun-if-changed={}", candidate.display());
            }
        }
    }
}

fn locate_rust_lld(rustc: &str) -> PathBuf {
    let sysroot_out = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .expect("failed invoking rustc --print sysroot");
    assert!(sysroot_out.status.success(), "rustc --print sysroot failed");
    let sysroot = String::from_utf8(sysroot_out.stdout)
        .expect("non-UTF-8 rustc sysroot")
        .trim()
        .to_owned();

    let ver_out = Command::new(rustc)
        .arg("-vV")
        .output()
        .expect("failed invoking rustc -vV");
    assert!(ver_out.status.success(), "rustc -vV failed");
    let host_triple = String::from_utf8(ver_out.stdout)
        .expect("non-UTF-8 rustc -vV")
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(str::trim)
        .expect("missing host triple in rustc -vV")
        .to_owned();

    let lld = Path::new(&sysroot)
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join("rust-lld");
    assert!(lld.is_file(), "rust-lld missing at {}", lld.display());
    lld
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR missing"));
    for rel in WATCHED_PATHS {
        println!(
            "cargo:rerun-if-changed={}",
            manifest_dir.join(rel).display()
        );
    }
    watch_workspace_crates(&manifest_dir.join(".."));

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR missing"));
    let workspace_root = manifest_dir
        .join("../..")
        .canonicalize()
        .expect("failed resolving workspace root");
    let init_manifest = workspace_root.join("android/qhen_init/Cargo.toml");
    let outer_target = out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "target"))
        .map(Path::to_path_buf)
        .unwrap_or_else(|| out_dir.clone());
    let init_target = outer_target.join("nested-init");

    let cargo = env::var("CARGO").expect("CARGO must be set");
    let rustc = env::var("RUSTC").expect("RUSTC must be set");
    let lld = locate_rust_lld(&rustc);

    let encoded_flags = [
        "-C",
        "linker-flavor=ld.lld",
        "-C",
        &format!("linker={}", lld.display()),
        "-C",
        "target-feature=+crt-static",
    ]
    .join("\x1f");

    let mut cmd = Command::new(cargo);
    cmd.args(["build", "--manifest-path"])
        .arg(&init_manifest)
        .args([
            "--profile",
            "init",
            "--target",
            "aarch64-unknown-linux-musl",
            "--target-dir",
        ])
        .arg(&init_target)
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_flags)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET");

    if env::var("CARGO_NET_OFFLINE").as_deref() == Ok("true") {
        cmd.arg("--offline");
    }

    let status = cmd
        .status()
        .expect("failed spawning nested qhen_init build");
    assert!(status.success(), "nested qhen_init build failed: {status}");

    let bin_path = init_target
        .join("aarch64-unknown-linux-musl")
        .join("init")
        .join("qhen_init");
    assert!(
        bin_path.is_file(),
        "built qhen_init missing at {}",
        bin_path.display()
    );
    println!("cargo:rustc-env=QHEN_INIT_BIN={}", bin_path.display());
}
