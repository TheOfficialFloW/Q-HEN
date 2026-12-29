//! Builds the isolated static aarch64-unknown-linux-musl PID 1 qhen_unlock_init binary,
//! exports QHEN_UNLOCK_INIT_BIN exclusively for qhen_unlock, and discovers per-platform unlock
//! backends under src/platform/<name>/mod.rs.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const WATCHED_PATHS: &[&str] = &[
    "../qhen_unlock_init/Cargo.toml",
    "../qhen_unlock_init/src",
    "../qhen_init/Cargo.toml",
    "../qhen_init/build.rs",
    "../qhen_init/src",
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

fn to_pascal_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for part in name.split('_').filter(|segment| !segment.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn discover_platforms(platform_dir: &Path) -> Vec<(String, PathBuf)> {
    println!("cargo:rerun-if-changed={}", platform_dir.display());
    let mut platforms = Vec::new();
    for entry in fs::read_dir(platform_dir).expect("failed reading src/platform") {
        let path = entry.expect("failed reading src/platform entry").path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path
            .file_name()
            .and_then(|val| val.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let mod_rs = path.join("mod.rs");
        println!("cargo:rerun-if-changed={}", path.display());
        if !mod_rs.is_file() {
            continue;
        }
        let resolved = mod_rs
            .canonicalize()
            .unwrap_or_else(|err| panic!("failed canonicalizing {}: {err}", mod_rs.display()));
        println!("cargo:rerun-if-changed={}", resolved.display());
        platforms.push((name, resolved));
    }
    platforms.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !platforms.is_empty(),
        "no unlock platforms found in {}",
        platform_dir.display()
    );
    platforms
}

fn write_unlock_platforms(platform_dir: &Path, out_dir: &Path) {
    let platforms = discover_platforms(platform_dir);
    let mut generated = String::new();
    for (name, path) in &platforms {
        let _ = writeln!(generated, "#[path = {:?}]", path.to_string_lossy());
        let _ = writeln!(generated, "pub mod {name};");
    }
    generated.push_str(
        "\n/// All compiled-in unlock backends.\npub const ALL_BACKENDS: &[&UnlockBackend] = &[",
    );
    for (name, _) in &platforms {
        let _ = write!(generated, "&{name}::BACKEND, ");
    }
    generated.push_str(concat!(
        "];\n\n",
        "/// Return the static unlock backend for platform.\n",
        "pub const fn backend_for(platform: Platform) -> &'static UnlockBackend {\n",
        "    match platform {\n",
    ));
    for (name, _) in &platforms {
        let _ = writeln!(
            generated,
            "        Platform::{} => &{name}::BACKEND,",
            to_pascal_case(name)
        );
    }
    generated.push_str(concat!(
        "    }\n",
        "}\n\n",
        "impl UnlockBackend {\n",
        "    /// Return the static unlock backend for platform.\n",
        "    pub const fn for_platform(platform: Platform) -> &'static Self {\n",
        "        backend_for(platform)\n",
        "    }\n",
        "}\n",
    ));
    fs::write(out_dir.join("unlock_platforms.rs"), generated).expect("write unlock_platforms.rs");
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
    watch_workspace_crates(&manifest_dir.join("../../crates"));

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR missing"));
    write_unlock_platforms(&manifest_dir.join("src/platform"), &out_dir);
    let workspace_root = manifest_dir
        .join("../..")
        .canonicalize()
        .expect("failed resolving workspace root");
    let init_manifest = workspace_root.join("android/qhen_unlock_init/Cargo.toml");
    let outer_target = out_dir
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "target"))
        .map(Path::to_path_buf)
        .unwrap_or_else(|| out_dir.clone());
    let init_target = outer_target.join("nested-unlock-init");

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
        .expect("failed spawning nested qhen_unlock_init build");
    assert!(
        status.success(),
        "nested qhen_unlock_init build failed: {status}"
    );

    let bin_path = init_target
        .join("aarch64-unknown-linux-musl")
        .join("init")
        .join("qhen_unlock_init");
    assert!(
        bin_path.is_file(),
        "built qhen_unlock_init missing at {}",
        bin_path.display()
    );
    println!(
        "cargo:rustc-env=QHEN_UNLOCK_INIT_BIN={}",
        bin_path.display()
    );
}
