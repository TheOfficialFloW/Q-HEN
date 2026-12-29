//! Discovers compiled-in platform profiles under src/platform/<name>/mod.rs.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");
    let base = Path::new(&manifest_dir);
    let platform_dir = base.join("src/platform");
    println!("cargo:rerun-if-changed={}", platform_dir.display());

    let mut platforms = Vec::new();
    for entry in fs::read_dir(&platform_dir).expect("failed reading src/platform") {
        let path = entry.expect("failed reading src/platform entry").path();
        if !path.is_dir() {
            continue;
        }
        let mod_rs = path.join("mod.rs");
        if !mod_rs.is_file() {
            continue;
        }
        let Some(name) = path
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let resolved_dir = path
            .canonicalize()
            .expect("failed canonicalizing platform directory");
        let resolved_mod = mod_rs
            .canonicalize()
            .expect("failed canonicalizing platform mod.rs");
        println!("cargo:rerun-if-changed={}", resolved_dir.display());
        println!("cargo:rerun-if-changed={}", resolved_mod.display());
        platforms.push((name, resolved_mod));
    }
    platforms.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !platforms.is_empty(),
        "no device platforms found in {}",
        platform_dir.display()
    );

    let mut generated = String::new();
    for (name, path) in &platforms {
        let upper = name.to_ascii_uppercase();
        let _ = writeln!(generated, "#[path = {:?}]", path.to_string_lossy());
        let _ = writeln!(generated, "pub mod {name};");
        let _ = writeln!(generated, "pub use {name}::PROFILE as {upper};");
    }

    generated.push_str(
        "\n/// All compiled-in platform PUP policies, sorted by platform name.\n\
         pub const ALL_PROFILES: &[&PlatformProfile] = &[",
    );
    for (name, _) in &platforms {
        let _ = write!(generated, "&{name}::PROFILE, ");
    }
    generated.push_str("];\n");
    fs::write(Path::new(&out_dir).join("platforms.rs"), generated).expect("write platforms.rs");
}
