//! Discovers per-platform early-boot profiles under src/platform/*.rs and generates
//! profile re-exports, ALL_PROFILES, and InitProfile::for_platform.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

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

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");
    let platform_dir = Path::new(&manifest_dir).join("src/platform");
    println!("cargo:rerun-if-changed={}", platform_dir.display());

    let mut platforms = Vec::new();
    for entry in fs::read_dir(&platform_dir).expect("failed reading src/platform") {
        let path = entry.expect("failed reading src/platform entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let Some(stem) = path
            .file_stem()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        if stem == "mod" {
            continue;
        }
        let resolved = path
            .canonicalize()
            .unwrap_or_else(|err| panic!("failed canonicalizing {}: {err}", path.display()));
        println!("cargo:rerun-if-changed={}", resolved.display());
        platforms.push((stem, resolved));
    }
    platforms.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !platforms.is_empty(),
        "no init platforms found in {}",
        platform_dir.display()
    );

    let mut generated = String::new();
    for (name, path) in &platforms {
        let upper = name.to_ascii_uppercase();
        let _ = writeln!(generated, "#[path = {:?}]", path.to_string_lossy());
        let _ = writeln!(generated, "mod {name};");
        let _ = writeln!(generated, "pub use {name}::PROFILE as {upper}_PROFILE;");
    }
    generated.push_str(
        "\n/// All compiled-in early-boot profiles.\npub const ALL_PROFILES: &[&InitProfile] = &[",
    );
    for (name, _) in &platforms {
        let _ = write!(generated, "&{name}::PROFILE, ");
    }
    generated.push_str(concat!(
        "];\n\n",
        "impl InitProfile {\n",
        "    /// Return the static early-boot profile for platform.\n",
        "    pub const fn for_platform(platform: Platform) -> &'static Self {\n",
        "        match platform {\n",
    ));
    for (name, _) in &platforms {
        let _ = writeln!(
            generated,
            "            Platform::{} => &{name}::PROFILE,",
            to_pascal_case(name)
        );
    }
    generated.push_str("        }\n    }\n}\n");

    fs::write(Path::new(&out_dir).join("init_platforms.rs"), generated)
        .expect("write init_platforms.rs");
}
