//! Discovers compiled-in platform specs under src/platform/*.rs and generates
//! Platform, Platform::ALL, and Platform::spec.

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
        "no platforms found in {}",
        platform_dir.display()
    );

    let mut generated = String::new();
    for (name, path) in &platforms {
        let _ = writeln!(generated, "#[path = {:?}]", path.to_string_lossy());
        let _ = writeln!(generated, "mod {name};");
    }
    generated.push_str(
        "\n/// Supported target hardware platforms.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]\n\
         pub enum Platform {\n",
    );
    for (name, _) in &platforms {
        let _ = writeln!(generated, "    {},", to_pascal_case(name));
    }
    generated.push_str("}\n\nimpl Platform {\n    pub const ALL: &'static [Self] = &[");
    for (name, _) in &platforms {
        let _ = write!(generated, "Self::{}, ", to_pascal_case(name));
    }
    generated.push_str(concat!(
        "];\n\n",
        "    /// Returns the static metadata descriptor for this platform.\n",
        "    pub const fn spec(self) -> &'static PlatformSpec {\n",
        "        match self {\n",
    ));
    for (name, _) in &platforms {
        let _ = writeln!(
            generated,
            "            Self::{} => &{name}::SPEC,",
            to_pascal_case(name)
        );
    }
    generated.push_str("        }\n    }\n}\n");

    fs::write(Path::new(&out_dir).join("platforms.rs"), generated).expect("write platforms.rs");
}
