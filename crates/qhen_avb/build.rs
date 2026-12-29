//! Discovers per-platform stock key fingerprint modules under src/keys/*.rs and generates
//! re-exports plus KNOWN_STOCK_VBMETA_PUBKEYS and KNOWN_STOCK_OTA_RELEASEKEYS.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");
    let keys_dir = Path::new(&manifest_dir).join("src/keys");
    println!("cargo:rerun-if-changed={}", keys_dir.display());

    let mut modules = Vec::new();
    for entry in fs::read_dir(&keys_dir).expect("failed reading src/keys") {
        let path = entry.expect("failed reading src/keys entry").path();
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
        modules.push((stem, resolved));
    }
    modules.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !modules.is_empty(),
        "no stock key modules found in {}",
        keys_dir.display()
    );

    let mut generated = String::new();
    for (name, path) in &modules {
        let _ = writeln!(generated, "#[path = {:?}]", path.to_string_lossy());
        let _ = writeln!(generated, "mod {name};");
        let _ = writeln!(generated, "pub use {name}::*;");
    }
    generated.push_str(
        "\n/// Known Sony stock vbmeta AVB public-key SHA-256 digests and labels.\n\
         pub const KNOWN_STOCK_VBMETA_PUBKEYS: &[(&str, &str)] = &[\n",
    );
    for (name, _) in &modules {
        let _ = writeln!(generated, "    {name}::VBMETA_PUBKEY_ENTRY,");
    }
    generated.push_str(
        "];\n\n/// Known Sony stock OTA releasekey X.509 certificate SHA-256 digests and labels.\n\
         pub const KNOWN_STOCK_OTA_RELEASEKEYS: &[(&str, &str)] = &[\n",
    );
    for (name, _) in &modules {
        let _ = writeln!(generated, "    {name}::OTA_RELEASEKEY_ENTRY,");
    }
    generated.push_str("];\n");

    fs::write(Path::new(&out_dir).join("stock_keys.rs"), generated).expect("write stock_keys.rs");
}
