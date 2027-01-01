//! Discovers compiled-in target profiles under src/platform/<name>/mod.rs and embeds prebuilt
//! shared and per-platform Q-HEN APKs, kernel modules, and optional platform assets when present
//! on disk.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const OVERLAY_ASSETS: &[(&str, &str)] = &[
    (
        "QHenSettingsProviderOverlay.apk",
        "../../android/apps/qhen_settings_provider_overlay/QHenSettingsProviderOverlay.apk",
    ),
    (
        "QHenSystemUIOverlay.apk",
        "../../android/apps/qhen_sysui_overlay/QHenSystemUIOverlay.apk",
    ),
    (
        "QHenWifiOverlay.apk",
        "../../android/apps/qhen_wifi_overlay/QHenWifiOverlay.apk",
    ),
];

struct DiscoveredPlatform {
    name: String,
    module_path: PathBuf,
    dir_path: PathBuf,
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

fn discover_platforms(platform_dir: &Path) -> Vec<DiscoveredPlatform> {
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
        let resolved_mod = mod_rs
            .canonicalize()
            .unwrap_or_else(|err| panic!("failed canonicalizing {}: {err}", mod_rs.display()));
        println!("cargo:rerun-if-changed={}", resolved_mod.display());
        platforms.push(DiscoveredPlatform {
            name,
            module_path: resolved_mod,
            dir_path: path,
        });
    }
    platforms.sort_by(|left, right| left.name.cmp(&right.name));
    assert!(
        !platforms.is_empty(),
        "no target platforms found in {}",
        platform_dir.display()
    );
    platforms
}

fn write_optional_asset(
    generated: &mut String,
    crate_root: &Path,
    const_name: &str,
    rel_path: &str,
) {
    let asset_path = crate_root.join(rel_path);
    println!("cargo:rerun-if-changed={}", asset_path.display());
    if asset_path.is_file() {
        let resolved = asset_path
            .canonicalize()
            .unwrap_or_else(|err| panic!("failed canonicalizing {}: {err}", asset_path.display()));
        let _ = writeln!(
            generated,
            "pub const {const_name}: Option<&[u8]> = Some(include_bytes!({:?}));",
            resolved.to_string_lossy()
        );
    } else {
        let _ = writeln!(generated, "pub const {const_name}: Option<&[u8]> = None;");
    }
}

fn write_platform_extra_assets(generated: &mut String, crate_root: &Path, platform_dir: &Path) {
    let assets_path = platform_dir.join("assets.txt");
    println!("cargo:rerun-if-changed={}", assets_path.display());
    if !assets_path.is_file() {
        return;
    }
    let text = fs::read_to_string(&assets_path)
        .unwrap_or_else(|err| panic!("failed reading {}: {err}", assets_path.display()));
    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((const_name, rel_path)) = line.split_once('=') else {
            panic!(
                "malformed asset entry at {}:{}: expected CONST_NAME=rel/path",
                assets_path.display(),
                line_idx + 1
            );
        };
        let const_name = const_name.trim();
        let rel_path = rel_path.trim();
        assert!(
            !const_name.is_empty() && !rel_path.is_empty(),
            "empty constant name or path at {}:{}",
            assets_path.display(),
            line_idx + 1
        );
        write_optional_asset(generated, crate_root, const_name, rel_path);
    }
}

fn generate_target_platforms(platforms: &[DiscoveredPlatform]) -> String {
    let mut generated = String::new();
    for platform in platforms {
        let name = &platform.name;
        let upper = name.to_ascii_uppercase();
        let _ = writeln!(
            generated,
            "#[path = {:?}]",
            platform.module_path.to_string_lossy()
        );
        let _ = writeln!(generated, "pub mod {name};");
        let _ = writeln!(generated, "pub use {name}::PROFILE as {upper};");
    }

    generated.push_str(
        "\n/// All compiled-in hardware profiles.\npub const ALL_PROFILES: &[&DeviceProfile] = &[",
    );
    for platform in platforms {
        let _ = write!(generated, "&{}::PROFILE, ", platform.name);
    }
    generated.push_str("];\n");

    generated.push_str(concat!(
        "\n/// Returns the static DeviceProfile for platform.\n",
        "pub const fn profile_for(platform: Platform) -> &'static DeviceProfile {\n",
        "    match platform {\n",
    ));
    for platform in platforms {
        let pascal = to_pascal_case(&platform.name);
        let _ = writeln!(
            generated,
            "        Platform::{pascal} => &{}::PROFILE,",
            platform.name
        );
    }
    generated.push_str("    }\n}\n");
    generated
}

fn resolve_qhen_version(crate_root: &Path) -> String {
    let version_mk_path = crate_root.join("../../mk/version.mk");
    println!("cargo:rerun-if-env-changed=QHEN_VERSION");
    println!("cargo:rerun-if-changed={}", version_mk_path.display());

    if let Ok(env_ver) = env::var("QHEN_VERSION") {
        let trimmed = env_ver.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }

    let text = fs::read_to_string(&version_mk_path)
        .unwrap_or_else(|err| panic!("failed reading {}: {err}", version_mk_path.display()));
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim_end_matches(['?', ':', '+']).trim();
        if key == "QHEN_VERSION" {
            let val = rhs.trim();
            assert!(
                !val.is_empty(),
                "QHEN_VERSION in {} must not be empty",
                version_mk_path.display()
            );
            return val.to_owned();
        }
    }
    panic!("QHEN_VERSION not found in {}", version_mk_path.display());
}

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");
    let crate_root = Path::new(&manifest_dir);
    let out_root = Path::new(&out_dir);

    let qhen_version = resolve_qhen_version(crate_root);
    let platforms = discover_platforms(&crate_root.join("src/platform"));

    let mut embedded = format!("pub const QHEN_VERSION: &str = {qhen_version:?};\n");
    embedded.push_str("pub const EMBEDDED_OVERLAY_APKS: &[(&str, &[u8])] = &[\n");
    for &(apk_name, rel_path) in OVERLAY_ASSETS {
        let apk_path = crate_root.join(rel_path);
        println!("cargo:rerun-if-changed={}", apk_path.display());
        if apk_path.is_file() {
            let resolved = apk_path.canonicalize().unwrap_or_else(|err| {
                panic!("failed canonicalizing {}: {err}", apk_path.display())
            });
            let _ = writeln!(
                embedded,
                "    ({apk_name:?}, include_bytes!({:?})),",
                resolved.to_string_lossy()
            );
        }
    }
    embedded.push_str("];\n");

    write_optional_asset(
        &mut embedded,
        crate_root,
        "EMBEDDED_QHEN_APK",
        "../../android/apps/qhen_app/QHen.apk",
    );
    for platform in &platforms {
        let name = &platform.name;
        let upper = name.to_ascii_uppercase();
        write_optional_asset(
            &mut embedded,
            crate_root,
            &format!("EMBEDDED_FW_OVERLAY_{upper}"),
            &format!("../../android/apps/qhen_fw_overlay/QHenFrameworksOverlay_{name}.apk"),
        );
        write_optional_asset(
            &mut embedded,
            crate_root,
            &format!("EMBEDDED_QHEN_KMOD_{upper}"),
            &format!("../../android/qhen_kmod/build/{name}/qhen.ko"),
        );
        write_platform_extra_assets(&mut embedded, crate_root, &platform.dir_path);
    }

    fs::write(out_root.join("embedded_assets.rs"), embedded).expect("write embedded_assets.rs");
    fs::write(
        out_root.join("platforms.rs"),
        generate_target_platforms(&platforms),
    )
    .expect("write platforms.rs");
}
