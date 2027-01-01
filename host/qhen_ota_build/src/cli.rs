//! Command-line interface and orchestration for building PlayStation Portal stock and GSI OTA
//! zips or standalone system.img and vbmeta_system.img pairs.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{ArgGroup, Parser};

use crate::avb::parent_dir_or_dot;
use crate::gsi::ext4_builder::BluetoothFirmware;
use crate::ota::build::{
    GsiOtaConfig, IMAGE_OUTPUT_PARTITIONS, OtaBuildConfig, build_gsi_ota, build_ota,
};
use crate::platform::{BluetoothStrategy, DeviceProfile};

#[derive(Clone, Debug, Parser)]
#[command(
    name = "qhen_ota_build",
    about = "Build signed PlayStation Portal OTA packages or system/vbmeta_system images",
    group(
        ArgGroup::new("mode")
            .args(["stock", "gsi"])
            .required(true)
            .multiple(false)
    )
)]
pub struct Cli {
    #[arg(
        long,
        help = "Rebuild and re-sign stock boot and vbmeta_system partitions (init_boot, recovery, vbmeta, vbmeta_system) without modifying system.img"
    )]
    pub stock: bool,

    #[arg(
        long,
        requires = "stock",
        conflicts_with_all = ["gsi", "images"],
        help = "With --stock, repackage and sign the OTA without patching any partitions (EXPERTS ONLY: can brick the device or undo the unlock)"
    )]
    pub unpatched: bool,

    #[arg(
        long,
        help = "Compile an Android 15 GSI system.img and rebuild the Q-HEN partition and AVB chain"
    )]
    pub gsi: bool,

    #[arg(
        long,
        requires = "gsi",
        conflicts_with = "stock",
        help = "With --gsi, preserve optional prebuilt consumer apps that are pruned by default"
    )]
    pub full: bool,

    #[arg(
        long,
        requires = "gsi",
        conflicts_with = "stock",
        help = "With --gsi, write only system.img and vbmeta_system.img (AVB-footered and signed) into the --output directory instead of packaging a full A/B OTA .zip"
    )]
    pub images: bool,

    #[arg(
        long,
        conflicts_with = "images",
        help = "Omit POWERWASH=1 from payload_properties.txt so user data is preserved when installing the OTA"
    )]
    pub no_wipe: bool,

    #[arg(
        short = 'i',
        long,
        value_name = "PATH",
        help = "Input decrypted full stock A/B OTA .zip"
    )]
    pub input: PathBuf,

    #[arg(
        short = 'o',
        long,
        value_name = "PATH",
        help = "Destination path for the output OTA .zip, or output directory with --images"
    )]
    pub output: PathBuf,

    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "stock",
        help = "With --gsi, local Android 15 GSI input (.img raw ext4, .zip, or .xz); skips downloading the default GSI"
    )]
    pub system_img: Option<PathBuf>,

    #[arg(
        long,
        value_name = "DIR",
        conflicts_with = "stock",
        hide = !crate::platform::any_profile_uses_external_bt_firmware(),
        help = "With --gsi, directory holding external Bluetooth firmware blobs for targets that require staged firmware"
    )]
    pub bluetooth_firmware_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        requires = "gsi",
        conflicts_with = "stock",
        help = "With --gsi, install a user-supplied arm64 Widevine AIDL DRM service as Widevine L3 (not included)"
    )]
    pub widevine: Option<PathBuf>,
}

/// Resolves Bluetooth firmware for profile. Returns Ok(None) for StockHidl platforms (rejecting an
/// explicit bt_fw_dir), and delegates to the platform's CustomBluetoothSpec otherwise.
pub fn resolve_bluetooth_firmware(
    profile: &DeviceProfile,
    bt_fw_dir: Option<&Path>,
) -> Result<Option<BluetoothFirmware>> {
    match profile.bluetooth {
        BluetoothStrategy::StockHidl { .. } => {
            if bt_fw_dir.is_some() {
                bail!(
                    "--bluetooth-firmware-dir is not supported for target '{}' \
                     (uses stock vendor HIDL Bluetooth and /vendor/bt_firmware)",
                    profile.platform
                );
            }
            Ok(None)
        }
        BluetoothStrategy::Custom(spec) => (spec.resolve_firmware)(bt_fw_dir).map(Some),
    }
}

fn normalized_file_identity(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = parent_dir_or_dot(path);
    let canonical_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    Some(canonical_parent.join(file_name))
}

fn paths_collide(left: &Path, right: &Path) -> bool {
    match (
        normalized_file_identity(left),
        normalized_file_identity(right),
    ) {
        (Some(lhs), Some(rhs)) => lhs == rhs,
        _ => left == right,
    }
}

/// Rejects file/directory mismatches on --output and any overlap with --input or --system-img.
fn validate_output_paths(
    input: &Path,
    system_img: Option<&Path>,
    output: &Path,
    images_only: bool,
) -> Result<()> {
    if paths_collide(input, output) {
        bail!("--output must differ from --input to avoid overwriting the input OTA");
    }
    if let Some(src_img) = system_img
        && paths_collide(src_img, output)
    {
        bail!("--output must differ from --system-img to avoid overwriting the input");
    }
    if !images_only {
        if output.is_dir() {
            bail!(
                "--output {} is a directory; pass a .zip file path or add --images",
                output.display()
            );
        }
        return Ok(());
    }
    if output.exists() && !output.is_dir() {
        bail!(
            "--output {} exists and is not a directory (required with --images)",
            output.display()
        );
    }
    for part in IMAGE_OUTPUT_PARTITIONS {
        let candidate = output.join(format!("{part}.img"));
        if paths_collide(input, &candidate) {
            bail!(
                "--output directory would overwrite --input at {}",
                candidate.display()
            );
        }
        if let Some(src_img) = system_img
            && paths_collide(src_img, &candidate)
        {
            bail!(
                "--output directory would overwrite --system-img at {}",
                candidate.display()
            );
        }
    }
    Ok(())
}

/// Runs the selected build pipeline using parsed CLI arguments.
pub fn run_build(args: &Cli) -> Result<()> {
    validate_output_paths(
        &args.input,
        args.system_img.as_deref(),
        &args.output,
        args.images,
    )?;
    match (args.stock, args.gsi) {
        (true, false) => build_ota(&OtaBuildConfig {
            input_ota: args.input.clone(),
            output: args.output.clone(),
            images_only: args.images,
            no_wipe: args.no_wipe,
            unpatched: args.unpatched,
            system_img: None,
        }),
        (false, true) => build_gsi_ota(&GsiOtaConfig {
            input_ota: args.input.clone(),
            output: args.output.clone(),
            images_only: args.images,
            no_wipe: args.no_wipe,
            full: args.full,
            system_img: args.system_img.clone(),
            bluetooth_firmware_dir: args.bluetooth_firmware_dir.clone(),
            widevine: args.widevine.clone(),
        }),
        _ => bail!("exactly one of --stock or --gsi must be specified"),
    }
}

/// Parses process arguments and executes the selected build.
pub fn run_cli() -> Result<()> {
    let args = Cli::parse();
    run_build(&args)
}
