//! Shared and bengal integration tests for qhen_ota_build GSI compilation and helpers.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use crate::common::{
    SAMPLE_BENGAL_AUDIO_POLICY_XML, SAMPLE_PERF_CONFIG_XML, SAMPLE_WCNSS_QCOM_CFG_INI,
    TEST_AVB_RELEASE, build_bengal_firmware_dir, build_ext4_image_from_files,
    build_synthetic_gsi_ext4, create_blank_ext4, make_hashtree_template_no_fec, make_zip_bytes,
    pack_firmware_dir_images, read_xattr_value, sample_bengal_resourcemanager_bytes,
    sample_bengal_usecase_kv_bytes, sorted_dir_file_names, staged_mount, write_ext4_file,
    write_synthetic_full_ota_from_fw_dir,
};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use lzma_rust2::{XzOptions, XzWriter};
use qhen_ext4::{Ext4Fs, read_volume_label};
use qhen_ota_build::avb::add_system_hashtree_footer_with_size;
use qhen_ota_build::cli::{Cli, resolve_bluetooth_firmware, run_build};
use qhen_ota_build::firmware::{FirmwareSource, FwPartition};
use qhen_ota_build::gsi::config::{
    AID_SHELL, BUILD_PROP_OVERRIDES, DISPLAY_SETTINGS_XML, DUALSENSE_IDC, DUALSENSE_INTERNAL_IDC,
    DUALSENSE_KEYLAYOUT_FILENAME, EMBEDDED_FW_OVERLAY_BENGAL, EMBEDDED_QHEN_APK,
    EMBEDDED_QHEN_KMOD_BENGAL, EMPTY_VINTF_MANIFEST_PATH, PATCHED_DISPLAY_BOOT_SH_PATH,
    PATCHED_PERF_CONFIG_PATH, PATCHED_VENDOR_VINTF_MANIFEST_PATH, PATCHED_WCNSS_QCOM_CFG_PATH,
    QHEN_APP_PACKAGE, QHEN_FEATURES_XML, QHEN_FW_OVERLAY_NAME, QHEN_KMOD_PATH,
    QHEN_PROPERTY_CONTEXTS, QHEN_PROPERTY_CONTEXTS_MARKER, QHEN_SEPOLICY_MARKER, QHEN_SH,
    QHEN_SH_PATH, QHEN_SYSCONFIG_XML, QTI_DISPLAY_BOOT_EXEC_CTX, SHARED_DROPPED_VENDOR_VINTF_HALS,
    SPARSE_HEADER_MAGIC, SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH, SYSTEM_FILE_CTX,
    SYSTEM_VINTF_MANIFEST_PATH, TARGET_DISPLAY_BOOT_SH_PATH, TARGET_PERF_CONFIG_PATH,
    VENDOR_CFG_CTX, gsi_prune_paths, render_qhen_sh,
};
use qhen_ota_build::gsi::dex_patches::{
    patch_launcher3_apk, patch_services_jar, patch_settings_apk,
};
use qhen_ota_build::gsi::download::{
    extract_system_img, fetch_verified_cached_file, stage_gsi_system_img,
};
use qhen_ota_build::gsi::ext4_builder::{
    compile_gsi_ext4, compile_gsi_ext4_with_kmod, inspect_system_image, repack_ext4_compact,
};
use qhen_ota_build::gsi::rc::render_qhen_rc;
use qhen_ota_build::gsi::text_patches::{
    ensure_package_platform_signer_xml, extract_firmware_version_label, format_qhen_display_id,
    patch_build_prop_text, patch_display_boot_sh_prop, patch_dualsense_keylayout_text,
    patch_init_rc_pre_ueventd_mounts, patch_init_rc_text, patch_perfconfigstore_xml,
    patch_plat_property_contexts, patch_plat_sepolicy_cil, patch_usb_audio_policy_config_xml,
    patch_vendor_vintf_manifest_xml, patch_wcnss_qcom_cfg_ini_text, testkey_signing_cert_hex,
};
use qhen_ota_build::ota::build::metadata::ota_meta_proto::OtaMetadata;
use qhen_ota_build::ota::patch::{ADB_SEPOLICY_MARKER, ADB_SEPOLICY_RULES};
use qhen_ota_build::platform::bengal::config::{
    BLUETOOTH_HIDL_VINTF_HALS_XML, PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH,
    PATCHED_BENGAL_RESOURCE_MANAGER_PATH, PATCHED_BENGAL_USECASE_KV_MANAGER_PATH,
    TARGET_BENGAL_AUDIO_POLICY_CONFIG_PATH, TARGET_BENGAL_RESOURCE_MANAGER_PATH,
    TARGET_BENGAL_USECASE_KV_MANAGER_PATH, TARGET_BENGAL_VENDOR_VINTF_MANIFEST_PATH,
    TARGET_BENGAL_WCNSS_QCOM_CFG_PATH,
};
use qhen_ota_build::platform::bengal::text_patches::{
    patch_audio_policy_configuration_gaming_xml, patch_bengal_display_boot_sh,
    patch_bengal_perfboostsconfig_xml, patch_bengal_targetsysnodesconfigs_xml,
    patch_resourcemanager_bengal_qrd_xml, patch_usecase_kv_manager_xml,
};
use qhen_ota_build::platform::{
    BENGAL, MountPhase, detect_platform_from_firmware, detect_platform_from_vendor_props,
    resolve_target_for_ota, verify_firmware_matches_target,
};
use qhen_sys::{Platform, sha256_hex};
use qhen_testutil::ext4::assert_e2fsck_clean;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[test]
fn build_prop_patch_replaces_and_appends_with_firmware_metadata() {
    let original =
        "ro.debuggable=0\r\nro.keep=yes\r\nro.build.version.security_patch=2025-04-05\r\n";
    let fw_props = vec![
        (
            "ro.build.version.security_patch".to_owned(),
            "2026-09-05".to_owned(),
        ),
        ("ro.build.display.id".to_owned(), "8.0.0".to_owned()),
    ];
    let patched = patch_build_prop_text(original, &fw_props);
    assert!(!patched.contains('\r'));
    assert!(patched.lines().any(|line| line == "ro.keep=yes"));
    assert!(
        patched
            .lines()
            .any(|line| line == "ro.build.version.security_patch=2026-09-05")
    );
    assert!(
        patched
            .lines()
            .any(|line| line == "ro.build.display.id=8.0.0")
    );
    assert_eq!(
        patched
            .lines()
            .filter(|line| line.starts_with("ro.debuggable="))
            .count(),
        1
    );
    for &(key, value) in BUILD_PROP_OVERRIDES {
        let expected = format!("{key}={value}");
        assert!(
            patched.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    for omitted in ["ro.adb.secure", "service.adb.root", "persist.adb.tcp.port"] {
        assert!(
            BUILD_PROP_OVERRIDES.iter().all(|&(key, _)| key != omitted),
            "unexpected override {omitted}"
        );
        let prefix = format!("{omitted}=");
        assert!(
            patched.lines().all(|line| !line.starts_with(&prefix)),
            "unexpected line for {omitted}"
        );
    }
    assert_eq!(
        extract_firmware_version_label("8.0.0-20261105.r1-relkey-pplexretail-rel"),
        "8.0.0"
    );
    assert_eq!(
        extract_firmware_version_label("sp_7.3.0-20261002.r1-rel"),
        "7.3.0"
    );
    assert_eq!(
        format_qhen_display_id("8.0.0-20261105.r1-relkey-pplexretail-rel", "1.1"),
        "8.0.0 Q-HEN 1.1"
    );
}

#[test]
fn selinux_cil_and_property_context_patches_are_idempotent() {
    let cil_once = patch_plat_sepolicy_cil("(type init)\n", "");
    assert!(cil_once.contains(QHEN_SEPOLICY_MARKER));
    assert!(cil_once.contains("(typeattributeset mlstrustedobject (vendor_sysfs_battery_supply))"));
    assert!(cil_once.contains(
        "(allow platform_app vendor_sysfs_battery_supply (file (read write open getattr)))"
    ));
    assert!(cil_once.contains("(allow su packages_list_file (file (read open getattr)))"));
    assert!(!cil_once.contains("(allow appdomain su "));
    assert!(cil_once.contains("(allow init vendor_file (file (mounton)))"));
    assert!(!cil_once.contains("logpersistd_logging_prop"));
    assert!(cil_once.contains(ADB_SEPOLICY_MARKER));
    assert!(cil_once.contains(ADB_SEPOLICY_RULES));
    assert!(!cil_once.contains("sqlite_log_prop"));
    assert_eq!(patch_plat_sepolicy_cil(&cil_once, ""), cil_once);
    let adb_first = format!("(type init)\n\n{ADB_SEPOLICY_MARKER}\n{ADB_SEPOLICY_RULES}");
    assert_eq!(patch_plat_sepolicy_cil(&adb_first, ""), cil_once);

    // Optional extra_sepolicy_cil rules are placed before ADB rules, stay idempotent, and are
    // stripped when re-patched with an empty extra block.
    let extra_rule = "(allow init system_file (file (getattr)))";
    let cil_extra = patch_plat_sepolicy_cil("(type init)\n", extra_rule);
    let extra_pos = cil_extra.find(extra_rule).expect("extra rule present");
    let adb_pos = cil_extra
        .find(ADB_SEPOLICY_MARKER)
        .expect("adb marker present");
    assert!(extra_pos < adb_pos);
    assert_eq!(patch_plat_sepolicy_cil(&cil_extra, extra_rule), cil_extra);
    assert_eq!(patch_plat_sepolicy_cil(&cil_extra, ""), cil_once);

    let prop_src = "ro.boot.hardware.revision    u:object_r:exported_default_prop:s0 exact string\r\n\
                    ro.boot.hardware.revision.sub u:object_r:exported_default_prop:s0\r\n\
                    ro.keep                      u:object_r:default_prop:s0\r\n";
    let prop_once = patch_plat_property_contexts(prop_src);
    let expected = format!(
        "#ro.boot.hardware.revision    u:object_r:exported_default_prop:s0 exact string\n\
         ro.boot.hardware.revision.sub u:object_r:exported_default_prop:s0\n\
         ro.keep                      u:object_r:default_prop:s0\n\n\
         {}\n",
        QHEN_PROPERTY_CONTEXTS.trim_end()
    );
    assert_eq!(prop_once, expected);
    assert!(prop_once.contains(QHEN_PROPERTY_CONTEXTS_MARKER));
    assert!(prop_once.contains("persist.sys.qhen.lightbar"));
    assert!(prop_once.contains("sys.qhen.mic_muted"));
    assert!(prop_once.contains("sys.qhen.hub_state"));
    assert_eq!(patch_plat_property_contexts(&prop_once), prop_once);
    let stale = format!(
        "{prop_src}\n{QHEN_PROPERTY_CONTEXTS_MARKER}\nsys.qhen.old u:object_r:qhen_ctrl_prop:s0\n"
    );
    assert_eq!(patch_plat_property_contexts(&stale), prop_once);
}

#[test]
fn vendor_vintf_manifest_patch_strips_wfd_and_keeps_other_hals() {
    let sample = "\
<manifest version=\"4.0\" type=\"device\" target-level=\"7\">\n\
    <hal format=\"aidl\">\n\
        <name>android.hardware.drm</name>\n\
        <fqname>IDrmFactory/wfdhdcp</fqname>\n\
    </hal>\n\
    <hal format=\"aidl\">\n\
        <name>android.hardware.gatekeeper</name>\n\
        <fqname>IGatekeeper/default</fqname>\n\
    </hal>\n\
    <hal format=\"hidl\">\n\
        <name>vendor.qti.hardware.wifidisplaysession</name>\n\
        <fqname>@1.0::IWifiDisplaySession/wifidisplaysession</fqname>\n\
    </hal>\n\
    <hal format=\"aidl\">\n\
        <name>vendor.qti.hardware.wifidisplaysession_aidl</name>\n\
        <fqname>IWifiDisplaySession/default</fqname>\n\
    </hal>\n\
    <hal format=\"hidl\">\n\
        <name>vendor.sie.hardware.sectrace</name>\n\
        <transport>hwbinder</transport>\n\
        <fqname>@2.0::ISectrace/default</fqname>\n\
    </hal>\n\
    <sepolicy>\n\
        <version>33.0</version>\n\
    </sepolicy>\n\
</manifest>\n";
    let dropped_vec: Vec<&str> = SHARED_DROPPED_VENDOR_VINTF_HALS
        .iter()
        .chain(BENGAL.extra_dropped_vendor_vintf_hals.iter())
        .copied()
        .collect();
    let dropped = dropped_vec.as_slice();
    let patched = patch_vendor_vintf_manifest_xml(sample, dropped).expect("patch bengal");
    assert!(!patched.contains("wfdhdcp"));
    assert!(!patched.contains("android.hardware.drm"));
    assert!(!patched.contains("wifidisplaysession"));
    assert!(patched.contains("sectrace"));
    assert!(patched.contains("IGatekeeper/default"));
    assert!(patched.contains("<version>33.0</version>"));
    assert_eq!(
        patch_vendor_vintf_manifest_xml(&patched, dropped).expect("idempotent"),
        patched
    );

    // Retaining a non-wfdhdcp DRM fqname keeps the surrounding hal block intact.
    let mixed = "\
<manifest version=\"4.0\" type=\"device\">\n\
    <!-- <hal><name>vendor.qti.hardware.wifidisplaysession_aidl</name></hal> -->\n\
    <hal format=\"aidl\">\n\
        <name>android.hardware.drm</name>\n\
        <fqname>IDrmFactory/wfdhdcp</fqname>\n\
        <fqname>IDrmFactory/clearkey</fqname>\n\
    </hal>\n\
</manifest>\n";
    let mixed_out = patch_vendor_vintf_manifest_xml(mixed, dropped).expect("patch mixed");
    assert!(mixed_out.contains("<!-- <hal>"));
    assert!(!mixed_out.contains("wfdhdcp"));
    assert!(mixed_out.contains("IDrmFactory/clearkey"));
    assert!(mixed_out.contains("android.hardware.drm"));

    assert!(patch_vendor_vintf_manifest_xml("<not-a-manifest/>", dropped).is_err());
    assert!(patch_vendor_vintf_manifest_xml("<manifest><hal></manifest>", dropped).is_err());
}

#[test]
fn mac_permissions_signer_deduplicates_preserves_bytes_and_validates() {
    let gsi = b"<?xml version=\"1.0\" encoding=\"iso-8859-1\"?><!-- \xe9 -->\
<policy><!-- <signer signature=\"30820102\"><seinfo value=\"ignored\"/></signer> -->\
<signer note=\"signature='30820102'\" signature=\"aaaa\"><seinfo value=\"platform\"/></signer>\
</policy>";
    assert_eq!(
        ensure_package_platform_signer_xml(gsi, QHEN_APP_PACKAGE, "aaaa").unwrap(),
        gsi
    );
    assert!(ensure_package_platform_signer_xml(b"<policy>", QHEN_APP_PACKAGE, "3082").is_err());

    let scoped = ensure_package_platform_signer_xml(gsi, QHEN_APP_PACKAGE, "30820102")
        .expect("append scoped platform signer");
    assert!(scoped.contains(&0xe9));
    let scoped_text = String::from_utf8_lossy(&scoped);
    assert!(scoped_text.contains(
        "<signer signature=\"30820102\"><package name=\"com.qhen\">\
         <seinfo value=\"platform\"/></package></signer>"
    ));
    assert_eq!(
        ensure_package_platform_signer_xml(&scoped, QHEN_APP_PACKAGE, "30820102").unwrap(),
        scoped
    );
    assert!(ensure_package_platform_signer_xml(gsi, "bad/pkg", "3082").is_err());
    assert!(ensure_package_platform_signer_xml(gsi, QHEN_APP_PACKAGE, "30AB").is_err());
    assert!(ensure_package_platform_signer_xml(gsi, QHEN_APP_PACKAGE, "308").is_err());
}

#[test]
fn testkey_signing_cert_hex_decodes_der_and_matches_embedded_apk() {
    let cert_hex = testkey_signing_cert_hex().expect("decode testkey cert");
    assert!(cert_hex.starts_with("3082"));
    assert_eq!(cert_hex.len() % 2, 0);
    assert!(
        cert_hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let cert_der: Vec<u8> = (0..cert_hex.len())
        .step_by(2)
        .map(|idx| u8::from_str_radix(&cert_hex[idx..idx + 2], 16).unwrap())
        .collect();
    if let Some(apk_bytes) = EMBEDDED_QHEN_APK {
        assert!(
            apk_bytes
                .windows(cert_der.len())
                .any(|window| window == cert_der.as_slice()),
            "embedded QHen.apk must contain the decoded TESTKEY_X509_PEM DER certificate"
        );
    }
}

#[test]
fn display_boot_sh_patch_is_idempotent_and_strict() {
    let script = "#!/vendor/bin/sh\n\
                  # setprop vendor.display.enable_rounded_corner 1\n\
                  \x20       setprop vendor.display.enable_rounded_corner 1\n\
                  \x20       setprop vendor.display.other 1\n";
    let once = patch_bengal_display_boot_sh(script).expect("patch display_boot.sh");
    assert_eq!(
        once,
        "#!/vendor/bin/sh\n\
         # setprop vendor.display.enable_rounded_corner 1\n\
         \x20       setprop vendor.display.enable_rounded_corner 0\n\
         \x20       setprop vendor.display.other 1\n"
    );
    assert_eq!(patch_bengal_display_boot_sh(&once).unwrap(), once);

    let crlf = "    setprop vendor.display.enable_rounded_corner 1\r\n";
    assert_eq!(
        patch_bengal_display_boot_sh(crlf).unwrap(),
        "    setprop vendor.display.enable_rounded_corner 0\r\n"
    );
    assert!(
        patch_bengal_display_boot_sh("# setprop vendor.display.enable_rounded_corner 1\n").is_err()
    );
    assert!(
        patch_display_boot_sh_prop("setprop vendor.display.foo 2\n", "vendor.display.foo").is_err()
    );
}

#[test]
fn init_rc_patch_is_idempotent() {
    let init_src =
        "on boot\n    start foo\n\non init && property:ro.debuggable=1\n    start console\n";
    let init_once = patch_init_rc_text(init_src).expect("patch init.rc");
    assert!(!init_once.contains("start console"));
    assert_eq!(
        patch_init_rc_text(&init_once).expect("idempotent init.rc"),
        init_once
    );
    assert!(patch_init_rc_text("on boot\n    start foo\n").is_err());
    let extra_console = format!("{init_src}\non boot\n    start console\n");
    assert!(patch_init_rc_text(&extra_console).is_err());

    // Pre-ueventd bind-mounts are inserted right before start ueventd, stay idempotent, and are
    // stripped cleanly when re-patched with an empty list (without requiring start ueventd).
    let ueventd_src = "on early-init\n    mount none /a /b bind\n    start ueventd\n";
    let mounts = [("/system/etc/qhen_ueventd.rc", "/vendor/etc/ueventd.rc")];
    let with_mount = patch_init_rc_pre_ueventd_mounts(ueventd_src, &mounts).expect("add mount");
    let mount_pos = with_mount
        .find("    mount none /system/etc/qhen_ueventd.rc /vendor/etc/ueventd.rc bind\n")
        .expect("mount line inserted");
    let start_pos = with_mount
        .find("    start ueventd\n")
        .expect("start ueventd");
    assert!(mount_pos < start_pos);
    assert_eq!(
        patch_init_rc_pre_ueventd_mounts(&with_mount, &mounts).expect("idempotent mount"),
        with_mount
    );
    assert_eq!(
        patch_init_rc_pre_ueventd_mounts(&with_mount, &[]).expect("strip mount"),
        ueventd_src
    );
    assert_eq!(
        patch_init_rc_pre_ueventd_mounts(init_src, &[]).expect("empty without start ueventd"),
        init_src
    );
    assert!(patch_init_rc_pre_ueventd_mounts(init_src, &mounts).is_err());
    let dup_ueventd = format!("{ueventd_src}    start ueventd\n");
    assert!(patch_init_rc_pre_ueventd_mounts(&dup_ueventd, &mounts).is_err());
    let unterminated = "on early-init\n    # QHEN_PRE_UEVENTD_MOUNTS_BEGIN\n    start ueventd\n";
    assert!(patch_init_rc_pre_ueventd_mounts(unterminated, &[]).is_err());
}

#[test]
fn perfconfigstore_xml_patch_disables_memperfd_idempotently() {
    let patched = patch_perfconfigstore_xml(SAMPLE_PERF_CONFIG_XML).expect("patch perfconfigstore");
    assert!(patched.contains("<Prop Name=\"vendor.debug.enable.memperfd\" Value=\"false\"/>"));
    assert!(patched.contains("<Prop Name=\"vendor.debug.enable.lm\" Value=\"true\"/>"));
    assert_eq!(
        patch_perfconfigstore_xml(&patched).expect("idempotent perfconfigstore patch"),
        patched
    );

    assert!(patch_perfconfigstore_xml("<OtherRoot/>").is_err());
    assert!(
        patch_perfconfigstore_xml(
            "<PerfConfigsStore><PerfConfigs>\
             <Prop Name=\"vendor.debug.enable.lm\" Value=\"true\"/>\
             </PerfConfigs></PerfConfigsStore>"
        )
        .is_err()
    );
    assert!(
        patch_perfconfigstore_xml(
            "<PerfConfigsStore><PerfConfigs>\
             <Prop Name=\"vendor.debug.enable.memperfd\" Value=\"unexpected\"/>\
             </PerfConfigs></PerfConfigsStore>"
        )
        .is_err()
    );
}

#[test]
fn inspect_rejects_sparse_and_non_ext4_images() {
    let tmp = TempDir::new().expect("tempdir");

    let sparse_path = tmp.path().join("sparse.img");
    let mut sparse_buf = vec![0_u8; 4096];
    sparse_buf[..4].copy_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
    fs::write(&sparse_path, &sparse_buf).expect("write sparse");
    let sparse_err = inspect_system_image(&sparse_path).unwrap_err().to_string();
    assert!(
        sparse_err.contains("sparse"),
        "unexpected error: {sparse_err}"
    );

    let bogus_path = tmp.path().join("bogus.img");
    fs::write(&bogus_path, vec![0_u8; 4096]).expect("write bogus");
    let bogus_err = inspect_system_image(&bogus_path).unwrap_err().to_string();
    assert!(
        bogus_err.contains("0xef53"),
        "unexpected error: {bogus_err}"
    );
}

#[test]
fn extract_handles_zip_and_xz_archives() {
    let tmp = TempDir::new().expect("tempdir");
    let payload = b"synthetic-system-image-payload";

    let zip_path = tmp.path().join("gsi.zip");
    {
        let file = File::create(&zip_path).expect("create zip");
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.add_directory("fake.img/", opts).expect("add dir");
        writer.start_file("other.img", opts).expect("start other");
        writer.write_all(b"wrong").expect("write other");
        writer
            .start_file("nested/system.img", opts)
            .expect("start sys");
        writer.write_all(payload).expect("write sys");
        writer.finish().expect("finish zip");
    }
    let from_zip = tmp.path().join("from_zip.img");
    extract_system_img(&zip_path, &from_zip).expect("extract zip");
    assert_eq!(fs::read(&from_zip).expect("read zip out"), payload);

    let no_sys_zip = tmp.path().join("no_system.zip");
    fs::write(
        &no_sys_zip,
        make_zip_bytes(&[("vbmeta.img", b"not-system")]),
    )
    .expect("write no-system zip");
    assert!(extract_system_img(&no_sys_zip, &tmp.path().join("missing.img")).is_err());

    let xz_path = tmp.path().join("system.img.xz");
    {
        let file = File::create(&xz_path).expect("create xz");
        let mut writer = XzWriter::new(file, XzOptions::with_preset(1)).expect("new xz writer");
        writer.write_all(payload).expect("write xz");
        writer.finish().expect("finish xz");
    }
    let from_xz = tmp.path().join("from_xz.img");
    extract_system_img(&xz_path, &from_xz).expect("extract xz");
    assert_eq!(fs::read(&from_xz).expect("read xz out"), payload);
}

#[test]
fn cli_validation_rejects_unsupported_flags_and_collisions() {
    Cli::command().debug_assert();
    let parse_cli = |args: &str| {
        Cli::try_parse_from(std::iter::once("qhen_ota_build").chain(args.split_ascii_whitespace()))
    };

    for args in [
        "--stock -i in.zip -o out.zip",
        "--stock --unpatched -i in.zip -o out.zip",
        "--gsi -i in.zip -o out.zip",
        "--gsi --full -i in.zip -o out.zip",
        "--gsi --images -i in.zip -o out_dir",
        "--gsi --full --images -i in.zip -o out_dir",
        "--gsi -i in.zip -o out.zip --system-img s.img",
        "--gsi --images -i in.zip -o out_dir --system-img s.img",
    ] {
        parse_cli(args).unwrap_or_else(|err| panic!("expected {args:?} to parse: {err}"));
    }
    assert!(
        parse_cli("--stock --unpatched -i in.zip -o out.zip")
            .unwrap()
            .unpatched
    );
    assert!(!parse_cli("--stock -i in.zip -o out.zip").unwrap().unpatched);
    assert!(parse_cli("--gsi --full -i in.zip -o out.zip").unwrap().full);
    assert!(!parse_cli("--gsi -i in.zip -o out.zip").unwrap().full);

    // Bare subcommands and invalid mode/option combinations must be rejected.
    for args in [
        "stock -i in.zip -o out.zip",
        "gsi -i in.zip -o out.zip",
        "gsi-img -o out.img",
        "-i in.zip -o out.zip",
        "-o out.zip",
        "--images -i in.zip -o out_dir",
        "--stock --images -i in.zip -o out_dir",
        "--unpatched -i in.zip -o out.zip",
        "--gsi --unpatched -i in.zip -o out.zip",
        "--stock --unpatched --images -i in.zip -o out_dir",
        "--full -i in.zip -o out.zip",
        "--stock --full -i in.zip -o out.zip",
        "--stock --gsi -i in.zip -o out.zip",
        "--stock -o out.zip",
        "--gsi -o out.zip",
        "--stock --images -o out_dir",
        "--gsi --images -o out_dir",
        "--stock -i in.zip -o out.zip --system-img s.img",
        "--stock -i in.zip -o out.zip --bluetooth-firmware-dir bt",
    ] {
        assert!(
            parse_cli(args).is_err(),
            "expected CLI rejection for {args:?}"
        );
    }

    let assert_unknown_flag = |args: &str| {
        let err = parse_cli(args).expect_err(&format!("expected CLI rejection for {args:?}"));
        assert_eq!(
            err.kind(),
            ErrorKind::UnknownArgument,
            "unexpected error kind for {args:?}: {err}"
        );
    };
    let stock_base = "--stock -i in.zip -o out.zip";
    let gsi_base = "--gsi -i in.zip -o out.zip";
    let removed_gsi_flags = [
        "--preset google-gms-15",
        "--cache-dir c",
        "--force",
        "--no-prune",
        "--kmod qhen.ko",
        "--firmware-dir fw",
        "--gsi-img",
        "--vbmeta-system v.img",
        "--vbmeta-system-out v.img",
    ];
    for flag in ["--version", "-V"] {
        assert_unknown_flag(flag);
    }
    for flag in [
        "--workdir w",
        "--jobs 2",
        "-j 2",
        "--verbose",
        "-v",
        "--target bengal",
        "--target auto",
        "--firmware-dir fw",
        "--gsi-img",
    ] {
        assert_unknown_flag(&format!("{flag} {stock_base}"));
    }
    let unknown_by_mode: &[(&str, &[&str])] = &[
        (stock_base, &["--patch-recovery", "--no-patch-recovery"]),
        (
            gsi_base,
            &["--patch-recovery", "--no-patch-recovery", "--target bengal"],
        ),
        (gsi_base, &removed_gsi_flags),
    ];
    for &(base, flags) in unknown_by_mode {
        for flag in flags {
            assert_unknown_flag(&format!("{base} {flag}"));
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let sys_path = tmp.path().join("system.img");
    let ota_path = tmp.path().join("input.zip");
    let existing_file = tmp.path().join("not_a_dir");
    fs::write(&sys_path, b"").expect("touch sys");
    fs::write(&ota_path, b"").expect("touch ota");
    fs::write(&existing_file, b"").expect("touch file");
    let tmp_str = tmp.path().to_str().unwrap();
    let sys_str = sys_path.to_str().unwrap();
    let ota_str = ota_path.to_str().unwrap();
    let existing_file_str = existing_file.to_str().unwrap();

    let collisions: &[&[&str]] = &[
        &[
            "qhen_ota_build",
            "--gsi",
            "--images",
            "-i",
            ota_str,
            "--system-img",
            sys_str,
            "-o",
            tmp_str,
        ],
        &[
            "qhen_ota_build",
            "--gsi",
            "--images",
            "-i",
            ota_str,
            "-o",
            existing_file_str,
        ],
        &[
            "qhen_ota_build",
            "--gsi",
            "--images",
            "-i",
            ota_str,
            "-o",
            ota_str,
        ],
        &[
            "qhen_ota_build",
            "--gsi",
            "-i",
            ota_str,
            "--system-img",
            sys_str,
            "-o",
            sys_str,
        ],
        &["qhen_ota_build", "--stock", "-i", ota_str, "-o", ota_str],
        &["qhen_ota_build", "--stock", "-i", ota_str, "-o", tmp_str],
    ];
    for argv in collisions {
        let err = run_build(&Cli::parse_from(*argv))
            .expect_err(&format!("expected path collision for {argv:?}"));
        assert!(
            err.to_string().contains("--output"),
            "expected --output validation error for {argv:?}, got: {err:#}"
        );
    }
}

#[test]
fn rejects_non_android_15_gsi_and_firmware() {
    let tmp = TempDir::new().expect("tempdir");
    let gsi14 = tmp.path().join("gsi14.img");
    let gsi14_bytes = build_ext4_image_from_files(
        tmp.path(),
        "gsi14",
        512 * 1024,
        &[(
            "/system/build.prop",
            b"ro.build.version.release=14\nro.build.display.id=UP1A.0\n",
        )],
    );
    fs::write(&gsi14, &gsi14_bytes).unwrap();
    let make_ota_for_release = |tag: &str, release: &str, display_id: &str| {
        let fw_dir = tmp.path().join(format!("fw_{tag}"));
        fs::create_dir_all(fw_dir.join("system/system")).unwrap();
        fs::create_dir_all(fw_dir.join("vendor")).unwrap();
        fs::write(
            fw_dir.join("system/system/build.prop"),
            format!("ro.build.version.release={release}\nro.build.display.id={display_id}\n"),
        )
        .unwrap();
        fs::write(
            fw_dir.join("vendor/build.prop"),
            "ro.product.vendor.device=bengal_515\nro.board.platform=bengal\n",
        )
        .unwrap();
        pack_firmware_dir_images(&fw_dir);
        let ota_zip = tmp.path().join(format!("ota_{tag}.zip"));
        write_synthetic_full_ota_from_fw_dir(
            &tmp.path().join(format!("work_{tag}")),
            &ota_zip,
            "bengal_515",
            "2026-09-05",
            &fw_dir,
            0,
        );
        ota_zip
    };

    let ota15 = make_ota_for_release("15", "15", "8.0.0");
    let bad_gsi = Cli::parse_from([
        "qhen_ota_build",
        "--gsi",
        "--images",
        "-i",
        ota15.to_str().unwrap(),
        "--system-img",
        gsi14.to_str().unwrap(),
        "-o",
        tmp.path().join("out1").to_str().unwrap(),
    ]);
    assert!(
        run_build(&bad_gsi)
            .unwrap_err()
            .to_string()
            .contains("Android 14")
    );

    // Firmware release is validated before staging the input GSI image.
    let gsi15 = tmp.path().join("gsi15.img");
    fs::write(&gsi15, b"").unwrap();
    let ota14 = make_ota_for_release("14", "14", "UP1A.0");
    let bad_fw = Cli::parse_from([
        "qhen_ota_build",
        "--gsi",
        "--images",
        "-i",
        ota14.to_str().unwrap(),
        "--system-img",
        gsi15.to_str().unwrap(),
        "-o",
        tmp.path().join("out2").to_str().unwrap(),
    ]);
    assert!(
        run_build(&bad_fw)
            .unwrap_err()
            .to_string()
            .contains("Android 14")
    );
}

#[test]
fn repack_ext4_compact_preserves_metadata_and_excludes_targets() {
    let tmp = TempDir::new().expect("tempdir");
    let src = tmp.path().join("src.img");
    let dst = tmp.path().join("dst.img");
    create_blank_ext4(&src, 512 * 1024);

    let mut src_fs = Ext4Fs::open(&src).expect("open src");
    src_fs
        .mkdir_all("/system/bin", 0o755, 0, 2000, Some(SYSTEM_FILE_CTX))
        .unwrap();
    src_fs
        .write_file(
            "/system/bin/tool",
            b"hello",
            0o750,
            0,
            2000,
            Some(SYSTEM_FILE_CTX),
        )
        .unwrap();
    src_fs
        .create_symlink("/system/bin/link", "tool", 0, 2000, Some(SYSTEM_FILE_CTX))
        .unwrap();
    write_ext4_file(&mut src_fs, "/system/drop/file.bin", b"gone");
    src_fs.flush().unwrap();
    drop(src_fs);

    let excluded = repack_ext4_compact(&src, &dst, &["/system/drop"], 0, 64, Some("TEST"), true)
        .expect("repack");
    assert_eq!(excluded, 1);
    assert_e2fsck_clean(&dst);

    let label = read_volume_label(&File::open(&dst).unwrap()).unwrap();
    assert_eq!(label, "TEST");
    let dst_fs = Ext4Fs::open_read_only(&dst).unwrap();
    assert!(!dst_fs.exists("/system/drop"));
    assert_eq!(dst_fs.read_file("/system/bin/tool").unwrap(), b"hello");
    let stat = dst_fs.stat("/system/bin/tool").unwrap();
    assert_eq!(stat.mode & 0o7777, 0o750);
    assert_eq!(dst_fs.read_inode_uid_gid(stat.ino).unwrap(), (0, 2000));
    assert_eq!(
        read_xattr_value(&dst_fs, "/system/bin/tool", "security.selinux"),
        SYSTEM_FILE_CTX
    );
    assert_eq!(dst_fs.read_symlink("/system/bin/link").unwrap(), "tool");
}

#[test]
fn stage_gsi_system_img_repacks_oversized_readonly_raw_image_directly() {
    let tmp = TempDir::new().expect("tempdir");
    let src = tmp.path().join("readonly_src.img");
    let work_dir = tmp.path().join("work");
    create_blank_ext4(&src, 2 * 1024 * 1024);
    {
        let mut src_fs = Ext4Fs::open(&src).expect("open src");
        write_ext4_file(
            &mut src_fs,
            "/system/build.prop",
            b"ro.build.version.release=15\n",
        );
        write_ext4_file(
            &mut src_fs,
            "/system/product/app/Calendar/Calendar.apk",
            b"calendar",
        );
        write_ext4_file(
            &mut src_fs,
            "/system/product/app/YouTube/YouTube.apk",
            b"youtube",
        );
        src_fs.flush().unwrap();
    }
    let tpl = make_hashtree_template_no_fec("system", 2 * 1024 * 1024, 0x3C);
    add_system_hashtree_footer_with_size(&src, 0, &tpl, &[], TEST_AVB_RELEASE).unwrap();
    let orig_bytes = fs::read(&src).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o444)).unwrap();

    // Force the direct-repack path with a threshold below the 2 MiB raw ext4 size.
    let staged = stage_gsi_system_img(Some(&src), 1024 * 1024, false, &work_dir).expect("stage");
    assert!(!work_dir.join("system_raw.img").exists());
    assert_eq!(fs::read(&src).unwrap(), orig_bytes);
    assert_e2fsck_clean(&staged);
    let staged_fs = Ext4Fs::open_read_only(&staged).unwrap();
    assert_eq!(
        staged_fs.read_file("/system/build.prop").unwrap(),
        b"ro.build.version.release=15\n"
    );
    fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
}

fn make_single_entry_zip(name: &str, payload: &[u8], method: CompressionMethod) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(method);
        writer.start_file(name, opts).unwrap();
        writer.write_all(payload).unwrap();
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn read_single_zip_entry(archive_bytes: &[u8], name: &str) -> Vec<u8> {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes)).unwrap();
    let mut entry = archive.by_name(name).unwrap();
    let mut out = Vec::new();
    entry.read_to_end(&mut out).unwrap();
    out
}

fn push_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Builds a minimal DEX whose ModelCallbacks.<init>, BgDataModel.<init>, and (optionally) virtual
/// LoaderTask.loadWorkspace each assign true to isFirstPagePinnedItemEnabled. Returns
/// (dex_bytes, expected_patches) pairing each const/4 code offset with its cleared code unit.
fn make_synthetic_launcher3_dex(include_loader_task: bool) -> (Vec<u8>, Vec<(usize, u16)>) {
    let strings = [
        "<init>",
        "Lcom/android/launcher3/ModelCallbacks;",
        "Lcom/android/launcher3/model/BgDataModel;",
        "Lcom/android/launcher3/model/LoaderTask;",
        "Z",
        "isFirstPagePinnedItemEnabled",
        "loadWorkspace",
    ];
    // Type indices: 0 = ModelCallbacks, 1 = BgDataModel, 2 = LoaderTask, 3 = Z.
    let type_string_indices = [1_u32, 2, 3, 4];
    // (class_type_idx, field_type_idx, name_string_idx)
    let fields = [(0_u16, 3_u16, 5_u32), (1, 3, 5)];
    // (class_type_idx, proto_idx_unused, name_string_idx)
    let methods = [(0_u16, 0_u16, 0_u32), (1, 0, 0), (2, 0, 6)];
    struct SyntheticMethod {
        body: [u16; 4],
        expected_cleared_word: u16,
        registers_size: u16,
        access_flags: u32,
        is_virtual: bool,
    }
    let all_specs = [
        // ModelCallbacks.<init>: const/4 v0, #1; iput-boolean v0, v1, field@0; return-void.
        SyntheticMethod {
            body: [0x1012, 0x105C, 0, 0x000E],
            expected_cleared_word: 0x0012, // const/4 v0, #0
            registers_size: 2,
            access_flags: 1, // ACC_PUBLIC
            is_virtual: false,
        },
        // BgDataModel.<init>: const/4 v0, #1; iput-boolean v0, v1, field@1; return-void.
        SyntheticMethod {
            body: [0x1012, 0x105C, 1, 0x000E],
            expected_cleared_word: 0x0012, // const/4 v0, #0
            registers_size: 2,
            access_flags: 1, // ACC_PUBLIC
            is_virtual: false,
        },
        // LoaderTask.loadWorkspace: const/4 v2, #1; iput-boolean v2, v1, field@1; return-void.
        SyntheticMethod {
            body: [0x1212, 0x125C, 1, 0x000E],
            expected_cleared_word: 0x0212, // const/4 v2, #0
            registers_size: 3,
            access_flags: 4, // ACC_PROTECTED
            is_virtual: true,
        },
    ];
    let specs = if include_loader_task {
        &all_specs[..]
    } else {
        &all_specs[..2]
    };

    let header_size = 0x70_usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let field_ids_off = type_ids_off + type_string_indices.len() * 4;
    let method_ids_off = field_ids_off + fields.len() * 8;
    let class_defs_off = method_ids_off + methods.len() * 8;
    let mut dex = vec![0_u8; class_defs_off + specs.len() * 32];
    dex[0..8].copy_from_slice(b"dex\n039\0");

    let mut write_hdr = |offset: usize, value: usize| {
        dex[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
    };
    write_hdr(0x38, strings.len());
    write_hdr(0x3C, string_ids_off);
    write_hdr(0x40, type_string_indices.len());
    write_hdr(0x44, type_ids_off);
    write_hdr(0x50, fields.len());
    write_hdr(0x54, field_ids_off);
    write_hdr(0x58, methods.len());
    write_hdr(0x5C, method_ids_off);
    write_hdr(0x60, specs.len());
    write_hdr(0x64, class_defs_off);

    for (index, text) in strings.iter().enumerate() {
        let data_off = dex.len() as u32;
        push_uleb128(&mut dex, text.len() as u32);
        dex.extend_from_slice(text.as_bytes());
        dex.push(0);
        let pos = string_ids_off + index * 4;
        dex[pos..pos + 4].copy_from_slice(&data_off.to_le_bytes());
    }
    for (index, &string_idx) in type_string_indices.iter().enumerate() {
        let pos = type_ids_off + index * 4;
        dex[pos..pos + 4].copy_from_slice(&string_idx.to_le_bytes());
    }
    for (index, &(class_idx, type_idx, name_idx)) in fields.iter().enumerate() {
        let pos = field_ids_off + index * 8;
        dex[pos..pos + 2].copy_from_slice(&class_idx.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&type_idx.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&name_idx.to_le_bytes());
    }
    for (index, &(class_idx, proto_idx, name_idx)) in methods.iter().enumerate() {
        let pos = method_ids_off + index * 8;
        dex[pos..pos + 2].copy_from_slice(&class_idx.to_le_bytes());
        dex[pos + 2..pos + 4].copy_from_slice(&proto_idx.to_le_bytes());
        dex[pos + 4..pos + 8].copy_from_slice(&name_idx.to_le_bytes());
    }

    let mut expected_patches = Vec::with_capacity(specs.len());
    for (class_index, spec) in specs.iter().enumerate() {
        while !dex.len().is_multiple_of(4) {
            dex.push(0);
        }
        let code_off = dex.len() as u32;
        dex.extend_from_slice(&spec.registers_size.to_le_bytes());
        dex.extend_from_slice(&1_u16.to_le_bytes()); // ins_size
        dex.extend_from_slice(&0_u16.to_le_bytes()); // outs_size
        dex.extend_from_slice(&0_u16.to_le_bytes()); // tries_size
        dex.extend_from_slice(&0_u32.to_le_bytes()); // debug_info_off
        dex.extend_from_slice(&(spec.body.len() as u32).to_le_bytes());
        expected_patches.push((dex.len(), spec.expected_cleared_word));
        for &word in &spec.body {
            dex.extend_from_slice(&word.to_le_bytes());
        }
        let class_data_off = dex.len() as u32;
        push_uleb128(&mut dex, 0); // static_fields_size
        push_uleb128(&mut dex, 0); // instance_fields_size
        push_uleb128(&mut dex, u32::from(!spec.is_virtual)); // direct_methods_size
        push_uleb128(&mut dex, u32::from(spec.is_virtual)); // virtual_methods_size
        push_uleb128(&mut dex, class_index as u32); // method_idx_diff
        push_uleb128(&mut dex, spec.access_flags);
        push_uleb128(&mut dex, code_off);
        let def_pos = class_defs_off + class_index * 32;
        dex[def_pos..def_pos + 4].copy_from_slice(&(class_index as u32).to_le_bytes());
        dex[def_pos + 24..def_pos + 28].copy_from_slice(&class_data_off.to_le_bytes());
    }
    (dex, expected_patches)
}

#[test]
fn launcher3_dex_patch_disables_qsb_and_refreshes_hashes() {
    let (orig_dex, expected_patches) = make_synthetic_launcher3_dex(true);
    let apk = make_single_entry_zip("classes.dex", &orig_dex, CompressionMethod::Stored);
    let patched_apk = patch_launcher3_apk(&apk).expect("patch launcher3");
    assert_eq!(
        patch_launcher3_apk(&patched_apk).expect("idempotent launcher3"),
        patched_apk
    );
    let patched_dex = read_single_zip_entry(&patched_apk, "classes.dex");
    for (offset, expected_word) in expected_patches {
        assert_eq!(
            &patched_dex[offset..offset + 2],
            &expected_word.to_le_bytes()
        );
    }
    assert_ne!(&patched_dex[8..12], &[0_u8; 4]);
    assert_ne!(&patched_dex[12..32], &[0_u8; 20]);

    let (missing_loader_dex, _) = make_synthetic_launcher3_dex(false);
    let missing_loader_apk = make_single_entry_zip(
        "classes.dex",
        &missing_loader_dex,
        CompressionMethod::Stored,
    );
    assert!(patch_launcher3_apk(&missing_loader_apk).is_err());

    let empty_jar = make_single_entry_zip("META-INF/MANIFEST.MF", b"", CompressionMethod::Stored);
    assert!(patch_launcher3_apk(&empty_jar).is_err());
    assert!(patch_services_jar(&empty_jar).is_err());
    assert!(patch_settings_apk(&empty_jar).is_err());
}

/// Builds a minimal DEX defining AbstractLogpersistPreferenceController.isAvailable().
fn make_synthetic_settings_logpersist_dex(body: &[u16]) -> (Vec<u8>, usize) {
    let strings = [
        "Lcom/android/settingslib/development/AbstractLogpersistPreferenceController;",
        "Z",
        "isAvailable",
        "ro.debuggable",
    ];
    let header_size = 0x70_usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let method_ids_off = type_ids_off + 4;
    let class_defs_off = method_ids_off + 8;
    let mut dex = vec![0_u8; class_defs_off + 32];
    dex[0..8].copy_from_slice(b"dex\n039\0");

    let mut write_hdr = |offset: usize, value: usize| {
        dex[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
    };
    write_hdr(0x38, strings.len());
    write_hdr(0x3C, string_ids_off);
    write_hdr(0x40, 1);
    write_hdr(0x44, type_ids_off);
    write_hdr(0x58, 1);
    write_hdr(0x5C, method_ids_off);
    write_hdr(0x60, 1);
    write_hdr(0x64, class_defs_off);

    for (index, text) in strings.iter().enumerate() {
        let data_off = dex.len() as u32;
        push_uleb128(&mut dex, text.len() as u32);
        dex.extend_from_slice(text.as_bytes());
        dex.push(0);
        let pos = string_ids_off + index * 4;
        dex[pos..pos + 4].copy_from_slice(&data_off.to_le_bytes());
    }
    // type 0 -> AbstractLogpersistPreferenceController; method 0 -> (class 0, proto 0, "isAvailable").
    dex[type_ids_off..type_ids_off + 4].copy_from_slice(&0_u32.to_le_bytes());
    dex[method_ids_off + 4..method_ids_off + 8].copy_from_slice(&2_u32.to_le_bytes());

    while !dex.len().is_multiple_of(4) {
        dex.push(0);
    }
    let code_off = dex.len() as u32;
    dex.extend_from_slice(&2_u16.to_le_bytes()); // registers_size
    dex.extend_from_slice(&1_u16.to_le_bytes()); // ins_size
    dex.extend_from_slice(&2_u16.to_le_bytes()); // outs_size
    dex.extend_from_slice(&0_u16.to_le_bytes()); // tries_size
    dex.extend_from_slice(&0_u32.to_le_bytes()); // debug_info_off
    dex.extend_from_slice(&(body.len() as u32).to_le_bytes());
    let insns_offset = dex.len();
    for &word in body {
        dex.extend_from_slice(&word.to_le_bytes());
    }
    let class_data_off = dex.len() as u32;
    push_uleb128(&mut dex, 0); // static_fields_size
    push_uleb128(&mut dex, 0); // instance_fields_size
    push_uleb128(&mut dex, 0); // direct_methods_size
    push_uleb128(&mut dex, 1); // virtual_methods_size
    push_uleb128(&mut dex, 0); // method_idx_diff
    push_uleb128(&mut dex, 1); // ACC_PUBLIC
    push_uleb128(&mut dex, code_off);
    dex[class_defs_off + 24..class_defs_off + 28].copy_from_slice(&class_data_off.to_le_bytes());
    (dex, insns_offset)
}

#[test]
fn settings_dex_patch_disables_logpersist_idempotently() {
    // const-string v1, "ro.debuggable" (string index 3); const/4 v0, #1; return v0
    let (logpersist_dex, logpersist_off) =
        make_synthetic_settings_logpersist_dex(&[0x011A, 3, 0x1012, 0x000F]);
    let apk = make_zip_bytes(&[("classes2.dex", &logpersist_dex)]);
    let patched_apk = patch_settings_apk(&apk).expect("patch settings");
    assert_eq!(
        patch_settings_apk(&patched_apk).expect("idempotent settings"),
        patched_apk
    );

    let patched_logpersist = read_single_zip_entry(&patched_apk, "classes2.dex");
    let expected_logpersist: [u8; 8] = [0x12, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        &patched_logpersist[logpersist_off..logpersist_off + expected_logpersist.len()],
        &expected_logpersist
    );
    assert_ne!(&patched_logpersist[8..12], &[0_u8; 4]);
    assert_ne!(&patched_logpersist[12..32], &[0_u8; 20]);

    // Reject a logpersist method body that no longer probes ro.debuggable.
    let (bad_logpersist, _) = make_synthetic_settings_logpersist_dex(&[0x1012, 0x000F]);
    let bad_logpersist_apk = make_zip_bytes(&[("classes2.dex", &bad_logpersist)]);
    assert!(patch_settings_apk(&bad_logpersist_apk).is_err());
}

#[test]
fn dualsense_keylayout_and_hiddenapi_whitelist_patches_are_idempotent() {
    let raw_kl = "\
# DualSense header

requires_kernel_config CONFIG_HID_PLAYSTATION
key 0x130   BUTTON_A
axis 0x00   X flat 4096
axis 0x01   Y flat 4096 fuzz 16
axis 0x03   Z flat 4096
axis 0x04   RZ flat 4096
axis 0x02   LTRIGGER
";
    let patched_kl = patch_dualsense_keylayout_text(raw_kl).expect("patch kl");
    assert!(!patched_kl.contains("requires_kernel_config"));
    assert!(patched_kl.contains("axis 0x00   X\n"));
    assert!(patched_kl.contains("axis 0x01   Y\n"));
    assert!(patched_kl.contains("axis 0x03   Z\n"));
    assert!(patched_kl.contains("axis 0x04   RZ\n"));
    assert!(patched_kl.contains("axis 0x02   LTRIGGER\n"));
    assert_eq!(patched_kl.matches("key 0x71    MUTE\n").count(), 1);
    assert_eq!(
        patch_dualsense_keylayout_text(&patched_kl).unwrap(),
        patched_kl
    );
    let with_stock_mute = format!("{raw_kl}key 0x71    MUTE\n");
    let patched_stock = patch_dualsense_keylayout_text(&with_stock_mute).unwrap();
    assert_eq!(patched_stock.matches("key 0x71    MUTE\n").count(), 1);
    assert!(!patched_stock.contains("# Mic mute key"));
    let with_decimal_mute = format!("{raw_kl}key 113   VOLUME_MUTE\n");
    let patched_decimal = patch_dualsense_keylayout_text(&with_decimal_mute).unwrap();
    assert_eq!(patched_decimal.matches("key 0x71    MUTE\n").count(), 1);
    assert!(!patched_decimal.contains("VOLUME_MUTE"));
    assert!(patch_dualsense_keylayout_text("axis 0x00 X\n").is_err());
    assert!(QHEN_SYSCONFIG_XML.contains("<hidden-api-whitelisted-app package=\"com.qhen\" />"));
    assert!(DUALSENSE_INTERNAL_IDC.starts_with(DUALSENSE_IDC));
    assert!(
        DUALSENSE_INTERNAL_IDC
            .lines()
            .any(|line| line == "device.internal = 1")
    );
    assert!(!DUALSENSE_IDC.contains("device.internal"));
}

#[test]
fn compile_gsi_ext4_installs_and_removes_optional_widevine_service() {
    const MANIFEST: &str = "/system/etc/qhen_vendor_vintf_manifest.xml";
    const SERVICE: &str = "/system/etc/qhen_widevine_service";
    const NO_L1: &str = "/system/etc/qhen_widevine_no_l1.so";
    const RC: &str = "/system/etc/init/qhen_widevine.rc";

    let tmp = TempDir::new().expect("tempdir");
    let gsi_path = tmp.path().join("gsi.img");
    build_synthetic_gsi_ext4(&gsi_path, "15", false);
    let fw_dir = tmp.path().join("fw_bengal");
    build_bengal_firmware_dir(&fw_dir, true);
    pack_firmware_dir_images(&fw_dir);

    let mut service = b"\x7fELF\x02\x01".to_vec();
    service.resize(18, 0);
    service.extend_from_slice(b"\xb7\x00libbinder_ndk.so\0IDrmFactory\0");

    let compile = |widevine: Option<&[u8]>| {
        compile_gsi_ext4(&gsi_path, &BENGAL, &fw_dir, None, false, widevine)
    };

    let err = compile(Some(b"\x7fELF not arm64")).unwrap_err();
    assert!(err.to_string().contains("AArch64"), "{err:#}");
    let err = compile(Some(&service[..20])).unwrap_err();
    assert!(err.to_string().contains("AIDL"), "{err:#}");
    let err = compile(Some(&service)).unwrap_err();
    assert!(err.to_string().contains("TrustedUISampleTest"), "{err:#}");

    let vendor_dir = fw_dir.join("vendor");
    fs::create_dir_all(vendor_dir.join("lib64")).unwrap();
    fs::write(vendor_dir.join("bin/TrustedUISampleTest"), b"tool").unwrap();
    fs::write(vendor_dir.join("lib64/liboemcrypto.so"), b"oemcrypto").unwrap();
    pack_firmware_dir_images(&fw_dir);

    // Compile twice to cover re-patching an image that already has the service.
    for _ in 0..2 {
        compile(Some(&service)).expect("compile with widevine");
        let ext4_fs = Ext4Fs::open_read_only(&gsi_path).unwrap();
        assert_eq!(ext4_fs.read_file(SERVICE).unwrap(), service);
        assert_eq!(ext4_fs.stat(SERVICE).unwrap().mode & 0o777, 0o755);
        assert_eq!(
            read_xattr_value(&ext4_fs, SERVICE, "security.selinux"),
            b"u:object_r:vendor_hal_drm_widevine_exec:s0\0"
        );
        assert!(ext4_fs.read_file(NO_L1).unwrap().is_empty());
        let rc_text = String::from_utf8(ext4_fs.read_file(RC).unwrap()).unwrap();
        for target in ["bin/TrustedUISampleTest", "lib64/liboemcrypto.so"] {
            assert!(rc_text.contains(&format!("/vendor/{target} bind")));
        }
        let manifest = String::from_utf8(ext4_fs.read_file(MANIFEST).unwrap()).unwrap();
        assert_eq!(manifest.matches("IDrmFactory/widevine").count(), 1);
        let sepolicy = ext4_fs
            .read_file("/system/etc/selinux/plat_sepolicy.cil")
            .unwrap();
        assert!(
            String::from_utf8(sepolicy)
                .unwrap()
                .contains("(allow init vendor_file (file (mounton)))")
        );
    }

    compile(None).expect("compile without widevine");
    let ext4_fs = Ext4Fs::open_read_only(&gsi_path).unwrap();
    for path in [SERVICE, NO_L1, RC] {
        assert!(!ext4_fs.exists(path), "{path} should be removed");
    }
    let manifest = String::from_utf8(ext4_fs.read_file(MANIFEST).unwrap()).unwrap();
    assert!(!manifest.contains("widevine"));
}

#[test]
fn compile_gsi_ext4_applies_apk_dex_sysconfig_and_dualsense_patches_idempotently() {
    let tmp = TempDir::new().expect("tempdir");
    let gsi_path = tmp.path().join("gsi.img");
    build_synthetic_gsi_ext4(&gsi_path, "15", false);

    let sp_apk = b"stock-settings-provider".to_vec();
    let (l3_dex, _) = make_synthetic_launcher3_dex(true);
    let l3_apk = make_single_entry_zip("classes.dex", &l3_dex, CompressionMethod::Stored);
    let raw_kl = "\
requires_kernel_config CONFIG_HID_PLAYSTATION
axis 0x00 X flat 10
axis 0x01 Y flat 10
axis 0x03 Z flat 10
axis 0x04 RZ flat 10
";
    let sp_path = "/system/priv-app/SettingsProvider/SettingsProvider.apk";
    let l3_path = "/system/system_ext/priv-app/Launcher3QuickStep/Launcher3QuickStep.apk";
    let l3_oat_dir = "/system/system_ext/priv-app/Launcher3QuickStep/oat/arm64";
    let hiddenapi_path = "/system/etc/sysconfig/hiddenapi-package-whitelist.xml";
    let sysconfig_path = "/system/etc/sysconfig/qhen_sysconfig.xml";

    {
        let mut ext4_fs = Ext4Fs::open(&gsi_path).unwrap();
        write_ext4_file(&mut ext4_fs, sp_path, &sp_apk);
        write_ext4_file(&mut ext4_fs, l3_path, &l3_apk);
        for ext in ["art", "odex", "vdex"] {
            write_ext4_file(
                &mut ext4_fs,
                &format!("{l3_oat_dir}/Launcher3QuickStep.{ext}"),
                b"oat",
            );
        }
        write_ext4_file(&mut ext4_fs, hiddenapi_path, b"<config>\n</config>\n");
        write_ext4_file(
            &mut ext4_fs,
            "/system/product/app/Calendar/Calendar.apk",
            b"cal",
        );
        write_ext4_file(
            &mut ext4_fs,
            "/system/priv-app/TeleService/TeleService.apk",
            b"tele",
        );
        write_ext4_file(
            &mut ext4_fs,
            "/system/priv-app/TelephonyProvider/TelephonyProvider.apk",
            b"teleprov",
        );
        write_ext4_file(
            &mut ext4_fs,
            "/system/priv-app/DocumentsUIGoogle/DocumentsUIGoogle.apk",
            b"files",
        );
        write_ext4_file(
            &mut ext4_fs,
            "/system/product/app/Chrome/Chrome.apk.gz",
            b"chrome",
        );
        write_ext4_file(
            &mut ext4_fs,
            "/system/product/app/Chrome-Stub/Chrome-Stub.apk",
            b"chromestub",
        );
        write_ext4_file(
            &mut ext4_fs,
            &format!("/system/usr/keylayout/{DUALSENSE_KEYLAYOUT_FILENAME}"),
            raw_kl.as_bytes(),
        );
        ext4_fs.flush().unwrap();
    }

    let fw_dir = tmp.path().join("fw_bengal");
    build_bengal_firmware_dir(&fw_dir, true);
    pack_firmware_dir_images(&fw_dir);

    compile_gsi_ext4(&gsi_path, &BENGAL, &fw_dir, None, false, None).expect("first compile");
    let first_fs = Ext4Fs::open_read_only(&gsi_path).unwrap();
    let l3_after_first = first_fs.read_file(l3_path).unwrap();
    assert_eq!(first_fs.read_file(sp_path).unwrap(), sp_apk);
    assert_ne!(l3_after_first, l3_apk);
    assert!(!first_fs.exists("/system/etc/init/cameraserver.rc"));
    assert!(!first_fs.exists("/system/product/app/Calendar"));
    assert!(!first_fs.exists("/system/priv-app/TeleService"));
    assert!(!first_fs.exists("/system/priv-app/TelephonyProvider"));
    assert!(first_fs.exists("/system/priv-app/DocumentsUIGoogle"));
    assert!(first_fs.exists("/system/product/app/Chrome"));
    assert!(first_fs.exists("/system/product/app/Chrome-Stub"));
    let full_prune = gsi_prune_paths(true);
    let slim_prune = gsi_prune_paths(false);
    for preserved in [
        "/system/priv-app/DocumentsUIGoogle",
        "/system/product/app/Chrome",
        "/system/product/app/Chrome-Stub",
    ] {
        assert!(!slim_prune.contains(&preserved));
        assert!(!full_prune.contains(&preserved));
    }
    let sys_prop = String::from_utf8(first_fs.read_file("/system/build.prop").unwrap()).unwrap();
    let product_prop = String::from_utf8(
        first_fs
            .read_file("/system/product/etc/build.prop")
            .unwrap(),
    )
    .unwrap();
    assert!(
        sys_prop
            .lines()
            .any(|line| line == "ro.product.model=PlayStation Portal")
    );
    assert!(
        product_prop
            .lines()
            .any(|line| line == "ro.product.model=PlayStation Portal")
    );
    let expected_display = format!(
        "ro.build.display.id=8.0.0 Q-HEN {}",
        qhen_ota_build::gsi::config::QHEN_VERSION
    );
    assert!(
        sys_prop.lines().any(|line| line == expected_display),
        "missing {expected_display} in /system/build.prop"
    );
    assert!(
        product_prop.lines().any(|line| line == expected_display),
        "missing {expected_display} in /system/product/etc/build.prop"
    );
    for ext in ["art", "odex", "vdex"] {
        assert!(!first_fs.exists(&format!("{l3_oat_dir}/Launcher3QuickStep.{ext}")));
    }
    for product_id in ["0ce6", "0df2", "0e45"] {
        let kl_path = format!("/system/usr/keylayout/Vendor_054c_Product_{product_id}.kl");
        let idc_path = format!("/system/usr/idc/Vendor_054c_Product_{product_id}.idc");
        let kl_text = String::from_utf8(first_fs.read_file(&kl_path).unwrap()).unwrap();
        assert!(!kl_text.contains("requires_kernel_config"));
        let expected_idc = if product_id == "0df2" {
            DUALSENSE_IDC
        } else {
            DUALSENSE_INTERNAL_IDC
        };
        assert_eq!(
            first_fs.read_file(&idc_path).unwrap(),
            expected_idc.as_bytes()
        );
        assert_eq!(
            read_xattr_value(&first_fs, &kl_path, "security.selinux"),
            SYSTEM_FILE_CTX
        );
        assert_eq!(
            read_xattr_value(&first_fs, &idc_path, "security.selinux"),
            SYSTEM_FILE_CTX
        );
    }
    assert_eq!(
        first_fs.read_file(hiddenapi_path).unwrap(),
        b"<config>\n</config>\n"
    );
    let sysconfig_text = String::from_utf8(first_fs.read_file(sysconfig_path).unwrap()).unwrap();
    assert!(sysconfig_text.contains("<hidden-api-whitelisted-app package=\"com.qhen\" />"));
    drop(first_fs);

    compile_gsi_ext4(&gsi_path, &BENGAL, &fw_dir, None, false, None).expect("second compile");
    let second_fs = Ext4Fs::open_read_only(&gsi_path).unwrap();
    assert_eq!(second_fs.read_file(sp_path).unwrap(), sp_apk);
    assert_eq!(second_fs.read_file(l3_path).unwrap(), l3_after_first);
}

#[test]
fn wcnss_ini_patch_is_idempotent() {
    let patched_ini =
        patch_wcnss_qcom_cfg_ini_text(SAMPLE_WCNSS_QCOM_CFG_INI).expect("patch wcnss ini");
    assert_eq!(
        patched_ini,
        "gEnablefwlog=0\n# gIPAConfig=0x7d (commented example)\ngIPAConfig=0\ngIPADescSize=800\n"
    );
    assert_eq!(
        patch_wcnss_qcom_cfg_ini_text(&patched_ini).unwrap(),
        patched_ini
    );
    let crlf_ini = "gEnablefwlog=1\r\ngIPAConfig=0x7d\r\ngIPADescSize=800\r\n";
    assert_eq!(
        patch_wcnss_qcom_cfg_ini_text(crlf_ini).unwrap(),
        "gEnablefwlog=0\r\ngIPAConfig=0\r\ngIPADescSize=800\r\n"
    );
    assert!(patch_wcnss_qcom_cfg_ini_text("# gIPAConfig=0x7d\ngEnablefwlog=1\n").is_err());
    assert!(patch_wcnss_qcom_cfg_ini_text("gIPAConfig=0x7d\n# gEnablefwlog=1\n").is_err());
    assert!(
        patch_wcnss_qcom_cfg_ini_text("gEnablefwlog=1\ngIPAConfig=0x7d\ngIPAConfig=0\n").is_err()
    );
    assert!(
        patch_wcnss_qcom_cfg_ini_text("gEnablefwlog=1\ngEnablefwlog=0\ngIPAConfig=0x7d\n").is_err()
    );
}

#[test]
fn verified_cache_and_bengal_bluetooth_resolution() {
    let tmp = TempDir::new().expect("tempdir");
    let cached_path = tmp.path().join("cached.bin");
    let cached_bytes = b"verified-blob";
    fs::write(&cached_path, cached_bytes).unwrap();
    let expected_sha = sha256_hex(cached_bytes);
    let got = fetch_verified_cached_file(
        "test blob",
        "http://127.0.0.1:0/unused",
        &cached_path,
        &expected_sha,
    )
    .expect("reuse matching cached file offline");
    assert_eq!(got, cached_bytes);

    assert_eq!(resolve_bluetooth_firmware(&BENGAL, None).unwrap(), None);
    assert!(resolve_bluetooth_firmware(&BENGAL, Some(tmp.path())).is_err());
}

#[test]
fn qhen_rc_tightens_sysfs_modes_and_hub_sh_phases() {
    let rc_text = render_qhen_rc(&BENGAL, &[], true);
    let hub_sysfs = "/sys/devices/platform/soc/soc:qcom,usb-hub-data";
    let on_boot = rc_text
        .split_once("\non boot\n")
        .expect("on boot section")
        .1
        .split_once("\n\n")
        .expect("end of on boot section")
        .0;
    assert!(on_boot.contains(&format!("    chmod 0755 {hub_sysfs}\n")));
    assert!(on_boot.contains(&format!("    chmod 0644 {hub_sysfs}/hubPowerCtrl\n")));
    for attr in [
        "hubAllPowerCtrl",
        "cdbCtrl",
        "cdbIntCtrl",
        "detectShow",
        "devCtrl",
        "extCtrl",
        "hubResetCtrl",
        "skyConnCtrl",
        "skyCtrl",
        "skyIntCtrl",
        "skyResetCtrl",
        "vbusCtrl",
        "wakesleepCtrl",
    ] {
        assert!(
            on_boot.contains(&format!("    chmod 0664 {hub_sysfs}/{attr}\n")),
            "missing chmod for {attr}"
        );
    }
    assert!(
        on_boot.contains("    chmod 0444 /sys/class/backlight/panel0-backlight/max_brightness\n")
    );
    assert!(on_boot.contains("    setprop sys.qhen.usb_device_mode 0\n"));
    assert!(rc_text.contains(
        "\non property:sys.qhen.usb_device_mode=0\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh /system/etc/qhen.sh usb-host\n\
         \non property:sys.qhen.usb_device_mode=1\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh /system/etc/qhen.sh usb-device\n"
    ));
    assert!(rc_text.contains(
        "\non property:sys.qhen.perf_mode=1 && property:sys.qhen.hub_state=*\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh /system/etc/qhen.sh perf-sync\n\
         \non property:sys.qhen.perf_mode=0\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh /system/etc/qhen.sh perf-sync\n"
    ));
    assert!(!render_qhen_rc(&BENGAL, &[], false).contains("perf-sync"));
    assert!(QHEN_PROPERTY_CONTEXTS.contains("sys.qhen.perf_mode"));
    assert!(!rc_text.contains("weakCtrl"));
    assert!(!rc_text.contains(&format!("{hub_sysfs}/wakeup")));
    assert!(!on_boot.contains("charge_control_limit"));
    assert!(rc_text.contains(
        "\non property:sys.boot_completed=1\n    \
         chmod 0664 /sys/class/power_supply/battery/charge_control_limit\n"
    ));
    assert!(!rc_text.contains("wlan_logs"));
    assert!(!QHEN_SH.contains("restrict_hub_modes"));
    assert!(QHEN_SH.contains("flock -x 9"));
    // perf-mode frequencies and the stock governor are read at runtime, not hardcoded.
    assert!(!QHEN_SH.contains("GPU_MAX_FREQ="));
    assert!(!QHEN_SH.contains("GPU_MIN_FREQ="));
    assert!(!QHEN_SH.contains("STOCK_CPU_GOV"));
    assert!(!QHEN_SH.contains("1114800000"));
    assert!(!QHEN_SH.contains("320000000"));

    // boot_sysfs and tune_sysfs both silence FocalTech logging.
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let (lib_body, _) = QHEN_SH
        .split_once("\ncase \"$1\" in\n")
        .expect("qhen.sh dispatch block");
    let fts_dir = root.join("fts_ts/0-0038");
    fs::create_dir_all(&fts_dir).unwrap();
    let fts_level = fts_dir.join("fts_log_level");
    fs::write(&fts_level, "1\n").unwrap();
    let phase_harness = format!(
        "{lib_body}\n\
         FTS_DRIVER_PREFIX='{}'\n\
         \"$1\"\n",
        root.join("fts_ts").display(),
    );
    let phase_path = root.join("phase.sh");
    fs::write(&phase_path, phase_harness).unwrap();
    let boot_out = Command::new("sh")
        .args([phase_path.to_str().unwrap(), "boot_sysfs"])
        .output()
        .unwrap();
    assert!(boot_out.status.success());
    assert_eq!(fs::read_to_string(&fts_level).unwrap(), "0\n");

    fs::write(&fts_level, "1\n").unwrap();
    let tune_out = Command::new("sh")
        .args([phase_path.to_str().unwrap(), "tune_sysfs"])
        .output()
        .unwrap();
    assert!(tune_out.status.success());
    assert_eq!(fs::read_to_string(&fts_level).unwrap(), "0\n");
}

#[test]
fn qhen_sh_perf_mode_reads_gpu_ceiling_and_restores_governors() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let cpu0_gov = root.join("cpu0/cpufreq/scaling_governor");
    let cpu1_gov = root.join("cpu1/cpufreq/scaling_governor");
    fs::create_dir_all(cpu0_gov.parent().unwrap()).unwrap();
    fs::create_dir_all(cpu1_gov.parent().unwrap()).unwrap();
    fs::write(&cpu0_gov, "walt\n").unwrap();
    fs::write(&cpu1_gov, "performance\n").unwrap();

    let gpu = root.join("gpu");
    fs::create_dir_all(&gpu).unwrap();
    fs::write(gpu.join("max_freq"), "1114800000\n").unwrap();
    fs::write(gpu.join("min_freq"), "587000000\n").unwrap();
    fs::write(
        gpu.join("available_frequencies"),
        "1114800000 587000000 320000000 430000000\n",
    )
    .unwrap();
    let state = root.join("qhen_perf_state");

    let (lib_body, dispatch) = QHEN_SH
        .split_once("\ncase \"$1\" in\n")
        .expect("qhen.sh dispatch block");
    let harness = format!(
        "{lib_body}\n\
         CPU_GOV_GLOB='{root}/cpu*/cpufreq/scaling_governor'\n\
         GPU_DEVFREQ='{gpu}'\n\
         PERF_STATE_FILE='{state}'\n\
         getprop() {{ cat '{root}/'\"$1\"; }}\n\
         case \"$1\" in\n{dispatch}",
        root = root.display(),
        gpu = gpu.display(),
        state = state.display(),
    );
    let phase_path = root.join("perf.sh");
    fs::write(&phase_path, harness).unwrap();
    let set_props = |perf_mode: &str, hub_state: &str| {
        fs::write(root.join("sys.qhen.perf_mode"), perf_mode).unwrap();
        fs::write(root.join("sys.qhen.hub_state"), hub_state).unwrap();
    };
    let spawn = || {
        Command::new("sh")
            .args([phase_path.to_str().unwrap(), "perf-sync"])
            .spawn()
            .unwrap()
    };
    let sync = |perf_mode: &str, hub_state: &str| {
        set_props(perf_mode, hub_state);
        assert!(spawn().wait().unwrap().success());
    };
    let assert_perf = |cpu0: &str, gpu_min: &str, saved: bool| {
        assert_eq!(fs::read_to_string(&cpu0_gov).unwrap(), format!("{cpu0}\n"));
        assert_eq!(fs::read_to_string(&cpu1_gov).unwrap(), "performance\n");
        assert_eq!(
            fs::read_to_string(gpu.join("min_freq")).unwrap(),
            format!("{gpu_min}\n")
        );
        // Only governors that were not already "performance" are recorded.
        assert_eq!(
            fs::read_to_string(&state).ok(),
            saved.then(|| format!("{} walt\n", cpu0_gov.display()))
        );
    };

    // Repeated events are idempotent, and screen-off keeps the saved governors.
    for hub_state in ["on", "on", "off", "sleep", "sleep", "on"] {
        sync("1", hub_state);
        if hub_state == "on" {
            assert_perf("performance", "1114800000", true);
        } else {
            // GPU floor comes from the lowest numeric entry in available_frequencies.
            assert_perf("walt", "320000000", true);
        }
    }

    // Turning the tile off while the screen is off sticks across wake.
    sync("1", "sleep");
    sync("0", "sleep");
    assert_perf("walt", "320000000", false);
    sync("0", "on");
    assert_perf("walt", "320000000", false);

    // Overlapping jobs settle on the last state.
    for (perf_mode, hub_state) in [("1", "on"), ("1", "off"), ("1", "on"), ("0", "on")] {
        let mut jobs = Vec::new();
        for (perf_mode, hub_state) in [
            ("1", "on"),
            ("1", "off"),
            ("0", "off"),
            (perf_mode, hub_state),
        ] {
            set_props(perf_mode, hub_state);
            jobs.push(spawn());
        }
        for mut job in jobs {
            assert!(job.wait().unwrap().success());
        }
        if (perf_mode, hub_state) == ("1", "on") {
            assert_perf("performance", "1114800000", true);
        } else {
            assert_perf("walt", "320000000", perf_mode == "1");
        }
    }
}

#[test]
fn bengal_profile_and_rc_contract() {
    let mut bengal_mounts = vec![staged_mount(
        PATCHED_VENDOR_VINTF_MANIFEST_PATH,
        TARGET_BENGAL_VENDOR_VINTF_MANIFEST_PATH,
        MountPhase::EarlyInit,
    )];
    for spec in BENGAL.vendor_overrides {
        bengal_mounts.push(staged_mount(spec.staged_path, spec.target_path, spec.phase));
    }
    let rc_text = render_qhen_rc(&BENGAL, &bengal_mounts, true);
    assert!(rc_text.contains(&format!(
        "\n    mount none {PATCHED_VENDOR_VINTF_MANIFEST_PATH} \
         {TARGET_BENGAL_VENDOR_VINTF_MANIFEST_PATH} bind\n"
    )));
    assert!(rc_text.contains(&format!(
        "\n    mount none {EMPTY_VINTF_MANIFEST_PATH} \
         /vendor/etc/vintf/manifest/android.hardware.sensors@2.1-multihal.xml bind\n"
    )));
    assert!(rc_text.contains(&format!(
        "\n    mount none {EMPTY_VINTF_MANIFEST_PATH} \
         /vendor/etc/vintf/manifest/qfp-daemon.xml bind\n"
    )));
    for (staged, target) in [
        (
            PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH,
            TARGET_BENGAL_AUDIO_POLICY_CONFIG_PATH,
        ),
        (
            PATCHED_BENGAL_RESOURCE_MANAGER_PATH,
            TARGET_BENGAL_RESOURCE_MANAGER_PATH,
        ),
        (
            PATCHED_BENGAL_USECASE_KV_MANAGER_PATH,
            TARGET_BENGAL_USECASE_KV_MANAGER_PATH,
        ),
        (PATCHED_PERF_CONFIG_PATH, TARGET_PERF_CONFIG_PATH),
        (
            PATCHED_WCNSS_QCOM_CFG_PATH,
            TARGET_BENGAL_WCNSS_QCOM_CFG_PATH,
        ),
        (PATCHED_DISPLAY_BOOT_SH_PATH, TARGET_DISPLAY_BOOT_SH_PATH),
    ] {
        assert!(rc_text.contains(&format!("\n    mount none {staged} {target} bind\n")));
    }
    assert!(rc_text.contains(&format!(
        "\non post-fs-data\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} wake-if-lit\n"
    )));
    assert!(rc_text.contains(&format!(
        "\non property:sys.user.0.ce_available=true\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} mount-extra\n"
    )));
    assert!(!rc_text.contains("vendor.display.enable_rounded_corner"));
    assert!(rc_text.contains(
        "\non property:init.svc.kernel-post-boot=stopped && property:sys.boot_completed=1\n    \
         start qhen_tune_sysfs\n    \
         start qhen_dexopt\n    \
         write /proc/sys/vm/watermark_scale_factor 100\n"
    ));
    assert!(!rc_text.contains("vendor.post_boot.parsed"));
    assert!(!rc_text.contains("\n    stop vendor.sie.hardware.sectrace-2-0\n"));
    assert!(rc_text.contains("\n    stop qfp-daemon\n"));
    assert!(rc_text.contains("\n    stop vendor.trustedui-1-0\n"));
    assert!(rc_text.contains("\n    stop vendor.qcc-trd\n"));
    assert!(rc_text.contains("\n    stop vendor.sensors\n"));
    assert!(rc_text.contains("\n    stop vendor.sensors.qti\n"));
    assert!(rc_text.contains("\n    stop vendor.sensors-hal-2-1-multihal\n"));
    assert!(!rc_text.contains("dalvik.vm.heap"));
}

#[test]
fn embedded_gsi_text_assets_and_crlf_normalization_stay_lf_only() {
    use qhen_ota_build::gsi::config::{
        DUALSENSE_IDC, PRIVAPP_PERMISSIONS_QHEN_XML, QHEN_EMPTY_VINTF_MANIFEST_XML,
        QHEN_FEATURES_XML, QHEN_PROPERTY_CONTEXTS, QHEN_SEPOLICY_CIL, QHEN_SERVICE_CONTEXTS,
        QHEN_SH, QHEN_SYSCONFIG_XML, QHEN_UNAVAILABLE_FEATURES_XML, SKIP_MOUNT_CFG, normalize_lf,
        render_qhen_sh, render_qhen_sh_from_template,
    };

    for (name, content) in [
        ("skip_mount.cfg", SKIP_MOUNT_CFG),
        ("qhen.sh", QHEN_SH),
        ("qhen_sepolicy.cil", QHEN_SEPOLICY_CIL),
        ("qhen_property_contexts", QHEN_PROPERTY_CONTEXTS),
        ("qhen_service_contexts", QHEN_SERVICE_CONTEXTS),
        ("dualsense.idc", DUALSENSE_IDC),
        ("privapp-permissions-qhen.xml", PRIVAPP_PERMISSIONS_QHEN_XML),
        (
            "qhen_empty_vintf_manifest.xml",
            QHEN_EMPTY_VINTF_MANIFEST_XML,
        ),
        ("qhen_sysconfig.xml", QHEN_SYSCONFIG_XML),
        ("qhen_features.xml", QHEN_FEATURES_XML),
        (
            "qhen_unavailable_features.xml",
            QHEN_UNAVAILABLE_FEATURES_XML,
        ),
        ("display_settings.xml", DISPLAY_SETTINGS_XML),
    ] {
        assert!(!content.contains('\r'), "{name} must not contain CR bytes");
    }

    assert_eq!(
        normalize_lf("/oem\r\n/product\r\n/system_ext\r\n"),
        "/oem\n/product\n/system_ext\n"
    );

    let expected = render_qhen_sh(&BENGAL);
    let crlf_template = QHEN_SH.replace('\n', "\r\n");
    let rendered = render_qhen_sh_from_template(&crlf_template, &BENGAL);
    assert!(!rendered.contains('\r'));
    assert_eq!(rendered, expected);
}

#[test]
fn bengal_audio_and_system_vintf_xml_patches_are_idempotent_and_preserve_latin1() {
    let ap_once =
        patch_audio_policy_configuration_gaming_xml(SAMPLE_BENGAL_AUDIO_POLICY_XML.as_bytes())
            .expect("patch audio policy");
    let ap_text = String::from_utf8(ap_once.clone()).unwrap();
    for dropped in [
        "FM Tuner",
        "Earpiece",
        "Telephony Tx",
        "Telephony Rx",
        "Built-In Back Mic",
        "voice_tx",
        "incall_music_uplink",
        "voice_rx",
        "compress_passthrough",
        "\"Line\"",
        "\"HDMI\"",
        "\"Proxy\"",
        "\"FM\"",
        "USB Headset Out",
        "USB Headset In",
        "name=\"a2dp\"",
        "BT A2DP In",
    ] {
        assert!(
            !ap_text.contains(dropped),
            "expected {dropped} to be stripped from bengal audio policy XML"
        );
    }
    assert!(ap_text.contains("<item>Speaker</item>"));
    assert!(ap_text.contains("<item>Built-In Mic</item>"));
    assert!(ap_text.contains("sources=\"Built-In Mic\""));

    let bengal_usb_xml = "<module name=\"usb\" halVersion=\"2.0\">\n\
                          \x20   <mixPorts>\n\
                          \x20       <mixPort name=\"usb_device output\" role=\"source\"/>\n\
                          \x20       <mixPort name=\"usb_device input\" role=\"sink\"/>\n\
                          \x20   </mixPorts>\n\
                          \x20   <devicePorts>\n\
                          \x20       <devicePort tagName=\"USB Device Out\" type=\"AUDIO_DEVICE_OUT_USB_DEVICE\" role=\"sink\"/>\n\
                          \x20       <devicePort tagName=\"USB Device In\" type=\"AUDIO_DEVICE_IN_USB_DEVICE\" role=\"source\"/>\n\
                          \x20   </devicePorts>\n\
                          \x20   <routes>\n\
                          \x20       <route type=\"mix\" sink=\"USB Device Out\" sources=\"usb_device output\"/>\n\
                          \x20       <route type=\"mix\" sink=\"usb_device input\" sources=\"USB Device In\"/>\n\
                          \x20   </routes>\n\
                          </module>\n";
    let usb_once = patch_usb_audio_policy_config_xml(bengal_usb_xml).expect("patch bengal usb xml");
    assert!(usb_once.contains(
        "<mixPort name=\"usb_device output\" role=\"source\" flags=\"AUDIO_OUTPUT_FLAG_FAST\"/>"
    ));
    assert!(usb_once.contains(
        "<devicePort tagName=\"USB Headset Out\" type=\"AUDIO_DEVICE_OUT_USB_HEADSET\" role=\"sink\"/>"
    ));
    assert!(usb_once.contains(
        "<devicePort tagName=\"USB Headset In\" type=\"AUDIO_DEVICE_IN_USB_HEADSET\" role=\"source\"/>"
    ));
    assert!(
        usb_once.contains(
            "<route type=\"mix\" sink=\"USB Headset Out\" sources=\"usb_device output\"/>"
        )
    );
    assert!(usb_once.contains(
        "<route type=\"mix\" sink=\"usb_device input\" sources=\"USB Device In,USB Headset In\"/>"
    ));
    assert_eq!(
        patch_usb_audio_policy_config_xml(&usb_once).unwrap(),
        usb_once
    );
    assert!(!ap_text.contains("BT SCO"));
    assert!(ap_text.contains(
        "<mixPort name=\"primary input\" role=\"sink\" maxOpenCount=\"1\" maxActiveCount=\"1\"/>"
    ));
    assert!(ap_text.contains(
        "<mixPort name=\"record_24\" role=\"sink\" maxOpenCount=\"1\" maxActiveCount=\"1\"/>"
    ));
    assert!(ap_text.contains("<mixPort name=\"primary output\" role=\"source\"/>"));
    assert_eq!(
        ap_text
            .matches("<module name=\"bluetooth\" halVersion=\"2.0\">")
            .count(),
        1
    );
    assert_eq!(ap_text.matches("tagName=\"BT A2DP Out\"").count(), 1);
    assert_eq!(ap_text.matches("sink=\"BT A2DP Out\"").count(), 1);
    assert_eq!(
        patch_audio_policy_configuration_gaming_xml(&ap_once).unwrap(),
        ap_once
    );

    let rm_raw = sample_bengal_resourcemanager_bytes();
    let rm_once = patch_resourcemanager_bengal_qrd_xml(&rm_raw).expect("patch resourcemanager");
    assert!(rm_once.contains(&0xA9), "ISO-8859-1 byte must be preserved");
    let rm_lossy = String::from_utf8_lossy(&rm_once);
    assert!(!rm_lossy.contains("speaker-mic"));
    assert!(rm_lossy.contains("<snd_device_name>nested-keep</snd_device_name>"));
    assert!(!rm_lossy.contains("PAL_DEVICE_OUT_SPEAKER"));
    assert_eq!(
        rm_lossy.matches("<id>PAL_DEVICE_OUT_HANDSET</id>").count(),
        2
    );
    assert_eq!(rm_lossy.matches("value=\"0xAD000002\"").count(), 2);
    assert!(!rm_lossy.contains("0xAD00000D"));
    assert_eq!(
        rm_lossy
            .matches("<name>PAL_STREAM_LOW_LATENCY</name>")
            .count(),
        3
    );
    assert_eq!(
        patch_resourcemanager_bengal_qrd_xml(&rm_once).unwrap(),
        rm_once
    );

    let kv_raw = sample_bengal_usecase_kv_bytes();
    let kv_once = patch_usecase_kv_manager_xml(&kv_raw).expect("patch usecaseKvManager");
    let kv_text = String::from_utf8(kv_once.clone()).unwrap();
    assert_eq!(kv_text.matches("value=\"0xB1000001\"").count(), 2);
    assert_eq!(kv_text.matches("value=\"0x1\"").count(), 2);
    assert!(kv_text.contains("Direction=\"TX\" Instance=\"1\""));
    // Only the CustomConfig entry retains 0xAD00000D and 0xA3000001.
    assert_eq!(kv_text.matches("value=\"0xAD00000D\"").count(), 1);
    assert_eq!(kv_text.matches("value=\"0xA3000001\"").count(), 1);
    assert!(!kv_text.contains("0xAD000017"));
    assert_eq!(kv_text.matches("value=\"0xAD000002\"").count(), 7);
    assert!(kv_text.contains("value=\"0xA3000008\""));
    assert_eq!(patch_usecase_kv_manager_xml(&kv_once).unwrap(), kv_once);

    assert!(
        BLUETOOTH_HIDL_VINTF_HALS_XML.contains("<manifest version=\"9.0\" type=\"framework\">")
    );
    assert!(BLUETOOTH_HIDL_VINTF_HALS_XML.contains("<name>android.hardware.bluetooth</name>"));
    assert!(
        BLUETOOTH_HIDL_VINTF_HALS_XML.contains("<name>android.hardware.bluetooth.audio</name>")
    );
    assert!(
        BLUETOOTH_HIDL_VINTF_HALS_XML.contains("<name>vendor.qti.hardware.bluetooth_audio</name>")
    );
    assert!(!BLUETOOTH_HIDL_VINTF_HALS_XML.contains("btconfigstore"));
    assert!(!BLUETOOTH_HIDL_VINTF_HALS_XML.contains("bluetooth_sar"));
    assert_eq!(
        BLUETOOTH_HIDL_VINTF_HALS_XML.matches("</manifest>").count(),
        1
    );
}

#[test]
fn bengal_perf_xml_patches_are_idempotent_and_strict() {
    let sysnodes_raw = "<ResourceConfigs>\n\
                        \x20   <PerfResources>\n\
                        \x20       <SysNode Idx=\"0x5\" Node=\"/sys/kernel/msm_performance/parameters/inst\" />\n\
                        \x20       <SysNode Idx=\"0x6\" Node=\"no\" />\n\
                        \x20   </PerfResources>\n\
                        </ResourceConfigs>\n";
    let sysnodes_once = patch_bengal_targetsysnodesconfigs_xml(sysnodes_raw).unwrap();
    assert!(sysnodes_once.contains("<SysNode Idx=\"0x6\" Supported=\"no\" />"));
    assert!(!sysnodes_once.contains("Node=\"no\""));
    assert_eq!(
        patch_bengal_targetsysnodesconfigs_xml(&sysnodes_once).unwrap(),
        sysnodes_once
    );
    assert!(
        patch_bengal_targetsysnodesconfigs_xml(
            "<ResourceConfigs><PerfResources/></ResourceConfigs>"
        )
        .is_err()
    );

    let boosts_raw = "<BoostConfigs>\n\
                      \x20   <PerfBoost>\n\
                      \x20       <Config Id=\"0x00001083\" Enable=\"true\" Timeout=\"400\" Target=\"bengal\"\n\
                      \x20               Resources=\"0x40804000, 2016, 0x40804100, 1804, 0x40800000, 2208, 0x40800100, 1708\" />\n\
                      \x20       <Config Id=\"0x00001083\" Enable=\"true\" Timeout=\"400\" Target=\"scuba\"\n\
                      \x20               Resources=\"0x40804000, 2016, 0x40800000, 2208\" />\n\
                      \x20   </PerfBoost>\n\
                      </BoostConfigs>\n";
    let boosts_once = patch_bengal_perfboostsconfig_xml(boosts_raw).unwrap();
    assert!(boosts_once.contains(
        "Resources=\"0x40804000, 0xFFF, 0x40804100, 0xFFF, 0x40800000, 2208, 0x40800100, 1708\""
    ));
    assert!(boosts_once.contains("Target=\"scuba\"\n                Resources=\"0x40804000, 2016"));
    assert_eq!(
        patch_bengal_perfboostsconfig_xml(&boosts_once).unwrap(),
        boosts_once
    );
    assert!(
        patch_bengal_perfboostsconfig_xml("<BoostConfigs><PerfBoost/></BoostConfigs>").is_err()
    );
}

#[test]
fn qhen_sh_grant_charge_limit_access_validates_uid_and_chown() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let node = root.join("capacity_alert_max");
    let pkgs = root.join("packages.list");
    let log = root.join("chown.log");
    let (lib_body, _) = QHEN_SH.split_once("\ncase \"$1\" in\n").unwrap();

    let run_case = |pkg_contents: &str, chown_rc: i32| -> (String, u32) {
        fs::write(&node, "80\n").unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&pkgs, pkg_contents).unwrap();
        fs::write(&log, "").unwrap();
        let harness = format!(
            "{lib_body}\n\
             BATTERY_CAPACITY_ALERT_MAX='{}'\n\
             PACKAGES_LIST_PATH='{}'\n\
             chown() {{ printf '%s\\n' \"$*\" >> '{}'; return {chown_rc}; }}\n\
             grant_charge_limit_access\n",
            node.display(),
            pkgs.display(),
            log.display(),
        );
        let script = root.join("run.sh");
        fs::write(&script, harness).unwrap();
        let out = Command::new("sh").arg(&script).output().unwrap();
        assert!(
            out.status.success(),
            "script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let recorded = fs::read_to_string(&log).unwrap();
        let mode = fs::metadata(&node).unwrap().permissions().mode() & 0o777;
        (recorded, mode)
    };

    // Valid app UID matches exact package name (ignoring com.qhen.other) and widens mode to 0664.
    let (calls, mode) = run_case(
        "com.qhen.other 10200 0 /data/user/0/com.qhen.other default none 0 1\n\
         com.qhen 10142 0 /data/user/0/com.qhen platform:privapp none 0 1\n",
        0,
    );
    assert_eq!(calls, format!("system:10142 {}\n", node.display()));
    assert_eq!(mode, 0o664);

    // Missing, non-numeric, or sub-AID_APP_START UIDs are rejected without touching mode.
    for invalid in [
        "com.qhen.other 10200 0 /data/user/0/com.qhen.other default none 0 1\n",
        "com.qhen 0 0 /data/user/0/com.qhen platform none 0 1\n",
        "com.qhen 1000 0 /data/user/0/com.qhen platform none 0 1\n",
        "com.qhen abc 0 /data/user/0/com.qhen platform none 0 1\n",
    ] {
        let (calls, mode) = run_case(invalid, 0);
        assert!(
            calls.is_empty(),
            "unexpected chown for {invalid:?}: {calls}"
        );
        assert_eq!(mode, 0o644);
    }

    // A failed chown leaves the node at 0644 instead of widening group permissions.
    let (calls, mode) = run_case(
        "com.qhen 10142 0 /data/user/0/com.qhen platform none 0 1\n",
        1,
    );
    assert_eq!(calls, format!("system:10142 {}\n", node.display()));
    assert_eq!(mode, 0o644);
}

#[test]
fn qhen_sh_bengal_knobs_and_wake_if_lit() {
    let bengal_sh = render_qhen_sh(&BENGAL);
    assert_eq!(bengal_sh, QHEN_SH);

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let script_path = root.join("bengal.sh");
    fs::write(&script_path, &bengal_sh).unwrap();
    let check = Command::new("sh")
        .args(["-n", script_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "bengal.sh syntax error: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    let usb_devs = root.join("usb_devs");
    let usb_drv = root.join("usb_drv");
    let hub_dir = root.join("hub");
    let bl_dir = root.join("bl");
    let qhen_dir = root.join("qhen");
    fs::create_dir_all(usb_devs.join("1-1")).unwrap();
    fs::create_dir_all(&usb_drv).unwrap();
    fs::create_dir_all(&hub_dir).unwrap();
    fs::create_dir_all(&bl_dir).unwrap();
    fs::create_dir_all(&qhen_dir).unwrap();
    fs::write(usb_devs.join("1-1/idVendor"), "0bda\n").unwrap();
    fs::write(usb_devs.join("1-1/idProduct"), "5411\n").unwrap();
    fs::write(usb_drv.join("1-1"), "").unwrap();

    let run_fn = |tag: &str, usb_device_prop: &str, body: &str| -> String {
        let (lib_body, _) = bengal_sh.split_once("\ncase \"$1\" in\n").unwrap();
        let harness = format!(
            "{lib_body}\n\
             USB_DEVICES_DIR='{}'\n\
             USB_DRIVER_DIR='{}'\n\
             HUB_DIR='{}'\n\
             HUB_POWER_CTRL=\"$HUB_DIR/hubPowerCtrl\"\n\
             HUB_ALL_POWER_CTRL=\"$HUB_DIR/hubAllPowerCtrl\"\n\
             BACKLIGHT_DIR='{}'\n\
             QHEN_SYSFS_DIR='{}'\n\
             getprop() {{ case \"$1\" in sys.qhen.usb_device_mode) printf '%s' '{usb_device_prop}' ;; esac; }}\n\
             {body}\n",
            usb_devs.display(),
            usb_drv.display(),
            hub_dir.display(),
            bl_dir.display(),
            qhen_dir.display(),
        );
        let path = root.join(format!("h_{tag}.sh"));
        fs::write(&path, harness).unwrap();
        let out = Command::new("sh").arg(&path).output().unwrap();
        assert!(
            out.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // Port 1-1 is always the dedicated internal hub on bengal.
    let bengal_hubs = run_fn(
        "hub_bengal",
        "0",
        "collect_internal_hubs; printf '%s' \"$bound_hubs\"; rebind_root_hub",
    );
    assert_eq!(bengal_hubs.trim(), "1-1");
    assert_eq!(fs::read_to_string(usb_drv.join("bind")).unwrap(), "1-1");

    // wake_if_lit wakes hub when lit and writes screen_on=0 when dark.
    let hub_pwr = hub_dir.join("hubPowerCtrl");
    let all_pwr = hub_dir.join("hubAllPowerCtrl");
    let screen_on = qhen_dir.join("screen_on");
    fs::write(&hub_pwr, "0\n").unwrap();
    fs::write(&all_pwr, "0\n").unwrap();
    fs::write(bl_dir.join("bl_power"), "0\n").unwrap();
    fs::write(bl_dir.join("brightness"), "100\n").unwrap();
    run_fn("wake_lit", "0", "wake_if_lit");
    assert_eq!(fs::read_to_string(&all_pwr).unwrap(), "1\n");
    assert!(!screen_on.exists());

    // Switching to USB-C mode (1) powers down hubAllPowerCtrl and unbinds 1-1 even without USB-C
    // attached, and wake_if_lit keeps the hub powered down while sys.qhen.usb_device_mode=1.
    let _ = fs::remove_file(usb_drv.join("unbind"));
    run_fn("usb_dev_on", "1", "set_usb_device_mode 1");
    assert_eq!(fs::read_to_string(&hub_pwr).unwrap(), "1\n");
    assert_eq!(fs::read_to_string(&all_pwr).unwrap(), "0\n");
    assert_eq!(fs::read_to_string(usb_drv.join("unbind")).unwrap(), "1-1");
    run_fn("wake_lit_usb_dev", "1", "wake_if_lit");
    assert_eq!(fs::read_to_string(&all_pwr).unwrap(), "0\n");

    // Switching back to DualSense mode (0) restores hubPowerCtrl=0, hubAllPowerCtrl=1, and binds 1-1.
    let _ = fs::remove_file(usb_drv.join("bind"));
    run_fn("usb_dev_off", "0", "set_usb_device_mode 0");
    assert_eq!(fs::read_to_string(&hub_pwr).unwrap(), "0\n");
    assert_eq!(fs::read_to_string(&all_pwr).unwrap(), "1\n");
    assert_eq!(fs::read_to_string(usb_drv.join("bind")).unwrap(), "1-1");

    fs::write(&all_pwr, "0\n").unwrap();
    fs::write(bl_dir.join("bl_power"), "4\n").unwrap();
    fs::write(bl_dir.join("brightness"), "0\n").unwrap();
    run_fn("wake_dark", "0", "wake_if_lit");
    assert_eq!(fs::read_to_string(&all_pwr).unwrap(), "0\n");
    assert_eq!(fs::read_to_string(&screen_on).unwrap(), "0\n");
}

#[test]
fn qhen_sh_mount_extra_waits_for_fuse_lower_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("media")).unwrap();
    fs::write(root.join("extra_dev"), "").unwrap();
    let log = root.join("log");
    let mounts = root.join("mounts");
    let root_str = root.display().to_string();
    let (lib_body, dispatch) = QHEN_SH.split_once("\ncase \"$1\" in\n").unwrap();
    // Point the real functions at the temp dir; a regular file stands in for the block device.
    let lib_body = lib_body
        .replace("[ -b \"$EXTRA_PART_DEV\" ]", "[ -e \"$EXTRA_PART_DEV\" ]")
        .replace("/data/media/0", &format!("{root_str}/media"))
        .replace("/proc/mounts", &format!("{root_str}/mounts"));

    // Runs the real mount-extra dispatch with vold binding the lower directory on poll bind_at.
    // Returns what was logged: one "poll" per wait and "mount" once the partition is mounted.
    let run = |mounted: &str, bind_at: u32| {
        fs::write(&log, "").unwrap();
        fs::write(&mounts, mounted).unwrap();
        let harness = format!(
            "{lib_body}\n\
             ROOT='{root_str}'\n\
             EXTRA_PART_DEV=\"$ROOT/extra_dev\"\n\
             FUSE_LOWER_RETRIES=5\n\
             polls=0\n\
             sleep() {{\n\
             echo poll >> \"$ROOT/log\"\n\
             polls=$((polls + 1))\n\
             [ \"$polls\" -ne {bind_at} ] || echo \"d $FUSE_LOWER_DIR f2fs rw\" >> \"$ROOT/mounts\"\n\
             }}\n\
             mount() {{ echo mount >> \"$ROOT/log\"; }}\n\
             chown() {{ :; }}\n\
             chcon() {{ :; }}\n\
             case \"$1\" in\n{dispatch}"
        );
        let path = root.join("mount_extra.sh");
        fs::write(&path, harness).unwrap();
        let out = Command::new("sh")
            .arg(&path)
            .arg("mount-extra")
            .output()
            .unwrap();
        assert!(out.status.success());
        fs::read_to_string(&log).unwrap().replace('\n', " ")
    };

    let lower = "d /mnt/pass_through/0/emulated f2fs rw\n";
    // Already bound: mount at once.
    assert_eq!(run(lower, 0), "mount ");
    // Bound late: mount only after that.
    assert_eq!(run("", 3), "poll poll poll mount ");
    // Never bound: give up waiting and mount anyway.
    assert_eq!(run("", 0), "poll poll poll poll poll mount ");
    // Mounted before: nothing to do.
    assert_eq!(run(&format!("d {root_str}/media/Extra ext4 rw\n"), 0), "");
}

#[test]
fn qhen_sh_sleep_retries_until_dark_or_wake_requested() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let (lib_body, dispatch) = QHEN_SH.split_once("\ncase \"$1\" in\n").unwrap();
    let all_pwr = root.join("hub/hubAllPowerCtrl");
    let unbind = root.join("usb_drv/unbind");
    let polls = root.join("polls");
    for dir in ["hub", "bl", "qhen", "usb_devs", "usb_drv"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("usb_drv/1-1"), "").unwrap();

    // Runs the real sleep dispatch with sleep() replaced by on_poll, which also records whether
    // the hub lock was free. Returns (exit ok, hubAllPowerCtrl, hubs unbound, polls).
    let run_sleep = |brightness: &str, setup: &str, on_poll: &str| {
        fs::write(&all_pwr, "1\n").unwrap();
        fs::write(root.join("bl/brightness"), brightness).unwrap();
        fs::write(root.join("state"), "sleep").unwrap();
        fs::write(root.join("dualsense"), "").unwrap();
        fs::write(&polls, "").unwrap();
        let _ = fs::remove_file(&unbind);
        let harness = format!(
            "{lib_body}\n\
             ROOT='{}'\n\
             HUB_LOCK_TIMEOUT_S=0.2\n\
             HUB_ALL_POWER_CTRL=\"$ROOT/hub/hubAllPowerCtrl\"\n\
             HUB_DETECT_SHOW=\"$ROOT/hub/detectShow\"\n\
             BACKLIGHT_DIR=\"$ROOT/bl\"\n\
             QHEN_SYSFS_DIR=\"$ROOT/qhen\"\n\
             USB_DEVICES_DIR=\"$ROOT/usb_devs\"\n\
             USB_DRIVER_DIR=\"$ROOT/usb_drv\"\n\
             DUALSENSE_DEV=\"$ROOT/dualsense\"\n\
             getprop() {{ [ \"$1\" != sys.qhen.hub_state ] || cat \"$ROOT/state\"; }}\n\
             light() {{ echo \"$1\" > \"$ROOT/bl/brightness\"; }}\n\
             request_wake() {{ echo on > \"$ROOT/state\"; }}\n\
             poll_count() {{ wc -l < \"$ROOT/polls\"; }}\n\
             sleep() {{\n\
             {on_poll}\n\
             if flock -n \"$HUB_ALL_POWER_CTRL\" true; then echo free; else echo held; fi \\\n\
             >> \"$ROOT/polls\"\n\
             }}\n\
             {setup}\n\
             case \"$1\" in\n{dispatch}",
            root.display(),
        );
        let path = root.join("sleep.sh");
        fs::write(&path, harness).unwrap();
        let out = Command::new("sh").arg(&path).arg("sleep").output().unwrap();
        let polled = fs::read_to_string(&polls).unwrap();
        assert!(!polled.contains("held"), "hub lock held while waiting");
        (
            out.status.success(),
            fs::read_to_string(&all_pwr).unwrap().trim().to_owned(),
            unbind.exists(),
            polled.lines().count(),
        )
    };
    let result =
        |ok: bool, hub: &str, unbound: bool, polls: usize| (ok, hub.to_owned(), unbound, polls);

    // A dark panel sleeps on the first attempt, even if hubAllPowerCtrl keeps reading 1 as it
    // does in USB device mode.
    assert_eq!(run_sleep("0", "", ":"), result(true, "0", true, 0));
    assert_eq!(
        run_sleep("0", "is_hub_power_on() { return 0; }", ":"),
        result(true, "0", true, 0)
    );

    // A panel that goes dark late still powers the hub down.
    assert_eq!(
        run_sleep("100", "", "[ \"$(poll_count)\" -lt 2 ] || light 0"),
        result(true, "0", true, 3)
    );

    // A hub lock timeout is retried once the other holder releases the lock.
    assert_eq!(
        run_sleep(
            "0",
            "exec 8< \"$HUB_ALL_POWER_CTRL\"; flock -x 8 8<&8",
            "exec 8<&-"
        ),
        result(true, "0", true, 1)
    );

    // A wake request ends the retries without touching the hub, even if the panel is dark.
    assert_eq!(
        run_sleep("100", "", "light 0; request_wake"),
        result(true, "1", false, 1)
    );

    // Retries are bounded while the panel stays lit.
    assert_eq!(run_sleep("100", "", ":"), result(false, "1", false, 40));

    // Losing the DualSense mid-teardown still power-cycles the hub. Sleep is retried only if the
    // panel, and not a wake request, interrupted it.
    let lose_dualsense = "collect_internal_hubs() {\n\
                          bound_hubs=1-1\n\
                          [ -e \"$DUALSENSE_DEV\" ] || return 0\n\
                          rm \"$DUALSENSE_DEV\"\n";
    assert_eq!(
        run_sleep("0", &format!("{lose_dualsense}light 100\n}}"), "light 0"),
        result(true, "0", true, 1)
    );
    assert_eq!(
        run_sleep("0", &format!("{lose_dualsense}request_wake\n}}"), ":"),
        result(true, "1", true, 0)
    );
}

#[test]
fn target_autodetection_aliases_and_firmware_source_slot_fallback() {
    assert_eq!(
        resolve_target_for_ota(&OtaMetadata::default(), Some("bengal_515")).unwrap(),
        Platform::Bengal
    );
    assert!(resolve_target_for_ota(&OtaMetadata::default(), None).is_err());

    // Empty firmware directory returns None from detect_platform_from_firmware.
    let empty_fw = TempDir::new().expect("empty fw tempdir");
    let empty_source = FirmwareSource::new(empty_fw.path());
    assert_eq!(detect_platform_from_firmware(&empty_source).unwrap(), None);

    // Unsupported or missing vendor device fails cleanly.
    let unknown_dev = BTreeMap::from([(
        "ro.product.vendor.device".to_owned(),
        "other_device".to_owned(),
    )]);
    assert!(detect_platform_from_vendor_props(&unknown_dev).is_err());
    let device_only = BTreeMap::from([(
        "ro.product.vendor.device".to_owned(),
        "bengal_515".to_owned(),
    )]);
    assert_eq!(
        detect_platform_from_vendor_props(&device_only).unwrap(),
        Some(Platform::Bengal)
    );
    let platform_only = BTreeMap::from([("ro.board.platform".to_owned(), "bengal".to_owned())]);
    assert_eq!(
        detect_platform_from_vendor_props(&platform_only).unwrap(),
        None
    );

    // FirmwareSource lookup resolves unslotted <part>.img.
    let tmp = TempDir::new().expect("tempdir");
    let source = FirmwareSource::new(tmp.path());
    assert_eq!(source.resolve_partition_image(FwPartition::Vendor), None);

    let vendor_img = tmp.path().join("vendor.img");
    create_blank_ext4(&vendor_img, 512 * 1024);
    {
        let mut vfs = Ext4Fs::open(&vendor_img).unwrap();
        write_ext4_file(
            &mut vfs,
            "/build.prop",
            b"ro.product.vendor.device=bengal_515\nro.board.platform=bengal\n",
        );
        vfs.flush().unwrap();
    }
    assert_eq!(
        source.resolve_partition_image(FwPartition::Vendor),
        Some(vendor_img)
    );
    assert_eq!(
        detect_platform_from_firmware(&source).unwrap(),
        Some(Platform::Bengal)
    );

    // Unslotted vendor.img wins over slotted images.
    let unslotted = tmp.path().join("vendor.img");
    create_blank_ext4(&unslotted, 512 * 1024);
    {
        let mut vfs = Ext4Fs::open(&unslotted).unwrap();
        write_ext4_file(
            &mut vfs,
            "/build.prop",
            b"ro.product.vendor.device=other_device\n",
        );
        vfs.flush().unwrap();
    }
    assert_eq!(
        source.resolve_partition_image(FwPartition::Vendor),
        Some(unslotted.clone())
    );
    assert!(detect_platform_from_firmware(&source).is_err());

    // Valid vendor.img resolves to Bengal.
    {
        let mut vfs = Ext4Fs::open(&unslotted).unwrap();
        write_ext4_file(
            &mut vfs,
            "/build.prop",
            b"ro.product.vendor.device=bengal_515\nro.board.platform=bengal\n",
        );
        vfs.flush().unwrap();
    }
    assert_eq!(
        detect_platform_from_firmware(&source).unwrap(),
        Some(Platform::Bengal)
    );
    verify_firmware_matches_target(&source, Platform::Bengal).unwrap();
}

#[test]
fn end_to_end_bengal_gsi_img_build() {
    let tmp = TempDir::new().expect("tempdir");
    let src_img = tmp.path().join("gsi.img");
    build_synthetic_gsi_ext4(&src_img, "15", false);
    {
        let mut ext4_fs = Ext4Fs::open(&src_img).unwrap();
        write_ext4_file(
            &mut ext4_fs,
            SYSTEM_VINTF_MANIFEST_PATH,
            b"<manifest version=\"9.0\" type=\"framework\">\n\
              \x20   <hal format=\"hidl\" max-level=\"8\">\n\
              \x20       <name>android.hidl.manager</name>\n\
              \x20   </hal>\n\
              </manifest>\n",
        );
        ext4_fs.flush().unwrap();
    }

    let tmp_dir = tmp.path();
    let fw_dir = tmp_dir.join("fw_bengal");
    build_bengal_firmware_dir(&fw_dir, true);
    pack_firmware_dir_images(&fw_dir);
    let input_ota = tmp_dir.join("input_bengal.zip");
    write_synthetic_full_ota_from_fw_dir(
        &tmp_dir.join("work_in"),
        &input_ota,
        "bengal_515",
        "2026-09-05",
        &fw_dir,
        0,
    );

    std::thread::scope(|scope| {
        scope.spawn(|| {
            // Missing required bengal audio XML fails cleanly.
            let incomplete_fw = tmp_dir.join("fw_incomplete");
            build_bengal_firmware_dir(&incomplete_fw, false);
            pack_firmware_dir_images(&incomplete_fw);
            let incomplete_ota = tmp_dir.join("incomplete_bengal.zip");
            write_synthetic_full_ota_from_fw_dir(
                &tmp_dir.join("work_inc"),
                &incomplete_ota,
                "bengal_515",
                "2026-09-05",
                &incomplete_fw,
                0,
            );
            let bad_out = tmp_dir.join("bad_out");
            let bad_args = Cli::parse_from([
                "qhen_ota_build",
                "--gsi",
                "--images",
                "-i",
                incomplete_ota.to_str().unwrap(),
                "--system-img",
                src_img.to_str().unwrap(),
                "-o",
                bad_out.to_str().unwrap(),
            ]);
            assert!(
                run_build(&bad_args)
                    .unwrap_err()
                    .to_string()
                    .contains("usecaseKvManager.xml")
            );
            assert!(!bad_out.exists());

            // Reject --bluetooth-firmware-dir on auto-detected bengal.
            let bt_dir = tmp_dir.join("bt_fw");
            fs::create_dir_all(&bt_dir).unwrap();
            let reject_bt = Cli::parse_from([
                "qhen_ota_build",
                "--gsi",
                "--images",
                "-i",
                input_ota.to_str().unwrap(),
                "--system-img",
                src_img.to_str().unwrap(),
                "--bluetooth-firmware-dir",
                bt_dir.to_str().unwrap(),
                "-o",
                tmp_dir.join("reject_bt").to_str().unwrap(),
            ]);
            assert!(run_build(&reject_bt).is_err());
        });

        // Full bengal --gsi --images build with auto-detected target.
        scope.spawn(|| {
            let out_dir = tmp_dir.join("out");
            let out_sys = out_dir.join("system.img");
            let args = Cli::parse_from([
                "qhen_ota_build",
                "--gsi",
                "--images",
                "-i",
                input_ota.to_str().unwrap(),
                "--system-img",
                src_img.to_str().unwrap(),
                "-o",
                out_dir.to_str().unwrap(),
            ]);
            run_build(&args).expect("run bengal gsi images");

            let out_meta = inspect_system_image(&out_sys).unwrap();
            assert!(out_meta.has_avb_footer);
            assert!(out_meta.file_size > out_meta.raw_size);
            assert_eq!(
                sorted_dir_file_names(&out_dir),
                vec!["system.img", "vbmeta_system.img"]
            );

            let ext4_fs = Ext4Fs::open_read_only(&out_sys).unwrap();
            for staged in [
                PATCHED_VENDOR_VINTF_MANIFEST_PATH,
                PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH,
                PATCHED_BENGAL_RESOURCE_MANAGER_PATH,
                PATCHED_BENGAL_USECASE_KV_MANAGER_PATH,
                PATCHED_PERF_CONFIG_PATH,
                PATCHED_WCNSS_QCOM_CFG_PATH,
            ] {
                assert!(ext4_fs.exists(staged), "missing {staged}");
                assert_eq!(
                    read_xattr_value(&ext4_fs, staged, "security.selinux"),
                    VENDOR_CFG_CTX
                );
            }
            assert_eq!(
                read_xattr_value(&ext4_fs, PATCHED_DISPLAY_BOOT_SH_PATH, "security.selinux"),
                QTI_DISPLAY_BOOT_EXEC_CTX
            );
            let display_boot_ino = ext4_fs.stat(PATCHED_DISPLAY_BOOT_SH_PATH).unwrap();
            assert_eq!(display_boot_ino.mode & 0o7777, 0o755);
            assert_eq!(
                ext4_fs.read_inode_uid_gid(display_boot_ino.ino).unwrap(),
                (0, AID_SHELL)
            );
            let display_boot_sh =
                String::from_utf8(ext4_fs.read_file(PATCHED_DISPLAY_BOOT_SH_PATH).unwrap())
                    .unwrap();
            assert!(display_boot_sh.contains("setprop vendor.display.enable_rounded_corner 0"));
            assert!(!display_boot_sh.contains("setprop vendor.display.enable_rounded_corner 1"));
            assert_eq!(
                ext4_fs
                    .read_file("/system/product/etc/permissions/qhen_features.xml")
                    .unwrap(),
                QHEN_FEATURES_XML.as_bytes()
            );
            assert_eq!(
                ext4_fs
                    .read_file("/system/product/etc/display_settings.xml")
                    .unwrap(),
                DISPLAY_SETTINGS_XML.as_bytes()
            );
            assert_eq!(
                read_xattr_value(
                    &ext4_fs,
                    "/system/product/etc/display_settings.xml",
                    "security.selinux"
                ),
                SYSTEM_FILE_CTX
            );
            assert!(DISPLAY_SETTINGS_XML.contains("fixedToUserRotation=\"2\""));
            assert!(DISPLAY_SETTINGS_XML.contains("local:4630946388204254081"));
            assert!(DISPLAY_SETTINGS_XML.contains("local:4630946388204254082"));
            assert!(QHEN_FEATURES_XML.contains("android.hardware.bluetooth_le"));
            assert!(!ext4_fs.exists("/system/etc/permissions/android.hardware.bluetooth_le.xml"));
            assert_eq!(
                ext4_fs
                    .read_file(SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH)
                    .unwrap(),
                BLUETOOTH_HIDL_VINTF_HALS_XML.as_bytes()
            );
            assert_eq!(
                read_xattr_value(
                    &ext4_fs,
                    SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH,
                    "security.selinux"
                ),
                SYSTEM_FILE_CTX
            );
            let vendor_vintf = String::from_utf8(
                ext4_fs
                    .read_file(PATCHED_VENDOR_VINTF_MANIFEST_PATH)
                    .unwrap(),
            )
            .unwrap();
            assert!(!vendor_vintf.contains("android.hardware.nfc"));
            assert!(!vendor_vintf.contains("vendor.qti.hardware.trustedui"));
            assert!(vendor_vintf.contains("android.hardware.gatekeeper"));

            let sys_vintf =
                String::from_utf8(ext4_fs.read_file(SYSTEM_VINTF_MANIFEST_PATH).unwrap()).unwrap();
            assert!(!sys_vintf.contains("<name>android.hardware.bluetooth</name>"));
            assert!(sys_vintf.contains("max-level=\"8\""));

            let sys_prop =
                String::from_utf8(ext4_fs.read_file("/system/build.prop").unwrap()).unwrap();
            let product_prop =
                String::from_utf8(ext4_fs.read_file("/system/product/etc/build.prop").unwrap())
                    .unwrap();
            assert!(
                sys_prop
                    .lines()
                    .any(|line| line == "bluetooth.profile.hfp.ag.enabled=false")
            );
            assert!(
                sys_prop
                    .lines()
                    .any(|line| line == "vendor.audio.gaming.enabled=true")
            );
            for expected_heap_prop in [
                "dalvik.vm.heapstartsize=8m",
                "dalvik.vm.heapgrowthlimit=192m",
                "dalvik.vm.heapsize=512m",
                "dalvik.vm.heaptargetutilization=0.6",
                "dalvik.vm.heapminfree=8m",
                "dalvik.vm.heapmaxfree=16m",
            ] {
                assert!(
                    sys_prop.lines().any(|line| line == expected_heap_prop),
                    "missing {expected_heap_prop} in /system/build.prop"
                );
                assert!(
                    product_prop.lines().any(|line| line == expected_heap_prop),
                    "missing {expected_heap_prop} in /system/product/etc/build.prop"
                );
            }
            assert!(
                sys_prop
                    .lines()
                    .any(|line| line == "ro.product.ab_ota_partitions=system,vbmeta_system")
            );

            let cil = ext4_fs
                .read_file("/system/etc/selinux/plat_sepolicy.cil")
                .unwrap();
            assert!(
                std::str::from_utf8(&cil)
                    .unwrap()
                    .contains(QHEN_SEPOLICY_MARKER)
            );
            let cil_sha = String::from_utf8(
                ext4_fs
                    .read_file("/system/etc/selinux/plat_sepolicy_and_mapping.sha256")
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(cil_sha, format!("{}\n", sha256_hex(&cil)));
            assert_eq!(
                read_xattr_value(
                    &ext4_fs,
                    "/system/etc/selinux/plat_sepolicy_and_mapping.sha256",
                    "security.selinux"
                ),
                SYSTEM_FILE_CTX
            );
            if let Some(fw_ovl) = EMBEDDED_FW_OVERLAY_BENGAL {
                assert_eq!(
                    ext4_fs
                        .read_file(&format!("/system/product/overlay/{QHEN_FW_OVERLAY_NAME}"))
                        .unwrap(),
                    fw_ovl
                );
            }
            if let Some(kmod) = EMBEDDED_QHEN_KMOD_BENGAL {
                assert_eq!(ext4_fs.read_file(QHEN_KMOD_PATH).unwrap(), kmod);
            }
        });

        // Kernel module staging works even when qhen.ko is not embedded in the test build.
        scope.spawn(|| {
            let custom_kmod_bytes = b"\x7fELF_CUSTOM_BENGAL_KMOD";
            let out_kmod_dir = tmp_dir.join("out_kmod");
            fs::create_dir_all(&out_kmod_dir).unwrap();
            let out_kmod_sys = out_kmod_dir.join("system.img");
            fs::copy(&src_img, &out_kmod_sys).unwrap();
            compile_gsi_ext4_with_kmod(
                &out_kmod_sys,
                &BENGAL,
                &fw_dir,
                None,
                Some(custom_kmod_bytes),
                false,
                None,
            )
            .expect("compile bengal gsi with test kmod");
            let kmod_fs = Ext4Fs::open_read_only(&out_kmod_sys).unwrap();
            assert_eq!(
                kmod_fs.read_file(QHEN_KMOD_PATH).unwrap(),
                custom_kmod_bytes
            );
            assert_eq!(
                read_xattr_value(&kmod_fs, QHEN_KMOD_PATH, "security.selinux"),
                SYSTEM_FILE_CTX
            );
            let rc_text =
                String::from_utf8(kmod_fs.read_file("/system/etc/init/qhen.rc").unwrap()).unwrap();
            assert!(rc_text.contains(&format!("insmod {QHEN_KMOD_PATH}")));
            assert!(kmod_fs.exists(PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH));
        });
    });
}
