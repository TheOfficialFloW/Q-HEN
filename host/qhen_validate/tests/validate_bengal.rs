mod common;

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::rc::Rc;

use base64::Engine as _;
use clap::Parser as _;
use qhen_gpt::{GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS};
use qhen_sys::Platform;
use qhen_validate::adb::{
    ADB_ERROR_PREFIX, AdbClient, extract_remote_tcp_serial, extract_tcp_host,
};
use qhen_validate::checks::{
    BindMountSpec, eval_absent_packages, eval_backlight_min_dimming, eval_bind_mount_entry,
    eval_bluetooth_firmware, eval_bluetooth_live_cycle, eval_bluetooth_stack, eval_build_props,
    eval_charge_limit_roundtrip, eval_cpu_governors, eval_data_mount, eval_declared_features,
    eval_dexopt_state, eval_display_panel_and_props, eval_dualsense_input_dump,
    eval_dualsense_keylayout_and_idc, eval_framework_rro_booleans, eval_gsi_symlinks,
    eval_hardware_absence_props, eval_imu_and_sensorservice, eval_installed_system_packages,
    eval_key_mute_roundtrip, eval_lightbar_roundtrip, eval_ota_readiness,
    eval_pal_wired_low_latency, eval_platform_app_domains, eval_power_profile,
    eval_pslink_alsa_state, eval_psw_firmware_bundle, eval_qhen_app_state, eval_qhen_dualsense_kv,
    eval_qhen_sysfs_validation, eval_qmaster_recreate_lifecycle, eval_qs_tile_preferences_routing,
    eval_rapid_standby_race, eval_restricted_sysfs_modes, eval_runtime_health_logs,
    eval_runtime_tuning, eval_sepolicy_counts, eval_sepolicy_live_labels,
    eval_snd_usb_audio_unblocked, eval_stale_oat_absent, eval_standby_probe, eval_systemui_overlay,
    eval_thermal_hal_status, eval_thermal_zones, eval_unavailable_features, eval_unroot_guard,
    eval_unused_services, eval_vboot_and_blocked_pids, eval_vintf_and_app_masks,
    eval_vintf_servicemanager_and_hidl, eval_wifi_rro_and_cfg, has_evdev_ff_rumble,
    parse_rgb_triplet, run_all,
};
use qhen_validate::cli::Cli;
use qhen_validate::platform::bengal::checks::{
    eval_bengal_perf_overrides, eval_hidl_audio_flinger, eval_hidl_audio_policy, eval_pal_ec_rx,
    eval_usb_dualsense_denylist,
};
use qhen_validate::platform::{
    ALL_PROFILES, BENGAL, DeviceProfile, detect_profile_from_probe, resolve_target,
};
use qhen_validate::validator::{Validator, collapse_whitespace, parse_i64, parse_kv_lines};

use common::{
    MockEvents, MockShell, SAMPLE_SHA256, build_gpt_prefix, sample_bengal_display_panel,
    sample_fw_rro, sample_input_dump_for_bus, sample_restricted_modes, sample_standby,
    sample_unroot_ctrl, sample_wifi_rro_cfg,
};

fn sample_bengal_bt_stack() -> &'static str {
    concat!(
        "offload=true\nbt_svc=running\nbt_hal_ctx=u:r:hal_bluetooth_default:s0\n",
        "bt_feat=1\nbt_vintf=1\nbt_aud_vintf=1\n",
        "bt_hci_svc=1\nbt_aud_svc=1\nsw_a2dp_xml=1\nprimary_a2dp_refs=0\n",
        "bluetooth.profile.a2dp.source.enabled=true\n",
        "bluetooth.profile.avrcp.target.enabled=true\n",
        "bluetooth.profile.hfp.ag.enabled=false\n",
        "bluetooth.profile.hid.device.enabled=true\n",
        "bluetooth.profile.hid.host.enabled=true\n",
        "bluetooth.profile.opp.enabled=true\n",
        "bluetooth.profile.pan.nap.enabled=true\n",
        "bluetooth.profile.pan.panu.enabled=true\n",
        "bluetooth.profile.bas.client.enabled=true\n",
    )
}

fn sample_bengal_bt_fw() -> &'static str {
    concat!(
        "uart=660|bluetooth:net_bt\n",
        "bt_dir=770|bluetooth:bluetooth|u:object_r:vendor_bt_data_file:s0\n",
        "patch_meta=440|u:object_r:bt_firmware_file:s0\n",
        "patch_size=20011\npatch_hdr=01274e00\n",
        "nvm_meta=440|u:object_r:bt_firmware_file:s0\n",
        "nvm_size=1641\nnvm_hdr=04650600\n",
    )
}

fn sample_bengal_runtime_tuning() -> &'static str {
    concat!(
        "dalvik.vm.heapstartsize=8m\ndalvik.vm.heapgrowthlimit=192m\n",
        "dalvik.vm.heapsize=512m\ndalvik.vm.heaptargetutilization=0.6\n",
        "dalvik.vm.heapminfree=8m\ndalvik.vm.heapmaxfree=16m\n",
        "dalvik.vm.background-dex2oat-cpu-set=0,1,2,3\n",
        "dalvik.vm.background-dex2oat-threads=4\n",
        "ro.lmk.kill_heaviest_task=true\nro.lmk.thrashing_limit=30\n",
        "ro.lmk.thrashing_limit_decay=5\n",
        "persist.radio.multisim.config=none\npersist.vendor.qfp=false\n",
        "persist.vendor.dpm.vndr.feature=0\npersist.vendor.data.qmipriod_load=0\n",
        "persist.vendor.data.shsusr_load=0\n",
        "vendor.post_boot.parsed=1\ntune_svc=stopped\ntune_boottime=14123456789\n",
        "cg_sysbg=512\ncg_dex2oat=256\ncg_bg=128\ncpuset_restricted=0-3\n",
        "watermark_scale=100\n",
    )
}

fn sample_bengal_thermal_dump() -> &'static str {
    concat!(
        "Thermal Status: 0\n",
        "HAL Ready: true\n",
        "HAL connection:\n",
        "\tThermalHAL 2.0 connected: yes\n",
        "Current temperatures from HAL:\n",
        "\tTemperature{mValue=29.5, mType=3, mName=skin, mStatus=0}\n",
        "\tTemperature{mValue=4.125, mType=6, mName=vbat, mStatus=0}\n",
        "Temperature headroom thresholds:\n",
        "[NaN, 0.7, 0.85, 1.0, 1.15, 1.3, 2.5]\n",
    )
}

fn sample_bengal_audio_policy_dump() -> &'static str {
    concat!(
        " Hardware modules (3):\n",
        "  1. Handle: 10; \"primary\"\n",
        "   - Output MixPorts (1):\n",
        "      1. \"haptics output\"; 0x0000\n",
        "         channel masks: 0x30000003\n",
        "   - Declared devices (5):\n",
        "    1. \"Speaker\"; {AUDIO_DEVICE_OUT_SPEAKER, @:}\n",
        "    2. \"Wired Headset\"; {AUDIO_DEVICE_OUT_WIRED_HEADSET, @:}\n",
        "    3. \"Wired Headphones\"; {AUDIO_DEVICE_OUT_WIRED_HEADPHONE, @:}\n",
        "    4. \"Built-In Mic\"; {AUDIO_DEVICE_IN_BUILTIN_MIC, @:bottom}\n",
        "    5. \"Wired Headset Mic\"; {AUDIO_DEVICE_IN_WIRED_HEADSET, @:}\n",
        "  2. Handle: 18; \"bluetooth\"\n",
        "   - Declared devices (3):\n",
        "    1. \"BT A2DP Out\"; {AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, @:}\n",
        "    2. \"BT A2DP Headphones\"; {AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_HEADPHONES, @:}\n",
        "    3. \"BT A2DP Speaker\"; {AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_SPEAKER, @:}\n",
        "  3. Handle: 26; \"usb\"\n",
        "   - Output MixPorts (1):\n",
        "      1. \"usb_device output\"; 0x0004 (AUDIO_OUTPUT_FLAG_FAST)\n",
        "   - Declared devices (4):\n",
        "    1. \"USB Device Out\"; {AUDIO_DEVICE_OUT_USB_DEVICE, @:}\n",
        "    2. \"USB Headset Out\"; {AUDIO_DEVICE_OUT_USB_HEADSET, @:}\n",
        "    3. \"USB Device In\"; {AUDIO_DEVICE_IN_USB_DEVICE, @:}\n",
        "    4. \"USB Headset In\"; {AUDIO_DEVICE_IN_USB_HEADSET, @:}\n",
    )
}

fn bengal_shell_response(cmd: &str, profile: &DeviceProfile, _hub_mode: &str) -> Option<String> {
    if cmd.contains("plat_sepolicy_and_mapping.sha256") {
        assert!(!cmd.contains("want=444"));
        return None;
    }
    if cmd.contains("otacerts.zip") {
        return Some(
            "zip_ok=1\ntestkey=1\npem_count=2\nvalid_pems=2\n\
             ue=Service android.os.UpdateEngineService: found\n\
             skip_oem=1\nskip_product=1\nskip_system_ext=1\n\
             ab_ota=boot,system,vbmeta,vbmeta_system,vendor"
                .to_owned(),
        );
    }
    if cmd.contains("display_info=%s") {
        assert!(!cmd.contains("setprop "));
        return Some(sample_bengal_display_panel().to_owned());
    }
    if cmd.contains("Vendor_054c_Product_${pid}.kl") {
        let ext = "0\n0\n1\n0\n0\n1\n1\n1";
        let internal = "0\n0\n1\n0\n1\n1\n1\n1";
        return Some(format!("{internal}\n{ext}\n{internal}"));
    }
    if cmd.contains("AUDIO_CHANNEL_OUT_STEREO_HAPTIC_AB") {
        return Some("1".to_owned());
    }
    if cmd.contains("Motion Sensors") && cmd.contains("abs_state=") {
        return Some(
            "inhibited=0\nev_count=6\nabs_count=5\n\
             abs_state=ABS_X=-772, ABS_Y=228, ABS_Z=8381\nwake_locks="
                .to_owned(),
        );
    }
    if cmd.contains("0xAD00000D") {
        return Some("0\n4".to_owned());
    }
    if cmd.contains("PAL_DEVICE_OUT_HANDSET") {
        return Some("handset=2\nspeaker=0".to_owned());
    }
    if cmd.contains("PAL_DEVICE_OUT_WIRED_HEADPHONE") {
        return Some("pal_headphone_ll=1\npal_headset_ll=1".to_owned());
    }
    if cmd == "dumpsys media.audio_policy" {
        return Some(sample_bengal_audio_policy_dump().to_owned());
    }
    if cmd.contains("primary_fast_192=%d") {
        return Some("primary_fast_192=1\nfast_mult=1".to_owned());
    }
    if cmd.contains("alsa_mgr_refs=%s") {
        return Some(
            "bound=1-1.2:1.0\ncard=4\npcm_p=1\npcm_c=1\nstream_pb=1\nstream_cap=1\n\
             pwr_ctrl=auto\npwr_rt=suspended\nalsa_mgr_refs=0\nmusic_dev=speaker(2)"
                .to_owned(),
        );
    }
    if cmd.contains("ds_out_refs=") {
        return Some("usb_dump_ok=1\nds_card=3\nds_out_refs=0\nmusic_dev=speaker(2)".to_owned());
    }
    if cmd.contains("bt_hal_ctx=") {
        assert!(cmd.contains(profile.bluetooth.hal_service));
        return Some(sample_bengal_bt_stack().to_owned());
    }
    if cmd.contains("patch_hdr=") {
        assert!(cmd.contains("/vendor/bt_firmware/image/cmbtfw13.tlv"));
        assert!(cmd.contains("/vendor/bt_firmware/image/cmnv13s.bin"));
        return Some(sample_bengal_bt_fw().to_owned());
    }
    if cmd.contains("cmd bluetooth_manager enable") {
        assert!(cmd.contains(r"File open /vendor/bt_firmware/image/cmbtfw13\.tlv succeeded"));
        assert!(cmd.contains(r"File open /vendor/bt_firmware/image/cmnv13s\.bin succeeded"));
        assert!(cmd.contains("fdsan.*(bluetooth)"));
        return Some(
            "init_state=OFF\non_state=ON\nfinal_state=OFF\naddress=XX:XX:XX:XX:12:34\n\
             crashes_before=0\ncrashes_after=0\n\
             patch_loaded=1\nnvm_loaded=1\n\
             fw_build=BTFM.CMC.1.3.0-00101-QCACHROMZ-1, 32\nfdsan_errs=0"
                .to_owned(),
        );
    }
    if cmd.contains("/proc/999/task/*/comm") {
        return Some("com.qhen,QHenPowerThread,QHenPsLinkThrea,".to_owned());
    }
    if cmd.contains("power-profile") {
        return Some(
            "battery.capacity=4464.0\ncpu.core_speeds.cluster0=[300000.0, 1900800.0]\n\
             cpu.core_speeds.cluster1=[300000.0, 2400000.0]\n64"
                .to_owned(),
        );
    }
    if cmd.contains("dalvik.vm.heapstartsize") {
        return Some(sample_bengal_runtime_tuning().to_owned());
    }
    if cmd.contains("memperfd_false=%s") {
        return Some(
            "memperfd_false=1\nmemperfd_true=0\nnode_no_cnt=0\nidx6_sup_cnt=1\n\
             anim_uncapped=1\nanim_capped=0"
                .to_owned(),
        );
    }
    if cmd.contains("/sys/class/thermal/thermal_zone") {
        return Some(
            "vbat=4120\npm7250b-vbat-lvl0=4110\nquiet-therm-usr=29500\n\
             xo-therm=29800\npa-therm0=29600\nemmc-ufs-therm=29400"
                .to_owned(),
        );
    }
    if cmd == "dumpsys thermalservice" {
        return Some(sample_bengal_thermal_dump().to_owned());
    }
    if cmd.contains("s/^/rc_err:/") {
        assert!(cmd.contains("[{] mounton [}]"));
        return Some(String::new());
    }
    None
}

fn unknown_device_shell_response(
    cmd: &str,
    _profile: &DeviceProfile,
    _hub_mode: &str,
) -> Option<String> {
    if cmd.contains("vendor_device=%s") {
        return Some("vendor_device=unknown_dev".to_owned());
    }
    None
}

#[test]
fn adb_and_validator_helpers_work() {
    assert_eq!(extract_tcp_host("192.168.1.10:5555"), Some("192.168.1.10"));
    assert_eq!(extract_tcp_host("[fd00::1]:5555"), Some("fd00::1"));
    assert_eq!(extract_tcp_host("/dev/bus/usb/001:5555"), None);
    assert_eq!(
        extract_remote_tcp_serial("192.168.1.50:5555"),
        Some("192.168.1.50:5555")
    );
    assert_eq!(extract_remote_tcp_serial("localhost:5555"), None);
    assert_eq!(extract_remote_tcp_serial("[::1]:5555"), None);

    let with_serial = AdbClient::new(Some("10.0.0.5:5555".to_owned()));
    assert_eq!(
        with_serial.base_args(&["shell", "id"]),
        vec!["-s", "10.0.0.5:5555", "shell", "id"]
    );
    assert!(AdbClient::new(None).base_args(&[]).is_empty());

    let kv = parse_kv_lines("a=1\nb = hello\ninvalid\n");
    assert_eq!(kv.get("a").map(String::as_str), Some("1"));
    assert_eq!(kv.get("b").map(String::as_str), Some("hello"));
    assert_eq!(parse_i64(" 42 ", -1), 42);
    assert_eq!(parse_i64("bad", -5), -5);
    assert_eq!(collapse_whitespace("  a\n\tb   c "), "a b c");

    // Transport errors must fail empty-output checks instead of producing a false pass.
    let err_line = format!("{ADB_ERROR_PREFIX} Timed out after 30s executing adb shell");
    assert!(!eval_unused_services(&err_line).0);
    assert!(!eval_absent_packages(&err_line).0);
    assert!(!eval_stale_oat_absent(&err_line).0);
    assert!(!eval_runtime_health_logs(&err_line, &BENGAL).0);

    let mut validator = Validator::new(None);
    validator.check("ok", true, "");
    validator.check_with_warn("warn", false, "w", true);
    assert_eq!(validator.print_summary(), ExitCode::SUCCESS);
    validator.check("fail", false, "");
    assert_eq!(validator.print_summary(), ExitCode::FAILURE);
}

#[test]
fn boot_security_and_bind_mount_evaluators() {
    assert_eq!(parse_rgb_triplet("0, 67, 156"), Some([0, 67, 156]));
    assert_eq!(parse_rgb_triplet("0,67"), None);
    assert!(eval_qhen_dualsense_kv(&parse_kv_lines(
        "lightbar_rgb=1,2,3\nmic_muted=0"
    )));
    assert!(!eval_qhen_dualsense_kv(&parse_kv_lines(
        "lightbar_rgb=1,2\nmic_muted=0"
    )));
    assert!(!eval_qhen_dualsense_kv(&parse_kv_lines(
        "lightbar_rgb=1,2,3\nmic_muted=2"
    )));

    let probe = "uid=2000(shell)\nadb_root=0\nwakefulness=Awake";
    assert!(eval_unroot_guard(true, probe, sample_unroot_ctrl()).0);
    assert!(
        !eval_unroot_guard(
            true,
            probe,
            &sample_unroot_ctrl().replace("rc_hub_pwr=1", "rc_hub_pwr=0")
        )
        .0
    );
    assert!(
        !eval_unroot_guard(
            true,
            probe,
            &sample_unroot_ctrl().replace("rc_sys_cl=1", "rc_sys_cl=0")
        )
        .0
    );
    assert!(
        !eval_unroot_guard(
            true,
            probe,
            &sample_unroot_ctrl().replace("lb_after=140,0,220", "lb_after=1,2,3")
        )
        .0
    );
    assert!(!eval_unroot_guard(true, "uid=0(root)\nadb_root=1", sample_unroot_ctrl()).0);

    assert!(eval_restricted_sysfs_modes(sample_restricted_modes()).0);
    assert!(
        !eval_restricted_sysfs_modes(&sample_restricted_modes().replace("file|644|", "file|664|"))
            .0
    );
    assert!(
        !eval_restricted_sysfs_modes(&sample_restricted_modes().replace("file|444|", "file|777|"))
            .0
    );
    assert!(
        !eval_restricted_sysfs_modes(&sample_restricted_modes().replace(
            "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbCtrl",
            "missing|/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbCtrl"
        ))
        .0
    );
    assert!(
        !eval_restricted_sysfs_modes("dir|755|/sys/devices/platform/soc/soc:qcom,usb-hub-data").0
    );

    assert!(
        eval_data_mount("mount=/dev/block/dm-51 /data f2fs rw,noatime 0 0\nio=ok\nusage=1G/5G").0
    );
    assert!(!eval_data_mount("mount=/dev/block/dm-51 /data_mirror f2fs rw 0 0\nio=ok").0);
    assert!(!eval_data_mount("mount=/dev/block/dm-51 /data f2fs ro,norw 0 0\nio=ok").0);
    assert!(!eval_data_mount("mount=/dev/block/dm-51 /data f2fs rw 0 0\nio=fail").0);

    assert!(eval_gsi_symlinks("product=/system/product\nsystem_ext=/system/system_ext\nadbd=/apex/com.android.adbd/bin/adbd\nshadowed_mounts=0").0);
    assert!(!eval_gsi_symlinks("product=/system/product\nsystem_ext=/system/system_ext\nadbd=/apex/com.android.adbd/bin/adbd\nshadowed_mounts=1").0);

    let live_se = format!(
        "stored_sha={SAMPLE_SHA256}\ncil_sha={SAMPLE_SHA256}\nqhen_nodes=6\nbad_qhen=\n\
         ctx_lb=u:object_r:qhen_ctrl_prop:s0\nctx_mm=u:object_r:qhen_ctrl_prop:s0\n\
         ctx_hs=u:object_r:qhen_ctrl_prop:s0\nctx_hw_rev=u:object_r:vendor_psn_prop:s0"
    );
    assert!(eval_sepolicy_live_labels(&live_se, &BENGAL).0);
    assert!(
        !eval_sepolicy_live_labels(&live_se.replace("qhen_nodes=6", "qhen_nodes=7"), &BENGAL).0
    );
    assert!(
        !eval_sepolicy_live_labels(&live_se.replace("cil_sha=176a", "cil_sha=dead"), &BENGAL).0
    );
    assert!(
        !eval_sepolicy_live_labels(
            &live_se.replace("vendor_psn_prop", "exported_default_prop"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_sepolicy_live_labels(
            &live_se.replace("bad_qhen=", "bad_qhen=sleep:666:sysfs"),
            &BENGAL
        )
        .0
    );

    assert!(
        eval_qhen_sysfs_validation(
            "tested=5\naccepted=\nmutated=\nclamped=255,0,128\nclamp_restored=1\nlegacy=absent"
        )
        .0
    );
    assert!(
        !eval_qhen_sysfs_validation(
            "tested=5\naccepted=mic_muted=2\nmutated=\nclamped=255,0,128\nclamp_restored=1\nlegacy=absent"
        )
        .0
    );
    assert!(
        !eval_qhen_sysfs_validation(
            "tested=5\naccepted=\nmutated=\nclamped=44,0,128\nclamp_restored=1\nlegacy=absent"
        )
        .0
    );

    let spec = BENGAL
        .bind_mounts()
        .find(|entry| entry.target == "/vendor/etc/vintf/manifest.xml")
        .expect("bengal manifest bind-mount"); // manifest.xml (644, vendor_configs_file)
    let good_row = format!("{}|1|1|{}|{}", spec.target, spec.mode, spec.context);
    assert!(eval_bind_mount_entry(spec, Some(&good_row)).0);
    assert!(
        !eval_bind_mount_entry(
            spec,
            Some(&format!(
                "{}.bak|1|1|{}|{}",
                spec.target, spec.mode, spec.context
            ))
        )
        .0
    );
    assert!(!eval_bind_mount_entry(spec, Some(&good_row.replace("|1|1|", "|1|0|"))).0);
    assert!(!eval_bind_mount_entry(spec, Some(&good_row.replace("|644|", "|755|"))).0);
    assert!(
        !eval_bind_mount_entry(
            spec,
            Some(&good_row.replace("vendor_configs_file", "vendor_file"))
        )
        .0
    );
    assert!(!eval_bind_mount_entry(spec, None).0);
    let unstaged_row = format!("{}|0|unstaged|{}|{}", spec.target, spec.mode, spec.context);
    assert!(!eval_bind_mount_entry(spec, Some(&unstaged_row)).0);
    let opt_spec = BindMountSpec {
        optional_if_unstaged: true,
        ..*spec
    };
    assert!(eval_bind_mount_entry(&opt_spec, Some(&unstaged_row)).0);
    assert!(
        !eval_bind_mount_entry(
            &opt_spec,
            Some(&format!(
                "{}|1|unstaged|{}|{}",
                spec.target, spec.mode, spec.context
            ))
        )
        .0
    );
    assert!(
        !eval_bind_mount_entry(
            &opt_spec,
            Some(&format!("{}|0|unstaged|missing|missing", spec.target))
        )
        .0
    );

    assert!(eval_vintf_and_app_masks("1\n1\nchecked:24", &BENGAL).0);
    assert!(!eval_vintf_and_app_masks("1\n1\nchecked:23", &BENGAL).0);
    assert!(!eval_vintf_and_app_masks("1\n1\nchecked:0", &BENGAL).0);
    assert!(!eval_vintf_and_app_masks("1\n1\nmissing:/vendor/app/CneApp\nchecked:23", &BENGAL).0);
    assert!(!eval_vintf_and_app_masks("1\n1\nnonempty:/vendor/app/CneApp\nchecked:24", &BENGAL).0);
    assert!(
        eval_vintf_servicemanager_and_hidl(
            "gk_manifest=1\nstripped_hits=0\ngk_svc=found\nchecked_hals=13\nleaked_hals=\n\
             hidl_alloc=1\nhidl_mgr=1\nhidl_token=1\nhidl_mem=2",
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_vintf_servicemanager_and_hidl(
            "gk_manifest=1\nstripped_hits=0\ngk_svc=found\nchecked_hals=12\nleaked_hals=\n\
             hidl_alloc=1\nhidl_mgr=1\nhidl_token=1\nhidl_mem=2",
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_vintf_servicemanager_and_hidl(
            "gk_manifest=1\nstripped_hits=0\ngk_svc=found\nchecked_hals=13\n\
             leaked_hals=android.hardware.gnss.IGnss/default\n\
             hidl_alloc=1\nhidl_mgr=1\nhidl_token=1\nhidl_mem=2",
            &BENGAL
        )
        .0
    );

    let props = "ro.secure=1\nro.adb.secure=1\nro.debuggable=1\nro.oem_unlock_supported=0\n\
                 persist.debug.dalvik.vm.jdwp.enabled=0\nro.ota.allow_downgrade=1\n\
                 persist.logd.logpersistd=\npersist.sys.usb.config=mtp,adb";
    assert!(eval_build_props(props).0);
    assert!(!eval_build_props(&props.replace("jdwp.enabled=0", "jdwp.enabled=1")).0);

    assert!(eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n0\n1\n1\n1").0);
    assert!(!eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n2\n1\n0\n1\n1\n1\n0\n1\n1\n1").0);
    assert!(!eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n1\n1\n1\n1").0);
    assert!(!eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n0\n0\n1\n1").0);
    assert!(!eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n0\n1\n0\n1").0);
    assert!(!eval_sepolicy_counts("1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n0\n1\n1\n0").0);

    // file_perms are 1-based indices (read=2, write=3, open=19, getattr=5 -> 0x40016);
    // dir_perms is search=29 -> 0x10000000.
    let charge_ok = "qhen_uid=10142\nqhen_gid=10142\n\
                     qhen_ctx=u:r:platform_app:s0:c512,c768\n\
                     node_ctx=u:object_r:vendor_sysfs_battery_supply:s0\n\
                     dir_ctx=u:object_r:vendor_sysfs_battery_supply:s0\n\
                     file_perms=2,3,19,5\nfile_av=40016\ndir_perms=29\ndir_av=10000010\n\
                     stat_before=664:1000:10142\n\
                     stat_after_uevent=664:1000:10142\nia_hit=1\n\
                     orig=80\ntest_val=90\nafter=90\nrestored=80\n\
                     sum_orig=Result: Bundle[{com.android.settings.summary=80% (recommended)}]\n\
                     sum_after=Result: Bundle[{com.android.settings.summary=90%}]\n\
                     sum_restored=Result: Bundle[{com.android.settings.summary=80% (recommended)}]";
    assert!(eval_charge_limit_roundtrip(charge_ok).0);
    // 0x40012 drops bit 2 (write), matching the MLS denial when mlstrustedobject is absent.
    let (mls_ok, mls_msg) =
        eval_charge_limit_roundtrip(&charge_ok.replace("file_av=40016", "file_av=40012"));
    assert!(!mls_ok && mls_msg.contains("missing [write]"), "{mls_msg}");
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("file_av=40016", "file_av=")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("dir_av=10000010", "dir_av=10")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("qhen_gid=10142", "qhen_gid=1000")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("platform_app", "untrusted_app")).0);
    assert!(
        !eval_charge_limit_roundtrip(&charge_ok.replace(
            "stat_after_uevent=664:1000:10142",
            "stat_after_uevent=644:1000:1000"
        ))
        .0
    );
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("10142", "1000")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("ia_hit=1", "ia_hit=0")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("after=90", "after=80")).0);
    assert!(!eval_charge_limit_roundtrip(&charge_ok.replace("summary=90%", "summary=80%")).0);
    assert!(
        eval_runtime_health_logs(
            "crash:Fatal signal 6 in tid 770 (init), pid 770 (init)",
            &BENGAL
        )
        .0
    );
    assert!(!eval_runtime_health_logs("crash:FATAL EXCEPTION: main Process: com.qhen", &BENGAL).0);
    assert!(
        !eval_runtime_health_logs(
            "avc:avc: denied { read } scontext=u:r:hal_bluetooth_default:s0",
            &BENGAL
        )
        .0
    );
    assert!(!eval_runtime_health_logs("rc_err:init: Command failed (qhen.rc:10)", &BENGAL).0);
}

#[test]
fn display_standby_and_overlay_evaluators() {
    assert!(eval_backlight_min_dimming("orig_setting=100\norig_bl=1603\nmax_bl=4095\nmin_bl=4\nrestored_setting=100\nrestored_bl=1603").0);
    assert!(!eval_backlight_min_dimming("orig_setting=100\norig_bl=1603\nmax_bl=4095\nmin_bl=0\nrestored_setting=100\nrestored_bl=1603").0);
    assert!(!eval_backlight_min_dimming("orig_setting=100\norig_bl=1603\nmax_bl=4095\nmin_bl=200\nrestored_setting=100\nrestored_bl=1603").0);

    let qs = "resolved=com.qhen/.QsTilePreferencesActivity\norig_top=Launcher\nafter_lightbar=Launcher\nafter_pslink=com.qhen/.PsLinkActivity\nafter_back=Launcher";
    assert!(eval_qs_tile_preferences_routing(qs).0);
    assert!(
        !eval_qs_tile_preferences_routing(&qs.replace(
            "after_lightbar=Launcher",
            "after_lightbar=com.qhen/.PsLinkActivity"
        ))
        .0
    );

    assert!(eval_framework_rro_booleans(sample_fw_rro()).0);
    assert!(
        !eval_framework_rro_booleans(&sample_fw_rro().replace(
            "wifi,1,1,1,-1,true",
            "mobile,0,0,0,-1,true wifi,1,1,1,-1,true"
        ))
        .0
    );
    assert!(
        !eval_framework_rro_booleans(
            &sample_fw_rro().replace("bluetooth ps_link__external", "bluetooth camera")
        )
        .0
    );

    assert!(eval_systemui_overlay("privapp=1\ndoze=false\ndefault_tiles=bt,custom(com.qhen/.PsLinkTileService),custom(com.qhen/.LightBarTileService)").0);
    assert!(!eval_systemui_overlay("privapp=1\ndoze=false\ndefault_tiles=rotation,custom(com.qhen/.PsLinkTileService),custom(com.qhen/.LightBarTileService)").0);
    assert!(!eval_systemui_overlay("privapp=0\ndoze=false\ndefault_tiles=bt,custom(com.qhen/.PsLinkTileService),custom(com.qhen/.LightBarTileService)").0);

    assert!(eval_wifi_rro_and_cfg(sample_wifi_rro_cfg()).0);
    assert!(!eval_wifi_rro_and_cfg(&sample_wifi_rro_cfg().replace("ipa_total=1", "ipa_total=2")).0);

    assert!(
        eval_hardware_absence_props(
            "noril=yes\ncarrier=wifi-only\ndisable_cam=true\nuvc=false\ncam_rc_absent=1"
        )
        .0
    );
    assert!(
        !eval_hardware_absence_props(
            "noril=yes\ncarrier=wifi-only\ndisable_cam=true\nuvc=false\ncam_rc_absent=0"
        )
        .0
    );

    let sb0 = sample_standby("0");
    assert!(eval_standby_probe(&sb0, "0", false, &BENGAL).0);
    assert!(
        !eval_standby_probe(
            &sb0.replace("susp_after=12", "susp_after=10"),
            "0",
            false,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_standby_probe(
            &sb0.replace("wake_ff=107030000 0", "wake_ff=0"),
            "0",
            false,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_standby_probe(
            &sb0.replace("wake_pslink=1", "wake_pslink=0"),
            "0",
            false,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_standby_probe(
            &sb0.replace("ip_off=172.20.10.4/28", "ip_off=10.0.0.2/24"),
            "0",
            false,
            &BENGAL
        )
        .0
    );

    assert!(eval_rapid_standby_race("off_hub=0\noff_rt=suspended\noff_screen_on=0\noff_hub_state=sleep\noff_ds=0\nwake_hub=1\nwake_ds=1").0);
    assert!(!eval_rapid_standby_race("off_hub=1\noff_rt=active\noff_screen_on=0\noff_hub_state=sleep\noff_ds=1\nwake_hub=1\nwake_ds=1").0);
}

#[test]
fn dualsense_audio_and_app_evaluators() {
    assert!(has_evdev_ff_rumble("107030000 0"));
    assert!(!has_evdev_ff_rumble("107020000 0"));
    assert!(!has_evdev_ff_rumble("0"));

    assert!(eval_snd_usb_audio_unblocked("-1,-1\n-1,-1\nY,Y").0);
    assert!(!eval_snd_usb_audio_unblocked("1356,-1\n4003,-1\nN,Y").0);

    // Coexisting external BT DualSense (IsExternal: true) must not affect internal USB DualSense,
    // while missing or true IsExternal on the USB InputReader block must fail.
    let dump_ok = sample_input_dump_for_bus("0003", 0, 4, "IsExternal: false");
    assert!(eval_dualsense_input_dump(&dump_ok, 0, 4, &BENGAL).0);
    assert!(
        !eval_dualsense_input_dump(
            &sample_input_dump_for_bus("0003", 0, 4, "IsExternal: true"),
            0,
            4,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_dualsense_input_dump(
            &sample_input_dump_for_bus("0003", 0, 4, "Generation: 1"),
            0,
            4,
            &BENGAL
        )
        .0
    );
    assert!(!eval_dualsense_input_dump(&dump_ok, 0, 8, &BENGAL).0);
    assert!(
        !eval_dualsense_input_dump(
            &dump_ok.replace("power: 0.800000", "power: 0.000000"),
            0,
            4,
            &BENGAL
        )
        .0
    );

    assert!(eval_lightbar_roundtrip("orig_sys=140,0,220\ntest_rgb=12,34,56\nafter_sys=12,34,56\nafter_led=12 34 56\nrestored_sys=140,0,220\nrestored_led=140 0 220").0);
    assert!(!eval_lightbar_roundtrip("orig_sys=140,0,220\ntest_rgb=12,34,56\nafter_sys=12,34,56\nafter_led=140 0 220\nrestored_sys=140,0,220\nrestored_led=140 0 220").0);

    assert!(eval_key_mute_roundtrip("evdev=/dev/input/event8\nsys0=0\napi0=false\nsys1=1\nprop1=1\napi1=true\nsys2=0\nprop2=0\napi2=false").0);
    assert!(eval_key_mute_roundtrip("evdev=/dev/input/event8\nsys0=1\napi0=true\nsys1=0\nprop1=0\napi1=false\nsys2=1\nprop2=1\napi2=true").0);
    assert!(!eval_key_mute_roundtrip("evdev=/dev/input/event8\nsys0=0\napi0=false\nsys1=1\nprop1=1\napi1=false\nsys2=0\nprop2=0\napi2=false").0);

    assert!(eval_pslink_alsa_state("bound=1-1.2:1.0\ncard=1\npcm_p=1\npcm_c=1\nstream_pb=1\nstream_cap=1\npwr_ctrl=auto\npwr_rt=active\nalsa_mgr_refs=0\nmusic_dev=speaker(2)").0);
    assert!(!eval_pslink_alsa_state("bound=1-1.2:1.0\ncard=1\npcm_p=1\npcm_c=0\nstream_pb=1\nstream_cap=1\npwr_ctrl=auto\npwr_rt=active\nalsa_mgr_refs=0").0);

    let pkgs = "com.qhen=package:/system/priv-app/QHen/QHen.apk\n\
                android.overlay.qhen=package:/system/product/overlay/QHenFrameworksOverlay.apk\n\
                com.android.providers.settings.overlay.qhen=package:/system/product/overlay/QHenSettingsProviderOverlay.apk\n\
                com.android.systemui.overlay.qhen=package:/system/product/overlay/QHenSystemUIOverlay.apk\n\
                com.google.android.wifi.resources.overlay.qhen=package:/system/product/overlay/QHenWifiOverlay.apk\n\
                fw_enabled=1\nsp_enabled=1\nsysui_enabled=1\nwifi_enabled=1\n\
                idmap_files=4\nidmap_warns=0\nretired_overlays=";
    assert!(eval_installed_system_packages(pkgs).0);
    assert!(
        !eval_installed_system_packages(&pkgs.replace(
            "retired_overlays=",
            "retired_overlays=WifiResCommon_Sys.apk"
        ))
        .0
    );
    assert!(!eval_installed_system_packages(&pkgs.replace("\nretired_overlays=", "")).0);
    assert!(!eval_installed_system_packages(&pkgs.replace("idmap_warns=0", "idmap_warns=1")).0);
    assert!(!eval_installed_system_packages(&pkgs.replace("idmap_files=4", "idmap_files=3")).0);
    assert!(!eval_installed_system_packages(&pkgs.replace("sp_enabled=1", "sp_enabled=0")).0);
    assert!(
        !eval_installed_system_packages(&pkgs.replace(
            "/system/priv-app/QHen/QHen.apk",
            "/data/app/com.qhen/base.apk"
        ))
        .0
    );

    assert!(eval_dexopt_state("svc=stopped\nboottime=123\ncom.qhen=speed\ncom.android.launcher3=speed-profile\ncom.android.settings=speed-profile\nservices_oat_files=3\nservices_prof_err=0").0);
    assert!(!eval_dexopt_state("svc=stopped\nboottime=123\ncom.qhen=verify\ncom.android.launcher3=speed-profile\ncom.android.settings=speed-profile\nservices_oat_files=3\nservices_prof_err=0").0);

    assert!(eval_psw_firmware_bundle("version=0x0206\nbin_bytes=249856\nauth_bytes=532").0);
    assert!(!eval_psw_firmware_bundle("version=\nbin_bytes=249856\nauth_bytes=532").0);
    assert!(!eval_psw_firmware_bundle("version=bad\nbin_bytes=249856\nauth_bytes=532").0);
    assert!(!eval_psw_firmware_bundle("version=0x0206\nbin_bytes=0\nauth_bytes=532").0);
    assert!(!eval_psw_firmware_bundle("version=0x0206\nbin_bytes=249856\nauth_bytes=0").0);

    assert!(eval_platform_app_domains("com.qhen=u:r:platform_app:s0").0);
    assert!(!eval_platform_app_domains("com.qhen=u:r:untrusted_app:s0").0);
    assert!(eval_cpu_governors("policy0=walt\npolicy4=walt").0);
    assert!(!eval_cpu_governors("policy0=walt").0);

    assert!(eval_unavailable_features("1\nchecked:55").0);
    assert!(!eval_unavailable_features("1\nandroid.hardware.nfc\nchecked:55").0);
    assert!(eval_declared_features("1\n").0);
    assert!(!eval_declared_features("1\nandroid.hardware.gamepad\n").0);
}

#[test]
fn target_cli_detection_and_profile_contracts() {
    assert_eq!(Cli::parse_from(["qhen_validate"]).serial, None);
    assert_eq!(
        Cli::parse_from(["qhen_validate", "-s", "localhost:5555"])
            .serial
            .as_deref(),
        Some("localhost:5555")
    );
    assert!(Cli::try_parse_from(["qhen_validate", "--target", "bengal"]).is_err());

    assert_eq!(ALL_PROFILES.len(), Platform::ALL.len());
    assert!(
        ALL_PROFILES
            .iter()
            .any(|profile| profile.platform == Platform::Bengal)
    );

    assert_eq!(resolve_target("bengal_515").unwrap(), Platform::Bengal);
    let unknown_err = resolve_target("unknown").unwrap_err();
    assert!(
        unknown_err
            .to_string()
            .contains(&Platform::format_supported_vendor_devices())
    );
    assert!(resolve_target("").is_err());
    assert!(detect_profile_from_probe(&format!("{ADB_ERROR_PREFIX} offline")).is_err());
    assert_eq!(
        detect_profile_from_probe("vendor_device=bengal_515\n")
            .unwrap()
            .platform,
        Platform::Bengal
    );

    // Verify masked VINTF fragments and stopped services contain no duplicates.
    let bengal_vintf: Vec<_> = BENGAL.masked_vintf_fragments().collect();
    assert!(!bengal_vintf.is_empty());
    assert_eq!(
        bengal_vintf.iter().copied().collect::<BTreeSet<_>>().len(),
        bengal_vintf.len()
    );

    let bengal_svcs: Vec<_> = BENGAL.stopped_services().collect();
    assert!(!bengal_svcs.is_empty());
    assert_eq!(BENGAL.stopped_service_count(), bengal_svcs.len());
    assert_eq!(
        bengal_svcs.iter().copied().collect::<BTreeSet<_>>().len(),
        bengal_svcs.len()
    );
}

#[test]
fn bengal_platform_evaluators() {
    // Filtered ab_ota_partitions (omitting embedded product/system_ext) and bengal_515 identity.
    let ota = "zip_ok=1\ntestkey=1\npem_count=2\nvalid_pems=2\n\
               ue=Service android.os.UpdateEngineService: found\n\
               skip_oem=1\nskip_product=1\nskip_system_ext=1\n\
               ab_ota=boot,system,vbmeta_system";
    assert!(eval_ota_readiness(ota).0);
    assert!(!eval_ota_readiness(&ota.replace("valid_pems=2", "valid_pems=1")).0);
    assert!(!eval_ota_readiness(&ota.replace("vbmeta_system", "vbmeta_system,product")).0);
    let vboot = "vboot=yellow\nverity=enforcing\ndisplay=BP1A.250405.005.C1\ndevice=bengal_515\n\
                 src_order=odm,vendor,product,system_ext,system\n\
                 sec_patch=2026-09-05\nvendor_patch=2026-09-05\npids=";
    assert!(eval_vboot_and_blocked_pids(vboot, &BENGAL).0);
    assert!(!eval_vboot_and_blocked_pids(&vboot.replace("bengal_515", "other_device"), &BENGAL).0);
    assert!(
        !eval_vboot_and_blocked_pids(
            &vboot.replace("BP1A.250405.005.C1", "bengal_515-user"),
            &BENGAL
        )
        .0
    );
    assert!(!eval_vboot_and_blocked_pids(&vboot.replace("enforcing", "disabled"), &BENGAL).0);

    // Bengal HIDL critical crash processes.
    for proc_name in [
        "bluetooth@1.0",
        "thermal@2.0",
        "audio.service_64",
        "sensors@2.1",
    ] {
        assert!(
            !eval_runtime_health_logs(&format!("crash:Fatal signal 11 ({proc_name})"), &BENGAL).0
        );
    }

    // Display panel and wired ADB standby (no USB DualSense).
    let (panel_ok, panel_detail) =
        eval_display_panel_and_props(sample_bengal_display_panel(), &BENGAL);
    assert!(panel_ok, "{panel_detail}");
    assert!(panel_detail.contains("props: 6"));
    assert!(
        !eval_display_panel_and_props(
            &sample_bengal_display_panel()
                .replace("persist.sys.sf.color_mode=0", "persist.sys.sf.color_mode=7"),
            &BENGAL
        )
        .0
    );
    let wired_no_ds = sample_standby("1")
        .replace("wake_ds=1", "wake_ds=0")
        .replace("wake_ff=107030000 0", "wake_ff=");
    assert!(eval_standby_probe(&wired_no_ds, "1", false, &BENGAL).0);
    let unplugged_no_ds = sample_standby("0").replace("wake_ds=1", "wake_ds=0");
    assert!(!eval_standby_probe(&unplugged_no_ds, "0", false, &BENGAL).0);

    // DualSense .idc (device.internal=1 on 0ce6/0e45, omitted on 0df2) and IMU.
    let ext = "0\n0\n1\n0\n0\n1\n1\n1";
    let internal = "0\n0\n1\n0\n1\n1\n1\n1";
    assert!(eval_dualsense_keylayout_and_idc(&format!("{internal}\n{ext}\n{internal}"), &BENGAL).0);
    assert!(
        !eval_dualsense_keylayout_and_idc(&format!("{internal}\n{internal}\n{internal}"), &BENGAL)
            .0
    );
    assert!(!eval_dualsense_keylayout_and_idc(&format!("{ext}\n{ext}\n{ext}"), &BENGAL).0);

    let imu = "inhibited=0\nev_count=6\nabs_count=5\nabs_state=ABS_X=-772, ABS_Y=228, ABS_Z=8381\nwake_locks=";
    assert!(eval_imu_and_sensorservice(imu, &BENGAL).0);
    assert!(!eval_imu_and_sensorservice(&imu.replace("ABS_Z=8381", "ABS_Z=0"), &BENGAL).0);
    assert!(
        !eval_imu_and_sensorservice(
            &imu.replace("wake_locks=", "wake_locks=accel_lock"),
            &BENGAL
        )
        .0
    );

    // HIDL audio / PAL / UsbAlsaManager denylist.
    assert!(eval_pal_ec_rx("handset=2\nspeaker=0").0);
    assert!(!eval_pal_ec_rx("handset=2\nspeaker=1").0);
    assert!(eval_pal_wired_low_latency("pal_headphone_ll=1\npal_headset_ll=1").0);
    assert!(!eval_pal_wired_low_latency("pal_headphone_ll=0\npal_headset_ll=1").0);
    assert!(!eval_pal_wired_low_latency("pal_headphone_ll=1\npal_headset_ll=0").0);
    assert!(eval_hidl_audio_policy(sample_bengal_audio_policy_dump()).0);
    assert!(
        !eval_hidl_audio_policy(
            &sample_bengal_audio_policy_dump().replace("AUDIO_DEVICE_IN_USB_HEADSET", "OMITTED")
        )
        .0
    );
    assert!(
        !eval_hidl_audio_policy(
            &sample_bengal_audio_policy_dump().replace(" (AUDIO_OUTPUT_FLAG_FAST)", "")
        )
        .0
    );
    for phantom in [
        "AUDIO_DEVICE_OUT_EARPIECE",
        "AUDIO_DEVICE_OUT_BLUETOOTH_SCO",
        "AUDIO_DEVICE_IN_BLUETOOTH_SCO",
        "AUDIO_DEVICE_IN_BLUETOOTH_A2DP",
        "AUDIO_DEVICE_IN_BACK_MIC",
        "AUDIO_DEVICE_OUT_AUX_DIGITAL",
    ] {
        assert!(
            !eval_hidl_audio_policy(&format!(
                "{}\n    9. \"Phantom\"; {{{phantom}, @:}}\n",
                sample_bengal_audio_policy_dump()
            ))
            .0
        );
    }
    assert!(eval_hidl_audio_flinger("primary_fast_192=1\nfast_mult=1").0);
    assert!(!eval_hidl_audio_flinger("primary_fast_192=0\nfast_mult=1").0);
    assert!(!eval_hidl_audio_flinger("primary_fast_192=1\nfast_mult=2").0);
    assert!(
        eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nds_card=3\nds_out_refs=0\nmusic_dev=speaker(2)"
        )
        .0
    );
    assert!(
        !eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nds_card=3\nds_out_refs=1\nmusic_dev=speaker(2)"
        )
        .0
    );
    assert!(
        !eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nds_card=3\nds_out_refs=0\nmusic_dev=usb_device(4000)"
        )
        .0
    );
    assert!(
        !eval_usb_dualsense_denylist(
            "usb_dump_ok=0\nds_card=\nds_out_refs=0\nmusic_dev=speaker(2)"
        )
        .0
    );
    // With Qmaster installed, DualSense USB output must remain registered for haptics (ds_out_refs >= 1)
    // while media routing still stays on speaker (not usb_device).
    assert!(
        eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nqmaster_installed=1\nds_card=3\nds_out_refs=1\nmusic_dev=speaker(2)"
        )
        .0
    );
    assert!(
        !eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nqmaster_installed=1\nds_card=3\nds_out_refs=0\nmusic_dev=speaker(2)"
        )
        .0
    );
    assert!(
        !eval_usb_dualsense_denylist(
            "usb_dump_ok=1\nqmaster_installed=1\nds_card=3\nds_out_refs=1\nmusic_dev=usb_device(4000)"
        )
        .0
    );

    // HIDL Bluetooth stack, vfat 440 firmware, and live cycle using vendor NV BD_ADDR.
    assert!(eval_bluetooth_stack(sample_bengal_bt_stack(), &BENGAL).0);
    assert!(
        !eval_bluetooth_stack(
            &sample_bengal_bt_stack().replace("hfp.ag.enabled=false", "hfp.ag.enabled=true"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_stack(
            &sample_bengal_bt_stack().replace("sw_a2dp_xml=1", "sw_a2dp_xml=0"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_stack(
            &sample_bengal_bt_stack().replace("hal_bluetooth_default", "su"),
            &BENGAL
        )
        .0
    );
    assert!(eval_bluetooth_firmware(sample_bengal_bt_fw(), &BENGAL).0);
    assert!(!eval_bluetooth_firmware(&sample_bengal_bt_fw().replace("440|", "644|"), &BENGAL).0);
    assert!(
        !eval_bluetooth_firmware(
            &sample_bengal_bt_fw().replace("bluetooth:net_bt", "bluetooth:bluetooth"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_firmware(
            &sample_bengal_bt_fw().replace("patch_size=20011", "patch_size=20010"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_firmware(
            &sample_bengal_bt_fw().replace("nvm_hdr=04650600", "nvm_hdr=02650600"),
            &BENGAL
        )
        .0
    );
    let bt_cycle = "init_state=OFF\non_state=ON\nfinal_state=OFF\naddress=XX:XX:XX:XX:12:34\n\
                    crashes_before=0\ncrashes_after=0\npatch_loaded=1\n\
                    nvm_loaded=1\nfw_build=BTFM.CMC.1.3.0-00101-QCACHROMZ-1, 32\nfdsan_errs=0";
    assert!(eval_bluetooth_live_cycle(bt_cycle, &BENGAL).0);
    assert!(
        !eval_bluetooth_live_cycle(
            &bt_cycle.replace("XX:XX:XX:XX:12:34", "00:00:00:00:00:00"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_live_cycle(
            &bt_cycle.replace("XX:XX:XX:XX:12:34", "XX:XX:XX:XX:00:00"),
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_bluetooth_live_cycle(
            &bt_cycle.replace("XX:XX:XX:XX:12:34", "02:11:22:33:12:34"),
            &BENGAL
        )
        .0
    );
    assert!(!eval_bluetooth_live_cycle(&bt_cycle.replace("XX:XX:XX:XX:12:34", "null"), &BENGAL).0);
    assert!(
        !eval_bluetooth_live_cycle(
            &bt_cycle.replace("final_state=OFF", "final_state=ON"),
            &BENGAL
        )
        .0
    );
    assert!(
        eval_bluetooth_live_cycle(
            "init_state=ON\non_state=ON\nfinal_state=ON\naddress=XX:XX:XX:XX:12:34\n\
             crashes_before=0\ncrashes_after=0",
            &BENGAL
        )
        .0
    );

    // Apps, power profile, runtime tuning, memperfd, and ThermalHAL 2.0 + BCL_VOLTAGE.
    let qhen_pkg = "PERSISTENT android.permission.MANAGE_USB: granted=true \
                    android.permission.MODIFY_AUDIO_ROUTING: granted=true \
                    android.permission.STATUS_BAR: granted=true \
                    android.permission.WRITE_SECURE_SETTINGS: granted=true";
    assert!(
        eval_qhen_app_state(
            "100",
            qhen_pkg,
            "com.qhen/.QHenKeyService",
            "Bound services: QHenKeyService",
            "com.qhen,QHenPowerThread,QHenPsLinkThrea",
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_qhen_app_state(
            "100",
            qhen_pkg,
            "com.qhen/.QHenKeyService",
            "Bound services:\nCrashed services: QHenKeyService",
            "com.qhen,QHenPowerThread,QHenPsLinkThrea",
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_qhen_app_state(
            "100",
            qhen_pkg,
            "com.qhen/.QHenKeyService",
            "Bound services: QHenKeyService",
            "com.qhen,QHenPowerThread",
            &BENGAL
        )
        .0
    );
    assert!(eval_power_profile("battery.capacity=4464.0 1900800.0 2400000.0\n55", &BENGAL).0);
    assert!(!eval_power_profile("battery.capacity=5000.0 2000000.0 2400000.0\n55", &BENGAL).0);
    assert!(eval_runtime_tuning(sample_bengal_runtime_tuning(), &BENGAL).0);
    assert!(
        !eval_runtime_tuning(
            &sample_bengal_runtime_tuning().replace("heapsize=512m", "heapsize=256m"),
            &BENGAL
        )
        .0
    );
    assert!(
        eval_bengal_perf_overrides(
            "memperfd_false=1\nmemperfd_true=0\nnode_no_cnt=0\nidx6_sup_cnt=1\n\
             anim_uncapped=1\nanim_capped=0"
        )
        .0
    );
    assert!(
        !eval_bengal_perf_overrides(
            "memperfd_false=1\nmemperfd_true=0\nnode_no_cnt=1\nidx6_sup_cnt=0\n\
             anim_uncapped=1\nanim_capped=0"
        )
        .0
    );
    assert!(
        !eval_bengal_perf_overrides(
            "memperfd_false=1\nmemperfd_true=0\nnode_no_cnt=0\nidx6_sup_cnt=1\n\
             anim_uncapped=0\nanim_capped=1"
        )
        .0
    );

    let zones = "vbat=4120\npm7250b-vbat-lvl0=4110\nquiet-therm-usr=29500\nxo-therm=29800\npa-therm0=29600\nemmc-ufs-therm=29400";
    assert!(eval_thermal_zones(zones, &BENGAL).0);
    assert!(
        !eval_thermal_zones(
            &zones.replace("pm7250b-vbat-lvl0=4110", "pm7250b-vbat-lvl0=3500"),
            &BENGAL
        )
        .0
    );
    assert!(eval_thermal_hal_status(sample_bengal_thermal_dump(), None, &BENGAL).0);
    assert!(
        !eval_thermal_hal_status(
            &sample_bengal_thermal_dump().replace("mValue=4.125", "mValue=0.0"),
            None,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_thermal_hal_status(
            &sample_bengal_thermal_dump().replace("ThermalHAL 2.0 ", "ThermalHAL AIDL 2  "),
            None,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_thermal_hal_status(
            &sample_bengal_thermal_dump().replace("mName=skin, mStatus=0", "mName=skin"),
            None,
            &BENGAL
        )
        .0
    );
    assert!(
        !eval_thermal_hal_status(
            &sample_bengal_thermal_dump().replace("mType=3, mName=skin", "mType=9, mName=skin"),
            None,
            &BENGAL
        )
        .0
    );
}

#[test]
fn mock_full_validation_wired_and_unplugged_pass() {
    let gpt = build_gpt_prefix(GPT_ATTR54_INACTIVE_SUCCESS, GPT_ATTR54_ACTIVE_SUCCESS);
    let gpt_b64 = base64::engine::general_purpose::STANDARD.encode(&gpt);

    for (hub_mode, started_awake, want_sleep, min_passed) in
        [("1", true, 0, 60), ("0", false, 1, 68)]
    {
        let events = Rc::new(MockEvents::default());
        let mut validator = Validator::with_transport(MockShell {
            platform: Platform::Bengal,
            gpt_b64: gpt_b64.clone(),
            hub_mode,
            started_awake,
            events: Rc::clone(&events),
            platform_handler: bengal_shell_response,
        });
        run_all(&mut validator).expect("run_all succeeds");
        assert_eq!(
            validator.failed, 0,
            "bengal hub_mode={hub_mode}: expected zero failed checks"
        );
        assert_eq!(
            validator.warned, 0,
            "bengal hub_mode={hub_mode}: expected zero warnings"
        );
        assert!(
            validator.passed >= min_passed,
            "bengal hub_mode={hub_mode}: expected >={min_passed} passing checks, got {}",
            validator.passed
        );
        assert_eq!(
            events.unroot_calls.get(),
            1,
            "bengal hub_mode={hub_mode}: must restore unroot"
        );
        assert_eq!(
            events.final_sleep_calls.get(),
            want_sleep,
            "bengal hub_mode={hub_mode}: sleep restore mismatch"
        );
    }

    // Unsupported device identity must abort before running checks or toggling root.
    let events = Rc::new(MockEvents::default());
    let mut validator = Validator::with_transport(MockShell {
        platform: Platform::Bengal,
        gpt_b64,
        hub_mode: "0",
        started_awake: true,
        events: Rc::clone(&events),
        platform_handler: unknown_device_shell_response,
    });
    let err = run_all(&mut validator).unwrap_err();
    assert!(
        err.to_string()
            .contains("Unsupported or incomplete device identity")
    );
    assert_eq!(validator.passed + validator.failed + validator.warned, 0);
    assert_eq!(events.unroot_calls.get(), 0);
}

#[test]
fn qmaster_recreate_lifecycle_evaluator_checks_same_process_and_zero_crashes() {
    let (ok, msg) = eval_qmaster_recreate_lifecycle("4088", "4088", "1", 0, 0);
    assert!(ok, "{msg}");
    assert!(msg.contains("same_process: true"));

    for (before, after, fg, crashes, suite_crashes) in [
        ("none", "4088", "1", 0, 0),
        ("4088", "5120", "1", 0, 0),
        ("4088", "4088", "0", 0, 0),
        ("4088", "4088", "1", 1, 0),
        ("4088", "4088", "1", 0, 1),
    ] {
        let (bad_ok, _) =
            eval_qmaster_recreate_lifecycle(before, after, fg, crashes, suite_crashes);
        assert!(
            !bad_ok,
            "expected failure for {before}->{after} fg={fg} crashes={crashes}/{suite_crashes}"
        );
    }
}
