use std::cell::Cell;
use std::rc::Rc;

use anyhow::Result;
use qhen_gpt::INACTIVE_TYPE_GUID;
use qhen_sys::Platform;
use qhen_testutil::gpt::{GptPartSpec, GptTable};
use qhen_validate::platform::DeviceProfile;
use qhen_validate::validator::ValidatorTransport;

pub const SAMPLE_SHA256: &str = "176a683e939038ba2de55166ae554094ceee7f29ccf3768dbb92d155fa324023";

pub fn sample_input_dump_for_bus(bus_hex: &str, fuzz: i64, flat: i64, is_external: &str) -> String {
    let flat_norm = flat as f64 / 127.5;
    let fuzz_norm = fuzz as f64 / 127.5;
    format!(
        "Event Hub State:\n\
         \x20   27: Sony Interactive Entertainment Wireless Controller\n\
         \x20     Classes: KEYBOARD | GAMEPAD | JOYSTICK | VIBRATOR | BATTERY | LIGHT\n\
         \x20     Identifier: bus=0x{bus_hex}, vendor=0x054c, product=0x0ce6, version=0x8100\n\
         \x20     KeyLayoutFile: /system/usr/keylayout/Vendor_054c_Product_0ce6.kl\n\
         \x20     ConfigurationFile: /system/usr/idc/Vendor_054c_Product_0ce6.idc\n\
         \x20   28: Sony Interactive Entertainment Wireless Controller Motion Sensors\n\
         \x20     Classes: SENSOR | BATTERY | LIGHT\n\
         \x20     Identifier: bus=0x{bus_hex}, vendor=0x054c, product=0x0ce6, version=0x8100\n\
         \x20     ConfigurationFile: /system/usr/idc/Vendor_054c_Product_0ce6.idc\n\
         \x20     AbsState: ABS_X=-772, ABS_Y=228, ABS_Z=8381, ABS_RX=-61, ABS_RY=252, ABS_RZ=0\n\
         \x20   99: DualSense Wireless Controller\n\
         \x20     Classes: KEYBOARD | GAMEPAD | JOYSTICK | VIBRATOR\n\
         \x20     Identifier: bus=0x0005, vendor=0x054c, product=0x0ce6, version=0x8100\n\
         \x20     KeyLayoutFile: /system/usr/keylayout/Vendor_054c_Product_0ce6.kl\n\
         \x20     ConfigurationFile: /system/usr/idc/Vendor_054c_Product_0ce6.idc\n\
         Input Reader State:\n\
         \x20 Device 21: Sony Interactive Entertainment Wireless Controller Motion Sensors\n\
         \x20   EventHub Devices: [ 28 27 ]\n\
         \x20   {is_external}\n\
         \x20   KeyboardType: 1\n\
         \x20   Vibrator Input Mapper:\n\
         \x20     Vibrating: false\n\
         \x20   Joystick Input Mapper:\n\
         \x20     Axes:\n\
         \x20       RZ: min=-1.00000, max=1.00000, flat={flat_norm:.5}, fuzz={fuzz_norm:.5}, resolution=0.00000\n\
         \x20         rawAxis=4, rawMin=0, rawMax=255, rawFlat={flat}, rawFuzz={fuzz}, rawResolution=0\n\
         \x20       Z: min=-1.00000, max=1.00000, flat={flat_norm:.5}, fuzz={fuzz_norm:.5}, resolution=0.00000\n\
         \x20         rawAxis=3, rawMin=0, rawMax=255, rawFlat={flat}, rawFuzz={fuzz}, rawResolution=0\n\
         \x20       Y: min=-1.00000, max=1.00000, flat={flat_norm:.5}, fuzz={fuzz_norm:.5}, resolution=0.00000\n\
         \x20         rawAxis=1, rawMin=0, rawMax=255, rawFlat={flat}, rawFuzz={fuzz}, rawResolution=0\n\
         \x20       X: min=-1.00000, max=1.00000, flat={flat_norm:.5}, fuzz={fuzz_norm:.5}, resolution=0.00000\n\
         \x20         rawAxis=0, rawMin=0, rawMax=255, rawFlat={flat}, rawFuzz={fuzz}, rawResolution=0\n\
         \x20   Sensor Input Mapper:\n\
         \x20     Sensors:\n\
         \x20       GYROSCOPE\n\
         \x20         power: 0.800000\n\
         \x20       ACCELEROMETER\n\
         \x20         power: 1.500000\n\
         \x20 Device 50: DualSense Wireless Controller\n\
         \x20   EventHub Devices: [ 99 ]\n\
         \x20   IsExternal: true\n\
         \x20 Device -1: Virtual\n\
         \x20   EventHub Devices: [ -1 ]\n\
         \x20   IsExternal: false\n"
    )
}

pub fn sample_fw_rro() -> &'static str {
    concat!(
        "config_disableUsbPermissionDialogs=true\n",
        "config_supportAutoRotation=false\n",
        "config_useCurrentRotationOnRotationLockChange=true\n",
        "config_safe_media_volume_enabled=false\n",
        "config_voice_capable=false\n",
        "config_mobile_data_capable=false\n",
        "config_sms_capable=false\n",
        "config_cellBroadcastAppLinks=false\n",
        "config_telephony5gNonStandalone=false\n",
        "config_telephony5gStandalone=false\n",
        "config_supportAudioSourceUnprocessed=true\n",
        "config_autoPowerModeUseMotionSensor=false\n",
        "config_flipToScreenOffEnabled=false\n",
        "config_dozeAlwaysOnDisplayAvailable=false\n",
        "config_automatic_brightness_available=false\n",
        "config_unplugTurnsOnScreen=true\n",
        "config_dreamsSupported=false\n",
        "config_dreamsEnabledByDefault=false\n",
        "config_dozeComponent=empty\n",
        "config_dreamsDefaultComponent=empty\n",
        "config_mainDisplayShape=empty\n",
        "rounded_corner_radius=0.0dip\n",
        "config_screenBrightnessSettingMinimum=1\n",
        "config_screenBrightnessSettingMinimumFloat=0.001\n",
        "config_screenBrightnessSettingMaximumFloat=1.0\n",
        "config_screenBrightnessSettingDefaultFloat=0.4\n",
        "networkAttributes=wifi,1,1,1,-1,true bluetooth,7,7,2,-1,true ethernet,9,9,9,-1,true\n",
        "config_statusBarIcons=vpn bluetooth ps_link__external camera wifi battery\n",
    )
}

pub fn sample_standby(hub_mode: &str) -> String {
    let (off_hub, off_ssusb, off_rt, off_ds, susp_after, wake_pslink) = if hub_mode == "1" {
        ("1", "1", "active", "1", "10", "0")
    } else {
        ("0", "0", "suspended", "0", "12", "1")
    };
    format!(
        "susp_before=10\nsusp_after={susp_after}\nfail_before=2\nfail_after=2\n\
         off_hub={off_hub}\noff_ssusb={off_ssusb}\noff_ssusb_rt={off_rt}\n\
         off_screen_on=0\noff_hub_state=sleep\noff_ds={off_ds}\n\
         wake_hub=1\nwake_screen_on=1\nwake_hub_state=on\nwake_ds=1\n\
         wake_ff=107030000 0\nwake_pslink={wake_pslink}\n\
         lb_before=140,0,220\nlb_after=140,0,220\n\
         ip_before=172.20.10.4/28\nip_off=172.20.10.4/28\n\
         wl_link=wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP\n\
         wl_stat=Wifi is enabled\n"
    )
}

pub fn sample_unroot_ctrl() -> &'static str {
    concat!(
        "lb_before=140,0,220\nmm_before=0\nhs_before=on\n",
        "rc_prop_lb=1\nrc_prop_mm=1\nrc_prop_hs=1\n",
        "rc_sys_lb=1\nrc_sys_mm=1\nrc_sys_sleep=1\nrc_sys_cl=1\n",
        "rc_hub_pwr=1\nrc_hub_all=1\n",
        "lb_after=140,0,220\nmm_after=0\nhs_after=on\n",
    )
}

pub fn sample_restricted_modes() -> &'static str {
    concat!(
        "dir|755|/sys/devices/platform/soc/soc:qcom,usb-hub-data\n",
        "file|644|/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubAllPowerCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbIntCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/detectShow\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/devCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/extCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubResetCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyConnCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyIntCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyResetCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/vbusCtrl\n",
        "file|664|/sys/devices/platform/soc/soc:qcom,usb-hub-data/wakesleepCtrl\n",
        "file|664|/sys/class/power_supply/battery/charge_control_limit\n",
        "file|444|/sys/class/backlight/panel0-backlight/max_brightness\n",
    )
}

pub fn sample_wifi_rro_cfg() -> &'static str {
    concat!(
        "config_wifi6ghzSupport=false\n",
        "config_wifiSoftap6ghzSupported=false\n",
        "config_wifiSoftapHeSuBeamformeeSupported=false\n",
        "config_wifiSoftapHeSuBeamformerSupported=false\n",
        "config_wifiSoftapIeee80211axSupported=false\n",
        "config_wifiDelayDisconnectOnImsLostMs=0\n",
        "ipa_zero=1\nipa_total=1\nfwlog_zero=1\nfwlog_total=1\n",
    )
}

pub fn sample_bengal_display_panel() -> &'static str {
    concat!(
        "ro.surface_flinger.has_HDR_display=false\n",
        "vendor.display.enable_hdr10_gpu_target=0\n",
        "persist.sys.sf.color_mode=0\n",
        "vendor.display.enable_rounded_corner=0\n",
        "vendor.display.enable_qsync_idle=0\n",
        "ro.surface_flinger.use_content_detection_for_refresh_rate=false\n",
        "display_info=DisplayDeviceInfo{\"Built-in Screen\": 1080 x 1920, fps=60.000004, \
         supportedHdrTypes=[], colorMode 0, supportedColorModes [0], \
         HdrCapabilities{mSupportedHdrTypes=[]}, density 280, \
         brightnessMinimum 0.001, brightnessMaximum 1.0, brightnessDefault 0.4}\n",
    )
}

pub fn build_gpt_prefix(attr_a: u8, attr_b: u8) -> Vec<u8> {
    let mut active_guid = [0_u8; 16];
    active_guid[0] = 0x11;
    let parts = [
        GptPartSpec::new("boot_a", 10, 10, INACTIVE_TYPE_GUID, attr_a),
        GptPartSpec::new("boot_b", 20, 10, active_guid, attr_b),
    ];
    GptTable::build(4096, 100, 16, &parts).to_primary_prefix(16 * 4096)
}

#[derive(Default)]
pub struct MockEvents {
    pub unroot_calls: Cell<usize>,
    pub final_sleep_calls: Cell<usize>,
}

pub struct MockShell {
    pub platform: Platform,
    pub gpt_b64: String,
    pub hub_mode: &'static str,
    pub started_awake: bool,
    pub events: Rc<MockEvents>,
    pub platform_handler: fn(&str, &DeviceProfile, &str) -> Option<String>,
}

impl ValidatorTransport for MockShell {
    fn wait_device(&self) -> Result<()> {
        Ok(())
    }

    fn connect_root(&self) -> Result<bool> {
        Ok(true)
    }

    fn unroot(&self) {
        self.events
            .unroot_calls
            .set(self.events.unroot_calls.get() + 1);
    }

    fn shell(&self, cmd: &str) -> String {
        let profile = DeviceProfile::for_platform(self.platform);
        if let Some(reply) = (self.platform_handler)(cmd, profile, self.hub_mode) {
            return reply;
        }
        if cmd.contains("vendor_device=%s") {
            return format!("vendor_device={}", self.platform.vendor_device());
        }
        if cmd == "id" {
            return "uid=2000(shell) gid=2000(shell)".to_owned();
        }
        if cmd == "input keyevent 223 >/dev/null 2>&1" {
            self.events
                .final_sleep_calls
                .set(self.events.final_sleep_calls.get() + 1);
            return String::new();
        }
        if cmd.contains("adb_root=%s") {
            let wake = if self.started_awake {
                "Awake"
            } else {
                "Asleep"
            };
            return format!("uid=2000(shell)\nadb_root=0\nwakefulness={wake}");
        }
        if cmd.contains("rc_prop_lb=") {
            return sample_unroot_ctrl().to_owned();
        }
        if cmd.contains("qhen_active=%s") {
            return format!(
                "qhen_active=true\nslot_suffix=_b\nsys.boot_completed=1\n\
                 selinux_enforce=1\nusb_hub_power_ctrl={}\n",
                self.hub_mode
            );
        }
        if cmd.contains("lightbar_rgb=%s") {
            return "lightbar_rgb=140,0,220\nmic_muted=0".to_owned();
        }
        if cmd.contains("plat_mac_permissions.xml") {
            return "1\nenforce".to_owned();
        }
        if cmd.contains("charge_control_limit") {
            return sample_restricted_modes().to_owned();
        }
        if cmd.contains("/dev/block/by-name/boot_a") {
            return self.gpt_b64.clone();
        }
        if cmd.contains("boot-once-guard") {
            return "0".to_owned();
        }
        if cmd.contains("update_verifier") {
            return "1\n0".to_owned();
        }
        if cmd.contains(".qhen_validate_$$") {
            return "mount=/dev/block/dm-51 /data f2fs rw,seclabel,noatime 0 0\n\
                    io=ok\nusage=1G/5G (20%, avail 4G)"
                .to_owned();
        }
        if cmd.contains("sqlite_log_prop") {
            // Require a trailing space so fixed-string grep does not match surfaceflinger.
            assert!(cmd.contains("'(allow untrusted_app_all su '"));
            assert!(cmd.contains("'(allow appdomain su '"));
            return "1\n0\n1\n0\n0\n1\n1\n3\n1\n0\n1\n1\n1\n0\n1\n1\n1".to_owned();
        }
        if cmd.contains("plat_sepolicy_and_mapping.sha256") {
            let nodes = profile.qhen_sysfs_attr_count + 1;
            return format!(
                "stored_sha={SAMPLE_SHA256}\ncil_sha={SAMPLE_SHA256}\nqhen_nodes={nodes}\nbad_qhen=\n\
                 ctx_lb=u:object_r:qhen_ctrl_prop:s0\nctx_mm=u:object_r:qhen_ctrl_prop:s0\n\
                 ctx_hs=u:object_r:qhen_ctrl_prop:s0\nctx_hw_rev=u:object_r:vendor_psn_prop:s0"
            );
        }
        if cmd.starts_with("ls -ldZ /persist") {
            return "lrw-r--r-- 1 root root u:object_r:rootfs:s0 /persist -> /mnt/vendor/persist"
                .to_owned();
        }
        if cmd.contains("shadowed_mounts=") {
            return "product=/system/product\nsystem_ext=/system/system_ext\n\
                    adbd=/apex/com.android.adbd/bin/adbd\nshadowed_mounts=0"
                .to_owned();
        }
        if cmd.contains("vboot=%s") {
            return format!(
                "vboot=yellow\nverity=enforcing\ndisplay=BP1A.250405.005.C1\n\
                 device={}\nsrc_order=odm,vendor,product,system_ext,system\n\
                 sec_patch=2026-09-05\nvendor_patch=2026-09-05\npids=",
                self.platform.vendor_device()
            );
        }
        if cmd.contains("check_bad lightbar invalid") {
            return "tested=5\naccepted=\nmutated=\nclamped=255,0,128\nclamp_restored=1\nlegacy=absent"
                .to_owned();
        }
        if cmd.contains("ro.adb.secure") {
            return "ro.secure=1\nro.adb.secure=1\nro.debuggable=1\nro.oem_unlock_supported=0\n\
                    persist.debug.dalvik.vm.jdwp.enabled=0\nro.ota.allow_downgrade=1\n\
                    persist.logd.logpersistd=\npersist.sys.usb.config=adb"
                .to_owned();
        }
        if cmd.contains("services.art") {
            return String::new();
        }
        if cmd.contains("/system_ext/priv-app/ota_package/psw") {
            return "version=0x0206\nbin_bytes=249856\nauth_bytes=532".to_owned();
        }
        if cmd.starts_with("for pair in ") {
            return profile
                .bind_mounts()
                .map(|spec| format!("{}|1|1|{}|{}", spec.target, spec.mode, spec.context))
                .collect::<Vec<_>>()
                .join("\n");
        }
        if cmd.contains("qhen_empty_vintf_manifest.xml") {
            let count =
                profile.masked_vintf_fragments().count() + profile.masked_vendor_apps().len();
            return format!("1\n1\nchecked:{count}");
        }
        if cmd.contains("IGatekeeper/default") {
            assert!(cmd.contains(profile.vendor_vintf_manifest));
            return format!(
                "gk_manifest=1\nstripped_hits=0\ngk_svc=found\nchecked_hals={}\n\
                 leaked_hals=\nhidl_alloc=1\nhidl_mgr=1\nhidl_token=1\nhidl_mem=2",
                profile.absent_aidl_hal_count()
            );
        }
        if cmd.contains("def_user_rotation") {
            return "density=280\nbootanim=ORIENTATION_90\ndef_rot=1\ndef_accel=false\nconsole_bt=\n\
                    home=com.android.launcher3/.uioverrides.QuickstepLauncher\n\
                    qs_tiles=internet,bt,custom(com.qhen/.PsLinkTileService),custom(com.qhen/.LightBarTileService),dnd\n\
                    mic_dot=null"
                .to_owned();
        }
        if cmd.contains("wait_settle()") {
            return "orig_setting=100\norig_bl=1603\nmax_bl=4095\nmin_bl=4\n\
                    restored_setting=100\nrestored_bl=1603"
                .to_owned();
        }
        if cmd.contains("cfg_fixed=%s") {
            return "cfg_fixed=3\nuser_rot=1\naccel_rot=0\n\
                    wm_disp=cur=1920x1080 mCurrentRotation=ROTATION_90 \
                    mUserRotationMode=USER_ROTATION_LOCKED mUserRotation=ROTATION_90 \
                    mFixedToUserRotation=true"
                .to_owned();
        }
        if cmd.starts_with("dumpsys window displays") {
            return "cur=1920x1080 mCurrentRotation=ROTATION_90 \
                    mUserRotationMode=USER_ROTATION_LOCKED mUserRotation=ROTATION_90 \
                    mFixedToUserRotation=true"
                .to_owned();
        }
        if cmd.contains("QS_TILE_PREFERENCES") {
            return "resolved=com.qhen/.QsTilePreferencesActivity\n\
                    orig_top=com.android.launcher3/.uioverrides.QuickstepLauncher\n\
                    after_lightbar=com.android.launcher3/.uioverrides.QuickstepLauncher\n\
                    after_pslink=com.qhen/.PsLinkActivity\n\
                    after_back=com.android.launcher3/.uioverrides.QuickstepLauncher"
                .to_owned();
        }
        if cmd.contains("mGlobalConfiguration=") {
            return "mGlobalConfiguration={1.0 ?mcc?mnc -keyb/}\n\
                    com.android.inputmethod.latin/.LatinIME"
                .to_owned();
        }
        if cmd.contains("active_hw_conn=") {
            return "active_hw_conn=0\nhotword_rec=0\nst_enrolled=0\nst_active=0".to_owned();
        }
        if cmd.contains("config_disableUsbPermissionDialogs") {
            return sample_fw_rro().to_owned();
        }
        if cmd.contains("quick_settings_tiles_default") {
            return "privapp=1\ndoze=false\n\
                    default_tiles=internet,bt,custom(com.qhen/.PsLinkTileService),custom(com.qhen/.LightBarTileService),dnd"
                .to_owned();
        }
        if cmd.contains("snd_usb_audio/parameters/vid") {
            return "-1,-1,-1,-1\n-1,-1,-1,-1\nY,Y,Y,Y".to_owned();
        }
        if cmd.contains("[Ff]ailed") {
            return "0".to_owned();
        }
        if cmd.contains("fts_log_level") {
            return "level=log level:0\nqhen_seen=1\ntotal=2\nafter=0".to_owned();
        }
        if cmd == "ls -l /dev/dualsense 2>/dev/null" {
            assert!(!(profile.dualsense.behind_usb_hub && self.hub_mode == "1"));
            return "crw-rw-rw- 1 system system 509, 0 /dev/dualsense".to_owned();
        }
        if cmd == "dumpsys input" {
            return sample_input_dump_for_bus(profile.dualsense.bus_hex, 0, 4, "IsExternal: false");
        }
        if cmd.contains("multi_intensity") {
            assert!(cmd.contains(&format!("*{}:054C:*", profile.dualsense.hid_bus_upper)));
            return "orig_sys=140,0,220\ntest_rgb=12,34,56\nafter_sys=12,34,56\n\
                    after_led=12 34 56\nrestored_sys=140,0,220\nrestored_led=140 0 220"
                .to_owned();
        }
        if cmd.contains("init.svc.audioserver") {
            assert!(cmd.contains(&format!("init.svc.{}", profile.audio_hal_service)));
            return "running\nrunning\ntrue".to_owned();
        }
        if cmd.contains("audio.safemedia.bypass") {
            return "bypass=true\nDevices: speaker(2)\n\
                    mSafeMediaVolumeState=SAFE_MEDIA_VOLUME_DISABLED"
                .to_owned();
        }
        if cmd.contains("tap_mute()") {
            assert!(!(profile.dualsense.behind_usb_hub && self.hub_mode == "1"));
            return "evdev=/dev/input/event8\nsys0=0\napi0=false\nsys1=1\nprop1=1\n\
                    api1=true\nsys2=0\nprop2=0\napi2=false"
                .to_owned();
        }
        if cmd.contains("config_wifi6ghzSupport") {
            assert!(cmd.contains(profile.wcnss_cfg_path));
            return sample_wifi_rro_cfg().to_owned();
        }
        if cmd.contains("susp_before=") {
            assert!(cmd.contains(profile.ssusb_device));
            let mut out = sample_standby(self.hub_mode);
            if profile.dualsense.behind_usb_hub && self.hub_mode == "1" {
                out = out
                    .replace("wake_ds=1", "wake_ds=0")
                    .replace("wake_ff=107030000 0", "wake_ff=");
            }
            return out;
        }
        if cmd.contains("sleep 0.9") {
            assert!(cmd.contains(profile.ssusb_device));
            return "off_hub=0\noff_rt=suspended\noff_screen_on=0\noff_hub_state=sleep\n\
                    off_ds=0\nwake_hub=1\nwake_ds=1"
                .to_owned();
        }
        if cmd.contains("dumpsys deviceidle") {
            return "mDeepEnabled=true\nmLightEnabled=true".to_owned();
        }
        if cmd == "getprop ro.build.version.release" {
            return "15".to_owned();
        }
        if cmd.contains("fw_enabled=") {
            return "com.qhen=package:/system/priv-app/QHen/QHen.apk\n\
                    android.overlay.qhen=package:/system/product/overlay/QHenFrameworksOverlay.apk\n\
                    com.android.providers.settings.overlay.qhen=package:/system/product/overlay/QHenSettingsProviderOverlay.apk\n\
                    com.android.systemui.overlay.qhen=package:/system/product/overlay/QHenSystemUIOverlay.apk\n\
                    com.google.android.wifi.resources.overlay.qhen=package:/system/product/overlay/QHenWifiOverlay.apk\n\
                    fw_enabled=1\nsp_enabled=1\nsysui_enabled=1\nwifi_enabled=1\n\
                    idmap_files=4\nidmap_warns=0\nretired_overlays="
                .to_owned();
        }
        if cmd.starts_with("pidof com.qhen") {
            return "999".to_owned();
        }
        if cmd == "dumpsys package com.qhen" {
            return "PERSISTENT \
                    android.permission.MANAGE_USB: granted=true \
                    android.permission.MODIFY_AUDIO_ROUTING: granted=true \
                    android.permission.STATUS_BAR: granted=true \
                    android.permission.WRITE_SECURE_SETTINGS: granted=true"
                .to_owned();
        }
        if cmd.contains("enabled_accessibility_services") {
            return "com.qhen/.QHenKeyService".to_owned();
        }
        if cmd.contains("Bound services") {
            return "Bound services:{Service[com.qhen/.QHenKeyService]}\nCrashed services:{}"
                .to_owned();
        }
        if cmd.starts_with("ps -AZ") {
            return "com.qhen=u:r:platform_app:s0".to_owned();
        }
        if cmd.contains("stat_after_uevent=") {
            return "qhen_uid=10142\nqhen_gid=10142\n\
                    qhen_ctx=u:r:platform_app:s0:c512,c768\n\
                    node_ctx=u:object_r:vendor_sysfs_battery_supply:s0\n\
                    dir_ctx=u:object_r:vendor_sysfs_battery_supply:s0\n\
                    file_perms=2,3,19,5\nfile_av=40016\ndir_perms=29\ndir_av=10000010\n\
                    stat_before=664:1000:10142\nstat_after_uevent=664:1000:10142\n\
                    ia_hit=1\norig=80\ntest_val=90\nafter=90\nrestored=80\n\
                    sum_orig=Result: Bundle[{com.android.settings.summary=80% (recommended)}]\n\
                    sum_after=Result: Bundle[{com.android.settings.summary=90%}]\n\
                    sum_restored=Result: Bundle[{com.android.settings.summary=80% (recommended)}]"
                .to_owned();
        }
        if cmd.contains("hiddenapi-package-whitelist.xml") {
            return "1\n0\n1".to_owned();
        }
        if cmd.contains("services_oat_files=") {
            return "svc=stopped\nboottime=15956192233\ncom.qhen=speed\n\
                    com.android.launcher3=speed-profile\ncom.android.settings=speed-profile\n\
                    services_oat_files=3\nservices_prof_err=0"
                .to_owned();
        }
        if cmd.contains("scaling_governor") {
            return "policy0=walt\npolicy4=walt".to_owned();
        }
        if cmd.contains("qhen_unavailable_features.xml") {
            return "1\nchecked:55".to_owned();
        }
        if cmd.contains("qhen_features.xml") {
            return "1".to_owned();
        }
        if cmd.contains("config.disable_cameraservice") {
            return "noril=yes\ncarrier=wifi-only\ndisable_cam=true\nuvc=false\ncam_rc_absent=1"
                .to_owned();
        }
        if cmd.contains("wait_for_prop vendor.all.modules.ready") {
            assert!(cmd.contains(&format!("init.svc.{}", profile.thermal.hal_service)));
            return "1\nrunning\nrunning".to_owned();
        }
        if cmd.contains("getAndUpdateTemperatureSamples") {
            return "0".to_owned();
        }
        String::new()
    }
}
