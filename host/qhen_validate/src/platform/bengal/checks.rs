//! Bengal-specific validation probes and evaluators (HIDL audio/Bluetooth stacks, single-mic PAL
//! config, AudioFlinger FastMixer, PS Link/DualSense USB ALSA denylist, and perf XML overrides).

use std::collections::BTreeMap;

use crate::checks::{
    LineRule, SHARED_FORBIDDEN_PRIMARY_AUDIO_DEVICES, audio_flinger_fast_mixer_cmd,
    check_audio_module_tokens, check_eval, check_pslink_alsa_and_autosuspend,
    check_shared_audio_policy_modules, eval_line_rules, eval_pal_wired_low_latency, is_adb_error,
    kv_i64, kv_str, pal_wired_low_latency_awk_cmd, parse_audio_policy_modules,
    run_shell_check_table,
};
use crate::platform::DeviceProfile;
use crate::validator::{Validator, parse_i64, parse_kv_lines};

pub(super) const HIDL_BT_STACK_PROBE_CMD: &str = r#"vintf=/system/etc/vintf/manifest/qhen_bluetooth.xml
cfg=/vendor/etc/audio_policy_configuration.xml
hidl=$(lshal --neat 2>/dev/null)
hidl_found() { printf '%s\n' "$hidl" | grep -qF "$1" && echo 1 || echo 0; }
if [ -e "$cfg" ]; then
    a2dp_refs=$(awk '/<module[^>]*name="primary"/{p=1} p && /AUDIO_DEVICE_OUT_BLUETOOTH_A2DP/{c++} p && /<\/module>/{p=0} END{print c+0}' "$cfg" 2>/dev/null)
else
    a2dp_refs=-1
fi
printf 'bt_vintf=%s\nbt_aud_vintf=%s\nbt_hci_svc=%s\nbt_aud_svc=%s\nsw_a2dp_xml=%s\nprimary_a2dp_refs=%s\n' \
    "$(grep -cF '<name>android.hardware.bluetooth</name>' "$vintf" 2>/dev/null || [ -e "$vintf" ] || echo -1)" \
    "$(grep -cF '<name>android.hardware.bluetooth.audio</name>' "$vintf" 2>/dev/null || [ -e "$vintf" ] || echo -1)" \
    "$(hidl_found 'android.hardware.bluetooth@1.0::IBluetoothHci/default')" \
    "$(hidl_found 'android.hardware.bluetooth.audio@2.0::IBluetoothAudioProvidersFactory/default')" \
    "$(grep -cF 'name="bluetooth" halVersion="2.0"' "$cfg" 2>/dev/null || [ -e "$cfg" ] || echo -1)" \
    "$a2dp_refs""#;

pub(super) fn eval_hidl_bt_stack_mode(kv: &BTreeMap<String, String>) -> (bool, String) {
    let bt_vintf = kv_i64(kv, "bt_vintf", 0);
    let bt_aud_vintf = kv_i64(kv, "bt_aud_vintf", 0);
    let bt_hci_svc = kv_i64(kv, "bt_hci_svc", 0);
    let bt_aud_svc = kv_i64(kv, "bt_aud_svc", 0);
    let sw_a2dp_xml = kv_i64(kv, "sw_a2dp_xml", 0);
    (
        bt_vintf > 0 && bt_aud_vintf > 0 && sw_a2dp_xml > 0,
        format!(
            "vintf: ({bt_vintf}/{bt_aud_vintf}), \
             hidl: ({bt_hci_svc}/{bt_aud_svc}), sw_a2dp_xml: {sw_a2dp_xml}"
        ),
    )
}

/// Validates that PAL ec_rx_device uses PAL_DEVICE_OUT_HANDSET (not PAL_DEVICE_OUT_SPEAKER) on
/// handset and speaker mic inputs so speaker protection stays decoupled on HIDL PAL targets.
#[doc(hidden)]
pub fn eval_pal_ec_rx(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let handset = kv_i64(&kv, "handset", 0);
    let speaker = kv_i64(&kv, "speaker", -1);
    let ok = handset >= 2 && speaker == 0;
    (ok, format!("handset: {handset}, speaker: {speaker}"))
}

/// Validates live HIDL AudioPolicyManager module ownership (primary with STEREO_HAPTIC_AB,
/// usb with USB Headset Out/In and AUDIO_OUTPUT_FLAG_FAST, bluetooth software A2DP) and complete
/// absence of stripped phantom hardware and BT SCO ports.
#[doc(hidden)]
pub fn eval_hidl_audio_policy(dump: &str) -> (bool, String) {
    if is_adb_error(dump) {
        return (false, dump.trim().to_owned());
    }
    let modules = parse_audio_policy_modules(dump);
    let mut issues = Vec::new();

    if let Some(primary) = check_audio_module_tokens(
        &modules,
        "primary",
        &[
            "AUDIO_DEVICE_OUT_SPEAKER",
            "AUDIO_DEVICE_OUT_WIRED_HEADPHONE",
            "AUDIO_DEVICE_OUT_WIRED_HEADSET",
            "AUDIO_DEVICE_IN_BUILTIN_MIC",
            "AUDIO_DEVICE_IN_WIRED_HEADSET",
            "\"haptics output\"",
        ],
        SHARED_FORBIDDEN_PRIMARY_AUDIO_DEVICES,
        &mut issues,
    ) && !primary.contains("0x30000003")
    {
        issues.push("primary missing STEREO_HAPTIC_AB mask (0x30000003)".to_owned());
    }

    check_shared_audio_policy_modules(&modules, &[], &mut issues);

    if issues.is_empty() {
        (
            true,
            format!(
                "modules: {}, primary/usb(FAST)/bluetooth ownership ok, haptics_out ok, \
                 phantoms: 0",
                modules.len()
            ),
        )
    } else {
        (false, issues.join(", "))
    }
}

/// Validates AudioFlinger's 48 kHz / 192-frame FastMixer primary output thread and
/// af.fast_track_multiplier=1 on bengal.
#[doc(hidden)]
pub fn eval_hidl_audio_flinger(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let fast_mult = kv_str(&kv, "fast_mult", "");
    let primary_fast = kv_i64(&kv, "primary_fast_192", 0);
    let ok = fast_mult == "1" && primary_fast >= 1;
    (
        ok,
        format!("fast_mult: {fast_mult}, primary_fast_192: {primary_fast}"),
    )
}

/// Validates that UsbAlsaManager does not auto-route built-in DualSense (054c:0ce6) output.
#[doc(hidden)]
pub fn eval_usb_dualsense_denylist(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let usb_dump_ok = kv_i64(&kv, "usb_dump_ok", 0) == 1;
    let ds_card = kv_str(&kv, "ds_card", "").trim();
    let ds_out_refs = kv_i64(&kv, "ds_out_refs", -1);
    let qmaster_installed = kv_i64(&kv, "qmaster_installed", 0) == 1;
    let music_dev = kv_str(&kv, "music_dev", "").trim();
    let music_ok = !music_dev.is_empty() && !music_dev.contains("usb_device");
    let ds_out_ok = if qmaster_installed {
        ds_out_refs >= 1
    } else {
        ds_out_refs == 0
    };
    let ok = usb_dump_ok && ds_out_ok && music_ok;
    (
        ok,
        format!(
            "usb_dump_ok: {usb_dump_ok}, ds_card: {} (out_refs: {ds_out_refs}, qmaster: {qmaster_installed}), music: {}",
            if ds_card.is_empty() { "none" } else { ds_card },
            if music_dev.is_empty() {
                "missing"
            } else {
                music_dev
            },
        ),
    )
}

pub(super) fn check_hidl_audio_stack(
    validator: &mut Validator,
    _profile: &DeviceProfile,
    _kv: &BTreeMap<String, String>,
    hub_mode: &str,
    _otg_active: bool,
) {
    let ap_haptics = validator.shell(
        "cfg=/vendor/etc/audio_policy_configuration.xml; \
         grep -cF 'AUDIO_CHANNEL_OUT_STEREO_HAPTIC_AB' \"$cfg\" 2>/dev/null || [ -e \"$cfg\" ] || echo -1",
    );
    validator.check(
        "HIDL audio_policy_configuration.xml serves gaming audio XML",
        parse_i64(&ap_haptics, 0) >= 1,
        &format!("matches: {}", ap_haptics.trim()),
    );

    let pal_mic_raw = validator.shell(
        "rm_xml=/vendor/etc/resourcemanager_bengal_qrd.xml; \
         kv_xml=/vendor/etc/usecaseKvManager.xml; \
         grep -cF '0xAD00000D' \"$rm_xml\" 2>/dev/null || [ -e \"$rm_xml\" ] || echo -1; \
         grep -cF '0xAD000002' \"$kv_xml\" 2>/dev/null || [ -e \"$kv_xml\" ] || echo -1",
    );
    check_eval(
        validator,
        "Single-mic PAL graph active (0xAD00000D removed, 0xAD000002 >= 2 in usecaseKvManager.xml)",
        eval_line_rules(
            &pal_mic_raw,
            &[LineRule::EqI64(0), LineRule::MinI64(2)],
            ", ",
        ),
    );

    let pal_ll_raw = validator.shell(&pal_wired_low_latency_awk_cmd(
        "/vendor/etc/resourcemanager_bengal_qrd.xml",
    ));
    check_eval(
        validator,
        "PAL wired headphone/headset low-latency playback (PAL_STREAM_LOW_LATENCY)",
        eval_pal_wired_low_latency(&pal_ll_raw),
    );

    run_shell_check_table(
        validator,
        &[
            (
                "PAL ec_rx_device decouples speaker protection from handset/speaker mic inputs",
                r#"awk '/<in-device([ >]|$)/{blk=1; target=0; ec=0; blk_hs=0; blk_sp=0} blk && /<id>PAL_DEVICE_IN_(HANDSET|SPEAKER)_MIC<\/id>/{target=1} blk && /<ec_rx_device([ >]|$)/{ec=1} blk && ec && /PAL_DEVICE_OUT_HANDSET/{blk_hs++} blk && ec && /PAL_DEVICE_OUT_SPEAKER/{blk_sp++} blk && /<\/ec_rx_device>/{ec=0} blk && /<\/in-device>/{if (target) { hs += blk_hs; sp += blk_sp } blk=0; target=0; ec=0} END{printf "handset=%d\nspeaker=%d\n", hs+0, sp+0}' /vendor/etc/resourcemanager_bengal_qrd.xml 2>/dev/null"#,
                eval_pal_ec_rx,
            ),
            (
                "AudioPolicyManager module ownership (primary/usb(FAST)/bluetooth), haptics_out & no phantom ports",
                "dumpsys media.audio_policy",
                eval_hidl_audio_policy,
            ),
            (
                "AudioFlinger FastMixer (48 kHz/192 frames) & af.fast_track_multiplier=1",
                audio_flinger_fast_mixer_cmd(false),
                eval_hidl_audio_flinger,
            ),
        ],
    );

    if hub_mode == "0" {
        check_pslink_alsa_and_autosuspend(validator);
        let ds_raw = validator.shell(
            r#"ds_card=""
for usbid in /proc/asound/card*/usbid; do
    [ -r "$usbid" ] || continue
    case "$(tr -d '[:space:]' < "$usbid" 2>/dev/null)" in
        054c:0ce6) dir=${usbid%/usbid}; ds_card=${dir##*/card}; break ;;
    esac
done
usb_dump=$(dumpsys usb 2>/dev/null)
usb_dump_ok=0
printf '%s\n' "$usb_dump" | grep -qF 'alsa_manager={' && usb_dump_ok=1
ds_out_refs=0
if [ -n "$ds_card" ]; then
    ds_out_refs=$(printf '%s\n' "$usb_dump" | awk -v target="card=$ds_card" '/alsa_devices=/{in_a=1} in_a{for (i=1; i<=NF; i++) {if ($i==target) hit=1; if (hit && $i=="has_output=true") bad++} if (/\}/) hit=0; if (/\]/) {in_a=0; hit=0}} END{print bad+0}')
fi
music_dev=$(dumpsys audio 2>/dev/null | grep -A 8 '^- STREAM_MUSIC:' | sed -n 's/^[[:space:]]*Devices: //p' | head -n 1)
qmaster_installed=0
pm path com.playstation.qlite.qmaster >/dev/null 2>&1 && qmaster_installed=1
printf 'usb_dump_ok=%d\nds_card=%s\nds_out_refs=%s\nqmaster_installed=%d\nmusic_dev=%s\n' \
    "$usb_dump_ok" "$ds_card" "$ds_out_refs" "$qmaster_installed" "$music_dev""#,
        );
        check_eval(
            validator,
            "UsbAlsaManager DualSense (054c:0ce6) routing & STREAM_MUSIC isolation",
            eval_usb_dualsense_denylist(&ds_raw),
        );
    }
}

/// Validates bengal's patched vendor perf XMLs: perfconfigstore.xml disables memperfd,
/// targetsysnodesconfigs.xml replaces Node="no" on Idx="0x6" with Supported="no", and
/// perfboostsconfig.xml uncaps big/little CPU max frequencies (0xFFF) in animation boost 0x00001083.
#[doc(hidden)]
pub fn eval_bengal_perf_overrides(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let false_cnt = kv_i64(&kv, "memperfd_false", -1);
    let true_cnt = kv_i64(&kv, "memperfd_true", -1);
    let node_no_cnt = kv_i64(&kv, "node_no_cnt", -1);
    let idx6_sup_cnt = kv_i64(&kv, "idx6_sup_cnt", -1);
    let anim_uncapped = kv_i64(&kv, "anim_uncapped", -1);
    let anim_capped = kv_i64(&kv, "anim_capped", -1);
    let ok = false_cnt == 1
        && true_cnt == 0
        && node_no_cnt == 0
        && idx6_sup_cnt == 1
        && anim_uncapped == 1
        && anim_capped == 0;
    (
        ok,
        format!(
            "memperfd: ({false_cnt}/{true_cnt}), sysnode_0x6: (sup={idx6_sup_cnt}, node_no={node_no_cnt}), \
             anim_boost_uncapped: ({anim_uncapped}/{anim_capped})"
        ),
    )
}

pub(super) fn check_perf_overrides(validator: &mut Validator) {
    run_shell_check_table(
        validator,
        &[(
            "Vendor perf XMLs (memperfd disabled, targetsysnodes 0x6 Supported=\"no\", animation boost uncapped)",
            r#"pcs=/vendor/etc/perf/perfconfigstore.xml
snc=/vendor/etc/perf/targetsysnodesconfigs.xml
pbc=/vendor/etc/perf/perfboostsconfig.xml
gc() { grep -cE "$1" "$2" 2>/dev/null || [ -e "$2" ] || echo -1; }
pbc_flat=$(tr '\n' ' ' < "$pbc" 2>/dev/null)
printf 'memperfd_false=%s\nmemperfd_true=%s\nnode_no_cnt=%s\nidx6_sup_cnt=%s\nanim_uncapped=%s\nanim_capped=%s\n' \
    "$(gc 'Name="vendor\.debug\.enable\.memperfd"[[:space:]]+Value="false"' "$pcs")" \
    "$(gc 'Name="vendor\.debug\.enable\.memperfd"[[:space:]]+Value="true"' "$pcs")" \
    "$(gc 'Node="no"' "$snc")" \
    "$(gc '<SysNode[[:space:]]+Idx="0x6"[[:space:]]+Supported="no"' "$snc")" \
    "$(printf '%s' "$pbc_flat" | grep -cE 'Id="0x00001083"[^>]*Target="bengal"[^>]*Resources="0x40804000,[[:space:]]*0xFFF,[[:space:]]*0x40804100,[[:space:]]*0xFFF')" \
    "$(printf '%s' "$pbc_flat" | grep -cE 'Id="0x00001083"[^>]*Target="bengal"[^>]*Resources="0x40804000,[[:space:]]*2016')" "#,
            eval_bengal_perf_overrides,
        )],
    );
}
