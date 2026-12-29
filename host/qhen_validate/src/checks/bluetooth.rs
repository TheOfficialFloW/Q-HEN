//! Bluetooth HCI and audio HAL, QCA firmware TLV, BD_ADDR, and live power-cycle checks.

use super::{check_eval, eval_expected_kv, is_adb_error, kv_i64, kv_str};
use crate::adb::LONG_SHELL_TIMEOUT;
use crate::platform::DeviceProfile;
use crate::validator::{Validator, parse_kv_lines};

// QCA Bluetooth firmware TLV header: 1-byte type tag followed by a 24-bit LE payload length.
const BT_TLV_HEADER_LEN: u64 = 4;

const SHARED_BT_PROFILE_PROPS: &[(&str, &str)] = &[
    ("bluetooth.profile.a2dp.source.enabled", "true"),
    ("bluetooth.profile.avrcp.target.enabled", "true"),
    ("bluetooth.profile.hfp.ag.enabled", "false"),
    ("bluetooth.profile.hid.device.enabled", "true"),
    ("bluetooth.profile.hid.host.enabled", "true"),
    ("bluetooth.profile.opp.enabled", "true"),
    ("bluetooth.profile.pan.nap.enabled", "true"),
    ("bluetooth.profile.pan.panu.enabled", "true"),
    ("bluetooth.profile.bas.client.enabled", "true"),
];

fn parse_hex_bytes<const LEN: usize>(hex: &str) -> Option<[u8; LEN]> {
    let trimmed = hex.trim();
    if trimmed.len() != LEN * 2 {
        return None;
    }
    let mut out = [0_u8; LEN];
    for (idx, slot) in out.iter_mut().enumerate() {
        let slice = trimmed.get(idx * 2..idx * 2 + 2)?;
        *slot = u8::from_str_radix(slice, 16).ok()?;
    }
    Some(out)
}

/// Validates a 4-byte QCA TLV header (hex) against the expected type tag and actual file length.
fn validate_qca_tlv(hdr_hex: &str, file_size: i64, expected_type: u8) -> bool {
    let Some(hdr) = parse_hex_bytes::<4>(hdr_hex) else {
        return false;
    };
    if hdr[0] != expected_type || file_size <= BT_TLV_HEADER_LEN as i64 {
        return false;
    }
    let payload_len = u64::from(hdr[1]) | (u64::from(hdr[2]) << 8) | (u64::from(hdr[3]) << 16);
    payload_len + BT_TLV_HEADER_LEN == file_size as u64
}

/// Validates a redacted ("XX:XX:XX:XX:12:34") BD_ADDR from dumpsys bluetooth_manager.
fn is_valid_reported_bdaddr(reported: &str) -> bool {
    let Some(suffix) = reported.trim().strip_prefix("XX:XX:XX:XX:") else {
        return false;
    };
    let Some((high, low)) = suffix.split_once(':') else {
        return false;
    };
    let is_upper_hex_octet = |part: &str| {
        part.len() == 2
            && part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
    };
    is_upper_hex_octet(high) && is_upper_hex_octet(low) && !(high == "00" && low == "00")
}

/// Validates the target's Bluetooth HCI and audio HAL stack, HAL SELinux domain,
/// software A2DP offload override, profile properties, and classic Bluetooth feature flag.
#[doc(hidden)]
pub fn eval_bluetooth_stack(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    let (profiles_ok, profile_mismatches, kv) = eval_expected_kv(raw, SHARED_BT_PROFILE_PROPS);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }

    let offload = kv_str(&kv, "offload", "");
    let bt_svc = kv_str(&kv, "bt_svc", "");
    let bt_hal_ctx = kv_str(&kv, "bt_hal_ctx", "");
    let bt_vintf = kv_i64(&kv, "bt_vintf", 0);
    let bt_aud_vintf = kv_i64(&kv, "bt_aud_vintf", 0);
    let bt_hci_svc = kv_i64(&kv, "bt_hci_svc", 0);
    let bt_aud_svc = kv_i64(&kv, "bt_aud_svc", 0);
    let bt_feat = kv_i64(&kv, "bt_feat", 0);
    let primary_a2dp_refs = kv_i64(&kv, "primary_a2dp_refs", -1);
    let ctx_ok = bt_hal_ctx == "u:r:hal_bluetooth_default:s0";

    let (mode_ok, mode_note) = (profile.bluetooth.eval_stack_mode)(&kv);

    let ok = offload == "true"
        && bt_svc == "running"
        && ctx_ok
        && bt_vintf > 0
        && bt_aud_vintf > 0
        && bt_hci_svc == 1
        && bt_aud_svc == 1
        && bt_feat == 1
        && primary_a2dp_refs == 0
        && mode_ok
        && profiles_ok;
    let prof_note = if profile_mismatches.is_empty() {
        "ok".to_owned()
    } else {
        format!("[{}]", profile_mismatches.join(", "))
    };
    (
        ok,
        format!(
            "offload_disabled: {offload}, svc: {bt_svc}, ctx: {bt_hal_ctx}, {mode_note}, \
             bt_feat: {bt_feat}, primary_a2dp_refs: {primary_a2dp_refs}, \
             profiles: {prof_note}"
        ),
    )
}

/// Validates /dev/ttyHS0 ownership, /data/vendor/bluetooth permissions, and QCA TLV firmware
/// framing, file mode, and SELinux labels.
#[doc(hidden)]
pub fn eval_bluetooth_firmware(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let bt_cfg = &profile.bluetooth;
    let kv = parse_kv_lines(raw);
    let uart = kv_str(&kv, "uart", "");
    let bt_dir = kv_str(&kv, "bt_dir", "");
    let patch_meta = kv_str(&kv, "patch_meta", "");
    let patch_size = kv_i64(&kv, "patch_size", -1);
    let patch_hdr = kv_str(&kv, "patch_hdr", "");
    let nvm_meta = kv_str(&kv, "nvm_meta", "");
    let nvm_size = kv_i64(&kv, "nvm_size", -1);
    let nvm_hdr = kv_str(&kv, "nvm_hdr", "");

    let uart_ok = uart == bt_cfg.uart_meta;
    let dir_ok = bt_dir == "770|bluetooth:bluetooth|u:object_r:vendor_bt_data_file:s0";
    let want_fw_meta = format!(
        "{}|u:object_r:bt_firmware_file:s0",
        bt_cfg.firmware_file_mode
    );
    let patch_meta_ok = patch_meta == want_fw_meta;
    let nvm_meta_ok = nvm_meta == want_fw_meta;
    // Type 0x01 is QCA RAM patch TLV; 0x04 is merged multi-subsystem NVM TLV.
    let patch_tlv_ok = validate_qca_tlv(patch_hdr, patch_size, 0x01);
    let nvm_tlv_ok = validate_qca_tlv(nvm_hdr, nvm_size, 0x04);

    let ok = uart_ok && dir_ok && patch_meta_ok && nvm_meta_ok && patch_tlv_ok && nvm_tlv_ok;
    (
        ok,
        format!(
            "uart_ok: {uart_ok} ({uart}), dir_ok: {dir_ok}, \
             patch_tlv: {patch_tlv_ok} ({patch_size} B, meta_ok: {patch_meta_ok}), \
             nvm_tlv: {nvm_tlv_ok} ({nvm_size} B, meta_ok: {nvm_meta_ok})"
        ),
    )
}

/// Validates a live Bluetooth enable/firmware-download/disable cycle (when initially OFF) or
/// healthy active state without disrupting paired devices (when initially ON).
#[doc(hidden)]
pub fn eval_bluetooth_live_cycle(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let init_state = kv_str(&kv, "init_state", "");
    let on_state = kv_str(&kv, "on_state", "");
    let final_state = kv_str(&kv, "final_state", "");
    let addr = kv_str(&kv, "address", "");
    let crashes_before = kv_i64(&kv, "crashes_before", -1);
    let crashes_after = kv_i64(&kv, "crashes_after", -1);
    let addr_ok = is_valid_reported_bdaddr(addr);
    let crashes_ok = crashes_before == 0 && crashes_after == 0;

    if init_state == "ON" {
        let ok = on_state == "ON" && final_state == "ON" && addr_ok && crashes_ok;
        return (
            ok,
            format!(
                "already_on: true (kept enabled), addr: {addr} (valid: {addr_ok}), \
                 crashes: {crashes_after}"
            ),
        );
    }

    let patch_loaded = kv_i64(&kv, "patch_loaded", 0) >= 1;
    let nvm_loaded = kv_i64(&kv, "nvm_loaded", 0) >= 1;
    let fw_build = kv_str(&kv, "fw_build", "");
    let fw_ok = fw_build.contains("BTFM.");
    let fdsan_errs = kv_i64(&kv, "fdsan_errs", -1);
    let (extra_ok, extra_note) = match profile.bluetooth.extra_log_error {
        Some(spec) => {
            let err_count = kv_i64(&kv, spec.kv_key, -1);
            (err_count == 0, format!(", {}: {err_count}", spec.label))
        }
        None => (true, String::new()),
    };
    let ok = init_state == "OFF"
        && on_state == "ON"
        && final_state == "OFF"
        && addr_ok
        && crashes_ok
        && patch_loaded
        && nvm_loaded
        && fw_ok
        && fdsan_errs == 0
        && extra_ok;
    (
        ok,
        format!(
            "cycle: {init_state}->{on_state}->{final_state}, addr: {addr} (valid: {addr_ok}), \
             fw: {}, tlv_loaded: ({patch_loaded}/{nvm_loaded}), crashes: {crashes_after}, \
             fdsan: {fdsan_errs}{extra_note}",
            if fw_build.is_empty() {
                "missing"
            } else {
                fw_build
            },
        ),
    )
}

fn build_bt_stack_cmd(profile: &DeviceProfile) -> String {
    let hal_svc = profile.bluetooth.hal_service;
    let mode_probe = profile.bluetooth.stack_probe_cmd;
    format!(
        r#"bt_pid=$(getprop init.svc_debug_pid.{hal_svc} 2>/dev/null)
bt_ctx=""
if [ -n "$bt_pid" ] && [ -r "/proc/$bt_pid/attr/current" ]; then
    bt_ctx=$(tr -d '\0' < "/proc/$bt_pid/attr/current" 2>/dev/null)
fi
printf 'offload=%s\nbt_svc=%s\nbt_hal_ctx=%s\nbt_feat=%s\n' \
    "$(getprop persist.bluetooth.a2dp_offload.disabled)" \
    "$(getprop init.svc.{hal_svc})" \
    "$bt_ctx" \
    "$(pm has-feature android.hardware.bluetooth >/dev/null 2>&1 && echo 1 || echo 0)"
{mode_probe}
for prop in bluetooth.profile.a2dp.source.enabled bluetooth.profile.avrcp.target.enabled \
    bluetooth.profile.hfp.ag.enabled bluetooth.profile.hid.device.enabled \
    bluetooth.profile.hid.host.enabled bluetooth.profile.opp.enabled \
    bluetooth.profile.pan.nap.enabled bluetooth.profile.pan.panu.enabled \
    bluetooth.profile.bas.client.enabled; do
    printf '%s=%s\n' "$prop" "$(getprop "$prop")"
done"#
    )
}

pub(super) fn check_bluetooth(validator: &mut Validator, profile: &DeviceProfile) {
    let bt_cfg = &profile.bluetooth;
    let stack_raw = validator.shell(&build_bt_stack_cmd(profile));
    check_eval(
        validator,
        bt_cfg.stack_title,
        eval_bluetooth_stack(&stack_raw, profile),
    );

    let fw_cmd = format!(
        r#"patch={patch}
nvm={nvm}
printf 'uart=%s\nbt_dir=%s\n' \
    "$(stat -c '%a|%U:%G' /dev/ttyHS0 2>/dev/null)" \
    "$(stat -c '%a|%U:%G|%C' /data/vendor/bluetooth 2>/dev/null)"
printf 'patch_meta=%s\npatch_size=%s\npatch_hdr=%s\nnvm_meta=%s\nnvm_size=%s\nnvm_hdr=%s\n' \
    "$(stat -c '%a|%C' "$patch" 2>/dev/null)" \
    "$(stat -c '%s' "$patch" 2>/dev/null)" \
    "$(dd if="$patch" bs=1 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')" \
    "$(stat -c '%a|%C' "$nvm" 2>/dev/null)" \
    "$(stat -c '%s' "$nvm" 2>/dev/null)" \
    "$(dd if="$nvm" bs=1 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')""#,
        patch = bt_cfg.patch_file,
        nvm = bt_cfg.nvm_file,
    );
    let fw_title = format!(
        "Bluetooth UART & {} QCA TLV firmware framing",
        bt_cfg.chip_label
    );
    let fw_raw = validator.shell(&fw_cmd);
    check_eval(
        validator,
        &fw_title,
        eval_bluetooth_firmware(&fw_raw, profile),
    );

    println!(
        "[*] Cycling Bluetooth adapter to verify live {} firmware download...",
        bt_cfg.chip_label
    );
    let extra_grep = bt_cfg
        .extra_log_error
        .map_or_else(String::new, |spec| format!("|{}", spec.pattern));
    let extra_print = bt_cfg.extra_log_error.map_or_else(String::new, |spec| {
        format!(
            "\nprintf '{}=%s\\n' \"$(printf '%s\\n' \"$logs\" | grep -cF '{}')\"",
            spec.kv_key, spec.pattern
        )
    });
    let cycle_cmd = format!(
        r#"bt_hdr() {{ dumpsys bluetooth_manager 2>/dev/null | awk '/^BluetoothManagerService:/{{exit}} {{print}}'; }}
bt_field() {{ printf '%s\n' "$1" | awk -F': ' -v k="$2" '$1 ~ "^[[:space:]]*" k "$" {{print $2; exit}}'; }}
bt_crashes() {{ printf '%s\n' "$1" | awk '/^Bluetooth crashed [0-9]+ times/ {{print $3; exit}}'; }}
hdr0=$(bt_hdr)
init_state=$(bt_field "$hdr0" state)
crashes_before=$(bt_crashes "$hdr0")
if [ "$init_state" = "ON" ]; then
    addr=$(bt_field "$hdr0" address)
    printf 'init_state=ON\non_state=ON\nfinal_state=ON\naddress=%s\ncrashes_before=%s\ncrashes_after=%s\n' \
        "$addr" "$crashes_before" "$crashes_before"
    exit 0
fi
ts=$(date '+%m-%d %H:%M:%S.000')
cmd bluetooth_manager enable >/dev/null 2>&1
on_state=""
for _ in $(seq 1 24); do
    hdr1=$(bt_hdr)
    on_state=$(bt_field "$hdr1" state)
    [ "$on_state" = "ON" ] && break
    sleep 0.5
done
addr=$(bt_field "$hdr1" address)
# Filter inside the pipeline so the captured string stays tiny; mksh invokes /system/bin/printf as
# an external binary, so passing a raw multi-hundred-KiB logcat buffer hits MAX_ARG_STRLEN (E2BIG).
logs=$(logcat -d -T "$ts" 2>/dev/null | grep -iE '{patch_re}|{nvm_re}|BT SoC FW SU Build info:|fdsan.*({fdsan_re}){extra_grep}' | head -n 50)
patch_loaded=$(printf '%s\n' "$logs" | grep -cE '{patch_re}')
nvm_loaded=$(printf '%s\n' "$logs" | grep -cE '{nvm_re}')
fw_build=$(printf '%s\n' "$logs" | sed -n 's/.*BT SoC FW SU Build info: //p' | tail -n 1)
fdsan_errs=$(printf '%s\n' "$logs" | grep -ciE 'fdsan.*({fdsan_re})')
cmd bluetooth_manager disable >/dev/null 2>&1
final_state=""
for _ in $(seq 1 20); do
    hdr2=$(bt_hdr)
    final_state=$(bt_field "$hdr2" state)
    [ "$final_state" = "OFF" ] && break
    sleep 0.5
done
crashes_after=$(bt_crashes "$hdr2")
printf 'init_state=%s\non_state=%s\nfinal_state=%s\naddress=%s\ncrashes_before=%s\ncrashes_after=%s\npatch_loaded=%s\nnvm_loaded=%s\nfw_build=%s\nfdsan_errs=%s\n' \
    "$init_state" "$on_state" "$final_state" "$addr" \
    "$crashes_before" "$crashes_after" "$patch_loaded" "$nvm_loaded" \
    "$fw_build" "$fdsan_errs"{extra_print}"#,
        patch_re = bt_cfg.patch_log_regex,
        nvm_re = bt_cfg.nvm_log_regex,
        fdsan_re = bt_cfg.fdsan_proc_regex,
    );
    let cycle_raw = validator.shell_with_timeout(&cycle_cmd, LONG_SHELL_TIMEOUT);
    check_eval(
        validator,
        "Bluetooth live enable/firmware-download/BD_ADDR/restore check",
        eval_bluetooth_live_cycle(&cycle_raw, profile),
    );
}
