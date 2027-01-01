//! In-place Dalvik DEX patchers for Android 15 GSI services.jar, Launcher3QuickStep.apk, and
//! Settings.apk.
//!
//! services.jar patch:
//! - UsbAlsaManager.<clinit> and isDeviceDenylisted(III)Z: validate AOSP's Sony controller
//!   denylist entries and rewrite isDeviceDenylisted in place to keep DS4/DS4v2/DualSense (0x05C4,
//!   0x09CC, 0x0CE6) denylisted for OUTPUT (1) (so controllers do not hijack audio output) while
//!   denylisting PlayStation Link adapters (0x0FA3, 0x0ECC) for OUTPUT | INPUT (3) so
//!   UsbAlsaManager does not auto-route them and com.qhen drives setWiredDeviceConnectionState
//!   only when a PS Link headset is linked.
//!
//! Launcher3QuickStep.apk patch:
//! - ModelCallbacks.<init>, BgDataModel.<init>, and LoaderTask.loadWorkspace: clear
//!   isFirstPagePinnedItemEnabled to disable the pinned first-page Quick Search Box (Velvet is
//!   pruned and no RRO or property hides it) without having subsequent workspace reloads re-enable
//!   it and wipe row-0 icons as overlaps.
//!
//! Settings.apk patch:
//! - AbstractLogpersistPreferenceController.isAvailable(): return false on user GSIs booted with
//!   ro.debuggable=1 (no logcatd daemon or logd.logpersistd.enable=true), preventing the dead
//!   preference from causing an infinite setLogpersistOff() -> SystemPropPoker -> refresh loop.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};

use super::dex::{
    DalvikEmitter, DexTables, OP_CONST_4, OP_CONST_16, OP_CONST_31I, OP_CONST_HIGH16,
    OP_CONST_STRING, OP_CONST_STRING_JUMBO, OP_IF_EQ, OP_IF_EQZ, OP_IF_NE, OP_INVOKE_DIRECT,
    OP_INVOKE_DIRECT_RANGE, OP_IPUT_BOOLEAN, OP_MOVE, OP_MOVE_FROM16, OP_MOVE_OBJECT_FROM16,
    OP_MOVE_RESULT, OP_MOVE_RESULT_OBJECT, OP_NEW_INSTANCE, OP_NOP, OP_RETURN, OP_SGET_BOOLEAN,
    OP_SGET_OBJECT, collect_insn_offsets, dalvik_fmt_reg_op, dalvik_fmt11n, matches_code_units,
    read_code_header, read_code_unit, read_method_insns, read_u16, read_u32, write_code_unit,
    write_code_units, write_code_units_and_nop, write_u32,
};
use super::stored_zip::patch_stored_dex_entries;

// Target and referenced Android framework class descriptors.
const USB_ALSA_MANAGER_CLS: &str = "Lcom/android/server/usb/UsbAlsaManager;";
const USB_ALSA_DENY_ENTRY_CLS: &str = "Lcom/android/server/usb/UsbAlsaManager$DenyListEntry;";
const LAUNCHER3_MODEL_CALLBACKS_CLS: &str = "Lcom/android/launcher3/ModelCallbacks;";
const LAUNCHER3_BG_DATA_MODEL_CLS: &str = "Lcom/android/launcher3/model/BgDataModel;";
const LAUNCHER3_LOADER_TASK_CLS: &str = "Lcom/android/launcher3/model/LoaderTask;";

// USB vendor/product IDs and UsbAlsaManager denylist bitmask flags.
pub const USB_SONY_VID: u16 = 0x054C;
pub const USB_DS4_V1_PID: u16 = 0x05C4;
pub const USB_DS4_V2_PID: u16 = 0x09CC;
pub const USB_DUALSENSE_PID: u16 = 0x0CE6;
pub const USB_PSLINK_PID: u16 = 0x0FA3;
const USB_PSLINK_DONGLE_PID: u16 = 0x0ECC;
pub const USB_DENYLIST_FLAG_OUTPUT: u16 = 1;
const USB_DENYLIST_FLAG_INPUT: u16 = 2;
pub const USB_DENYLIST_FLAG_ALL: u16 = USB_DENYLIST_FLAG_OUTPUT | USB_DENYLIST_FLAG_INPUT;
// Minimum 16-bit code units required by the replacement UsbAlsaManager.isDeviceDenylisted body.
const USB_ALSA_DENYLIST_MIN_UNITS: usize = 32;
// DEX code_item header field offsets for tries_size (u16) and debug_info_off (u32).
const DEX_CODE_TRIES_SIZE_OFFSET: usize = 6;
pub const DEX_CODE_DEBUG_INFO_OFF_OFFSET: usize = 8;
// Dalvik invoke-direct (format 35c) with four args: {this, vendorId, productId, flags}.
pub const OP_INVOKE_DIRECT_4: u16 = OP_INVOKE_DIRECT | (4 << 12);

const SERVICES_TARGET_CLASSES: &[&str] = &[USB_ALSA_MANAGER_CLS];

/// Returns true when a Dalvik instruction word overwrites dest_reg for common constant, move,
/// allocation, and static-load opcodes so backward scans do not read a stale register value.
fn insn_writes_reg(word: u16, dest_reg: u16) -> bool {
    match word & 0xFF {
        OP_MOVE | OP_CONST_4 => ((word >> 8) & 0xF) == dest_reg,
        OP_MOVE_FROM16
        | OP_MOVE_OBJECT_FROM16
        | OP_MOVE_RESULT
        | OP_MOVE_RESULT_OBJECT
        | OP_CONST_16
        | OP_CONST_31I
        | OP_CONST_HIGH16
        | OP_CONST_STRING
        | OP_CONST_STRING_JUMBO
        | OP_NEW_INSTANCE
        | OP_SGET_OBJECT
        | OP_SGET_BOOLEAN => ((word >> 8) & 0xFF) == dest_reg,
        _ => false,
    }
}

/// Returns the immediate of the last const/16 (format 21s) loading dest_reg, or None if another
/// tracked instruction overwrote dest_reg more recently.
fn find_last_const16(
    dex: &[u8],
    insns_offset: usize,
    prior_offsets: &[usize],
    dest_reg: u16,
) -> Option<u16> {
    for &unit_index in prior_offsets.iter().rev() {
        let word = read_code_unit(dex, insns_offset, unit_index).ok()?;
        if (word & 0xFF) == OP_CONST_16 && ((word >> 8) & 0xFF) == dest_reg {
            return read_code_unit(dex, insns_offset, unit_index + 1).ok();
        }
        if insn_writes_reg(word, dest_reg) {
            return None;
        }
    }
    None
}

/// Returns the 4-bit immediate of the last const/4 (format 11n) loading dest_reg, or None if
/// another tracked instruction overwrote dest_reg more recently.
fn find_last_const4(
    dex: &[u8],
    insns_offset: usize,
    prior_offsets: &[usize],
    dest_reg: u16,
) -> Option<u16> {
    for &unit_index in prior_offsets.iter().rev() {
        let word = read_code_unit(dex, insns_offset, unit_index).ok()?;
        if (word & 0xFF) == OP_CONST_4 && ((word >> 8) & 0xF) == dest_reg {
            return Some((word >> 12) & 0xF);
        }
        if insn_writes_reg(word, dest_reg) {
            return None;
        }
    }
    None
}

/// Validates every DenyListEntry.<init>(III)V call inside UsbAlsaManager.<clinit> so no new AOSP
/// denylist entry is silently dropped when isDeviceDenylisted is replaced.
pub fn validate_usb_alsa_clinit_insns(
    dex: &[u8],
    insns_offset: usize,
    insns_size: usize,
    ctor_method_ids: &HashSet<u16>,
) -> Result<()> {
    let offsets = collect_insn_offsets(dex, insns_offset, insns_size)?;
    let mut seen_pids = HashSet::new();
    for (ctor_pos, &ctor_unit) in offsets.iter().enumerate() {
        if ctor_unit + 2 >= insns_size {
            continue;
        }
        let op_word = read_code_unit(dex, insns_offset, ctor_unit)?;
        let opcode = op_word & 0xFF;
        let method_id = read_code_unit(dex, insns_offset, ctor_unit + 1)?;
        if !matches!(opcode, OP_INVOKE_DIRECT | OP_INVOKE_DIRECT_RANGE)
            || !ctor_method_ids.contains(&method_id)
        {
            continue;
        }
        if op_word != OP_INVOKE_DIRECT_4 {
            bail!(
                "Unexpected DenyListEntry.<init> invoke word 0x{op_word:04x} at unit \
                 0x{ctor_unit:x} in UsbAlsaManager.<clinit>"
            );
        }
        // Format 35c packs arguments as (flags << 12) | (pid << 8) | (vid << 4) | this.
        let args_word = read_code_unit(dex, insns_offset, ctor_unit + 2)?;
        let vid_reg = (args_word >> 4) & 0xF;
        let pid_reg = (args_word >> 8) & 0xF;
        let flags_reg = (args_word >> 12) & 0xF;
        let prior = &offsets[..ctor_pos];
        let vid = find_last_const16(dex, insns_offset, prior, vid_reg).with_context(|| {
            format!(
                "Could not resolve vendorId constant (v{vid_reg}) for DenyListEntry.<init> at \
                 unit 0x{ctor_unit:x}"
            )
        })?;
        let pid = find_last_const16(dex, insns_offset, prior, pid_reg).with_context(|| {
            format!(
                "Could not resolve productId constant (v{pid_reg}) for DenyListEntry.<init> at \
                 unit 0x{ctor_unit:x}"
            )
        })?;
        let flags = find_last_const4(dex, insns_offset, prior, flags_reg).with_context(|| {
            format!(
                "Could not resolve flags constant (v{flags_reg}) for DenyListEntry.<init> at \
                 unit 0x{ctor_unit:x}"
            )
        })?;
        let is_known_pid = matches!(pid, USB_DS4_V1_PID | USB_DS4_V2_PID | USB_DUALSENSE_PID);
        if vid != USB_SONY_VID || !is_known_pid {
            bail!(
                "Unexpected UsbAlsaManager denylist entry {vid:04x}:{pid:04x} (flags: {flags}) \
                 in <clinit>"
            );
        }
        if flags != USB_DENYLIST_FLAG_OUTPUT {
            bail!(
                "Unexpected flags {flags} for UsbAlsaManager denylist entry {vid:04x}:{pid:04x} \
                 (expected {USB_DENYLIST_FLAG_OUTPUT})"
            );
        }
        if !seen_pids.insert(pid) {
            bail!("Duplicate UsbAlsaManager denylist entry {vid:04x}:{pid:04x} in <clinit>");
        }
    }
    if seen_pids.is_empty() {
        bail!("No DenyListEntry.<init> calls found in UsbAlsaManager.<clinit>");
    }
    Ok(())
}

/// Emits the replacement body for UsbAlsaManager.isDeviceDenylisted(int vid, int pid, int flags),
/// padded with NOPs to slot_len. Preserves AOSP's OUTPUT-only (1) denylist for DS4/DS4v2/DualSense
/// while denylisting PlayStation Link adapters (054c:0fa3, 054c:0ecc) for OUTPUT | INPUT (3) so
/// com.qhen can drive setWiredDeviceConnectionState only when a PS Link headset is linked.
fn build_usb_alsa_is_device_denylisted(
    regs: u16,
    slot_len: usize,
    allow_dualsense_output: bool,
) -> Result<Vec<u16>> {
    let vid_reg = regs - 3;
    let pid_reg = regs - 2;
    let flags_reg = regs - 1;
    let mut emitter = DalvikEmitter::default();
    let lbl_check = emitter.new_label();
    let lbl_ret = emitter.new_label();

    // v0 = false; if (vid != 0x054c) return false;
    emitter.emit_const_4(0, 0);
    emitter.emit_const_16(1, USB_SONY_VID);
    emitter.emit_if_test(OP_IF_NE, vid_reg, 1, lbl_ret);

    // v2 = OUTPUT | INPUT (3); match PS Link adapters (0x0fa3, 0x0ecc).
    emitter.emit_const_4(2, USB_DENYLIST_FLAG_ALL as i8);
    for pslink_pid in [USB_PSLINK_PID, USB_PSLINK_DONGLE_PID] {
        emitter.emit_const_16(1, pslink_pid);
        emitter.emit_if_test(OP_IF_EQ, pid_reg, 1, lbl_check);
    }

    // v2 = OUTPUT (1); match DualShock 4 v1/v2 (0x05c4, 0x09cc) and optionally DualSense (0x0ce6).
    emitter.emit_const_4(2, USB_DENYLIST_FLAG_OUTPUT as i8);
    if allow_dualsense_output {
        emitter.emit_const_16(1, USB_DS4_V1_PID);
        emitter.emit_if_test(OP_IF_EQ, pid_reg, 1, lbl_check);
        emitter.emit_const_16(1, USB_DS4_V2_PID);
        emitter.emit_if_test(OP_IF_NE, pid_reg, 1, lbl_ret);
    } else {
        for ds4_pid in [USB_DS4_V1_PID, USB_DS4_V2_PID] {
            emitter.emit_const_16(1, ds4_pid);
            emitter.emit_if_test(OP_IF_EQ, pid_reg, 1, lbl_check);
        }
        emitter.emit_const_16(1, USB_DUALSENSE_PID);
        emitter.emit_if_test(OP_IF_NE, pid_reg, 1, lbl_ret);
    }

    // check: if ((v2 & flags) != 0) v0 = true;
    emitter.bind_label(lbl_check);
    emitter.emit_and_int_2addr(2, flags_reg);
    emitter.emit_if_zero(OP_IF_EQZ, 2, lbl_ret);
    emitter.emit_const_4(0, 1);

    // ret: return v0;
    emitter.bind_label(lbl_ret);
    emitter.emit_return(0);
    emitter.finish(slot_len)
}

/// Validates and rewrites UsbAlsaManager.isDeviceDenylisted(III)Z in place, clearing
/// debug_info_off so ART never sees stale line/local records pointing mid-instruction. Idempotent.
pub fn patch_usb_alsa_is_device_denylisted_code(
    dex: &mut [u8],
    code_offset: usize,
    denylist_field_id: u16,
) -> Result<()> {
    patch_usb_alsa_is_device_denylisted_code_inner(dex, code_offset, denylist_field_id, false)
}

fn patch_usb_alsa_is_device_denylisted_code_inner(
    dex: &mut [u8],
    code_offset: usize,
    denylist_field_id: u16,
    allow_dualsense_output: bool,
) -> Result<()> {
    let hdr = read_code_header(dex, code_offset)?;
    let tries_size = read_u16(dex, code_offset + DEX_CODE_TRIES_SIZE_OFFSET)?;
    if hdr.ins != 3
        || !(6..=16).contains(&hdr.regs)
        || tries_size != 0
        || hdr.insns_size < USB_ALSA_DENYLIST_MIN_UNITS
    {
        bail!(
            "Unexpected UsbAlsaManager.isDeviceDenylisted(III)Z code header \
             (regs: {}, ins: {}, tries: {tries_size}, insns: {})",
            hdr.regs,
            hdr.ins,
            hdr.insns_size,
        );
    }
    let replacement =
        build_usb_alsa_is_device_denylisted(hdr.regs, hdr.insns_size, allow_dualsense_output)?;
    if matches_code_units(dex, hdr.insns_offset, 0, &replacement)? {
        return clear_debug_info_if_set(dex, code_offset);
    }

    let first_word = read_code_unit(dex, hdr.insns_offset, 0)?;
    let first_field = read_code_unit(dex, hdr.insns_offset, 1)?;
    if (first_word & 0x00FF) != OP_SGET_OBJECT || first_field != denylist_field_id {
        bail!(
            "Unexpected UsbAlsaManager.isDeviceDenylisted(III)Z prologue \
             (expected sget-object sDeviceDenylist, got 0x{first_word:04x} field@{first_field:04x})"
        );
    }
    write_code_units(dex, hdr.insns_offset, 0, &replacement)?;
    clear_debug_info_if_set(dex, code_offset)
}

/// Validates UsbAlsaManager.<clinit>'s static denylist and rewrites
/// UsbAlsaManager.isDeviceDenylisted(III)Z in place. Keeps AOSP's OUTPUT-only denylist for
/// DS4/DS4v2 (and DualSense when `allow_dualsense_output` is false) while denylisting PlayStation
/// Link adapters (0x054C:0x0FA3 and 0x054C:0x0ECC) for both output and input so com.qhen drives
/// setWiredDeviceConnectionState only when a PS Link headset is linked. Idempotent.
fn patch_usb_alsa_pslink_denylist_dex(
    dex: &mut [u8],
    tables: &DexTables,
    allow_dualsense_output: bool,
) -> Result<bool> {
    if !tables.class_methods.contains_key(USB_ALSA_MANAGER_CLS) {
        return Ok(false);
    }
    let Some(clinit_off) =
        tables.method_code_offset(dex, USB_ALSA_MANAGER_CLS, "<clinit>", "V", &[])?
    else {
        return Ok(false);
    };
    let Some(is_denied_off) = tables.method_code_offset(
        dex,
        USB_ALSA_MANAGER_CLS,
        "isDeviceDenylisted",
        "Z",
        &["I", "I", "I"],
    )?
    else {
        return Ok(false);
    };
    let deny_ctors = tables.method_id_set(USB_ALSA_DENY_ENTRY_CLS, "<init>");
    if deny_ctors.is_empty() {
        bail!("Missing {USB_ALSA_DENY_ENTRY_CLS}.<init> in UsbAlsaManager DEX");
    }
    let denylist_fid = tables.require_field_id(
        dex,
        USB_ALSA_MANAGER_CLS,
        "sDeviceDenylist",
        "Ljava/util/List;",
    )?;

    let (clinit_size, clinit_insns) = read_method_insns(dex, clinit_off)?;
    validate_usb_alsa_clinit_insns(dex, clinit_insns, clinit_size, &deny_ctors)?;
    patch_usb_alsa_is_device_denylisted_code_inner(
        dex,
        is_denied_off,
        denylist_fid,
        allow_dualsense_output,
    )?;
    Ok(true)
}

fn clear_debug_info_if_set(dex: &mut [u8], code_offset: usize) -> Result<()> {
    let field_offset = code_offset + DEX_CODE_DEBUG_INFO_OFF_OFFSET;
    if read_u32(dex, field_offset)? != 0 {
        write_u32(dex, field_offset, 0)?;
    }
    Ok(())
}

/// Applies all framework DEX patches to stored classes*.dex entries of services.jar in place.
/// Callers must remove stale services.{art,odex,vdex} artifacts so ART runs the patched bytecode.
/// Idempotent.
pub fn patch_services_jar(orig_jar: &[u8]) -> Result<Vec<u8>> {
    patch_services_jar_inner(orig_jar, false)
}

/// Same as `patch_services_jar`, but keeps DualSense (`0x0CE6`) allowed for USB audio output so
/// Qmaster haptics can open the DualSense USB haptic endpoint while PlayStation Link adapters
/// remain denylisted for `com.qhen`.
pub fn patch_services_jar_for_qmaster(orig_jar: &[u8]) -> Result<Vec<u8>> {
    patch_services_jar_inner(orig_jar, true)
}

fn patch_services_jar_inner(orig_jar: &[u8], allow_dualsense_output: bool) -> Result<Vec<u8>> {
    let mut jar_bytes = orig_jar.to_vec();
    let mut found_usb_alsa = false;

    patch_stored_dex_entries(
        &mut jar_bytes,
        SERVICES_TARGET_CLASSES,
        |dex_buf, tables| {
            if tables.class_methods.contains_key(USB_ALSA_MANAGER_CLS) {
                found_usb_alsa |=
                    patch_usb_alsa_pslink_denylist_dex(dex_buf, tables, allow_dualsense_output)?;
            }
            Ok(())
        },
    )?;

    if !found_usb_alsa {
        bail!(
            "Failed locating UsbAlsaManager.isDeviceDenylisted in services.jar stored classes*.dex"
        );
    }
    Ok(jar_bytes)
}

struct PinnedFlagSite {
    class_desc: &'static str,
    field_owner_desc: &'static str,
    method_name: &'static str,
    is_virtual: bool,
}

const LAUNCHER3_PINNED_FLAG_SITES: [PinnedFlagSite; 3] = [
    PinnedFlagSite {
        class_desc: LAUNCHER3_MODEL_CALLBACKS_CLS,
        field_owner_desc: LAUNCHER3_MODEL_CALLBACKS_CLS,
        method_name: "<init>",
        is_virtual: false,
    },
    PinnedFlagSite {
        class_desc: LAUNCHER3_BG_DATA_MODEL_CLS,
        field_owner_desc: LAUNCHER3_BG_DATA_MODEL_CLS,
        method_name: "<init>",
        is_virtual: false,
    },
    // LoaderTask.loadWorkspace unconditionally restores mBgDataModel.isFirstPagePinnedItemEnabled
    // to true after loadWorkspaceImpl returns, which causes subsequent loads in the same process
    // to reserve screen 0 row 0 in LoaderCursor.checkItemPlacement and delete user icons there.
    PinnedFlagSite {
        class_desc: LAUNCHER3_LOADER_TASK_CLS,
        field_owner_desc: LAUNCHER3_BG_DATA_MODEL_CLS,
        method_name: "loadWorkspace",
        is_virtual: true,
    },
];

/// Rewrites every const/4 vR, #1; iput-boolean vR, vObj, field_id pair in a single method body
/// to load #0. Returns true if at least one matching true or already-cleared false store exists.
fn clear_boolean_field_stores(dex: &mut [u8], code_offset: usize, field_id: u16) -> Result<bool> {
    let (insns_size, insns_offset) = read_method_insns(dex, code_offset)?;
    let offsets = collect_insn_offsets(dex, insns_offset, insns_size)?;
    let mut matched = false;
    for pair in offsets.windows(2) {
        let (prev_unit, unit_index) = (pair[0], pair[1]);
        if unit_index + 1 >= insns_size {
            continue;
        }
        let op_word = read_code_unit(dex, insns_offset, unit_index)?;
        if (op_word & 0xFF) != OP_IPUT_BOOLEAN
            || read_code_unit(dex, insns_offset, unit_index + 1)? != field_id
        {
            continue;
        }
        let src_reg = (op_word >> 8) & 0xF;
        let prev_word = read_code_unit(dex, insns_offset, prev_unit)?;
        let const_true = dalvik_fmt11n(OP_CONST_4, src_reg, 1);
        let const_false = dalvik_fmt11n(OP_CONST_4, src_reg, 0);
        if prev_word == const_true {
            write_code_unit(dex, insns_offset, prev_unit, const_false)?;
            matched = true;
        } else if prev_word == const_false {
            matched = true;
        }
    }
    Ok(matched)
}

fn patch_launcher3_clear_pinned_flag(
    dex: &mut [u8],
    tables: &DexTables,
    site: &PinnedFlagSite,
) -> Result<bool> {
    let Some(methods) = tables.class_methods.get(site.class_desc) else {
        return Ok(false);
    };
    let Some(pinned_field_id) = tables.field_id(
        dex,
        site.field_owner_desc,
        "isFirstPagePinnedItemEnabled",
        Some("Z"),
    )?
    else {
        return Ok(false);
    };
    let mut matched = false;
    for entry in methods {
        if entry.is_virtual != site.is_virtual
            || entry.code_offset == 0
            || entry.name != site.method_name
        {
            continue;
        }
        matched |= clear_boolean_field_stores(dex, entry.code_offset, pinned_field_id)?;
    }
    Ok(matched)
}

/// Clears every isFirstPagePinnedItemEnabled assignment inside Launcher3QuickStep.apk
/// (ModelCallbacks.<init>, BgDataModel.<init>, and LoaderTask.loadWorkspace) in place so the
/// pinned first-page Quick Search Box stays hidden and screen 0 row 0 icons survive workspace
/// reloads. Callers must remove stale Launcher3QuickStep.{art,odex,vdex} artifacts. Idempotent.
pub fn patch_launcher3_apk(orig_apk: &[u8]) -> Result<Vec<u8>> {
    let mut apk_bytes = orig_apk.to_vec();
    let mut found = [false; LAUNCHER3_PINNED_FLAG_SITES.len()];
    let markers = [
        LAUNCHER3_MODEL_CALLBACKS_CLS,
        LAUNCHER3_BG_DATA_MODEL_CLS,
        LAUNCHER3_LOADER_TASK_CLS,
    ];
    patch_stored_dex_entries(&mut apk_bytes, &markers, |dex_buf, tables| {
        for (slot, site) in found.iter_mut().zip(&LAUNCHER3_PINNED_FLAG_SITES) {
            *slot |= patch_launcher3_clear_pinned_flag(dex_buf, tables, site)?;
        }
        Ok(())
    })?;
    for (was_found, site) in found.iter().zip(&LAUNCHER3_PINNED_FLAG_SITES) {
        if !was_found {
            bail!(
                "Failed locating {}.{} in Launcher3QuickStep.apk",
                site.class_desc,
                site.method_name,
            );
        }
    }
    Ok(apk_bytes)
}

const LOGPERSIST_CONTROLLER_CLS: &str =
    "Lcom/android/settingslib/development/AbstractLogpersistPreferenceController;";

fn method_references_string(
    dex: &[u8],
    insns_offset: usize,
    insns_size: usize,
    target_string_idx: u32,
) -> Result<bool> {
    let offsets = collect_insn_offsets(dex, insns_offset, insns_size)?;
    for unit_index in offsets {
        let opcode = read_code_unit(dex, insns_offset, unit_index)? & 0xFF;
        let string_idx = match opcode {
            OP_CONST_STRING if unit_index + 1 < insns_size => {
                u32::from(read_code_unit(dex, insns_offset, unit_index + 1)?)
            }
            OP_CONST_STRING_JUMBO if unit_index + 2 < insns_size => {
                let low = u32::from(read_code_unit(dex, insns_offset, unit_index + 1)?);
                let high = u32::from(read_code_unit(dex, insns_offset, unit_index + 2)?);
                low | (high << 16)
            }
            _ => continue,
        };
        if string_idx == target_string_idx {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_stub_and_nops(
    dex: &[u8],
    insns_offset: usize,
    start_unit: usize,
    insns_size: usize,
    stub: &[u16],
) -> Result<bool> {
    if !matches_code_units(dex, insns_offset, start_unit, stub)? {
        return Ok(false);
    }
    for unit_index in (start_unit + stub.len())..insns_size {
        if read_code_unit(dex, insns_offset, unit_index)? != OP_NOP {
            return Ok(false);
        }
    }
    Ok(true)
}

fn patch_settings_disable_logpersist(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let Some(methods) = tables.class_methods.get(LOGPERSIST_CONTROLLER_CLS) else {
        return Ok(false);
    };
    let replacement = [
        dalvik_fmt11n(OP_CONST_4, 0, 0), // const/4 v0, #0
        dalvik_fmt_reg_op(OP_RETURN, 0), // return v0
    ];
    for entry in methods {
        if !entry.is_virtual || entry.code_offset == 0 || entry.name != "isAvailable" {
            continue;
        }
        let header = read_code_header(dex, entry.code_offset)?;
        let tries_size = read_u16(dex, entry.code_offset + DEX_CODE_TRIES_SIZE_OFFSET)?;
        if header.regs < 1 || header.insns_size < replacement.len() || tries_size != 0 {
            bail!(
                "Unexpected {LOGPERSIST_CONTROLLER_CLS}.isAvailable() code header \
                 (regs: {}, insns: {}, tries: {tries_size})",
                header.regs,
                header.insns_size
            );
        }
        if matches_stub_and_nops(dex, header.insns_offset, 0, header.insns_size, &replacement)? {
            return Ok(true);
        }
        let debuggable_idx = tables
            .strings
            .iter()
            .position(|value| value == "ro.debuggable")
            .and_then(|index| u32::try_from(index).ok())
            .context("Missing ro.debuggable string in Settings.apk logpersist DEX")?;
        if !method_references_string(dex, header.insns_offset, header.insns_size, debuggable_idx)? {
            bail!(
                "Unexpected {LOGPERSIST_CONTROLLER_CLS}.isAvailable() body \
                 (missing ro.debuggable lookup)"
            );
        }
        write_code_units_and_nop(dex, header.insns_offset, 0, &replacement, header.insns_size)?;
        clear_debug_info_if_set(dex, entry.code_offset)?;
        return Ok(true);
    }
    Ok(false)
}

/// Applies the in-place Settings.apk DEX patch disabling the dead logpersist preference controller
/// (preventing a Developer Options refresh spin under ro.debuggable=1 on a user GSI). Callers must
/// remove stale Settings.{art,odex,vdex} artifacts. Idempotent.
pub fn patch_settings_apk(orig_apk: &[u8]) -> Result<Vec<u8>> {
    let mut apk_bytes = orig_apk.to_vec();
    let mut found_logpersist = false;
    let markers = [LOGPERSIST_CONTROLLER_CLS];
    patch_stored_dex_entries(&mut apk_bytes, &markers, |dex_buf, tables| {
        found_logpersist |= patch_settings_disable_logpersist(dex_buf, tables)?;
        Ok(())
    })?;
    if !found_logpersist {
        bail!("Failed locating {LOGPERSIST_CONTROLLER_CLS}.isAvailable() in Settings.apk");
    }
    Ok(apk_bytes)
}
