//! In-place DEX/ARSC patchers for GSI `services.jar`, `SettingsProvider.apk`, and `Launcher3QuickStep.apk`.

use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};

use super::dex::{
    DALVIK_OP_AGET_BOOLEAN, DALVIK_OP_GOTO, DALVIK_OP_GOTO_32, DALVIK_OP_IF_EQ, DALVIK_OP_IF_GE,
    DALVIK_OP_IF_LT, DALVIK_OP_INVOKE_DIRECT, DALVIK_OP_INVOKE_DIRECT_RANGE,
    DALVIK_OP_INVOKE_INTERFACE_1, DALVIK_OP_INVOKE_STATIC, DALVIK_OP_INVOKE_STATIC_4,
    DALVIK_OP_INVOKE_VIRTUAL_2, DALVIK_OP_MOVE, DALVIK_OP_MOVE_FROM16, DALVIK_OP_MOVE_OBJ_FROM16,
    DALVIK_OP_RETURN_WIDE, DALVIK_OP_SGET_BOOLEAN, DALVIK_OP_SPARSE_SWITCH, DALVIK_OP_THROW,
    DalvikEmitter, DexLookup, DexTables, collect_dalvik_insn_offsets, nop_dalvik_units,
    nop_invoke3_in_range, read_code_header, read_i32_unit, read_s16_unit, read_u16,
    read_u16_unit, write_i32_unit, write_u16, write_u16_unit, write_u16_units,
    write_u16_units_and_nop, write_u32,
};
use super::zip_axml_arsc::{patch_stored_dex_entries, patch_stored_zip_entries, walk_arsc_entries};
use super::{
    ANDROID_CONTEXT_CLS, APP_OPS_MANAGER_CLS, APPLICATION_INFO_CLS, ATM_SERVICE_CLS,
    DALVIK_OP_CONST_4, DALVIK_OP_CONST_16, DALVIK_OP_CONST_STRING, DALVIK_OP_GOTO_16,
    DALVIK_OP_IF_EQZ, DALVIK_OP_IF_NE, DALVIK_OP_IF_NEZ, DALVIK_OP_IGET, DALVIK_OP_IGET_BOOLEAN,
    DALVIK_OP_IGET_OBJECT, DALVIK_OP_INVOKE_INTERFACE_2, DALVIK_OP_INVOKE_VIRTUAL,
    DALVIK_OP_INVOKE_VIRTUAL_1, DALVIK_OP_INVOKE_VIRTUAL_RANGE, DALVIK_OP_IPUT_BOOLEAN,
    DALVIK_OP_IPUT_OBJECT, DALVIK_OP_MOVE_RESULT, DALVIK_OP_NOP, DALVIK_OP_PACKED_SWITCH,
    DALVIK_OP_RETURN, DALVIK_OP_RETURN_OBJECT, DALVIK_OP_RETURN_VOID, DALVIK_OP_SGET_OBJECT,
    DISPLAY_CONTENT_CLS, DISPLAY_POLICY_CLS, PHONE_WINDOW_MANAGER_CLS,
    PRIVATE_FLAG_TRUSTED_OVERLAY_HIGH16, WINDOW_MANAGER_FUNCS_CLS,
    WINDOW_MANAGER_LAYOUT_PARAMS_CLS, WINDOW_MANAGER_SERVICE_CLS, WINDOW_PROCESS_CONTROLLER_CLS,
    WINDOW_STATE_CLS, WM_SESSION_CLS, get_method_insns, some_or_false,
};

const DISPLAY_ROTATION_CLS: &str = "Lcom/android/server/wm/DisplayRotation;";
const USB_ALSA_MANAGER_CLS: &str = "Lcom/android/server/usb/UsbAlsaManager;";
const AUDIO_ROUTE_CALLBACK_CLS: &str =
    "Lcom/android/server/media/AudioManagerRouteController$AudioDeviceCallbackImpl;";
const AUDIO_MANAGER_CLS: &str = "Landroid/media/AudioManager;";
const ACTIVITY_MANAGER_SERVICE_CLS: &str = "Lcom/android/server/am/ActivityManagerService;";

const KEYCODE_MUTE: i32 = 91;
const PRIVATE_FLAGS_SYSTEM_EXT_PRIVILEGED: u32 = 0x0020_0008;
const PRIVATE_FLAG_TASK_HIGH16: u16 = 0x8000;
const PERSISTENT_MIN_ALLOWED_UID: u16 = 1028;
const SURFACE_ROTATION_90: u16 = 1;
const USB_SONY_VID: u16 = 0x054C;
const USB_DUALSENSE_PID: u16 = 0x0CE6;
const USB_DENYLIST_PID_DISABLED: u16 = 0xFFFF;
const OVERLAY_TYPE_APPLICATION_OVERLAY: u16 = 2038;

const LAUNCHER3_MODEL_CALLBACKS_CLS: &str = "Lcom/android/launcher3/ModelCallbacks;";
const LAUNCHER3_BG_DATA_MODEL_CLS: &str = "Lcom/android/launcher3/model/BgDataModel;";
const LAUNCHER3_LOADER_TASK_CLS: &str = "Lcom/android/launcher3/model/LoaderTask;";

fn patch_display_rotation_for_orientation(
    dex: &mut [u8],
    code_off: usize,
    is_default_fid: u16,
    is_fixed_mids: &HashSet<u16>,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 16 {
        bail!("Unexpected rotationForOrientation size: {insns_size}");
    }
    if read_u16_unit(dex, insns_off, 0)? != DALVIK_OP_MOVE_OBJ_FROM16
        || read_u16_unit(dex, insns_off, 2)? != (DALVIK_OP_MOVE_FROM16 | 0x0100)
        || read_u16_unit(dex, insns_off, 4)? != (DALVIK_OP_MOVE_FROM16 | 0x0200)
    {
        bail!("Unexpected prologue in DisplayRotation.rotationForOrientation");
    }

    let mut preserved_const4 = Vec::new();
    let mut fixed_unit: Option<usize> = None;
    let mut already_patched = false;
    let mut unit_idx = 6usize;
    let scan_limit = insns_size.saturating_sub(3).min(24);
    let const_ret_val = DALVIK_OP_CONST_4 | (SURFACE_ROTATION_90 << 12);
    while unit_idx < scan_limit {
        let word = read_u16_unit(dex, insns_off, unit_idx)?;
        let opcode = word & 0xFF;
        if opcode == DALVIK_OP_CONST_4 {
            let dest_reg = (word >> 8) & 0x0F;
            if dest_reg == 0 || dest_reg == 3 {
                bail!("Unexpected const/4 v{dest_reg} in rotationForOrientation");
            }
            preserved_const4.push(word);
            unit_idx += 1;
        } else if word == 0x0355
            && unit_idx + 5 < insns_size
            && read_u16_unit(dex, insns_off, unit_idx + 1)? == is_default_fid
            && read_u16_unit(dex, insns_off, unit_idx + 2)? == 0x0338
            && read_u16_unit(dex, insns_off, unit_idx + 4)? == const_ret_val
            && read_u16_unit(dex, insns_off, unit_idx + 5)? == DALVIK_OP_RETURN
        {
            let target =
                ((unit_idx + 2) as isize + read_s16_unit(dex, insns_off, unit_idx + 3)? as isize)
                    as usize;
            fixed_unit = Some(target);
            already_patched = true;
            break;
        } else if opcode == DALVIK_OP_SGET_OBJECT
            || opcode == DALVIK_OP_SGET_BOOLEAN
            || opcode == DALVIK_OP_AGET_BOOLEAN
        {
            unit_idx += 2;
        } else if opcode == DALVIK_OP_IF_EQZ {
            let target =
                (unit_idx as isize + read_s16_unit(dex, insns_off, unit_idx + 1)? as isize) as usize;
            fixed_unit = Some(target);
            break;
        } else {
            bail!("Unexpected opcode 0x{opcode:02x} in rotationForOrientation");
        }
    }

    let fixed_unit =
        fixed_unit.context("Failed locating isFixedToUserRotation target in rotationForOrientation")?;
    if fixed_unit + 3 > insns_size {
        bail!("Out-of-bounds isFixedToUserRotation target");
    }
    let target_op = read_u16_unit(dex, insns_off, fixed_unit)? & 0xFF;
    let target_mid = read_u16_unit(dex, insns_off, fixed_unit + 1)?;
    if (target_op != DALVIK_OP_INVOKE_VIRTUAL && target_op != DALVIK_OP_INVOKE_VIRTUAL_RANGE)
        || !is_fixed_mids.contains(&target_mid)
    {
        bail!("Target after ProtoLog check is not isFixedToUserRotation");
    }
    if already_patched {
        return Ok(());
    }

    let branch_unit = 6 + preserved_const4.len() + 2;
    let mut patch_units = preserved_const4;
    patch_units.extend_from_slice(&[
        0x0355,
        is_default_fid,
        0x0338,
        ((fixed_unit as isize - branch_unit as isize) as i16) as u16,
        const_ret_val,
        DALVIK_OP_RETURN,
    ]);
    if 6 + patch_units.len() > fixed_unit {
        bail!("Insufficient ProtoLog slack in rotationForOrientation");
    }
    write_u16_units_and_nop(dex, insns_off, 6, &patch_units, fixed_unit)
}

#[allow(clippy::too_many_arguments)]
fn patch_display_rotation_update_settings(
    dex: &mut [u8],
    code_off: usize,
    user_rot_sid: u16,
    accel_rot_sid: u16,
    get_int_mids: &HashSet<u16>,
    user_rot_fid: u16,
    user_rot_mode_fid: u16,
    upd_listener_mids: &HashSet<u16>,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x5A {
        bail!("Unexpected updateSettings size: {insns_size}");
    }

    let mut repl_units = vec![
        0x5601,
        0x9752,
        user_rot_fid,
        0x4732,
        0x0005,
        0x9459,
        user_rot_fid,
        0x4601,
        0x9752,
        user_rot_mode_fid,
        0x4732,
        0x0006,
        0x9459,
        user_rot_mode_fid,
        0x4201,
        0x4601,
    ];
    repl_units.resize(34, DALVIK_OP_NOP);

    let mut block_start: Option<usize> = None;
    for cand in 0..insns_size.saturating_sub(38) {
        let mut is_patched = true;
        for (offset_idx, expected_unit) in repl_units.iter().enumerate() {
            if read_u16_unit(dex, insns_off, cand + offset_idx)? != *expected_unit {
                is_patched = false;
                break;
            }
        }
        if is_patched
            && read_u16_unit(dex, insns_off, cand + 34)? == 0x0238
            && read_u16_unit(dex, insns_off, cand + 35)? == 0x0005
            && read_u16_unit(dex, insns_off, cand + 36)? == DALVIK_OP_INVOKE_VIRTUAL_1
            && upd_listener_mids.contains(&read_u16_unit(dex, insns_off, cand + 37)?)
            && read_u16_unit(dex, insns_off, cand + 38)? == 0x0009
        {
            return Ok(());
        }

        if read_u16_unit(dex, insns_off, cand)? == 0x061A
            && read_u16_unit(dex, insns_off, cand + 1)? == user_rot_sid
            && read_u16_unit(dex, insns_off, cand + 2)? == DALVIK_OP_INVOKE_STATIC_4
            && get_int_mids.contains(&read_u16_unit(dex, insns_off, cand + 3)?)
            && read_u16_unit(dex, insns_off, cand + 4)? == 0x3560
            && read_u16_unit(dex, insns_off, cand + 15)? == 0x071A
            && read_u16_unit(dex, insns_off, cand + 16)? == accel_rot_sid
            && read_u16_unit(dex, insns_off, cand + 17)? == DALVIK_OP_INVOKE_STATIC_4
            && get_int_mids.contains(&read_u16_unit(dex, insns_off, cand + 18)?)
            && read_u16_unit(dex, insns_off, cand + 34)? == 0x0238
            && read_u16_unit(dex, insns_off, cand + 35)? == 0x0005
            && read_u16_unit(dex, insns_off, cand + 36)? == DALVIK_OP_INVOKE_VIRTUAL_1
            && upd_listener_mids.contains(&read_u16_unit(dex, insns_off, cand + 37)?)
            && read_u16_unit(dex, insns_off, cand + 38)? == 0x0009
        {
            block_start = Some(cand);
            break;
        }
    }
    let block_start =
        block_start.context("Failed locating user_rotation/accelerometer_rotation block in updateSettings")?;

    let const_one_v4 = DALVIK_OP_CONST_4 | 0x1400;
    let const_zero_v5 = DALVIK_OP_CONST_4 | 0x0500;
    let mut has_one = false;
    let mut has_zero = false;
    for idx in 0..block_start {
        let word = read_u16_unit(dex, insns_off, idx)?;
        if word == const_one_v4 {
            has_one = true;
        } else if word == const_zero_v5 {
            has_zero = true;
        }
    }
    if !has_one || !has_zero {
        bail!("Missing v4=1 / v5=0 setup in updateSettings");
    }
    if read_u16_unit(dex, insns_off, block_start + 6)? != 0x9752
        || read_u16_unit(dex, insns_off, block_start + 7)? != user_rot_fid
        || read_u16_unit(dex, insns_off, block_start + 26)? != 0x9852
        || read_u16_unit(dex, insns_off, block_start + 27)? != user_rot_mode_fid
    {
        bail!("Unexpected field references inside DisplayRotation.updateSettings");
    }

    write_u16_units(dex, insns_off, block_start, &repl_units)
}

fn patch_display_rotation_set_user_rotation(
    dex: &mut [u8],
    code_off: usize,
    accel_rot_sid: u16,
    user_rot_sid: u16,
    use_default_mids: &HashSet<u16>,
    put_int_mids: &HashSet<u16>,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 32 {
        bail!("Unexpected setUserRotation size: {insns_size}");
    }
    let branch_base = (0..insns_size.saturating_sub(29))
        .find(|&unit_idx| {
            read_u16_unit(dex, insns_off, unit_idx)
                .is_ok_and(|w| (w & 0xFF) == DALVIK_OP_INVOKE_VIRTUAL)
                && read_u16_unit(dex, insns_off, unit_idx + 1)
                    .is_ok_and(|mid| use_default_mids.contains(&mid))
        })
        .map(|unit_idx| unit_idx + 3)
        .context("Failed locating useDefaultSettingsProvider in setUserRotation")?;
    if branch_base + 27 > insns_size {
        bail!("Out-of-bounds branch in setUserRotation");
    }

    let move_res = read_u16_unit(dex, insns_off, branch_base)?;
    let zero_word = read_u16_unit(dex, insns_off, branch_base + 1)?;
    let one_word = read_u16_unit(dex, insns_off, branch_base + 2)?;
    if (move_res & 0xFF) != u16::from(DALVIK_OP_MOVE_RESULT)
        || (zero_word & 0xF0FF) != DALVIK_OP_CONST_4
        || (one_word & 0xF0FF) != (DALVIK_OP_CONST_4 | 0x1000)
    {
        bail!("Unexpected setup after useDefaultSettingsProvider");
    }

    let res_reg = (move_res >> 8) & 0xFF;
    let zero_reg = (zero_word >> 8) & 0x0F;
    let one_reg = (one_word >> 8) & 0x0F;
    let if_eqz_word = read_u16_unit(dex, insns_off, branch_base + 3)?;
    let if_ne_word = read_u16_unit(dex, insns_off, branch_base + 11)?;
    let if_ne_off = read_u16_unit(dex, insns_off, branch_base + 12)?;
    let goto_word = read_u16_unit(dex, insns_off, branch_base + 13)?;
    let move_zero_one = read_u16_unit(dex, insns_off, branch_base + 14)?;
    let expected_move = DALVIK_OP_MOVE | (one_reg << 12) | (zero_reg << 8);
    let branch_nopped = if_ne_word == DALVIK_OP_NOP
        && if_ne_off == DALVIK_OP_NOP
        && goto_word == DALVIK_OP_NOP
        && move_zero_one == DALVIK_OP_NOP;
    if if_eqz_word != (DALVIK_OP_IF_EQZ | (res_reg << 8)) {
        bail!("Unexpected accelerometer_rotation branch in setUserRotation");
    }
    if !branch_nopped
        && ((if_ne_word & 0xFF) != DALVIK_OP_IF_NE
            || ((if_ne_word >> 12) & 0x0F) != one_reg
            || if_ne_off != 3
            || goto_word != (DALVIK_OP_GOTO | 0x0200)
            || move_zero_one != expected_move)
    {
        bail!("Unexpected accelerometer_rotation branch in setUserRotation");
    }

    let accel_str_op = read_u16_unit(dex, insns_off, branch_base + 15)?;
    let accel_str_idx = read_u16_unit(dex, insns_off, branch_base + 16)?;
    let uid_word = read_u16_unit(dex, insns_off, branch_base + 17)?;
    let put_accel_op = read_u16_unit(dex, insns_off, branch_base + 18)?;
    let put_accel_mid = read_u16_unit(dex, insns_off, branch_base + 19)?;
    let put_accel_args = read_u16_unit(dex, insns_off, branch_base + 20)?;
    let user_str_op = read_u16_unit(dex, insns_off, branch_base + 21)?;
    let user_str_idx = read_u16_unit(dex, insns_off, branch_base + 22)?;
    let put_user_op = read_u16_unit(dex, insns_off, branch_base + 23)?;
    let put_user_mid = read_u16_unit(dex, insns_off, branch_base + 24)?;
    let put_user_args = read_u16_unit(dex, insns_off, branch_base + 25)?;
    let ret_word = read_u16_unit(dex, insns_off, branch_base + 26)?;
    if (accel_str_op & 0xFF) != DALVIK_OP_CONST_STRING
        || accel_str_idx != accel_rot_sid
        || (uid_word & 0xF0FF) != (DALVIK_OP_CONST_4 | 0xE000)
        || put_accel_op != DALVIK_OP_INVOKE_STATIC_4
        || !put_int_mids.contains(&put_accel_mid)
        || ((put_accel_args >> 8) & 0x0F) != zero_reg
        || (user_str_op & 0xFF) != DALVIK_OP_CONST_STRING
        || user_str_idx != user_rot_sid
        || put_user_op != DALVIK_OP_INVOKE_STATIC_4
        || !put_int_mids.contains(&put_user_mid)
        || ret_word != DALVIK_OP_RETURN_VOID
    {
        bail!("Unexpected Settings.System.putIntForUser sequence in setUserRotation");
    }
    if branch_nopped && ((put_user_args >> 8) & 0x0F) == one_reg {
        return Ok(());
    }

    nop_dalvik_units(dex, insns_off, branch_base + 11, branch_base + 15)?;
    let patched_user_args = (put_user_args & 0xF0FF) | (one_reg << 8);
    write_u16_unit(dex, insns_off, branch_base + 25, patched_user_args)
}

fn patch_display_rotation_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let dr_methods = some_or_false!(tables.class_methods.get(DISPLAY_ROTATION_CLS));
    let sym = DexLookup::new(dex, tables);
    let is_default_fid = sym.req_field_named(DISPLAY_ROTATION_CLS, "isDefaultDisplay")?;
    let user_rot_fid = sym.req_field_named(DISPLAY_ROTATION_CLS, "mUserRotation")?;
    let user_rot_mode_fid = sym.req_field_named(DISPLAY_ROTATION_CLS, "mUserRotationMode")?;

    let is_fixed_mids = tables.method_id_set(DISPLAY_ROTATION_CLS, "isFixedToUserRotation");
    let use_default_mids = tables.method_id_set(DISPLAY_ROTATION_CLS, "useDefaultSettingsProvider");
    let upd_listener_mids =
        tables.method_id_set(DISPLAY_ROTATION_CLS, "updateOrientationListenerLw");
    let get_int_mids = tables.method_id_set("Landroid/provider/Settings$System;", "getIntForUser");
    let put_int_mids = tables.method_id_set("Landroid/provider/Settings$System;", "putIntForUser");
    if is_fixed_mids.is_empty()
        || use_default_mids.is_empty()
        || upd_listener_mids.is_empty()
        || get_int_mids.is_empty()
        || put_int_mids.is_empty()
    {
        bail!("Missing expected DisplayRotation helper method IDs");
    }

    let user_rot_sid = tables.req_string("user_rotation")?;
    let accel_rot_sid = tables.req_string("accelerometer_rotation")?;

    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for entry in dr_methods {
        if matches!(
            entry.name.as_str(),
            "rotationForOrientation" | "updateSettings" | "setUserRotation"
        ) && entry.code_off != 0
        {
            if by_name.contains_key(entry.name.as_str()) {
                bail!("Unexpected overloaded DisplayRotation.{}", entry.name);
            }
            by_name.insert(entry.name.as_str(), entry.code_off);
        }
    }
    let rot_off = *by_name
        .get("rotationForOrientation")
        .context("Missing DisplayRotation.rotationForOrientation")?;
    let upd_off = *by_name
        .get("updateSettings")
        .context("Missing DisplayRotation.updateSettings")?;
    let set_off = *by_name
        .get("setUserRotation")
        .context("Missing DisplayRotation.setUserRotation")?;

    patch_display_rotation_for_orientation(dex, rot_off, is_default_fid, &is_fixed_mids)?;
    patch_display_rotation_update_settings(
        dex,
        upd_off,
        user_rot_sid,
        accel_rot_sid,
        &get_int_mids,
        user_rot_fid,
        user_rot_mode_fid,
        &upd_listener_mids,
    )?;
    patch_display_rotation_set_user_rotation(
        dex,
        set_off,
        accel_rot_sid,
        user_rot_sid,
        &use_default_mids,
        &put_int_mids,
    )?;
    Ok(true)
}

fn patch_usb_alsa_dualsense_denylist_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let alsa_methods = some_or_false!(tables.class_methods.get(USB_ALSA_MANAGER_CLS));
    let deny_mids =
        tables.method_id_set("Lcom/android/server/usb/UsbAlsaManager$DenyListEntry;", "<init>");
    if deny_mids.is_empty() {
        return Ok(false);
    }
    let mut patched = false;
    for entry in alsa_methods {
        if entry.name != "<clinit>" || entry.code_off == 0 {
            continue;
        }
        let (insns_sz, start) = get_method_insns(dex, entry.code_off)?;
        let end = dex.len().min(start + insns_sz * 2);

        let has_sony_vid = (start..=end.saturating_sub(4)).step_by(2).any(|scan| {
            read_u16(dex, scan).is_ok_and(|w| (w & 0xFF) == DALVIK_OP_CONST_16)
                && read_u16(dex, scan + 2).ok() == Some(USB_SONY_VID)
        });
        if !has_sony_vid {
            continue;
        }

        for pos in (start..=end.saturating_sub(4)).step_by(2) {
            if (read_u16(dex, pos)? & 0xFF) == DALVIK_OP_CONST_16
                && read_u16(dex, pos + 2)? == USB_DUALSENSE_PID
            {
                let scan_limit = end.min(pos + 20);
                let has_deny_ctor = ((pos + 4)..=scan_limit.saturating_sub(4))
                    .step_by(2)
                    .any(|cur| {
                        read_u16(dex, cur).is_ok_and(|w| (w & 0xFF) == DALVIK_OP_INVOKE_DIRECT)
                            && read_u16(dex, cur + 2).is_ok_and(|mid| deny_mids.contains(&mid))
                    });
                if has_deny_ctor {
                    write_u16(dex, pos + 2, USB_DENYLIST_PID_DISABLED)?;
                    patched = true;
                    break;
                }
            }
        }
    }
    Ok(patched)
}

fn patch_audio_route_controller_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let methods = some_or_false!(tables.class_methods.get(AUDIO_ROUTE_CALLBACK_CLS));
    let remove_mids = tables.method_id_set(AUDIO_MANAGER_CLS, "removePreferredDeviceForStrategy");
    if remove_mids.is_empty() {
        return Ok(false);
    }
    let remove_mid_list: Vec<u16> = remove_mids.into_iter().collect();
    let mut patched = 0usize;
    for entry in methods {
        if entry.name != "onAudioDevicesAdded" || entry.code_off == 0 {
            continue;
        }
        let (insns_sz, start) = get_method_insns(dex, entry.code_off)?;
        let end = dex.len().min(start + insns_sz * 2);
        patched += nop_invoke3_in_range(
            dex,
            start,
            end,
            DALVIK_OP_INVOKE_VIRTUAL_2,
            &remove_mid_list,
            true,
        );
    }
    Ok(patched > 0)
}

fn patch_start_persistent_apps_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let ams_methods = some_or_false!(tables.class_methods.get(ACTIVITY_MANAGER_SERVICE_CLS));
    let sym = DexLookup::new(dex, tables);
    let uid_fid = some_or_false!(sym.field_named(APPLICATION_INFO_CLS, "uid")?);
    let pkg_fid = some_or_false!(sym.field_named(APPLICATION_INFO_CLS, "packageName")?);

    let mut equals_mids = HashSet::new();
    for owner in ["Ljava/lang/Object;", "Ljava/lang/String;"] {
        if let Some(mids) = tables.method_ids(owner, "equals") {
            equals_mids.extend(mids.iter().copied());
        }
    }
    if equals_mids.is_empty() {
        return Ok(false);
    }

    for entry in ams_methods {
        if entry.name != "startPersistentApps" || entry.code_off == 0 {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        if insns_size < 10 {
            continue;
        }

        for unit_idx in 0..=insns_size - 6 {
            let op0 = read_u16_unit(dex, insns_off, unit_idx)?;
            let word1 = read_u16_unit(dex, insns_off, unit_idx + 1)?;
            let op2 = read_u16_unit(dex, insns_off, unit_idx + 2)?;
            let word3 = read_u16_unit(dex, insns_off, unit_idx + 3)?;
            let op4 = read_u16_unit(dex, insns_off, unit_idx + 4)?;
            let reg_dst = (op0 >> 8) & 0xF;
            let reg_imm = (op2 >> 8) & 0xFF;
            if (op0 & 0xFF) == DALVIK_OP_IGET
                && word1 == uid_fid
                && (op2 & 0xFF) == DALVIK_OP_CONST_16
                && word3 == PERSISTENT_MIN_ALLOWED_UID
                && (op4 & 0xFF) == DALVIK_OP_IF_LT
                && ((op4 >> 8) & 0xF) == reg_dst
                && ((op4 >> 12) & 0xF) == reg_imm
            {
                return Ok(true);
            }
        }

        let decode_const_android = |pos: usize| -> Result<Option<(usize, u16)>> {
            if pos + 2 > insns_size {
                return Ok(None);
            }
            let word0 = read_u16_unit(dex, insns_off, pos)?;
            let op = word0 & 0xFF;
            let reg = (word0 >> 8) & 0xFF;
            if op == DALVIK_OP_CONST_STRING {
                let str_idx = read_u16_unit(dex, insns_off, pos + 1)? as usize;
                if tables.strings.get(str_idx).map(String::as_str) == Some("android") {
                    return Ok(Some((2, reg)));
                }
            } else if op == super::dex::DALVIK_OP_CONST_STRING_JUMBO && pos + 3 <= insns_size {
                let low = u32::from(read_u16_unit(dex, insns_off, pos + 1)?);
                let high = u32::from(read_u16_unit(dex, insns_off, pos + 2)?);
                let str_idx = (low | (high << 16)) as usize;
                if tables.strings.get(str_idx).map(String::as_str) == Some("android") {
                    return Ok(Some((3, reg)));
                }
            }
            Ok(None)
        };

        let decode_iget_pkg = |pos: usize| -> Result<Option<(u16, u16)>> {
            if pos + 2 > insns_size {
                return Ok(None);
            }
            let word0 = read_u16_unit(dex, insns_off, pos)?;
            if (word0 & 0xFF) == DALVIK_OP_IGET_OBJECT
                && read_u16_unit(dex, insns_off, pos + 1)? == pkg_fid
            {
                return Ok(Some(((word0 >> 8) & 0xF, (word0 >> 12) & 0xF)));
            }
            Ok(None)
        };

        for unit_idx in 0..=insns_size - 10 {
            let parsed_pair = if let Some((const_len, reg_str)) = decode_const_android(unit_idx)? {
                decode_iget_pkg(unit_idx + const_len)?
                    .map(|(reg_pkg, reg_app)| (const_len + 2, reg_str, reg_pkg, reg_app))
            } else if let Some((reg_pkg, reg_app)) = decode_iget_pkg(unit_idx)? {
                decode_const_android(unit_idx + 2)?
                    .map(|(const_len, reg_str)| (const_len + 2, reg_str, reg_pkg, reg_app))
            } else {
                None
            };

            let Some((prefix_len, reg_str, reg_pkg, reg_app)) = parsed_pair else {
                continue;
            };
            let inv_pos = unit_idx + prefix_len;
            if inv_pos + 6 > insns_size {
                continue;
            }
            let inv_w0 = read_u16_unit(dex, insns_off, inv_pos)?;
            let inv_w1 = read_u16_unit(dex, insns_off, inv_pos + 1)?;
            let inv_w2 = read_u16_unit(dex, insns_off, inv_pos + 2)?;
            if (inv_w0 & 0xFF) != DALVIK_OP_INVOKE_VIRTUAL
                || (inv_w0 >> 12) != 2
                || !equals_mids.contains(&inv_w1)
            {
                continue;
            }
            let arg0 = inv_w2 & 0xF;
            let arg1 = (inv_w2 >> 4) & 0xF;
            if !((arg0 == reg_str && arg1 == reg_pkg) || (arg0 == reg_pkg && arg1 == reg_str)) {
                continue;
            }

            let mr_w0 = read_u16_unit(dex, insns_off, inv_pos + 3)?;
            if (mr_w0 & 0xFF) != u16::from(DALVIK_OP_MOVE_RESULT) {
                continue;
            }
            let reg_res = (mr_w0 >> 8) & 0xFF;

            let br_pos = inv_pos + 4;
            let br_w0 = read_u16_unit(dex, insns_off, br_pos)?;
            let rel_off = read_s16_unit(dex, insns_off, br_pos + 1)?;
            if (br_w0 & 0xFF) != DALVIK_OP_IF_NEZ || ((br_w0 >> 8) & 0xF) != reg_res {
                continue;
            }

            let seq_len = prefix_len + 6;
            let skip_target = br_pos as isize + rel_off as isize;
            if reg_str >= 16
                || reg_pkg >= 16
                || reg_app >= 16
                || reg_str == reg_pkg
                || reg_str == reg_app
                || reg_pkg == reg_app
                || skip_target <= (unit_idx + seq_len) as isize
                || skip_target > insns_size as isize
            {
                continue;
            }

            let br_delta = i16::try_from(skip_target - (unit_idx + 4) as isize)
                .context("startPersistentApps branch offset overflow")?;
            write_u16_units_and_nop(
                dex,
                insns_off,
                unit_idx,
                &[
                    DALVIK_OP_IGET | (reg_str << 8) | (reg_app << 12),
                    uid_fid,
                    DALVIK_OP_CONST_16 | (reg_pkg << 8),
                    PERSISTENT_MIN_ALLOWED_UID,
                    DALVIK_OP_IF_LT | (reg_str << 8) | (reg_pkg << 12),
                    br_delta as u16,
                ],
                unit_idx + seq_len,
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

#[doc(hidden)]
pub fn patch_phone_window_manager_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let sym = DexLookup::new(dex, tables);
    let code_off = some_or_false!(sym.method_code_off(
        PHONE_WINDOW_MANAGER_CLS,
        "checkAddPermission",
        "I",
        &["I", "Z", "Ljava/lang/String;", "[I", "I"],
    )?);

    let priv_flags_fid = some_or_false!(sym.field(APPLICATION_INFO_CLS, "privateFlags", "I")?);
    let target_sdk_fid = some_or_false!(sym.field(APPLICATION_INFO_CLS, "targetSdkVersion", "I")?);
    let pwm_context_fid =
        some_or_false!(sym.field(PHONE_WINDOW_MANAGER_CLS, "mContext", ANDROID_CONTEXT_CLS)?);
    let pwm_funcs_fid = some_or_false!(sym.field(
        PHONE_WINDOW_MANAGER_CLS,
        "mWindowManagerFuncs",
        WINDOW_MANAGER_FUNCS_CLS,
    )?);
    let pwm_appops_fid =
        some_or_false!(sym.field(PHONE_WINDOW_MANAGER_CLS, "mAppOpsManager", APP_OPS_MANAGER_CLS)?);

    let check_perm_mid = some_or_false!(sym.method(
        ANDROID_CONTEXT_CLS,
        "checkCallingOrSelfPermission",
        "I",
        &["Ljava/lang/String;"],
    )?);
    let is_vdev_owner_mid = some_or_false!(sym.method(
        WINDOW_MANAGER_FUNCS_CLS,
        "isCallerVirtualDeviceOwner",
        "Z",
        &["I", "I"],
    )?);
    let is_display_trusted_mid =
        some_or_false!(sym.method(WINDOW_MANAGER_FUNCS_CLS, "isDisplayTrusted", "Z", &["I"])?);
    let note_op_mid = some_or_false!(sym.method(
        APP_OPS_MANAGER_CLS,
        "noteOpNoThrow",
        "I",
        &["I", "I", "Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;"],
    )?);

    let sys_app_overlay_str =
        some_or_false!(sym.string("android.permission.SYSTEM_APPLICATION_OVERLAY"));
    let create_vdev_str = some_or_false!(sym.string("android.permission.CREATE_VIRTUAL_DEVICE"));
    let check_add_str = some_or_false!(sym.string("check-add"));
    let sys_alert_win_str = some_or_false!(sym.string("android.permission.SYSTEM_ALERT_WINDOW"));

    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;

    for pair in offsets.windows(2) {
        let w0 = read_u16_unit(dex, insns_off, pair[0])?;
        let nw0 = read_u16_unit(dex, insns_off, pair[1])?;
        if (w0 & 0x00FF) == DALVIK_OP_IF_EQZ
            && (nw0 & 0x00FF) == DALVIK_OP_IGET
            && read_u16_unit(dex, insns_off, pair[1] + 1)? == priv_flags_fid
            && pair[1] + 4 < insns_size
            && (read_u16_unit(dex, insns_off, pair[1] + 2)? & 0x00FF) == super::dex::DALVIK_OP_CONST_31I
            && (u32::from(read_u16_unit(dex, insns_off, pair[1] + 3)?)
                | (u32::from(read_u16_unit(dex, insns_off, pair[1] + 4)?) << 16))
                == PRIVATE_FLAGS_SYSTEM_EXT_PRIVILEGED
        {
            return Ok(true);
        }
    }

    let mut found_anchor: Option<(usize, usize, usize, u16, u16, u16, u16)> = None;
    for pair in offsets.windows(2) {
        let eqz_unit = pair[0];
        let next_unit = pair[1];
        let eqz_w0 = read_u16_unit(dex, insns_off, eqz_unit)?;
        let const_w0 = read_u16_unit(dex, insns_off, next_unit)?;
        if (eqz_w0 & 0x00FF) != DALVIK_OP_IF_EQZ
            || (const_w0 & 0x00FF) != DALVIK_OP_CONST_16
            || read_u16_unit(dex, insns_off, next_unit + 1)? != OVERLAY_TYPE_APPLICATION_OVERLAY
        {
            continue;
        }
        let target_isize =
            eqz_unit as isize + isize::from(read_s16_unit(dex, insns_off, eqz_unit + 1)?);
        if target_isize <= next_unit as isize || target_isize as usize >= insns_size {
            continue;
        }
        let target_unit = target_isize as usize;
        let tgt_w0 = read_u16_unit(dex, insns_off, target_unit)?;
        if (tgt_w0 & 0x00FF) != DALVIK_OP_IGET_OBJECT
            || read_u16_unit(dex, insns_off, target_unit + 1)? != pwm_context_fid
        {
            continue;
        }
        let reg_this = (tgt_w0 >> 12) & 0xF;
        let reg_appinfo = (eqz_w0 >> 8) & 0xF;
        let ret_ok_unit = offsets
            .iter()
            .copied()
            .filter(|&cur_unit| cur_unit > target_unit && cur_unit + 2 < insns_size)
            .find_map(|cur_unit| {
                let rw0 = read_u16_unit(dex, insns_off, cur_unit).ok()?;
                let next_w0 = read_u16_unit(dex, insns_off, cur_unit + 1).ok()?;
                if (rw0 & 0x00FF) == DALVIK_OP_RETURN
                    && (next_w0 & 0x00FF) == DALVIK_OP_CONST_16
                    && read_u16_unit(dex, insns_off, cur_unit + 2).ok() == Some(0xFFF6)
                {
                    Some((cur_unit, (rw0 >> 8) & 0xFF))
                } else {
                    None
                }
            });
        let Some((ok_unit, reg_ok)) = ret_ok_unit else {
            continue;
        };
        let reg_denied = offsets
            .iter()
            .copied()
            .take_while(|&cur_unit| cur_unit < eqz_unit)
            .find_map(|cur_unit| {
                let w0 = read_u16_unit(dex, insns_off, cur_unit).ok()?;
                (w0 == 0x8412).then_some((w0 >> 8) & 0xF)
            });
        if let Some(denied_reg) = reg_denied {
            found_anchor = Some((
                eqz_unit,
                next_unit,
                ok_unit,
                reg_appinfo,
                reg_this,
                reg_ok,
                denied_reg,
            ));
            break;
        }
    }

    let Some((eqz_unit, block_start, ret_ok_unit, reg_appinfo, reg_this, reg_ok, reg_denied)) =
        found_anchor
    else {
        return Ok(false);
    };

    if reg_appinfo != 5 || reg_this != 15 || reg_ok != 6 || reg_denied != 4 {
        bail!(
            "Unexpected registers in PhoneWindowManager.checkAddPermission \
             (appinfo={reg_appinfo}, this={reg_this}, ok={reg_ok}, denied={reg_denied})"
        );
    }

    let has_out_appop_init = offsets.iter().any(|&unit_idx| {
        unit_idx < eqz_unit
            && read_u16_unit(dex, insns_off, unit_idx).ok()
                == Some((0x05 << 8) | super::dex::DALVIK_OP_APUT)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some((reg_ok << 8) | 19)
    });
    let has_note_op_range = offsets.iter().any(|&unit_idx| {
        unit_idx >= block_start
            && unit_idx < ret_ok_unit
            && read_u16_unit(dex, insns_off, unit_idx).ok()
                == Some((6 << 8) | DALVIK_OP_INVOKE_VIRTUAL_RANGE)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(note_op_mid)
            && read_u16_unit(dex, insns_off, unit_idx + 2).ok() == Some(9)
    });
    if !has_out_appop_init || !has_note_op_range {
        bail!("PhoneWindowManager.checkAddPermission register layout mismatch");
    }

    let slot_len = ret_ok_unit - block_start;
    let mut emit = DalvikEmitter::default();
    let lbl_fallback = emit.new_label();
    let lbl_sys_app_overlay = emit.new_label();
    let lbl_note_op = emit.new_label();
    let lbl_sdk23_check = emit.new_label();
    let lbl_internal_perm = emit.new_label();
    let lbl_ret_ok = emit.new_external_label(slot_len);

    emit.emit_iget(DALVIK_OP_IGET, 0, reg_appinfo, priv_flags_fid);
    emit.emit_const_32(7, PRIVATE_FLAGS_SYSTEM_EXT_PRIVILEGED);
    emit.emit_and_int_2addr(0, 7);
    emit.emit_if_test(DALVIK_OP_IF_NE, 0, 7, lbl_fallback);
    emit.emit_const_4(0, -1);
    emit.emit_aput(0, 19, reg_ok);
    emit.emit_return(reg_ok);

    emit.bind_label(lbl_fallback);
    emit.emit_const_16(7, OVERLAY_TYPE_APPLICATION_OVERLAY);
    emit.emit_if_test(DALVIK_OP_IF_EQ, 1, 7, lbl_sys_app_overlay);
    emit.emit_iget(DALVIK_OP_IGET, 1, reg_appinfo, target_sdk_fid);
    emit.emit_const_16(7, 26);
    emit.emit_if_test(DALVIK_OP_IF_GE, 1, 7, lbl_internal_perm);

    emit.bind_label(lbl_sys_app_overlay);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, reg_this, pwm_context_fid);
    emit.emit_const_string(1, sys_app_overlay_str);
    emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, check_perm_mid, 0, 1);
    emit.emit_move_result(1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_ret_ok);

    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 7, reg_this, pwm_funcs_fid);
    emit.emit_invoke_3(
        DALVIK_OP_INVOKE_INTERFACE_2 & 0xFF,
        is_vdev_owner_mid,
        7,
        2,
        11,
    );
    emit.emit_move_result(1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_note_op);
    emit.emit_invoke_2(
        DALVIK_OP_INVOKE_INTERFACE_1 & 0xFF,
        is_display_trusted_mid,
        7,
        2,
    );
    emit.emit_move_result(1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_note_op);
    emit.emit_const_string(2, create_vdev_str);
    emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, check_perm_mid, 0, 2);
    emit.emit_move_result(1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_ret_ok);

    emit.bind_label(lbl_note_op);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 9, reg_this, pwm_appops_fid);
    emit.emit_aget(10, 19, reg_ok);
    emit.emit_const_4(13, 0);
    emit.emit_const_string(14, check_add_str);
    emit.emit_invoke_virtual_range(note_op_mid, 9, 6);
    emit.emit_move_result(1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_ret_ok);
    emit.emit_if_test(DALVIK_OP_IF_EQ, 1, 8, lbl_ret_ok);
    emit.emit_const_4(2, 2);
    emit.emit_if_test(DALVIK_OP_IF_EQ, 1, 2, lbl_sdk23_check);

    emit.emit_const_string(1, sys_alert_win_str);
    emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, check_perm_mid, 0, 1);
    emit.emit_move_result(0);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_ret_ok);
    emit.emit_return(reg_denied);

    emit.bind_label(lbl_sdk23_check);
    emit.emit_iget(DALVIK_OP_IGET, 0, reg_appinfo, target_sdk_fid);
    emit.emit_const_16(1, 23);
    emit.emit_if_test(DALVIK_OP_IF_LT, 0, 1, lbl_ret_ok);
    emit.emit_return(reg_denied);

    emit.bind_label(lbl_internal_perm);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, reg_this, pwm_context_fid);
    emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, check_perm_mid, 0, 3);
    emit.emit_move_result(0);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_ret_ok);
    emit.emit_return(reg_denied);

    let internal_perm_unit = block_start
        + emit
            .label_rel(lbl_internal_perm)
            .context("Unbound internal_perm label")?;
    let eqz_delta = i16::try_from(internal_perm_unit as isize - eqz_unit as isize)
        .context("if-eqz branch delta overflow in checkAddPermission")?;
    let units = emit.finish(slot_len)?;
    write_u16_unit(dex, insns_off, eqz_unit + 1, eqz_delta as u16)?;
    write_u16_units(dex, insns_off, block_start, &units)?;
    Ok(true)
}

fn resolve_switch_mute_entry_unit(
    dex: &[u8],
    insns_off: usize,
    insns_size: usize,
    switch_unit: usize,
    switch_op: u16,
) -> Result<Option<usize>> {
    let payload_rel = read_i32_unit(dex, insns_off, switch_unit + 1)?;
    let payload_isize = switch_unit as isize + payload_rel as isize;
    if payload_isize < 0 || payload_isize as usize + 2 > insns_size {
        bail!("Switch payload out of bounds in PhoneWindowManager");
    }
    let payload_unit = payload_isize as usize;
    let ident = read_u16_unit(dex, insns_off, payload_unit)?;
    let count = read_u16_unit(dex, insns_off, payload_unit + 1)? as usize;

    if switch_op == DALVIK_OP_PACKED_SWITCH {
        if ident != 0x0100 || payload_unit + 4 + count * 2 > insns_size {
            bail!("Malformed packed-switch-data payload in PhoneWindowManager");
        }
        let first_key = read_i32_unit(dex, insns_off, payload_unit + 2)?;
        let Some(delta) = KEYCODE_MUTE.checked_sub(first_key) else {
            return Ok(None);
        };
        if delta < 0 || delta as usize >= count {
            return Ok(None);
        }
        return Ok(Some(payload_unit + 4 + (delta as usize) * 2));
    }

    if ident != 0x0200 || payload_unit + 2 + count * 4 > insns_size {
        bail!("Malformed sparse-switch-data payload in PhoneWindowManager");
    }
    for key_idx in 0..count {
        let key_val = read_i32_unit(dex, insns_off, payload_unit + 2 + key_idx * 2)?;
        if key_val == KEYCODE_MUTE {
            return Ok(Some(payload_unit + 2 + count * 2 + key_idx * 2));
        }
    }
    Ok(None)
}

fn resolve_switch_cascade_default_unit(
    dex: &[u8],
    insns_off: usize,
    insns_size: usize,
    offsets: &[usize],
    switch_pos: usize,
) -> Result<usize> {
    let mut after_pos = switch_pos + 1;
    while let Some(&unit_idx) = offsets.get(after_pos) {
        let op = read_u16_unit(dex, insns_off, unit_idx)? & 0x00FF;
        if op != DALVIK_OP_PACKED_SWITCH && op != DALVIK_OP_SPARSE_SWITCH {
            break;
        }
        after_pos += 1;
    }
    let &after_unit = offsets
        .get(after_pos)
        .context("Missing fallthrough instruction after switch cascade")?;
    let after_w0 = read_u16_unit(dex, insns_off, after_unit)?;
    let target_isize = match after_w0 & 0x00FF {
        DALVIK_OP_GOTO => after_unit as isize + ((after_w0 as i16) >> 8) as isize,
        DALVIK_OP_GOTO_16 => {
            after_unit as isize + isize::from(read_s16_unit(dex, insns_off, after_unit + 1)?)
        }
        DALVIK_OP_GOTO_32 => after_unit as isize + read_i32_unit(dex, insns_off, after_unit + 1)? as isize,
        _ => after_unit as isize,
    };
    if target_isize < 0 || target_isize as usize >= insns_size {
        bail!("Switch cascade default target out of bounds in PhoneWindowManager");
    }
    Ok(target_isize as usize)
}

fn is_invoke_to_method(dex: &[u8], insns_off: usize, unit_idx: usize, target_mid: u16) -> Result<bool> {
    let op = read_u16_unit(dex, insns_off, unit_idx)? & 0x00FF;
    let is_invoke = matches!(
        op,
        DALVIK_OP_INVOKE_VIRTUAL
            | DALVIK_OP_INVOKE_DIRECT
            | DALVIK_OP_INVOKE_VIRTUAL_RANGE
            | DALVIK_OP_INVOKE_DIRECT_RANGE
    );
    Ok(is_invoke && read_u16_unit(dex, insns_off, unit_idx + 1)? == target_mid)
}

fn block_invokes_method(
    dex: &[u8],
    insns_off: usize,
    offsets: &[usize],
    start_unit: usize,
    target_mid: u16,
) -> Result<bool> {
    let Some(start_pos) = offsets.iter().position(|&unit_idx| unit_idx == start_unit) else {
        return Ok(false);
    };
    for &unit_idx in offsets[start_pos..].iter().take(32) {
        if is_invoke_to_method(dex, insns_off, unit_idx, target_mid)? {
            return Ok(true);
        }
        let op = read_u16_unit(dex, insns_off, unit_idx)? & 0x00FF;
        if matches!(
            op,
            DALVIK_OP_GOTO
                | DALVIK_OP_GOTO_16
                | DALVIK_OP_GOTO_32
                | DALVIK_OP_RETURN_VOID
                | DALVIK_OP_RETURN
                | DALVIK_OP_RETURN_WIDE
                | DALVIK_OP_RETURN_OBJECT
                | DALVIK_OP_THROW
        ) {
            break;
        }
    }
    Ok(false)
}

#[doc(hidden)]
pub fn patch_phone_window_manager_mute_key_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let sym = DexLookup::new(dex, tables);
    let code_off = some_or_false!(sym.method_code_off(
        PHONE_WINDOW_MANAGER_CLS,
        "interceptKeyBeforeQueueing",
        "I",
        &["Landroid/view/KeyEvent;", "I"],
    )?);
    let toggle_mute_mid = some_or_false!(sym.method(
        PHONE_WINDOW_MANAGER_CLS,
        "toggleMicrophoneMuteFromKey",
        "V",
        &[],
    )?);

    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
    let mut invokes_toggle_mute = false;
    for &unit_idx in &offsets {
        if is_invoke_to_method(dex, insns_off, unit_idx, toggle_mute_mid)? {
            invokes_toggle_mute = true;
            break;
        }
    }
    if !invokes_toggle_mute {
        return Ok(false);
    }

    for (switch_pos, &switch_unit) in offsets.iter().enumerate() {
        let op = read_u16_unit(dex, insns_off, switch_unit)? & 0x00FF;
        if op != DALVIK_OP_PACKED_SWITCH && op != DALVIK_OP_SPARSE_SWITCH {
            continue;
        }
        let Some(entry_unit) =
            resolve_switch_mute_entry_unit(dex, insns_off, insns_size, switch_unit, op)?
        else {
            continue;
        };
        let default_unit =
            resolve_switch_cascade_default_unit(dex, insns_off, insns_size, &offsets, switch_pos)?;
        let cur_rel = read_i32_unit(dex, insns_off, entry_unit)?;
        let mute_isize = switch_unit as isize + cur_rel as isize;
        if mute_isize < 0 || mute_isize as usize >= insns_size {
            bail!("KEYCODE_MUTE switch target out of bounds in PhoneWindowManager");
        }
        let mute_unit = mute_isize as usize;
        if mute_unit == default_unit {
            return Ok(true);
        }
        if block_invokes_method(dex, insns_off, &offsets, mute_unit, toggle_mute_mid)? {
            let new_rel = i32::try_from(default_unit as isize - switch_unit as isize)
                .context("KEYCODE_MUTE switch delta overflow in PhoneWindowManager")?;
            write_i32_unit(dex, insns_off, entry_unit, new_rel)?;
            return Ok(true);
        }
    }

    bail!(
        "Failed locating KEYCODE_MUTE switch branch calling toggleMicrophoneMuteFromKey \
         in PhoneWindowManager.interceptKeyBeforeQueueing"
    );
}

#[doc(hidden)]
pub fn patch_wm_session_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let sym = DexLookup::new(dex, tables);
    let code_off = some_or_false!(sym.method_code_off(
        WM_SESSION_CLS,
        "<init>",
        "V",
        &[
            WINDOW_MANAGER_SERVICE_CLS,
            "Landroid/view/IWindowSessionCallback;",
            "I",
            "I",
        ],
    )?);

    let sess_process_fid =
        some_or_false!(sym.field(WM_SESSION_CLS, "mProcess", WINDOW_PROCESS_CONTROLLER_CLS)?);
    let proc_info_fid =
        some_or_false!(sym.field(WINDOW_PROCESS_CONTROLLER_CLS, "mInfo", APPLICATION_INFO_CLS)?);
    let appinfo_priv_flags_fid =
        some_or_false!(sym.field(APPLICATION_INFO_CLS, "privateFlags", "I")?);
    let wms_context_fid =
        some_or_false!(sym.field(WINDOW_MANAGER_SERVICE_CLS, "mContext", ANDROID_CONTEXT_CLS)?);
    let wms_atm_fid =
        some_or_false!(sym.field(WINDOW_MANAGER_SERVICE_CLS, "mAtmService", ATM_SERVICE_CLS)?);
    let wms_show_alert_fid = some_or_false!(sym.field(
        WINDOW_MANAGER_SERVICE_CLS,
        "mShowAlertWindowNotifications",
        "Z",
    )?);

    let sess_can_add_internal_fid =
        some_or_false!(sym.field(WM_SESSION_CLS, "mCanAddInternalSystemWindow", "Z")?);
    let sess_can_force_insets_fid =
        some_or_false!(sym.field(WM_SESSION_CLS, "mCanForceShowingInsets", "Z")?);
    let sess_can_hide_overlay_fid =
        some_or_false!(sym.field(WM_SESSION_CLS, "mCanHideNonSystemOverlayWindows", "Z")?);

    let check_perm_mid = some_or_false!(sym.method(
        ANDROID_CONTEXT_CLS,
        "checkCallingOrSelfPermission",
        "I",
        &["Ljava/lang/String;"],
    )?);
    let is_recents_mid =
        some_or_false!(sym.method(ATM_SERVICE_CLS, "isCallerRecents", "Z", &["I"])?);

    let internal_sys_win_str =
        some_or_false!(sym.string("android.permission.INTERNAL_SYSTEM_WINDOW"));
    let status_bar_svc_str = some_or_false!(sym.string("android.permission.STATUS_BAR_SERVICE"));
    let hide_non_sys_str =
        some_or_false!(sym.string("android.permission.HIDE_NON_SYSTEM_OVERLAY_WINDOWS"));
    let hide_overlay_str = some_or_false!(sym.string("android.permission.HIDE_OVERLAY_WINDOWS"));

    let mut single_perm_fields = Vec::with_capacity(5);
    for (perm_name, field_name) in [
        (
            "android.permission.SYSTEM_APPLICATION_OVERLAY",
            "mCanCreateSystemApplicationOverlay",
        ),
        (
            "android.permission.START_TASKS_FROM_RECENTS",
            "mCanStartTasksFromRecents",
        ),
        (
            "android.permission.SET_UNRESTRICTED_KEEP_CLEAR_AREAS",
            "mSetsUnrestrictedKeepClearAreas",
        ),
        (
            "android.permission.SET_UNRESTRICTED_GESTURE_EXCLUSION",
            "mCanSetUnrestrictedGestureExclusion",
        ),
        (
            "android.permission.ALWAYS_UPDATE_WALLPAPER",
            "mCanAlwaysUpdateWallpaper",
        ),
    ] {
        let perm_sid = some_or_false!(sym.string(perm_name));
        let field_fid = some_or_false!(sym.field(WM_SESSION_CLS, field_name, "Z")?);
        single_perm_fields.push((perm_sid, field_fid));
    }

    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;

    let mut found_span: Option<(usize, usize, u16, u16, u16)> = None;
    for (idx, &unit_idx) in offsets.iter().enumerate() {
        let w0 = read_u16_unit(dex, insns_off, unit_idx)?;
        if (w0 & 0x00FF) != DALVIK_OP_IPUT_OBJECT
            || read_u16_unit(dex, insns_off, unit_idx + 1)? != sess_process_fid
        {
            continue;
        }
        let reg_proc = (w0 >> 8) & 0xF;
        let reg_this = (w0 >> 12) & 0xF;
        let eqz_opt = offsets[idx + 1..].iter().take(6).copied().find(|&scan| {
            read_u16_unit(dex, insns_off, scan)
                .map(|op| (op & 0x00FF) == DALVIK_OP_IF_EQZ && ((op >> 8) & 0xF) == reg_proc)
                .unwrap_or(false)
        });
        let Some(eqz_unit) = eqz_opt else {
            continue;
        };
        let block_start = eqz_unit + 2;
        let end_opt = offsets.iter().copied().find(|&scan| {
            scan > block_start
                && scan + 1 < insns_size
                && read_u16_unit(dex, insns_off, scan)
                    .map(|op| (op & 0x00FF) == DALVIK_OP_IGET_BOOLEAN)
                    .unwrap_or(false)
                && read_u16_unit(dex, insns_off, scan + 1).ok() == Some(wms_show_alert_fid)
        });
        if let Some(block_end) = end_opt {
            let end_w0 = read_u16_unit(dex, insns_off, block_end)?;
            let reg_wms = (end_w0 >> 12) & 0xF;
            found_span = Some((block_start, block_end, reg_proc, reg_this, reg_wms));
            break;
        }
    }

    let Some((block_start, block_end, reg_proc, reg_this, reg_wms)) = found_span else {
        return Ok(false);
    };
    if reg_proc != 2 || reg_this != 4 || reg_wms != 5 {
        bail!("Unexpected registers in Session.<init> (proc={reg_proc}, this={reg_this}, wms={reg_wms})");
    }

    let first_w0 = read_u16_unit(dex, insns_off, block_start)?;
    if (first_w0 & 0x00FF) == DALVIK_OP_IGET_OBJECT
        && read_u16_unit(dex, insns_off, block_start + 1)? == proc_info_fid
    {
        return Ok(true);
    }

    let slot_len = block_end - block_start;
    let mut emit = DalvikEmitter::default();

    let emit_check_perm = |emit: &mut DalvikEmitter, ctx_reg: u16, perm_sid: u16| {
        emit.emit_const_string(3, perm_sid);
        emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, check_perm_mid, ctx_reg, 3);
        emit.emit_move_result(1);
    };
    let emit_store_bool = |emit: &mut DalvikEmitter,
                           lbl_allow: Option<usize>,
                           lbl_deny: usize,
                           deny_from_v0: bool,
                           field_fid: u16| {
        let lbl_store = emit.new_label();
        if let Some(allow) = lbl_allow {
            emit.bind_label(allow);
        }
        emit.emit_move(1, 2);
        emit.emit_goto_short(lbl_store);
        emit.bind_label(lbl_deny);
        if deny_from_v0 {
            emit.emit_move(1, 0);
        } else {
            emit.emit_const_4(1, 0);
        }
        emit.bind_label(lbl_store);
        emit.emit_iput(DALVIK_OP_IPUT_BOOLEAN, 1, reg_this, field_fid);
    };

    let lbl_check_internal = emit.new_label();
    let lbl_allow_internal = emit.new_label();
    let lbl_deny_internal = emit.new_label();
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 1, reg_proc, proc_info_fid);
    emit.emit_const_4(2, 1);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_check_internal);
    emit.emit_iget(DALVIK_OP_IGET, 1, 1, appinfo_priv_flags_fid);
    emit.emit_const_32(3, PRIVATE_FLAGS_SYSTEM_EXT_PRIVILEGED);
    emit.emit_and_int_2addr(1, 3);
    emit.emit_if_test(DALVIK_OP_IF_EQ, 1, 3, lbl_allow_internal);

    emit.bind_label(lbl_check_internal);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 1, reg_wms, wms_context_fid);
    emit_check_perm(&mut emit, 1, internal_sys_win_str);
    emit.emit_if_zero(DALVIK_OP_IF_NEZ, 1, lbl_deny_internal);
    emit_store_bool(
        &mut emit,
        Some(lbl_allow_internal),
        lbl_deny_internal,
        true,
        sess_can_add_internal_fid,
    );

    let lbl_allow_force = emit.new_label();
    let lbl_deny_force = emit.new_label();
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 1, reg_wms, wms_atm_fid);
    emit.emit_invoke_2(DALVIK_OP_INVOKE_VIRTUAL, is_recents_mid, 1, 8);
    emit.emit_move_result(1);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, reg_wms, wms_context_fid);
    emit.emit_if_zero(DALVIK_OP_IF_NEZ, 1, lbl_allow_force);
    emit_check_perm(&mut emit, 0, status_bar_svc_str);
    emit.emit_if_zero(DALVIK_OP_IF_NEZ, 1, lbl_deny_force);
    emit_store_bool(
        &mut emit,
        Some(lbl_allow_force),
        lbl_deny_force,
        false,
        sess_can_force_insets_fid,
    );

    let lbl_allow_hide = emit.new_label();
    let lbl_deny_hide = emit.new_label();
    emit_check_perm(&mut emit, 0, hide_non_sys_str);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 1, lbl_allow_hide);
    emit_check_perm(&mut emit, 0, hide_overlay_str);
    emit.emit_if_zero(DALVIK_OP_IF_NEZ, 1, lbl_deny_hide);
    emit_store_bool(
        &mut emit,
        Some(lbl_allow_hide),
        lbl_deny_hide,
        false,
        sess_can_hide_overlay_fid,
    );

    for (perm_str, sess_fid) in single_perm_fields {
        let lbl_deny = emit.new_label();
        emit_check_perm(&mut emit, 0, perm_str);
        emit.emit_if_zero(DALVIK_OP_IF_NEZ, 1, lbl_deny);
        emit_store_bool(&mut emit, None, lbl_deny, false, sess_fid);
    }

    emit.emit_const_4(0, 0);

    let units = emit.finish(slot_len)?;
    write_u16_units(dex, insns_off, block_start, &units)?;
    Ok(true)
}

#[doc(hidden)]
pub fn patch_display_policy_validate_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let sym = DexLookup::new(dex, tables);
    let code_off = some_or_false!(sym.method_code_off(
        DISPLAY_POLICY_CLS,
        "validateAddingWindowLw",
        "I",
        &[WINDOW_MANAGER_LAYOUT_PARAMS_CLS, "I", "I"],
    )?);

    let hdr = read_code_header(dex, code_off)?;
    if hdr.regs != 9 || hdr.ins != 4 || hdr.outs != 5 {
        bail!(
            "Unexpected DisplayPolicy.validateAddingWindowLw frame (regs={}, ins={}, outs={})",
            hdr.regs,
            hdr.ins,
            hdr.outs
        );
    }

    let lp_priv_flags_fid =
        some_or_false!(sym.field(WINDOW_MANAGER_LAYOUT_PARAMS_CLS, "privateFlags", "I")?);
    let lp_type_fid = some_or_false!(sym.field(WINDOW_MANAGER_LAYOUT_PARAMS_CLS, "type", "I")?);
    let lp_provided_insets_fid = some_or_false!(sym.field(
        WINDOW_MANAGER_LAYOUT_PARAMS_CLS,
        "providedInsets",
        "[Landroid/view/InsetsFrameProvider;",
    )?);
    let dp_context_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mContext", ANDROID_CONTEXT_CLS)?);
    let dp_service_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mService", WINDOW_MANAGER_SERVICE_CLS)?);
    let dp_notif_shade_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mNotificationShade", WINDOW_STATE_CLS)?);
    let dp_nav_bar_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mNavigationBar", WINDOW_STATE_CLS)?);
    let dp_status_bar_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mStatusBar", WINDOW_STATE_CLS)?);
    let wms_atm_fid =
        some_or_false!(sym.field(WINDOW_MANAGER_SERVICE_CLS, "mAtmService", ATM_SERVICE_CLS)?);
    let proc_info_fid =
        some_or_false!(sym.field(WINDOW_PROCESS_CONTROLLER_CLS, "mInfo", APPLICATION_INFO_CLS)?);
    let appinfo_priv_flags_fid =
        some_or_false!(sym.field(APPLICATION_INFO_CLS, "privateFlags", "I")?);

    let get_proc_ctrl_mid = some_or_false!(sym.method(
        ATM_SERVICE_CLS,
        "getProcessController",
        WINDOW_PROCESS_CONTROLLER_CLS,
        &["I", "I"],
    )?);
    let enforce_perm_mid = some_or_false!(sym.method(
        ANDROID_CONTEXT_CLS,
        "enforcePermission",
        "V",
        &["Ljava/lang/String;", "I", "I", "Ljava/lang/String;"],
    )?);
    let enforce_task_perm_mid = some_or_false!(sym.method(
        ATM_SERVICE_CLS,
        "enforceTaskPermission",
        "V",
        &["Ljava/lang/String;"],
    )?);
    let win_is_alive_mid = some_or_false!(sym.method(WINDOW_STATE_CLS, "isAlive", "Z", &[])?);

    let display_policy_str = some_or_false!(sym.string("DisplayPolicy"));
    let internal_sys_win_str =
        some_or_false!(sym.string("android.permission.INTERNAL_SYSTEM_WINDOW"));
    let status_bar_svc_str = some_or_false!(sym.string("android.permission.STATUS_BAR_SERVICE"));

    let (insns_size, insns_off) = (hdr.insns_size, hdr.insns_off);
    let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;

    let Some(provided_insets_unit) = offsets.iter().copied().find(|&unit_idx| {
        unit_idx + 1 < insns_size
            && read_u16_unit(dex, insns_off, unit_idx)
                .map(|w0| (w0 & 0xF0FF) == ((6 << 12) | DALVIK_OP_IGET_OBJECT))
                .unwrap_or(false)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(lp_provided_insets_fid)
    }) else {
        return Ok(false);
    };

    let already_patched = offsets.iter().any(|&unit_idx| {
        unit_idx < 0x20
            && unit_idx + 2 < provided_insets_unit
            && read_u16_unit(dex, insns_off, unit_idx)
                .map(|w0| (w0 & 0x00FF) == DALVIK_OP_INVOKE_VIRTUAL)
                .unwrap_or(false)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(get_proc_ctrl_mid)
    });
    if already_patched {
        return Ok(true);
    }

    let has_trusted_header = provided_insets_unit >= 0x10
        && read_u16_unit(dex, insns_off, 0)? == ((6 << 12) | DALVIK_OP_IGET)
        && read_u16_unit(dex, insns_off, 1)? == lp_priv_flags_fid
        && read_u16_unit(dex, insns_off, 3)? == PRIVATE_FLAG_TRUSTED_OVERLAY_HIGH16
        && offsets.iter().any(|&unit_idx| {
            unit_idx < 0x18
                && unit_idx + 2 < provided_insets_unit
                && read_u16_unit(dex, insns_off, unit_idx)
                    .map(|w0| (w0 & 0x00FF) == DALVIK_OP_INVOKE_VIRTUAL)
                    .unwrap_or(false)
                && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(enforce_perm_mid)
        });
    if !has_trusted_header {
        return Ok(false);
    }

    let wms_is_vdev_owner_mid = some_or_false!(sym.method(
        WINDOW_MANAGER_SERVICE_CLS,
        "isCallerVirtualDeviceOwner",
        "Z",
        &["I", "I"],
    )?);
    let invokes_vdev_owner = offsets.iter().any(|&unit_idx| {
        unit_idx + 2 < provided_insets_unit
            && read_u16_unit(dex, insns_off, unit_idx)
                .map(|w0| (w0 & 0x00FF) == DALVIK_OP_INVOKE_VIRTUAL)
                .unwrap_or(false)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(wms_is_vdev_owner_mid)
    });
    if !invokes_vdev_owner {
        return Ok(false);
    }

    let dp_display_content_fid =
        some_or_false!(sym.field(DISPLAY_POLICY_CLS, "mDisplayContent", DISPLAY_CONTENT_CLS)?);
    let dc_get_display_id_mid =
        some_or_false!(sym.method(DISPLAY_CONTENT_CLS, "getDisplayId", "I", &[])?);
    let dc_is_trusted_mid =
        some_or_false!(sym.method(DISPLAY_CONTENT_CLS, "isTrusted", "Z", &[])?);
    let create_vdev_str = some_or_false!(sym.string("android.permission.CREATE_VIRTUAL_DEVICE"));

    let mut emit = DalvikEmitter::default();
    let lbl_enforce_internal = emit.new_label();
    let lbl_after_trusted = emit.new_label();
    let lbl_perm_select = emit.new_label();
    let lbl_end = emit.new_external_label(provided_insets_unit);

    emit.emit_iget(DALVIK_OP_IGET, 0, 6, lp_priv_flags_fid);
    emit.emit_const_high16(1, PRIVATE_FLAG_TRUSTED_OVERLAY_HIGH16);
    emit.emit_and_int_2addr(0, 1);
    emit.emit_const_string(1, display_policy_str);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_after_trusted);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 5, dp_service_fid);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 0, wms_atm_fid);
    emit.emit_invoke_3(DALVIK_OP_INVOKE_VIRTUAL, get_proc_ctrl_mid, 0, 7, 8);
    emit.emit_move_result_object(0);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_enforce_internal);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 0, proc_info_fid);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_enforce_internal);
    emit.emit_iget(DALVIK_OP_IGET, 0, 0, appinfo_priv_flags_fid);
    emit.emit_const_32(2, PRIVATE_FLAGS_SYSTEM_EXT_PRIVILEGED);
    emit.emit_and_int_2addr(0, 2);
    emit.emit_if_test(DALVIK_OP_IF_EQ, 0, 2, lbl_after_trusted);
    emit.bind_label(lbl_enforce_internal);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 5, dp_context_fid);
    emit.emit_const_string(2, internal_sys_win_str);
    emit.emit_invoke_virtual_5(enforce_perm_mid, [0, 2, 7, 8, 1]);

    emit.bind_label(lbl_after_trusted);
    emit.emit_iget(DALVIK_OP_IGET, 0, 6, lp_priv_flags_fid);
    emit.emit_const_high16(2, PRIVATE_FLAG_TASK_HIGH16);
    emit.emit_and_int_2addr(0, 2);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_perm_select);
    emit.emit_invoke_1(DALVIK_OP_INVOKE_STATIC, enforce_task_perm_mid, 1);

    emit.bind_label(lbl_perm_select);
    let lbl_status_bar_perm = emit.new_label();
    let lbl_type_switch = emit.new_label();
    let lbl_2000 = emit.new_label();
    let lbl_2014 = emit.new_label();
    let lbl_2019 = emit.new_label();
    let lbl_2040 = emit.new_label();
    let lbl_enforce_only = emit.new_label();
    let lbl_enforce_and_alive = emit.new_label();

    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 5, dp_service_fid);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 2, 5, dp_display_content_fid);
    emit.emit_invoke_1(DALVIK_OP_INVOKE_VIRTUAL, dc_get_display_id_mid, 2);
    emit.emit_move_result(2);
    emit.emit_invoke_3(DALVIK_OP_INVOKE_VIRTUAL, wms_is_vdev_owner_mid, 0, 2, 8);
    emit.emit_move_result(0);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_status_bar_perm);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 0, 5, dp_display_content_fid);
    emit.emit_invoke_1(DALVIK_OP_INVOKE_VIRTUAL, dc_is_trusted_mid, 0);
    emit.emit_move_result(0);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 0, lbl_status_bar_perm);
    emit.emit_const_string(0, create_vdev_str);
    emit.emit_goto_short(lbl_type_switch);
    emit.bind_label(lbl_status_bar_perm);
    emit.emit_const_string(0, status_bar_svc_str);

    emit.bind_label(lbl_type_switch);
    emit.emit_iget(DALVIK_OP_IGET, 2, 6, lp_type_fid);
    emit.emit_const_4(4, -7);
    for (win_type, target_lbl) in [
        (2000u16, lbl_2000),
        (2014u16, lbl_2014),
        (2017u16, lbl_enforce_only),
        (2019u16, lbl_2019),
        (2024u16, lbl_enforce_only),
        (2033u16, lbl_enforce_only),
        (2040u16, lbl_2040),
        (2041u16, lbl_enforce_only),
    ] {
        emit.emit_const_16(3, win_type);
        emit.emit_if_test(DALVIK_OP_IF_EQ, 2, 3, target_lbl);
    }
    emit.emit_goto_short(lbl_end);

    emit.bind_label(lbl_2014);
    emit.emit_const_16(0, 0xFFF6);
    emit.emit_return(0);

    emit.bind_label(lbl_2040);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 2, 5, dp_notif_shade_fid);
    emit.emit_goto_short(lbl_enforce_and_alive);

    emit.bind_label(lbl_2019);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 2, 5, dp_nav_bar_fid);
    emit.emit_goto_short(lbl_enforce_and_alive);

    emit.bind_label(lbl_2000);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 2, 5, dp_status_bar_fid);
    emit.emit_goto_short(lbl_enforce_and_alive);

    emit.bind_label(lbl_enforce_only);
    emit.emit_const_4(2, 0);

    emit.bind_label(lbl_enforce_and_alive);
    emit.emit_iget(DALVIK_OP_IGET_OBJECT, 3, 5, dp_context_fid);
    emit.emit_invoke_virtual_5(enforce_perm_mid, [3, 0, 7, 8, 1]);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 2, lbl_end);
    emit.emit_invoke_1(DALVIK_OP_INVOKE_VIRTUAL, win_is_alive_mid, 2);
    emit.emit_move_result(2);
    emit.emit_if_zero(DALVIK_OP_IF_EQZ, 2, lbl_end);
    emit.emit_return(4);

    let units = emit.finish(provided_insets_unit)?;
    write_u16_units(dex, insns_off, 0, &units)?;
    Ok(true)
}

pub fn patch_services_jar_bytes_raw(orig_jar: &[u8]) -> Result<Vec<u8>> {
    let mut jar_buf = orig_jar.to_vec();
    let mut found_display_rotation = false;
    let mut found_start_persistent = false;
    let mut found_phone_window_manager = false;
    let mut found_mute_key = false;
    let mut found_wm_session = false;
    let mut found_display_policy = false;
    let mut found_audio_route_ctrl = false;
    let markers = [
        DISPLAY_ROTATION_CLS,
        USB_ALSA_MANAGER_CLS,
        AUDIO_ROUTE_CALLBACK_CLS,
        ACTIVITY_MANAGER_SERVICE_CLS,
        PHONE_WINDOW_MANAGER_CLS,
        WM_SESSION_CLS,
        DISPLAY_POLICY_CLS,
    ];

    patch_stored_dex_entries(&mut jar_buf, &markers, |dex_buf, tables| {
        let mut patched_dex = false;
        if tables.class_methods.contains_key(DISPLAY_ROTATION_CLS)
            && patch_display_rotation_dex(dex_buf, tables)?
        {
            found_display_rotation = true;
            patched_dex = true;
        }
        if tables.class_methods.contains_key(USB_ALSA_MANAGER_CLS)
            && patch_usb_alsa_dualsense_denylist_dex(dex_buf, tables)?
        {
            patched_dex = true;
        }
        if tables.class_methods.contains_key(ACTIVITY_MANAGER_SERVICE_CLS)
            && patch_start_persistent_apps_dex(dex_buf, tables)?
        {
            found_start_persistent = true;
            patched_dex = true;
        }
        if tables.class_methods.contains_key(PHONE_WINDOW_MANAGER_CLS) {
            if patch_phone_window_manager_dex(dex_buf, tables)? {
                found_phone_window_manager = true;
                patched_dex = true;
            }
            if patch_phone_window_manager_mute_key_dex(dex_buf, tables)? {
                found_mute_key = true;
                patched_dex = true;
            }
        }
        if tables.class_methods.contains_key(WM_SESSION_CLS)
            && patch_wm_session_dex(dex_buf, tables)?
        {
            found_wm_session = true;
            patched_dex = true;
        }
        if tables.class_methods.contains_key(DISPLAY_POLICY_CLS)
            && patch_display_policy_validate_dex(dex_buf, tables)?
        {
            found_display_policy = true;
            patched_dex = true;
        }
        if tables.class_methods.contains_key(AUDIO_ROUTE_CALLBACK_CLS)
            && patch_audio_route_controller_dex(dex_buf, tables)?
        {
            found_audio_route_ctrl = true;
            patched_dex = true;
        }
        Ok(patched_dex)
    })?;

    if !found_display_rotation {
        bail!("Failed locating {DISPLAY_ROTATION_CLS} in services.jar classes*.dex");
    }
    if !found_start_persistent {
        bail!("Failed locating {ACTIVITY_MANAGER_SERVICE_CLS} startPersistentApps in services.jar classes*.dex");
    }
    if !found_phone_window_manager {
        bail!("Failed locating {PHONE_WINDOW_MANAGER_CLS} checkAddPermission in services.jar classes*.dex");
    }
    if !found_mute_key {
        bail!("Failed locating {PHONE_WINDOW_MANAGER_CLS} interceptKeyBeforeQueueing KEYCODE_MUTE handler in services.jar classes*.dex");
    }
    if !found_wm_session {
        bail!("Failed locating {WM_SESSION_CLS} <init> in services.jar classes*.dex");
    }
    if !found_display_policy {
        bail!("Failed locating {DISPLAY_POLICY_CLS} validateAddingWindowLw in services.jar classes*.dex");
    }
    if !found_audio_route_ctrl {
        bail!("Failed locating {AUDIO_ROUTE_CALLBACK_CLS} onAudioDevicesAdded removePreferredDeviceForStrategy in services.jar classes*.dex");
    }
    Ok(jar_buf)
}

fn patch_settings_provider_arsc(orig_arsc: &[u8]) -> Result<Vec<u8>> {
    let mut patch_offs = Vec::new();
    walk_arsc_entries(orig_arsc, false, |_, entry| {
        if entry.type_name == "integer"
            && entry.key_name == "def_user_rotation"
            && entry.value_type == 0x10
        {
            patch_offs.push(entry.value_off);
        }
    })?;
    if patch_offs.is_empty() {
        bail!("Failed locating integer/def_user_rotation in SettingsProvider.apk");
    }
    let mut arsc = orig_arsc.to_vec();
    for off in patch_offs {
        write_u32(&mut arsc, off, 1)?;
    }
    Ok(arsc)
}

pub fn patch_settings_provider_apk_bytes_raw(orig_apk: &[u8]) -> Result<Vec<u8>> {
    let mut apk_buf = orig_apk.to_vec();
    let mut patched_arsc = false;
    patch_stored_zip_entries(
        &mut apk_buf,
        |name| name == "resources.arsc",
        |orig_arsc| {
            if patched_arsc {
                return Ok(None);
            }
            patched_arsc = true;
            Ok(Some(patch_settings_provider_arsc(orig_arsc)?))
        },
    )?;
    if !patched_arsc {
        bail!("Failed patching resources.arsc in SettingsProvider.apk");
    }
    Ok(apk_buf)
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
    // LoaderTask.loadWorkspace unconditionally resets mBgDataModel.isFirstPagePinnedItemEnabled
    // to true after loadWorkspaceImpl returns, so later loads in the same process reserve screen 0
    // row 0 in LoaderCursor.checkItemPlacement and delete user icons placed there.
    PinnedFlagSite {
        class_desc: LAUNCHER3_LOADER_TASK_CLS,
        field_owner_desc: LAUNCHER3_BG_DATA_MODEL_CLS,
        method_name: "loadWorkspace",
        is_virtual: true,
    },
];

/// Rewrites every const/4 vR, #1; iput-boolean vR, vObj, field_id pair in a method body to load
/// #0. Returns true when at least one matching true or already-cleared false store is present.
fn clear_boolean_field_stores(dex: &mut [u8], code_off: usize, field_id: u16) -> Result<bool> {
    let (insns_units, insns_off) = get_method_insns(dex, code_off)?;
    let insn_offs = collect_dalvik_insn_offsets(dex, insns_off, insns_units)?;
    let mut matched = false;
    for pair in insn_offs.windows(2) {
        let (prev_idx, unit_idx) = (pair[0], pair[1]);
        if unit_idx + 1 >= insns_units {
            continue;
        }
        let op_word = read_u16_unit(dex, insns_off, unit_idx)?;
        if (op_word & 0xFF) != DALVIK_OP_IPUT_BOOLEAN
            || read_u16_unit(dex, insns_off, unit_idx + 1)? != field_id
        {
            continue;
        }
        let src_reg = (op_word >> 8) & 0xF;
        let prev_word = read_u16_unit(dex, insns_off, prev_idx)?;
        let expected_true = DALVIK_OP_CONST_4 | (1 << 12) | (src_reg << 8);
        let expected_false = DALVIK_OP_CONST_4 | (src_reg << 8);
        if prev_word == expected_true {
            write_u16_unit(dex, insns_off, prev_idx, expected_false)?;
            matched = true;
        } else if prev_word == expected_false {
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
    let methods = some_or_false!(tables.class_methods.get(site.class_desc));
    let pinned_fid = some_or_false!(DexLookup::new(dex, tables).field(
        site.field_owner_desc,
        "isFirstPagePinnedItemEnabled",
        "Z",
    )?);
    let mut matched = false;
    for method in methods {
        if method.is_virt != site.is_virtual
            || method.code_off == 0
            || method.name != site.method_name
        {
            continue;
        }
        matched |= clear_boolean_field_stores(dex, method.code_off, pinned_fid)?;
    }
    Ok(matched)
}

pub fn patch_launcher3_apk_bytes_raw(orig_apk: &[u8]) -> Result<Vec<u8>> {
    let mut apk_buf = orig_apk.to_vec();
    let mut found = [false; LAUNCHER3_PINNED_FLAG_SITES.len()];
    let markers = [
        LAUNCHER3_MODEL_CALLBACKS_CLS,
        LAUNCHER3_BG_DATA_MODEL_CLS,
        LAUNCHER3_LOADER_TASK_CLS,
    ];
    patch_stored_dex_entries(&mut apk_buf, &markers, |dex_buf, tables| {
        let mut patched_dex = false;
        for (slot, site) in found.iter_mut().zip(&LAUNCHER3_PINNED_FLAG_SITES) {
            if patch_launcher3_clear_pinned_flag(dex_buf, tables, site)? {
                *slot = true;
                patched_dex = true;
            }
        }
        Ok(patched_dex)
    })?;

    for (was_found, site) in found.iter().zip(&LAUNCHER3_PINNED_FLAG_SITES) {
        if !was_found {
            bail!(
                "Failed locating {} {} in Launcher3QuickStep.apk classes*.dex",
                site.class_desc,
                site.method_name,
            );
        }
    }
    Ok(apk_buf)
}
