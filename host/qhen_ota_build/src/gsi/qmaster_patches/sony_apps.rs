//! In-place and re-signing patchers for Sony host APKs (`AudioServiceHost`, `System-UI`, `PushNotificationServiceHost`).

use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::io::Cursor;
use zip::{CompressionMethod, ZipArchive};

use crate::gsi::apk_sign::{QHenSigner, transform_and_sign_apk_bytes};

use super::dex::{
    DALVIK_OP_CHECK_CAST, DALVIK_OP_CONST_CLASS, DALVIK_OP_INVOKE_DIRECT_1,
    DALVIK_OP_INVOKE_INTERFACE_1, DALVIK_OP_INVOKE_SUPER_2, DALVIK_OP_INVOKE_VIRTUAL_2,
    DEX_CODE_INSNS_OFFSET, DexCodeHeader, DexLookup, DexMemberKind, DexMethodEntry, DexTables,
    collect_dalvik_insn_offsets, dalvik_insn_units, get_method_signature, mutate_dex_member_flags,
    nop_dalvik_units, nop_invoke3_in_range, overwrite_void_method_return_void, parse_dex_tables,
    patch_single_dex, read_code_header, read_s16_unit, read_u16, read_u16_unit, read_u32,
    write_goto16, write_u16_unit, write_u16_units, write_u16_units_and_nop,
};
use super::zip_axml_arsc::{
    patch_deflated_zip_entry_fixed_span, patch_stored_zip_entries, strip_axml_shared_user_id,
    strip_systemui_psbutton_perm_axml,
};
use super::{
    DALVIK_OP_AGET_BYTE, DALVIK_OP_CONST_4, DALVIK_OP_CONST_16, DALVIK_OP_CONST_STRING,
    DALVIK_OP_IF_EQZ, DALVIK_OP_IF_LE, DALVIK_OP_IF_NE, DALVIK_OP_IF_NEZ, DALVIK_OP_IGET_OBJECT,
    DALVIK_OP_INVOKE_INTERFACE_2, DALVIK_OP_INVOKE_STATIC_1, DALVIK_OP_INVOKE_STATIC_3,
    DALVIK_OP_INVOKE_VIRTUAL, DALVIK_OP_INVOKE_VIRTUAL_1, DALVIK_OP_INVOKE_VIRTUAL_RANGE,
    DALVIK_OP_MOVE_RESULT, DALVIK_OP_MOVE_RESULT_OBJECT, DALVIK_OP_NEW_INSTANCE, DALVIK_OP_NOP,
    DALVIK_OP_RETURN, DALVIK_OP_RETURN_VOID, DALVIK_OP_SGET_OBJECT, KEYCODE_BUTTON_MODE,
    PSW_USB_RECEIVER_CLS, QMASTER_PKG, SYSTEM_UI_APP_STATE_MANAGER_CLS,
    SYSTEM_UI_EXIT_GAME_LOG_STR, SYSTEM_UI_LOCK_STATE_HELPER_CLS, SYSTEM_UI_OVERLAY_MANAGER_CLS,
    SYSTEM_UI_OVERLAY_TYPE_APP, SYSTEM_UI_OVERLAY_TYPE_SYSTEM, SYSTEM_UI_PS_PRESS_LOG_STR,
    SYSTEM_UI_SERVICE_CLS, SYSTEM_UI_SYSTEM_BTN_HANDLER_CLS, find_bytes, get_method_insns,
    is_classes_dex, some_or_false, update_dex_hashes,
};

const PSW_USB_NETWORK_CLS: &str = "Lcom/playstation/pswireless/usb/UsbAdapterNetwork;";
const USB_DEVICE_CLS: &str = "Landroid/hardware/usb/UsbDevice;";
const USB_DEVICE_CONN_CLS: &str = "Landroid/hardware/usb/UsbDeviceConnection;";
const USB_CONFIG_CLS: &str = "Landroid/hardware/usb/UsbConfiguration;";
const USB_DESC_NUM_CONFIGS_OFFSET: u16 = 17;
const OPEN_DEVICE_PATCH_UNITS: usize = 28;

const SYSTEM_UI_ISTATUS_BAR_CLS: &str =
    "Lcom/playstation/qlite/services/systemui/IStatusBarService;";
const SYSTEM_UI_STATUS_BAR_BINDER_CLS: &str =
    "Lcom/playstation/qlite/services/systemui/binders/StatusBarService;";
const SYSTEM_UI_STATUS_BAR_RECEIVER_CLS: &str =
    "Lcom/playstation/qlite/systemui/StatusBarControlReceiver;";
const SYSTEM_UI_STATUS_BAR_RECEIVER_COMPANION_CLS: &str =
    "Lcom/playstation/qlite/systemui/StatusBarControlReceiver$a;";

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenDevicePatchOutcome {
    NotFound,
    Unchanged,
    Patched,
}

pub(super) fn patch_app_state_manager_dex(dex: &mut [u8], tables: &DexTables) -> Result<usize> {
    let Some(reg_mids) = tables.method_ids(
        "Landroid/app/IActivityTaskManager;",
        "registerTaskStackListener",
    ) else {
        return Ok(0);
    };
    let dex_len = dex.len();
    let mut patched = nop_invoke3_in_range(
        dex,
        0,
        dex_len,
        DALVIK_OP_INVOKE_INTERFACE_2,
        reg_mids,
        false,
    );

    let set_contains = tables.method_id_set("Ljava/util/Set;", "contains");
    if let Some(asm_methods) = tables.class_methods.get(SYSTEM_UI_APP_STATE_MANAGER_CLS) {
        for entry in asm_methods {
            if entry.code_off == 0 {
                continue;
            }
            let (insns_sz, start) = get_method_insns(dex, entry.code_off)?;
            if insns_sz != 9 {
                continue;
            }
            let inv_op = read_u16(dex, start + 8)?;
            let inv_mid = read_u16(dex, start + 10)?;
            if inv_op == DALVIK_OP_INVOKE_INTERFACE_2 && set_contains.contains(&inv_mid) {
                write_u16_units_and_nop(dex, start, 0, &[0x1012, 0x000F], 9)?;
                patched += 1;
            }
        }
    }
    Ok(patched)
}

fn find_invoke_virtual_calls(
    dex: &[u8],
    hdr: &DexCodeHeader,
    target_mid: u16,
) -> Result<Vec<usize>> {
    let mut matches = Vec::new();
    let mut unit_idx = 0usize;
    while unit_idx < hdr.insns_size {
        let word0 = read_u16_unit(dex, hdr.insns_off, unit_idx)?;
        let op = word0 & 0x00FF;
        let width = dalvik_insn_units(dex, hdr.insns_off, unit_idx)?;
        if width == 0 || unit_idx + width > hdr.insns_size {
            bail!("Malformed Dalvik instruction at unit 0x{unit_idx:x}");
        }
        if (op == DALVIK_OP_INVOKE_VIRTUAL || op == DALVIK_OP_INVOKE_VIRTUAL_RANGE)
            && read_u16_unit(dex, hdr.insns_off, unit_idx + 1)? == target_mid
        {
            matches.push(unit_idx);
        }
        unit_idx += width;
    }
    Ok(matches)
}

fn open_device_already_guarded(
    dex: &[u8],
    insns_off: usize,
    first_raw_pc: usize,
    second_raw_pc: usize,
    get_cfg_pc: usize,
    get_raw_mid: u16,
) -> Result<bool> {
    if first_raw_pc < 2 || get_cfg_pc != first_raw_pc + 10 {
        return Ok(false);
    }
    let patch_pos = first_raw_pc - 2;
    let const_one_word = read_u16_unit(dex, insns_off, patch_pos)?;
    let const_zero_word = read_u16_unit(dex, insns_off, patch_pos + 1)?;
    let raw_op = read_u16_unit(dex, insns_off, patch_pos + 2)?;
    let raw_mid = read_u16_unit(dex, insns_off, patch_pos + 3)?;
    let move_raw_word = read_u16_unit(dex, insns_off, patch_pos + 5)?;
    let const_off_word = read_u16_unit(dex, insns_off, patch_pos + 6)?;
    let const_off_val = read_u16_unit(dex, insns_off, patch_pos + 7)?;
    let aget_word = read_u16_unit(dex, insns_off, patch_pos + 8)?;
    let aget_args = read_u16_unit(dex, insns_off, patch_pos + 9)?;
    let if_le_word = read_u16_unit(dex, insns_off, patch_pos + 10)?;
    let if_le_rel = read_u16_unit(dex, insns_off, patch_pos + 11)?;

    let reg_one = (const_one_word >> 8) & 0x0F;
    let reg_null = move_raw_word >> 8;
    let reg_str = const_off_word >> 8;
    let expected_rel = second_raw_pc
        .checked_sub(patch_pos + 10)
        .and_then(|delta| i16::try_from(delta).ok())
        .map(|delta| delta as u16);

    Ok((const_one_word & 0xF0FF) == (DALVIK_OP_CONST_4 | (1 << 12))
        && (const_zero_word & 0xF0FF) == DALVIK_OP_CONST_4
        && raw_op == DALVIK_OP_INVOKE_VIRTUAL_1
        && raw_mid == get_raw_mid
        && (move_raw_word & 0x00FF) == DALVIK_OP_MOVE_RESULT_OBJECT
        && (const_off_word & 0x00FF) == DALVIK_OP_CONST_16
        && const_off_val == USB_DESC_NUM_CONFIGS_OFFSET
        && aget_word == (DALVIK_OP_AGET_BYTE | (reg_null << 8))
        && aget_args == (reg_null | (reg_str << 8))
        && reg_null < 16
        && if_le_word == (DALVIK_OP_IF_LE | (reg_null << 8) | (reg_one << 12))
        && expected_rel == Some(if_le_rel))
}

fn patch_pswireless_open_device_single_config_in_dex(
    dex: &mut [u8],
    tables: &DexTables,
) -> Result<OpenDevicePatchOutcome> {
    let label = "UsbAdapterNetwork$UsbReceiver.openDevice";
    let (
        code_off,
        get_cfg_mid,
        get_cfg_count_mid,
        get_raw_mid,
        set_cfg_mid,
        get_cur_cfg_mid,
        get_if_cnt_mid,
    ) = {
        let lookup = DexLookup::new(dex, tables);
        let Some(code_off) =
            lookup.method_code_off(PSW_USB_RECEIVER_CLS, "openDevice", "V", &[USB_DEVICE_CLS])?
        else {
            return Ok(OpenDevicePatchOutcome::NotFound);
        };
        let get_cfg_count_mid = lookup.method(USB_DEVICE_CLS, "getConfigurationCount", "I", &[])?;
        let Some(get_cfg_mid) =
            lookup.method(USB_DEVICE_CLS, "getConfiguration", USB_CONFIG_CLS, &["I"])?
        else {
            return Ok(OpenDevicePatchOutcome::Unchanged);
        };
        let get_raw_mid = lookup.method(USB_DEVICE_CONN_CLS, "getRawDescriptors", "[B", &[])?;
        let set_cfg_mid = lookup.method(
            PSW_USB_NETWORK_CLS,
            "access$setCurrentConfiguration$p",
            "V",
            &[USB_CONFIG_CLS],
        )?;
        let get_cur_cfg_mid = lookup.method(
            PSW_USB_NETWORK_CLS,
            "access$getCurrentConfiguration$p",
            USB_CONFIG_CLS,
            &[],
        )?;
        let get_if_cnt_mid = lookup.method(USB_CONFIG_CLS, "getInterfaceCount", "I", &[])?;
        (
            code_off,
            get_cfg_mid,
            get_cfg_count_mid,
            get_raw_mid,
            set_cfg_mid,
            get_cur_cfg_mid,
            get_if_cnt_mid,
        )
    };

    let hdr = read_code_header(dex, code_off)?;
    if let Some(count_mid) = get_cfg_count_mid
        && !find_invoke_virtual_calls(dex, &hdr, count_mid)?.is_empty()
    {
        return Ok(OpenDevicePatchOutcome::Unchanged);
    }

    let cfg_calls = find_invoke_virtual_calls(dex, &hdr, get_cfg_mid)?;
    let [get_cfg_pc] = cfg_calls.as_slice() else {
        bail!(
            "Expected unique UsbDevice.getConfiguration(I) in {label}, found {}",
            cfg_calls.len()
        );
    };
    let get_cfg_pc = *get_cfg_pc;

    let get_raw_mid = get_raw_mid.with_context(|| format!("{label}: missing getRawDescriptors"))?;
    let raw_calls = find_invoke_virtual_calls(dex, &hdr, get_raw_mid)?;
    if let [first_raw_pc, second_raw_pc] = raw_calls.as_slice() {
        if open_device_already_guarded(
            dex,
            hdr.insns_off,
            *first_raw_pc,
            *second_raw_pc,
            get_cfg_pc,
            get_raw_mid,
        )? {
            return Ok(OpenDevicePatchOutcome::Unchanged);
        }
        bail!(
            "Unexpected duplicate getRawDescriptors() calls in {label} at \
             0x{first_raw_pc:x}, 0x{second_raw_pc:x}"
        );
    }
    let [raw_desc_pc] = raw_calls.as_slice() else {
        bail!(
            "Expected unique getRawDescriptors() in {label}, found {}",
            raw_calls.len()
        );
    };
    let raw_desc_pc = *raw_desc_pc;

    let set_cfg_mid = set_cfg_mid
        .with_context(|| format!("{label}: missing access$setCurrentConfiguration$p"))?;
    let get_cur_cfg_mid = get_cur_cfg_mid
        .with_context(|| format!("{label}: missing access$getCurrentConfiguration$p"))?;
    let get_if_cnt_mid =
        get_if_cnt_mid.with_context(|| format!("{label}: missing getInterfaceCount"))?;

    if hdr.tries != 0 {
        bail!("Unexpected try blocks ({}) in {label}", hdr.tries);
    }
    if get_cfg_pc < 3 {
        bail!("Unexpected {label} getConfiguration offset 0x{get_cfg_pc:x}");
    }
    let patch_pos = get_cfg_pc - 1;
    let patch_end = patch_pos + OPEN_DEVICE_PATCH_UNITS;
    if patch_end > hdr.insns_size || raw_desc_pc < patch_end {
        bail!(
            "Unexpected {label} layout (patch 0x{patch_pos:x}..0x{patch_end:x}, \
             raw_desc 0x{raw_desc_pc:x}, insns 0x{:x})",
            hdr.insns_size
        );
    }

    let unit = |offset: usize| read_u16_unit(dex, hdr.insns_off, offset);
    if unit(raw_desc_pc)? != DALVIK_OP_INVOKE_VIRTUAL_1 {
        bail!("Unexpected getRawDescriptors() opcode at {label}+0x{raw_desc_pc:x}");
    }
    let reg_conn = unit(raw_desc_pc + 2)?;
    if reg_conn >= 16 {
        bail!("{label} connection register v{reg_conn} exceeds 4-bit encoding");
    }
    if unit(patch_pos - 2)? != (DALVIK_OP_IF_EQZ | (reg_conn << 8)) {
        bail!(
            "Expected if-eqz v{reg_conn} before {label}+0x{patch_pos:x}, found 0x{:04x}",
            unit(patch_pos - 2)?
        );
    }

    let const_one_word = unit(patch_pos)?;
    if (const_one_word & 0xF0FF) != (DALVIK_OP_CONST_4 | (1 << 12)) {
        bail!("Expected const/4 v*, #1 at {label}+0x{patch_pos:x}, found 0x{const_one_word:04x}");
    }
    let reg_one = (const_one_word >> 8) & 0x0F;

    if unit(patch_pos + 1)? != DALVIK_OP_INVOKE_VIRTUAL_2 {
        bail!("Expected 2-arg invoke-virtual getConfiguration at {label}+0x{get_cfg_pc:x}");
    }
    let cfg_args = unit(patch_pos + 3)?;
    let reg_dev = cfg_args & 0x0F;
    if (cfg_args >> 4) != reg_one {
        bail!(
            "Expected getConfiguration(v{reg_dev}, v{reg_one}) at {label}+0x{get_cfg_pc:x}, got args 0x{cfg_args:04x}"
        );
    }

    let chk_str_word = unit(patch_pos + 5)?;
    let reg_chk = chk_str_word >> 8;
    let const_null_word = unit(patch_pos + 17)?;
    let reg_null = (const_null_word >> 8) & 0x0F;
    let cfg_str_word = unit(patch_pos + 18)?;
    let reg_str = cfg_str_word >> 8;
    let cfg_str_idx = unit(patch_pos + 19)?;
    let const_zero_word = unit(patch_pos + 26)?;
    let reg_zero = (const_zero_word >> 8) & 0x0F;
    let move_idx_word = unit(patch_pos + 27)?;

    let layout_ok = unit(patch_pos + 4)? == (DALVIK_OP_MOVE_RESULT_OBJECT | (reg_dev << 8))
        && (chk_str_word & 0x00FF) == DALVIK_OP_CONST_STRING
        && unit(patch_pos + 7)? == super::dex::DALVIK_OP_INVOKE_STATIC_2
        && unit(patch_pos + 9)? == (reg_dev | (reg_chk << 4))
        && unit(patch_pos + 10)? == DALVIK_OP_INVOKE_STATIC_1
        && unit(patch_pos + 11)? == set_cfg_mid
        && unit(patch_pos + 12)? == reg_dev
        && unit(patch_pos + 13)? == super::dex::DALVIK_OP_INVOKE_STATIC
        && unit(patch_pos + 14)? == get_cur_cfg_mid
        && unit(patch_pos + 15)? == 0
        && unit(patch_pos + 16)? == (DALVIK_OP_MOVE_RESULT_OBJECT | (reg_dev << 8))
        && (const_null_word & 0xF0FF) == DALVIK_OP_CONST_4
        && (cfg_str_word & 0x00FF) == DALVIK_OP_CONST_STRING
        && unit(patch_pos + 20)? == (DALVIK_OP_IF_EQZ | (reg_dev << 8))
        && unit(patch_pos + 22)? == DALVIK_OP_INVOKE_VIRTUAL_1
        && unit(patch_pos + 23)? == get_if_cnt_mid
        && unit(patch_pos + 24)? == reg_dev
        && unit(patch_pos + 25)? == (u16::from(DALVIK_OP_MOVE_RESULT) | (reg_dev << 8))
        && (const_zero_word & 0xF0FF) == DALVIK_OP_CONST_4
        && (move_idx_word & 0xF0FF) == (super::dex::DALVIK_OP_MOVE | (reg_zero << 12));
    if !layout_ok {
        bail!("Unexpected {label} instruction layout at 0x{patch_pos:x}..0x{patch_end:x}");
    }

    let regs = [reg_one, reg_zero, reg_conn, reg_dev, reg_null, reg_str];
    for first in 0..regs.len() {
        for second in (first + 1)..regs.len() {
            if regs[first] == regs[second] {
                bail!("{label}: overlapping registers in openDevice patch ({regs:?})");
            }
        }
    }

    let skip_delta = raw_desc_pc - (patch_pos + 10);
    let skip_rel = i16::try_from(skip_delta)
        .map_err(|_| anyhow::anyhow!("{label}: skip offset 0x{skip_delta:x} overflows i16"))?
        as u16;

    let replacement: [u16; OPEN_DEVICE_PATCH_UNITS] = [
        DALVIK_OP_CONST_4 | (reg_one << 8) | (1 << 12),
        DALVIK_OP_CONST_4 | (reg_zero << 8),
        DALVIK_OP_INVOKE_VIRTUAL_1,
        get_raw_mid,
        reg_conn,
        DALVIK_OP_MOVE_RESULT_OBJECT | (reg_null << 8),
        DALVIK_OP_CONST_16 | (reg_str << 8),
        USB_DESC_NUM_CONFIGS_OFFSET,
        DALVIK_OP_AGET_BYTE | (reg_null << 8),
        reg_null | (reg_str << 8),
        DALVIK_OP_IF_LE | (reg_null << 8) | (reg_one << 12),
        skip_rel,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        get_cfg_mid,
        reg_dev | (reg_one << 4),
        DALVIK_OP_MOVE_RESULT_OBJECT | (reg_dev << 8),
        DALVIK_OP_INVOKE_STATIC_1,
        set_cfg_mid,
        reg_dev,
        DALVIK_OP_CONST_4 | (reg_null << 8),
        DALVIK_OP_CONST_STRING | (reg_str << 8),
        cfg_str_idx,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        get_if_cnt_mid,
        reg_dev,
        u16::from(DALVIK_OP_MOVE_RESULT) | (reg_dev << 8),
        move_idx_word,
        DALVIK_OP_NOP,
    ];
    write_u16_units(dex, hdr.insns_off, patch_pos, &replacement)?;
    Ok(OpenDevicePatchOutcome::Patched)
}

pub fn patch_audioservicehost_dex_open_device_guard(dex_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    patch_single_dex(dex_bytes, |dex, tables| {
        Ok(
            patch_pswireless_open_device_single_config_in_dex(dex, tables)?
                == OpenDevicePatchOutcome::Patched,
        )
    })
}

pub fn patch_audioservicehost_apk_open_device_guard(
    mut apk_buf: Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    let mut found = false;
    let mut patched = false;
    patch_stored_zip_entries(&mut apk_buf, is_classes_dex, |orig_dex| {
        patch_single_dex(orig_dex, |dex, tables| {
            match patch_pswireless_open_device_single_config_in_dex(dex, tables)? {
                OpenDevicePatchOutcome::NotFound => Ok(false),
                OpenDevicePatchOutcome::Unchanged => {
                    found = true;
                    Ok(false)
                }
                OpenDevicePatchOutcome::Patched => {
                    found = true;
                    patched = true;
                    Ok(true)
                }
            }
        })
    })?;

    if !found {
        let mut compressed_dex = Vec::new();
        if let Ok(mut archive) = ZipArchive::new(Cursor::new(&apk_buf)) {
            for idx in 0..archive.len() {
                if let Ok(file) = archive.by_index(idx)
                    && file.compression() != CompressionMethod::Stored
                    && let Ok(name) = file.name()
                    && is_classes_dex(&name)
                {
                    compressed_dex.push(name.into_owned());
                }
            }
        }
        if !compressed_dex.is_empty() {
            bail!(
                "Failed locating {PSW_USB_RECEIVER_CLS}.openDevice in stored AudioServiceHost \
                 classes*.dex (found compressed DEX entries: {})",
                compressed_dex.join(", ")
            );
        }
        bail!("Failed locating {PSW_USB_RECEIVER_CLS}.openDevice in AudioServiceHost classes*.dex");
    }

    Ok(patched.then_some(apk_buf))
}

impl DexMethodEntry {
    fn handles_key_event(&self, dex: &[u8], tables: &DexTables) -> Result<bool> {
        let (ret_type, params) = get_method_signature(dex, &tables.types, self.method_idx)?;
        Ok(ret_type == "Z" && params.iter().any(|desc| desc == "Landroid/view/KeyEvent;"))
    }
}

fn patch_audioservice_ps_button_dispatch(dex: &mut [u8], tables: &DexTables) -> Result<()> {
    let methods = tables
        .class_methods
        .get(SYSTEM_UI_SYSTEM_BTN_HANDLER_CLS)
        .ok_or_else(|| {
            anyhow::anyhow!("Missing {SYSTEM_UI_SYSTEM_BTN_HANDLER_CLS} in AudioServiceHost DEX")
        })?;
    let mut patched = false;
    for entry in methods {
        if entry.code_off == 0 || !entry.handles_key_event(dex, tables)? {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
        for win in offsets.windows(2) {
            let const_idx = win[0];
            let branch_idx = win[1];
            let const_w0 = read_u16_unit(dex, insns_off, const_idx)?;
            if (const_w0 & 0x00FF) != DALVIK_OP_CONST_16
                || read_u16_unit(dex, insns_off, const_idx + 1)? != KEYCODE_BUTTON_MODE
            {
                continue;
            }
            let const_reg = (const_w0 >> 8) & 0x0F;
            let br_w0 = read_u16_unit(dex, insns_off, branch_idx)?;
            if (br_w0 & 0x00FF) != DALVIK_OP_IF_NE {
                continue;
            }
            let reg_lhs = (br_w0 >> 8) & 0x0F;
            let reg_rhs = (br_w0 >> 12) & 0x0F;
            if reg_lhs != const_reg && reg_rhs != const_reg {
                continue;
            }
            let skip_rel = read_s16_unit(dex, insns_off, branch_idx + 1)?;
            let skip_target = branch_idx as isize + skip_rel as isize;
            if skip_target <= (branch_idx + 2) as isize || skip_target > insns_size as isize {
                bail!("Unexpected PS-button skip branch target in SystemButtonHandler");
            }
            write_goto16(dex, insns_off, branch_idx, skip_target as usize)?;
            patched = true;
            break;
        }
        if patched {
            break;
        }
    }
    if !patched {
        bail!("Failed disabling PS-button dispatch in AudioServiceHost SystemButtonHandler");
    }
    Ok(())
}

#[doc(hidden)]
pub fn patch_audioservice_dex_bytes_inner(dex_bytes: &[u8]) -> Result<Vec<u8>> {
    let tables = parse_dex_tables(dex_bytes)?;
    let mut dex = dex_bytes.to_vec();
    let dex_len = dex.len();

    let patched_a11y_clobber = tables
        .method_ids("Landroid/provider/Settings$Secure;", "putString")
        .map(|mids| {
            nop_invoke3_in_range(&mut dex, 0, dex_len, DALVIK_OP_INVOKE_STATIC_3, mids, false)
        })
        .unwrap_or(0);

    let mut patched_capture_role = 0usize;
    if let Some(target_mids) = tables.method_ids(
        "Landroid/media/AudioSystem;",
        "setDevicesRoleForCapturePreset",
    ) {
        for &mid in target_mids {
            let mut pat = [0u8; 4];
            pat[0..2].copy_from_slice(&DALVIK_OP_INVOKE_STATIC_3.to_le_bytes());
            pat[2..4].copy_from_slice(&mid.to_le_bytes());
            let mut pos = 0usize;
            while let Some(idx) = find_bytes(&dex, &pat, pos, dex.len()) {
                if idx + 8 <= dex.len() && dex[idx + 6] == DALVIK_OP_MOVE_RESULT {
                    let reg = dex[idx + 7] & 0x0F;
                    dex[idx..idx + 8].copy_from_slice(&[
                        DALVIK_OP_CONST_4 as u8,
                        reg,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ]);
                    patched_capture_role += 1;
                }
                pos = idx + 8;
            }
        }
    }

    let mut patched_bt_a2dp = false;
    let val_of_mids = tables.method_id_set("Ljava/lang/Integer;", "valueOf");
    if let Some(routing_methods) = tables
        .class_methods
        .get("Lcom/playstation/qlite/services/audio/AudioRouting;")
    {
        for entry in routing_methods {
            if entry.name != "<clinit>" || entry.code_off == 0 {
                continue;
            }
            let start = entry.code_off + DEX_CODE_INSNS_OFFSET + 0x0A * 2;
            if start + 38 > dex.len() {
                continue;
            }
            let w0 = read_u16(&dex, start)?;
            let w1 = read_u16(&dex, start + 2)?;
            let val_of_mid = read_u16(&dex, start + 4)?;
            if w0 == 0x3012 && w1 == DALVIK_OP_INVOKE_STATIC_1 && val_of_mids.contains(&val_of_mid)
            {
                let fna_op = read_u16(&dex, start + 30)?;
                let fna_type = read_u16(&dex, start + 32)?;
                let fna_regs = read_u16(&dex, start + 34)?;
                let mro_v0 = read_u16(&dex, start + 36)?;
                if fna_op == 0x3024 && fna_regs == 0x0210 && mro_v0 == 0x000C {
                    let units = [
                        0x4112u16,
                        0x1023,
                        fna_type,
                        0x0213,
                        0x0008,
                        DALVIK_OP_INVOKE_STATIC_1,
                        val_of_mid,
                        0x0002,
                        DALVIK_OP_MOVE_RESULT_OBJECT | 0x0200,
                        0x01D8,
                        0xFF01,
                        0x024D,
                        0x0100,
                        0x02D8,
                        0x0201,
                        0x013C,
                        (-0x0Ai16) as u16,
                        0x0000,
                        0x0000,
                    ];
                    write_u16_units(&mut dex, start, 0, &units)?;
                    patched_bt_a2dp = true;
                    break;
                }
            }
        }
    }

    if patched_capture_role == 0 || !patched_bt_a2dp || patched_a11y_clobber == 0 {
        bail!(
            "Failed patching AudioServiceHost classes.dex \
             (capture_role={patched_capture_role}, bt_a2dp={patched_bt_a2dp}, a11y_clobber={patched_a11y_clobber})"
        );
    }

    patch_audioservice_ps_button_dispatch(&mut dex, &tables)?;
    patch_app_state_manager_dex(&mut dex, &tables)?;
    patch_pswireless_disable_auto_update(&mut dex, &tables)?;
    patch_pswireless_disable_usb_open_device(&mut dex, &tables)?;
    patch_audioservice_route_usb_headset_without_psw(&mut dex, &tables)?;
    let _ = patch_display_id_prop_in_dex(&mut dex);
    Ok(update_dex_hashes(dex))
}

/// Removes the `getIsPSWConnected()` gate on `TYPE_USB_HEADSET` (22) in `AudioRouting.d()` so
/// Qmaster routes audio to Pulse Explore / Pulse Elite (and USB-C headsets) managed by
/// `QHen.apk`'s `QHenPsLinkController` without requiring Sony's `PSWirelessService` to own USB.
fn patch_audioservice_route_usb_headset_without_psw(
    dex: &mut [u8],
    tables: &DexTables,
) -> Result<()> {
    let Some(methods) = tables
        .class_methods
        .get("Lcom/playstation/qlite/services/audio/AudioRouting;")
    else {
        return Ok(());
    };
    // Pattern in AudioRouting.d():
    //   if-nez v9, +000f      (3909 0f00)
    //   if-eqz v10, +0006     (380a 0600)
    //   if-eqz v1, +0004      (3801 0400)  <-- NOP these 2 units
    //   move-object v1, v10   (07a1)
    let pat: [u16; 7] = [0x0939, 0x000F, 0x0A38, 0x0006, 0x0138, 0x0004, 0xA107];
    let pat_bytes: Vec<u8> = pat.iter().flat_map(|w| w.to_le_bytes()).collect();
    for entry in methods {
        if entry.name != "d" || entry.code_off == 0 {
            continue;
        }
        let (insns_sz, start) = get_method_insns(dex, entry.code_off)?;
        let end = dex.len().min(start + insns_sz * 2);
        if let Some(pos) = find_bytes(dex, &pat_bytes, start, end) {
            write_u16_units(dex, pos + 8, 0, &[DALVIK_OP_NOP, DALVIK_OP_NOP])?;
            return Ok(());
        }
    }
    Ok(())
}

/// Prevents `AudioServiceHost` from opening/claiming the internal PlayStation Link USB adapter
/// so `QHen.apk`'s `QHenPsLinkController` retains exclusive ownership (Pulse Explore / Elite).
fn patch_pswireless_disable_usb_open_device(dex: &mut [u8], tables: &DexTables) -> Result<()> {
    let (is_supported_off, open_dev_off) = {
        let lookup = DexLookup::new(dex, tables);
        (
            lookup.method_code_off(
                "Lcom/playstation/pswireless/usb/UsbAdapterNetworkKt;",
                "isAdapterDeviceSupported",
                "Z",
                &[USB_DEVICE_CLS],
            )?,
            lookup.method_code_off(PSW_USB_RECEIVER_CLS, "openDevice", "V", &[USB_DEVICE_CLS])?,
        )
    };
    if let Some(code_off) = is_supported_off {
        let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
        if insns_size >= 2 {
            write_u16_units_and_nop(
                dex,
                insns_off,
                0,
                &[DALVIK_OP_CONST_4, DALVIK_OP_RETURN],
                insns_size,
            )?;
        }
    }
    let Some(code_off) = open_dev_off else {
        return Ok(());
    };
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 1 {
        bail!("Unexpected UsbAdapterNetwork$UsbReceiver.openDevice size: {insns_size}");
    }
    dex[code_off + 6..code_off + 8].copy_from_slice(&0u16.to_le_bytes());
    write_u16_units(dex, insns_off, 0, &[DALVIK_OP_RETURN_VOID])?;
    nop_dalvik_units(dex, insns_off, 1, insns_size)?;
    Ok(())
}

/// Replaces the 19-byte MUTF-8 DEX string entry `"ro.build.display.id"` with
/// `"ro.build.display.fw"` in place so Sony apps read the stock firmware display ID without
/// altering GSI's `ro.build.display.id`. Same byte length and strict UTF-8 sort order preserved.
pub(super) fn patch_display_id_prop_in_dex(dex: &mut [u8]) -> bool {
    const OLD: &[u8] = b"\x13ro.build.display.id\0";
    const NEW: &[u8] = b"\x13ro.build.display.fw\0";
    let mut changed = false;
    let mut pos = 0usize;
    while let Some(rel) = dex[pos..].windows(OLD.len()).position(|w| w == OLD) {
        let off = pos + rel;
        dex[off..off + NEW.len()].copy_from_slice(NEW);
        changed = true;
        pos = off + NEW.len();
    }
    changed
}

pub fn patch_authservicehost_apk_bytes(mut apk_buf: Vec<u8>) -> Result<Vec<u8>> {
    patch_stored_zip_entries(&mut apk_buf, is_classes_dex, |orig_dex| {
        let mut dex = orig_dex.to_vec();
        if patch_display_id_prop_in_dex(&mut dex) {
            Ok(Some(update_dex_hashes(dex)))
        } else {
            Ok(None)
        }
    })?;
    Ok(apk_buf)
}

fn patch_pswireless_disable_auto_update(dex: &mut [u8], tables: &DexTables) -> Result<()> {
    let Some(methods) = tables
        .class_methods
        .get("Lcom/playstation/pswireless/PSWireless;")
    else {
        return Ok(());
    };
    let Some(entry) = methods
        .iter()
        .find(|m| m.name == "checkIfUpdateNeededImpl" && m.code_off != 0)
    else {
        return Ok(());
    };
    let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
    if insns_size < 2 {
        bail!("Unexpected PSWireless.checkIfUpdateNeededImpl size: {insns_size}");
    }
    // Clear tries_size so ART verifier does not inspect unreachable catch handlers.
    dex[entry.code_off + 6..entry.code_off + 8].copy_from_slice(&0u16.to_le_bytes());
    // const/4 v0, 0; return v0; nop...
    write_u16_units(dex, insns_off, 0, &[0x0012, 0x000F])?;
    nop_dalvik_units(dex, insns_off, 2, insns_size)?;
    Ok(())
}

fn patch_systemui_overlay_layout(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let Some(methods) = tables.class_methods.get(SYSTEM_UI_OVERLAY_MANAGER_CLS) else {
        return Ok(false);
    };
    let entry = methods
        .iter()
        .find(|item| item.name == "getDefaultLayoutParams" && item.code_off != 0)
        .context(format!(
            "Missing getDefaultLayoutParams in {SYSTEM_UI_OVERLAY_MANAGER_CLS}"
        ))?;
    let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
    let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
    let mut patched_type = false;
    for &unit_idx in &offsets {
        if (read_u16_unit(dex, insns_off, unit_idx)? & 0x00FF) == DALVIK_OP_CONST_16
            && read_u16_unit(dex, insns_off, unit_idx + 1)? == SYSTEM_UI_OVERLAY_TYPE_SYSTEM
        {
            write_u16_unit(dex, insns_off, unit_idx + 1, SYSTEM_UI_OVERLAY_TYPE_APP)?;
            patched_type = true;
        }
    }
    if !patched_type {
        bail!(
            "Failed patching overlay type in {SYSTEM_UI_OVERLAY_MANAGER_CLS}.getDefaultLayoutParams"
        );
    }
    Ok(true)
}

fn patch_systemui_app_state_manager(
    dex: &mut [u8],
    tables: &DexTables,
    exit_game_cls: &str,
    exit_game_mid: u16,
) -> Result<bool> {
    let methods = some_or_false!(tables.class_methods.get(SYSTEM_UI_APP_STATE_MANAGER_CLS));
    let sym = DexLookup::new(dex, tables);
    let qmaster_str_idx = sym.req_string(QMASTER_PKG)?;
    let exit_game_type_idx = sym.req_type(exit_game_cls)?;
    let exit_game_init_mid =
        sym.req_method(exit_game_cls, "<init>", "V", &["Landroid/content/Context;"])?;
    let holder_fields = sym.find_fields(None, None, Some(exit_game_cls))?;
    if holder_fields.len() != 1 {
        bail!(
            "Expected 1 {exit_game_cls} field in DEX, found {}",
            holder_fields.len()
        );
    }
    let holder_field_idx = holder_fields[0];
    let field_count = read_u32(dex, 0x50)? as usize;
    let field_off = read_u32(dex, 0x54)? as usize;
    if usize::from(holder_field_idx) >= field_count {
        bail!("Field index {holder_field_idx} out of bounds ({field_count})");
    }
    let owner_cls_idx = u32::from(read_u16(
        dex,
        field_off + usize::from(holder_field_idx) * 8,
    )?);
    mutate_dex_member_flags(
        dex,
        owner_cls_idx,
        DexMemberKind::StaticField,
        holder_field_idx,
        0x06,
        0x01,
        true,
    )?;

    let platform_pkg_idxs: HashSet<u16> = tables
        .strings
        .iter()
        .enumerate()
        .filter(|(_, text)| {
            *text == "com.playstation.qlite.launcher"
                || (text.starts_with("com.playstation.qlite.")
                    && (text.contains("settings")
                        || text.contains("oobe")
                        || text.contains("tutorial")))
        })
        .filter_map(|(idx, _)| u16::try_from(idx).ok())
        .collect();

    let mut patched_clinit = false;
    let mut patched_init = false;
    let mut patched_is_sie = false;

    for entry in methods {
        if entry.code_off == 0 {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
        if entry.name == "<clinit>" {
            for &unit_idx in &offsets {
                let word0 = read_u16_unit(dex, insns_off, unit_idx)?;
                if (word0 & 0x00FF) == DALVIK_OP_CONST_STRING {
                    let sid = read_u16_unit(dex, insns_off, unit_idx + 1)?;
                    if platform_pkg_idxs.contains(&sid) {
                        write_u16_unit(dex, insns_off, unit_idx + 1, qmaster_str_idx)?;
                        patched_clinit = true;
                    }
                }
            }
        } else if entry.name == "initializeWithContext" {
            let regs_size = read_u16(dex, entry.code_off)?;
            if regs_size < 2 || insns_size < 8 {
                bail!(
                    "AppStateManager.initializeWithContext geometry too small (regs: {regs_size}, insns: {insns_size})"
                );
            }
            let ctx_reg = regs_size - 1;
            let words = [
                DALVIK_OP_NEW_INSTANCE,
                exit_game_type_idx,
                0x2070,
                exit_game_init_mid,
                ctx_reg << 4,
                0x0069,
                holder_field_idx,
                DALVIK_OP_RETURN_VOID,
            ];
            write_u16_units_and_nop(dex, insns_off, 0, &words, insns_size)?;
            patched_init = true;
        } else if entry.name == "isSIEPlatformPackage" {
            if insns_size < 7 {
                bail!("AppStateManager.isSIEPlatformPackage too small ({insns_size} units)");
            }
            let words = [
                DALVIK_OP_SGET_OBJECT,
                holder_field_idx,
                DALVIK_OP_INVOKE_VIRTUAL_1,
                exit_game_mid,
                0x0000,
                u16::from(DALVIK_OP_MOVE_RESULT),
                DALVIK_OP_RETURN,
            ];
            write_u16_units_and_nop(dex, insns_off, 0, &words, insns_size)?;
            patched_is_sie = true;
        }
    }

    if !patched_clinit || !patched_init || !patched_is_sie {
        bail!(
            "Incomplete AppStateManager patch (clinit: {patched_clinit}, init: {patched_init}, is_sie: {patched_is_sie})"
        );
    }
    Ok(true)
}

fn find_and_patch_systemui_foreground_checker(
    dex: &mut [u8],
    tables: &DexTables,
) -> Result<Option<(String, u16)>> {
    let Some(exit_log_idx) = tables.string_idx(SYSTEM_UI_EXIT_GAME_LOG_STR) else {
        return Ok(None);
    };

    let mut target_method: Option<(String, String, u16, usize)> = None;
    for (cls_desc, methods) in &tables.class_methods {
        for entry in methods {
            if entry.code_off == 0 {
                continue;
            }
            let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
            let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
            let has_marker = offsets.iter().any(|&unit_idx| {
                read_u16_unit(dex, insns_off, unit_idx)
                    .is_ok_and(|word| (word & 0x00FF) == DALVIK_OP_CONST_STRING)
                    && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(exit_log_idx)
            });
            if has_marker {
                if target_method.is_some() {
                    bail!("Expected unique method containing {SYSTEM_UI_EXIT_GAME_LOG_STR}");
                }
                target_method = Some((
                    cls_desc.clone(),
                    entry.name.clone(),
                    entry.method_idx,
                    entry.code_off,
                ));
            }
        }
    }

    let Some((cls_desc, method_name, method_idx, code_off)) = target_method else {
        return Ok(None);
    };

    let hdr = read_code_header(dex, code_off)?;
    if hdr.regs < 5 || hdr.outs < 2 || hdr.insns_size < 55 {
        bail!(
            "Unexpected code_item geometry on {cls_desc}.{method_name} \
             (regs: {}, outs: {}, insns: {})",
            hdr.regs,
            hdr.outs,
            hdr.insns_size
        );
    }

    let sym = DexLookup::new(dex, tables);
    let ctx_fields = sym.find_fields(Some(&cls_desc), None, Some("Landroid/content/Context;"))?;
    if ctx_fields.len() != 1 {
        bail!(
            "Expected 1 Context field on {cls_desc}, found {}",
            ctx_fields.len()
        );
    }
    let ctx_field_idx = ctx_fields[0];

    let qmaster_str_idx = sym.req_string(QMASTER_PKG)?;
    let activity_str_idx = sym.req_string("activity")?;
    let am_type_idx = sym.req_type("Landroid/app/ActivityManager;")?;
    let rti_type_idx = sym.req_type("Landroid/app/ActivityManager$RunningTaskInfo;")?;
    let rti_top_activity_fid = sym.req_field(
        "Landroid/app/ActivityManager$RunningTaskInfo;",
        "topActivity",
        "Landroid/content/ComponentName;",
    )?;
    let ctx_get_sys_svc_mid = sym.req_method(
        "Landroid/content/Context;",
        "getSystemService",
        "Ljava/lang/Object;",
        &["Ljava/lang/String;"],
    )?;
    let am_get_tasks_mid = sym.req_method(
        "Landroid/app/ActivityManager;",
        "getRunningTasks",
        "Ljava/util/List;",
        &["I"],
    )?;
    let list_is_empty_mid = sym.req_method("Ljava/util/List;", "isEmpty", "Z", &[])?;
    let list_get_mid = sym.req_method("Ljava/util/List;", "get", "Ljava/lang/Object;", &["I"])?;
    let cn_get_pkg_mid = sym.req_method(
        "Landroid/content/ComponentName;",
        "getPackageName",
        "Ljava/lang/String;",
        &[],
    )?;
    let str_equals_mid =
        sym.req_method("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"])?;

    if hdr.tries > 1 {
        bail!(
            "Unexpected tries_size {} on {cls_desc}.{method_name}",
            hdr.tries
        );
    }

    let units: [u16; 55] = [
        (2 << 8) | DALVIK_OP_CONST_4,
        (4 << 12) | DALVIK_OP_IGET_OBJECT,
        ctx_field_idx,
        DALVIK_OP_IF_EQZ,
        0x0033,
        (1 << 8) | DALVIK_OP_CONST_STRING,
        activity_str_idx,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        ctx_get_sys_svc_mid,
        0x0010,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_CHECK_CAST,
        am_type_idx,
        DALVIK_OP_IF_EQZ,
        0x0029,
        (1 << 12) | (1 << 8) | DALVIK_OP_CONST_4,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        am_get_tasks_mid,
        0x0010,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_IF_EQZ,
        0x0022,
        DALVIK_OP_INVOKE_INTERFACE_1,
        list_is_empty_mid,
        0x0000,
        (1 << 8) | u16::from(DALVIK_OP_MOVE_RESULT),
        (1 << 8) | DALVIK_OP_IF_NEZ,
        0x001C,
        (1 << 8) | DALVIK_OP_CONST_4,
        DALVIK_OP_INVOKE_INTERFACE_2,
        list_get_mid,
        0x0010,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_CHECK_CAST,
        rti_type_idx,
        DALVIK_OP_IF_EQZ,
        0x0013,
        DALVIK_OP_IGET_OBJECT,
        rti_top_activity_fid,
        DALVIK_OP_IF_EQZ,
        0x000F,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        cn_get_pkg_mid,
        0x0000,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_IF_EQZ,
        0x0009,
        (1 << 8) | DALVIK_OP_CONST_STRING,
        qmaster_str_idx,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        str_equals_mid,
        0x0001,
        (2 << 8) | u16::from(DALVIK_OP_MOVE_RESULT),
        (2 << 8) | DALVIK_OP_RETURN,
        (2 << 8) | DALVIK_OP_RETURN,
    ];
    write_u16_units_and_nop(dex, hdr.insns_off, 0, &units, hdr.insns_size)?;
    Ok(Some((cls_desc, method_idx)))
}

fn patch_systemui_handle_key_event(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let ps_log_idx = some_or_false!(tables.string_idx(SYSTEM_UI_PS_PRESS_LOG_STR));
    let is_sie_mids = tables.method_id_set(SYSTEM_UI_APP_STATE_MANAGER_CLS, "isSIEPlatformPackage");

    for methods in tables.class_methods.values() {
        for entry in methods {
            if entry.name != "handleKeyEvent" || entry.code_off == 0 {
                continue;
            }
            let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
            let offsets = collect_dalvik_insn_offsets(dex, insns_off, insns_size)?;
            let Some(ps_log_pos) = offsets.iter().position(|&unit_idx| {
                read_u16_unit(dex, insns_off, unit_idx)
                    .is_ok_and(|word| (word & 0x00FF) == DALVIK_OP_CONST_STRING)
                    && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(ps_log_idx)
            }) else {
                continue;
            };

            let mut patched_bypass = false;
            for &unit_idx in &offsets[ps_log_pos + 1..] {
                let word0 = read_u16_unit(dex, insns_off, unit_idx)?;
                if (word0 & 0x00FF) == DALVIK_OP_IF_EQZ {
                    nop_dalvik_units(dex, insns_off, unit_idx, unit_idx + 2)?;
                    patched_bypass = true;
                    break;
                }
            }

            let is_sie_pos = offsets[ps_log_pos + 1..]
                .iter()
                .position(|&unit_idx| {
                    read_u16_unit(dex, insns_off, unit_idx).ok() == Some(DALVIK_OP_INVOKE_VIRTUAL_1)
                        && read_u16_unit(dex, insns_off, unit_idx + 1)
                            .is_ok_and(|mid| is_sie_mids.contains(&mid))
                })
                .context("Missing isSIEPlatformPackage call in handleKeyEvent")?;

            let sie_slice = &offsets[ps_log_pos + 1 + is_sie_pos..];
            if sie_slice.len() < 4 {
                bail!("Unexpected handleKeyEvent structure after isSIEPlatformPackage");
            }
            let if_nez_idx = sie_slice[2];
            let if_nez_w0 = read_u16_unit(dex, insns_off, if_nez_idx)?;
            if (if_nez_w0 & 0x00FF) != DALVIK_OP_IF_NEZ {
                bail!("Expected if-nez after isSIEPlatformPackage in handleKeyEvent");
            }
            let allow_rel = read_s16_unit(dex, insns_off, if_nez_idx + 1)?;
            let allow_target = (if_nez_idx as isize + allow_rel as isize) as usize;
            let clear_start = sie_slice[3];
            if !patched_bypass || allow_target <= clear_start || allow_target > insns_size {
                bail!("Unexpected allow_target bounds in SystemUI handleKeyEvent");
            }

            write_u16_unit(dex, insns_off, clear_start, (1 << 8) | DALVIK_OP_RETURN)?;
            nop_dalvik_units(dex, insns_off, clear_start + 1, allow_target)?;
            return Ok(true);
        }
    }
    Ok(false)
}

struct StatusBarSyms {
    sb_instance_fid: u16,
    sb_hide_mid: u16,
    intent_get_action_mid: u16,
    str_equals_mid: u16,
}

#[doc(hidden)]
pub fn patch_systemui_status_bar_unbind(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let svc_methods = some_or_false!(tables.class_methods.get(SYSTEM_UI_SERVICE_CLS));
    let mut unbind_code_off = None;
    for entry in svc_methods {
        if entry.is_virt
            && entry.name == "onUnbind"
            && entry.code_off != 0
            && tables.method_matches_sig(
                dex,
                entry.method_idx,
                "Z",
                &["Landroid/content/Intent;"],
            )?
        {
            unbind_code_off = Some(entry.code_off);
            break;
        }
    }
    let code_off =
        unbind_code_off.context("Missing SystemUIService.onUnbind(Intent)Z in System-UI DEX")?;
    let hdr = read_code_header(dex, code_off)?;
    if hdr.tries != 0 || hdr.ins != 2 || hdr.regs < 5 || hdr.outs < 2 || hdr.insns_size < 32 {
        bail!(
            "Unexpected SystemUIService.onUnbind layout (regs={}, ins={}, outs={}, tries={}, insns={})",
            hdr.regs,
            hdr.ins,
            hdr.outs,
            hdr.tries,
            hdr.insns_size
        );
    }

    let sym = DexLookup::new(dex, tables);
    let intent_get_action_mid = sym.req_method(
        "Landroid/content/Intent;",
        "getAction",
        "Ljava/lang/String;",
        &[],
    )?;
    let istatusbar_type_idx = sym.req_type(SYSTEM_UI_ISTATUS_BAR_CLS)?;
    let class_get_name_mid =
        sym.req_method("Ljava/lang/Class;", "getName", "Ljava/lang/String;", &[])?;
    let str_equals_mid =
        sym.req_method("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"])?;
    let sb_instance_fid = sym.req_field(
        SYSTEM_UI_STATUS_BAR_BINDER_CLS,
        "INSTANCE",
        SYSTEM_UI_STATUS_BAR_BINDER_CLS,
    )?;
    let sb_hide_mid = sym.req_method(SYSTEM_UI_STATUS_BAR_BINDER_CLS, "hide", "V", &[])?;
    let sb_reset_mid = sym.req_method(
        SYSTEM_UI_STATUS_BAR_BINDER_CLS,
        "resetOpacityOnClientDisconnect",
        "V",
        &[],
    )?;
    let svc_on_unbind_mid = sym.req_method(
        "Landroid/app/Service;",
        "onUnbind",
        "Z",
        &["Landroid/content/Intent;"],
    )?;

    let class_lookup_unit = 7usize;
    let super_unbind_unit = 27usize;
    let units: [u16; 32] = [
        DALVIK_OP_CONST_4,
        (4 << 8) | DALVIK_OP_IF_EQZ,
        (class_lookup_unit - 1) as u16,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        intent_get_action_mid,
        0x0004,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        (1 << 8) | DALVIK_OP_CONST_CLASS,
        istatusbar_type_idx,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        class_get_name_mid,
        0x0001,
        (1 << 8) | DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        str_equals_mid,
        0x0001,
        u16::from(DALVIK_OP_MOVE_RESULT),
        DALVIK_OP_IF_EQZ,
        (super_unbind_unit - 17) as u16,
        DALVIK_OP_SGET_OBJECT,
        sb_instance_fid,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        sb_hide_mid,
        0x0000,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        sb_reset_mid,
        0x0000,
        DALVIK_OP_INVOKE_SUPER_2,
        svc_on_unbind_mid,
        0x0043,
        (3 << 8) | u16::from(DALVIK_OP_MOVE_RESULT),
        (3 << 8) | DALVIK_OP_RETURN,
    ];
    write_u16_units_and_nop(dex, hdr.insns_off, 0, &units, hdr.insns_size)?;

    let shared = StatusBarSyms {
        sb_instance_fid,
        sb_hide_mid,
        intent_get_action_mid,
        str_equals_mid,
    };
    patch_systemui_status_bar_control(dex, tables, &shared)?;
    Ok(true)
}

fn patch_systemui_status_bar_control(
    dex: &mut [u8],
    tables: &DexTables,
    shared: &StatusBarSyms,
) -> Result<()> {
    let sb_methods = tables
        .class_methods
        .get(SYSTEM_UI_STATUS_BAR_BINDER_CLS)
        .context("Missing StatusBarService in System-UI DEX")?;
    let rcv_methods = tables
        .class_methods
        .get(SYSTEM_UI_STATUS_BAR_RECEIVER_CLS)
        .context("Missing StatusBarControlReceiver in System-UI DEX")?;

    let mut sb_show_off = None;
    let mut sb_hide_off = None;
    for entry in sb_methods {
        if entry.is_virt && entry.code_off != 0 {
            if entry.name == "show" {
                sb_show_off = Some(entry.code_off);
            } else if entry.name == "hide" {
                sb_hide_off = Some(entry.code_off);
            }
        }
    }
    let show_off = sb_show_off.context("Missing StatusBarService.show in System-UI DEX")?;
    let hide_off = sb_hide_off.context("Missing StatusBarService.hide in System-UI DEX")?;

    let receive_off = rcv_methods
        .iter()
        .find(|entry| entry.is_virt && entry.name == "onReceive" && entry.code_off != 0)
        .map(|entry| entry.code_off)
        .context("Missing StatusBarControlReceiver.onReceive in System-UI DEX")?;

    let sym = DexLookup::new(dex, tables);
    let companion_type_idx = sym.req_type(SYSTEM_UI_STATUS_BAR_RECEIVER_COMPANION_CLS)?;
    let rcv_type_idx = sym.req_type(SYSTEM_UI_STATUS_BAR_RECEIVER_CLS)?;
    let companion_init_mid = sym.req_method(
        SYSTEM_UI_STATUS_BAR_RECEIVER_COMPANION_CLS,
        "<init>",
        "V",
        &[],
    )?;
    let rcv_state_fid = sym.req_field(
        SYSTEM_UI_STATUS_BAR_RECEIVER_CLS,
        "a",
        SYSTEM_UI_STATUS_BAR_RECEIVER_COMPANION_CLS,
    )?;
    let sb_show_mid = sym.req_method(SYSTEM_UI_STATUS_BAR_BINDER_CLS, "show", "V", &[])?;
    let show_action_sid = sym.req_string("com.playstation.systemui.action.SHOW_STATUS_BAR")?;
    let hide_action_sid = sym.req_string("com.playstation.systemui.action.HIDE_STATUS_BAR")?;

    mutate_dex_member_flags(
        dex,
        u32::from(companion_type_idx),
        DexMemberKind::DirectMethod,
        companion_init_mid,
        0x06,
        0x01,
        false,
    )?;
    mutate_dex_member_flags(
        dex,
        u32::from(rcv_type_idx),
        DexMemberKind::StaticField,
        rcv_state_fid,
        0x10,
        0x00,
        false,
    )?;

    {
        let (insns_size, insns_off) = get_method_insns(dex, show_off)?;
        if insns_size < 20 {
            bail!("Unexpected StatusBarService.show size ({insns_size})");
        }
        write_u16_units_and_nop(
            dex,
            insns_off,
            13,
            &[
                (1 << 8) | DALVIK_OP_CONST_4,
                (1 << 8) | 0x0069,
                rcv_state_fid,
            ],
            20,
        )?;
    }

    {
        let (insns_size, insns_off) = get_method_insns(dex, hide_off)?;
        if insns_size < 20 {
            bail!("Unexpected StatusBarService.hide size ({insns_size})");
        }
        let hide_marker: [u16; 7] = [
            (1 << 8) | DALVIK_OP_NEW_INSTANCE,
            companion_type_idx,
            DALVIK_OP_INVOKE_DIRECT_1,
            companion_init_mid,
            0x0001,
            (1 << 8) | 0x0069,
            rcv_state_fid,
        ];
        write_u16_units(dex, insns_off, 13, &hide_marker)?;
    }

    {
        let hdr = read_code_header(dex, receive_off)?;
        if hdr.tries != 0 || hdr.ins != 3 || hdr.regs < 3 || hdr.outs < 2 || hdr.insns_size < 40 {
            bail!(
                "Unexpected StatusBarControlReceiver.onReceive layout \
                 (regs={}, ins={}, outs={}, tries={}, insns={})",
                hdr.regs,
                hdr.ins,
                hdr.outs,
                hdr.tries,
                hdr.insns_size
            );
        }
        let exit_unit = 21usize;
        let check_hide_unit = 22usize;
        let units: [u16; 40] = [
            DALVIK_OP_INVOKE_VIRTUAL_1,
            shared.intent_get_action_mid,
            0x0002,
            DALVIK_OP_MOVE_RESULT_OBJECT,
            (1 << 8) | DALVIK_OP_CONST_STRING,
            show_action_sid,
            DALVIK_OP_INVOKE_VIRTUAL_2,
            shared.str_equals_mid,
            0x0001,
            (1 << 8) | u16::from(DALVIK_OP_MOVE_RESULT),
            (1 << 8) | DALVIK_OP_IF_EQZ,
            (check_hide_unit - 10) as u16,
            DALVIK_OP_SGET_OBJECT,
            rcv_state_fid,
            DALVIK_OP_IF_NEZ,
            (exit_unit - 14) as u16,
            DALVIK_OP_SGET_OBJECT,
            shared.sb_instance_fid,
            DALVIK_OP_INVOKE_VIRTUAL_1,
            sb_show_mid,
            0x0000,
            DALVIK_OP_RETURN_VOID,
            (1 << 8) | DALVIK_OP_CONST_STRING,
            hide_action_sid,
            DALVIK_OP_INVOKE_VIRTUAL_2,
            shared.str_equals_mid,
            0x0001,
            (1 << 8) | u16::from(DALVIK_OP_MOVE_RESULT),
            (1 << 8) | DALVIK_OP_IF_EQZ,
            ((exit_unit as isize - 28) as i16) as u16,
            (1 << 8) | DALVIK_OP_SGET_OBJECT,
            rcv_state_fid,
            DALVIK_OP_SGET_OBJECT,
            shared.sb_instance_fid,
            DALVIK_OP_INVOKE_VIRTUAL_1,
            shared.sb_hide_mid,
            0x0000,
            (1 << 8) | 0x0069,
            rcv_state_fid,
            DALVIK_OP_RETURN_VOID,
        ];
        write_u16_units_and_nop(dex, hdr.insns_off, 0, &units, hdr.insns_size)?;
    }
    Ok(())
}

#[derive(Default)]
pub struct SystemUiPatchStats {
    pub overlay_layout: bool,
    pub app_state_manager: bool,
    pub foreground_checker: bool,
    pub handle_key_event: bool,
    pub screen_state_callback: bool,
    pub notify_locked: bool,
    pub status_bar_unbind: bool,
}

pub fn patch_systemui_dex_with_stats(
    dex_bytes: &[u8],
) -> Result<(Option<Vec<u8>>, SystemUiPatchStats)> {
    let tables = parse_dex_tables(dex_bytes)?;
    let mut dex = dex_bytes.to_vec();
    let mut stats = SystemUiPatchStats::default();

    if patch_systemui_overlay_layout(&mut dex, &tables)? {
        stats.overlay_layout = true;
    }
    if let Some((exit_cls, exit_mid)) =
        find_and_patch_systemui_foreground_checker(&mut dex, &tables)?
    {
        stats.foreground_checker = true;
        if patch_systemui_app_state_manager(&mut dex, &tables, &exit_cls, exit_mid)? {
            stats.app_state_manager = true;
        }
    }
    if patch_systemui_handle_key_event(&mut dex, &tables)? {
        stats.handle_key_event = true;
    }
    if overwrite_void_method_return_void(
        &mut dex,
        &tables,
        SYSTEM_UI_OVERLAY_MANAGER_CLS,
        "screenStateCallback",
        &["Z"],
    )? {
        stats.screen_state_callback = true;
    }
    if overwrite_void_method_return_void(
        &mut dex,
        &tables,
        SYSTEM_UI_LOCK_STATE_HELPER_CLS,
        "notifyLocked",
        &[],
    )? {
        stats.notify_locked = true;
    }
    if patch_systemui_status_bar_unbind(&mut dex, &tables)? {
        stats.status_bar_unbind = true;
    }
    let disp = patch_display_id_prop_in_dex(&mut dex);

    if stats.overlay_layout
        || stats.app_state_manager
        || stats.foreground_checker
        || stats.handle_key_event
        || stats.screen_state_callback
        || stats.notify_locked
        || stats.status_bar_unbind
        || disp
    {
        Ok((Some(update_dex_hashes(dex)), stats))
    } else {
        Ok((None, stats))
    }
}

pub fn patch_systemui_apk_bytes(mut apk_buf: Vec<u8>) -> Result<Vec<u8>> {
    patch_deflated_zip_entry_fixed_span(
        &mut apk_buf,
        "AndroidManifest.xml",
        strip_systemui_psbutton_perm_axml,
    )?;

    let mut total = SystemUiPatchStats::default();
    patch_stored_zip_entries(&mut apk_buf, is_classes_dex, |orig_dex| {
        let (maybe_patched, stats) = patch_systemui_dex_with_stats(orig_dex)?;
        total.overlay_layout |= stats.overlay_layout;
        total.app_state_manager |= stats.app_state_manager;
        total.foreground_checker |= stats.foreground_checker;
        total.handle_key_event |= stats.handle_key_event;
        total.screen_state_callback |= stats.screen_state_callback;
        total.notify_locked |= stats.notify_locked;
        total.status_bar_unbind |= stats.status_bar_unbind;
        Ok(maybe_patched)
    })?;

    if !total.overlay_layout
        || !total.app_state_manager
        || !total.foreground_checker
        || !total.handle_key_event
        || !total.screen_state_callback
        || !total.notify_locked
        || !total.status_bar_unbind
    {
        bail!(
            "Incomplete System-UI DEX patch (overlay: {}, app_state: {}, fg: {}, \
             handle_key: {}, screen_cb: {}, notify_locked: {}, status_bar_unbind: {})",
            total.overlay_layout,
            total.app_state_manager,
            total.foreground_checker,
            total.handle_key_event,
            total.screen_state_callback,
            total.notify_locked,
            total.status_bar_unbind
        );
    }
    Ok(apk_buf)
}

pub fn patch_and_resign_sony_priv_apk(
    raw_apk: &[u8],
    is_audio_service: bool,
    signer: &QHenSigner,
) -> Result<Vec<u8>> {
    transform_and_sign_apk_bytes(raw_apk, signer, |name, mut data, _method| {
        if name == "AndroidManifest.xml" {
            data = strip_axml_shared_user_id(&data)?;
        } else if is_audio_service && name == "classes.dex" {
            data = patch_audioservice_dex_bytes_inner(&data)?;
        } else if is_audio_service
            && is_classes_dex(name)
            && let Some(patched_dex) = patch_audioservicehost_dex_open_device_guard(&data)?
        {
            data = patched_dex;
        } else if is_classes_dex(name) {
            if patch_display_id_prop_in_dex(&mut data) {
                data = update_dex_hashes(data);
            }
        }
        Ok(data)
    })
}
