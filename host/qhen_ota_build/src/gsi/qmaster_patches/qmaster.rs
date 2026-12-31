//! In-place DEX, manifest, and ARSC patchers for Sony Qmaster (`Qmaster.apk`).

use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};

use super::dex::{
    DALVIK_OP_CONST_16_V1, DALVIK_OP_INVOKE_DIRECT_1, DALVIK_OP_INVOKE_DIRECT_RANGE,
    DALVIK_OP_INVOKE_VIRTUAL_2, DexLookup, DexMethodEntry, DexTables, get_method_signature,
    nop_dalvik_units, nop_invoke3_in_range, overwrite_void_method_return_void, patch_single_dex,
    read_code_header, read_s16_unit, read_u16, read_u16_unit, read_u32, stub_void_method_entry,
    write_goto16, write_u16, write_u16_unit, write_u16_units, write_u16_units_and_nop,
};
use super::sony_apps::patch_app_state_manager_dex;
use super::zip_axml_arsc::{
    find_qmaster_icon_paths_from_arsc, for_each_res_chunk, patch_deflated_zip_entry_fixed_span,
    patch_stored_zip_entries, strip_qmaster_boot_components_axml,
};
use super::{
    ARSC_CHUNK_TABLE_PACKAGE, ARSC_CHUNK_TABLE_TYPE, DALVIK_OP_CONST_4, DALVIK_OP_CONST_16,
    DALVIK_OP_CONST_STRING, DALVIK_OP_IGET_BOOLEAN, DALVIK_OP_IGET_OBJECT, DALVIK_OP_IF_EQZ,
    DALVIK_OP_IF_NEZ, DALVIK_OP_INVOKE_INTERFACE_2, DALVIK_OP_INVOKE_STATIC_3,
    DALVIK_OP_INVOKE_VIRTUAL, DALVIK_OP_INVOKE_VIRTUAL_1, DALVIK_OP_MOVE_RESULT_OBJECT,
    DALVIK_OP_NEW_INSTANCE, DALVIK_OP_RETURN_OBJECT, DALVIK_OP_RETURN_VOID, DALVIK_OP_SGET_OBJECT,
    QMASTER_NATIVE_PERF_CLS, find_bytes, get_method_insns, is_classes_dex, replace_bytes_all,
    some_or_false,
};

const ACC_PRIVATE_STATIC_SYNTHETIC: u32 = 0x1002;
const SYSTEM_UI_IMMERSIVE_STICKY_MASK: u16 = 0x1706;
const ARSC_DENSITY_ANY: u16 = 0xFFFE;
const ARSC_DENSITY_NONE: u16 = 0xFFFF;
const ARSC_DENSITY_XHDPI_FALLBACK: u16 = 240;

const TELEMETRY_MODULE_CLS: &str =
    "Lcom/playstation/qlite/services/telemetry/rnclient/TelemetryClientModule;";
const TELEMETRY_CLIENT_CLS: &str =
    "Lcom/playstation/qlite/services/telemetry/client/TelemetryClient;";
const SERVICE_CLIENT_CLS: &str =
    "Lcom/playstation/qlite/services/shared/commonclient/ServiceClient;";
const SERVICE_CLIENT_MODULE_CLS: &str =
    "Lcom/playstation/qlite/services/shared/commonclient/ServiceClientModule;";
const QMASTER_MAIN_APP_CLS: &str = "Lcom/playstation/qlite/qmaster/MainApplication;";
const TELEMETRY_SERVICE_PKG: &str = "com.playstation.qlite.services.telemetryservicehost";
const REACT_PROMISE_CLS: &str = "Lcom/facebook/react/bridge/Promise;";

#[doc(hidden)]
pub fn nop_qmaster_sleep_timeout_clobber(dex: &mut [u8], tables: &DexTables) -> Result<usize> {
    let Some(put_int_mids) = tables.method_ids("Landroid/provider/Settings$System;", "putInt")
    else {
        return Ok(0);
    };
    let Some(power_methods) = tables
        .class_methods
        .get("Lcom/playstation/system/power/SystemPower;")
    else {
        return Ok(0);
    };

    let mut patched = 0usize;
    for entry in power_methods {
        let is_sleep_mutator = (entry.name == "setSleepTime" && entry.is_virt)
            || (entry.name == "adjustSleepTimeToMaxIfNecessary" && !entry.is_virt);
        if !is_sleep_mutator || entry.code_off == 0 {
            continue;
        }
        let (insns_sz, start) = get_method_insns(dex, entry.code_off)?;
        patched += nop_invoke3_in_range(
            dex,
            start,
            start + insns_sz * 2,
            DALVIK_OP_INVOKE_STATIC_3,
            put_int_mids,
            true,
        );
    }
    Ok(patched)
}

#[doc(hidden)]
pub fn nop_qmaster_system_power_wakelocks(dex: &mut [u8], tables: &DexTables) -> Result<usize> {
    let Some(power_methods) = tables
        .class_methods
        .get("Lcom/playstation/system/power/SystemPower;")
    else {
        return Ok(0);
    };

    let sym = DexLookup::new(dex, tables);
    let resolve_mid = sym.unique_method(REACT_PROMISE_CLS, "resolve", "V", &["Ljava/lang/Object;"])?;
    let int_value_of_mid =
        sym.unique_method("Ljava/lang/Integer;", "valueOf", "Ljava/lang/Integer;", &["I"])?;

    let mut patched = 0usize;
    for entry in power_methods {
        if !entry.is_virt || entry.code_off == 0 {
            continue;
        }
        if entry.name != "acquireWakeLock" && entry.name != "releaseWakeLock" {
            continue;
        }
        let (ret_type, params) = get_method_signature(dex, &tables.types, entry.method_idx)?;
        let hdr = read_code_header(dex, entry.code_off)?;

        if entry.name == "acquireWakeLock" {
            if ret_type != "V" || params.as_slice() != [REACT_PROMISE_CLS] {
                continue;
            }
            if hdr.tries != 0
                || hdr.ins != 2
                || hdr.regs < 3
                || hdr.regs > 16
                || hdr.outs < 2
                || hdr.insns_size < 9
            {
                bail!(
                    "Unexpected SystemPower.acquireWakeLock layout (regs={}, ins={}, outs={}, tries={}, insns={})",
                    hdr.regs,
                    hdr.ins,
                    hdr.outs,
                    hdr.tries,
                    hdr.insns_size
                );
            }
            let promise_reg = hdr.regs - 1;
            let stub_words = [
                0x1012u16,
                super::DALVIK_OP_INVOKE_STATIC_1,
                int_value_of_mid,
                0x0000,
                DALVIK_OP_MOVE_RESULT_OBJECT,
                DALVIK_OP_INVOKE_INTERFACE_2,
                resolve_mid,
                promise_reg,
                DALVIK_OP_RETURN_VOID,
            ];
            write_u16_units_and_nop(dex, hdr.insns_off, 0, &stub_words, hdr.insns_size)?;
            patched += 1;
        } else {
            if ret_type != "V" || params.as_slice() != ["D", REACT_PROMISE_CLS] {
                continue;
            }
            if hdr.tries != 0
                || hdr.ins != 4
                || hdr.regs < 5
                || hdr.regs > 16
                || hdr.outs < 2
                || hdr.insns_size < 5
            {
                bail!(
                    "Unexpected SystemPower.releaseWakeLock layout (regs={}, ins={}, outs={}, tries={}, insns={})",
                    hdr.regs,
                    hdr.ins,
                    hdr.outs,
                    hdr.tries,
                    hdr.insns_size
                );
            }
            let promise_reg = hdr.regs - 1;
            let stub_words = [
                0x0012u16,
                DALVIK_OP_INVOKE_INTERFACE_2,
                resolve_mid,
                promise_reg,
                DALVIK_OP_RETURN_VOID,
            ];
            write_u16_units_and_nop(dex, hdr.insns_off, 0, &stub_words, hdr.insns_size)?;
            patched += 1;
        }
    }
    Ok(patched)
}

fn patch_qmaster_fullscreen_in_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let main_cls = "Lcom/playstation/qlite/qmaster/MainActivity;";
    let main_methods = some_or_false!(tables.class_methods.get(main_cls));
    let m_get_win = some_or_false!(tables.first_method_id("Landroid/app/Activity;", "getWindow"));
    let m_get_dec = some_or_false!(tables.first_method_id("Landroid/view/Window;", "getDecorView"));
    let m_set_ui =
        some_or_false!(tables.first_method_id("Landroid/view/View;", "setSystemUiVisibility"));

    let by_name: HashMap<&str, &DexMethodEntry> =
        main_methods.iter().map(|entry| (entry.name.as_str(), entry)).collect();
    let owfc_entry = some_or_false!(by_name.get("onWindowFocusChanged"));
    let oc_entry = some_or_false!(by_name.get("onCreate"));

    let (owfc_insns_sz, owfc_insns_off) = get_method_insns(dex, owfc_entry.code_off)?;
    if owfc_insns_sz < 2 {
        bail!("Truncated Qmaster MainActivity.onWindowFocusChanged");
    }
    let m_e0 = read_u16(dex, owfc_insns_off + 2)?;

    let mut found_f0: Option<(u16, usize)> = None;
    for entry in main_methods {
        if entry.is_virt
            || entry.code_off == 0
            || (entry.flags & ACC_PRIVATE_STATIC_SYNTHETIC) != ACC_PRIVATE_STATIC_SYNTHETIC
        {
            continue;
        }
        let hdr = read_code_header(dex, entry.code_off)?;
        if hdr.insns_size == 0 {
            continue;
        }
        let last_op = read_u16_unit(dex, hdr.insns_off, hdr.insns_size - 1)? & 0x00FF;
        if hdr.regs == 3
            && hdr.ins == 1
            && hdr.insns_size >= 19
            && last_op == DALVIK_OP_RETURN_OBJECT
        {
            found_f0 = Some((entry.method_idx, entry.code_off));
            break;
        }
    }
    let (m_f0, f0_off) =
        found_f0.context("Failed locating synthetic helper method in Qmaster MainActivity")?;

    let (f0_insns_sz, f0_insns_off) = get_method_insns(dex, f0_off)?;
    let f0_words = [
        DALVIK_OP_INVOKE_VIRTUAL_1,
        m_get_win,
        0x0002,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        m_get_dec,
        0x0000,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_CONST_16_V1,
        SYSTEM_UI_IMMERSIVE_STICKY_MASK,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        m_set_ui,
        0x0010,
        DALVIK_OP_INVOKE_DIRECT_1,
        m_e0,
        0x0002,
        DALVIK_OP_CONST_4,
        DALVIK_OP_RETURN_OBJECT,
    ];
    write_u16_units_and_nop(dex, f0_insns_off, 0, &f0_words, f0_insns_sz)?;
    write_u16(dex, owfc_insns_off + 2, m_f0)?;

    let (oc_insns_sz, oc_start) = get_method_insns(dex, oc_entry.code_off)?;
    let oc_end = oc_start + oc_insns_sz * 2;
    let old_seq_words = [
        DALVIK_OP_INVOKE_VIRTUAL_1,
        m_get_win,
        0x0000,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        m_get_dec,
        0x0000,
        DALVIK_OP_MOVE_RESULT_OBJECT,
        0x6112,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        m_set_ui,
        0x0010,
    ];
    let old_seq: Vec<u8> = old_seq_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    if let Some(seq_pos) = find_bytes(dex, &old_seq, oc_start, oc_end) {
        write_u16_units_and_nop(
            dex,
            seq_pos,
            0,
            &[DALVIK_OP_INVOKE_DIRECT_1, m_f0, 0x0000],
            old_seq_words.len(),
        )?;
    }

    for entry in main_methods {
        if entry.is_virt || entry.code_off == 0 {
            continue;
        }
        let hdr = read_code_header(dex, entry.code_off)?;
        if hdr.insns_size == 6
            && (read_u16_unit(dex, hdr.insns_off, 0)? & 0x00FF) == DALVIK_OP_CONST_STRING
            && hdr.regs == 3
            && hdr.ins == 2
        {
            write_u16_units(
                dex,
                hdr.insns_off,
                0,
                &[
                    DALVIK_OP_INVOKE_DIRECT_1,
                    m_f0,
                    0x0001,
                    0x0000,
                    0x0000,
                    DALVIK_OP_RETURN_VOID,
                ],
            )?;
            break;
        }
    }

    if nop_qmaster_sleep_timeout_clobber(dex, tables)? != 2 {
        bail!("Failed patching SystemPower sleep timeout mutators in Qmaster DEX");
    }
    if nop_qmaster_system_power_wakelocks(dex, tables)? != 2 {
        bail!("Failed patching SystemPower wakelock methods in Qmaster DEX");
    }
    patch_app_state_manager_dex(dex, tables)?;
    Ok(true)
}

fn patch_qmaster_arsc(
    orig_arsc: &[u8],
    psbutton_file: &str,
    launcher_files: &HashSet<String>,
) -> Result<Vec<u8>> {
    let mut arsc = orig_arsc.to_vec();
    let repl_b = psbutton_file.as_bytes();
    for launcher in launcher_files {
        let lf_b = launcher.as_bytes();
        if lf_b.len() == repl_b.len() {
            replace_bytes_all(&mut arsc, lf_b, repl_b);
        }
    }
    let mut density_offs = Vec::new();
    for_each_res_chunk(&arsc, 12, arsc.len(), |chunk| {
        if chunk.kind != ARSC_CHUNK_TABLE_PACKAGE {
            return Ok(true);
        }
        let pkg_end = chunk.pos + chunk.size;
        for_each_res_chunk(&arsc, chunk.pos + chunk.header_size, pkg_end, |sub| {
            if sub.kind == ARSC_CHUNK_TABLE_TYPE && sub.pos + 36 <= pkg_end {
                let ecount = read_u32(&arsc, sub.pos + 12)?;
                let dens = read_u16(&arsc, sub.pos + 34)?;
                if ecount == 2 && (dens == ARSC_DENSITY_ANY || dens == ARSC_DENSITY_NONE) {
                    density_offs.push(sub.pos + 34);
                }
            }
            Ok(true)
        })?;
        Ok(true)
    })?;
    for off in density_offs {
        write_u16(&mut arsc, off, ARSC_DENSITY_XHDPI_FALLBACK)?;
    }
    Ok(arsc)
}

fn patch_wifi_wrong_system_time(dex: &mut [u8], code_off: usize) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x33 {
        bail!("Unexpected errorDueToWrongSystemTime size: {insns_size}");
    }
    if read_u16_unit(dex, insns_off, 0)? != 0x0312
        || (read_u16_unit(dex, insns_off, 1)? & 0xFF) != 0x22
        || read_u16_unit(dex, insns_off, 0x30)? != 0x030F
    {
        bail!("Unexpected bytecode in WifiConnectionTracker.errorDueToWrongSystemTime");
    }
    nop_dalvik_units(dex, insns_off, 1, 0x30)
}

fn patch_system_update_bind_promise_void(
    dex: &mut [u8],
    code_off: usize,
    resolve_mid: u16,
    method_name: &str,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x3C {
        bail!("Unexpected {method_name} size: {insns_size}");
    }
    if read_u16_unit(dex, insns_off, 0x05)? != 0x0012
        || (read_u16_unit(dex, insns_off, 0x06)? & 0xFF) != DALVIK_OP_IGET_OBJECT
        || (read_u16_unit(dex, insns_off, 0x0C)? & 0xFF) != DALVIK_OP_IF_NEZ
    {
        bail!("Unexpected prologue bytecode in {method_name}");
    }
    let resolve_unit = (0x0Cisize + read_s16_unit(dex, insns_off, 0x0D)? as isize) as usize;
    if resolve_unit + 4 > insns_size {
        bail!("Out-of-range resolve target in {method_name}");
    }
    if read_u16_unit(dex, insns_off, resolve_unit)? != DALVIK_OP_INVOKE_INTERFACE_2
        || read_u16_unit(dex, insns_off, resolve_unit + 1)? != resolve_mid
        || read_u16_unit(dex, insns_off, resolve_unit + 2)? != 0x0006
        || read_u16_unit(dex, insns_off, resolve_unit + 3)? != DALVIK_OP_RETURN_VOID
    {
        bail!("Unexpected resolve target bytecode in {method_name}");
    }
    write_goto16(dex, insns_off, 0x06, resolve_unit)
}

fn patch_system_update_stop_apply(dex: &mut [u8], code_off: usize, resolve_mid: u16) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x10 {
        bail!("Unexpected stopApply size: {insns_size}");
    }
    if (read_u16_unit(dex, insns_off, 0x05)? & 0xFF) != DALVIK_OP_IGET_OBJECT
        || (read_u16_unit(dex, insns_off, 0x07)? & 0xFF) != DALVIK_OP_IF_NEZ
        || read_u16_unit(dex, insns_off, 0x09)? != 0x0012
    {
        bail!("Unexpected bytecode in SystemUpdate.stopApply");
    }
    write_u16_units(
        dex,
        insns_off,
        0x05,
        &[
            0x0012,
            DALVIK_OP_INVOKE_INTERFACE_2,
            resolve_mid,
            0x0006,
            DALVIK_OP_RETURN_VOID,
        ],
    )
}

fn patch_system_update_check_update(dex: &mut [u8], code_off: usize) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x6A {
        bail!("Unexpected checkUpdate size: {insns_size}");
    }
    if (read_u16_unit(dex, insns_off, 0x0A)? & 0xFF) != DALVIK_OP_IGET_OBJECT
        || (read_u16_unit(dex, insns_off, 0x0C)? & 0xFF) != DALVIK_OP_IF_NEZ
    {
        bail!("Unexpected bytecode in SystemUpdate.checkUpdate");
    }
    let target_unit = (0x0Cisize + read_s16_unit(dex, insns_off, 0x0D)? as isize) as usize;
    if target_unit >= insns_size {
        bail!("Out-of-range target in SystemUpdate.checkUpdate");
    }
    if (read_u16_unit(dex, insns_off, target_unit)? & 0xFF) != DALVIK_OP_IGET_BOOLEAN {
        bail!("Unexpected target opcode in SystemUpdate.checkUpdate");
    }
    write_goto16(dex, insns_off, 0x0A, target_unit)
}

fn patch_system_update_check_emulate(
    dex: &mut [u8],
    code_off: usize,
    check_str_idx: u16,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x12 {
        bail!("Unexpected checkUpdate$check size: {insns_size}");
    }
    if (read_u16_unit(dex, insns_off, 0x04)? & 0xFF) != DALVIK_OP_IGET_BOOLEAN
        || (read_u16_unit(dex, insns_off, 0x07)? & 0xFF) != DALVIK_OP_IF_EQZ
        || (read_u16_unit(dex, insns_off, 0x09)? & 0xFF) != DALVIK_OP_CONST_STRING
        || read_u16_unit(dex, insns_off, 0x0A)? != check_str_idx
    {
        bail!("Unexpected bytecode in SystemUpdate.checkUpdate$check");
    }
    nop_dalvik_units(dex, insns_off, 0x07, 0x09)
}

fn patch_system_update_status_emulate(
    dex: &mut [u8],
    code_off: usize,
    status_str_idx: u16,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 0x18 {
        bail!("Unexpected getCurrentUpdateStatus size: {insns_size}");
    }
    if (read_u16_unit(dex, insns_off, 0x05)? & 0xFF) != DALVIK_OP_IGET_OBJECT
        || (read_u16_unit(dex, insns_off, 0x0E)? & 0xFF) != DALVIK_OP_IGET_BOOLEAN
        || (read_u16_unit(dex, insns_off, 0x10)? & 0xFF) != DALVIK_OP_IF_EQZ
        || (read_u16_unit(dex, insns_off, 0x12)? & 0xFF) != DALVIK_OP_CONST_STRING
        || read_u16_unit(dex, insns_off, 0x13)? != status_str_idx
    {
        bail!("Unexpected bytecode in SystemUpdate.getCurrentUpdateStatus");
    }
    nop_dalvik_units(dex, insns_off, 0x05, 0x12)
}

fn patch_qmaster_block_updates_in_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let wifi_cls = "Lcom/playstation/system/network/WifiConnectionTracker;";
    let sys_update_cls = "Lcom/playstation/system/update/SystemUpdate;";
    let wifi_methods = tables.class_methods.get(wifi_cls);
    let sys_methods = tables.class_methods.get(sys_update_cls);
    let (Some(wifi_methods), Some(sys_methods)) = (wifi_methods, sys_methods) else {
        if wifi_methods.is_some() || sys_methods.is_some() {
            bail!("WifiConnectionTracker and SystemUpdate split across DEX files");
        }
        return Ok(false);
    };

    let resolve_mid = tables.unique_method_id(REACT_PROMISE_CLS, "resolve")?;
    let check_str_idx = tables.req_string("checkUpdate")?;
    let status_str_idx = tables.req_string("getCurrentUpdateStatus")?;

    let wrong_time_off = wifi_methods
        .iter()
        .rev()
        .find(|entry| entry.name == "errorDueToWrongSystemTime")
        .map(|entry| entry.code_off)
        .context("Missing WifiConnectionTracker.errorDueToWrongSystemTime")?;
    patch_wifi_wrong_system_time(dex, wrong_time_off)?;

    let sys_map: HashMap<&str, usize> =
        sys_methods.iter().map(|entry| (entry.name.as_str(), entry.code_off)).collect();
    let get_req = |name: &str| -> Result<usize> {
        sys_map
            .get(name)
            .copied()
            .with_context(|| format!("Missing SystemUpdate.{name}"))
    };

    patch_system_update_bind_promise_void(
        dex,
        get_req("initialize")?,
        resolve_mid,
        "SystemUpdate.initialize",
    )?;
    patch_system_update_bind_promise_void(
        dex,
        get_req("recoveryUpdater")?,
        resolve_mid,
        "SystemUpdate.recoveryUpdater",
    )?;
    patch_system_update_stop_apply(dex, get_req("stopApply")?, resolve_mid)?;
    patch_system_update_check_update(dex, get_req("checkUpdate")?)?;
    patch_system_update_check_emulate(dex, get_req("checkUpdate$check")?, check_str_idx)?;
    patch_system_update_status_emulate(dex, get_req("getCurrentUpdateStatus")?, status_str_idx)?;
    Ok(true)
}

fn disable_telemetry_module_autobind(
    dex: &mut [u8],
    code_off: usize,
    scm_init_mids: &HashSet<u16>,
    telem_pkg_sid: u16,
) -> Result<()> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    let has_pkg_ref = (0..insns_size.saturating_sub(1)).any(|unit_idx| {
        read_u16_unit(dex, insns_off, unit_idx).is_ok_and(|w| (w & 0xFF) == DALVIK_OP_CONST_STRING)
            && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(telem_pkg_sid)
    });
    if !has_pkg_ref {
        bail!("Missing {TELEMETRY_SERVICE_PKG} string in TelemetryClientModule.<init>");
    }

    let call_unit = (0..insns_size.saturating_sub(2))
        .find(|&unit_idx| {
            read_u16_unit(dex, insns_off, unit_idx)
                .is_ok_and(|op| (op & 0xFF) == DALVIK_OP_INVOKE_DIRECT_RANGE)
                && read_u16_unit(dex, insns_off, unit_idx + 1)
                    .is_ok_and(|mid| scm_init_mids.contains(&mid))
        })
        .context("Failed locating ServiceClientModule.<init> call in TelemetryClientModule.<init>")?;

    let first_reg = read_u16_unit(dex, insns_off, call_unit + 2)?;
    let reg_auto = first_reg + 6;
    let reg_queue = first_reg + 7;
    let mut found_auto = false;
    let mut found_queue = false;
    for unit_idx in (0..call_unit).rev() {
        let word = read_u16_unit(dex, insns_off, unit_idx)?;
        if (word & 0xFF) != DALVIK_OP_CONST_4 {
            continue;
        }
        let reg_num = (word >> 8) & 0x0F;
        let imm_val = (word >> 12) & 0x0F;
        if (reg_num == reg_auto && !found_auto) || (reg_num == reg_queue && !found_queue) {
            if imm_val != 1 {
                bail!("Expected const/4 v{reg_num}, #1 in TelemetryClientModule.<init>, got #{imm_val}");
            }
            write_u16_unit(dex, insns_off, unit_idx, DALVIK_OP_CONST_4 | (reg_num << 8))?;
            if reg_num == reg_auto {
                found_auto = true;
            } else {
                found_queue = true;
            }
            if found_auto && found_queue {
                return Ok(());
            }
        }
    }
    bail!("Failed clearing autoBind/enableQueueing in TelemetryClientModule.<init>");
}

#[allow(clippy::too_many_arguments)]
fn patch_telemetry_promise_method(
    dex: &mut [u8],
    code_off: usize,
    types: &[String],
    method_idx: u16,
    resolve_mid: u16,
    value_opcode: u16,
    value_idx: u16,
    method_label: &str,
) -> Result<()> {
    let (ret_type, param_types) = get_method_signature(dex, types, method_idx)?;
    if ret_type != "V" || param_types.as_slice() != ["Ljava/lang/String;", REACT_PROMISE_CLS] {
        bail!("Unexpected signature for {method_label}: {param_types:?} -> {ret_type}");
    }

    let hdr = read_code_header(dex, code_off)?;
    if hdr.tries != 0 || hdr.ins != 3 || hdr.regs < 4 {
        bail!("Unexpected frame layout in {method_label}");
    }
    let promise_reg = hdr.regs - 1;
    if promise_reg > 15 {
        bail!("Promise register v{promise_reg} exceeds 4-bit encoding in {method_label}");
    }

    let patch_unit = (0..hdr.insns_size.saturating_sub(5))
        .find(|&unit_idx| {
            read_u16_unit(dex, hdr.insns_off, unit_idx)
                .is_ok_and(|w| (w & 0xFF) == DALVIK_OP_NEW_INSTANCE)
        })
        .with_context(|| format!("Failed locating closure allocation in {method_label}"))?;
    if patch_unit + 6 > hdr.insns_size {
        bail!("Insufficient tail room in {method_label}");
    }

    let patch_words = [
        value_opcode & 0xFF,
        value_idx,
        DALVIK_OP_INVOKE_INTERFACE_2,
        resolve_mid,
        promise_reg & 0x0F,
        DALVIK_OP_RETURN_VOID,
    ];
    write_u16_units_and_nop(dex, hdr.insns_off, patch_unit, &patch_words, hdr.insns_size)
}

fn nop_main_app_telemetry_bind(dex: &mut [u8], tables: &DexTables) -> Result<usize> {
    let Some(app_methods) = tables.class_methods.get(QMASTER_MAIN_APP_CLS) else {
        return Ok(0);
    };
    let singleton_fids: HashSet<u16> = DexLookup::new(dex, tables)
        .find_fields(Some(TELEMETRY_CLIENT_CLS), None, Some(TELEMETRY_CLIENT_CLS))?
        .into_iter()
        .collect();
    if singleton_fids.is_empty() {
        return Ok(0);
    }

    let mut bind_ctx_mids = HashSet::new();
    for ((cls_desc, _), mid_list) in &tables.methods {
        if cls_desc != SERVICE_CLIENT_CLS {
            continue;
        }
        for &candidate_mid in mid_list {
            if tables.method_matches_sig(dex, candidate_mid, "V", &["Landroid/content/Context;"])? {
                bind_ctx_mids.insert(candidate_mid);
            }
        }
    }
    if bind_ctx_mids.is_empty() {
        return Ok(0);
    }

    let mut patched = 0usize;
    for entry in app_methods {
        if entry.code_off == 0 {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        for unit_idx in 0..insns_size.saturating_sub(4) {
            let sget_word = read_u16_unit(dex, insns_off, unit_idx)?;
            let field_id = read_u16_unit(dex, insns_off, unit_idx + 1)?;
            if (sget_word & 0xFF) != DALVIK_OP_SGET_OBJECT || !singleton_fids.contains(&field_id) {
                continue;
            }
            let singleton_reg = (sget_word >> 8) & 0xFF;
            if singleton_reg >= 16 {
                continue;
            }
            let scan_end = insns_size.saturating_sub(2).min(unit_idx + 10);
            for call_unit in (unit_idx + 2)..scan_end {
                let call_word = read_u16_unit(dex, insns_off, call_unit)?;
                let call_mid = read_u16_unit(dex, insns_off, call_unit + 1)?;
                let call_regs = read_u16_unit(dex, insns_off, call_unit + 2)?;
                if (call_word & 0xFF) == DALVIK_OP_INVOKE_VIRTUAL
                    && (call_word >> 12) == 2
                    && bind_ctx_mids.contains(&call_mid)
                    && (call_regs & 0x0F) == singleton_reg
                {
                    nop_dalvik_units(dex, insns_off, call_unit, call_unit + 3)?;
                    patched += 1;
                    break;
                }
            }
        }
    }
    Ok(patched)
}

fn disable_telemetry_client_class(dex: &mut [u8], tables: &DexTables) -> Result<()> {
    let Some(client_methods) = tables.class_methods.get(TELEMETRY_CLIENT_CLS) else {
        return Ok(());
    };
    let sc_init_mids = tables.method_id_set(SERVICE_CLIENT_CLS, "<init>");

    for entry in client_methods {
        if entry.code_off == 0 {
            continue;
        }
        if entry.name == "<init>" && !entry.is_virt && !sc_init_mids.is_empty() {
            let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
            for unit_idx in 0..insns_size.saturating_sub(2) {
                let op_word = read_u16_unit(dex, insns_off, unit_idx)?;
                let target_mid = read_u16_unit(dex, insns_off, unit_idx + 1)?;
                if (op_word & 0xFF) == DALVIK_OP_INVOKE_DIRECT_RANGE
                    && sc_init_mids.contains(&target_mid)
                {
                    let first_reg = read_u16_unit(dex, insns_off, unit_idx + 2)?;
                    let mask_expected = DALVIK_OP_CONST_16 | ((first_reg + 7) << 8);
                    for scan_idx in (0..unit_idx).rev() {
                        if read_u16_unit(dex, insns_off, scan_idx)? == mask_expected
                            && read_u16_unit(dex, insns_off, scan_idx + 1)? == 0x0030
                        {
                            write_u16_unit(dex, insns_off, scan_idx + 1, 0)?;
                            break;
                        }
                    }
                    break;
                }
            }
        } else if entry.is_virt
            && read_u16(dex, entry.code_off + 6)? == 0
            && tables.method_matches_sig(
                dex,
                entry.method_idx,
                "V",
                &["Ljava/lang/String;", "Landroid/os/Bundle;"],
            )?
        {
            stub_void_method_entry(dex, entry.code_off, "TelemetryClient method")?;
        }
    }

    nop_main_app_telemetry_bind(dex, tables)?;
    Ok(())
}

fn patch_qmaster_telemetry_in_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let tcm_methods = some_or_false!(tables.class_methods.get(TELEMETRY_MODULE_CLS));
    let resolve_mid = tables.unique_method_id(REACT_PROMISE_CLS, "resolve")?;
    let scm_init_mids = tables.method_id_set(SERVICE_CLIENT_MODULE_CLS, "<init>");
    if scm_init_mids.is_empty() {
        bail!("Missing {SERVICE_CLIENT_MODULE_CLS}.<init> method_id");
    }

    let empty_obj_sid = tables.req_string("{}")?;
    let telem_pkg_sid = tables.req_string(TELEMETRY_SERVICE_PKG)?;
    let false_fid = DexLookup::new(dex, tables).req_field_named("Ljava/lang/Boolean;", "FALSE")?;

    let mut patched_init = false;
    let mut patched_get_state = false;
    let mut patched_nav_map = false;
    for entry in tcm_methods {
        if entry.code_off == 0 {
            continue;
        }
        if entry.name == "<init>" && !entry.is_virt {
            disable_telemetry_module_autobind(dex, entry.code_off, &scm_init_mids, telem_pkg_sid)?;
            patched_init = true;
        } else if entry.name == "getTelemetryState" && entry.is_virt {
            patch_telemetry_promise_method(
                dex,
                entry.code_off,
                &tables.types,
                entry.method_idx,
                resolve_mid,
                DALVIK_OP_CONST_STRING,
                empty_obj_sid,
                "TelemetryClientModule.getTelemetryState",
            )?;
            patched_get_state = true;
        } else if entry.name == "checkIfNavigationMapIncludesKey" && entry.is_virt {
            patch_telemetry_promise_method(
                dex,
                entry.code_off,
                &tables.types,
                entry.method_idx,
                resolve_mid,
                DALVIK_OP_SGET_OBJECT,
                false_fid,
                "TelemetryClientModule.checkIfNavigationMapIncludesKey",
            )?;
            patched_nav_map = true;
        }
    }

    if !(patched_init && patched_get_state && patched_nav_map) {
        bail!(
            "Failed patching TelemetryClientModule methods (init={patched_init}, \
             getTelemetryState={patched_get_state}, navMap={patched_nav_map})"
        );
    }

    disable_telemetry_client_class(dex, tables)?;
    Ok(true)
}

pub fn patch_qmaster_apk_bytes(
    mut apk_buf: Vec<u8>,
    extra_stripped_components: &[&str],
) -> Result<Vec<u8>> {
    patch_deflated_zip_entry_fixed_span(&mut apk_buf, "AndroidManifest.xml", |axml| {
        strip_qmaster_boot_components_axml(axml, extra_stripped_components)
    })?;

    let mut patched_any_dex = false;
    let mut patched_update_block = false;
    let mut patched_native_perf = false;
    patch_stored_zip_entries(&mut apk_buf, is_classes_dex, |orig_dex| {
        patch_single_dex(orig_dex, |dex, tables| {
            let full = patch_qmaster_fullscreen_in_dex(dex, tables)?;
            let upd = patch_qmaster_block_updates_in_dex(dex, tables)?;
            let telem = patch_qmaster_telemetry_in_dex(dex, tables)?;
            let perf = overwrite_void_method_return_void(
                dex,
                tables,
                QMASTER_NATIVE_PERF_CLS,
                "onAppStartTimeChange",
                &[],
            )?;
            let disp = super::sony_apps::patch_display_id_prop_in_dex(dex);
            patched_any_dex |= full;
            patched_update_block |= upd;
            patched_native_perf |= perf;
            Ok(full || upd || telem || perf || disp)
        })
    })?;

    patch_stored_zip_entries(
        &mut apk_buf,
        |name| name == "resources.arsc",
        |orig_arsc| {
            let (psbutton_file, launcher_files) = find_qmaster_icon_paths_from_arsc(orig_arsc)?;
            if let Some(ref ps_icon) = psbutton_file
                && !launcher_files.is_empty()
            {
                Ok(Some(patch_qmaster_arsc(orig_arsc, ps_icon, &launcher_files)?))
            } else {
                Ok(None)
            }
        },
    )?;

    if !patched_any_dex {
        bail!("Failed locating MainActivity in Qmaster classes*.dex");
    }
    if !patched_update_block {
        bail!("Failed locating SystemUpdate in Qmaster classes*.dex");
    }
    if !patched_native_perf {
        bail!("Failed locating NativePerformanceModule in Qmaster classes*.dex");
    }
    Ok(apk_buf)
}
