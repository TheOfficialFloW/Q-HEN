//! In-place DEX, manifest, and ARSC patchers for Sony Qmaster (`Qmaster.apk`).

use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};

use super::dex::{
    DALVIK_OP_CONST_16_V1, DALVIK_OP_INVOKE_DIRECT, DALVIK_OP_INVOKE_DIRECT_1,
    DALVIK_OP_INVOKE_DIRECT_RANGE, DALVIK_OP_INVOKE_STATIC, DALVIK_OP_INVOKE_STATIC_2,
    DALVIK_OP_INVOKE_VIRTUAL_2, DexLookup, DexMethodEntry, DexTables, get_method_signature,
    nop_dalvik_units, nop_invoke3_in_range, overwrite_void_method_return_void, patch_single_dex,
    read_code_header, read_s16_unit, read_u16, read_u16_unit, read_u32, read_uleb128,
    stub_void_method_entry, write_goto16, write_u16, write_u16_unit, write_u16_units,
    write_u16_units_and_nop,
};
use super::sony_apps::patch_app_state_manager_dex;
use super::zip_axml_arsc::{
    find_qmaster_icon_paths_from_arsc, for_each_res_chunk, patch_deflated_zip_entry_fixed_span,
    patch_stored_zip_entries, strip_qmaster_boot_components_axml,
};
use super::{
    ARSC_CHUNK_TABLE_PACKAGE, ARSC_CHUNK_TABLE_TYPE, DALVIK_OP_CONST_4, DALVIK_OP_CONST_16,
    DALVIK_OP_CONST_STRING, DALVIK_OP_IF_EQZ, DALVIK_OP_IF_NE, DALVIK_OP_IF_NEZ,
    DALVIK_OP_IGET_BOOLEAN, DALVIK_OP_IGET_OBJECT, DALVIK_OP_INVOKE_INTERFACE_2,
    DALVIK_OP_INVOKE_STATIC_3, DALVIK_OP_INVOKE_VIRTUAL, DALVIK_OP_INVOKE_VIRTUAL_1,
    DALVIK_OP_IPUT_OBJECT, DALVIK_OP_MOVE_RESULT_OBJECT, DALVIK_OP_NEW_INSTANCE,
    DALVIK_OP_RETURN_OBJECT, DALVIK_OP_RETURN_VOID, DALVIK_OP_SGET_OBJECT, QMASTER_NATIVE_PERF_CLS,
    find_bytes, get_method_insns, is_classes_dex, replace_bytes_all, some_or_false,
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
const SYSTEM_DISPLAY_CLS: &str = "Lcom/playstation/system/display/SystemDisplay;";
const REACT_PROMISE_CLS: &str = "Lcom/facebook/react/bridge/Promise;";
const REACT_DELEGATE_CLS: &str = "Lcom/facebook/react/w;";
const REACT_NATIVE_HOST_CLS: &str = "Lcom/facebook/react/K;";
const REACT_INSTANCE_MANAGER_CLS: &str = "Lcom/facebook/react/G;";
const REACT_CONTEXT_CLS: &str = "Lcom/facebook/react/bridge/ReactContext;";
const UI_THREAD_UTIL_CLS: &str = "Lcom/facebook/react/bridge/UiThreadUtil;";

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
    let resolve_mid =
        sym.unique_method(REACT_PROMISE_CLS, "resolve", "V", &["Ljava/lang/Object;"])?;
    let int_value_of_mid = sym.unique_method(
        "Ljava/lang/Integer;",
        "valueOf",
        "Ljava/lang/Integer;",
        &["I"],
    )?;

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

    let by_name: HashMap<&str, &DexMethodEntry> = main_methods
        .iter()
        .map(|entry| (entry.name.as_str(), entry))
        .collect();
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

    let sys_map: HashMap<&str, usize> = sys_methods
        .iter()
        .map(|entry| (entry.name.as_str(), entry.code_off))
        .collect();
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
        .context(
            "Failed locating ServiceClientModule.<init> call in TelemetryClientModule.<init>",
        )?;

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
                bail!(
                    "Expected const/4 v{reg_num}, #1 in TelemetryClientModule.<init>, got #{imm_val}"
                );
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

fn uleb128_encoded_len(mut val: u32) -> usize {
    let mut len = 1usize;
    val >>= 7;
    while val != 0 {
        len += 1;
        val >>= 7;
    }
    len
}

fn write_uleb128_fixed(dex: &mut [u8], pos: usize, mut val: u32, len: usize) -> Result<()> {
    for idx in 0..len {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if idx + 1 < len {
            byte |= 0x80;
        }
        let slot = dex
            .get_mut(pos + idx)
            .with_context(|| format!("Out-of-bounds ULEB128 write at 0x{:x}", pos + idx))?;
        *slot = byte;
    }
    Ok(())
}

fn make_instance_field_public(
    dex: &mut [u8],
    tables: &DexTables,
    class_desc: &str,
    target_fid: u16,
) -> Result<()> {
    let cls_ty = u32::from(tables.req_type(class_desc)?);
    let cls_sz = read_u32(dex, 0x60)? as usize;
    let cls_off = read_u32(dex, 0x64)? as usize;

    for idx in 0..cls_sz {
        let base = cls_off + idx * 32;
        if read_u32(dex, base)? != cls_ty {
            continue;
        }
        let c_data_off = read_u32(dex, base + 24)? as usize;
        if c_data_off == 0 {
            bail!("Class {class_desc} has no class_data_item");
        }
        let (sf_sz, pos1) = read_uleb128(dex, c_data_off)?;
        let (if_sz, pos2) = read_uleb128(dex, pos1)?;
        let (_, pos3) = read_uleb128(dex, pos2)?;
        let (_, mut cursor) = read_uleb128(dex, pos3)?;
        for _ in 0..sf_sz {
            let (_, next1) = read_uleb128(dex, cursor)?;
            let (_, next2) = read_uleb128(dex, next1)?;
            cursor = next2;
        }
        let mut cur_fid = 0u32;
        for _ in 0..if_sz {
            let (delta, flags_off) = read_uleb128(dex, cursor)?;
            let (flags, next) = read_uleb128(dex, flags_off)?;
            cursor = next;
            cur_fid = cur_fid
                .checked_add(delta)
                .context("DEX encoded_field index overflow")?;
            if cur_fid == u32::from(target_fid) {
                let old_len = uleb128_encoded_len(flags);
                let new_flags = (flags & !0x0006) | 0x0001;
                let new_len = uleb128_encoded_len(new_flags);
                if old_len != new_len {
                    bail!(
                        "Field {class_desc}#{target_fid} access_flags ULEB128 width changed \
                         (0x{flags:x} -> 0x{new_flags:x})"
                    );
                }
                return write_uleb128_fixed(dex, flags_off, new_flags, old_len);
            }
        }
    }
    bail!("Missing instance field #{target_fid} on {class_desc}")
}

/// Tears down the ReactContext and clears ReactNativeHost's cached ReactInstanceManager when
/// MainActivity is destroyed or replaced. Because SystemUIService keeps Qmaster's process alive via
/// SharedPreferencesService, leaving the old Hermes VM running after ReactActivity unmounts root
/// tag 11 causes ReanimatedUIManager.createView to throw AssertionError on the next launch.
#[doc(hidden)]
pub fn patch_qmaster_react_teardown_in_dex(dex: &mut [u8], tables: &DexTables) -> Result<bool> {
    let delegate_methods = some_or_false!(tables.class_methods.get(REACT_DELEGATE_CLS));
    let mgr_methods = tables
        .class_methods
        .get(REACT_INSTANCE_MANAGER_CLS)
        .context("ReactDelegate and ReactInstanceManager split across DEX files")?;
    let host_methods = tables
        .class_methods
        .get(REACT_NATIVE_HOST_CLS)
        .context("ReactDelegate and ReactNativeHost split across DEX files")?;

    let sym = DexLookup::new(dex, tables);
    let unique_field_of_type = |owner: &str, field_ty: &str| -> Result<u16> {
        let fids = sym.find_fields(Some(owner), None, Some(field_ty))?;
        match fids.as_slice() {
            [fid] => Ok(*fid),
            _ => bail!("Expected unique {owner} field of type {field_ty}, got {fids:?}"),
        }
    };

    let host_fid = unique_field_of_type(REACT_DELEGATE_CLS, REACT_NATIVE_HOST_CLS)?;
    let delegate_act_fid = unique_field_of_type(REACT_DELEGATE_CLS, "Landroid/app/Activity;")?;
    let launch_opts_fid = unique_field_of_type(REACT_DELEGATE_CLS, "Landroid/os/Bundle;")?;
    let mgr_fid = unique_field_of_type(REACT_NATIVE_HOST_CLS, REACT_INSTANCE_MANAGER_CLS)?;
    let cur_ctx_fid = unique_field_of_type(REACT_INSTANCE_MANAGER_CLS, REACT_CONTEXT_CLS)?;
    let cur_act_fid = unique_field_of_type(REACT_INSTANCE_MANAGER_CLS, "Landroid/app/Activity;")?;
    let assert_ui_mid = sym.unique_method(UI_THREAD_UTIL_CLS, "assertOnUiThread", "V", &[])?;

    let get_mgr_mids: Vec<u16> = host_methods
        .iter()
        .filter(|entry| {
            entry.is_virt
                && (entry.flags & 0x0001) != 0
                && tables
                    .method_matches_sig(dex, entry.method_idx, REACT_INSTANCE_MANAGER_CLS, &[])
                    .unwrap_or(false)
        })
        .map(|entry| entry.method_idx)
        .collect();
    let [get_mgr_mid] = get_mgr_mids.as_slice() else {
        bail!(
            "Expected unique public ReactNativeHost.getReactInstanceManager(), got {get_mgr_mids:?}"
        );
    };
    let get_mgr_mid = *get_mgr_mid;

    // Locate ReactInstanceManager.tearDownReactContext(ReactContext) via its log marker.
    let teardown_marker_sid = tables.req_string("ReactInstanceManager.tearDownReactContext()")?;
    let mut teardown_ctx_mid = None;
    for entry in mgr_methods {
        if entry.is_virt || entry.code_off == 0 {
            continue;
        }
        if !tables.method_matches_sig(dex, entry.method_idx, "V", &[REACT_CONTEXT_CLS])? {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        let has_marker = (0..insns_size.saturating_sub(1)).any(|unit_idx| {
            read_u16_unit(dex, insns_off, unit_idx)
                .is_ok_and(|op| (op & 0xFF) == DALVIK_OP_CONST_STRING)
                && read_u16_unit(dex, insns_off, unit_idx + 1).ok() == Some(teardown_marker_sid)
        });
        if has_marker {
            teardown_ctx_mid = Some(entry.method_idx);
            break;
        }
    }
    let teardown_ctx_mid =
        teardown_ctx_mid.context("Missing ReactInstanceManager.tearDownReactContext")?;

    // Locate ReactInstanceManager.onHostDestroy(Activity) and its no-arg onHostDestroy() helper.
    let mut on_host_destroy_act_mid = None;
    let mut on_host_destroy_noarg = None;
    for entry in mgr_methods {
        if !entry.is_virt || entry.code_off == 0 {
            continue;
        }
        if !tables.method_matches_sig(dex, entry.method_idx, "V", &["Landroid/app/Activity;"])? {
            continue;
        }
        let (insns_size, insns_off) = get_method_insns(dex, entry.code_off)?;
        for unit_idx in 0..insns_size.saturating_sub(2) {
            let op_word = read_u16_unit(dex, insns_off, unit_idx)?;
            if (op_word & 0xFF) != DALVIK_OP_INVOKE_VIRTUAL {
                continue;
            }
            let target_mid = read_u16_unit(dex, insns_off, unit_idx + 1)?;
            if !tables.method_matches_sig(dex, target_mid, "V", &[])? {
                continue;
            }
            if let Some(noarg_entry) = mgr_methods
                .iter()
                .find(|cand| cand.is_virt && cand.method_idx == target_mid && cand.code_off != 0)
            {
                on_host_destroy_act_mid = Some(entry.method_idx);
                on_host_destroy_noarg = Some((noarg_entry.method_idx, noarg_entry.code_off));
                break;
            }
        }
        if on_host_destroy_noarg.is_some() {
            break;
        }
    }
    let on_host_destroy_act_mid =
        on_host_destroy_act_mid.context("Missing ReactInstanceManager.onHostDestroy(Activity)")?;
    let (on_host_destroy_noarg_mid, noarg_code_off) =
        on_host_destroy_noarg.context("Missing ReactInstanceManager.onHostDestroy()")?;

    // Locate ReactDelegate.onHostDestroy() and its unloadApp() call at unit 0.
    let mut delegate_destroy = None;
    for entry in delegate_methods {
        if !entry.is_virt || entry.code_off == 0 {
            continue;
        }
        if !tables.method_matches_sig(dex, entry.method_idx, "V", &[])? {
            continue;
        }
        let hdr = read_code_header(dex, entry.code_off)?;
        if hdr.tries != 0
            || hdr.ins != 1
            || (hdr.regs != 2 && hdr.regs != 4)
            || hdr.outs < 2
            || hdr.insns_size < 24
        {
            continue;
        }
        let first_op = read_u16_unit(dex, hdr.insns_off, 0)?;
        if (first_op & 0xFF) != DALVIK_OP_INVOKE_VIRTUAL {
            continue;
        }
        let unload_mid = read_u16_unit(dex, hdr.insns_off, 1)?;
        if !tables.method_matches_sig(dex, unload_mid, "V", &[])?
            || !delegate_methods
                .iter()
                .any(|cand| cand.method_idx == unload_mid)
        {
            continue;
        }
        let calls_destroy = (3..hdr.insns_size.saturating_sub(2)).any(|unit_idx| {
            read_u16_unit(dex, hdr.insns_off, unit_idx)
                .is_ok_and(|op| (op & 0xFF) == DALVIK_OP_INVOKE_VIRTUAL)
                && read_u16_unit(dex, hdr.insns_off, unit_idx + 1).is_ok_and(|mid| {
                    mid == on_host_destroy_act_mid || mid == on_host_destroy_noarg_mid
                })
        });
        if calls_destroy {
            delegate_destroy = Some((entry.code_off, hdr, unload_mid));
            break;
        }
    }
    let (delegate_code_off, delegate_hdr, unload_app_mid) =
        delegate_destroy.context("Missing ReactDelegate.onHostDestroy()")?;

    // Locate ReactDelegate.loadApp(String) and its legacy ReactRootView startup tail.
    let mut delegate_load_app = None;
    for entry in delegate_methods {
        if !entry.is_virt || entry.code_off == 0 {
            continue;
        }
        if !tables.method_matches_sig(dex, entry.method_idx, "V", &["Ljava/lang/String;"])? {
            continue;
        }
        let hdr = read_code_header(dex, entry.code_off)?;
        if hdr.tries != 0 || hdr.ins != 2 || hdr.regs != 5 || hdr.outs < 4 || hdr.insns_size < 32 {
            continue;
        }
        for unit_idx in 1..=hdr.insns_size - 32 {
            let goto_op = read_u16_unit(dex, hdr.insns_off, unit_idx - 1)?;
            let iget_op = read_u16_unit(dex, hdr.insns_off, unit_idx)?;
            let if_op = read_u16_unit(dex, hdr.insns_off, unit_idx + 2)?;
            let create_op = read_u16_unit(dex, hdr.insns_off, unit_idx + 4)?;
            let create_mid = read_u16_unit(dex, hdr.insns_off, unit_idx + 5)?;
            let create_regs = read_u16_unit(dex, hdr.insns_off, unit_idx + 6)?;
            if (goto_op != 0x1828 && goto_op != 0x2028)
                || iget_op != (DALVIK_OP_IGET_OBJECT | (3 << 12))
                || if_op != DALVIK_OP_IF_NEZ
                || create_op != DALVIK_OP_INVOKE_VIRTUAL_1
                || create_regs != 0x0003
                || !delegate_methods
                    .iter()
                    .any(|cand| cand.method_idx == create_mid)
            {
                continue;
            }
            let start_unit = if read_u16_unit(dex, hdr.insns_off, unit_idx + 20)?
                == (DALVIK_OP_INVOKE_VIRTUAL | (4 << 12))
            {
                unit_idx + 20
            } else if read_u16_unit(dex, hdr.insns_off, unit_idx + 28)?
                == (DALVIK_OP_INVOKE_VIRTUAL | (4 << 12))
            {
                unit_idx + 28
            } else {
                continue;
            };
            let start_app_mid = read_u16_unit(dex, hdr.insns_off, start_unit + 1)?;
            let start_app_regs = read_u16_unit(dex, hdr.insns_off, start_unit + 2)?;
            if tables.method_matches_sig(
                dex,
                start_app_mid,
                "V",
                &[
                    REACT_INSTANCE_MANAGER_CLS,
                    "Ljava/lang/String;",
                    "Landroid/os/Bundle;",
                ],
            )? {
                delegate_load_app = Some((hdr, unit_idx, start_app_mid, start_app_regs));
                break;
            }
        }
        if delegate_load_app.is_some() {
            break;
        }
    }
    let (load_hdr, load_branch_unit, start_app_mid, start_app_regs) =
        delegate_load_app.context("Missing ReactDelegate.loadApp(String)")?;

    // Extract moveToBeforeCreateLifecycleState() from ReactInstanceManager.onHostDestroy().
    let noarg_hdr = read_code_header(dex, noarg_code_off)?;
    if noarg_hdr.tries != 0
        || noarg_hdr.ins != 1
        || noarg_hdr.regs < 3
        || noarg_hdr.outs < 2
        || noarg_hdr.insns_size < 19
    {
        bail!("Unexpected ReactInstanceManager.onHostDestroy() layout");
    }
    let move_before_create_mid = (0..noarg_hdr.insns_size.saturating_sub(2))
        .find_map(|unit_idx| {
            let op_word = read_u16_unit(dex, noarg_hdr.insns_off, unit_idx).ok()?;
            let target_mid = read_u16_unit(dex, noarg_hdr.insns_off, unit_idx + 1).ok()?;
            let reg_word = read_u16_unit(dex, noarg_hdr.insns_off, unit_idx + 2).ok()?;
            if (op_word & 0xFF) == DALVIK_OP_INVOKE_DIRECT
                && reg_word == 0x0002
                && tables
                    .method_matches_sig(dex, target_mid, "V", &[])
                    .unwrap_or(false)
            {
                Some(target_mid)
            } else {
                None
            }
        })
        .context("Missing moveToBeforeCreateLifecycleState() in ReactInstanceManager")?;

    // Expose ReactNativeHost.mReactInstanceManager and ReactInstanceManager.mCurrentActivity
    // publicly so ReactDelegate can inspect and clear them without IllegalAccessError.
    make_instance_field_public(dex, tables, REACT_NATIVE_HOST_CLS, mgr_fid)?;
    make_instance_field_public(dex, tables, REACT_INSTANCE_MANAGER_CLS, cur_act_fid)?;

    // Patch ReactInstanceManager.onHostDestroy() (v2 = this) to tear down mCurrentReactContext:
    //   UiThreadUtil.assertOnUiThread();
    //   moveToBeforeCreateLifecycleState();
    //   mCurrentActivity = null;
    //   if (mCurrentReactContext != null) {
    //       tearDownReactContext(mCurrentReactContext);
    //       mCurrentReactContext = null;
    //   }
    let noarg_words = [
        DALVIK_OP_INVOKE_STATIC,
        assert_ui_mid,
        0x0000,
        DALVIK_OP_INVOKE_DIRECT_1,
        move_before_create_mid,
        0x0002,
        DALVIK_OP_CONST_4,
        DALVIK_OP_IPUT_OBJECT | (2 << 12),
        cur_act_fid,
        DALVIK_OP_IGET_OBJECT | (1 << 8) | (2 << 12),
        cur_ctx_fid,
        DALVIK_OP_IF_EQZ | (1 << 8),
        5u16,
        DALVIK_OP_INVOKE_DIRECT | (2 << 12),
        teardown_ctx_mid,
        0x0012,
        DALVIK_OP_IPUT_OBJECT | (2 << 12),
        cur_ctx_fid,
        DALVIK_OP_RETURN_VOID,
    ];
    write_u16_units_and_nop(
        dex,
        noarg_hdr.insns_off,
        0,
        &noarg_words,
        noarg_hdr.insns_size,
    )?;

    // Patch ReactDelegate.loadApp(String) so overlapping Activity recreation (where the new
    // Activity runs onCreate() before the old Activity runs onDestroy()) tears down any still-active
    // ReactInstanceManager before creating the new instance.
    write_u16_unit(dex, load_hdr.insns_off, load_branch_unit - 1, 0x2028)?;
    write_u16_unit(dex, load_hdr.insns_off, load_branch_unit + 3, 29u16)?;
    let load_tail_words = [
        DALVIK_OP_IGET_OBJECT | (1 << 8) | (3 << 12),
        host_fid,
        DALVIK_OP_IGET_OBJECT | (2 << 8) | (1 << 12),
        mgr_fid,
        DALVIK_OP_IF_EQZ | (2 << 8),
        8u16,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        on_host_destroy_noarg_mid,
        0x0002,
        DALVIK_OP_CONST_4 | (2 << 8),
        DALVIK_OP_IPUT_OBJECT | (2 << 8) | (1 << 12),
        mgr_fid,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        get_mgr_mid,
        0x0001,
        DALVIK_OP_MOVE_RESULT_OBJECT | (1 << 8),
        DALVIK_OP_IGET_OBJECT | (3 << 8) | (3 << 12),
        launch_opts_fid,
        DALVIK_OP_INVOKE_VIRTUAL | (4 << 12),
        start_app_mid,
        start_app_regs,
        DALVIK_OP_RETURN_VOID,
    ];
    write_u16_units(
        dex,
        load_hdr.insns_off,
        load_branch_unit + 10,
        &load_tail_words,
    )?;

    // Patch ReactDelegate.onHostDestroy() (v3 = this, registers = 4) to tear down and clear
    // mReactInstanceManager only if it still belongs to this Activity:
    //   unloadApp();
    //   ReactNativeHost host = mReactNativeHost;
    //   if (host != null) {
    //       ReactInstanceManager mgr = host.mReactInstanceManager;
    //       if (mgr != null && mgr.mCurrentActivity == mActivity) {
    //           mgr.onHostDestroy();
    //           host.mReactInstanceManager = null;
    //       }
    //   }
    write_u16(dex, delegate_code_off, 4)?;
    let delegate_words = [
        DALVIK_OP_INVOKE_VIRTUAL_1,
        unload_app_mid,
        0x0003,
        DALVIK_OP_IGET_OBJECT | (3 << 12),
        host_fid,
        DALVIK_OP_IF_EQZ,
        18u16,
        DALVIK_OP_IGET_OBJECT | (1 << 8),
        mgr_fid,
        DALVIK_OP_IF_EQZ | (1 << 8),
        14u16,
        DALVIK_OP_IGET_OBJECT | (2 << 8) | (1 << 12),
        cur_act_fid,
        DALVIK_OP_IGET_OBJECT | (3 << 8) | (3 << 12),
        delegate_act_fid,
        DALVIK_OP_IF_NE | (2 << 8) | (3 << 12),
        8u16,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        on_host_destroy_noarg_mid,
        0x0001,
        DALVIK_OP_CONST_4 | (1 << 8),
        DALVIK_OP_IPUT_OBJECT | (1 << 8),
        mgr_fid,
        DALVIK_OP_RETURN_VOID,
    ];
    write_u16_units_and_nop(
        dex,
        delegate_hdr.insns_off,
        0,
        &delegate_words,
        delegate_hdr.insns_size,
    )?;

    Ok(true)
}

/// Guards SystemDisplay.removeListeners(int) against unregistering an already-unregistered
/// BroadcastReceiver when ReactContext teardown calls SystemDisplay.invalidate() with
/// listenerCount == 0.
#[doc(hidden)]
pub fn patch_system_display_remove_listeners_in_dex(
    dex: &mut [u8],
    tables: &DexTables,
) -> Result<bool> {
    let display_methods = some_or_false!(tables.class_methods.get(SYSTEM_DISPLAY_CLS));
    let entry = display_methods
        .iter()
        .find(|cand| cand.is_virt && cand.name == "removeListeners" && cand.code_off != 0)
        .context("Missing SystemDisplay.removeListeners(int)")?;
    let hdr = read_code_header(dex, entry.code_off)?;
    if hdr.tries != 0 || hdr.ins != 2 || hdr.regs != 3 || hdr.outs < 2 || hdr.insns_size != 24 {
        bail!("Unexpected SystemDisplay.removeListeners layout");
    }

    let sget_op = read_u16_unit(dex, hdr.insns_off, 0)?;
    if (sget_op & 0xFF) != 0x60 {
        bail!("Unexpected prologue in SystemDisplay.removeListeners");
    }
    let listener_count_fid = read_u16_unit(dex, hdr.insns_off, 1)?;
    if read_u16_unit(dex, hdr.insns_off, 2)? == DALVIK_OP_IF_EQZ
        && read_u16_unit(dex, hdr.insns_off, 3)? == 21
    {
        return Ok(true);
    }

    let sub_int = read_u16_unit(dex, hdr.insns_off, 2)?;
    let sput_op = read_u16_unit(dex, hdr.insns_off, 10)?;
    let math_max_mid = read_u16_unit(dex, hdr.insns_off, 7)?;
    let get_ctx_mid = read_u16_unit(dex, hdr.insns_off, 15)?;
    let receiver_fid = read_u16_unit(dex, hdr.insns_off, 19)?;
    let unreg_mid = read_u16_unit(dex, hdr.insns_off, 21)?;

    let patched_words = [
        sget_op,
        listener_count_fid,
        DALVIK_OP_IF_EQZ,
        21u16,
        sub_int,
        DALVIK_OP_CONST_4 | (2 << 8),
        DALVIK_OP_INVOKE_STATIC_2,
        math_max_mid,
        0x0020,
        u16::from(super::DALVIK_OP_MOVE_RESULT) | (2 << 8),
        sput_op,
        listener_count_fid,
        DALVIK_OP_IF_NEZ | (2 << 8),
        11u16,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        get_ctx_mid,
        0x0001,
        DALVIK_OP_MOVE_RESULT_OBJECT | (2 << 8),
        DALVIK_OP_IGET_OBJECT | (1 << 8) | (1 << 12),
        receiver_fid,
        DALVIK_OP_INVOKE_VIRTUAL_2,
        unreg_mid,
        0x0012,
        DALVIK_OP_RETURN_VOID,
    ];
    write_u16_units(dex, hdr.insns_off, 0, &patched_words)?;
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
    let mut patched_react_teardown = false;
    let mut patched_display_unreg = false;
    patch_stored_zip_entries(&mut apk_buf, is_classes_dex, |orig_dex| {
        patch_single_dex(orig_dex, |dex, tables| {
            let full = patch_qmaster_fullscreen_in_dex(dex, tables)?;
            let upd = patch_qmaster_block_updates_in_dex(dex, tables)?;
            let telem = patch_qmaster_telemetry_in_dex(dex, tables)?;
            let react_td = patch_qmaster_react_teardown_in_dex(dex, tables)?;
            let disp_unreg = patch_system_display_remove_listeners_in_dex(dex, tables)?;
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
            patched_react_teardown |= react_td;
            patched_display_unreg |= disp_unreg;
            Ok(full || upd || telem || react_td || disp_unreg || perf || disp)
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
                Ok(Some(patch_qmaster_arsc(
                    orig_arsc,
                    ps_icon,
                    &launcher_files,
                )?))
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
    if !patched_react_teardown {
        bail!("Failed locating ReactDelegate/ReactInstanceManager in Qmaster classes*.dex");
    }
    if !patched_display_unreg {
        bail!("Failed locating SystemDisplay in Qmaster classes*.dex");
    }
    Ok(apk_buf)
}
