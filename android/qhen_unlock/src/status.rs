//! Shared read-only GPT, super LP, init_boot, recovery, and AVB slot status inspector.

use std::fs::File;

use qhen_avb::{
    AvbHashDescInfo, KmtbDeviceInfo, describe_avb_pubkey, parse_avb_footer_header_info_any,
    parse_avb_header_info, parse_vbmeta_chain_descs, parse_vbmeta_hash_desc, sha256_mem,
};
use qhen_bootimg::{decode_init_boot_cpio, inspect_init_boot_buf, read_existing_hash_desc};
use qhen_gpt::{BootSlot, SlotAttr};
use qhen_lp::{lp_parse_slot_metadata_at, lp_partition_size_bytes, lp_read_geometry_at};
use qhen_patch::{RecoveryUsbMode, verify_recovery_unlocked_entries, verify_recovery_usb_entries};
use qhen_sys::{format_size, hex_encode, read_cstr36};

use crate::common::{
    MAX_INIT_BOOT_BYTES, MAX_RECOVERY_BYTES, MAX_VBMETA_BYTES, format_vbmeta_header_line,
    print_init_inspect_line, print_rpmb_device_info, print_super_system_status,
};
use crate::slot_set::{SlotSwitchControl, StorageSlotSet, VBMETA_GPT_PATCHED_NAME, read_part_cold};

/// Platform-specific display options for print_storage_status.
pub struct StatusDisplayConfig<'a> {
    pub embedded_summary: String,
    pub recovery_usb_mode: Option<RecoveryUsbMode>,
    pub hw_switch: Option<&'a dyn SlotSwitchControl>,
    pub rpmb_info: Option<Result<KmtbDeviceInfo, String>>,
    pub show_skip_vbmeta_rename: bool,
    pub vbmeta_rename_summary: Option<(&'a str, usize, &'a str)>,
    pub cross_disk_pairing_label: Option<&'a str>,
}

fn format_slot_attr(attr: SlotAttr) -> String {
    format!(
        "0x{:02x} (p: {}, a: {}, t: {}, s: {}, u: {})",
        attr.0,
        attr.priority(),
        u8::from(attr.is_active()),
        attr.retries(),
        u8::from(attr.is_successful()),
        u8::from(attr.is_unbootable()),
    )
}

fn print_init_boot_status(
    slots: &StorageSlotSet,
    files: &[File],
    slot: BootSlot,
) -> Option<AvbHashDescInfo> {
    let name = slot.partition_name("init_boot");
    let part = slots.find_part(&name)?;
    let buf = match read_part_cold(&files[part.disk_idx], part, MAX_INIT_BOOT_BYTES) {
        Ok(data) => data,
        Err(err) => {
            println!("[-] {name}: {err}");
            return None;
        }
    };
    let footer_desc = read_existing_hash_desc(&buf);
    match inspect_init_boot_buf(&buf, &name) {
        Ok(state) => print_init_inspect_line(&name, &state),
        Err(err) => println!("[!] {name}: unreadable/empty ({err})"),
    }
    footer_desc
}

fn print_vbmeta_status(
    slots: &StorageSlotSet,
    files: &[File],
    part_name: &str,
    init_footer_desc: Option<&AvbHashDescInfo>,
) -> bool {
    let Some(part) = slots.find_part(part_name) else {
        return false;
    };
    let buf = match read_part_cold(&files[part.disk_idx], part, MAX_VBMETA_BYTES) {
        Ok(data) => data,
        Err(err) => {
            println!("[-] {part_name}: {err}");
            return true;
        }
    };
    let info = match parse_avb_header_info(&buf) {
        Ok(parsed) => parsed,
        Err(err) => {
            println!("[!] {part_name}: unreadable/empty ({err})");
            return true;
        }
    };
    let init_note = if let Some(vb_desc) = parse_vbmeta_hash_desc(&buf, "init_boot").ok() {
        match init_footer_desc {
            Some(footer) if footer == &vb_desc => ", init_boot: OK",
            Some(_) => ", init_boot: MISMATCH",
            None => ", init_boot: NO_AVBf",
        }
    } else {
        ""
    };
    println!("{}", format_vbmeta_header_line(part_name, &info, init_note));
    if let Ok(chains) = parse_vbmeta_chain_descs(&buf) {
        for chain in chains {
            let pk_sha = hex_encode(&sha256_mem(&chain.public_key));
            println!(
                "    chain {}: {} (loc: {}, pk: {} B)",
                chain.partition_name,
                describe_avb_pubkey(&pk_sha),
                chain.rollback_index_location,
                chain.public_key.len(),
            );
        }
    }
    true
}

fn print_recovery_status(
    slots: &StorageSlotSet,
    files: &[File],
    slot: BootSlot,
    usb_mode: Option<RecoveryUsbMode>,
) {
    let name = slot.partition_name("recovery");
    let Some(part) = slots.find_part(&name) else {
        return;
    };
    let buf = match read_part_cold(&files[part.disk_idx], part, MAX_RECOVERY_BYTES) {
        Ok(data) => data,
        Err(err) => {
            println!("[-] {name}: {err}");
            return;
        }
    };
    let footer = match parse_avb_footer_header_info_any(&buf) {
        Ok(info) => info,
        Err(err) => {
            println!("[!] {name}: unreadable/empty ({err})");
            return;
        }
    };
    let patch_state = match decode_init_boot_cpio(&buf, &name) {
        Ok((_, _, entries)) => {
            let unlocked = verify_recovery_unlocked_entries(&entries).is_ok();
            let usb_ok =
                usb_mode.is_none_or(|mode| verify_recovery_usb_entries(&entries, mode).is_ok());
            match (unlocked, usb_ok) {
                (true, true) => "patched",
                (false, false) => "stock",
                _ => "partially-patched",
            }
        }
        Err(_) => "unreadable-ramdisk",
    };
    println!(
        "[+] {name}: {} (alg: {}, rollback: {}, state: {patch_state})",
        describe_avb_pubkey(&footer.header.pubkey_sha256_hex),
        footer.header.alg_type,
        footer.header.rollback_index,
    );
}

fn print_super_status(slots: &StorageSlotSet, files: &[File]) {
    let super_part = slots.super_part();
    let file = &files[super_part.disk_idx];
    let geom = match lp_read_geometry_at(file, super_part.offset) {
        Ok(parsed) => parsed,
        Err(err) => {
            println!("[!] Super LP:     unreadable geometry ({err})");
            return;
        }
    };
    println!(
        "[+] Super LP:     {} (max_meta: {}, slots: {}, block: {} B)",
        format_size(super_part.bytes),
        format_size(u64::from(geom.metadata_max_size)),
        geom.metadata_slot_count,
        geom.logical_block_size,
    );
    for slot in BootSlot::ALL {
        match lp_parse_slot_metadata_at(file, super_part.offset, &geom, slot) {
            Ok(meta) => {
                let suf = slot.suffix();
                let mut count = 0_usize;
                let mut total = 0_u64;
                for part in &meta.partitions {
                    let name = read_cstr36(&part.name);
                    if name.ends_with(suf) && part.num_extents > 0 {
                        count += 1;
                        total += lp_partition_size_bytes(&meta, part);
                    }
                }
                println!(
                    "    slot {slot}: {count} active partition(s), {}",
                    format_size(total)
                );
            }
            Err(err) => println!("    slot {slot}: unreadable ({err})"),
        }
    }
}

/// Prints complete read-only storage, GPT, super LP, RPMB, and per-slot AVB/bootimg status.
pub fn print_storage_status(
    slots: &StorageSlotSet,
    running_slot: Option<BootSlot>,
    cfg: StatusDisplayConfig<'_>,
) -> Result<(), String> {
    let files = slots.open_all_ro()?;
    let active = slots.active_slot()?;
    let (attr_a, attr_b) = slots
        .boot_gpt()
        .boot_attrs()
        .map_err(|err| format!("Failed reading boot attributes: {err}"))?;

    println!("[+] Active Slot:  {active}");
    if let Some(running) = running_slot {
        let note = if running == active {
            ""
        } else {
            " (pending switch)"
        };
        println!("[+] Running Slot: {running}{note}");
    }
    println!("[+] boot_a Attr:  {}", format_slot_attr(attr_a));
    println!("[+] boot_b Attr:  {}", format_slot_attr(attr_b));
    println!("[+] Slotted:      {} paired", slots.pairs.len());
    if !slots.unpaired.is_empty() {
        println!("[!] Unpaired:     {}", slots.unpaired.join(", "));
    }
    let inconsistent = slots.inconsistent_pairs(active);
    if !inconsistent.is_empty() {
        let list: Vec<String> = inconsistent
            .iter()
            .map(|(base, owner)| format!("{base}: {owner:?}"))
            .collect();
        println!("[!] GUID Drift:   {}", list.join(", "));
    }
    if let Some((vb_name, idx, vb_state)) = cfg.vbmeta_rename_summary {
        println!("[+] VBMeta Entry: {vb_name} (index {idx}, state: {vb_state})");
    }
    println!("[+] Embedded:     {}", cfg.embedded_summary);
    if let Some(rpmb_res) = cfg.rpmb_info {
        match rpmb_res {
            Ok(info) => print_rpmb_device_info(&info, cfg.show_skip_vbmeta_rename),
            Err(err) => println!("[!] RPMB State:   unavailable ({err})"),
        }
    }
    if let Some(ctrl) = cfg.hw_switch {
        ctrl.print_status(active);
    }
    match slots.read_misc_vab_status(&files) {
        Ok(Some(status)) => println!("[+] Misc VAB:     MergeStatus {status}"),
        Ok(None) => println!("[!] Misc VAB:     partition too small"),
        Err(err) => println!("[!] Misc VAB:     error ({err})"),
    }

    println!("[*] Storage Disks:");
    for disk in &slots.disks {
        let pri = if disk.gpt.pri_valid() {
            "ok"
        } else {
            "INVALID"
        };
        let bak = if disk.gpt.bak_valid() {
            "ok"
        } else {
            "INVALID"
        };
        let sync = if disk.gpt.repair_needed() {
            ", desynced"
        } else {
            ""
        };
        let unit_label = disk
            .unit_id
            .map_or_else(|| "?".to_owned(), |id| id.to_string());
        println!(
            "    {} (unit: {unit_label}, lba: {} B, ro: {}, entries: {}/{}, pri: {pri}, bak: {bak}{sync})",
            disk.path.display(),
            disk.gpt.lba_size(),
            u8::from(disk.read_only),
            disk.gpt.populated_count(),
            disk.gpt.num_entries(),
        );
    }

    if let Some(base) = cfg.cross_disk_pairing_label
        && let Some(pair) = slots.find_pair(base)
    {
        println!(
            "[+] Boot Pairing: {} ({}) <-> {} ({})",
            pair.slot_a.name,
            slots.disks[pair.slot_a.disk_idx].path.display(),
            pair.slot_b.name,
            slots.disks[pair.slot_b.disk_idx].path.display(),
        );
    }

    print_super_status(slots, &files);
    let super_part = slots.super_part();
    let super_file = &files[super_part.disk_idx];
    for slot in BootSlot::ALL {
        println!("[*] Slot {slot}:");
        let init_desc = print_init_boot_status(slots, &files, slot);
        let vb_slot_name = slot.partition_name("vbmeta");
        if !print_vbmeta_status(slots, &files, &vb_slot_name, init_desc.as_ref())
            && slot == BootSlot::SlotA
            && slots.vbmeta_renamed()
        {
            println!("[!] {vb_slot_name}: renamed to {VBMETA_GPT_PATCHED_NAME} (NO_AVB)");
            print_vbmeta_status(slots, &files, VBMETA_GPT_PATCHED_NAME, None);
        }
        print_vbmeta_status(slots, &files, &slot.partition_name("vbmeta_system"), None);
        print_recovery_status(slots, &files, slot, cfg.recovery_usb_mode);
        print_super_system_status(super_file, super_part.offset, slot);
    }
    Ok(())
}
