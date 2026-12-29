use std::collections::HashSet;
use std::io::Cursor;

use crate::common::make_zip_bytes;

use qhen_ota_build::gsi::dex_patches::dex::{
    OP_AND_INT_2ADDR, OP_CONST_4, OP_CONST_16, OP_CONST_31I, OP_IF_EQ, OP_IF_EQZ, OP_IF_NE,
    OP_NEW_INSTANCE, OP_NOP, OP_RETURN, OP_RETURN_VOID, OP_SGET_OBJECT, dalvik_fmt_reg_op,
    dalvik_fmt11n, read_code_header, read_code_unit, read_u32,
};
use qhen_ota_build::gsi::dex_patches::refresh_art_profile_dex_checksums;
use qhen_ota_build::gsi::dex_patches::services::{
    DEX_CODE_DEBUG_INFO_OFF_OFFSET, OP_INVOKE_DIRECT_4, USB_DENYLIST_FLAG_ALL,
    USB_DENYLIST_FLAG_OUTPUT, USB_DS4_V1_PID, USB_DS4_V2_PID, USB_DUALSENSE_PID, USB_PSLINK_PID,
    USB_SONY_VID, patch_usb_alsa_is_device_denylisted_code, validate_usb_alsa_clinit_insns,
};
use zip::ZipArchive;

// ART v015 profile and DEX header layout constants for synthetic test fixtures.
const PROFILE_MAGIC_V015: &[u8; 8] = b"pro\x00015\x00";
const PROFILE_HEADER_LEN: usize = PROFILE_MAGIC_V015.len() + size_of::<u32>();
const SECTION_ENTRY_LEN: usize = 4 * size_of::<u32>();
const SECTION_TYPE_DEX_FILES: u32 = 0;
const TYPE_IDS_HEADER_OFFSET: usize = 64;
const METHOD_IDS_HEADER_OFFSET: usize = 88;

fn zip_entry_crc(archive_bytes: &[u8], entry_name: &str) -> u32 {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes)).unwrap();
    archive.by_name(entry_name).unwrap().crc32()
}

fn fake_dex(type_count: u32, method_count: u32, body_byte: u8) -> Vec<u8> {
    let mut dex = vec![0u8; 256];
    dex[..8].copy_from_slice(b"dex\n039\x00");
    // Place type_ids at offset 128 and method_ids at offset 160 so table checks exercise data.
    dex[TYPE_IDS_HEADER_OFFSET..TYPE_IDS_HEADER_OFFSET + 4]
        .copy_from_slice(&type_count.to_le_bytes());
    dex[TYPE_IDS_HEADER_OFFSET + 4..TYPE_IDS_HEADER_OFFSET + 8]
        .copy_from_slice(&128u32.to_le_bytes());
    dex[METHOD_IDS_HEADER_OFFSET..METHOD_IDS_HEADER_OFFSET + 4]
        .copy_from_slice(&method_count.to_le_bytes());
    dex[METHOD_IDS_HEADER_OFFSET + 4..METHOD_IDS_HEADER_OFFSET + 8]
        .copy_from_slice(&160u32.to_le_bytes());
    dex[240] = body_byte;
    dex
}

fn build_profile(records: &[(&str, u32, u32, u32)]) -> Vec<u8> {
    let mut section = Vec::new();
    section.extend_from_slice(&(records.len() as u16).to_le_bytes());
    for &(key, crc, type_count, method_count) in records {
        section.extend_from_slice(&crc.to_le_bytes());
        section.extend_from_slice(&type_count.to_le_bytes());
        section.extend_from_slice(&method_count.to_le_bytes());
        section.extend_from_slice(&(key.len() as u16).to_le_bytes());
        section.extend_from_slice(key.as_bytes());
    }
    let mut profile = Vec::new();
    profile.extend_from_slice(PROFILE_MAGIC_V015);
    profile.extend_from_slice(&1u32.to_le_bytes());
    profile.extend_from_slice(&SECTION_TYPE_DEX_FILES.to_le_bytes());
    let section_offset = (PROFILE_HEADER_LEN + SECTION_ENTRY_LEN) as u32;
    profile.extend_from_slice(&section_offset.to_le_bytes());
    profile.extend_from_slice(&(section.len() as u32).to_le_bytes());
    profile.extend_from_slice(&0u32.to_le_bytes());
    profile.extend_from_slice(&section);
    profile.extend_from_slice(b"tail");
    profile
}

#[test]
fn refreshes_checksums_and_is_idempotent() {
    let orig_primary = fake_dex(2, 3, 0x11);
    let orig_secondary = fake_dex(1, 2, 0x22);
    let patched_primary = fake_dex(2, 3, 0x33);
    let patched_secondary = fake_dex(1, 2, 0x44);
    let orig_jar = make_zip_bytes(&[
        ("classes.dex", &orig_primary),
        ("classes2.dex", &orig_secondary),
    ]);
    let patched_jar = make_zip_bytes(&[
        ("classes.dex", &patched_primary),
        ("classes2.dex", &patched_secondary),
    ]);
    let orig_primary_crc = zip_entry_crc(&orig_jar, "classes.dex");
    let orig_secondary_crc = zip_entry_crc(&orig_jar, "classes2.dex");
    let patched_primary_crc = zip_entry_crc(&patched_jar, "classes.dex");
    let patched_secondary_crc = zip_entry_crc(&patched_jar, "classes2.dex");
    let profile = build_profile(&[
        ("services.jar!classes2.dex", orig_secondary_crc, 1, 2),
        ("services.jar", orig_primary_crc, 2, 3),
    ]);

    let (updated, rewritten) =
        refresh_art_profile_dex_checksums("services.jar", &orig_jar, &patched_jar, &profile)
            .unwrap();
    assert_eq!(rewritten, 2);
    let expected = build_profile(&[
        ("services.jar!classes2.dex", patched_secondary_crc, 1, 2),
        ("services.jar", patched_primary_crc, 2, 3),
    ]);
    assert_eq!(updated, expected);

    let (second, second_rewritten) =
        refresh_art_profile_dex_checksums("services.jar", &orig_jar, &patched_jar, &updated)
            .unwrap();
    assert_eq!(second_rewritten, 0);
    assert_eq!(second, expected);
}

#[test]
fn rejects_modified_dex_id_table() {
    let orig_primary = fake_dex(2, 3, 0x11);
    let mut patched_primary = fake_dex(2, 3, 0x33);
    patched_primary[128] = 0xff;
    let orig_jar = make_zip_bytes(&[("classes.dex", &orig_primary)]);
    let patched_jar = make_zip_bytes(&[("classes.dex", &patched_primary)]);
    let orig_crc = zip_entry_crc(&orig_jar, "classes.dex");
    let profile = build_profile(&[("services.jar", orig_crc, 2, 3)]);

    let err = refresh_art_profile_dex_checksums("services.jar", &orig_jar, &patched_jar, &profile)
        .unwrap_err();
    assert!(err.to_string().contains("type_ids"));
}

fn make_clinit_bytes(vid: u16, third_pid: u16, shared_flags: u16) -> (Vec<u8>, usize, u16) {
    let ctor_mid: u16 = 0xD813;
    let deny_type: u16 = 0x21F4;
    // Mirrors Android 15 GSI UsbAlsaManager.<clinit> denylist initialization.
    let units: Vec<u16> = vec![
        OP_NEW_INSTANCE, // new-instance v0, DenyListEntry
        deny_type,
        0x0113, // const/16 v1, vid
        vid,
        0x0213, // const/16 v2, 0x05C4 (DualShock 4 v1)
        USB_DS4_V1_PID,
        dalvik_fmt11n(OP_CONST_4, 3, shared_flags), // const/4 v3, shared_flags
        OP_INVOKE_DIRECT_4,                         // invoke-direct {v0, v1, v2, v3}
        ctor_mid,
        0x3210,
        0x0222, // new-instance v2, DenyListEntry
        deny_type,
        0x0413, // const/16 v4, 0x09CC (DualShock 4 v2)
        USB_DS4_V2_PID,
        OP_INVOKE_DIRECT_4, // invoke-direct {v2, v1, v4, v3}
        ctor_mid,
        0x3412,
        0x0422, // new-instance v4, DenyListEntry
        deny_type,
        0x0513, // const/16 v5, third_pid
        third_pid,
        OP_INVOKE_DIRECT_4, // invoke-direct {v4, v1, v5, v3}
        ctor_mid,
        0x3514,
        OP_RETURN_VOID, // return-void
    ];
    let bytes = units.iter().flat_map(|word| word.to_le_bytes()).collect();
    (bytes, units.len(), ctor_mid)
}

fn make_code_item(
    regs: u16,
    ins: u16,
    outs: u16,
    tries_size: u16,
    debug_info_off: u32,
    insns: &[u16],
) -> Vec<u8> {
    // Place the code_item at offset 4 because read_method_insns rejects code_offset == 0.
    let mut buf = vec![0_u8; 4];
    buf.extend_from_slice(&regs.to_le_bytes());
    buf.extend_from_slice(&ins.to_le_bytes());
    buf.extend_from_slice(&outs.to_le_bytes());
    buf.extend_from_slice(&tries_size.to_le_bytes());
    buf.extend_from_slice(&debug_info_off.to_le_bytes());
    buf.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for &word in insns {
        buf.extend_from_slice(&word.to_le_bytes());
    }
    buf
}

/// Minimal interpreter covering the Dalvik subset emitted by
/// build_usb_alsa_is_device_denylisted so branch offsets and register indices are executed.
fn eval_is_device_denylisted(
    units: &[u16],
    regs_count: u16,
    vid: i32,
    pid: i32,
    flags: i32,
) -> i32 {
    let mut regs = vec![0_i32; usize::from(regs_count)];
    let base = usize::from(regs_count - 3);
    regs[base] = vid;
    regs[base + 1] = pid;
    regs[base + 2] = flags;
    let mut pc = 0_usize;
    for _ in 0..64 {
        let word = units[pc];
        let opcode = word & 0xFF;
        match opcode {
            OP_NOP => pc += 1,
            OP_CONST_4 => {
                let dest = usize::from((word >> 8) & 0xF);
                let nibble = ((word >> 12) as i8) << 4 >> 4;
                regs[dest] = i32::from(nibble);
                pc += 1;
            }
            OP_CONST_16 => {
                let dest = usize::from((word >> 8) & 0xFF);
                regs[dest] = i32::from(units[pc + 1] as i16);
                pc += 2;
            }
            OP_IF_EQ | OP_IF_NE => {
                let lhs = regs[usize::from((word >> 8) & 0xF)];
                let rhs = regs[usize::from((word >> 12) & 0xF)];
                let taken = if opcode == OP_IF_EQ {
                    lhs == rhs
                } else {
                    lhs != rhs
                };
                if taken {
                    let rel = isize::from(units[pc + 1] as i16);
                    pc = pc.checked_add_signed(rel).expect("branch target in bounds");
                } else {
                    pc += 2;
                }
            }
            OP_IF_EQZ => {
                let val = regs[usize::from((word >> 8) & 0xFF)];
                if val == 0 {
                    let rel = isize::from(units[pc + 1] as i16);
                    pc = pc.checked_add_signed(rel).expect("branch target in bounds");
                } else {
                    pc += 2;
                }
            }
            OP_AND_INT_2ADDR => {
                let dest = usize::from((word >> 8) & 0xF);
                let src = usize::from((word >> 12) & 0xF);
                regs[dest] &= regs[src];
                pc += 1;
            }
            OP_RETURN => {
                let src = usize::from((word >> 8) & 0xFF);
                return regs[src];
            }
            _ => panic!("unexpected opcode 0x{opcode:02x} at pc 0x{pc:x}"),
        }
    }
    panic!("emitted isDeviceDenylisted did not terminate");
}

#[test]
fn usb_alsa_clinit_validates_stock_and_rejects_unknown() {
    let (stock, len, ctor_mid) =
        make_clinit_bytes(USB_SONY_VID, USB_DUALSENSE_PID, USB_DENYLIST_FLAG_OUTPUT);
    let ctors = HashSet::from([ctor_mid]);
    validate_usb_alsa_clinit_insns(&stock, 0, len, &ctors).unwrap();

    // Unexpected PID (including 0x0FA3), non-Sony VID, unexpected flags, or duplicates must fail
    // so new AOSP denylist entries are never silently dropped.
    for (vid, pid, flags) in [
        (USB_SONY_VID, 0xFFFF, USB_DENYLIST_FLAG_OUTPUT),
        (USB_SONY_VID, 0x0DF2, USB_DENYLIST_FLAG_OUTPUT),
        (0x1234, USB_DUALSENSE_PID, USB_DENYLIST_FLAG_OUTPUT),
        (USB_SONY_VID, USB_DUALSENSE_PID, USB_DENYLIST_FLAG_ALL),
        (USB_SONY_VID, USB_PSLINK_PID, USB_DENYLIST_FLAG_OUTPUT),
        (USB_SONY_VID, USB_PSLINK_PID, USB_DENYLIST_FLAG_ALL),
        (USB_SONY_VID, USB_DS4_V1_PID, USB_DENYLIST_FLAG_OUTPUT),
    ] {
        let (bad, bad_len, _) = make_clinit_bytes(vid, pid, flags);
        assert!(
            validate_usb_alsa_clinit_insns(&bad, 0, bad_len, &ctors).is_err(),
            "expected rejection for {vid:04x}:{pid:04x} flags: {flags}"
        );
    }

    // A const (31i) overwriting a reused PID register must not fall back to the prior const/16.
    let (mut clobbered, _, _) =
        make_clinit_bytes(USB_SONY_VID, USB_DUALSENSE_PID, USB_DENYLIST_FLAG_OUTPUT);
    clobbered.truncate(clobbered.len() - 2); // drop return-void
    let extra: [u16; 7] = [
        dalvik_fmt_reg_op(OP_CONST_31I, 5), // const v5, 0x0000_8001
        0x8001,
        0x0000,
        OP_INVOKE_DIRECT_4, // invoke-direct {v4, v1, v5, v3}
        ctor_mid,
        0x3514,
        OP_RETURN_VOID,
    ];
    for word in extra {
        clobbered.extend_from_slice(&word.to_le_bytes());
    }
    let clobbered_units = clobbered.len() / 2;
    assert!(validate_usb_alsa_clinit_insns(&clobbered, 0, clobbered_units, &ctors).is_err());
}

#[test]
fn usb_alsa_is_device_denylisted_patches_and_evaluates_all_cases() {
    let denylist_fid: u16 = 0x4BFD;
    let code_off = 4_usize;
    for (regs_count, slot_len) in [(6_u16, 32_usize), (7, 34), (16, 34)] {
        let mut stock_insns = vec![OP_NOP; slot_len];
        // sget-object v0, UsbAlsaManager.sDeviceDenylist
        stock_insns[0] = dalvik_fmt_reg_op(OP_SGET_OBJECT, 0);
        stock_insns[1] = denylist_fid;
        stock_insns[slot_len - 1] = dalvik_fmt_reg_op(OP_RETURN, 0);

        let mut dex = make_code_item(regs_count, 3, 1, 0, 0x1234_5678, &stock_insns);
        patch_usb_alsa_is_device_denylisted_code(&mut dex, code_off, denylist_fid).unwrap();
        assert_eq!(
            read_u32(&dex, code_off + DEX_CODE_DEBUG_INFO_OFF_OFFSET).unwrap(),
            0
        );
        let after_first = dex.clone();
        patch_usb_alsa_is_device_denylisted_code(&mut dex, code_off, denylist_fid).unwrap();
        assert_eq!(dex, after_first);

        let hdr = read_code_header(&dex, code_off).unwrap();
        let units: Vec<u16> = (0..hdr.insns_size)
            .map(|idx| read_code_unit(&dex, hdr.insns_offset, idx).unwrap())
            .collect();
        // Body is exactly 32 code units, with trailing NOP padding up to slot_len.
        assert_eq!(units[31], dalvik_fmt_reg_op(OP_RETURN, 0));
        for &pad in &units[32..] {
            assert_eq!(pad, OP_NOP);
        }

        let cases = [
            (0x054C, 0x0FA3, 3), // PS Link internal: OUTPUT | INPUT
            (0x054C, 0x0ECC, 3), // PS Link dongle: OUTPUT | INPUT
            (0x054C, 0x05C4, 1), // DualShock 4 v1: OUTPUT only
            (0x054C, 0x09CC, 1), // DualShock 4 v2: OUTPUT only
            (0x054C, 0x0CE6, 1), // DualSense: OUTPUT only
            (0x054C, 0x0E45, 0), // Other Sony PID: not denylisted
            (0x054C, 0x0DF2, 0), // DualSense Edge: not denylisted
            (0x1234, 0x0FA3, 0), // Non-Sony VID matching PS Link PID
            (0x05AC, 0x110A, 0), // External USB-C headset
        ];
        for (vid, pid, expected_mask) in cases {
            for flags in [0, 1, 2, 3, 4] {
                let expected = i32::from((expected_mask & flags) != 0);
                let actual = eval_is_device_denylisted(&units, regs_count, vid, pid, flags);
                assert_eq!(
                    actual, expected,
                    "regs: {regs_count}, {vid:04x}:{pid:04x}, flags: {flags}"
                );
            }
        }
    }

    // Reject invalid code headers and unexpected stock prologues.
    let make_stock = |regs, ins, tries, len, first_word, fid| {
        let mut insns = vec![OP_NOP; len];
        insns[0] = first_word;
        insns[1] = fid;
        make_code_item(regs, ins, 1, tries, 0, &insns)
    };
    let sget_v0 = dalvik_fmt_reg_op(OP_SGET_OBJECT, 0);
    for mut bad in [
        make_stock(5, 3, 0, 34, sget_v0, denylist_fid), // regs < 6
        make_stock(17, 3, 0, 34, sget_v0, denylist_fid), // regs > 16
        make_stock(7, 4, 0, 34, sget_v0, denylist_fid), // ins != 3
        make_stock(7, 3, 1, 34, sget_v0, denylist_fid), // tries_size != 0
        make_stock(7, 3, 0, 31, sget_v0, denylist_fid), // insns_size < 32
        make_stock(7, 3, 0, 34, sget_v0, 0x9999),       // wrong field
        make_stock(7, 3, 0, 34, OP_NOP, denylist_fid),  // wrong opcode
    ] {
        assert!(
            patch_usb_alsa_is_device_denylisted_code(&mut bad, code_off, denylist_fid).is_err()
        );
    }
}
