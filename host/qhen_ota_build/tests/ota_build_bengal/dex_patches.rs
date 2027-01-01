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
use qhen_ota_build::gsi::qmaster_patches::{
    DALVIK_OP_CONST_4, DALVIK_OP_IF_EQZ, DALVIK_OP_IGET_OBJECT, DALVIK_OP_INVOKE_VIRTUAL,
    DALVIK_OP_INVOKE_VIRTUAL_1, DALVIK_OP_IPUT_OBJECT, DALVIK_OP_RETURN_VOID, parse_dex_tables,
    patch_qmaster_react_teardown_in_dex, patch_system_display_remove_listeners_in_dex,
    read_u16_unit,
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

struct MiniDexBuilder {
    strings: Vec<String>,
    types: Vec<u32>,
    protos: Vec<(u32, u32, Vec<u32>)>,
    fields: Vec<(u16, u16, u32)>,
    methods: Vec<(u16, u16, u32)>,
    classes: Vec<MiniDexClass>,
}

struct MiniDexClass {
    class_type: u16,
    super_type: u16,
    instance_fields: Vec<(u16, u32)>,
    direct_methods: Vec<(u16, u32, Vec<u8>)>,
    virtual_methods: Vec<(u16, u32, Vec<u8>)>,
}

impl MiniDexBuilder {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            types: Vec::new(),
            protos: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            classes: Vec::new(),
        }
    }

    fn add_string(&mut self, text: &str) -> u32 {
        if let Some(pos) = self.strings.iter().position(|item| item == text) {
            return pos as u32;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(text.to_owned());
        idx
    }

    fn add_type(&mut self, desc: &str) -> u16 {
        let str_idx = self.add_string(desc);
        if let Some(pos) = self.types.iter().position(|&sid| sid == str_idx) {
            return pos as u16;
        }
        let idx = self.types.len() as u16;
        self.types.push(str_idx);
        idx
    }

    fn add_proto(&mut self, ret: &str, params: &[&str]) -> u16 {
        let shorty = self.add_string("V");
        let ret_type = u32::from(self.add_type(ret));
        let param_types: Vec<u32> = params
            .iter()
            .map(|param| u32::from(self.add_type(param)))
            .collect();
        if let Some(pos) = self
            .protos
            .iter()
            .position(|p| p.1 == ret_type && p.2 == param_types)
        {
            return pos as u16;
        }
        let idx = self.protos.len() as u16;
        self.protos.push((shorty, ret_type, param_types));
        idx
    }

    fn add_field(&mut self, owner: &str, name: &str, ty: &str) -> u16 {
        let cls = self.add_type(owner);
        let field_ty = self.add_type(ty);
        let name_sid = self.add_string(name);
        let idx = self.fields.len() as u16;
        self.fields.push((cls, field_ty, name_sid));
        idx
    }

    fn add_method(&mut self, owner: &str, name: &str, ret: &str, params: &[&str]) -> u16 {
        let cls = self.add_type(owner);
        let proto = self.add_proto(ret, params);
        let name_sid = self.add_string(name);
        let idx = self.methods.len() as u16;
        self.methods.push((cls, proto, name_sid));
        idx
    }

    fn write_uleb128(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn build(self) -> Vec<u8> {
        let str_ids_off = 0x70usize;
        let type_ids_off = str_ids_off + self.strings.len() * 4;
        let proto_ids_off = type_ids_off + self.types.len() * 4;
        let field_ids_off = proto_ids_off + self.protos.len() * 12;
        let method_ids_off = field_ids_off + self.fields.len() * 8;
        let class_defs_off = method_ids_off + self.methods.len() * 8;
        let data_start = class_defs_off + self.classes.len() * 32;

        let mut dex = vec![0u8; data_start];
        dex[..8].copy_from_slice(b"dex\n039\x00");
        dex[0x20..0x24].copy_from_slice(&0x70u32.to_le_bytes());
        dex[0x24..0x28].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        dex[0x38..0x3C].copy_from_slice(&(self.strings.len() as u32).to_le_bytes());
        dex[0x3C..0x40].copy_from_slice(&(str_ids_off as u32).to_le_bytes());
        dex[0x40..0x44].copy_from_slice(&(self.types.len() as u32).to_le_bytes());
        dex[0x44..0x48].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        dex[0x48..0x4C].copy_from_slice(&(self.protos.len() as u32).to_le_bytes());
        dex[0x4C..0x50].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
        dex[0x50..0x54].copy_from_slice(&(self.fields.len() as u32).to_le_bytes());
        dex[0x54..0x58].copy_from_slice(&(field_ids_off as u32).to_le_bytes());
        dex[0x58..0x5C].copy_from_slice(&(self.methods.len() as u32).to_le_bytes());
        dex[0x5C..0x60].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
        dex[0x60..0x64].copy_from_slice(&(self.classes.len() as u32).to_le_bytes());
        dex[0x64..0x68].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
        dex[0x6C..0x70].copy_from_slice(&(data_start as u32).to_le_bytes());

        for (idx, text) in self.strings.iter().enumerate() {
            let off = dex.len() as u32;
            let entry = str_ids_off + idx * 4;
            dex[entry..entry + 4].copy_from_slice(&off.to_le_bytes());
            Self::write_uleb128(&mut dex, text.chars().count() as u32);
            dex.extend_from_slice(text.as_bytes());
            dex.push(0);
        }

        for (idx, &sid) in self.types.iter().enumerate() {
            let entry = type_ids_off + idx * 4;
            dex[entry..entry + 4].copy_from_slice(&sid.to_le_bytes());
        }

        for (idx, (shorty, ret_ty, params)) in self.protos.iter().enumerate() {
            let params_off = if params.is_empty() {
                0u32
            } else {
                while (dex.len() & 3) != 0 {
                    dex.push(0);
                }
                let off = dex.len() as u32;
                dex.extend_from_slice(&(params.len() as u32).to_le_bytes());
                for &param_ty in params {
                    dex.extend_from_slice(&(param_ty as u16).to_le_bytes());
                }
                off
            };
            let entry = proto_ids_off + idx * 12;
            dex[entry..entry + 4].copy_from_slice(&shorty.to_le_bytes());
            dex[entry + 4..entry + 8].copy_from_slice(&ret_ty.to_le_bytes());
            dex[entry + 8..entry + 12].copy_from_slice(&params_off.to_le_bytes());
        }

        for (idx, &(cls, ty, name)) in self.fields.iter().enumerate() {
            let entry = field_ids_off + idx * 8;
            dex[entry..entry + 2].copy_from_slice(&cls.to_le_bytes());
            dex[entry + 2..entry + 4].copy_from_slice(&ty.to_le_bytes());
            dex[entry + 4..entry + 8].copy_from_slice(&name.to_le_bytes());
        }

        for (idx, &(cls, proto, name)) in self.methods.iter().enumerate() {
            let entry = method_ids_off + idx * 8;
            dex[entry..entry + 2].copy_from_slice(&cls.to_le_bytes());
            dex[entry + 2..entry + 4].copy_from_slice(&proto.to_le_bytes());
            dex[entry + 4..entry + 8].copy_from_slice(&name.to_le_bytes());
        }

        for (idx, cls) in self.classes.iter().enumerate() {
            let mut direct_offs = Vec::with_capacity(cls.direct_methods.len());
            for (_, _, code_bytes) in &cls.direct_methods {
                while (dex.len() & 3) != 0 {
                    dex.push(0);
                }
                let off = dex.len() as u32;
                // Strip the 4-byte leading pad produced by make_code_item().
                dex.extend_from_slice(&code_bytes[4..]);
                direct_offs.push(off);
            }
            let mut virt_offs = Vec::with_capacity(cls.virtual_methods.len());
            for (_, _, code_bytes) in &cls.virtual_methods {
                while (dex.len() & 3) != 0 {
                    dex.push(0);
                }
                let off = dex.len() as u32;
                dex.extend_from_slice(&code_bytes[4..]);
                virt_offs.push(off);
            }

            let class_data_off = dex.len() as u32;
            Self::write_uleb128(&mut dex, 0);
            Self::write_uleb128(&mut dex, cls.instance_fields.len() as u32);
            Self::write_uleb128(&mut dex, cls.direct_methods.len() as u32);
            Self::write_uleb128(&mut dex, cls.virtual_methods.len() as u32);

            let mut sorted_fields = cls.instance_fields.clone();
            sorted_fields.sort_by_key(|&(fid, _)| fid);
            let mut prev_fid = 0u32;
            for &(fid, flags) in &sorted_fields {
                let diff = u32::from(fid) - prev_fid;
                prev_fid = u32::from(fid);
                Self::write_uleb128(&mut dex, diff);
                Self::write_uleb128(&mut dex, flags);
            }

            let mut prev_mid = 0u32;
            for ((mid, flags, _), code_off) in cls.direct_methods.iter().zip(direct_offs) {
                let diff = u32::from(*mid) - prev_mid;
                prev_mid = u32::from(*mid);
                Self::write_uleb128(&mut dex, diff);
                Self::write_uleb128(&mut dex, *flags);
                Self::write_uleb128(&mut dex, code_off);
            }
            prev_mid = 0;
            for ((mid, flags, _), code_off) in cls.virtual_methods.iter().zip(virt_offs) {
                let diff = u32::from(*mid) - prev_mid;
                prev_mid = u32::from(*mid);
                Self::write_uleb128(&mut dex, diff);
                Self::write_uleb128(&mut dex, *flags);
                Self::write_uleb128(&mut dex, code_off);
            }

            let def_entry = class_defs_off + idx * 32;
            dex[def_entry..def_entry + 4].copy_from_slice(&u32::from(cls.class_type).to_le_bytes());
            dex[def_entry + 8..def_entry + 12]
                .copy_from_slice(&u32::from(cls.super_type).to_le_bytes());
            dex[def_entry + 24..def_entry + 28].copy_from_slice(&class_data_off.to_le_bytes());
        }

        let file_size = dex.len() as u32;
        dex[0x20..0x24].copy_from_slice(&file_size.to_le_bytes());
        let data_size = (dex.len() - data_start) as u32;
        dex[0x68..0x6C].copy_from_slice(&data_size.to_le_bytes());
        dex
    }
}

#[test]
fn qmaster_react_teardown_patches_delegate_and_instance_manager_idempotently() {
    let mut builder = MiniDexBuilder::new();
    let obj_ty = builder.add_type("Ljava/lang/Object;");
    let delegate_ty = builder.add_type("Lcom/facebook/react/w;");
    let host_ty = builder.add_type("Lcom/facebook/react/K;");
    let mgr_ty = builder.add_type("Lcom/facebook/react/G;");

    let host_fid = builder.add_field("Lcom/facebook/react/w;", "f", "Lcom/facebook/react/K;");
    let delegate_act_fid =
        builder.add_field("Lcom/facebook/react/w;", "a", "Landroid/app/Activity;");
    let launch_opts_fid = builder.add_field("Lcom/facebook/react/w;", "d", "Landroid/os/Bundle;");
    let mgr_fid = builder.add_field("Lcom/facebook/react/K;", "b", "Lcom/facebook/react/G;");
    let cur_ctx_fid = builder.add_field(
        "Lcom/facebook/react/G;",
        "p",
        "Lcom/facebook/react/bridge/ReactContext;",
    );
    let cur_act_fid = builder.add_field("Lcom/facebook/react/G;", "s", "Landroid/app/Activity;");

    let assert_ui_mid = builder.add_method(
        "Lcom/facebook/react/bridge/UiThreadUtil;",
        "assertOnUiThread",
        "V",
        &[],
    );
    let get_mgr_mid =
        builder.add_method("Lcom/facebook/react/K;", "o", "Lcom/facebook/react/G;", &[]);
    let move_before_create_mid = builder.add_method("Lcom/facebook/react/G;", "U", "V", &[]);
    let teardown_ctx_mid = builder.add_method(
        "Lcom/facebook/react/G;",
        "t0",
        "V",
        &["Lcom/facebook/react/bridge/ReactContext;"],
    );
    let mgr_destroy_noarg_mid = builder.add_method("Lcom/facebook/react/G;", "a0", "V", &[]);
    let mgr_destroy_act_mid = builder.add_method(
        "Lcom/facebook/react/G;",
        "b0",
        "V",
        &["Landroid/app/Activity;"],
    );
    let create_root_mid =
        builder.add_method("Lcom/facebook/react/w;", "a", "Lcom/facebook/react/S;", &[]);
    let unload_app_mid = builder.add_method("Lcom/facebook/react/w;", "s", "V", &[]);
    let delegate_destroy_mid = builder.add_method("Lcom/facebook/react/w;", "k", "V", &[]);
    let delegate_load_mid =
        builder.add_method("Lcom/facebook/react/w;", "g", "V", &["Ljava/lang/String;"]);
    let start_app_mid = builder.add_method(
        "Lcom/facebook/react/S;",
        "u",
        "V",
        &[
            "Lcom/facebook/react/G;",
            "Ljava/lang/String;",
            "Landroid/os/Bundle;",
        ],
    );
    let marker_sid = builder.add_string("ReactInstanceManager.tearDownReactContext()") as u16;

    let teardown_code = make_code_item(5, 2, 3, 0, 0, &[0x001A, marker_sid, DALVIK_OP_RETURN_VOID]);
    let mut noarg_insns = vec![OP_NOP; 24];
    noarg_insns[0x0D] = 0x1070; // invoke-direct {v2}, G.U()
    noarg_insns[0x0E] = move_before_create_mid;
    noarg_insns[0x0F] = 0x0002;
    noarg_insns[23] = DALVIK_OP_RETURN_VOID;
    let noarg_code = make_code_item(3, 1, 2, 0, 0, &noarg_insns);

    let act_destroy_code = make_code_item(
        3,
        2,
        1,
        0,
        0,
        &[
            DALVIK_OP_INVOKE_VIRTUAL_1,
            mgr_destroy_noarg_mid,
            0x0001,
            DALVIK_OP_RETURN_VOID,
        ],
    );

    let mut delegate_insns = vec![OP_NOP; 41];
    delegate_insns[0] = DALVIK_OP_INVOKE_VIRTUAL_1;
    delegate_insns[1] = unload_app_mid;
    delegate_insns[2] = 0x0001;
    delegate_insns[0x25] = DALVIK_OP_INVOKE_VIRTUAL;
    delegate_insns[0x26] = mgr_destroy_act_mid;
    delegate_insns[0x27] = 0x0010;
    delegate_insns[40] = DALVIK_OP_RETURN_VOID;
    let delegate_code = make_code_item(2, 1, 2, 0, 0, &delegate_insns);

    let mut load_insns = vec![OP_NOP; 60];
    load_insns[0x1B] = 0x1828; // goto +24 (-> 0x33)
    load_insns[0x1C] = DALVIK_OP_IGET_OBJECT | (3 << 12);
    load_insns[0x1D] = host_fid;
    load_insns[0x1E] = 0x0039; // if-nez v0
    load_insns[0x1F] = 22;
    load_insns[0x20] = DALVIK_OP_INVOKE_VIRTUAL_1;
    load_insns[0x21] = create_root_mid;
    load_insns[0x22] = 0x0003;
    load_insns[0x26] = 0x1070;
    load_insns[0x29] = 0x010C;
    load_insns[0x2A] = DALVIK_OP_INVOKE_VIRTUAL_1;
    load_insns[0x2B] = get_mgr_mid;
    load_insns[0x2C] = 0x0001;
    load_insns[0x2D] = 0x010C;
    load_insns[0x2E] = DALVIK_OP_IGET_OBJECT | (3 << 8) | (3 << 12);
    load_insns[0x2F] = launch_opts_fid;
    load_insns[0x30] = DALVIK_OP_INVOKE_VIRTUAL | (4 << 12);
    load_insns[0x31] = start_app_mid;
    load_insns[0x32] = 0x3410;
    load_insns[0x33] = DALVIK_OP_RETURN_VOID;
    let load_code = make_code_item(5, 2, 4, 0, 0, &load_insns);

    let get_mgr_code = make_code_item(2, 1, 1, 0, 0, &[0x0012, 0x0011]);
    builder.classes.push(MiniDexClass {
        class_type: host_ty,
        super_type: obj_ty,
        instance_fields: vec![(mgr_fid, 0x0002)],
        direct_methods: Vec::new(),
        virtual_methods: vec![(get_mgr_mid, 0x0001, get_mgr_code)],
    });
    builder.classes.push(MiniDexClass {
        class_type: mgr_ty,
        super_type: obj_ty,
        instance_fields: vec![(cur_ctx_fid, 0x0002), (cur_act_fid, 0x0002)],
        direct_methods: vec![(teardown_ctx_mid, 0x0002, teardown_code)],
        virtual_methods: vec![
            (mgr_destroy_noarg_mid, 0x0001, noarg_code),
            (mgr_destroy_act_mid, 0x0001, act_destroy_code),
        ],
    });
    let unload_code = make_code_item(1, 1, 0, 0, 0, &[DALVIK_OP_RETURN_VOID]);
    let create_root_code = make_code_item(1, 1, 0, 0, 0, &[0x0012, 0x0011]);
    builder.classes.push(MiniDexClass {
        class_type: delegate_ty,
        super_type: obj_ty,
        instance_fields: vec![
            (delegate_act_fid, 0x0012),
            (launch_opts_fid, 0x0002),
            (host_fid, 0x0002),
        ],
        direct_methods: Vec::new(),
        virtual_methods: vec![
            (create_root_mid, 0x0004, create_root_code),
            (unload_app_mid, 0x0001, unload_code),
            (delegate_destroy_mid, 0x0001, delegate_code),
            (delegate_load_mid, 0x0001, load_code),
        ],
    });

    let mut dex = builder.build();
    let tables = parse_dex_tables(&dex).unwrap();
    assert!(patch_qmaster_react_teardown_in_dex(&mut dex, &tables).unwrap());

    let after_first = dex.clone();
    let tables_after = parse_dex_tables(&dex).unwrap();
    assert!(patch_qmaster_react_teardown_in_dex(&mut dex, &tables_after).unwrap());
    assert_eq!(dex, after_first);

    // Verify ReactInstanceManager.onHostDestroy() bytecode.
    let noarg_off = tables_after.class_methods["Lcom/facebook/react/G;"]
        .iter()
        .find(|entry| entry.method_idx == mgr_destroy_noarg_mid)
        .unwrap()
        .code_off;
    let noarg_hdr = read_code_header(&dex, noarg_off).unwrap();
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 1).unwrap(),
        assert_ui_mid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 4).unwrap(),
        move_before_create_mid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 8).unwrap(),
        cur_act_fid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 10).unwrap(),
        cur_ctx_fid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 11).unwrap(),
        DALVIK_OP_IF_EQZ | (1 << 8)
    );
    assert_eq!(read_u16_unit(&dex, noarg_hdr.insns_offset, 12).unwrap(), 5);
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 14).unwrap(),
        teardown_ctx_mid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 17).unwrap(),
        cur_ctx_fid
    );
    assert_eq!(
        read_u16_unit(&dex, noarg_hdr.insns_offset, 18).unwrap(),
        DALVIK_OP_RETURN_VOID
    );

    // Verify ReactDelegate.onHostDestroy() bytecode and Activity ownership guard.
    let del_off = tables_after.class_methods["Lcom/facebook/react/w;"]
        .iter()
        .find(|entry| entry.method_idx == delegate_destroy_mid)
        .unwrap()
        .code_off;
    let del_hdr = read_code_header(&dex, del_off).unwrap();
    assert_eq!(u16::from_le_bytes([dex[del_off], dex[del_off + 1]]), 4);
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 1).unwrap(),
        unload_app_mid
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 3).unwrap(),
        DALVIK_OP_IGET_OBJECT | (3 << 12)
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 4).unwrap(),
        host_fid
    );
    assert_eq!(read_u16_unit(&dex, del_hdr.insns_offset, 6).unwrap(), 18);
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 8).unwrap(),
        mgr_fid
    );
    assert_eq!(read_u16_unit(&dex, del_hdr.insns_offset, 10).unwrap(), 14);
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 12).unwrap(),
        cur_act_fid
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 14).unwrap(),
        delegate_act_fid
    );
    assert_eq!(read_u16_unit(&dex, del_hdr.insns_offset, 16).unwrap(), 8);
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 18).unwrap(),
        mgr_destroy_noarg_mid
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 20).unwrap(),
        DALVIK_OP_CONST_4 | (1 << 8)
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 21).unwrap(),
        DALVIK_OP_IPUT_OBJECT | (1 << 8)
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 22).unwrap(),
        mgr_fid
    );
    assert_eq!(
        read_u16_unit(&dex, del_hdr.insns_offset, 23).unwrap(),
        DALVIK_OP_RETURN_VOID
    );

    // Verify ReactDelegate.loadApp(String) tears down stale ReactInstanceManager before reuse.
    let load_off = tables_after.class_methods["Lcom/facebook/react/w;"]
        .iter()
        .find(|entry| entry.method_idx == delegate_load_mid)
        .unwrap()
        .code_off;
    let load_hdr = read_code_header(&dex, load_off).unwrap();
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x1B).unwrap(),
        0x2028
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x1F).unwrap(),
        29
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 3).unwrap(),
        mgr_fid
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 7).unwrap(),
        mgr_destroy_noarg_mid
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 11).unwrap(),
        mgr_fid
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 13).unwrap(),
        get_mgr_mid
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 19).unwrap(),
        start_app_mid
    );
    assert_eq!(
        read_u16_unit(&dex, load_hdr.insns_offset, 0x26 + 21).unwrap(),
        DALVIK_OP_RETURN_VOID
    );
}

#[test]
fn system_display_remove_listeners_guards_zero_and_is_idempotent() {
    let mut builder = MiniDexBuilder::new();
    let obj_ty = builder.add_type("Ljava/lang/Object;");
    let disp_ty = builder.add_type("Lcom/playstation/system/display/SystemDisplay;");
    let count_fid = builder.add_field(
        "Lcom/playstation/system/display/SystemDisplay;",
        "listenerCount",
        "I",
    );
    let recv_fid = builder.add_field(
        "Lcom/playstation/system/display/SystemDisplay;",
        "receiver",
        "Lcom/playstation/system/display/SystemDisplay$c;",
    );
    let max_mid = builder.add_method("Ljava/lang/Math;", "max", "I", &["I", "I"]);
    let ctx_mid = builder.add_method(
        "Lcom/facebook/react/bridge/BaseJavaModule;",
        "getReactApplicationContext",
        "Lcom/facebook/react/bridge/ReactApplicationContext;",
        &[],
    );
    let unreg_mid = builder.add_method(
        "Landroid/content/ContextWrapper;",
        "unregisterReceiver",
        "V",
        &["Landroid/content/BroadcastReceiver;"],
    );
    let rem_mid = builder.add_method(
        "Lcom/playstation/system/display/SystemDisplay;",
        "removeListeners",
        "V",
        &["I"],
    );

    let stock_insns = [
        0x0060,
        count_fid,
        0x00B1,
        0x0067,
        count_fid,
        0x0212,
        0x2071,
        max_mid,
        0x0020,
        0x020A,
        0x0267,
        count_fid,
        0x0239,
        11,
        DALVIK_OP_INVOKE_VIRTUAL_1,
        ctx_mid,
        0x0001,
        0x020C,
        DALVIK_OP_IGET_OBJECT | (1 << 8) | (1 << 12),
        recv_fid,
        0x206E,
        unreg_mid,
        0x0012,
        DALVIK_OP_RETURN_VOID,
    ];
    let rem_code = make_code_item(3, 2, 2, 0, 0, &stock_insns);
    builder.classes.push(MiniDexClass {
        class_type: disp_ty,
        super_type: obj_ty,
        instance_fields: vec![(recv_fid, 0x0012)],
        direct_methods: Vec::new(),
        virtual_methods: vec![(rem_mid, 0x0011, rem_code)],
    });

    let mut dex = builder.build();
    let tables = parse_dex_tables(&dex).unwrap();
    assert!(patch_system_display_remove_listeners_in_dex(&mut dex, &tables).unwrap());

    let after_first = dex.clone();
    let tables_after = parse_dex_tables(&dex).unwrap();
    assert!(patch_system_display_remove_listeners_in_dex(&mut dex, &tables_after).unwrap());
    assert_eq!(dex, after_first);

    let off =
        tables_after.class_methods["Lcom/playstation/system/display/SystemDisplay;"][0].code_off;
    let hdr = read_code_header(&dex, off).unwrap();
    assert_eq!(
        read_u16_unit(&dex, hdr.insns_offset, 2).unwrap(),
        DALVIK_OP_IF_EQZ
    );
    assert_eq!(read_u16_unit(&dex, hdr.insns_offset, 3).unwrap(), 21);
    assert_eq!(read_u16_unit(&dex, hdr.insns_offset, 6).unwrap(), 0x2071);
    assert_eq!(read_u16_unit(&dex, hdr.insns_offset, 7).unwrap(), max_mid);
}
