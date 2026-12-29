use std::io::Cursor;

use qhen_avb::{
    AVB_FOOTER_SIZE, TESTKEY_RSA4096_AVB_PUBKEY, TESTKEY_X509_PEM, sha256_mem,
    verify_vbmeta_blob_with_avbpubkey,
};
use qhen_patch::{
    RECOVERY_INIT_CPIO_PATH, RECOVERY_INIT_QCOM_RC_CPIO_PATH, RECOVERY_OTACERTS_CPIO_PATH,
    RECOVERY_PROP_DEFAULT_CPIO_PATH, RecoveryPatchOpts, RecoveryUsbMode, TESTKEY_OTACERT_ZIP_NAME,
    apply_prop_overrides, merge_otacerts_zip, patch_recovery_buf, patch_recovery_init_aa_bytes,
    patch_recovery_init_force_normal_boot, patch_recovery_init_qcom_rc_bytes,
    patch_recovery_init_rc_show_text_bytes, patch_recovery_init_selinux_bytes,
    patch_recovery_prop_default_bytes, verify_prop_overrides, verify_recovery_init_aa_bytes,
    verify_recovery_init_qcom_rc_bytes, verify_recovery_init_selinux_bytes,
    verify_recovery_payload_and_footer, verify_recovery_prop_default_bytes,
    zip_contains_cert_sha256,
};
use qhen_sys::{write_u16_le, write_u32_le, write_u64_le};
use qhen_testutil::bootimg::{build_boot_v4_with_footer, make_cpio_entry};
use qhen_testutil::elf::{
    AARCH64_BTI_C, AARCH64_OP_B, ELF64_EHDR_SIZE, ELF64_RELA_SIZE, ELF64_SYM_SIZE, ET_DYN, ET_EXEC,
    Elf64Phdr, Elf64Section, Elf64Sym, PT_NOTE, SHF_ALLOC, SHF_EXECINSTR, SHT_DYNSYM, SHT_PROGBITS,
    SHT_RELA, SHT_STRTAB, STB_GLOBAL_STT_FUNC, align_up_buf, encode_add_uimm12, encode_adrp,
    encode_bl, encode_branch26, encode_ldr_uimm64, finalize_elf64, make_synthetic_init_elf,
    make_synthetic_init_elf_with_offsets, push_cstr, push_elf64_jump_slot, push_elf64_sym,
};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const SAMPLE_CERT_A: &[u8] =
    b"-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestA\n-----END CERTIFICATE-----\n";
const SAMPLE_CERT_B: &[u8] =
    b"-----BEGIN CERTIFICATE-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestB\r\n-----END CERTIFICATE-----";

#[test]
fn otacerts_merge_dedup_and_inspect() {
    let mut stock_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut stock_cur);
        zw.start_file(TESTKEY_OTACERT_ZIP_NAME, SimpleFileOptions::default())
            .unwrap();
        use std::io::Write;
        zw.write_all(SAMPLE_CERT_A).unwrap();
        zw.finish().unwrap();
    }
    let stock_zip = stock_cur.into_inner();

    let (merged, already) = merge_otacerts_zip(
        Some(&stock_zip),
        SAMPLE_CERT_B,
        TESTKEY_OTACERT_ZIP_NAME,
        true,
    )
    .unwrap();
    assert!(!already);
    let mut merged_archive = ZipArchive::new(Cursor::new(&merged)).unwrap();
    assert_eq!(merged_archive.len(), 2);
    assert!(merged_archive.by_name(TESTKEY_OTACERT_ZIP_NAME).is_ok());
    assert!(
        merged_archive
            .by_name(&format!("stock_{TESTKEY_OTACERT_ZIP_NAME}"))
            .is_ok()
    );
    assert!(zip_contains_cert_sha256(&merged, &sha256_mem(SAMPLE_CERT_A)).unwrap());

    let (merged2, already2) =
        merge_otacerts_zip(Some(&merged), SAMPLE_CERT_B, TESTKEY_OTACERT_ZIP_NAME, true).unwrap();
    assert!(already2);
    assert_eq!(ZipArchive::new(Cursor::new(&merged2)).unwrap().len(), 2);

    let crlf_pem = TESTKEY_X509_PEM.replace('\n', "\r\n");
    let (testkey_zip, testkey_present) =
        merge_otacerts_zip(None, crlf_pem.as_bytes(), TESTKEY_OTACERT_ZIP_NAME, false).unwrap();
    assert!(!testkey_present);
    assert_eq!(ZipArchive::new(Cursor::new(&testkey_zip)).unwrap().len(), 1);
    assert!(
        zip_contains_cert_sha256(&testkey_zip, &sha256_mem(TESTKEY_X509_PEM.as_bytes())).unwrap()
    );
}

#[test]
fn elf_prop_and_rc_unlock_patches_are_idempotent() {
    for with_bti in [false, true] {
        let (mut elf, decoy_off, guard_off) = make_synthetic_init_elf_with_offsets(with_bti);
        let orig_decoy = elf[decoy_off..decoy_off + 4].to_vec();
        assert!(patch_recovery_init_aa_bytes(&mut elf).unwrap());
        assert!(!patch_recovery_init_aa_bytes(&mut elf).unwrap());
        verify_recovery_init_aa_bytes(&elf).unwrap();
        // Shared "ro.\0" literal and decoy IsLegalPropertyValue branch stay intact.
        assert!(elf.windows(6).any(|window| window == b"zero.\0"));
        assert!(elf.windows(5).any(|window| window == b"\0ro.\0"));
        assert_eq!(&elf[decoy_off..decoy_off + 4], orig_decoy.as_slice());
        assert_eq!(
            u32::from_le_bytes(elf[guard_off..guard_off + 4].try_into().unwrap()),
            encode_branch26(AARCH64_OP_B, 0x4028, 0x4038)
        );

        assert!(patch_recovery_init_selinux_bytes(&mut elf).unwrap());
        assert!(!patch_recovery_init_selinux_bytes(&mut elf).unwrap());
        verify_recovery_init_selinux_bytes(&elf).unwrap();

        assert!(patch_recovery_init_force_normal_boot(&mut elf).unwrap());
        assert!(!patch_recovery_init_force_normal_boot(&mut elf).unwrap());
    }

    let mut init_rc =
        b"service recovery /system/bin/recovery\n    seclabel u:r:recovery:s0\n".to_vec();
    assert!(patch_recovery_init_rc_show_text_bytes(&mut init_rc).unwrap());
    assert_eq!(
        std::str::from_utf8(&init_rc).unwrap(),
        "service recovery /system/bin/recovery --show_text\n    seclabel u:r:recovery:s0\n"
    );
    assert!(!patch_recovery_init_rc_show_text_bytes(&mut init_rc).unwrap());

    let mut commented_rc = b"service recovery /system/bin/recovery # stock\n".to_vec();
    assert!(patch_recovery_init_rc_show_text_bytes(&mut commented_rc).unwrap());
    assert_eq!(
        std::str::from_utf8(&commented_rc).unwrap(),
        "service recovery /system/bin/recovery --show_text # stock\n"
    );
    assert!(patch_recovery_init_rc_show_text_bytes(&mut b"on boot\n".to_vec()).is_err());
    let mut dup_rc =
        b"service recovery /system/bin/recovery\nservice recovery /system/bin/recovery\n".to_vec();
    assert!(patch_recovery_init_rc_show_text_bytes(&mut dup_rc).is_err());

    let mut prop = b"ro.boot.verifiedbootstate=yellow\nro.debuggable=0\nother=1\n".to_vec();
    assert!(patch_recovery_prop_default_bytes(&mut prop).unwrap());
    assert!(!patch_recovery_prop_default_bytes(&mut prop).unwrap());
    verify_recovery_prop_default_bytes(&prop).unwrap();

    let dwc3_usb = RecoveryUsbMode::HubAndDwc3Peripheral {
        controller: "4e00000.ssusb",
    };
    let hub_only_usb = RecoveryUsbMode::HubOnly;

    let mut rc = b"on init\n    setprop sys.usb.configfs 1\n\non property:ro.boot.usbcontroller=*\n    setprop sys.usb.controller ${ro.boot.usbcontroller}\n".to_vec();
    assert!(patch_recovery_init_qcom_rc_bytes(&mut rc, dwc3_usb).unwrap());
    assert!(!patch_recovery_init_qcom_rc_bytes(&mut rc, dwc3_usb).unwrap());
    verify_recovery_init_qcom_rc_bytes(&rc, dwc3_usb).unwrap();
    assert!(verify_recovery_init_qcom_rc_bytes(&rc, hub_only_usb).is_err());
    assert!(
        std::str::from_utf8(&rc)
            .unwrap()
            .contains("/sys/bus/platform/devices/4e00000.ssusb/mode")
    );
    assert!(
        patch_recovery_init_qcom_rc_bytes(&mut b"on init\n    mkdir /tmp\n".to_vec(), dwc3_usb)
            .is_err()
    );

    // Switching the same rc file to HubOnly strips the dwc3_msm lines and stays idempotent.
    assert!(patch_recovery_init_qcom_rc_bytes(&mut rc, hub_only_usb).unwrap());
    assert!(!patch_recovery_init_qcom_rc_bytes(&mut rc, hub_only_usb).unwrap());
    verify_recovery_init_qcom_rc_bytes(&rc, hub_only_usb).unwrap();
    assert!(verify_recovery_init_qcom_rc_bytes(&rc, dwc3_usb).is_err());
    assert!(!std::str::from_utf8(&rc).unwrap().contains("4e00000.ssusb"));
}

#[test]
fn recovery_buf_unsigned_and_rsa4096_signed_roundtrip() {
    let mut ota_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut ota_cur);
        zw.start_file("old.x509.pem", SimpleFileOptions::default())
            .unwrap();
        use std::io::Write;
        zw.write_all(SAMPLE_CERT_A).unwrap();
        zw.finish().unwrap();
    }
    let cpio_entries = [
        make_cpio_entry(
            1,
            RECOVERY_INIT_CPIO_PATH,
            0o100755,
            &make_synthetic_init_elf(true),
        ),
        make_cpio_entry(
            2,
            RECOVERY_PROP_DEFAULT_CPIO_PATH,
            0o100644,
            b"ro.boot.verifiedbootstate=yellow\n",
        ),
        make_cpio_entry(
            3,
            RECOVERY_INIT_QCOM_RC_CPIO_PATH,
            0o100644,
            b"on init\n    mkdir /tmp\n\non property:ro.boot.usbcontroller=*\n    setprop sys.usb.controller ${ro.boot.usbcontroller}\n",
        ),
        make_cpio_entry(
            4,
            RECOVERY_OTACERTS_CPIO_PATH,
            0o100644,
            &ota_cur.into_inner(),
        ),
    ];
    let (base_buf, _) =
        build_boot_v4_with_footer("recovery", 64 * 1024, &cpio_entries, &[0x11; 32]);

    for (sign_with_testkey, usb_mode) in [
        (false, RecoveryUsbMode::HubOnly),
        (true, RecoveryUsbMode::HubOnly),
        (
            true,
            RecoveryUsbMode::HubAndDwc3Peripheral {
                controller: "4e00000.ssusb",
            },
        ),
    ] {
        let mut buf = base_buf.clone();
        let (outcome, desc) = patch_recovery_buf(
            &mut buf,
            RecoveryPatchOpts {
                custom_cert_pem: SAMPLE_CERT_B,
                custom_cert_name: TESTKEY_OTACERT_ZIP_NAME,
                keep_existing_otacerts: true,
                fixed_partition: true,
                sign_with_testkey,
                rollback_index: 1_700_000_000,
                usb_mode,
            },
            "recovery_a",
        )
        .unwrap();
        assert!(outcome.unlock.init_aa_changed);
        assert!(outcome.unlock.init_selinux_changed);
        assert!(outcome.unlock.prop_default_changed);
        assert!(outcome.usb_rc_changed);
        assert_eq!(desc.salt, [0x11; 32]);

        let (_vr, vdesc) = verify_recovery_payload_and_footer(
            &buf,
            SAMPLE_CERT_B,
            Some(&[0x11; 32]),
            usb_mode,
            "recovery_a",
        )
        .unwrap();
        assert_eq!(vdesc, desc);

        let footer_off = buf.len() - AVB_FOOTER_SIZE;
        let vb_off =
            u64::from_be_bytes(buf[footer_off + 20..footer_off + 28].try_into().unwrap()) as usize;
        let vb_sz =
            u64::from_be_bytes(buf[footer_off + 28..footer_off + 36].try_into().unwrap()) as usize;
        let vb_slice = &buf[vb_off..vb_off + vb_sz];
        if sign_with_testkey {
            verify_vbmeta_blob_with_avbpubkey(vb_slice, &TESTKEY_RSA4096_AVB_PUBKEY).unwrap();
        }
    }
}

#[test]
fn elf64_public_helpers_validate_map_and_decode() {
    use qhen_patch::elf64::{
        Elf64View, ElfSymbol, PF_R, PF_W, PF_X, checked_range, decode_add_uimm12, decode_add_x_imm,
        decode_adrp, decode_b, decode_bl, decode_ldr_uimm64, encode_b, parse_exec_segments,
        parse_load_segments, try_map_vaddr_range, validate_aarch64_et_dyn_elf,
    };

    // Header validation distinguishes arbitrary AArch64 ELF64 objects from ET_DYN.
    let mut init_elf = make_synthetic_init_elf(false);
    Elf64View::parse(&init_elf).unwrap();
    assert!(validate_aarch64_et_dyn_elf(&init_elf, "init").is_err());
    write_u16_le(&mut init_elf, 16, ET_DYN);
    validate_aarch64_et_dyn_elf(&init_elf, "init").unwrap();
    assert!(validate_aarch64_et_dyn_elf(b"bad", "bad").is_err());
    let mut wrong_arch = init_elf.clone();
    write_u16_le(&mut wrong_arch, 18, 62); // EM_X86_64
    assert!(Elf64View::parse(&wrong_arch).is_err());
    assert!(validate_aarch64_et_dyn_elf(&wrong_arch, "x86").is_err());
    let mut big_endian = init_elf.clone();
    big_endian[5] = 2; // ELFDATA2MSB
    assert!(Elf64View::parse(&big_endian).is_err());
    assert!(validate_aarch64_et_dyn_elf(&big_endian, "be").is_err());

    // Section-header-free ELF with one PF_R and one PF_R|PF_X PT_LOAD segment plus a non-LOAD phdr.
    let mut seg_elf = vec![0_u8; 0x300];
    finalize_elf64(
        &mut seg_elf,
        ET_DYN,
        &[
            Elf64Phdr {
                p_type: PT_NOTE,
                flags: PF_R,
                offset: 0x100,
                vaddr: 0x1000,
                filesz: 0x10,
            },
            Elf64Phdr::load(PF_R, 0x100, 0x1000, 0x80),
            Elf64Phdr::load(PF_R | PF_X, 0x200, 0x4000, 0x100),
        ],
        &[],
        false,
    );
    let loads = parse_load_segments(&seg_elf).unwrap();
    assert_eq!(loads.len(), 2);
    let execs = parse_exec_segments(&seg_elf).unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].vaddr, 0x4000);
    assert_eq!(
        try_map_vaddr_range(
            &loads,
            seg_elf.len(),
            0x1020,
            0x10,
            PF_R | PF_W | PF_X,
            PF_R
        ),
        Some((0x120, 0x130))
    );
    assert_eq!(
        try_map_vaddr_range(
            &loads,
            seg_elf.len(),
            0x4020,
            0x10,
            PF_R | PF_W | PF_X,
            PF_R
        ),
        None
    );
    assert_eq!(
        try_map_vaddr_range(&loads, seg_elf.len(), 0x40f0, 0x20, PF_X, PF_X),
        None
    );
    assert_eq!(checked_range(16, 4, 12, "ok").unwrap(), (4, 16));
    assert!(checked_range(16, 4, 13, "oob").is_err());
    assert!(checked_range(16, u64::MAX, 1, "overflow").is_err());

    // Elf64View supports e_shstrndx == 0 for .dynsym lookups while rejecting section_by_name.
    let mut no_shstr = init_elf.clone();
    // Mark symbol 1 (other0) as a defined STT_FUNC at 0x4010 size 0x20.
    let dynsym_off = {
        let view = Elf64View::parse(&no_shstr).unwrap();
        let sec = view.section_by_name(".dynsym", "init").unwrap();
        sec.sh_offset as usize
    };
    no_shstr[dynsym_off + 24 + 4] = STB_GLOBAL_STT_FUNC;
    write_u16_le(&mut no_shstr, dynsym_off + 24 + 6, 6); // defined st_shndx
    write_u64_le(&mut no_shstr, dynsym_off + 24 + 8, 0x4010);
    write_u64_le(&mut no_shstr, dynsym_off + 24 + 16, 0x20);
    write_u16_le(&mut no_shstr, 62, 0); // e_shstrndx = SHN_UNDEF
    let view = Elf64View::parse(&no_shstr).unwrap();
    assert!(view.section_by_name(".text", "init").is_err());
    assert_eq!(
        view.find_dynsym_func("other0", "init").unwrap(),
        ElfSymbol {
            vaddr: 0x4010,
            size: 0x20,
        }
    );
    assert_eq!(
        view.find_undef_dynsym_index("other0", "init").unwrap(),
        None
    );
    assert_eq!(
        view.find_undef_dynsym_index("security_setenforce", "init")
            .unwrap(),
        Some(2)
    );
    assert!(
        view.find_dynsym_func("security_setenforce", "init")
            .is_err()
    );
    assert_eq!(
        view.find_undef_dynsym_index("missing", "init").unwrap(),
        None
    );
    // Non-SHT_STRTAB e_shstrndx is rejected.
    write_u16_le(&mut no_shstr, 62, 2); // .dynsym
    assert!(Elf64View::parse(&no_shstr).is_err());

    // AArch64 decode/encode helpers: decode_add_uimm12 rejects LSL #12 while decode_add_x_imm
    // accepts both shift == 0 and shift == 1.
    let add_unshifted = encode_add_uimm12(3, 4, 0x123);
    let add_shifted = add_unshifted | (1 << 22); // LSL #12
    assert_eq!(decode_add_uimm12(add_unshifted), Some((3, 4, 0x123)));
    assert_eq!(decode_add_uimm12(add_shifted), None);
    assert_eq!(decode_add_x_imm(add_unshifted), Some((3, 4, 0x123)));
    assert_eq!(decode_add_x_imm(add_shifted), Some((3, 4, 0x123_000)));
    assert_eq!(
        decode_adrp(encode_adrp(16, 0x4008, 0x1000), 0x4008),
        Some((16, 0x1000))
    );
    assert_eq!(decode_ldr_uimm64(0xf940_0a11), Some((17, 16, 16)));
    let bl_back = encode_bl(0x4020, 0x3ff0);
    assert_eq!(decode_bl(bl_back, 0x4020), Some(0x3ff0));
    let b_back = encode_b(0x4020, 0x3ff0).unwrap();
    assert_eq!(decode_b(b_back, 0x4020), Some(0x3ff0));
    assert_eq!(encode_b(0x4020, 0x4022), None);
}

fn make_plt_only_elf(
    slot_count: usize,
    target_idx: usize,
    stride: usize,
    with_bti: bool,
    swap_live_pair: bool,
) -> Vec<u8> {
    let mut elf = vec![0_u8; ELF64_EHDR_SIZE];
    let dynstr_off = elf.len();
    let mut dynstr = vec![0_u8];
    let sym_names: Vec<u32> = (0..slot_count)
        .map(|idx| {
            let name = if idx == target_idx {
                "security_setenforce".to_owned()
            } else {
                format!("sym{idx}")
            };
            push_cstr(&mut dynstr, name.as_bytes())
        })
        .collect();
    elf.extend_from_slice(&dynstr);

    align_up_buf(&mut elf, 8);
    let dynsym_off = elf.len();
    push_elf64_sym(&mut elf, Elf64Sym::default());
    for &name_off in &sym_names {
        push_elf64_sym(
            &mut elf,
            Elf64Sym {
                name_off,
                ..Elf64Sym::default()
            },
        );
    }
    let dynsym_len = elf.len() - dynsym_off;

    let got_base = 0x10000_u64;
    let rela_off = elf.len();
    for idx in 0..slot_count {
        push_elf64_jump_slot(&mut elf, got_base + (idx as u64) * 8, (idx + 1) as u32);
    }
    let rela_len = elf.len() - rela_off;

    align_up_buf(&mut elf, 16);
    let plt_va = 0x2000_u64;
    let plt_off = elf.len();
    let mut plt = vec![0_u8; 32 + slot_count * stride];
    let adrp_x16 = encode_adrp(16, plt_va, got_base);
    for idx in 0..slot_count {
        let got_idx = if swap_live_pair && slot_count == 3 && target_idx == 1 && idx != 1 {
            2 - idx
        } else {
            idx
        };
        let base = 32 + idx * stride;
        let body = if with_bti {
            write_u32_le(&mut plt, base, AARCH64_BTI_C);
            base + 4
        } else {
            base
        };
        write_u32_le(&mut plt, body, adrp_x16);
        write_u32_le(
            &mut plt,
            body + 4,
            encode_ldr_uimm64(17, 16, (got_idx * 8) as u32),
        );
    }
    let plt_len = plt.len();
    elf.extend_from_slice(&plt);

    let sections = [
        Elf64Section {
            name: ".dynsym",
            sh_type: SHT_DYNSYM,
            flags: SHF_ALLOC,
            offset: dynsym_off as u64,
            size: dynsym_len as u64,
            link: 2, // .dynstr
            entsize: ELF64_SYM_SIZE as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".dynstr",
            sh_type: SHT_STRTAB,
            flags: SHF_ALLOC,
            offset: dynstr_off as u64,
            size: dynstr.len() as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".rela.plt",
            sh_type: SHT_RELA,
            flags: SHF_ALLOC,
            offset: rela_off as u64,
            size: rela_len as u64,
            link: 1, // .dynsym
            entsize: ELF64_RELA_SIZE as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".plt",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            addr: plt_va,
            offset: plt_off as u64,
            size: plt_len as u64,
            ..Elf64Section::default()
        },
    ];
    finalize_elf64(&mut elf, ET_EXEC, &[], &sections, true);
    elf
}

#[test]
fn selinux_plt_patch_handles_single_multi_and_bti_pac_strides() {
    for (slot_count, target_idx, stride, with_bti) in [
        (1, 0, 16, false),
        (1, 0, 24, true),
        (2, 0, 16, false),
        (2, 1, 20, true),
        (3, 1, 20, true),
        (3, 2, 24, true),
        (3, 0, 32, true),
    ] {
        let mut elf = make_plt_only_elf(slot_count, target_idx, stride, with_bti, false);
        assert!(patch_recovery_init_selinux_bytes(&mut elf).unwrap());
        assert!(!patch_recovery_init_selinux_bytes(&mut elf).unwrap());
        verify_recovery_init_selinux_bytes(&elf).unwrap();
    }

    // Reject unsupported stride and reordered .plt stubs during already-patched verification.
    let mut odd_stride = make_plt_only_elf(2, 0, 12, false, false);
    assert!(patch_recovery_init_selinux_bytes(&mut odd_stride).unwrap());
    assert!(verify_recovery_init_selinux_bytes(&odd_stride).is_err());

    let mut reordered = make_plt_only_elf(3, 1, 16, false, true);
    assert!(patch_recovery_init_selinux_bytes(&mut reordered).unwrap());
    assert!(verify_recovery_init_selinux_bytes(&reordered).is_err());
}

#[test]
fn apply_and_verify_prop_overrides_dedup_and_section_header() {
    let orig = "  # a=comment\r\na=0\r\nkeep=yes\r\na=9\r\n";
    let patched = apply_prop_overrides(orig, &[("a", "1"), ("b", "2")], "\n", Some("# Overrides"));
    assert_eq!(
        patched,
        "  # a=comment\na=1\nkeep=yes\n\n# Overrides\nb=2\n"
    );
    verify_prop_overrides(&patched, &[("a", "1"), ("b", "2")], "build.prop").unwrap();

    // No header is appended when every override key already exists.
    let again = apply_prop_overrides(
        &patched,
        &[("a", "1"), ("b", "2")],
        "\n",
        Some("# Overrides"),
    );
    assert_eq!(again, patched);

    // Empty input omits a leading blank line before the section header.
    assert_eq!(
        apply_prop_overrides("", &[("a", "1")], "\n", Some("# Overrides")),
        "# Overrides\na=1\n"
    );

    // CRLF preservation and conflicting/duplicate rejection in verify_prop_overrides.
    assert_eq!(
        apply_prop_overrides("a=0\r\n", &[("a", "1"), ("b", "2")], "\r\n", None),
        "a=1\r\nb=2\r\n"
    );
    assert!(verify_prop_overrides("a=1\na=0\n", &[("a", "1")], "build.prop").is_err());
    assert!(verify_prop_overrides("a=1\na=1\n", &[("a", "1")], "build.prop").is_err());
    assert!(verify_prop_overrides("a = 1\n", &[("a", "1")], "build.prop").is_err());
}
