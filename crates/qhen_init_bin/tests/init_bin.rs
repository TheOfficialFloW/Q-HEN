use qhen_init_bin::QHEN_INIT_BIN;

const ELF64_HDR_SIZE: usize = 64;
const ELF64_PHDR_MIN_SIZE: usize = 56;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_AARCH64: u16 = 183;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const MAX_INIT_BIN_BYTES: usize = 2 * 1024 * 1024;

// Strings that must never appear in the qhen_init PID 1 binary.
// Note: qseecom_dlkm is intentionally allowed because it is listed in Bengal's
// storage_fallback_skip blocklist, so check the device/DT strings rather than bare qseecom.
const FORBIDDEN_STRINGS: &[&str] = &[
    "keymaster",
    "/dev/qseecom",
    "qcom,qseecom",
    "mmcblk0rpmb",
    "vbmeta_x",
    "boot-recovery",
    "/dev/urandom",
    "/dev/random",
    "msm-poweroff.ko",
];

#[test]
fn qhen_init_bin_is_static_aarch64_and_isolated() {
    let elf = QHEN_INIT_BIN;
    assert!(elf.len() >= ELF64_HDR_SIZE, "qhen_init too small");
    assert!(
        elf.len() < MAX_INIT_BIN_BYTES,
        "qhen_init size {} exceeds {} B limit",
        elf.len(),
        MAX_INIT_BIN_BYTES
    );

    assert_eq!(&elf[0..4], b"\x7fELF");
    assert_eq!(elf[4], ELFCLASS64);
    assert_eq!(elf[5], ELFDATA2LSB);
    let e_type = u16::from_le_bytes([elf[16], elf[17]]);
    let e_machine = u16::from_le_bytes([elf[18], elf[19]]);
    assert_eq!(e_type, ET_EXEC, "expected static ET_EXEC ELF");
    assert_eq!(e_machine, EM_AARCH64, "expected AArch64 ELF");

    let e_phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes([elf[54], elf[55]]) as usize;
    let e_phnum = u16::from_le_bytes([elf[56], elf[57]]) as usize;
    assert!(e_phentsize >= ELF64_PHDR_MIN_SIZE);
    assert!(e_phnum > 0);
    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        let p_type = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
        assert_ne!(p_type, PT_INTERP, "qhen_init must not have PT_INTERP");
        assert_ne!(p_type, PT_DYNAMIC, "qhen_init must not have PT_DYNAMIC");
    }

    // Invalid UTF-8 bytes become U+FFFD, which cannot create or split pure ASCII matches.
    let text = String::from_utf8_lossy(elf);
    for &needle in FORBIDDEN_STRINGS {
        assert!(
            !text.contains(needle),
            "qhen_init contains forbidden string {needle:?}"
        );
    }
}
