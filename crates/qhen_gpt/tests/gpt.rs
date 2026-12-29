use std::fs::File;
use std::path::Path;

use qhen_gpt::*;
use qhen_sys::pwrite_full;
use qhen_testutil::gpt::{GptPartSpec, GptTable};
use tempfile::TempDir;

fn build_test_gpt_disk(path: &Path, attr_a: u8, attr_b: u8) {
    // 100 sectors * 512 bytes:
    // LBA 0: PMBR, LBA 1: Primary hdr, LBA 2..5: Primary entries (16 * 128B = 4 sectors)
    // LBA 6..94: usable, LBA 95..98: Backup entries, LBA 99: Backup hdr.
    let mut active_guid = [0_u8; 16];
    active_guid[0] = 0x11;
    active_guid[1] = 0x22;
    let parts = [
        GptPartSpec::new("boot_a", 10, 10, active_guid, attr_a),
        GptPartSpec::new("boot_b", 20, 10, INACTIVE_TYPE_GUID, attr_b),
        GptPartSpec::new("vbmeta_a", 30, 2, active_guid, attr_a),
        GptPartSpec::new("vbmeta_b", 32, 2, INACTIVE_TYPE_GUID, attr_b),
    ];
    GptTable::build(512, 100, 16, &parts).write_new_file(path);
}

#[test]
fn parses_slot_attrs_and_swaps_in_memory() {
    let dir = TempDir::new().unwrap();
    let disk = dir.path().join("disk.img");
    build_test_gpt_disk(
        &disk,
        GPT_ATTR54_ACTIVE_SUCCESS,
        GPT_ATTR54_INACTIVE_SUCCESS,
    );

    let prefix = std::fs::read(&disk).unwrap();
    assert_eq!(
        gpt_boot_attrs_from_prefix(&prefix),
        Ok((
            SlotAttr(GPT_ATTR54_ACTIVE_SUCCESS),
            SlotAttr(GPT_ATTR54_INACTIVE_SUCCESS)
        ))
    );

    let mut gpt = LoadedGpt::load_and_verify(&disk).unwrap();
    assert_eq!(gpt.detect_active_slot(), Some(BootSlot::SlotA));
    assert_eq!(gpt.collect_slotted_pairs_verified().unwrap().len(), 2);
    gpt.verify_no_overlap_and_bounds().unwrap();

    gpt.swap_slotted_pairs_in_memory(BootSlot::SlotB);
    assert_eq!(gpt.detect_active_slot(), Some(BootSlot::SlotB));
    gpt.commit_and_verify().unwrap();

    let reloaded = LoadedGpt::load_and_verify(&disk).unwrap();
    assert_eq!(reloaded.detect_active_slot(), Some(BootSlot::SlotB));
}

#[test]
fn verify_modes_and_backup_recovery_work() {
    let dir = TempDir::new().unwrap();
    let disk = dir.path().join("disk.img");
    build_test_gpt_disk(
        &disk,
        GPT_ATTR54_ACTIVE_SUCCESS,
        GPT_ATTR54_INACTIVE_SUCCESS,
    );

    let file = File::options().read(true).write(true).open(&disk).unwrap();
    // Corrupt backup GPT header at LBA 99.
    pwrite_full(&file, &[0_u8; 512], 99 * 512).unwrap();

    assert!(LoadedGpt::load_with_mode(&disk, GptVerifyMode::Strict).is_err());
    let tol = LoadedGpt::load_with_mode(&disk, GptVerifyMode::PrimaryTolerant).unwrap();
    assert!(tol.pri_valid());
    assert!(!tol.bak_valid());
    assert!(tol.repair_needed());

    let mut rec = LoadedGpt::load_with_mode(&disk, GptVerifyMode::Recoverable).unwrap();
    rec.commit_and_verify().unwrap();
    assert!(LoadedGpt::load_with_mode(&disk, GptVerifyMode::Strict).is_ok());

    // Corrupt primary GPT header at LBA 1; Recoverable heals from backup and supports rename.
    pwrite_full(&file, &[0_u8; 512], 512).unwrap();
    assert!(LoadedGpt::load_with_mode(&disk, GptVerifyMode::PrimaryTolerant).is_err());

    let mut healed = LoadedGpt::load_with_mode(&disk, GptVerifyMode::Recoverable).unwrap();
    let vb_a = healed.find_entry_by_name("vbmeta_a").unwrap();
    healed.set_entry_name(vb_a, "vbmeta_x");
    healed.commit_and_verify().unwrap();

    let final_gpt = LoadedGpt::load_and_verify(&disk).unwrap();
    assert!(final_gpt.find_entry_by_name("vbmeta_x").is_some());
    assert!(final_gpt.find_entry_by_name("vbmeta_a").is_none());
}
