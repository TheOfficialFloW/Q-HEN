use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use qhen_avb::{
    AvbFooterSignSpec, AvbHashDescInfo, AvbSigningKey, KMTB_DEVINFO_MAGIC, KMTB_STATE_BYTES,
    TESTKEY_RSA4096_AVB_PUBKEY, avb_build_vbmeta_blob, avb_is_top_vbmeta_testkey_signed,
    encode_chain_partition_desc, encode_hash_desc, parse_avb_header_info, parse_vbmeta_chain_descs,
    parse_vbmeta_hash_desc,
};
use qhen_bootimg::{PatchMode, patch_init_boot_buf, verify_init_boot_buf};
use qhen_gpt::{GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS, LoadedGpt};
use qhen_sys::{BootSlot, LBA_SIZE, MISC_BCB_BYTES, build_bcb_wipe_data, pread_full, pwrite_full};
use qhen_testutil::bootimg::build_init_boot_v4;
use qhen_testutil::gpt::{GptPartSpec, GptTable};
use qhen_unlock_init::devinfo::{RawDeviceInfo, RawKmtbMutator};
use qhen_unlock_init::qsee::{
    RPMB_CMD_INIT, RPMB_LISTENER_SB_SIZE, handle_rpmb_init, sb_read_word, sb_write_word,
};
use qhen_unlock_init::unlock::{
    UNLOCK_FALLBACK_SKIP, UNLOCK_QSEE_MODS, VBMETA_GPT_ORIG_NAME, VBMETA_GPT_PATCHED_NAME,
    gpt_has_no_avb_rename, run_unlock_on,
};
use tempfile::TempDir;

const SECTOR_BYTES: usize = LBA_SIZE as usize;
const INIT_BOOT_BYTES: usize = 64 * 1024;
const INIT_BOOT_SECTORS: u64 = (INIT_BOOT_BYTES / SECTOR_BYTES) as u64;
const VBMETA_SECTORS: u64 = 64; // 32 KiB
const STOCK_INIT_BYTES: &[u8] = b"stock-first-stage-init";
const UNLOCK_INIT_BYTES: &[u8] = b"one-shot-qhen-unlock-init";
const QHEN_INIT_BYTES: &[u8] = b"replacement-qhen-init";

fn build_synthetic_gpt_disk(dir: &Path, parts: &[(&str, u64, u64, u8)]) -> PathBuf {
    let disk_path = dir.join("disk.img");
    let specs: Vec<GptPartSpec<'_>> = parts
        .iter()
        .enumerate()
        .map(|(idx, &(name, start_lba, sectors, attr54))| {
            GptPartSpec::new(name, start_lba, sectors, [idx as u8 + 1; 16], attr54)
        })
        .collect();
    GptTable::build(SECTOR_BYTES, 2048, 128, &specs).write_new_file(&disk_path);
    disk_path
}

fn build_stock_init_boot(stock_init: &[u8]) -> (Vec<u8>, AvbHashDescInfo) {
    build_init_boot_v4(INIT_BOOT_BYTES, 0o100750, stock_init, &[0x55; 16])
}

fn build_staged_init_boot(stock_init: &[u8], unlock_init: &[u8]) -> (Vec<u8>, AvbHashDescInfo) {
    let (mut buf, _) = build_stock_init_boot(stock_init);
    let (mode, _, desc) = patch_init_boot_buf(&mut buf, unlock_init, true, "init_boot").unwrap();
    assert_eq!(mode, PatchMode::FreshInstall);
    (buf, desc.unwrap())
}

fn build_signed_top_vbmeta(init_desc: &AvbHashDescInfo) -> Vec<u8> {
    let key4096 = AvbSigningKey::aosp_testkey_rsa4096().unwrap();
    let chain_key = qhen_testutil::avb::mock_avb_rsa2048_key();
    let mut descs = encode_hash_desc(init_desc);
    descs.extend_from_slice(&encode_chain_partition_desc(
        3, // vbmeta_system rollback_index_location
        "vbmeta_system",
        &chain_key.pubkey_blob,
        0,
    ));
    let blob = avb_build_vbmeta_blob(
        &descs,
        &AvbFooterSignSpec {
            key: Some(&key4096),
            rollback_index: 0,
            ..AvbFooterSignSpec::default()
        },
    )
    .unwrap();
    let mut padded = vec![0_u8; (VBMETA_SECTORS as usize) * SECTOR_BYTES];
    padded[..blob.len()].copy_from_slice(&blob);
    padded
}

fn write_part(disk_path: &Path, name: &str, data: &[u8]) {
    let gpt = LoadedGpt::load_and_verify(disk_path).unwrap();
    let idx = gpt.find_entry_by_name(name).unwrap();
    let (offset, bytes) = gpt.entry_byte_range(idx).unwrap();
    assert!(data.len() as u64 <= bytes);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk_path)
        .unwrap();
    pwrite_full(&file, data, offset).unwrap();
}

fn read_part(disk_path: &Path, name: &str) -> Vec<u8> {
    let gpt = LoadedGpt::load_and_verify(disk_path).unwrap();
    let idx = gpt.find_entry_by_name(name).unwrap();
    let (offset, bytes) = gpt.entry_byte_range(idx).unwrap();
    let file = File::open(disk_path).unwrap();
    let mut buf = vec![0_u8; bytes as usize];
    pread_full(&file, &mut buf, offset).unwrap();
    buf
}

fn stage_no_avb_slot(disk_path: &Path, target_slot: BootSlot) {
    let mut gpt = LoadedGpt::load_and_verify(disk_path).unwrap();
    gpt.collect_slotted_pairs_verified().unwrap();
    gpt.swap_slotted_pairs_in_memory(target_slot);
    let idx = gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME).unwrap();
    gpt.set_entry_name(idx, VBMETA_GPT_PATCHED_NAME);
    gpt.commit_and_verify().unwrap();
}

fn create_unlock_test_disk(dir: &Path, active_slot: BootSlot) -> PathBuf {
    let (attr_a, attr_b) = match active_slot {
        BootSlot::SlotA => (GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS),
        BootSlot::SlotB => (GPT_ATTR54_INACTIVE_SUCCESS, GPT_ATTR54_ACTIVE_SUCCESS),
    };
    build_synthetic_gpt_disk(
        dir,
        &[
            ("boot_a", 100, 64, attr_a),
            ("boot_b", 200, 64, attr_b),
            ("init_boot_a", 300, INIT_BOOT_SECTORS, 0),
            ("init_boot_b", 500, INIT_BOOT_SECTORS, 0),
            (VBMETA_GPT_PATCHED_NAME, 700, VBMETA_SECTORS, 0),
            ("vbmeta_b", 800, VBMETA_SECTORS, 0),
            ("misc", 900, 64, 0),
            ("metadata", 1000, 64, 0),
            ("userdata", 1100, 128, 0),
        ],
    )
}

fn assert_slot_replaced_with_qhen_init(disk_path: &Path, slot: BootSlot) {
    let init_name = slot.partition_name("init_boot");
    let vb_name = slot.partition_name("vbmeta");
    let init_buf = read_part(disk_path, &init_name);
    let new_desc = verify_init_boot_buf(
        &init_buf,
        Some(QHEN_INIT_BYTES),
        Some(STOCK_INIT_BYTES),
        &init_name,
    )
    .unwrap()
    .unwrap();

    let vb_buf = read_part(disk_path, &vb_name);
    assert!(avb_is_top_vbmeta_testkey_signed(&vb_buf));
    let hdr = parse_avb_header_info(&vb_buf).unwrap();
    assert_eq!(hdr.flags, 0);
    assert_eq!(hdr.rollback_index, 0);
    assert_eq!(
        parse_vbmeta_hash_desc(&vb_buf, "init_boot").unwrap(),
        new_desc
    );

    let chains = parse_vbmeta_chain_descs(&vb_buf).unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].partition_name, "vbmeta_system");
    let expected_chain_key = qhen_testutil::avb::mock_avb_rsa2048_key();
    assert_eq!(chains[0].public_key, expected_chain_key.pubkey_blob);
}

fn make_mock_state() -> Arc<Mutex<[u8; KMTB_STATE_BYTES]>> {
    let mut raw = [0_u8; KMTB_STATE_BYTES];
    raw[..KMTB_DEVINFO_MAGIC.len()].copy_from_slice(KMTB_DEVINFO_MAGIC);
    Arc::new(Mutex::new(raw))
}

fn read_mock_info(state: &Mutex<[u8; KMTB_STATE_BYTES]>) -> RawDeviceInfo {
    RawDeviceInfo::from_bytes(*state.lock().unwrap()).unwrap()
}

fn run_mock_unlock(
    disk: &Path,
    state: &Arc<Mutex<[u8; KMTB_STATE_BYTES]>>,
    fail_mutate: bool,
    orig_slot: BootSlot,
    init_bytes: &[u8],
) -> Result<(), String> {
    let mut transport =
        |mutator: &mut RawKmtbMutator<'_>| -> Result<[u8; KMTB_STATE_BYTES], String> {
            if fail_mutate {
                return Err("simulated RPMB write error".to_owned());
            }
            let mut guard = state.lock().unwrap();
            let _ = mutator(&mut guard)?;
            Ok(*guard)
        };
    run_unlock_on(disk, &mut transport, orig_slot, init_bytes)
}

#[test]
fn unlock_module_policy_invariants() {
    assert!(!UNLOCK_QSEE_MODS.contains(&"/lib/modules/msm-poweroff.ko"));
    assert!(UNLOCK_FALLBACK_SKIP.contains(&"msm_poweroff"));
    assert!(UNLOCK_FALLBACK_SKIP.contains(&"mem_offline"));
    assert!(UNLOCK_FALLBACK_SKIP.contains(&"qrng_dlkm"));
    assert!(!UNLOCK_FALLBACK_SKIP.contains(&"qcom_dma_heaps"));
    assert!(!UNLOCK_FALLBACK_SKIP.contains(&"qseecom_dlkm"));
}

#[test]
fn devinfo_and_rpmb_init_wire_protocol() {
    let mut raw = [0_u8; KMTB_STATE_BYTES];
    raw[..KMTB_DEVINFO_MAGIC.len()].copy_from_slice(KMTB_DEVINFO_MAGIC);
    let mut info = RawDeviceInfo::from_bytes(raw).unwrap();
    info.set_unlocked(true);
    info.set_user_public_key(&TESTKEY_RSA4096_AVB_PUBKEY)
        .unwrap();
    info.set_rollback_index(0, 12345).unwrap();
    assert!(info.is_unlocked());
    assert_eq!(info.user_public_key(), &TESTKEY_RSA4096_AVB_PUBKEY[..]);
    assert_eq!(info.rollback_index(0).unwrap(), 12345);

    let mut sb = vec![0_u8; RPMB_LISTENER_SB_SIZE];
    sb_write_word(&mut sb, 0, RPMB_CMD_INIT);
    sb_write_word(&mut sb, 1, 1);
    handle_rpmb_init(&mut sb, 1024, 32);
    assert_eq!(sb_read_word(&sb, 3), 1024);
    assert_eq!(sb_read_word(&sb, 4), 32);
}

#[test]
fn unlock_flow_provisions_replaces_init_and_restores_gpt_on_slot_b() {
    let tmp = TempDir::new().unwrap();
    let disk = create_unlock_test_disk(tmp.path(), BootSlot::SlotB);
    let (stock_init_buf, stock_desc) = build_stock_init_boot(STOCK_INIT_BYTES);
    let stock_vb = build_signed_top_vbmeta(&stock_desc);
    let (staged_init_buf, staged_desc) =
        build_staged_init_boot(STOCK_INIT_BYTES, UNLOCK_INIT_BYTES);
    let staged_vb = build_signed_top_vbmeta(&staged_desc);

    write_part(&disk, "init_boot_a", &stock_init_buf);
    write_part(&disk, VBMETA_GPT_PATCHED_NAME, &stock_vb);
    write_part(&disk, "metadata", &[0xaa; 4096]);
    write_part(&disk, "userdata", &[0xbb; 4096]);
    assert!(gpt_has_no_avb_rename(&disk).unwrap());

    // Corrupt init_boot_b fails before mutating RPMB or wiping data, and rolls back to SlotA.
    let corrupt_state = make_mock_state();
    assert!(
        run_mock_unlock(
            &disk,
            &corrupt_state,
            false,
            BootSlot::SlotA,
            QHEN_INIT_BYTES
        )
        .is_err()
    );
    assert!(!read_mock_info(&corrupt_state).is_unlocked());
    assert_eq!(&read_part(&disk, "metadata")[..4096], &[0xaa; 4096]);
    assert_eq!(
        LoadedGpt::load_and_verify(&disk)
            .unwrap()
            .detect_active_slot(),
        Some(BootSlot::SlotA)
    );

    // An init_boot_b lacking /init.stock is rejected before mutating RPMB so qhen_unlock_init
    // is never preserved as /init.stock.
    stage_no_avb_slot(&disk, BootSlot::SlotB);
    write_part(&disk, "init_boot_b", &stock_init_buf);
    write_part(&disk, "vbmeta_b", &stock_vb);
    let no_stock_state = make_mock_state();
    let err = run_mock_unlock(
        &disk,
        &no_stock_state,
        false,
        BootSlot::SlotA,
        QHEN_INIT_BYTES,
    )
    .unwrap_err();
    assert!(err.contains("init.stock"), "{err}");
    assert!(!read_mock_info(&no_stock_state).is_unlocked());
    assert_eq!(read_part(&disk, "init_boot_b"), stock_init_buf);

    // Simulated TZ provisioning failure restores vbmeta_x -> vbmeta_a, reverts to SlotA, and
    // leaves staged init_boot_b and vbmeta_b untouched.
    stage_no_avb_slot(&disk, BootSlot::SlotB);
    write_part(&disk, "init_boot_b", &staged_init_buf);
    write_part(&disk, "vbmeta_b", &staged_vb);
    let fail_state = make_mock_state();
    assert!(run_mock_unlock(&disk, &fail_state, true, BootSlot::SlotA, QHEN_INIT_BYTES).is_err());
    let gpt_after_fail = LoadedGpt::load_and_verify(&disk).unwrap();
    assert!(
        gpt_after_fail
            .find_entry_by_name(VBMETA_GPT_ORIG_NAME)
            .is_some()
    );
    assert!(
        gpt_after_fail
            .find_entry_by_name(VBMETA_GPT_PATCHED_NAME)
            .is_none()
    );
    assert_eq!(gpt_after_fail.detect_active_slot(), Some(BootSlot::SlotA));
    assert_eq!(read_part(&disk, "init_boot_b"), staged_init_buf);
    assert_eq!(read_part(&disk, "vbmeta_b"), staged_vb);
    assert_eq!(&read_part(&disk, "metadata")[..4096], &[0xaa; 4096]);

    // Successful unlock provisions RPMB, wipes data + writes --wipe_data BCB, replaces /init in
    // init_boot_b with qhen_init, re-signs vbmeta_b, restores vbmeta_a, and keeps SlotB active.
    stage_no_avb_slot(&disk, BootSlot::SlotB);
    let ok_state = make_mock_state();
    run_mock_unlock(&disk, &ok_state, false, BootSlot::SlotA, QHEN_INIT_BYTES).unwrap();
    let info = read_mock_info(&ok_state);
    assert!(info.is_unlocked());
    assert_eq!(info.user_public_key(), &TESTKEY_RSA4096_AVB_PUBKEY[..]);

    let gpt_after_ok = LoadedGpt::load_and_verify(&disk).unwrap();
    assert!(
        gpt_after_ok
            .find_entry_by_name(VBMETA_GPT_ORIG_NAME)
            .is_some()
    );
    assert!(
        gpt_after_ok
            .find_entry_by_name(VBMETA_GPT_PATCHED_NAME)
            .is_none()
    );
    assert_eq!(gpt_after_ok.detect_active_slot(), Some(BootSlot::SlotB));
    assert_slot_replaced_with_qhen_init(&disk, BootSlot::SlotB);
    assert_eq!(read_part(&disk, "init_boot_a"), stock_init_buf);
    assert_eq!(read_part(&disk, "vbmeta_a"), stock_vb);
    assert!(read_part(&disk, "metadata").iter().all(|&byte| byte == 0));
    assert!(read_part(&disk, "userdata").iter().all(|&byte| byte == 0));
    let misc = read_part(&disk, "misc");
    assert_eq!(&misc[..MISC_BCB_BYTES], &build_bcb_wipe_data("qhen_unlock"));
}

#[test]
fn unlock_flow_replaces_init_and_updates_renamed_vbmeta_on_slot_a() {
    let tmp = TempDir::new().unwrap();
    let disk = create_unlock_test_disk(tmp.path(), BootSlot::SlotA);
    let (stock_init_buf, stock_desc) = build_stock_init_boot(STOCK_INIT_BYTES);
    let stock_vb = build_signed_top_vbmeta(&stock_desc);
    let (staged_init_buf, staged_desc) =
        build_staged_init_boot(STOCK_INIT_BYTES, UNLOCK_INIT_BYTES);
    let staged_vb = build_signed_top_vbmeta(&staged_desc);

    write_part(&disk, "init_boot_a", &staged_init_buf);
    write_part(&disk, VBMETA_GPT_PATCHED_NAME, &staged_vb);
    write_part(&disk, "init_boot_b", &stock_init_buf);
    write_part(&disk, "vbmeta_b", &stock_vb);

    let ok_state = make_mock_state();
    run_mock_unlock(&disk, &ok_state, false, BootSlot::SlotB, QHEN_INIT_BYTES).unwrap();
    assert!(read_mock_info(&ok_state).is_unlocked());

    let gpt = LoadedGpt::load_and_verify(&disk).unwrap();
    assert!(gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME).is_some());
    assert!(gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME).is_none());
    assert_eq!(gpt.detect_active_slot(), Some(BootSlot::SlotA));
    assert_slot_replaced_with_qhen_init(&disk, BootSlot::SlotA);
    assert_eq!(read_part(&disk, "init_boot_b"), stock_init_buf);
    assert_eq!(read_part(&disk, "vbmeta_b"), stock_vb);
}
