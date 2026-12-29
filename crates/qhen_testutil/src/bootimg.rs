//! Synthetic CPIO newc entries and Android boot image v4 builders for tests.

use qhen_avb::{AvbHashDescInfo, avb_update_hash_footer_preserving_in_buf};
use qhen_bootimg::{
    BOOT_HDR_KERNEL_SIZE_OFF, BOOT_HDR_RAMDISK_SIZE_OFF, BOOT_HDR_SIZE_OFF, BOOT_HDR_VERSION_OFF,
    BOOT_IMAGE_MAGIC, BOOT_V4_HEADER_VER, BOOT_V4_MIN_HEADER_SZ, CpioEntry, build_cpio_newc,
    lz4_legacy_compress,
};
use qhen_sys::{PAGE_SIZE_4K, write_u32_le};

/// Creates a root-owned CPIO newc entry with nlink 1 and zeroed device/timestamp metadata.
pub fn make_cpio_entry(ino: u32, name: &str, mode: u32, data: &[u8]) -> CpioEntry {
    CpioEntry {
        ino,
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        name: name.to_owned(),
        data: data.to_vec(),
    }
}

/// Builds an unfootered Android boot image v4 (kernel_size 0) containing an LZ4-legacy-compressed
/// CPIO ramdisk, padded to a 4 KiB page boundary.
pub fn build_boot_v4_image(entries: &[CpioEntry]) -> Vec<u8> {
    let page_size = PAGE_SIZE_4K as usize;
    let cpio = build_cpio_newc(entries).unwrap();
    let lz4 = lz4_legacy_compress(&cpio).unwrap();
    let img_size = (page_size + lz4.len()).next_multiple_of(page_size);

    let mut buf = vec![0_u8; img_size];
    buf[..BOOT_IMAGE_MAGIC.len()].copy_from_slice(BOOT_IMAGE_MAGIC);
    write_u32_le(&mut buf, BOOT_HDR_KERNEL_SIZE_OFF, 0);
    write_u32_le(&mut buf, BOOT_HDR_RAMDISK_SIZE_OFF, lz4.len() as u32);
    write_u32_le(&mut buf, BOOT_HDR_SIZE_OFF, BOOT_V4_MIN_HEADER_SZ);
    write_u32_le(&mut buf, BOOT_HDR_VERSION_OFF, BOOT_V4_HEADER_VER);
    buf[page_size..page_size + lz4.len()].copy_from_slice(&lz4);
    buf
}

/// Builds a fixed-size Android boot image v4 with an unsigned AVBf hash footer.
pub fn build_boot_v4_with_footer(
    part_name: &str,
    part_bytes: usize,
    entries: &[CpioEntry],
    salt: &[u8],
) -> (Vec<u8>, AvbHashDescInfo) {
    let mut buf = build_boot_v4_image(entries);
    let img_size = buf.len() as u64;
    assert!(
        part_bytes >= buf.len(),
        "part_bytes {part_bytes} smaller than boot v4 image {img_size}"
    );
    buf.resize(part_bytes, 0);
    let desc =
        avb_update_hash_footer_preserving_in_buf(&mut buf, img_size, part_name, salt, 0, &[])
            .unwrap();
    (buf, desc)
}

/// Builds a fixed-size init_boot image v4 holding a single /init entry and an unsigned AVBf hash
/// footer.
pub fn build_init_boot_v4(
    part_bytes: usize,
    init_mode: u32,
    init_payload: &[u8],
    salt: &[u8],
) -> (Vec<u8>, AvbHashDescInfo) {
    let entries = [make_cpio_entry(1, "init", init_mode, init_payload)];
    build_boot_v4_with_footer("init_boot", part_bytes, &entries, salt)
}
