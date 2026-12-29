//! Boot Header v4, 070701 CPIO newc ramdisk, and LZ4 legacy patcher/inspector.

pub mod cpio;
pub mod error;
pub mod lz4;

pub use cpio::{
    CPIO_TYPE_DIR, CPIO_TYPE_LNK, CPIO_TYPE_MASK, CPIO_TYPE_REG, CpioEntry, PatchMode,
    build_cpio_newc, find_cpio_entry, find_cpio_entry_mut, is_regular_executable, parse_cpio_newc,
    patch_cpio_entries,
};
pub use error::{BootImgError, BootImgResult};
pub use lz4::{
    LZ4_LEGACY_MAGIC, MAX_RAMDISK_UNCOMPRESSED_BYTES, lz4_legacy_compress, lz4_legacy_decompress,
};

#[cfg(feature = "sign")]
use cpio::restore_cpio_entries;
#[cfg(feature = "sign")]
use qhen_avb::{
    AVB_BLOCK_SIZE, AvbSigningKey, avb_estimate_footer_reserve_bytes,
    avb_resign_avbf_footer_with_key_in_buf, avb_update_hash_footer_preserving_in_buf,
    read_existing_non_hash_descs,
};
use qhen_avb::{
    AVB_TAG_HASH_DESC, AvbDescIter, AvbHashDescInfo, ct_eq, parse_avb_footer_layout_padded,
    parse_avb_sections, parse_hash_desc_entry, sha256_pair,
};
use qhen_sys::{PAGE_SIZE_4K, read_u32_le};
#[cfg(feature = "sign")]
use qhen_sys::{round_up_u64, write_u32_le};

pub const BOOT_IMAGE_MAGIC: &[u8; 8] = b"ANDROID!";
pub const VENDOR_BOOT_IMAGE_MAGIC: &[u8; 8] = b"VNDRBOOT";
pub const BOOT_V4_HEADER_VER: u32 = 4;
pub const BOOT_V4_MIN_HEADER_SZ: u32 = 1584;

pub const BOOT_HDR_KERNEL_SIZE_OFF: usize = 8;
pub const BOOT_HDR_RAMDISK_SIZE_OFF: usize = 12;
pub const BOOT_HDR_SIZE_OFF: usize = 20;
pub const BOOT_HDR_VERSION_OFF: usize = 40;
#[cfg(feature = "sign")]
pub const BOOT_HDR_SIGNATURE_SIZE_OFF: usize = 1580;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitBootInspectState {
    Stock {
        ramdisk_size: u32,
        init_size: u32,
        has_avb_footer: bool,
    },
    QHenInitInstalled {
        ramdisk_size: u32,
        qhen_init_size: u32,
        stock_init_size: u32,
        has_avb_footer: bool,
    },
}

pub fn verify_boot_hdr_v4(buf: &[u8], label: &str) -> BootImgResult<(u32, u32)> {
    if buf.len() < PAGE_SIZE_4K as usize {
        return Err(BootImgError::header(
            label,
            "image smaller than 4 KiB Boot Header v4 page",
        ));
    }
    if &buf[..8] != BOOT_IMAGE_MAGIC {
        return Err(BootImgError::header(
            label,
            "missing ANDROID! boot header magic",
        ));
    }
    let kernel_sz = read_u32_le(buf, BOOT_HDR_KERNEL_SIZE_OFF);
    let ramdisk_sz = read_u32_le(buf, BOOT_HDR_RAMDISK_SIZE_OFF);
    let hdr_sz = read_u32_le(buf, BOOT_HDR_SIZE_OFF);
    let hdr_ver = read_u32_le(buf, BOOT_HDR_VERSION_OFF);

    if hdr_ver != BOOT_V4_HEADER_VER || hdr_sz < BOOT_V4_MIN_HEADER_SZ {
        return Err(BootImgError::header(
            label,
            format!("unsupported Boot Header version v{hdr_ver} (size {hdr_sz}); expected v4"),
        ));
    }
    if kernel_sz != 0 {
        return Err(BootImgError::header(
            label,
            format!("non-zero kernel_size ({kernel_sz}); expected init_boot"),
        ));
    }
    if ramdisk_sz == 0 {
        return Err(BootImgError::header(label, "ramdisk_size is 0"));
    }
    Ok((ramdisk_sz, hdr_sz))
}

pub fn decode_init_boot_cpio(
    buf: &[u8],
    label: &str,
) -> BootImgResult<(u32, bool, Vec<CpioEntry>)> {
    let (ramdisk_sz, _hdr_sz) = verify_boot_hdr_v4(buf, label)?;
    let avbf_layout = parse_avb_footer_layout_padded(buf).ok();
    let has_avbf = avbf_layout.is_some();
    let ramdisk_start = PAGE_SIZE_4K as usize;
    let ramdisk_end = ramdisk_start + (ramdisk_sz as usize);
    if ramdisk_end > buf.len() {
        return Err(BootImgError::header(
            label,
            format!(
                "Boot Header ramdisk_size ({ramdisk_sz}) exceeds buffer length ({})",
                buf.len()
            ),
        ));
    }
    if let Some((_, _, vb_start, _)) = avbf_layout
        && ramdisk_end > vb_start
    {
        return Err(BootImgError::header(
            label,
            "ramdisk extends into AVB footer metadata",
        ));
    }

    let cpio_bytes = lz4_legacy_decompress(
        &buf[ramdisk_start..ramdisk_end],
        MAX_RAMDISK_UNCOMPRESSED_BYTES,
    )?;
    let entries = parse_cpio_newc(&cpio_bytes)?;
    Ok((ramdisk_sz, has_avbf, entries))
}

pub fn read_existing_hash_desc(buf: &[u8]) -> Option<AvbHashDescInfo> {
    let (_, _, vb_start, vb_end) = parse_avb_footer_layout_padded(buf).ok()?;
    let sections = parse_avb_sections(&buf[vb_start..vb_end]).ok()?;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Ok(Some((tag, nbf, desc))) = iter.next_desc() {
        if tag == AVB_TAG_HASH_DESC
            && let Some(info) = parse_hash_desc_entry(tag, nbf, desc)
        {
            return Some(info);
        }
    }
    None
}

pub fn verify_boot_v4_avbf_footer(
    buf: &[u8],
    ramdisk_sz: u32,
    label: &str,
) -> BootImgResult<Option<AvbHashDescInfo>> {
    if let Ok((_, orig_img_sz, vb_start, vb_end)) = parse_avb_footer_layout_padded(buf) {
        let ramdisk_end = PAGE_SIZE_4K + u64::from(ramdisk_sz);
        if orig_img_sz < ramdisk_end || (orig_img_sz as usize) > vb_start {
            return Err(BootImgError::header(
                label,
                "inconsistent AVBf original_image_size",
            ));
        }
        let desc = read_existing_hash_desc(buf).ok_or_else(|| {
            BootImgError::header(label, "missing HASH descriptor inside AVBf footer")
        })?;
        if desc.image_size != orig_img_sz {
            return Err(BootImgError::header(
                label,
                "AVBf image_size does not match HASH descriptor",
            ));
        }
        parse_avb_sections(&buf[vb_start..vb_end]).map_err(|source| BootImgError::Avb {
            label: label.to_owned(),
            source,
        })?;
        let computed = sha256_pair(&desc.salt, &buf[..orig_img_sz as usize]);
        if !ct_eq(&computed, &desc.digest) {
            return Err(BootImgError::header(
                label,
                "AVBf digest verification failed",
            ));
        }
        return Ok(Some(desc));
    }

    Ok(None)
}

pub fn verify_init_boot_buf(
    buf: &[u8],
    expected_init: Option<&[u8]>,
    expected_stock_init: Option<&[u8]>,
    label: &str,
) -> BootImgResult<Option<AvbHashDescInfo>> {
    let (ramdisk_sz, _has_avbf, entries) = decode_init_boot_cpio(buf, label)?;
    let init_ent = entries
        .iter()
        .find(|e| e.name == "init")
        .ok_or_else(|| BootImgError::header(label, "missing /init in finalized ramdisk"))?;
    if !is_regular_executable(init_ent) {
        return Err(BootImgError::header(
            label,
            "finalized /init is not a regular executable file",
        ));
    }
    if let Some(want_init) = expected_init
        && init_ent.data != want_init
    {
        return Err(BootImgError::header(
            label,
            "finalized /init payload mismatch",
        ));
    }
    let stock_ent = entries.iter().find(|entry| entry.name == "init.stock");
    if let Some(entry) = stock_ent
        && !is_regular_executable(entry)
    {
        return Err(BootImgError::header(
            label,
            "finalized /init.stock is not a regular executable file",
        ));
    }
    if let Some(want_stock) = expected_stock_init {
        let stock_ent = stock_ent.ok_or_else(|| {
            BootImgError::header(label, "missing /init.stock in finalized ramdisk")
        })?;
        if stock_ent.data != want_stock {
            return Err(BootImgError::header(
                label,
                "finalized /init.stock payload mismatch",
            ));
        }
    }

    verify_boot_v4_avbf_footer(buf, ramdisk_sz, label)
}

pub fn inspect_init_boot_buf(buf: &[u8], label: &str) -> BootImgResult<InitBootInspectState> {
    let (ramdisk_size, has_avb_footer, entries) = decode_init_boot_cpio(buf, label)?;
    let cur_init_sz = entries
        .iter()
        .find(|e| e.name == "init")
        .map_or(0, |e| e.data.len() as u32);
    if let Some(stock) = entries.iter().find(|e| e.name == "init.stock") {
        Ok(InitBootInspectState::QHenInitInstalled {
            ramdisk_size,
            qhen_init_size: cur_init_sz,
            stock_init_size: stock.data.len() as u32,
            has_avb_footer,
        })
    } else {
        Ok(InitBootInspectState::Stock {
            ramdisk_size,
            init_size: cur_init_sz,
            has_avb_footer,
        })
    }
}

/// AVBf hash footer parameters for repacking a Boot Header v4 image in memory.
#[cfg(feature = "sign")]
pub struct BootV4FooterSpec<'a> {
    pub template: &'a AvbHashDescInfo,
    pub extra_descs: &'a [u8],
    pub orig_container_end: Option<usize>,
    /// Sign the AVBf footer with the embedded AOSP testkey_rsa4096 when true; otherwise unsigned.
    pub sign_with_testkey: bool,
    pub rollback_index: u64,
}

#[cfg(feature = "sign")]
fn apply_boot_target_layout(
    buf: &mut Vec<u8>,
    min_bytes: usize,
    fixed_partition: bool,
    label: &str,
) -> BootImgResult<()> {
    if !fixed_partition {
        buf.resize(min_bytes, 0);
        return Ok(());
    }
    if min_bytes > buf.len() {
        return Err(BootImgError::TooLarge {
            label: label.to_owned(),
            needed: min_bytes,
            capacity: buf.len(),
        });
    }
    Ok(())
}

/// Writes lz4_out after the 4 KiB Boot Header v4 page and updates ramdisk_size.
///
/// Zeroes everything past the header page so stale ramdisk, signature, or footer bytes cannot
/// leak into the hashed AVB payload, and clears signature_size because any embedded stock boot
/// signature is invalidated by modifying the ramdisk (images are authenticated via AVB instead).
#[cfg(feature = "sign")]
pub fn write_boot_v4_ramdisk_buf(buf: &mut [u8], lz4_out: &[u8], ramdisk_sz: u32) {
    let header_page = PAGE_SIZE_4K as usize;
    buf[header_page..].fill(0);
    buf[header_page..header_page + lz4_out.len()].copy_from_slice(lz4_out);
    write_u32_le(buf, BOOT_HDR_RAMDISK_SIZE_OFF, ramdisk_sz);
    write_u32_le(buf, BOOT_HDR_SIGNATURE_SIZE_OFF, 0);
}

/// Serializes entries into a 070701 CPIO archive, compresses it with LZ4 legacy framing, resizes
/// or capacity-checks buf while preserving its first 4 KiB Boot Header v4 page, writes the new
/// ramdisk, and optionally writes (and RSA-signs) an AVBf hash footer.
///
/// Consumes entries so the unpacked ramdisk is freed before LZ4 compression allocates its output.
/// When footer is None and fixed_partition is false, buf is sized to the 4 KiB-aligned unfootered
/// image so callers can attach a custom footer afterward.
#[cfg(feature = "sign")]
pub fn repack_boot_v4_ramdisk(
    buf: &mut Vec<u8>,
    entries: Vec<CpioEntry>,
    fixed_partition: bool,
    footer: Option<&BootV4FooterSpec<'_>>,
    label: &str,
) -> BootImgResult<(u32, Option<AvbHashDescInfo>)> {
    if buf.len() < PAGE_SIZE_4K as usize {
        return Err(BootImgError::header(
            label,
            "image smaller than 4 KiB Boot Header v4 page",
        ));
    }
    let cpio_out = build_cpio_newc(&entries)?;
    drop(entries);
    let lz4_out = lz4_legacy_compress(&cpio_out)?;
    drop(cpio_out);

    let ramdisk_sz = u32::try_from(lz4_out.len())
        .map_err(|_| BootImgError::Lz4("compressed ramdisk size exceeds u32".into()))?;
    let new_img_sz = round_up_u64(PAGE_SIZE_4K + u64::from(ramdisk_sz), AVB_BLOCK_SIZE);

    let Some(spec) = footer else {
        let min_buf_bytes = usize::try_from(new_img_sz)
            .map_err(|_| BootImgError::header(label, "boot image buffer size overflow"))?;
        apply_boot_target_layout(buf, min_buf_bytes, fixed_partition, label)?;
        write_boot_v4_ramdisk_buf(buf, &lz4_out, ramdisk_sz);
        return Ok((ramdisk_sz, None));
    };

    let map_avb = |source| BootImgError::Avb {
        label: label.to_owned(),
        source,
    };
    let footer_reserve = avb_estimate_footer_reserve_bytes(
        spec.template.partition_name.len(),
        spec.template.salt.len(),
        spec.extra_descs.len(),
        spec.sign_with_testkey,
    )
    .map_err(map_avb)?;
    let min_buf_bytes = usize::try_from(new_img_sz)
        .ok()
        .and_then(|size| size.checked_add(footer_reserve))
        .ok_or_else(|| BootImgError::header(label, "boot image buffer size overflow"))?;
    apply_boot_target_layout(buf, min_buf_bytes, fixed_partition, label)?;

    // Preserve an existing shorter zero-padded container for unsigned fixed-partition footers;
    // signed chained footers always land at the partition tail where libavb reads the AVBf block.
    let target_end = spec
        .orig_container_end
        .filter(|&orig_end| {
            fixed_partition
                && !spec.sign_with_testkey
                && min_buf_bytes <= orig_end
                && orig_end <= buf.len()
        })
        .unwrap_or(buf.len());

    write_boot_v4_ramdisk_buf(buf, &lz4_out, ramdisk_sz);

    let mut updated_desc = avb_update_hash_footer_preserving_in_buf(
        &mut buf[..target_end],
        new_img_sz,
        &spec.template.partition_name,
        &spec.template.salt,
        spec.template.flags,
        spec.extra_descs,
    )
    .map_err(map_avb)?;

    if spec.sign_with_testkey {
        let key = AvbSigningKey::aosp_testkey_rsa4096().map_err(map_avb)?;
        avb_resign_avbf_footer_with_key_in_buf(
            &mut buf[..target_end],
            &spec.template.partition_name,
            spec.rollback_index,
            &key,
        )
        .map_err(map_avb)?;
        updated_desc = read_existing_hash_desc(&buf[..target_end])
            .ok_or_else(|| BootImgError::header(label, "signed AVBf missing HASH descriptor"))?;
    }
    Ok((ramdisk_sz, Some(updated_desc)))
}

#[cfg(feature = "sign")]
#[cfg(feature = "sign")]
pub struct DecodedInitBoot {
    pub orig_container_end: Option<usize>,
    pub existing_hash: Option<AvbHashDescInfo>,
    pub extra_descs: Vec<u8>,
    pub entries: Vec<CpioEntry>,
}

#[cfg(feature = "sign")]
pub fn decode_init_boot_for_repack(buf: &[u8], label: &str) -> BootImgResult<DecodedInitBoot> {
    let orig_container_end = parse_avb_footer_layout_padded(buf)
        .ok()
        .map(|(end, _, _, _)| end);
    let existing_hash = read_existing_hash_desc(buf);
    let extra_descs = existing_hash
        .as_ref()
        .map(|desc| read_existing_non_hash_descs(buf, &desc.partition_name))
        .unwrap_or_default();
    let (_, has_avbf, entries) = decode_init_boot_cpio(buf, label)?;
    if has_avbf && existing_hash.is_none() {
        return Err(BootImgError::header(
            label,
            "AVBf footer lacks a readable HASH descriptor",
        ));
    }
    Ok(DecodedInitBoot {
        orig_container_end,
        existing_hash,
        extra_descs,
        entries,
    })
}

#[cfg(feature = "sign")]
fn finalize_init_boot_buf(
    buf: &mut Vec<u8>,
    decoded: DecodedInitBoot,
    fixed_partition: bool,
    expected_init: &[u8],
    expected_stock: Option<&[u8]>,
    label: &str,
) -> BootImgResult<(u32, Option<AvbHashDescInfo>)> {
    let footer = decoded
        .existing_hash
        .as_ref()
        .map(|template| BootV4FooterSpec {
            template,
            extra_descs: &decoded.extra_descs,
            orig_container_end: decoded.orig_container_end,
            sign_with_testkey: false,
            rollback_index: 0,
        });
    let (ramdisk_sz, updated_desc) = repack_boot_v4_ramdisk(
        buf,
        decoded.entries,
        fixed_partition,
        footer.as_ref(),
        label,
    )?;
    let verified_desc = verify_init_boot_buf(buf, Some(expected_init), expected_stock, label)?;
    if let Some(ref expected_desc) = updated_desc {
        let actual_desc = verified_desc
            .ok_or_else(|| BootImgError::header(label, "AVBf footer missing after repack"))?;
        if &actual_desc != expected_desc {
            return Err(BootImgError::header(
                label,
                "AVBf descriptor mismatch after repack",
            ));
        }
    }
    Ok((ramdisk_sz, updated_desc))
}

/// Installs init_bin as /init inside an init_boot image while preserving stock /init as
/// /init.stock so the early-boot PID 1 shim runs first (for example to intercept Volume Up for
/// direct recovery boot) and hands off cleanly to /init.stock on normal boot.
#[cfg(feature = "sign")]
pub fn patch_init_boot_buf(
    buf: &mut Vec<u8>,
    init_bin: &[u8],
    fixed_partition: bool,
    label: &str,
) -> BootImgResult<(PatchMode, u32, Option<AvbHashDescInfo>)> {
    let mut decoded = decode_init_boot_for_repack(buf, label)?;
    let mode = patch_cpio_entries(&mut decoded.entries, init_bin)?;
    let stock_bytes = decoded
        .entries
        .iter()
        .find(|entry| entry.name == "init.stock")
        .map(|entry| entry.data.clone())
        .ok_or_else(|| BootImgError::InvalidCpio("missing /init.stock after patching".into()))?;
    let (new_ramdisk_sz, updated_desc) = finalize_init_boot_buf(
        buf,
        decoded,
        fixed_partition,
        init_bin,
        Some(&stock_bytes),
        label,
    )?;
    Ok((mode, new_ramdisk_sz, updated_desc))
}

/// Restores /init.stock back to /init inside an init_boot image and refreshes its AVBf footer.
#[cfg(feature = "sign")]
pub fn restore_init_boot_buf(
    buf: &mut Vec<u8>,
    fixed_partition: bool,
    label: &str,
) -> BootImgResult<(u32, Option<AvbHashDescInfo>)> {
    let mut decoded = decode_init_boot_for_repack(buf, label)?;
    restore_cpio_entries(&mut decoded.entries)?;
    let restored_init = decoded
        .entries
        .iter()
        .find(|entry| entry.name == "init")
        .map(|entry| entry.data.clone())
        .ok_or_else(|| BootImgError::InvalidCpio("missing restored /init bytes".into()))?;
    finalize_init_boot_buf(buf, decoded, fixed_partition, &restored_init, None, label)
}
