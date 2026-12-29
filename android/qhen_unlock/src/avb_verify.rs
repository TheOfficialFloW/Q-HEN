//! Shared cold-readback AVB 1.x chain verification across GPT partitions and super LP
//! metadata for all qhen_unlock platform backends.

use std::collections::BTreeSet;
use std::fs::File;

use qhen_avb::{
    AVB_FOOTER_SIZE, AVB_IMAGE_MAGIC, AvbChainDescInfo, AvbHashDescInfo, AvbHashtreeDescInfo,
    ct_eq, parse_avb_footer_layout, parse_avb_footer_trailer, parse_avb_header_info,
    parse_vbmeta_chain_descs, parse_vbmeta_hash_descs, parse_vbmeta_hashtree_descs,
    read_vbmeta_pubkey, read_vbmeta_rollback_index_location, sha256_fd_range_salted,
    verify_vbmeta_blob_with_avbpubkey,
};
use qhen_bootimg::read_existing_hash_desc;
use qhen_gpt::{BootSlot, LoadedGpt};
use qhen_lp::{
    LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR, ParsedLpMetadata, lp_find_partition,
    lp_parse_metadata_at, lp_parse_slot_metadata_at, lp_partition_size_bytes, lp_read_geometry_at,
};
use qhen_sys::{drop_page_cache, format_size, pread_full};

use crate::common::{MAX_INIT_BOOT_BYTES, MAX_VBMETA_BYTES};

/// Read-only access to named GPT partitions and super for cold AVB chain verification.
pub trait AvbPartitionSource {
    /// Returns (backing_file, byte_offset, byte_length) for GPT partition name, if present.
    fn lookup_partition(&self, name: &str) -> Option<(&File, u64, u64)>;

    /// Returns (backing_file, byte_offset, byte_length) for super, if present.
    fn lookup_super(&self) -> Option<(&File, u64, u64)> {
        self.lookup_partition("super")
    }
}

impl AvbPartitionSource for (&LoadedGpt, &File) {
    fn lookup_partition(&self, name: &str) -> Option<(&File, u64, u64)> {
        let (gpt, file) = *self;
        let idx = gpt.find_entry_by_name(name)?;
        let (offset, bytes) = gpt.entry_byte_range(idx)?;
        Some((file, offset, bytes))
    }
}

/// Expected signing key and rollback index for a single chained partition.
pub struct ExpectedChain<'a> {
    pub partition_name: &'a str,
    pub pubkey: &'a [u8],
    pub rollback_index: Option<u64>,
}

/// Verification policy supplied to verify_slot_avb_chain.
pub struct AvbVerifyPolicy<'a> {
    /// Required top-level vbmeta public key, or None to verify against its embedded key.
    pub expected_top_pubkey: Option<&'a [u8]>,
    pub expected_top_rollback: Option<u64>,
    pub expected_chains: &'a [ExpectedChain<'a>],
    /// Require both primary and backup super LP metadata copies for the slot to parse identically.
    pub require_super_backup_match: bool,
}

/// Counts captured by a successful cold AVB verification pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSlotAvb {
    pub top_pubkey_sha256_hex: String,
    pub top_rollback_index: u64,
    pub chain_rollbacks: Vec<(String, u64)>,
    pub hash_count: usize,
    pub chain_count: usize,
    pub hashtree_count: usize,
}

fn read_source_part_cold(
    source: &dyn AvbPartitionSource,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let (file, offset, bytes) = source
        .lookup_partition(name)
        .ok_or_else(|| format!("Missing {name}"))?;
    if bytes == 0 || bytes > max_bytes {
        return Err(format!(
            "{name}: unexpected partition size {}",
            format_size(bytes)
        ));
    }
    drop_page_cache(file, offset, bytes);
    let mut buf = vec![0_u8; bytes as usize];
    pread_full(file, &mut buf, offset)
        .map_err(|err| format!("Failed reading {name} (errno {err})"))?;
    Ok(buf)
}

fn verify_vbmeta_header_and_sig(
    blob: &[u8],
    expected_pubkey: Option<&[u8]>,
    expected_rollback: Option<u64>,
    label: &str,
) -> Result<(u64, String), String> {
    let pubkey = match expected_pubkey {
        Some(key) => key,
        None => read_vbmeta_pubkey(blob)
            .map_err(|err| format!("{label}: missing embedded AVB public key: {err}"))?,
    };
    verify_vbmeta_blob_with_avbpubkey(blob, pubkey)
        .map_err(|err| format!("{label}: AVB signature verification failed: {err}"))?;
    let info = parse_avb_header_info(blob)
        .map_err(|err| format!("{label}: unreadable AVB header: {err}"))?;
    if info.flags != 0 {
        return Err(format!(
            "{label}: unexpected non-zero AVB flags ({})",
            info.flags
        ));
    }
    let rbloc = read_vbmeta_rollback_index_location(blob)
        .map_err(|err| format!("{label}: unreadable rollback_index_location: {err}"))?;
    if rbloc != 0 {
        return Err(format!(
            "{label}: unexpected rollback_index_location ({rbloc}; expected 0)"
        ));
    }
    if let Some(want_rb) = expected_rollback
        && info.rollback_index != want_rb
    {
        return Err(format!(
            "{label}: rollback_index mismatch (got {}, expected {want_rb})",
            info.rollback_index
        ));
    }
    Ok((info.rollback_index, info.pubkey_sha256_hex))
}

fn verify_hash_descriptor_cold(
    source: &dyn AvbPartitionSource,
    slot: BootSlot,
    desc: &AvbHashDescInfo,
    owner_label: &str,
) -> Result<(), String> {
    if desc.hash_algorithm != "sha256" {
        return Err(format!(
            "{owner_label}: unsupported hash algorithm '{}' for {}",
            desc.hash_algorithm, desc.partition_name
        ));
    }
    let part_name = slot.partition_name(&desc.partition_name);
    let (file, offset, bytes) = source
        .lookup_partition(&part_name)
        .ok_or_else(|| format!("{owner_label}: references missing partition {part_name}"))?;
    if desc.image_size == 0 || desc.image_size > bytes {
        return Err(format!(
            "{owner_label}: HASH {part_name} image_size ({}) exceeds partition ({bytes})",
            desc.image_size
        ));
    }
    drop_page_cache(file, offset, desc.image_size);
    let digest = sha256_fd_range_salted(file, &desc.salt, offset, desc.image_size)
        .map_err(|err| format!("{owner_label}: failed hashing {part_name} (errno {err})"))?;
    if !ct_eq(&digest, &desc.digest) {
        return Err(format!(
            "{owner_label}: cold SHA-256 digest mismatch for {part_name}"
        ));
    }
    Ok(())
}

fn verify_footer_chained_part_cold(
    file: &File,
    offset: u64,
    part_bytes: u64,
    part_name: &str,
    chain: &AvbChainDescInfo,
    expected_rollback: Option<u64>,
) -> Result<(usize, u64), String> {
    // Read only the trailing 64-byte AVBf header, then the footer AVB0 blob, and stream the image.
    let footer_size = AVB_FOOTER_SIZE as u64;
    let footer_off = offset
        .checked_add(
            part_bytes
                .checked_sub(footer_size)
                .ok_or_else(|| format!("{part_name}: partition smaller than AVBf footer"))?,
        )
        .ok_or_else(|| format!("{part_name}: footer offset overflow"))?;
    drop_page_cache(file, footer_off, footer_size);
    let mut trailer_buf = [0_u8; AVB_FOOTER_SIZE];
    pread_full(file, &mut trailer_buf, footer_off)
        .map_err(|err| format!("{part_name}: failed reading AVBf trailer (errno {err})"))?;

    let trailer = parse_avb_footer_trailer(&trailer_buf, part_bytes)
        .map_err(|err| format!("{part_name}: invalid AVBf trailer: {err}"))?;
    if trailer.vbmeta_size == 0 || trailer.vbmeta_size > MAX_VBMETA_BYTES {
        return Err(format!(
            "{part_name}: invalid AVBf vbmeta_size ({})",
            trailer.vbmeta_size
        ));
    }
    let vb_abs = offset
        .checked_add(trailer.vbmeta_offset)
        .ok_or_else(|| format!("{part_name}: AVBf vbmeta offset overflow"))?;
    drop_page_cache(file, vb_abs, trailer.vbmeta_size);
    let mut vb_buf = vec![0_u8; trailer.vbmeta_size as usize];
    pread_full(file, &mut vb_buf, vb_abs)
        .map_err(|err| format!("{part_name}: failed reading AVBf vbmeta (errno {err})"))?;

    let (chain_rb, _) = verify_vbmeta_header_and_sig(
        &vb_buf,
        Some(&chain.public_key),
        expected_rollback,
        part_name,
    )?;

    let nested_chains = parse_vbmeta_chain_descs(&vb_buf)
        .map_err(|err| format!("{part_name}: failed parsing chains: {err}"))?;
    if !nested_chains.is_empty() {
        return Err(format!(
            "{part_name}: unexpected nested chain descriptor in AVBf footer"
        ));
    }
    let hashes = parse_vbmeta_hash_descs(&vb_buf)
        .map_err(|err| format!("{part_name}: failed parsing HASH descriptors: {err}"))?;
    if hashes.len() != 1 {
        return Err(format!(
            "{part_name}: expected 1 HASH descriptor in AVBf footer (found {})",
            hashes.len()
        ));
    }
    let desc = &hashes[0];
    if desc.partition_name != chain.partition_name {
        return Err(format!(
            "{part_name}: unexpected HASH descriptor for '{}'",
            desc.partition_name
        ));
    }
    if desc.hash_algorithm != "sha256" || desc.image_size != trailer.original_image_size {
        return Err(format!(
            "{part_name}: AVBf HASH descriptor disagrees with trailer size/algorithm"
        ));
    }
    drop_page_cache(file, offset, desc.image_size);
    let digest = sha256_fd_range_salted(file, &desc.salt, offset, desc.image_size)
        .map_err(|err| format!("{part_name}: failed hashing payload (errno {err})"))?;
    if !ct_eq(&digest, &desc.digest) {
        return Err(format!("{part_name}: cold AVBf payload SHA-256 mismatch"));
    }
    Ok((1, chain_rb))
}

fn verify_hashtree_fits_super(
    meta: &ParsedLpMetadata,
    super_bytes: u64,
    slot: BootSlot,
    tree: &AvbHashtreeDescInfo,
) -> Result<(), String> {
    let part_name = slot.partition_name(&tree.partition_name);
    let (_, part) = lp_find_partition(meta, &part_name)
        .ok_or_else(|| format!("super LP slot {slot} missing hashtree partition {part_name}"))?;
    if part.num_extents == 0 {
        return Err(format!(
            "super LP slot {slot} partition {part_name} is empty (0 B)"
        ));
    }
    let part_bytes = lp_partition_size_bytes(meta, part);
    let tree_end = tree
        .tree_offset
        .checked_add(tree.tree_size)
        .ok_or_else(|| format!("HASHTREE {part_name}: tree range overflow"))?;
    if tree.image_size > part_bytes || tree_end > part_bytes {
        return Err(format!(
            "HASHTREE {part_name} exceeds logical partition size ({part_bytes} B)"
        ));
    }
    if tree.fec_size > 0 {
        let fec_end = tree
            .fec_offset
            .checked_add(tree.fec_size)
            .ok_or_else(|| format!("HASHTREE {part_name}: FEC range overflow"))?;
        if fec_end > part_bytes {
            return Err(format!(
                "HASHTREE {part_name} FEC region exceeds logical partition size ({part_bytes} B)"
            ));
        }
    }
    let bdev = meta
        .block_devices
        .first()
        .ok_or_else(|| format!("super LP slot {slot} metadata has no block device entries"))?;
    let limit_sec = bdev.size.min(super_bytes) / LP_SECTOR_SIZE;
    let start = part.first_extent_index as usize;
    let extents = start
        .checked_add(part.num_extents as usize)
        .and_then(|end| meta.extents.get(start..end))
        .ok_or_else(|| format!("super {part_name}: extent index slice out of bounds"))?;
    for ext in extents {
        let ext_end = ext
            .target_data
            .checked_add(ext.num_sectors)
            .ok_or_else(|| format!("super {part_name}: extent overflow"))?;
        if ext.target_type != LP_TARGET_TYPE_LINEAR
            || ext.target_source != 0
            || ext.num_sectors == 0
            || ext.target_data < bdev.first_logical_sector
            || ext_end > limit_sec
        {
            return Err(format!("super {part_name}: extent out of bounds"));
        }
    }
    Ok(())
}

/// Confirms init_boot's AVBf footer is present and matches vbmeta's HASH entry.
fn verify_init_boot_footer_matches_desc(
    source: &dyn AvbPartitionSource,
    slot: BootSlot,
    vb_desc: &AvbHashDescInfo,
) -> Result<(), String> {
    let part_name = slot.partition_name("init_boot");
    let buf = read_source_part_cold(source, &part_name, MAX_INIT_BOOT_BYTES)?;
    parse_avb_footer_layout(&buf)
        .map_err(|err| format!("{part_name}: missing or invalid AVBf footer: {err}"))?;
    let footer_desc = read_existing_hash_desc(&buf)
        .ok_or_else(|| format!("{part_name}: unreadable HASH descriptor in AVBf footer"))?;
    if &footer_desc != vb_desc {
        return Err(format!(
            "{part_name}: AVBf footer HASH descriptor disagrees with vbmeta"
        ));
    }
    Ok(())
}

/// Cold-verifies vbmeta for the given slot, every inline HASH descriptor, every CHAIN_PARTITION
/// signature and payload/nested hash, and verifies every HASHTREE descriptor fits inside
/// super's committed LP metadata for the slot.
pub fn verify_slot_avb_chain(
    source: &dyn AvbPartitionSource,
    slot: BootSlot,
    policy: &AvbVerifyPolicy<'_>,
) -> Result<VerifiedSlotAvb, String> {
    let vb_name = slot.partition_name("vbmeta");
    let vb_buf = read_source_part_cold(source, &vb_name, MAX_VBMETA_BYTES)?;
    let (top_rb, top_pubkey_sha256_hex) = verify_vbmeta_header_and_sig(
        &vb_buf,
        policy.expected_top_pubkey,
        policy.expected_top_rollback,
        &vb_name,
    )?;

    let mut hash_count = 0_usize;
    let mut seen_hashes = BTreeSet::new();
    for desc in parse_vbmeta_hash_descs(&vb_buf)
        .map_err(|err| format!("{vb_name}: failed parsing HASH descriptors: {err}"))?
    {
        if !seen_hashes.insert(desc.partition_name.clone()) {
            return Err(format!(
                "{vb_name}: duplicate HASH descriptor for {}",
                desc.partition_name
            ));
        }
        verify_hash_descriptor_cold(source, slot, &desc, &vb_name)?;
        if desc.partition_name == "init_boot" {
            verify_init_boot_footer_matches_desc(source, slot, &desc)?;
        }
        hash_count += 1;
    }

    let mut hashtrees = parse_vbmeta_hashtree_descs(&vb_buf)
        .map_err(|err| format!("{vb_name}: failed parsing HASHTREE descriptors: {err}"))?;

    let chains = parse_vbmeta_chain_descs(&vb_buf)
        .map_err(|err| format!("{vb_name}: failed parsing CHAIN descriptors: {err}"))?;
    let mut seen_chains = BTreeSet::new();
    let mut chain_rollbacks = Vec::with_capacity(chains.len());
    for chain in &chains {
        if !seen_chains.insert(chain.partition_name.clone()) {
            return Err(format!(
                "{vb_name}: duplicate CHAIN descriptor for {}",
                chain.partition_name
            ));
        }
        let expected = policy
            .expected_chains
            .iter()
            .find(|item| item.partition_name == chain.partition_name);
        if let Some(exp) = expected
            && !ct_eq(&chain.public_key, exp.pubkey)
        {
            return Err(format!(
                "{vb_name}: CHAIN {} public key does not match expected key",
                chain.partition_name
            ));
        }
        let exp_rb = expected.and_then(|item| item.rollback_index);
        let chained_name = slot.partition_name(&chain.partition_name);
        let (chained_file, chained_offset, chained_bytes) = source
            .lookup_partition(&chained_name)
            .ok_or_else(|| format!("{vb_name}: chained partition {chained_name} missing"))?;

        let mut magic = [0_u8; 4];
        drop_page_cache(chained_file, chained_offset, magic.len() as u64);
        pread_full(chained_file, &mut magic, chained_offset)
            .map_err(|err| format!("{chained_name}: failed reading magic (errno {err})"))?;

        let expect_standalone = chain.partition_name.starts_with("vbmeta");
        if expect_standalone {
            if &magic != AVB_IMAGE_MAGIC {
                return Err(format!("{chained_name}: expected standalone AVB0 header"));
            }
            let chained_vb = read_source_part_cold(source, &chained_name, MAX_VBMETA_BYTES)?;
            let (chain_rb, _) = verify_vbmeta_header_and_sig(
                &chained_vb,
                Some(&chain.public_key),
                exp_rb,
                &chained_name,
            )?;
            chain_rollbacks.push((chain.partition_name.clone(), chain_rb));
            let nested_chains = parse_vbmeta_chain_descs(&chained_vb)
                .map_err(|err| format!("{chained_name}: failed parsing chains: {err}"))?;
            if !nested_chains.is_empty() {
                return Err(format!(
                    "{chained_name}: unexpected nested CHAIN descriptor"
                ));
            }
            let mut seen_nested = BTreeSet::new();
            for desc in parse_vbmeta_hash_descs(&chained_vb)
                .map_err(|err| format!("{chained_name}: failed parsing HASH descriptors: {err}"))?
            {
                if !seen_nested.insert(desc.partition_name.clone()) {
                    return Err(format!(
                        "{chained_name}: duplicate HASH descriptor for {}",
                        desc.partition_name
                    ));
                }
                verify_hash_descriptor_cold(source, slot, &desc, &chained_name)?;
                hash_count += 1;
            }
            let nested = parse_vbmeta_hashtree_descs(&chained_vb).map_err(|err| {
                format!("{chained_name}: failed parsing HASHTREE descriptors: {err}")
            })?;
            hashtrees.extend(nested);
        } else {
            let (footer_hashes, chain_rb) = verify_footer_chained_part_cold(
                chained_file,
                chained_offset,
                chained_bytes,
                &chained_name,
                chain,
                exp_rb,
            )?;
            hash_count += footer_hashes;
            chain_rollbacks.push((chain.partition_name.clone(), chain_rb));
        }
    }

    for exp in policy.expected_chains {
        if !seen_chains.contains(exp.partition_name) {
            return Err(format!(
                "{vb_name}: missing expected CHAIN descriptor for {}",
                exp.partition_name
            ));
        }
    }

    if !hashtrees.is_empty() {
        let (super_file, super_offset, super_bytes) = source
            .lookup_super()
            .ok_or_else(|| "Missing super partition for HASHTREE verification".to_owned())?;
        let geom = lp_read_geometry_at(super_file, super_offset)
            .map_err(|err| format!("Failed reading super LP geometry: {err}"))?;
        let meta_pri = super_offset + geom.primary_meta_offset(slot);
        let meta_bak = super_offset + geom.backup_meta_offset(slot);
        let max_sz = u64::from(geom.metadata_max_size);
        drop_page_cache(super_file, meta_pri, max_sz);
        drop_page_cache(super_file, meta_bak, max_sz);
        let lp_meta = if policy.require_super_backup_match {
            let pri = lp_parse_metadata_at(super_file, &geom, meta_pri).map_err(|err| {
                format!("Failed reading primary super LP metadata for slot {slot}: {err}")
            })?;
            let bak = lp_parse_metadata_at(super_file, &geom, meta_bak).map_err(|err| {
                format!("Failed reading backup super LP metadata for slot {slot}: {err}")
            })?;
            if pri != bak {
                return Err(format!(
                    "Primary and backup super LP metadata differ for slot {slot}"
                ));
            }
            pri
        } else {
            lp_parse_slot_metadata_at(super_file, super_offset, &geom, slot)
                .map_err(|err| format!("Failed reading super LP metadata for slot {slot}: {err}"))?
        };
        for tree in &hashtrees {
            verify_hashtree_fits_super(&lp_meta, super_bytes, slot, tree)?;
        }
    }

    Ok(VerifiedSlotAvb {
        top_pubkey_sha256_hex,
        top_rollback_index: top_rb,
        chain_rollbacks,
        hash_count,
        chain_count: chains.len(),
        hashtree_count: hashtrees.len(),
    })
}
