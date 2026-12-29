//! AVB0 header, section slicing, descriptor lookups, and AVBf footer layout parsing.

use qhen_sys::{read_be32, read_be64, round_up_u64, write_be32, write_be64};

use crate::desc::{
    AvbChainDescInfo, AvbDescIter, AvbHashDescInfo, AvbHashtreeDescInfo, parse_chain_desc_entry,
    parse_hash_desc_entry, parse_hashtree_desc_entry,
};
use crate::error::{AvbError, AvbResult};
use crate::{
    AVB_BLOCK_SIZE, AVB_FOOTER_MAGIC, AVB_FOOTER_SIZE, AVB_HEADER_SIZE, AVB_IMAGE_MAGIC,
    AVB_TAG_CHAIN_PARTITION_DESC, AVB_TAG_HASH_DESC, AVB_TAG_HASHTREE_DESC, hex_encode, sha256_mem,
};

pub struct AvbSections<'a> {
    pub auth: &'a [u8],
    pub aux: &'a [u8],
    pub descs: &'a [u8],
    pub alg_type: u32,
    pub rollback: u64,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct AvbHeaderInfo {
    pub release_string: String,
    pub rollback_index: u64,
    pub flags: u32,
    pub alg_type: u32,
    pub pubkey_sha256_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvbFooterTrailer {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

#[derive(Clone, Debug)]
pub struct AvbFooterInfo {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub header: AvbHeaderInfo,
}

pub fn parse_avb_sections(blob: &[u8]) -> AvbResult<AvbSections<'_>> {
    if blob.len() < AVB_HEADER_SIZE || &blob[..4] != AVB_IMAGE_MAGIC {
        return Err(AvbError::InvalidArg);
    }
    let auth_sz = usize::try_from(read_be64(blob, 12)).map_err(|_| AvbError::InvalidArg)?;
    let aux_sz = usize::try_from(read_be64(blob, 20)).map_err(|_| AvbError::InvalidArg)?;
    let alg_type = read_be32(blob, 28);
    let desc_off = usize::try_from(read_be64(blob, 96)).map_err(|_| AvbError::InvalidArg)?;
    let desc_sz = usize::try_from(read_be64(blob, 104)).map_err(|_| AvbError::InvalidArg)?;
    let rollback = read_be64(blob, 112);
    let flags = read_be32(blob, 120);

    let aux_start = AVB_HEADER_SIZE
        .checked_add(auth_sz)
        .ok_or(AvbError::InvalidArg)?;
    let total_len = aux_start.checked_add(aux_sz).ok_or(AvbError::InvalidArg)?;
    let desc_end = desc_off.checked_add(desc_sz).ok_or(AvbError::InvalidArg)?;
    if total_len > blob.len() || desc_end > aux_sz {
        return Err(AvbError::InvalidArg);
    }

    let auth = &blob[AVB_HEADER_SIZE..aux_start];
    let aux = &blob[aux_start..total_len];
    let descs = &aux[desc_off..desc_end];
    Ok(AvbSections {
        auth,
        aux,
        descs,
        alg_type,
        rollback,
        flags,
    })
}

fn parse_avb_header_info_inner(vb_buf: &[u8], require_pubkey: bool) -> AvbResult<AvbHeaderInfo> {
    let sections = parse_avb_sections(vb_buf)?;
    let pk_off = usize::try_from(read_be64(vb_buf, 64)).map_err(|_| AvbError::CorruptData)?;
    let pk_sz = usize::try_from(read_be64(vb_buf, 72)).map_err(|_| AvbError::CorruptData)?;
    let pk_end = pk_off.checked_add(pk_sz).ok_or(AvbError::CorruptData)?;
    if pk_end > sections.aux.len() || ((require_pubkey || sections.alg_type != 0) && pk_sz == 0) {
        return Err(AvbError::CorruptData);
    }

    let pubkey_sha256_hex = if pk_sz > 0 {
        hex_encode(&sha256_mem(&sections.aux[pk_off..pk_end]))
    } else {
        String::new()
    };
    let rel = &vb_buf[128..176];
    let rel_end = rel.iter().position(|&b| b == 0).unwrap_or(rel.len());
    Ok(AvbHeaderInfo {
        release_string: String::from_utf8_lossy(&rel[..rel_end]).into_owned(),
        rollback_index: sections.rollback,
        flags: sections.flags,
        alg_type: sections.alg_type,
        pubkey_sha256_hex,
    })
}

pub fn parse_avb_header_info(vb_buf: &[u8]) -> AvbResult<AvbHeaderInfo> {
    parse_avb_header_info_inner(vb_buf, true)
}

/// Parse AVB0 header metadata from both signed images and unsigned (Algorithm: NONE) footers.
pub fn parse_avb_header_info_any(vb_buf: &[u8]) -> AvbResult<AvbHeaderInfo> {
    parse_avb_header_info_inner(vb_buf, false)
}

pub fn encode_unsigned_vbmeta_blob(
    descriptors: &[u8],
    rollback_index: u64,
    flags: u32,
    release_string: &str,
) -> Vec<u8> {
    let aux_sz = round_up_u64(descriptors.len() as u64, 64) as usize;
    let mut out = vec![0_u8; AVB_HEADER_SIZE + aux_sz];
    let (hdr, aux) = out.split_at_mut(AVB_HEADER_SIZE);

    hdr[..4].copy_from_slice(AVB_IMAGE_MAGIC);
    write_be32(hdr, 4, 1);
    write_be32(hdr, 8, 0);
    write_be64(hdr, 12, 0);
    write_be64(hdr, 20, aux_sz as u64);
    write_be32(hdr, 28, 0);
    write_be64(hdr, 80, descriptors.len() as u64);
    write_be64(hdr, 96, 0);
    write_be64(hdr, 104, descriptors.len() as u64);
    write_be64(hdr, 112, rollback_index);
    write_be32(hdr, 120, flags);
    let rel = release_string.as_bytes();
    let rel_len = rel.len().min(47);
    hdr[128..128 + rel_len].copy_from_slice(&rel[..rel_len]);
    if !descriptors.is_empty() {
        aux[..descriptors.len()].copy_from_slice(descriptors);
    }
    out
}

pub fn parse_vbmeta_hashtree(
    vbs_buf: &[u8],
    target_part: &str,
) -> AvbResult<(u64, AvbHashtreeDescInfo)> {
    if target_part.is_empty() {
        return Err(AvbError::InvalidArg);
    }
    let sections = parse_avb_sections(vbs_buf)?;
    if sections.flags != 0 {
        return Err(AvbError::InvalidArg);
    }
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        let Some(info) = parse_hashtree_desc_entry(tag, nbf, desc) else {
            continue;
        };
        if info.partition_name == target_part
            && !info.salt.is_empty()
            && info.salt.len() <= 64
            && info.root_digest.len() <= 64
        {
            return Ok((sections.rollback, info));
        }
    }
    Err(AvbError::NotFound)
}

pub fn parse_vbmeta_system_hashtree(vbs_buf: &[u8]) -> AvbResult<(u64, AvbHashtreeDescInfo)> {
    parse_vbmeta_hashtree(vbs_buf, "system")
}

pub fn parse_vbmeta_hash_desc(vb_buf: &[u8], target_part: &str) -> AvbResult<AvbHashDescInfo> {
    let sections = parse_avb_sections(vb_buf)?;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        if let Some(info) = parse_hash_desc_entry(tag, nbf, desc)
            && info.partition_name == target_part
        {
            return Ok(info);
        }
    }
    Err(AvbError::NotFound)
}

pub fn parse_vbmeta_chain_descs(vb_buf: &[u8]) -> AvbResult<Vec<AvbChainDescInfo>> {
    let sections = parse_avb_sections(vb_buf)?;
    let mut iter = AvbDescIter::new(sections.descs);
    let mut chains = Vec::new();
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        if tag == AVB_TAG_CHAIN_PARTITION_DESC {
            chains.push(parse_chain_desc_entry(tag, nbf, desc).ok_or(AvbError::InvalidArg)?);
        }
    }
    Ok(chains)
}

/// Return every HASH descriptor encoded in an AVB0 blob.
pub fn parse_vbmeta_hash_descs(vb_buf: &[u8]) -> AvbResult<Vec<AvbHashDescInfo>> {
    let sections = parse_avb_sections(vb_buf)?;
    let mut iter = AvbDescIter::new(sections.descs);
    let mut hashes = Vec::new();
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        if tag == AVB_TAG_HASH_DESC {
            hashes.push(parse_hash_desc_entry(tag, nbf, desc).ok_or(AvbError::InvalidArg)?);
        }
    }
    Ok(hashes)
}

/// Return every HASHTREE descriptor encoded in an AVB0 blob.
pub fn parse_vbmeta_hashtree_descs(vb_buf: &[u8]) -> AvbResult<Vec<AvbHashtreeDescInfo>> {
    let sections = parse_avb_sections(vb_buf)?;
    let mut iter = AvbDescIter::new(sections.descs);
    let mut trees = Vec::new();
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        if tag == AVB_TAG_HASHTREE_DESC {
            trees.push(parse_hashtree_desc_entry(tag, nbf, desc).ok_or(AvbError::InvalidArg)?);
        }
    }
    Ok(trees)
}

/// Return the raw embedded public key slice from a signed AVB0 blob.
pub fn read_vbmeta_pubkey(vb_buf: &[u8]) -> AvbResult<&[u8]> {
    let sections = parse_avb_sections(vb_buf)?;
    let pk_off = usize::try_from(read_be64(vb_buf, 64)).map_err(|_| AvbError::InvalidArg)?;
    let pk_sz = usize::try_from(read_be64(vb_buf, 72)).map_err(|_| AvbError::InvalidArg)?;
    let pk_end = pk_off.checked_add(pk_sz).ok_or(AvbError::InvalidArg)?;
    if pk_sz == 0 || pk_end > sections.aux.len() {
        return Err(AvbError::NotFound);
    }
    Ok(&sections.aux[pk_off..pk_end])
}

/// Return the rollback_index_location field from an AVB0 header (offset 124, BE u32).
pub fn read_vbmeta_rollback_index_location(vb_buf: &[u8]) -> AvbResult<u32> {
    parse_avb_sections(vb_buf)?;
    Ok(read_be32(vb_buf, 124))
}

/// Collect raw encoded descriptors from an AVBf footer except the HASH descriptor for skip_part.
pub fn read_existing_non_hash_descs(part_buf: &[u8], skip_part: &str) -> Vec<u8> {
    let Ok((_, _, vb_start, vb_end)) = parse_avb_footer_layout_padded(part_buf) else {
        return Vec::new();
    };
    let Ok(sections) = parse_avb_sections(&part_buf[vb_start..vb_end]) else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    let mut iter = AvbDescIter::new(sections.descs);
    while let Ok(Some((tag, nbf, entry))) = iter.next_desc() {
        let is_target_hash = parse_hash_desc_entry(tag, nbf, entry)
            .is_some_and(|info| info.partition_name == skip_part);
        if !is_target_hash {
            kept.extend_from_slice(entry);
        }
    }
    kept
}

pub fn parse_avb_footer_trailer(footer: &[u8], total_size: u64) -> AvbResult<AvbFooterTrailer> {
    let footer_off = total_size
        .checked_sub(AVB_FOOTER_SIZE as u64)
        .ok_or(AvbError::InvalidArg)?;
    if footer.len() != AVB_FOOTER_SIZE
        || &footer[..4] != AVB_FOOTER_MAGIC
        || read_be32(footer, 4) != 1
    {
        return Err(AvbError::InvalidArg);
    }

    let original_image_size = read_be64(footer, 12);
    let vbmeta_offset = read_be64(footer, 20);
    let vbmeta_size = read_be64(footer, 28);
    let vb_end = vbmeta_offset
        .checked_add(vbmeta_size)
        .ok_or(AvbError::InvalidArg)?;

    if original_image_size == 0
        || original_image_size > vbmeta_offset
        || vbmeta_size < AVB_HEADER_SIZE as u64
        || vb_end > footer_off
    {
        return Err(AvbError::InvalidArg);
    }

    Ok(AvbFooterTrailer {
        version_major: read_be32(footer, 4),
        version_minor: read_be32(footer, 8),
        original_image_size,
        vbmeta_offset,
        vbmeta_size,
    })
}

pub fn parse_avb_footer_layout(part_buf: &[u8]) -> AvbResult<(u64, usize, usize)> {
    let footer_off = part_buf
        .len()
        .checked_sub(AVB_FOOTER_SIZE)
        .ok_or(AvbError::InvalidArg)?;
    let trailer = parse_avb_footer_trailer(&part_buf[footer_off..], part_buf.len() as u64)?;
    let _orig = usize::try_from(trailer.original_image_size).map_err(|_| AvbError::InvalidArg)?;
    let vb_start = usize::try_from(trailer.vbmeta_offset).map_err(|_| AvbError::InvalidArg)?;
    let vb_len = usize::try_from(trailer.vbmeta_size).map_err(|_| AvbError::InvalidArg)?;
    let vb_end = vb_start.checked_add(vb_len).ok_or(AvbError::InvalidArg)?;
    Ok((trailer.original_image_size, vb_start, vb_end))
}

/// Parse an AVBf footer at the end of part_buf or immediately before trailing zero padding.
/// Returns (container_end, orig_img_sz, vb_start, vb_end).
pub fn parse_avb_footer_layout_padded(part_buf: &[u8]) -> AvbResult<(usize, u64, usize, usize)> {
    if let Ok((orig_sz, vb_start, vb_end)) = parse_avb_footer_layout(part_buf)
        && parse_avb_sections(&part_buf[vb_start..vb_end]).is_ok()
    {
        return Ok((part_buf.len(), orig_sz, vb_start, vb_end));
    }

    let last_nz = part_buf
        .iter()
        .rposition(|&b| b != 0)
        .ok_or(AvbError::InvalidArg)?;
    let last_nz_end = (last_nz + 1) as u64;
    let min_container = (AVB_HEADER_SIZE + AVB_FOOTER_SIZE) as u64;

    let mut candidates = [
        round_up_u64(last_nz_end, 512),
        round_up_u64(last_nz_end, AVB_BLOCK_SIZE),
    ];
    candidates.sort_unstable();
    let mut prev = 0_u64;
    for cand_u64 in candidates {
        if cand_u64 == prev || cand_u64 < min_container {
            continue;
        }
        prev = cand_u64;
        let Ok(cand) = usize::try_from(cand_u64) else {
            continue;
        };
        if cand >= part_buf.len() {
            continue;
        }
        if let Ok((orig_sz, vb_start, vb_end)) = parse_avb_footer_layout(&part_buf[..cand])
            && parse_avb_sections(&part_buf[vb_start..vb_end]).is_ok()
        {
            return Ok((cand, orig_sz, vb_start, vb_end));
        }
    }

    Err(AvbError::InvalidArg)
}

pub fn parse_avb_footer_header_info_any(part_buf: &[u8]) -> AvbResult<AvbFooterInfo> {
    let (original_image_size, vb_start, vb_end) = parse_avb_footer_layout(part_buf)?;
    let footer = &part_buf[part_buf.len() - AVB_FOOTER_SIZE..];
    let header = parse_avb_header_info_any(&part_buf[vb_start..vb_end])?;
    Ok(AvbFooterInfo {
        version_major: read_be32(footer, 4),
        version_minor: read_be32(footer, 8),
        original_image_size,
        vbmeta_offset: vb_start as u64,
        vbmeta_size: (vb_end - vb_start) as u64,
        header,
    })
}
