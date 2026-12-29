//! vbmeta assembly, AVBf footer updates, and top/system vbmeta patching.

use std::collections::BTreeMap;

use qhen_sys::{read_be32, round_up_u64, sha256_pair, write_be32, write_be64};
use rsa::Pkcs1v15Sign;
use sha2::Sha256;

use crate::desc::{
    AvbChainDescInfo, AvbDescIter, AvbHashDescInfo, AvbHashtreeDescInfo,
    encode_chain_partition_desc, encode_hash_desc, encode_hashtree_desc, parse_chain_desc_entry,
    parse_hash_desc_entry, parse_hashtree_desc_entry,
};
use crate::error::{AvbError, AvbResult};
use crate::header::{
    encode_unsigned_vbmeta_blob, parse_avb_footer_layout, parse_avb_header_info, parse_avb_sections,
};
use crate::sign::keys::{AvbSigningKey, verify_vbmeta_blob_with_avbpubkey};
use crate::sign::merkle::encode_avbf_footer;
use crate::testkeys::TESTKEY_RSA4096_AVB_PUBKEY;
use crate::{
    AVB_BLOCK_SIZE, AVB_FOOTER_SIZE, AVB_HASH_DESC_FIXED_SIZE, AVB_HEADER_SIZE,
    AVB_TAG_CHAIN_PARTITION_DESC, AVB_TAG_HASH_DESC, AVB_TAG_HASHTREE_DESC, ct_eq,
};

const DEFAULT_RELEASE_STRING: &str = "avbtool 1.3.0";

/// Compute the 4 KiB-aligned trailing space required for a hash footer AVB0 blob (unsigned or
/// signed with AOSP testkey_rsa4096) and AVBf trailer.
pub fn avb_estimate_footer_reserve_bytes(
    part_name_len: usize,
    salt_len: usize,
    extra_descs_len: usize,
    signed: bool,
) -> AvbResult<usize> {
    let (sig_sz, pk_sz) = if signed {
        (512_usize, TESTKEY_RSA4096_AVB_PUBKEY.len())
    } else {
        (0_usize, 0_usize)
    };
    let hash_desc_len = round_up_u64(
        (AVB_HASH_DESC_FIXED_SIZE + part_name_len + salt_len + 32) as u64,
        8,
    );
    let auth_sz = if sig_sz == 0 {
        0
    } else {
        round_up_u64((32 + sig_sz) as u64, 64)
    };
    let aux_raw = hash_desc_len
        .checked_add(extra_descs_len as u64)
        .and_then(|val| val.checked_add(pk_sz as u64))
        .ok_or(AvbError::OutOfSpace)?;
    let aux_sz = round_up_u64(aux_raw, 64);
    let total = (AVB_HEADER_SIZE as u64)
        .checked_add(auth_sz)
        .and_then(|val| val.checked_add(aux_sz))
        .and_then(|val| val.checked_add(AVB_FOOTER_SIZE as u64))
        .ok_or(AvbError::OutOfSpace)?;
    usize::try_from(round_up_u64(total, AVB_BLOCK_SIZE)).map_err(|_| AvbError::OutOfSpace)
}

#[derive(Clone, Copy)]
pub struct AvbFooterSignSpec<'a> {
    pub key: Option<&'a AvbSigningKey>,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub flags: u32,
    pub release_string: &'a str,
}

impl Default for AvbFooterSignSpec<'_> {
    fn default() -> Self {
        Self {
            key: None,
            rollback_index: 0,
            rollback_index_location: 0,
            flags: 0,
            release_string: DEFAULT_RELEASE_STRING,
        }
    }
}

fn push_bounded(buf: &mut Vec<u8>, data: &[u8], limit: usize) -> AvbResult<()> {
    if buf.len() + data.len() > limit {
        return Err(AvbError::OutOfSpace);
    }
    buf.extend_from_slice(data);
    Ok(())
}

fn compute_min_minor_for_descriptors(
    descriptors: &[u8],
    rollback_index_location: u32,
    flags: u32,
) -> AvbResult<u32> {
    let mut minor = 0_u32;
    if rollback_index_location > 0 {
        minor = minor.max(2);
    }
    if (flags & 3) != 0 {
        minor = minor.max(1);
    }
    let mut iter = AvbDescIter::new(descriptors);
    while let Some((tag, _nbf, entry)) = iter.next_desc()? {
        match tag {
            AVB_TAG_HASHTREE_DESC if entry.len() >= 120 && read_be32(entry, 116) != 0 => {
                minor = minor.max(1);
            }
            AVB_TAG_HASH_DESC if entry.len() >= 72 && read_be32(entry, 68) != 0 => {
                minor = minor.max(1);
            }
            AVB_TAG_CHAIN_PARTITION_DESC
                if entry.len() >= 32 && (read_be32(entry, 28) & 1) != 0 =>
            {
                minor = minor.max(3);
            }
            _ => {}
        }
    }
    Ok(minor)
}

/// Build a signed or unsigned AVB0 blob from an already-encoded descriptor table.
pub fn avb_build_vbmeta_blob(
    descriptors: &[u8],
    spec: &AvbFooterSignSpec<'_>,
) -> AvbResult<Vec<u8>> {
    let min_minor =
        compute_min_minor_for_descriptors(descriptors, spec.rollback_index_location, spec.flags)?;
    let Some(signing_key) = spec.key else {
        let mut unsigned = encode_unsigned_vbmeta_blob(
            descriptors,
            spec.rollback_index,
            spec.flags,
            spec.release_string,
        );
        write_be32(&mut unsigned, 8, min_minor);
        write_be32(&mut unsigned, 124, spec.rollback_index_location);
        return Ok(unsigned);
    };

    let pubkey = &signing_key.pubkey_blob;
    let sig_sz = signing_key.signature_size;
    let auth_sz = round_up_u64((32 + sig_sz) as u64, 64) as usize;
    let aux_sz = round_up_u64((descriptors.len() + pubkey.len()) as u64, 64) as usize;
    let mut out = vec![0_u8; AVB_HEADER_SIZE + auth_sz + aux_sz];

    let (hdr, rest) = out.split_at_mut(AVB_HEADER_SIZE);
    let (auth, aux) = rest.split_at_mut(auth_sz);

    hdr[..4].copy_from_slice(b"AVB0");
    write_be32(hdr, 4, 1);
    write_be32(hdr, 8, min_minor);
    write_be64(hdr, 12, auth_sz as u64);
    write_be64(hdr, 20, aux_sz as u64);
    write_be32(hdr, 28, signing_key.algorithm_type);
    write_be64(hdr, 32, 0);
    write_be64(hdr, 40, 32);
    write_be64(hdr, 48, 32);
    write_be64(hdr, 56, sig_sz as u64);
    write_be64(hdr, 64, descriptors.len() as u64);
    write_be64(hdr, 72, pubkey.len() as u64);
    write_be64(hdr, 80, (descriptors.len() + pubkey.len()) as u64);
    write_be64(hdr, 88, 0);
    write_be64(hdr, 96, 0);
    write_be64(hdr, 104, descriptors.len() as u64);
    write_be64(hdr, 112, spec.rollback_index);
    write_be32(hdr, 120, spec.flags);
    write_be32(hdr, 124, spec.rollback_index_location);

    let rel = spec.release_string.as_bytes();
    let rel_len = rel.len().min(47);
    hdr[128..128 + rel_len].copy_from_slice(&rel[..rel_len]);

    if !descriptors.is_empty() {
        aux[..descriptors.len()].copy_from_slice(descriptors);
    }
    aux[descriptors.len()..descriptors.len() + pubkey.len()].copy_from_slice(pubkey);

    let digest = sha256_pair(hdr, aux);
    auth[..32].copy_from_slice(&digest);

    let sig = signing_key
        .priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .map_err(|_| AvbError::Io(libc::EIO))?;
    if sig.len() != sig_sz {
        return Err(AvbError::Io(libc::EIO));
    }
    auth[32..32 + sig_sz].copy_from_slice(&sig);
    Ok(out)
}

pub fn build_signed_vbmeta_blob(
    descriptors: &[u8],
    rollback_index: u64,
    flags: u32,
    signed: bool,
) -> AvbResult<Vec<u8>> {
    let key = signed
        .then(AvbSigningKey::aosp_testkey_rsa4096)
        .transpose()?;
    avb_build_vbmeta_blob(
        descriptors,
        &AvbFooterSignSpec {
            key: key.as_ref(),
            rollback_index,
            flags,
            release_string: DEFAULT_RELEASE_STRING,
            ..Default::default()
        },
    )
}

/// Assemble and sign a standalone vbmeta image matching avbtool make_vbmeta_image.
pub fn avb_make_vbmeta_image(
    base_descriptors: &[u8],
    include_vbmeta_blobs: &[&[u8]],
    chain_partitions: &[AvbChainDescInfo],
    padding_size: usize,
    spec: &AvbFooterSignSpec<'_>,
) -> AvbResult<Vec<u8>> {
    let mut descs = base_descriptors.to_vec();

    let mut sorted_chains: Vec<&AvbChainDescInfo> = chain_partitions.iter().collect();
    sorted_chains.sort_by(|a, b| a.partition_name.cmp(&b.partition_name));
    for chain in sorted_chains {
        descs.extend_from_slice(&encode_chain_partition_desc(
            chain.rollback_index_location,
            &chain.partition_name,
            &chain.public_key,
            chain.flags,
        ));
    }

    let mut keyed_img_descs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for inc_blob in include_vbmeta_blobs {
        let sections = parse_avb_sections(inc_blob)?;
        let mut iter = AvbDescIter::new(sections.descs);
        while let Some((tag, nbf, entry)) = iter.next_desc()? {
            if let Some(hash) = parse_hash_desc_entry(tag, nbf, entry) {
                keyed_img_descs.insert(
                    format!("AvbHashDescriptor_{}", hash.partition_name),
                    entry.to_vec(),
                );
            } else if let Some(ht) = parse_hashtree_desc_entry(tag, nbf, entry) {
                keyed_img_descs.insert(
                    format!("AvbHashtreeDescriptor_{}", ht.partition_name),
                    entry.to_vec(),
                );
            } else {
                descs.extend_from_slice(entry);
            }
        }
    }
    for encoded in keyed_img_descs.into_values() {
        descs.extend_from_slice(&encoded);
    }

    let mut blob = avb_build_vbmeta_blob(&descs, spec)?;
    if padding_size > 0 {
        let padded = round_up_u64(blob.len() as u64, padding_size as u64) as usize;
        blob.resize(padded, 0);
    }
    Ok(blob)
}

/// Update an unsigned hash descriptor (preserving extra_descs verbatim) and AVBf footer.
pub fn avb_update_hash_footer_preserving_in_buf(
    part_buf: &mut [u8],
    new_img_sz: u64,
    part_name: &str,
    salt: &[u8],
    flags: u32,
    extra_descs: &[u8],
) -> AvbResult<AvbHashDescInfo> {
    if new_img_sz < AVB_BLOCK_SIZE
        || !new_img_sz.is_multiple_of(AVB_BLOCK_SIZE)
        || part_name.is_empty()
        || salt.len() > 64
    {
        return Err(AvbError::InvalidArg);
    }
    let img_end = usize::try_from(new_img_sz).map_err(|_| AvbError::InvalidArg)?;
    let footer_off = part_buf
        .len()
        .checked_sub(AVB_FOOTER_SIZE)
        .ok_or(AvbError::OutOfSpace)?;
    if img_end > footer_off {
        return Err(AvbError::OutOfSpace);
    }

    let digest = sha256_pair(salt, &part_buf[..img_end]);
    let desc = AvbHashDescInfo {
        image_size: new_img_sz,
        hash_algorithm: "sha256".to_owned(),
        partition_name: part_name.to_owned(),
        salt: salt.to_vec(),
        digest: digest.to_vec(),
        flags,
    };
    let mut descs = encode_hash_desc(&desc);
    descs.extend_from_slice(extra_descs);
    let footer_vb = build_signed_vbmeta_blob(&descs, 0, 0, false)?;
    if img_end
        .checked_add(footer_vb.len())
        .is_none_or(|end| end > footer_off)
    {
        return Err(AvbError::OutOfSpace);
    }

    part_buf[img_end..].fill(0);
    part_buf[img_end..img_end + footer_vb.len()].copy_from_slice(&footer_vb);
    let avbf = encode_avbf_footer(new_img_sz, new_img_sz, footer_vb.len() as u64);
    part_buf[footer_off..footer_off + AVB_FOOTER_SIZE].copy_from_slice(&avbf);
    Ok(desc)
}

/// Re-sign an existing AVBf footer with key and new_rollback after verifying the payload digest
/// against its HASH descriptor.
pub fn avb_resign_avbf_footer_with_key_in_buf(
    part_buf: &mut [u8],
    expected_part_name: &str,
    new_rollback: u64,
    key: &AvbSigningKey,
) -> AvbResult<()> {
    if expected_part_name.is_empty() {
        return Err(AvbError::InvalidArg);
    }
    let footer_off = part_buf
        .len()
        .checked_sub(AVB_FOOTER_SIZE)
        .ok_or(AvbError::OutOfSpace)?;
    let (orig_img_sz, vb_start, vb_end) = parse_avb_footer_layout(part_buf)?;
    let orig_img_end = usize::try_from(orig_img_sz).map_err(|_| AvbError::InvalidArg)?;

    let footer_slice = &part_buf[vb_start..vb_end];
    let sections = parse_avb_sections(footer_slice)?;
    if sections.flags != 0 {
        return Err(AvbError::InvalidArg);
    }
    if sections.alg_type != 0 {
        parse_avb_header_info(footer_slice)?;
    }

    let mut saw_hash_desc = false;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, nbf, desc)) = iter.next_desc()? {
        let Some(info) = parse_hash_desc_entry(tag, nbf, desc) else {
            continue;
        };
        if info.partition_name == expected_part_name {
            if info.image_size != orig_img_sz || info.hash_algorithm != "sha256" {
                return Err(AvbError::CorruptData);
            }
            if !ct_eq(
                &sha256_pair(&info.salt, &part_buf[..orig_img_end]),
                &info.digest,
            ) {
                return Err(AvbError::CorruptData);
            }
            saw_hash_desc = true;
            break;
        }
    }
    if !saw_hash_desc {
        return Err(AvbError::NotFound);
    }

    let footer_vb = avb_build_vbmeta_blob(
        sections.descs,
        &AvbFooterSignSpec {
            key: Some(key),
            rollback_index: new_rollback,
            flags: 0,
            release_string: DEFAULT_RELEASE_STRING,
            ..Default::default()
        },
    )?;
    verify_vbmeta_blob_with_avbpubkey(&footer_vb, &key.pubkey_blob)?;

    let new_vb_end = vb_start
        .checked_add(footer_vb.len())
        .ok_or(AvbError::OutOfSpace)?;
    if new_vb_end > footer_off {
        return Err(AvbError::OutOfSpace);
    }

    part_buf[vb_start..footer_off].fill(0);
    part_buf[vb_start..new_vb_end].copy_from_slice(&footer_vb);
    let avbf = encode_avbf_footer(orig_img_sz, vb_start as u64, footer_vb.len() as u64);
    part_buf[footer_off..footer_off + AVB_FOOTER_SIZE].copy_from_slice(&avbf);
    Ok(())
}

/// Replace selected HASHTREE descriptors in a vbmeta_system image, drop any HASHTREE descriptors
/// listed in drop_partitions (ignoring names that are already absent), preserve all remaining
/// descriptors verbatim, sign with AOSP testkey_rsa4096, and verify.
pub fn avb_build_patched_vbmeta_system_with_drops(
    src_vbs: &[u8],
    updates: &[&AvbHashtreeDescInfo],
    drop_partitions: &[&str],
    rollback_override: Option<u64>,
    max_bytes: usize,
) -> AvbResult<Vec<u8>> {
    for (idx, update) in updates.iter().enumerate() {
        let duplicate = updates[..idx]
            .iter()
            .any(|prev| prev.partition_name == update.partition_name);
        if update.partition_name.is_empty() || duplicate {
            return Err(AvbError::InvalidArg);
        }
    }
    for (idx, drop_name) in drop_partitions.iter().enumerate() {
        let duplicate = drop_partitions[..idx].contains(drop_name);
        let overlaps_update = updates
            .iter()
            .any(|update| update.partition_name == *drop_name);
        if drop_name.is_empty() || *drop_name == "system" || duplicate || overlaps_update {
            return Err(AvbError::InvalidArg);
        }
    }
    let sections = parse_avb_sections(src_vbs)?;
    let rollback = rollback_override.unwrap_or(sections.rollback);
    if sections.flags != 0 {
        return Err(AvbError::InvalidArg);
    }

    let mut desc_buf = Vec::with_capacity(sections.descs.len());
    let mut saw_system = false;
    let mut matched = vec![false; updates.len()];
    let mut dropped = vec![false; drop_partitions.len()];
    let mut iter = AvbDescIter::new(sections.descs);

    while let Some((tag, nbf, entry)) = iter.next_desc()? {
        let desc_part = parse_hashtree_desc_entry(tag, nbf, entry).map(|ht| ht.partition_name);
        if desc_part.as_deref() == Some("system") {
            if saw_system {
                return Err(AvbError::CorruptData);
            }
            saw_system = true;
        }
        let Some(ref part_name) = desc_part else {
            push_bounded(&mut desc_buf, entry, max_bytes)?;
            continue;
        };
        if let Some(drop_idx) = drop_partitions.iter().position(|name| *name == part_name) {
            if dropped[drop_idx] {
                return Err(AvbError::CorruptData);
            }
            dropped[drop_idx] = true;
            continue;
        }
        if let Some(upd_idx) = updates
            .iter()
            .position(|update| update.partition_name == *part_name)
        {
            if matched[upd_idx] {
                return Err(AvbError::CorruptData);
            }
            push_bounded(
                &mut desc_buf,
                &encode_hashtree_desc(updates[upd_idx]),
                max_bytes,
            )?;
            matched[upd_idx] = true;
            continue;
        }
        push_bounded(&mut desc_buf, entry, max_bytes)?;
    }

    if !saw_system || matched.iter().any(|&seen| !seen) {
        return Err(AvbError::NotFound);
    }

    let blob = build_signed_vbmeta_blob(&desc_buf, rollback, 0, true)?;
    if blob.len() > max_bytes {
        return Err(AvbError::OutOfSpace);
    }
    verify_vbmeta_blob_with_avbpubkey(&blob, &TESTKEY_RSA4096_AVB_PUBKEY)?;
    Ok(blob)
}

/// Replace selected HASHTREE descriptors in a vbmeta_system image, preserve all remaining
/// descriptors verbatim, sign with AOSP testkey_rsa4096, and verify.
pub fn avb_build_patched_vbmeta_system_flexible(
    src_vbs: &[u8],
    updates: &[&AvbHashtreeDescInfo],
    rollback_override: Option<u64>,
    max_bytes: usize,
) -> AvbResult<Vec<u8>> {
    avb_build_patched_vbmeta_system_with_drops(src_vbs, updates, &[], rollback_override, max_bytes)
}

fn build_patched_top_vbmeta_inner(
    portal_vb: &[u8],
    hash_replacements: &[AvbHashDescInfo],
    extra_chain_pubkeys: &[(&str, &[u8])],
    replace_vbmeta_system_chain: bool,
    rollback_override: Option<u64>,
) -> AvbResult<[u8; 8192]> {
    if replace_vbmeta_system_chain
        && extra_chain_pubkeys
            .iter()
            .any(|(part_name, _)| *part_name == "vbmeta_system")
    {
        return Err(AvbError::InvalidArg);
    }
    let mut chain_pubkeys =
        Vec::with_capacity(extra_chain_pubkeys.len() + usize::from(replace_vbmeta_system_chain));
    if replace_vbmeta_system_chain {
        chain_pubkeys.push(("vbmeta_system", TESTKEY_RSA4096_AVB_PUBKEY.as_slice()));
    }
    chain_pubkeys.extend_from_slice(extra_chain_pubkeys);
    let blob = avb_build_patched_top_vbmeta_flexible(
        portal_vb,
        hash_replacements,
        &chain_pubkeys,
        rollback_override,
        8192,
    )?;
    let mut out = [0_u8; 8192];
    out[..blob.len()].copy_from_slice(&blob);
    Ok(out)
}

pub fn avb_build_patched_top_vbmeta_with_options(
    portal_vb: &[u8],
    hash_replacements: &[AvbHashDescInfo],
    extra_chain_pubkeys: &[(&str, &[u8])],
    rollback_override: Option<u64>,
) -> AvbResult<[u8; 8192]> {
    build_patched_top_vbmeta_inner(
        portal_vb,
        hash_replacements,
        extra_chain_pubkeys,
        true,
        rollback_override,
    )
}

pub fn avb_build_patched_top_vbmeta_preserving_chains(
    portal_vb: &[u8],
    hash_replacements: &[AvbHashDescInfo],
    rollback_override: Option<u64>,
) -> AvbResult<[u8; 8192]> {
    build_patched_top_vbmeta_inner(portal_vb, hash_replacements, &[], false, rollback_override)
}

/// Patch selected HASH descriptors and CHAIN_PARTITION public keys in a top-level vbmeta image,
/// preserve all remaining descriptors verbatim, and sign with AOSP testkey_rsa4096.
pub fn avb_build_patched_top_vbmeta_flexible(
    src_vb: &[u8],
    hash_replacements: &[AvbHashDescInfo],
    chain_pubkeys: &[(&str, &[u8])],
    rollback_override: Option<u64>,
    max_bytes: usize,
) -> AvbResult<Vec<u8>> {
    for (idx, (part_name, pubkey)) in chain_pubkeys.iter().enumerate() {
        let duplicate = chain_pubkeys[..idx]
            .iter()
            .any(|(prev_name, _)| prev_name == part_name);
        if part_name.is_empty() || pubkey.is_empty() || duplicate {
            return Err(AvbError::InvalidArg);
        }
    }

    let sections = parse_avb_sections(src_vb)?;
    if sections.flags != 0 {
        return Err(AvbError::InvalidArg);
    }
    let rollback = rollback_override.unwrap_or(sections.rollback);

    let mut desc_buf = Vec::with_capacity(sections.descs.len());
    let mut matched_hash = vec![false; hash_replacements.len()];
    let mut matched_chain = vec![false; chain_pubkeys.len()];
    let mut iter = AvbDescIter::new(sections.descs);

    while let Some((tag, nbf, entry)) = iter.next_desc()? {
        if tag == AVB_TAG_CHAIN_PARTITION_DESC {
            let chain = parse_chain_desc_entry(tag, nbf, entry).ok_or(AvbError::InvalidArg)?;
            if let Some(chain_idx) = chain_pubkeys
                .iter()
                .position(|(name, _)| *name == chain.partition_name)
            {
                let encoded = encode_chain_partition_desc(
                    chain.rollback_index_location,
                    &chain.partition_name,
                    chain_pubkeys[chain_idx].1,
                    chain.flags,
                );
                push_bounded(&mut desc_buf, &encoded, max_bytes)?;
                matched_chain[chain_idx] = true;
                continue;
            }
        }
        if let Some(parsed_hash) = parse_hash_desc_entry(tag, nbf, entry)
            && let Some(hash_idx) = hash_replacements
                .iter()
                .position(|rep| rep.partition_name == parsed_hash.partition_name)
        {
            let encoded = encode_hash_desc(&hash_replacements[hash_idx]);
            push_bounded(&mut desc_buf, &encoded, max_bytes)?;
            matched_hash[hash_idx] = true;
            continue;
        }
        push_bounded(&mut desc_buf, entry, max_bytes)?;
    }

    if matched_hash.iter().any(|&seen| !seen) || matched_chain.iter().any(|&seen| !seen) {
        return Err(AvbError::NotFound);
    }

    let blob = build_signed_vbmeta_blob(&desc_buf, rollback, 0, true)?;
    if blob.len() > max_bytes {
        return Err(AvbError::OutOfSpace);
    }
    verify_vbmeta_blob_with_avbpubkey(&blob, &TESTKEY_RSA4096_AVB_PUBKEY)?;
    Ok(blob)
}
