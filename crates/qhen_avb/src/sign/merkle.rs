//! Merkle hashtree generation, FEC reservation calculation, and AVBf footer I/O.

use std::fs::File;
use std::path::Path;

use qhen_sys::{pread_full, pwrite_full, round_up_u64, sha256_pair, write_be32, write_be64};
use rayon::prelude::*;

use crate::desc::{
    AvbDescIter, AvbHashDescInfo, AvbHashtreeDescInfo, AvbPropDesc, encode_hash_desc,
    encode_hashtree_desc, encode_prop_desc, parse_chain_desc_entry, parse_hash_desc_entry,
    parse_hashtree_desc_entry,
};
use crate::error::{AvbError, AvbResult};
use crate::fec::{
    fec_calc_max_data_size, fec_encode_interleaved_stream, fec_verify_interleaved_stream,
};
use crate::header::{AvbFooterTrailer, parse_avb_footer_trailer, parse_avb_sections};
use crate::sign::keys::verify_vbmeta_blob_with_avbpubkey;
use crate::sign::vbmeta::{AvbFooterSignSpec, avb_build_vbmeta_blob, build_signed_vbmeta_blob};
use crate::{AVB_BLOCK_SIZE, AVB_FOOTER_MAGIC, AVB_FOOTER_SIZE, AVB_HEADER_SIZE, ct_eq};

const MAX_VBMETA_SIZE: u64 = 64 * 1024;
const MAX_FOOTER_SIZE: u64 = 4096;

pub(crate) fn io_err(err: std::io::Error) -> AvbError {
    AvbError::Io(err.raw_os_error().unwrap_or(libc::EIO))
}

pub(crate) fn calc_hash_level_offsets(
    image_size: u64,
    block_size: u64,
    padded_digest_size: u64,
) -> (Vec<u64>, u64) {
    let mut level_sizes = Vec::new();
    let mut tree_size = 0_u64;
    let mut cur = image_size;

    while cur > block_size {
        let num_blocks = cur.div_ceil(block_size);
        let level_sz = round_up_u64(num_blocks * padded_digest_size, block_size);
        level_sizes.push(level_sz);
        tree_size += level_sz;
        cur = level_sz;
    }

    let level_offsets = (0..level_sizes.len())
        .map(|lvl| level_sizes[lvl + 1..].iter().sum())
        .collect();
    (level_offsets, tree_size)
}

pub(crate) fn encode_avbf_footer(
    orig_img_size: u64,
    vbmeta_offset: u64,
    vbmeta_size: u64,
) -> [u8; AVB_FOOTER_SIZE] {
    let mut footer = [0_u8; AVB_FOOTER_SIZE];
    footer[..4].copy_from_slice(AVB_FOOTER_MAGIC);
    write_be32(&mut footer, 4, 1);
    write_be32(&mut footer, 8, 0);
    write_be64(&mut footer, 12, orig_img_size);
    write_be64(&mut footer, 20, vbmeta_offset);
    write_be64(&mut footer, 28, vbmeta_size);
    footer
}

pub(crate) fn read_optional_footer(
    file: &File,
    total_len: u64,
) -> AvbResult<Option<AvbFooterTrailer>> {
    if total_len < AVB_FOOTER_SIZE as u64 {
        return Ok(None);
    }
    let mut footer_buf = [0_u8; AVB_FOOTER_SIZE];
    pread_full(file, &mut footer_buf, total_len - AVB_FOOTER_SIZE as u64)?;
    Ok(parse_avb_footer_trailer(&footer_buf, total_len).ok())
}

fn open_rw_and_strip_footer(img_path: &Path) -> AvbResult<(File, u64)> {
    let file = File::options()
        .read(true)
        .write(true)
        .open(img_path)
        .map_err(io_err)?;
    let cur_len = file.metadata().map_err(io_err)?.len();
    let orig_size = if let Some(trailer) = read_optional_footer(&file, cur_len)? {
        file.set_len(trailer.original_image_size).map_err(io_err)?;
        trailer.original_image_size
    } else {
        cur_len
    };
    Ok((file, orig_size))
}

fn pwrite_block_padded(file: &File, data: &[u8], offset: u64, block_size: u64) -> AvbResult<u64> {
    let data_len = data.len() as u64;
    let padded_len = round_up_u64(data_len, block_size);
    pwrite_full(file, data, offset)?;
    if padded_len > data_len {
        let pad = vec![0_u8; (padded_len - data_len) as usize];
        pwrite_full(file, &pad, offset + data_len)?;
    }
    Ok(offset + padded_len)
}

#[allow(clippy::too_many_arguments)]
fn write_file_vbmeta_and_footer(
    file: &File,
    orig_img_size: u64,
    vbmeta_offset: u64,
    mut desc_buf: Vec<u8>,
    props: &[AvbPropDesc],
    partition_size: u64,
    block_size: u64,
    spec: &AvbFooterSignSpec<'_>,
) -> AvbResult<()> {
    for prop in props {
        desc_buf.extend_from_slice(&encode_prop_desc(prop));
    }
    let vbmeta_blob = avb_build_vbmeta_blob(&desc_buf, spec)?;
    let after_vbmeta = pwrite_block_padded(file, &vbmeta_blob, vbmeta_offset, block_size)?;
    let min_needed = after_vbmeta + block_size;
    let final_total_size = if partition_size > 0 {
        if min_needed > partition_size {
            return Err(AvbError::OutOfSpace);
        }
        partition_size
    } else {
        min_needed
    };

    let footer = encode_avbf_footer(orig_img_size, vbmeta_offset, vbmeta_blob.len() as u64);
    let block_usize = usize::try_from(block_size).map_err(|_| AvbError::InvalidArg)?;
    let mut footer_blk = vec![0_u8; block_usize];
    footer_blk[block_usize - AVB_FOOTER_SIZE..].copy_from_slice(&footer);
    file.set_len(final_total_size).map_err(io_err)?;
    pwrite_full(file, &footer_blk, final_total_size - block_size)?;
    file.sync_all().map_err(io_err)?;
    Ok(())
}

fn make_sha256_hashtree_desc(
    part_name: &str,
    image_size: u64,
    tree_size: u64,
    block_size: u64,
    salt: &[u8],
    root_digest: &[u8; 32],
) -> AvbHashtreeDescInfo {
    AvbHashtreeDescInfo {
        dm_verity_version: 1,
        image_size,
        tree_offset: image_size,
        tree_size,
        data_block_size: block_size as u32,
        hash_block_size: block_size as u32,
        hash_algorithm: "sha256".to_owned(),
        partition_name: part_name.to_owned(),
        salt: salt.to_vec(),
        root_digest: root_digest.to_vec(),
        ..Default::default()
    }
}

pub fn avb_predict_hashtree_image_size_for(part_name: &str, clean_sz: u64, salt: &[u8]) -> u64 {
    if part_name.is_empty() || clean_sz < AVB_BLOCK_SIZE || !clean_sz.is_multiple_of(AVB_BLOCK_SIZE)
    {
        return 0;
    }
    let (_, tree_size) = calc_hash_level_offsets(clean_sz, AVB_BLOCK_SIZE, 32);
    let desc = make_sha256_hashtree_desc(
        part_name,
        clean_sz,
        tree_size,
        AVB_BLOCK_SIZE,
        salt,
        &[0_u8; 32],
    );
    let Ok(footer_vb) = build_signed_vbmeta_blob(&encode_hashtree_desc(&desc), 0, 0, false) else {
        return 0;
    };
    let unpadded = clean_sz + tree_size + footer_vb.len() as u64 + 64;
    round_up_u64(unpadded, AVB_BLOCK_SIZE)
}

pub fn avb_calc_max_hashtree_image_size(
    partition_size: u64,
    block_size: u64,
    fec_num_roots: u32,
) -> AvbResult<u64> {
    if partition_size == 0 || block_size == 0 || !partition_size.is_multiple_of(block_size) {
        return Err(AvbError::InvalidArg);
    }
    let (_, max_tree_size) = calc_hash_level_offsets(partition_size, block_size, 32);
    let max_fec_size = if fec_num_roots > 0 {
        fec_calc_max_data_size(partition_size, fec_num_roots, block_size)?
    } else {
        0
    };
    partition_size
        .checked_sub(max_fec_size + max_tree_size + MAX_VBMETA_SIZE + MAX_FOOTER_SIZE)
        .ok_or(AvbError::OutOfSpace)
}

pub fn avb_calc_max_hash_image_size(partition_size: u64, block_size: u64) -> AvbResult<u64> {
    if partition_size == 0 || block_size == 0 || !partition_size.is_multiple_of(block_size) {
        return Err(AvbError::InvalidArg);
    }
    partition_size
        .checked_sub(MAX_VBMETA_SIZE + MAX_FOOTER_SIZE)
        .ok_or(AvbError::OutOfSpace)
}

pub fn build_merkle_tree_from_reader<ReadAt>(
    read_at: &ReadAt,
    clean_sz: u64,
    block_size: u64,
    salt: &[u8],
) -> AvbResult<(Vec<u8>, [u8; 32])>
where
    ReadAt: Fn(u64, &mut [u8]) -> AvbResult<()> + Sync,
{
    let (level_offsets, tree_size) = calc_hash_level_offsets(clean_sz, block_size, 32);
    let tree_len = usize::try_from(tree_size).map_err(|_| AvbError::InvalidArg)?;
    let mut tree = vec![0_u8; tree_len];
    let bsize_usize = usize::try_from(block_size).map_err(|_| AvbError::InvalidArg)?;

    let root_digest: [u8; 32] = if clean_sz == block_size {
        let mut blk = vec![0_u8; bsize_usize];
        read_at(0, &mut blk)?;
        sha256_pair(salt, &blk)
    } else {
        let total_blks = (clean_sz / block_size) as usize;
        let lvl0_off = level_offsets[0] as usize;
        let chunk_blks = total_blks.div_ceil(8).max(1);
        let lvl0_slice = &mut tree[lvl0_off..lvl0_off + total_blks * 32];

        lvl0_slice
            .par_chunks_mut(chunk_blks * 32)
            .enumerate()
            .try_for_each(|(worker_idx, out_digests)| -> AvbResult<()> {
                let start_blk = worker_idx * chunk_blks;
                let my_blks = out_digests.len() / 32;
                let mut io_buf = vec![0_u8; 256 * bsize_usize];
                let mut done = 0_usize;
                while done < my_blks {
                    let batch = (my_blks - done).min(256);
                    read_at(
                        ((start_blk + done) as u64) * block_size,
                        &mut io_buf[..batch * bsize_usize],
                    )?;
                    for inner in 0..batch {
                        let dig = sha256_pair(
                            salt,
                            &io_buf[inner * bsize_usize..(inner + 1) * bsize_usize],
                        );
                        let dig_off = (done + inner) * 32;
                        out_digests[dig_off..dig_off + 32].copy_from_slice(&dig);
                    }
                    done += batch;
                }
                Ok(())
            })?;

        let mut prev_sz = round_up_u64((total_blks * 32) as u64, block_size);
        for lvl in 1..level_offsets.len() {
            let src_off = level_offsets[lvl - 1] as usize;
            let dst_off = level_offsets[lvl] as usize;
            let (dst_half, src_half) = tree.split_at_mut(src_off);
            let mut out_off = 0_usize;
            for blk in src_half[..prev_sz as usize].chunks(bsize_usize) {
                let dig = sha256_pair(salt, blk);
                dst_half[dst_off + out_off..dst_off + out_off + 32].copy_from_slice(&dig);
                out_off += 32;
            }
            prev_sz = round_up_u64(out_off as u64, block_size);
        }

        let top_off = *level_offsets.last().expect("non-empty levels") as usize;
        sha256_pair(salt, &tree[top_off..top_off + bsize_usize])
    };

    Ok((tree, root_digest))
}

pub fn avb_write_hashtree_footer_io<ReadAt, WriteAt, SyncFn>(
    read_at: ReadAt,
    mut write_at: WriteAt,
    sync_fn: SyncFn,
    part_name: &str,
    clean_sz: u64,
    salt: &[u8],
) -> AvbResult<(AvbHashtreeDescInfo, u64)>
where
    ReadAt: Fn(u64, &mut [u8]) -> AvbResult<()> + Sync,
    WriteAt: FnMut(u64, &[u8]) -> AvbResult<()>,
    SyncFn: FnOnce() -> AvbResult<()>,
{
    if part_name.is_empty()
        || clean_sz < AVB_BLOCK_SIZE
        || !clean_sz.is_multiple_of(AVB_BLOCK_SIZE)
        || salt.is_empty()
        || salt.len() > 64
    {
        return Err(AvbError::InvalidArg);
    }
    let (tree, root_digest) =
        build_merkle_tree_from_reader(&read_at, clean_sz, AVB_BLOCK_SIZE, salt)?;
    let tree_size = tree.len() as u64;
    let desc = make_sha256_hashtree_desc(
        part_name,
        clean_sz,
        tree_size,
        AVB_BLOCK_SIZE,
        salt,
        &root_digest,
    );
    let footer_vb = build_signed_vbmeta_blob(&encode_hashtree_desc(&desc), 0, 0, false)?;
    let vbmeta_offset = clean_sz + tree_size;
    let final_img_size = round_up_u64(
        vbmeta_offset + footer_vb.len() as u64 + AVB_FOOTER_SIZE as u64,
        AVB_BLOCK_SIZE,
    );
    let zeros = vec![0_u8; (final_img_size - vbmeta_offset) as usize];

    write_at(clean_sz, &tree)?;
    write_at(vbmeta_offset, &zeros)?;
    write_at(vbmeta_offset, &footer_vb)?;
    let avbf = encode_avbf_footer(clean_sz, vbmeta_offset, footer_vb.len() as u64);
    write_at(final_img_size - AVB_FOOTER_SIZE as u64, &avbf)?;
    sync_fn()?;
    Ok((desc, final_img_size))
}

pub fn avb_erase_footer_file(img_path: &Path) -> AvbResult<()> {
    let file = File::options()
        .read(true)
        .write(true)
        .open(img_path)
        .map_err(io_err)?;
    let total_len = file.metadata().map_err(io_err)?.len();
    let trailer = read_optional_footer(&file, total_len)?.ok_or(AvbError::InvalidArg)?;
    file.set_len(trailer.original_image_size).map_err(io_err)?;
    file.sync_all().map_err(io_err)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn avb_write_hashtree_footer_file(
    img_path: &Path,
    partition_name: &str,
    partition_size: u64,
    block_size: u64,
    hash_alg: &str,
    salt: &[u8],
    fec_num_roots: u32,
    flags: u32,
    props: &[AvbPropDesc],
    spec: &AvbFooterSignSpec<'_>,
) -> AvbResult<AvbHashtreeDescInfo> {
    if partition_name.is_empty()
        || block_size == 0
        || !block_size.is_multiple_of(512)
        || (partition_size > 0 && !partition_size.is_multiple_of(block_size))
        || hash_alg != "sha256"
        || salt.len() > 64
    {
        return Err(AvbError::InvalidArg);
    }

    let (file, original_image_size) = open_rw_and_strip_footer(img_path)?;

    let rounded_img_size = round_up_u64(original_image_size, block_size);
    if rounded_img_size < block_size {
        return Err(AvbError::InvalidArg);
    }
    if rounded_img_size != original_image_size {
        file.set_len(rounded_img_size).map_err(io_err)?;
    }

    if partition_size > 0 {
        let max_img = avb_calc_max_hashtree_image_size(partition_size, block_size, fec_num_roots)?;
        if rounded_img_size > max_img {
            return Err(AvbError::OutOfSpace);
        }
    }

    let read_fn = |off: u64, dst: &mut [u8]| pread_full(&file, dst, off).map_err(AvbError::from);
    let (tree, root_digest) =
        build_merkle_tree_from_reader(&read_fn, rounded_img_size, block_size, salt)?;
    let tree_size = tree.len() as u64;

    let mut cursor = rounded_img_size;
    if tree_size > 0 {
        cursor = pwrite_block_padded(&file, &tree, cursor, block_size)?;
    }

    let (fec_offset, fec_size) = if fec_num_roots > 0 {
        let fec_off = cursor;
        let fec_data = fec_encode_interleaved_stream(&read_fn, cursor, fec_num_roots, block_size)?;
        cursor = pwrite_block_padded(&file, &fec_data, fec_off, block_size)?;
        (fec_off, fec_data.len() as u64)
    } else {
        (0_u64, 0_u64)
    };

    let mut ht_desc = make_sha256_hashtree_desc(
        partition_name,
        rounded_img_size,
        tree_size,
        block_size,
        salt,
        &root_digest,
    );
    ht_desc.fec_num_roots = fec_num_roots;
    ht_desc.fec_offset = fec_offset;
    ht_desc.fec_size = fec_size;
    ht_desc.flags = flags;

    write_file_vbmeta_and_footer(
        &file,
        original_image_size,
        cursor,
        encode_hashtree_desc(&ht_desc),
        props,
        partition_size,
        block_size,
        spec,
    )?;
    Ok(ht_desc)
}

#[allow(clippy::too_many_arguments)]
pub fn avb_write_hash_footer_file(
    img_path: &Path,
    partition_name: &str,
    partition_size: u64,
    hash_alg: &str,
    salt: &[u8],
    flags: u32,
    props: &[AvbPropDesc],
    spec: &AvbFooterSignSpec<'_>,
) -> AvbResult<AvbHashDescInfo> {
    if partition_name.is_empty() || hash_alg != "sha256" || salt.len() > 64 {
        return Err(AvbError::InvalidArg);
    }

    let (file, original_image_size) = open_rw_and_strip_footer(img_path)?;

    if partition_size > 0
        && original_image_size > avb_calc_max_hash_image_size(partition_size, AVB_BLOCK_SIZE)?
    {
        return Err(AvbError::OutOfSpace);
    }

    let img_usize = usize::try_from(original_image_size).map_err(|_| AvbError::InvalidArg)?;
    let mut payload = vec![0_u8; img_usize];
    pread_full(&file, &mut payload, 0)?;
    let digest = sha256_pair(salt, &payload);

    let h_desc = AvbHashDescInfo {
        image_size: original_image_size,
        hash_algorithm: hash_alg.to_owned(),
        partition_name: partition_name.to_owned(),
        salt: salt.to_vec(),
        digest: digest.to_vec(),
        flags,
    };

    let padded_img_size = round_up_u64(original_image_size, AVB_BLOCK_SIZE);
    if padded_img_size > original_image_size {
        file.set_len(padded_img_size).map_err(io_err)?;
    }

    write_file_vbmeta_and_footer(
        &file,
        original_image_size,
        padded_img_size,
        encode_hash_desc(&h_desc),
        props,
        partition_size,
        AVB_BLOCK_SIZE,
        spec,
    )?;
    Ok(h_desc)
}

fn verify_vbmeta_auth(
    vb_blob: &[u8],
    alg_type: u32,
    aux: &[u8],
    expected_pubkey: Option<&[u8]>,
) -> AvbResult<()> {
    if alg_type != 0 {
        let pk_off =
            usize::try_from(qhen_sys::read_be64(vb_blob, 64)).map_err(|_| AvbError::InvalidArg)?;
        let pk_sz =
            usize::try_from(qhen_sys::read_be64(vb_blob, 72)).map_err(|_| AvbError::InvalidArg)?;
        let pk_end = pk_off.checked_add(pk_sz).ok_or(AvbError::InvalidArg)?;
        if pk_end > aux.len() {
            return Err(AvbError::CorruptData);
        }
        let embedded_pk = &aux[pk_off..pk_end];
        if let Some(want_pk) = expected_pubkey
            && !ct_eq(embedded_pk, want_pk)
        {
            return Err(AvbError::KeyRejected);
        }
        verify_vbmeta_blob_with_avbpubkey(vb_blob, embedded_pk)?;
    } else if let Some(want_pk) = expected_pubkey
        && !want_pk.is_empty()
    {
        return Err(AvbError::KeyRejected);
    }
    Ok(())
}

/// Verifies an AVBf-footered hashtree partition's footer trailer, layout bounds, vbmeta signature,
/// and embedded hashtree descriptor against an already-computed expected descriptor without
/// recomputing the Merkle tree or FEC blocks.
pub fn avb_verify_hashtree_footer_desc(
    img_path: &Path,
    expected_pubkey: Option<&[u8]>,
    expected_desc: &AvbHashtreeDescInfo,
) -> AvbResult<()> {
    let file = File::open(img_path).map_err(io_err)?;
    let total_len = file.metadata().map_err(io_err)?.len();
    if total_len < (AVB_HEADER_SIZE + AVB_FOOTER_SIZE) as u64 {
        return Err(AvbError::InvalidArg);
    }

    let trailer = read_optional_footer(&file, total_len)?.ok_or(AvbError::NotFound)?;
    let vb_end = trailer
        .vbmeta_offset
        .checked_add(trailer.vbmeta_size)
        .ok_or(AvbError::CorruptData)?;
    if vb_end
        .checked_add(AVB_FOOTER_SIZE as u64)
        .is_none_or(|end| end > total_len)
        || trailer.original_image_size != expected_desc.image_size
    {
        return Err(AvbError::CorruptData);
    }

    let vb_usize = usize::try_from(trailer.vbmeta_size).map_err(|_| AvbError::InvalidArg)?;
    let mut vb_blob = vec![0_u8; vb_usize];
    pread_full(&file, &mut vb_blob, trailer.vbmeta_offset)?;

    let sections = parse_avb_sections(&vb_blob)?;
    verify_vbmeta_auth(&vb_blob, sections.alg_type, sections.aux, expected_pubkey)?;

    let mut matched = false;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, nbf, entry)) = iter.next_desc()? {
        if parse_chain_desc_entry(tag, nbf, entry).is_some()
            || parse_hash_desc_entry(tag, nbf, entry).is_some()
        {
            return Err(AvbError::InvalidArg);
        }
        let Some(ht_info) = parse_hashtree_desc_entry(tag, nbf, entry) else {
            continue;
        };
        if matched || &ht_info != expected_desc {
            return Err(AvbError::CorruptData);
        }
        let tree_end = ht_info
            .tree_offset
            .checked_add(ht_info.tree_size)
            .ok_or(AvbError::CorruptData)?;
        let fec_end = ht_info
            .fec_offset
            .checked_add(ht_info.fec_size)
            .ok_or(AvbError::CorruptData)?;
        if ht_info.image_size > trailer.vbmeta_offset
            || (ht_info.tree_size > 0
                && (ht_info.tree_offset < ht_info.image_size || tree_end > trailer.vbmeta_offset))
            || (ht_info.fec_size > 0
                && (ht_info.fec_offset < tree_end.max(ht_info.image_size)
                    || fec_end > trailer.vbmeta_offset))
        {
            return Err(AvbError::CorruptData);
        }
        matched = true;
    }

    if !matched {
        return Err(AvbError::NotFound);
    }
    Ok(())
}

/// Verify a vbmeta or AVBf-footered partition image (signature, pubkey, chains, hashes, hashtree, FEC).
pub fn avb_verify_image_file(
    img_path: &Path,
    expected_pubkey: Option<&[u8]>,
    expected_chains: &[(String, u32, Vec<u8>)],
) -> AvbResult<()> {
    let file = File::open(img_path).map_err(io_err)?;
    let total_len = file.metadata().map_err(io_err)?.len();
    if total_len < AVB_HEADER_SIZE as u64 {
        return Err(AvbError::InvalidArg);
    }

    let (vb_offset, vb_len, has_footer) = match read_optional_footer(&file, total_len)? {
        Some(trailer) => (trailer.vbmeta_offset, trailer.vbmeta_size, true),
        None => (0_u64, total_len, false),
    };

    let vb_usize = usize::try_from(vb_len).map_err(|_| AvbError::InvalidArg)?;
    let mut vb_blob = vec![0_u8; vb_usize];
    pread_full(&file, &mut vb_blob, vb_offset)?;

    let sections = parse_avb_sections(&vb_blob)?;
    verify_vbmeta_auth(&vb_blob, sections.alg_type, sections.aux, expected_pubkey)?;

    let mut actual_chains = Vec::new();
    let mut iter = AvbDescIter::new(sections.descs);
    let read_fn = |off: u64, dst: &mut [u8]| pread_full(&file, dst, off).map_err(AvbError::from);

    while let Some((tag, nbf, entry)) = iter.next_desc()? {
        if let Some(chain) = parse_chain_desc_entry(tag, nbf, entry) {
            actual_chains.push(chain);
        } else if let Some(hash_info) = parse_hash_desc_entry(tag, nbf, entry) {
            if has_footer {
                if hash_info.digest.is_empty() {
                    return Err(AvbError::CorruptData);
                }
                let img_sz =
                    usize::try_from(hash_info.image_size).map_err(|_| AvbError::InvalidArg)?;
                let mut img_data = vec![0_u8; img_sz];
                pread_full(&file, &mut img_data, 0)?;
                if !ct_eq(&sha256_pair(&hash_info.salt, &img_data), &hash_info.digest) {
                    return Err(AvbError::CorruptData);
                }
            }
        } else if let Some(ht_info) = parse_hashtree_desc_entry(tag, nbf, entry)
            && has_footer
        {
            let bsize = u64::from(ht_info.data_block_size);
            let (calc_tree, calc_root) =
                build_merkle_tree_from_reader(&read_fn, ht_info.image_size, bsize, &ht_info.salt)?;
            if !ct_eq(&calc_root, &ht_info.root_digest) {
                return Err(AvbError::CorruptData);
            }
            if ht_info.tree_size > 0 {
                let tree_usize =
                    usize::try_from(ht_info.tree_size).map_err(|_| AvbError::InvalidArg)?;
                let mut on_disk_tree = vec![0_u8; tree_usize];
                pread_full(&file, &mut on_disk_tree, ht_info.tree_offset)?;
                if on_disk_tree != calc_tree {
                    return Err(AvbError::CorruptData);
                }
            }
            if ht_info.fec_num_roots > 0 && ht_info.fec_size > 0 {
                let fec_usize =
                    usize::try_from(ht_info.fec_size).map_err(|_| AvbError::InvalidArg)?;
                let mut on_disk_fec = vec![0_u8; fec_usize];
                pread_full(&file, &mut on_disk_fec, ht_info.fec_offset)?;
                fec_verify_interleaved_stream(
                    &read_fn,
                    ht_info.fec_offset,
                    ht_info.fec_num_roots,
                    bsize,
                    &on_disk_fec,
                )?;
            }
        }
    }

    if actual_chains.len() != expected_chains.len() {
        return Err(AvbError::InvalidArg);
    }
    for (want_name, want_slot, want_pub) in expected_chains {
        let matched = actual_chains
            .iter()
            .find(|desc| desc.partition_name == *want_name)
            .ok_or(AvbError::NotFound)?;
        if matched.rollback_index_location != *want_slot || !ct_eq(&matched.public_key, want_pub) {
            return Err(AvbError::KeyRejected);
        }
    }

    Ok(())
}
