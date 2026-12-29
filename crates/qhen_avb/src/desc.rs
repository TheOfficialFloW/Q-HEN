//! AVB 1.x descriptor encoding, iteration, and parsing.

use qhen_sys::{read_be32, read_be64, round_up_u64, write_be32, write_be64};

use crate::error::{AvbError, AvbResult};
use crate::{
    AVB_CHAIN_DESC_FIXED_SIZE, AVB_DESC_HEADER_SIZE, AVB_HASH_DESC_FIXED_SIZE,
    AVB_HASHTREE_DESC_FIXED_SIZE, AVB_PROP_DESC_FIXED_SIZE, AVB_TAG_CHAIN_PARTITION_DESC,
    AVB_TAG_HASH_DESC, AVB_TAG_HASHTREE_DESC, AVB_TAG_PROPERTY_DESC,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvbHashtreeDescInfo {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub root_digest: Vec<u8>,
    pub flags: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvbHashDescInfo {
    pub image_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvbChainDescInfo {
    pub rollback_index_location: u32,
    pub partition_name: String,
    pub public_key: Vec<u8>,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvbPropDesc {
    pub key: String,
    pub value: String,
}

fn alloc_descriptor(tag: u64, fixed_size: usize, tail_bytes: usize) -> Vec<u8> {
    let nbf_raw = (fixed_size - AVB_DESC_HEADER_SIZE + tail_bytes) as u64;
    let nbf = round_up_u64(nbf_raw, 8) as usize;
    let mut out = vec![0_u8; AVB_DESC_HEADER_SIZE + nbf];
    write_be64(&mut out, 0, tag);
    write_be64(&mut out, 8, nbf as u64);
    out
}

fn write_nul_padded_str(dst: &mut [u8], text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
}

fn read_nul_trimmed_str(src: &[u8]) -> String {
    let end = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    String::from_utf8_lossy(&src[..end]).into_owned()
}

pub fn encode_hashtree_desc(info: &AvbHashtreeDescInfo) -> Vec<u8> {
    let pname = info.partition_name.as_bytes();
    let tail = pname.len() + info.salt.len() + info.root_digest.len();
    let mut out = alloc_descriptor(AVB_TAG_HASHTREE_DESC, AVB_HASHTREE_DESC_FIXED_SIZE, tail);

    write_be32(&mut out, 16, info.dm_verity_version);
    write_be64(&mut out, 20, info.image_size);
    write_be64(&mut out, 28, info.tree_offset);
    write_be64(&mut out, 36, info.tree_size);
    write_be32(&mut out, 44, info.data_block_size);
    write_be32(&mut out, 48, info.hash_block_size);
    write_be32(&mut out, 52, info.fec_num_roots);
    write_be64(&mut out, 56, info.fec_offset);
    write_be64(&mut out, 64, info.fec_size);
    write_nul_padded_str(&mut out[72..104], &info.hash_algorithm);
    write_be32(&mut out, 104, pname.len() as u32);
    write_be32(&mut out, 108, info.salt.len() as u32);
    write_be32(&mut out, 112, info.root_digest.len() as u32);
    write_be32(&mut out, 116, info.flags);

    let mut pos = AVB_HASHTREE_DESC_FIXED_SIZE;
    for part in [pname, &info.salt, &info.root_digest] {
        out[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    out
}

pub fn encode_hash_desc(info: &AvbHashDescInfo) -> Vec<u8> {
    let pname = info.partition_name.as_bytes();
    let tail = pname.len() + info.salt.len() + info.digest.len();
    let mut out = alloc_descriptor(AVB_TAG_HASH_DESC, AVB_HASH_DESC_FIXED_SIZE, tail);

    write_be64(&mut out, 16, info.image_size);
    write_nul_padded_str(&mut out[24..56], &info.hash_algorithm);
    write_be32(&mut out, 56, pname.len() as u32);
    write_be32(&mut out, 60, info.salt.len() as u32);
    write_be32(&mut out, 64, info.digest.len() as u32);
    write_be32(&mut out, 68, info.flags);

    let mut pos = AVB_HASH_DESC_FIXED_SIZE;
    for part in [pname, &info.salt, &info.digest] {
        out[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    out
}

pub fn encode_chain_partition_desc(
    rollback_index_location: u32,
    partition_name: &str,
    public_key: &[u8],
    flags: u32,
) -> Vec<u8> {
    let pname = partition_name.as_bytes();
    let mut out = alloc_descriptor(
        AVB_TAG_CHAIN_PARTITION_DESC,
        AVB_CHAIN_DESC_FIXED_SIZE,
        pname.len() + public_key.len(),
    );

    write_be32(&mut out, 16, rollback_index_location);
    write_be32(&mut out, 20, pname.len() as u32);
    write_be32(&mut out, 24, public_key.len() as u32);
    write_be32(&mut out, 28, flags);

    let pk_off = AVB_CHAIN_DESC_FIXED_SIZE + pname.len();
    out[AVB_CHAIN_DESC_FIXED_SIZE..pk_off].copy_from_slice(pname);
    out[pk_off..pk_off + public_key.len()].copy_from_slice(public_key);
    out
}

pub fn encode_prop_desc(prop: &AvbPropDesc) -> Vec<u8> {
    let key = prop.key.as_bytes();
    let val = prop.value.as_bytes();
    let mut out = alloc_descriptor(
        AVB_TAG_PROPERTY_DESC,
        AVB_PROP_DESC_FIXED_SIZE,
        key.len() + 1 + val.len() + 1,
    );

    write_be64(&mut out, 16, key.len() as u64);
    write_be64(&mut out, 24, val.len() as u64);
    let key_start = AVB_PROP_DESC_FIXED_SIZE;
    let val_start = key_start + key.len() + 1;
    out[key_start..key_start + key.len()].copy_from_slice(key);
    out[val_start..val_start + val.len()].copy_from_slice(val);
    out
}

pub type AvbDescEntry<'a> = (u64, usize, &'a [u8]);

pub struct AvbDescIter<'a> {
    rem: &'a [u8],
}

impl<'a> AvbDescIter<'a> {
    pub fn new(descs: &'a [u8]) -> Self {
        Self { rem: descs }
    }

    pub fn next_desc(&mut self) -> AvbResult<Option<AvbDescEntry<'a>>> {
        if self.rem.len() < AVB_DESC_HEADER_SIZE {
            return Ok(None);
        }
        let tag = read_be64(self.rem, 0);
        let nbf = usize::try_from(read_be64(self.rem, 8)).map_err(|_| AvbError::InvalidArg)?;
        if nbf > self.rem.len() - AVB_DESC_HEADER_SIZE {
            return Err(AvbError::InvalidArg);
        }
        let entry_len = AVB_DESC_HEADER_SIZE + nbf;
        let entry = &self.rem[..entry_len];
        self.rem = &self.rem[entry_len..];
        Ok(Some((tag, nbf, entry)))
    }
}

pub fn parse_prop_desc_entry(tag: u64, nbf: usize, desc: &[u8]) -> Option<AvbPropDesc> {
    if tag != AVB_TAG_PROPERTY_DESC || nbf < AVB_PROP_DESC_FIXED_SIZE - AVB_DESC_HEADER_SIZE {
        return None;
    }
    let key_len = usize::try_from(read_be64(desc, 16)).ok()?;
    let val_len = usize::try_from(read_be64(desc, 24)).ok()?;
    let key_start = AVB_PROP_DESC_FIXED_SIZE;
    let val_start = key_start.checked_add(key_len)?.checked_add(1)?;
    let val_end = val_start.checked_add(val_len)?;
    if val_end > desc.len() {
        return None;
    }
    Some(AvbPropDesc {
        key: std::str::from_utf8(&desc[key_start..key_start + key_len])
            .ok()?
            .to_owned(),
        value: std::str::from_utf8(&desc[val_start..val_end])
            .ok()?
            .to_owned(),
    })
}

pub fn parse_hashtree_desc_entry(tag: u64, nbf: usize, desc: &[u8]) -> Option<AvbHashtreeDescInfo> {
    if tag != AVB_TAG_HASHTREE_DESC || nbf < AVB_HASHTREE_DESC_FIXED_SIZE - AVB_DESC_HEADER_SIZE {
        return None;
    }
    let pname_len = read_be32(desc, 104) as usize;
    let salt_len = read_be32(desc, 108) as usize;
    let dig_len = read_be32(desc, 112) as usize;
    let total = AVB_HASHTREE_DESC_FIXED_SIZE
        .checked_add(pname_len)?
        .checked_add(salt_len)?
        .checked_add(dig_len)?;
    if total > desc.len() || pname_len == 0 {
        return None;
    }

    let pname_end = AVB_HASHTREE_DESC_FIXED_SIZE + pname_len;
    let dig_start = pname_end + salt_len;
    Some(AvbHashtreeDescInfo {
        dm_verity_version: read_be32(desc, 16),
        image_size: read_be64(desc, 20),
        tree_offset: read_be64(desc, 28),
        tree_size: read_be64(desc, 36),
        data_block_size: read_be32(desc, 44),
        hash_block_size: read_be32(desc, 48),
        fec_num_roots: read_be32(desc, 52),
        fec_offset: read_be64(desc, 56),
        fec_size: read_be64(desc, 64),
        hash_algorithm: read_nul_trimmed_str(&desc[72..104]),
        partition_name: std::str::from_utf8(&desc[AVB_HASHTREE_DESC_FIXED_SIZE..pname_end])
            .ok()?
            .to_owned(),
        salt: desc[pname_end..dig_start].to_vec(),
        root_digest: desc[dig_start..dig_start + dig_len].to_vec(),
        flags: read_be32(desc, 116),
    })
}

pub fn parse_hash_desc_entry(tag: u64, nbf: usize, desc: &[u8]) -> Option<AvbHashDescInfo> {
    if tag != AVB_TAG_HASH_DESC || nbf < AVB_HASH_DESC_FIXED_SIZE - AVB_DESC_HEADER_SIZE {
        return None;
    }
    let pname_len = read_be32(desc, 56) as usize;
    let salt_len = read_be32(desc, 60) as usize;
    let dig_len = read_be32(desc, 64) as usize;
    let total = AVB_HASH_DESC_FIXED_SIZE
        .checked_add(pname_len)?
        .checked_add(salt_len)?
        .checked_add(dig_len)?;
    if total > desc.len() || pname_len == 0 || salt_len > 64 || dig_len > 64 {
        return None;
    }

    let salt_start = AVB_HASH_DESC_FIXED_SIZE + pname_len;
    let dig_start = salt_start + salt_len;
    Some(AvbHashDescInfo {
        image_size: read_be64(desc, 16),
        hash_algorithm: read_nul_trimmed_str(&desc[24..56]),
        partition_name: std::str::from_utf8(&desc[AVB_HASH_DESC_FIXED_SIZE..salt_start])
            .ok()?
            .to_owned(),
        salt: desc[salt_start..dig_start].to_vec(),
        digest: desc[dig_start..dig_start + dig_len].to_vec(),
        flags: read_be32(desc, 68),
    })
}

pub fn parse_chain_desc_entry(tag: u64, nbf: usize, desc: &[u8]) -> Option<AvbChainDescInfo> {
    if tag != AVB_TAG_CHAIN_PARTITION_DESC || nbf < AVB_CHAIN_DESC_FIXED_SIZE - AVB_DESC_HEADER_SIZE
    {
        return None;
    }
    let pname_len = read_be32(desc, 20) as usize;
    let pk_len = read_be32(desc, 24) as usize;
    let total = AVB_CHAIN_DESC_FIXED_SIZE
        .checked_add(pname_len)?
        .checked_add(pk_len)?;
    if total > desc.len() || pname_len == 0 {
        return None;
    }

    let pk_start = AVB_CHAIN_DESC_FIXED_SIZE + pname_len;
    Some(AvbChainDescInfo {
        rollback_index_location: read_be32(desc, 16),
        partition_name: std::str::from_utf8(&desc[AVB_CHAIN_DESC_FIXED_SIZE..pk_start])
            .ok()?
            .to_owned(),
        public_key: desc[pk_start..pk_start + pk_len].to_vec(),
        flags: read_be32(desc, 28),
    })
}
