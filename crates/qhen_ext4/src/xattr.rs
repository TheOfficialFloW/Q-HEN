//! Ext4 inline (ibody) and external block extended attribute parsing and encoding.

use crate::csum::{read_le16, read_le32, update_xattr_block_checksum, write_le16, write_le32};
use crate::error::{Ext4Error, Ext4Result};

pub const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;

pub const EXT4_XATTR_INDEX_USER: u8 = 1;
pub const EXT4_XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
pub const EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;
pub const EXT4_XATTR_INDEX_TRUSTED: u8 = 4;
pub const EXT4_XATTR_INDEX_SECURITY: u8 = 6;
pub const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;
pub const EXT4_XATTR_INDEX_RICHACL: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4Xattr {
    pub name_index: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

fn align4(val: usize) -> usize {
    (val + 3) & !3
}

pub fn parse_xattr_name(full_name: &str) -> Ext4Result<(u8, Vec<u8>)> {
    const EXACT: &[(&str, u8)] = &[
        ("system.posix_acl_access", EXT4_XATTR_INDEX_POSIX_ACL_ACCESS),
        (
            "system.posix_acl_default",
            EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT,
        ),
        ("system.richacl", EXT4_XATTR_INDEX_RICHACL),
    ];
    if let Some(&(_, idx)) = EXACT.iter().find(|&&(name, _)| name == full_name) {
        return Ok((idx, Vec::new()));
    }
    const PREFIXES: &[(&str, u8)] = &[
        ("security.", EXT4_XATTR_INDEX_SECURITY),
        ("user.", EXT4_XATTR_INDEX_USER),
        ("trusted.", EXT4_XATTR_INDEX_TRUSTED),
        ("system.", EXT4_XATTR_INDEX_SYSTEM),
    ];
    for &(prefix, idx) in PREFIXES {
        if let Some(rest) = full_name.strip_prefix(prefix) {
            return Ok((idx, rest.as_bytes().to_vec()));
        }
    }
    Err(Ext4Error::InvalidArg)
}

pub fn format_xattr_name(entry: &Ext4Xattr) -> Ext4Result<String> {
    let short_name = std::str::from_utf8(&entry.name).map_err(|_| Ext4Error::BadUtf8)?;
    match entry.name_index {
        EXT4_XATTR_INDEX_USER => Ok(format!("user.{short_name}")),
        EXT4_XATTR_INDEX_POSIX_ACL_ACCESS => Ok("system.posix_acl_access".to_owned()),
        EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT => Ok("system.posix_acl_default".to_owned()),
        EXT4_XATTR_INDEX_TRUSTED => Ok(format!("trusted.{short_name}")),
        EXT4_XATTR_INDEX_SECURITY => Ok(format!("security.{short_name}")),
        EXT4_XATTR_INDEX_SYSTEM => Ok(format!("system.{short_name}")),
        EXT4_XATTR_INDEX_RICHACL => Ok("system.richacl".to_owned()),
        _ => Err(Ext4Error::Unsupported),
    }
}

pub fn sort_xattrs(entries: &mut [Ext4Xattr]) {
    entries.sort_by(|lhs, rhs| {
        lhs.name_index
            .cmp(&rhs.name_index)
            .then_with(|| lhs.name.len().cmp(&rhs.name.len()))
            .then_with(|| lhs.name.cmp(&rhs.name))
    });
}

fn hash_entry(name: &[u8], value: &[u8]) -> u32 {
    let mut hash = 0_u32;
    for &byte in name {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(byte);
    }
    for chunk in value.chunks(4) {
        let mut word = [0_u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes(word);
    }
    hash
}

fn hash_block(entry_hashes: &[u32]) -> u32 {
    let mut hash = 0_u32;
    for &entry_hash in entry_hashes {
        if entry_hash == 0 {
            return 0;
        }
        hash = (hash << 16) ^ (hash >> 16) ^ entry_hash;
    }
    hash
}

fn parse_entries_region(entries_buf: &[u8], value_base: &[u8]) -> Ext4Result<Vec<Ext4Xattr>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos + 4 <= entries_buf.len() {
        if read_le32(entries_buf, pos) == 0 {
            break;
        }
        if pos + 16 > entries_buf.len() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        let name_len = entries_buf[pos] as usize;
        let name_index = entries_buf[pos + 1];
        let value_offs = read_le16(entries_buf, pos + 2) as usize;
        let value_inum = read_le32(entries_buf, pos + 4);
        let value_size = read_le32(entries_buf, pos + 8) as usize;
        let step = align4(16 + name_len);
        if value_inum != 0 || pos + step > entries_buf.len() {
            return Err(Ext4Error::Unsupported);
        }
        let name = entries_buf[pos + 16..pos + 16 + name_len].to_vec();
        let value = if value_size == 0 {
            Vec::new()
        } else {
            let end = value_offs
                .checked_add(value_size)
                .ok_or(Ext4Error::Io(libc::EIO))?;
            if end > value_base.len() {
                return Err(Ext4Error::Io(libc::EIO));
            }
            value_base[value_offs..end].to_vec()
        };
        out.push(Ext4Xattr {
            name_index,
            name,
            value,
        });
        pos += step;
    }
    Ok(out)
}

pub fn read_inline_xattrs(inode: &[u8]) -> Ext4Result<Vec<Ext4Xattr>> {
    if inode.len() <= 132 {
        return Ok(Vec::new());
    }
    let ibody_off = 128_usize + (read_le16(inode, 0x80) as usize);
    if ibody_off + 4 > inode.len() || read_le32(inode, ibody_off) != EXT4_XATTR_MAGIC {
        return Ok(Vec::new());
    }
    let region = &inode[ibody_off + 4..];
    parse_entries_region(region, region)
}

pub fn read_block_xattrs(blk: &[u8]) -> Ext4Result<Vec<Ext4Xattr>> {
    if blk.len() < 36 || read_le32(blk, 0) != EXT4_XATTR_MAGIC {
        return Err(Ext4Error::Io(libc::EIO));
    }
    parse_entries_region(&blk[32..], blk)
}

fn encode_entries_region(
    buf: &mut [u8],
    entries_start: usize,
    entries: &[Ext4Xattr],
    compute_hashes: bool,
) -> Option<u32> {
    let mut sorted = entries.to_vec();
    sort_xattrs(&mut sorted);

    let entries_bytes: usize = sorted
        .iter()
        .map(|e| align4(16 + e.name.len()))
        .sum::<usize>()
        + 4;
    let values_bytes: usize = sorted.iter().map(|e| align4(e.value.len())).sum();
    if entries_start + entries_bytes + values_bytes > buf.len() {
        return None;
    }

    buf.fill(0);
    let mut entry_pos = entries_start;
    let mut val_end = buf.len();
    let mut entry_hashes = Vec::with_capacity(if compute_hashes { sorted.len() } else { 0 });

    for entry in &sorted {
        val_end -= align4(entry.value.len());
        let value_offs = if entry.value.is_empty() { 0 } else { val_end };
        if !entry.value.is_empty() {
            buf[val_end..val_end + entry.value.len()].copy_from_slice(&entry.value);
        }
        let ehash = if compute_hashes {
            let h = hash_entry(&entry.name, &entry.value);
            entry_hashes.push(h);
            h
        } else {
            0
        };
        buf[entry_pos] = entry.name.len() as u8;
        buf[entry_pos + 1] = entry.name_index;
        write_le16(buf, entry_pos + 2, value_offs as u16);
        write_le32(buf, entry_pos + 4, 0);
        write_le32(buf, entry_pos + 8, entry.value.len() as u32);
        write_le32(buf, entry_pos + 12, ehash);
        buf[entry_pos + 16..entry_pos + 16 + entry.name.len()].copy_from_slice(&entry.name);
        entry_pos += align4(16 + entry.name.len());
    }

    Some(if compute_hashes {
        hash_block(&entry_hashes)
    } else {
        0
    })
}

pub fn try_encode_inline_xattrs(inode: &mut [u8], entries: &[Ext4Xattr]) -> bool {
    if inode.len() <= 132 {
        return entries.is_empty();
    }
    let ibody_off = 128_usize + (read_le16(inode, 0x80) as usize);
    if ibody_off + 4 > inode.len() {
        return entries.is_empty();
    }
    if entries.is_empty() {
        inode[ibody_off..].fill(0);
        return true;
    }
    if encode_entries_region(&mut inode[ibody_off + 4..], 0, entries, false).is_none() {
        return false;
    }
    write_le32(inode, ibody_off, EXT4_XATTR_MAGIC);
    true
}

pub fn try_encode_block_xattrs(
    sb: &[u8; 1024],
    phys_block: u64,
    refcount: u32,
    blk: &mut [u8],
    entries: &[Ext4Xattr],
) -> bool {
    if blk.len() < 64 {
        return false;
    }
    let Some(block_hash) = encode_entries_region(blk, 32, entries, true) else {
        return false;
    };
    write_le32(blk, 0x00, EXT4_XATTR_MAGIC);
    write_le32(blk, 0x04, refcount);
    write_le32(blk, 0x08, 1);
    write_le32(blk, 0x0c, block_hash);
    update_xattr_block_checksum(sb, phys_block, blk);
    true
}
