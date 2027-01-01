//! In-place ZIP archive mutation, RFC 1951 bit-padding, and Android AXML/ARSC patchers.

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use qhen_sys::crc32_ieee;
use std::collections::HashSet;
use std::io::{Cursor, Read, Write};
use zip::{CompressionMethod, ZipArchive};

use super::dex::{DexTables, patch_single_dex, read_i32, read_u16, read_u32, write_u16, write_u32};
use super::{
    ANDROID_ATTR_NAME, ANDROID_ATTR_PERMISSION, ANDROID_ATTR_SHARED_USER_ID,
    ARSC_CHUNK_STRING_POOL, ARSC_CHUNK_TABLE_PACKAGE, ARSC_CHUNK_TABLE_TYPE,
    AXML_CHUNK_END_ELEMENT, AXML_CHUNK_RES_MAP, AXML_CHUNK_START_ELEMENT, AXML_FILE_MAGIC,
    AXML_UTF8_FLAG, SYSTEM_UI_PROFILE_RECEIVER_CLS, SYSTEM_UI_PS_RECEIVER_CLS,
    SYSTEM_UI_STATUS_BAR_RECEIVER_MANIFEST_CLS, find_bytes, is_classes_dex,
};

const ZIP_LFH_SIG: u32 = 0x0403_4B50;
const ZIP_CDE_SIG: u32 = 0x0201_4B50;
const ZIP_DD_SIG: u32 = 0x0807_4B50;
const ZIP_GPB_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_EXTRA_ALIGNMENT_ID: u16 = 0xD935;

const QMASTER_KIOSK_BOOT_COMPONENTS: &[&str] = &[
    "com.playstation.qlite.qmaster.BootWallpaperActivity",
    "com.playstation.qlite.qmaster.BootBroadcastReceiver",
];

pub(super) fn patch_stored_dex_entries(
    buf: &mut [u8],
    markers: &[&str],
    mut patch: impl FnMut(&mut [u8], &DexTables) -> Result<bool>,
) -> Result<()> {
    patch_stored_zip_entries(buf, is_classes_dex, |orig_dex| {
        let has_marker = markers
            .iter()
            .any(|marker| find_bytes(orig_dex, marker.as_bytes(), 0, orig_dex.len()).is_some());
        if !has_marker {
            return Ok(None);
        }
        patch_single_dex(orig_dex, |dex, tables| patch(dex, tables))
    })
}

pub(super) fn patch_stored_zip_entries(
    buf: &mut [u8],
    mut should_visit: impl FnMut(&str) -> bool,
    mut patch: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<()> {
    struct StoredEntrySpan {
        name: String,
        lfh_off: usize,
        cde_off: usize,
        data_off: usize,
        size: usize,
    }

    let spans = {
        let mut archive =
            ZipArchive::new(Cursor::new(&*buf)).context("Invalid APK/JAR ZIP archive")?;
        let mut collected = Vec::new();
        for idx in 0..archive.len() {
            let file = archive.by_index(idx)?;
            if file.compression() != CompressionMethod::Stored {
                continue;
            }
            let name = file.name()?;
            if !should_visit(&name) {
                continue;
            }
            let data_off = usize::try_from(
                file.data_start()
                    .with_context(|| format!("Missing ZIP data offset for {name}"))?,
            )?;
            let size = usize::try_from(file.size())?;
            collected.push(StoredEntrySpan {
                name: name.into_owned(),
                lfh_off: usize::try_from(file.header_start())?,
                cde_off: usize::try_from(file.central_header_start())?,
                data_off,
                size,
            });
        }
        collected
    };

    for entry in spans {
        let data_end = entry
            .data_off
            .checked_add(entry.size)
            .context("ZIP stored entry end overflow")?;
        let existing = buf
            .get(entry.data_off..data_end)
            .with_context(|| format!("Truncated ZIP stored entry for {}", entry.name))?;
        let Some(new_bytes) = patch(existing)? else {
            continue;
        };
        if new_bytes.len() != entry.size {
            bail!(
                "Length mismatch for {}: {} != {}",
                entry.name,
                new_bytes.len(),
                entry.size
            );
        }
        if existing == new_bytes.as_slice() {
            continue;
        }
        if read_u32(buf, entry.lfh_off)? != ZIP_LFH_SIG {
            bail!(
                "Invalid LFH magic at 0x{:x} for {}",
                entry.lfh_off,
                entry.name
            );
        }
        if read_u32(buf, entry.cde_off)? != ZIP_CDE_SIG {
            bail!(
                "Invalid CDE magic at 0x{:x} for {}",
                entry.cde_off,
                entry.name
            );
        }
        let new_crc = crc32_ieee(&new_bytes);
        buf[entry.data_off..data_end].copy_from_slice(&new_bytes);
        write_u32(buf, entry.lfh_off + 14, new_crc)?;
        write_u32(buf, entry.cde_off + 16, new_crc)?;
    }
    Ok(())
}

struct DeflateBitReader<'src> {
    buf: &'src [u8],
    pos_bit: usize,
}

impl<'src> DeflateBitReader<'src> {
    fn read_bits(&mut self, count: usize) -> Result<u32> {
        let mut out = 0u32;
        for shift in 0..count {
            let byte = *self
                .buf
                .get(self.pos_bit >> 3)
                .context("Truncated DEFLATE bitstream")?;
            let bit = u32::from((byte >> (self.pos_bit & 7)) & 1);
            out |= bit << shift;
            self.pos_bit += 1;
        }
        Ok(out)
    }

    fn align_byte(&mut self) {
        self.pos_bit = (self.pos_bit + 7) & !7;
    }

    fn skip_bytes(&mut self, byte_count: usize) -> Result<()> {
        let end_bit = byte_count
            .checked_mul(8)
            .and_then(|bits| self.pos_bit.checked_add(bits))
            .context("DEFLATE stored block overflow")?;
        if end_bit > self.buf.len() * 8 {
            bail!("Truncated DEFLATE stored block");
        }
        self.pos_bit = end_bit;
        Ok(())
    }
}

struct DeflateBitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl DeflateBitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_len: 0,
        }
    }

    fn push_bit(&mut self, bit: u8) {
        if (self.bit_len & 7) == 0 {
            self.bytes.push(0);
        }
        if (bit & 1) != 0 {
            let idx = self.bit_len >> 3;
            self.bytes[idx] |= 1u8 << (self.bit_len & 7);
        }
        self.bit_len += 1;
    }

    fn push_bits_lsb(&mut self, val: u32, count: usize) {
        for shift in 0..count {
            self.push_bit(((val >> shift) & 1) as u8);
        }
    }

    fn copy_bits_from(&mut self, src: &[u8], start_bit: usize, end_bit: usize) {
        for pos in start_bit..end_bit {
            self.push_bit((src[pos >> 3] >> (pos & 7)) & 1);
        }
    }
}

struct CanonHuff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl CanonHuff {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if usize::from(len) >= counts.len() {
                bail!("Invalid DEFLATE Huffman bit length {len}");
            }
            counts[usize::from(len)] += 1;
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let total: usize = counts[1..].iter().map(|&cnt| usize::from(cnt)).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = usize::from(offsets[usize::from(len)]);
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut DeflateBitReader<'_>) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=15usize {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = index + ((code - first) as usize);
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .context("Malformed DEFLATE Huffman symbol");
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        bail!("Invalid DEFLATE Huffman code sequence")
    }
}

struct DeflateStreamLayout {
    end_bit: usize,
    last_hclen_bit: Option<(usize, u8, usize)>,
}

fn decode_dynamic_huffman_tables(
    reader: &mut DeflateBitReader<'_>,
) -> Result<(CanonHuff, CanonHuff, (usize, u8, usize))> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = (reader.read_bits(5)? as usize) + 257;
    let hdist = (reader.read_bits(5)? as usize) + 1;
    let hclen_pos = reader.pos_bit;
    let hclen_raw = reader.read_bits(4)? as u8;
    let hclen = usize::from(hclen_raw) + 4;
    let mut cl_lens = [0u8; 19];
    for &cl_sym in CL_ORDER.iter().take(hclen) {
        cl_lens[cl_sym] = reader.read_bits(3)? as u8;
    }
    let after_clens = reader.pos_bit;
    let cl_huff = CanonHuff::from_lengths(&cl_lens)?;
    let mut lens = Vec::with_capacity(hlit + hdist);
    while lens.len() < hlit + hdist {
        let sym = cl_huff.decode(reader)?;
        if sym < 16 {
            lens.push(sym as u8);
        } else if sym == 16 {
            let prev = *lens
                .last()
                .context("Invalid DEFLATE RLE code 16 at start")?;
            let rep = 3 + (reader.read_bits(2)? as usize);
            lens.resize(lens.len() + rep, prev);
        } else if sym == 17 {
            let rep = 3 + (reader.read_bits(3)? as usize);
            lens.resize(lens.len() + rep, 0);
        } else if sym == 18 {
            let rep = 11 + (reader.read_bits(7)? as usize);
            lens.resize(lens.len() + rep, 0);
        } else {
            bail!("Invalid DEFLATE code-length symbol {sym}");
        }
    }
    if lens.len() != hlit + hdist {
        bail!("DEFLATE Huffman code-length table overflow");
    }
    Ok((
        CanonHuff::from_lengths(&lens[..hlit])?,
        CanonHuff::from_lengths(&lens[hlit..])?,
        (hclen_pos, hclen_raw, after_clens),
    ))
}

fn build_fixed_huffman_tables() -> Result<(CanonHuff, CanonHuff)> {
    let mut lit_lens = [0u8; 288];
    lit_lens[0..=143].fill(8);
    lit_lens[144..=255].fill(9);
    lit_lens[256..=279].fill(7);
    lit_lens[280..=287].fill(8);
    let dist_lens = [5u8; 32];
    Ok((
        CanonHuff::from_lengths(&lit_lens)?,
        CanonHuff::from_lengths(&dist_lens)?,
    ))
}

fn inspect_deflate_bitstream(deflate: &[u8]) -> Result<DeflateStreamLayout> {
    let mut reader = DeflateBitReader {
        buf: deflate,
        pos_bit: 0,
    };
    let mut last_hclen_bit;

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        last_hclen_bit = None;

        match btype {
            0 => {
                reader.align_byte();
                let raw_len = reader.read_bits(16)? as u16;
                let nlen = reader.read_bits(16)? as u16;
                if raw_len != !nlen {
                    bail!("Corrupted DEFLATE stored block lengths");
                }
                reader.skip_bytes(usize::from(raw_len))?;
            }
            1 | 2 => {
                let (litlen_huff, dist_huff) = if btype == 1 {
                    build_fixed_huffman_tables()?
                } else {
                    let (lit, dist, hclen_info) = decode_dynamic_huffman_tables(&mut reader)?;
                    last_hclen_bit = Some(hclen_info);
                    (lit, dist)
                };

                loop {
                    let sym = litlen_huff.decode(&mut reader)?;
                    if sym < 256 {
                        continue;
                    }
                    if sym == 256 {
                        break;
                    }
                    if sym > 285 {
                        bail!("Invalid DEFLATE length symbol {sym}");
                    }
                    let len_extra = if sym < 265 || sym == 285 {
                        0
                    } else {
                        usize::from((sym - 261) / 4)
                    };
                    reader.read_bits(len_extra)?;
                    let dist_sym = dist_huff.decode(&mut reader)?;
                    if dist_sym >= 30 {
                        bail!("Invalid DEFLATE distance symbol {dist_sym}");
                    }
                    let dist_extra = if dist_sym < 4 {
                        0
                    } else {
                        usize::from((dist_sym - 2) / 2)
                    };
                    reader.read_bits(dist_extra)?;
                }
            }
            _ => bail!("Invalid DEFLATE block type {btype}"),
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(DeflateStreamLayout {
        end_bit: reader.pos_bit,
        last_hclen_bit,
    })
}

#[doc(hidden)]
pub fn try_pad_deflate_to_len(
    cand: &[u8],
    new_raw: &[u8],
    target_len: usize,
) -> Result<Option<Vec<u8>>> {
    let layout = inspect_deflate_bitstream(cand)?;
    let max_hclen_ext = layout
        .last_hclen_bit
        .map(|(_, hclen_raw, _)| usize::from(15u8.saturating_sub(hclen_raw)))
        .unwrap_or(0);

    for empty_fixed_blocks in 0..=4usize {
        for extra_hclen_zeros in 0..=max_hclen_ext {
            let total_bits = empty_fixed_blocks * 10 + layout.end_bit + extra_hclen_zeros * 3;
            if total_bits.div_ceil(8) != target_len {
                continue;
            }
            let mut writer = DeflateBitWriter::new();
            for _ in 0..empty_fixed_blocks {
                writer.push_bits_lsb(0x002, 10);
            }
            if extra_hclen_zeros > 0 {
                let (hclen_bit, old_hclen, after_clens_bit) = layout
                    .last_hclen_bit
                    .context("Missing dynamic HCLEN for bit padding")?;
                writer.copy_bits_from(cand, 0, hclen_bit);
                writer.push_bits_lsb(u32::from(old_hclen) + (extra_hclen_zeros as u32), 4);
                writer.copy_bits_from(cand, hclen_bit + 4, after_clens_bit);
                writer.push_bits_lsb(0, extra_hclen_zeros * 3);
                writer.copy_bits_from(cand, after_clens_bit, layout.end_bit);
            } else {
                writer.copy_bits_from(cand, 0, layout.end_bit);
            }
            let padded = writer.bytes;
            if padded.len() != target_len {
                continue;
            }
            let mut decoder = DeflateDecoder::new(padded.as_slice());
            let mut roundtrip = Vec::with_capacity(new_raw.len());
            decoder
                .read_to_end(&mut roundtrip)
                .context("Internal DEFLATE padding roundtrip decode failed")?;
            if roundtrip == new_raw {
                return Ok(Some(padded));
            }
        }
    }
    Ok(None)
}

fn deflate_for_fixed_span(
    new_raw: &[u8],
    target_compress_size: usize,
    entry_name: &str,
) -> Result<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(new_raw)?;
    let best = encoder.finish()?;

    if best.len() > target_compress_size {
        bail!(
            "Deflated entry {entry_name} grew ({} > {target_compress_size})",
            best.len()
        );
    }
    let best_delta = target_compress_size - best.len();
    if best_delta == 0 || best_delta >= 4 {
        return Ok(best);
    }

    let mut short_cands = vec![best];
    for level in (0..=8).rev() {
        let mut alt_enc = DeflateEncoder::new(Vec::new(), Compression::new(level));
        alt_enc.write_all(new_raw)?;
        let alt = alt_enc.finish()?;
        if alt.len() == target_compress_size
            || (alt.len() < target_compress_size && target_compress_size - alt.len() >= 4)
        {
            return Ok(alt);
        }
        if alt.len() < target_compress_size && !short_cands.iter().any(|prev| prev == &alt) {
            short_cands.push(alt);
        }
    }

    for cand in &short_cands {
        if let Some(padded) = try_pad_deflate_to_len(cand, new_raw, target_compress_size)? {
            return Ok(padded);
        }
    }

    bail!("Deflated delta {best_delta} invalid for in-place LFH padding on {entry_name}")
}

pub(super) fn patch_deflated_zip_entry_fixed_span(
    buf: &mut [u8],
    target_name: &str,
    patch: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let (lfh_off, cde_off, comp_size, orig_raw) = {
        let mut archive =
            ZipArchive::new(Cursor::new(&*buf)).context("Invalid APK/JAR ZIP archive")?;
        let mut file = archive
            .by_name(target_name)
            .with_context(|| format!("Missing ZIP entry {target_name}"))?;
        if file.compression() != CompressionMethod::Deflated {
            bail!("Expected deflated ZIP entry for {target_name}");
        }
        let lfh = usize::try_from(file.header_start())?;
        let cde = usize::try_from(file.central_header_start())?;
        let csize = usize::try_from(file.compressed_size())?;
        let mut raw = Vec::with_capacity(usize::try_from(file.size()).unwrap_or(0));
        file.read_to_end(&mut raw)?;
        (lfh, cde, csize, raw)
    };

    let new_raw = patch(&orig_raw)?;
    if new_raw == orig_raw {
        return Ok(());
    }

    let new_comp = deflate_for_fixed_span(&new_raw, comp_size, target_name)?;
    let delta = comp_size - new_comp.len();
    if delta != 0 && delta < 4 {
        bail!("Deflated delta {delta} invalid for in-place LFH padding on {target_name}");
    }

    if read_u32(buf, lfh_off)? != ZIP_LFH_SIG {
        bail!("Invalid LFH magic at 0x{lfh_off:x} for {target_name}");
    }
    if read_u32(buf, cde_off)? != ZIP_CDE_SIG {
        bail!("Invalid CDE magic at 0x{cde_off:x} for {target_name}");
    }
    let flag_bits = read_u16(buf, lfh_off + 6)?;
    let fn_len = read_u16(buf, lfh_off + 26)? as usize;
    let ex_len = read_u16(buf, lfh_off + 28)? as usize;
    let extra_off = lfh_off
        .checked_add(30)
        .and_then(|val| val.checked_add(fn_len))
        .context("ZIP LFH extra offset overflow")?;
    let extra_end = extra_off
        .checked_add(ex_len)
        .context("ZIP LFH extra end overflow")?;
    let orig_data_end = extra_end
        .checked_add(comp_size)
        .context("ZIP LFH data end overflow")?;

    let mut pad_extra = buf
        .get(extra_off..extra_end)
        .context("Truncated ZIP LFH extra field")?
        .to_vec();
    if delta > 0 {
        let pad_data_len =
            u16::try_from(delta - 4).context("ZIP alignment padding length exceeds u16 range")?;
        pad_extra.extend_from_slice(&ZIP_EXTRA_ALIGNMENT_ID.to_le_bytes());
        pad_extra.extend_from_slice(&pad_data_len.to_le_bytes());
        pad_extra.resize(pad_extra.len() + (delta - 4), 0);
    }
    let new_ex_len =
        u16::try_from(pad_extra.len()).context("ZIP LFH extra field length exceeds u16 range")?;
    let new_crc = crc32_ieee(&new_raw);
    let comp_len_u32 = u32::try_from(new_comp.len()).context("ZIP compressed size exceeds u32")?;
    let raw_len_u32 = u32::try_from(new_raw.len()).context("ZIP uncompressed size exceeds u32")?;

    if (flag_bits & ZIP_GPB_DATA_DESCRIPTOR) == 0 {
        write_u32(buf, lfh_off + 14, new_crc)?;
        write_u32(buf, lfh_off + 18, comp_len_u32)?;
        write_u32(buf, lfh_off + 22, raw_len_u32)?;
    } else if read_u32(buf, orig_data_end)? == ZIP_DD_SIG {
        write_u32(buf, orig_data_end + 4, new_crc)?;
        write_u32(buf, orig_data_end + 8, comp_len_u32)?;
        write_u32(buf, orig_data_end + 12, raw_len_u32)?;
    } else {
        write_u32(buf, orig_data_end, new_crc)?;
        write_u32(buf, orig_data_end + 4, comp_len_u32)?;
        write_u32(buf, orig_data_end + 8, raw_len_u32)?;
    }

    write_u16(buf, lfh_off + 28, new_ex_len)?;
    let mid = extra_off
        .checked_add(pad_extra.len())
        .context("ZIP padded payload offset overflow")?;
    buf.get_mut(extra_off..mid)
        .context("Out-of-bounds ZIP LFH extra write")?
        .copy_from_slice(&pad_extra);
    buf.get_mut(mid..orig_data_end)
        .context("Out-of-bounds ZIP LFH payload write")?
        .copy_from_slice(&new_comp);

    write_u32(buf, cde_off + 16, new_crc)?;
    write_u32(buf, cde_off + 20, comp_len_u32)?;
    write_u32(buf, cde_off + 24, raw_len_u32)?;
    Ok(())
}

pub(super) struct ResChunk {
    pub(super) kind: u16,
    pub(super) pos: usize,
    pub(super) header_size: usize,
    pub(super) size: usize,
}

pub(super) fn for_each_res_chunk(
    buf: &[u8],
    start: usize,
    end: usize,
    mut visit: impl FnMut(ResChunk) -> Result<bool>,
) -> Result<()> {
    let mut pos = start;
    while pos + 8 <= end {
        let kind = read_u16(buf, pos)?;
        let header_size = read_u16(buf, pos + 2)? as usize;
        let size = read_u32(buf, pos + 4)? as usize;
        if size == 0 {
            break;
        }
        if !visit(ResChunk {
            kind,
            pos,
            header_size,
            size,
        })? {
            break;
        }
        pos += size;
    }
    Ok(())
}

fn read_string_pool(buf: &[u8], sp_pos: usize) -> Result<Vec<String>> {
    let sp_hsz = read_u16(buf, sp_pos + 2)? as usize;
    let s_cnt = read_u32(buf, sp_pos + 8)? as usize;
    let s_flags = read_u32(buf, sp_pos + 16)?;
    let s_start = read_u32(buf, sp_pos + 20)? as usize;
    let is_utf8 = (s_flags & AXML_UTF8_FLAG) != 0;
    let mut strings = Vec::with_capacity(s_cnt);
    for idx in 0..s_cnt {
        let off = read_u32(buf, sp_pos + sp_hsz + idx * 4)? as usize;
        let mut ptr = sp_pos + s_start + off;
        if is_utf8 {
            let utf16_hdr = *buf
                .get(ptr)
                .context("Truncated UTF-8 string pool char length")?;
            ptr += if (utf16_hdr & 0x80) != 0 { 2 } else { 1 };
            let mut byte_len =
                *buf.get(ptr)
                    .context("Truncated UTF-8 string pool byte length")? as usize;
            if (byte_len & 0x80) != 0 {
                let low_byte = *buf
                    .get(ptr + 1)
                    .context("Truncated UTF-8 string pool extended byte length")?;
                byte_len = ((byte_len & 0x7F) << 8) | usize::from(low_byte);
                ptr += 2;
            } else {
                ptr += 1;
            }
            let raw_str = buf
                .get(ptr..ptr + byte_len)
                .context("Truncated UTF-8 string pool payload")?;
            strings.push(String::from_utf8_lossy(raw_str).into_owned());
        } else {
            let char_len = read_u16(buf, ptr)? as usize;
            ptr += 2;
            let mut units = Vec::with_capacity(char_len);
            for c_idx in 0..char_len {
                units.push(read_u16(buf, ptr + c_idx * 2)?);
            }
            strings.push(String::from_utf16_lossy(&units));
        }
    }
    Ok(strings)
}

struct AxmlStartElement {
    ext_off: usize,
    attr_size: usize,
    attr_count: usize,
    attrs_base: usize,
}

impl AxmlStartElement {
    fn parse(axml: &[u8], chunk: &ResChunk) -> Result<Self> {
        let ext_off = chunk.pos + chunk.header_size;
        let attr_start = read_u16(axml, ext_off + 8)? as usize;
        let attr_size = read_u16(axml, ext_off + 10)? as usize;
        let attr_count = read_u16(axml, ext_off + 12)? as usize;
        Ok(Self {
            ext_off,
            attr_size,
            attr_count,
            attrs_base: ext_off + attr_start,
        })
    }

    fn find_attr(&self, axml: &[u8], res_ids: &[u32], target_res_id: u32) -> Result<Option<usize>> {
        for idx in 0..self.attr_count {
            let attr_off = self.attrs_base + idx * self.attr_size;
            let name_idx = read_u32(axml, attr_off + 4)? as usize;
            if res_ids.get(name_idx).copied() == Some(target_res_id) {
                return Ok(Some(attr_off));
            }
        }
        Ok(None)
    }
}

fn walk_axml_chunks(
    axml: &[u8],
    start_pos: usize,
    mut visit: impl FnMut(&ResChunk, &[u32]) -> Result<bool>,
) -> Result<()> {
    let mut res_ids: Vec<u32> = Vec::new();
    for_each_res_chunk(axml, start_pos, axml.len(), |chunk| {
        if chunk.kind == AXML_CHUNK_RES_MAP {
            let count = (chunk.size - chunk.header_size) / 4;
            res_ids.clear();
            for idx in 0..count {
                res_ids.push(read_u32(axml, chunk.pos + chunk.header_size + idx * 4)?);
            }
            return Ok(true);
        }
        visit(&chunk, &res_ids)
    })
}

fn remove_axml_attribute(
    buf: &mut Vec<u8>,
    chunk_pos: usize,
    chunk_size: usize,
    elem: &AxmlStartElement,
    attr_off: usize,
) -> Result<usize> {
    buf.drain(attr_off..attr_off + elem.attr_size);
    write_u16(buf, elem.ext_off + 12, (elem.attr_count - 1) as u16)?;
    let new_chunk_size = chunk_size - elem.attr_size;
    write_u32(buf, chunk_pos + 4, new_chunk_size as u32)?;
    let new_file_sz = read_u32(buf, 4)? - (elem.attr_size as u32);
    write_u32(buf, 4, new_file_sz)?;
    Ok(new_chunk_size)
}

pub(super) struct ArscEntry<'a> {
    pub(super) type_name: &'a str,
    pub(super) key_name: &'a str,
    pub(super) value_type: u8,
    pub(super) value_data: u32,
    pub(super) value_off: usize,
}

pub(super) fn walk_arsc_entries(
    arsc: &[u8],
    load_global_strings: bool,
    mut visit: impl FnMut(&[String], ArscEntry<'_>),
) -> Result<()> {
    if arsc.len() < 12 {
        return Ok(());
    }
    let mut global_strings: Vec<String> = Vec::new();
    for_each_res_chunk(arsc, 12, arsc.len(), |chunk| {
        if chunk.kind == ARSC_CHUNK_STRING_POOL && load_global_strings && global_strings.is_empty()
        {
            global_strings = read_string_pool(arsc, chunk.pos)?;
            return Ok(true);
        }
        if chunk.kind != ARSC_CHUNK_TABLE_PACKAGE {
            return Ok(true);
        }
        let type_strs_off = read_u32(arsc, chunk.pos + 268)? as usize;
        let key_strs_off = read_u32(arsc, chunk.pos + 276)? as usize;
        let types = read_string_pool(arsc, chunk.pos + type_strs_off)?;
        let keys = read_string_pool(arsc, chunk.pos + key_strs_off)?;
        let pkg_end = (chunk.pos + chunk.size).min(arsc.len());
        for_each_res_chunk(arsc, chunk.pos + chunk.header_size, pkg_end, |sub| {
            if sub.kind != ARSC_CHUNK_TABLE_TYPE || sub.pos + 20 > pkg_end {
                return Ok(true);
            }
            let tid = arsc[sub.pos + 8] as usize;
            let tflags = arsc[sub.pos + 9];
            let entry_cnt = read_u32(arsc, sub.pos + 12)? as usize;
            let entries_start = read_u32(arsc, sub.pos + 16)? as usize;
            let type_name = tid
                .checked_sub(1)
                .and_then(|idx| types.get(idx))
                .map(String::as_str)
                .unwrap_or("");
            let table_off = sub.pos + sub.header_size;
            for idx in 0..entry_cnt {
                let rel_off = if (tflags & 0x01) != 0 {
                    Some((read_u16(arsc, table_off + idx * 4 + 2)? as usize) * 4)
                } else if (tflags & 0x02) != 0 {
                    let off16 = read_u16(arsc, table_off + idx * 2)?;
                    (off16 != 0xFFFF).then_some((off16 as usize) * 4)
                } else {
                    let off32 = read_u32(arsc, table_off + idx * 4)?;
                    (off32 != 0xFFFF_FFFF).then_some(off32 as usize)
                };
                let Some(rel_off) = rel_off else {
                    continue;
                };
                let entry_pos = sub.pos + entries_start + rel_off;
                if entry_pos + 8 > pkg_end {
                    continue;
                }
                let word0 = read_u16(arsc, entry_pos)?;
                let word1 = read_u16(arsc, entry_pos + 2)?;
                let word2 = read_u32(arsc, entry_pos + 4)?;
                let (key_idx, value_type, value_off, value_data) = if (word1 & 0x08) != 0 {
                    (word0 as usize, (word1 >> 8) as u8, entry_pos + 4, word2)
                } else if (word1 & 0x01) == 0 && entry_pos + 16 <= pkg_end {
                    (
                        word2 as usize,
                        arsc[entry_pos + 11],
                        entry_pos + 12,
                        read_u32(arsc, entry_pos + 12)?,
                    )
                } else {
                    continue;
                };
                let Some(key_name) = keys.get(key_idx) else {
                    continue;
                };
                visit(
                    &global_strings,
                    ArscEntry {
                        type_name,
                        key_name: key_name.as_str(),
                        value_type,
                        value_data,
                        value_off,
                    },
                );
            }
            Ok(true)
        })?;
        Ok(true)
    })
}

pub fn strip_qmaster_boot_components_axml(
    axml: &[u8],
    extra_components: &[&str],
) -> Result<Vec<u8>> {
    if axml.len() < 16 || read_u32(axml, 0)? != AXML_FILE_MAGIC {
        return Ok(axml.to_vec());
    }
    let sp_size = read_u32(axml, 12)? as usize;
    let strings = read_string_pool(axml, 8)?;
    let str_at = |idx: i32| -> &str {
        usize::try_from(idx)
            .ok()
            .and_then(|pos| strings.get(pos))
            .map(String::as_str)
            .unwrap_or("")
    };

    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let mut depth = 0i32;
    let mut cut_start: Option<usize> = None;
    let mut cut_depth: Option<i32> = None;
    walk_axml_chunks(axml, 8 + sp_size, |chunk, res_ids| {
        if chunk.kind == AXML_CHUNK_START_ELEMENT {
            let elem = AxmlStartElement::parse(axml, chunk)?;
            let elem_name = str_at(read_i32(axml, elem.ext_off + 4)?);
            let comp_name = match elem.find_attr(axml, res_ids, ANDROID_ATTR_NAME)? {
                Some(attr_off) => {
                    let raw_val = read_i32(axml, attr_off + 8)?;
                    let data_val = read_u32(axml, attr_off + 16)? as i32;
                    str_at(if raw_val >= 0 { raw_val } else { data_val })
                }
                None => "",
            };
            if cut_start.is_none()
                && (elem_name == "activity" || elem_name == "receiver")
                && (QMASTER_KIOSK_BOOT_COMPONENTS.contains(&comp_name)
                    || extra_components.contains(&comp_name))
            {
                cut_start = Some(chunk.pos);
                cut_depth = Some(depth);
            }
            depth += 1;
        } else if chunk.kind == AXML_CHUNK_END_ELEMENT {
            depth -= 1;
            if let (Some(c_start), Some(c_depth)) = (cut_start, cut_depth)
                && depth == c_depth
            {
                cuts.push((c_start, chunk.pos + chunk.size));
                cut_start = None;
                cut_depth = None;
            }
        }
        Ok(true)
    })?;

    if cuts.is_empty() {
        return Ok(axml.to_vec());
    }
    let mut buf = axml.to_vec();
    for (s_off, e_off) in cuts.into_iter().rev() {
        buf.drain(s_off..e_off);
    }
    let total_len = buf.len() as u32;
    write_u32(&mut buf, 4, total_len)?;
    Ok(buf)
}

pub fn find_qmaster_icon_paths_from_arsc(arsc: &[u8]) -> Result<(Option<String>, HashSet<String>)> {
    let mut psbutton_file: Option<String> = None;
    let mut launcher_files = HashSet::new();
    walk_arsc_entries(arsc, true, |global_strings, entry| {
        if entry.value_type != 0x03 {
            return;
        }
        let Some(file_path) = global_strings.get(entry.value_data as usize) else {
            return;
        };
        if !file_path.contains('/') {
            return;
        }
        let full_res = format!("{}/{}", entry.type_name, entry.key_name);
        if full_res.contains("lock_iconid_psbutton") && psbutton_file.is_none() {
            psbutton_file = Some(file_path.clone());
        } else if matches!(
            full_res.as_str(),
            "mipmap/ic_launcher" | "mipmap/ic_launcher_round" | "drawable/ic_launcher_foreground"
        ) {
            launcher_files.insert(file_path.clone());
        }
    })?;
    Ok((psbutton_file, launcher_files))
}

pub fn strip_axml_shared_user_id(axml: &[u8]) -> Result<Vec<u8>> {
    if axml.len() < 8 || read_u32(axml, 0)? != AXML_FILE_MAGIC {
        bail!("Invalid binary AndroidManifest.xml header");
    }
    let mut match_info: Option<(usize, usize, AxmlStartElement, usize)> = None;
    walk_axml_chunks(axml, 8, |chunk, res_ids| {
        if chunk.kind != AXML_CHUNK_START_ELEMENT {
            return Ok(true);
        }
        let elem = AxmlStartElement::parse(axml, chunk)?;
        if let Some(attr_off) = elem.find_attr(axml, res_ids, ANDROID_ATTR_SHARED_USER_ID)? {
            match_info = Some((chunk.pos, chunk.size, elem, attr_off));
            return Ok(false);
        }
        Ok(true)
    })?;
    let Some((chunk_pos, chunk_size, elem, attr_off)) = match_info else {
        return Ok(axml.to_vec());
    };
    let mut buf = axml.to_vec();
    let _ = remove_axml_attribute(&mut buf, chunk_pos, chunk_size, &elem, attr_off)?;
    Ok(buf)
}

pub fn strip_systemui_psbutton_perm_axml(axml: &[u8]) -> Result<Vec<u8>> {
    if axml.len() < 8 || read_u32(axml, 0)? != AXML_FILE_MAGIC {
        bail!("Invalid System-UI binary AndroidManifest.xml header");
    }
    let mut buf = axml.to_vec();
    let mut strings: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    for_each_res_chunk(&buf, 8, buf.len(), |chunk| {
        if chunk.kind == ARSC_CHUNK_STRING_POOL {
            strings = read_string_pool(&buf, chunk.pos)?;
            Ok(true)
        } else if chunk.kind == AXML_CHUNK_RES_MAP {
            let count = (chunk.size - chunk.header_size) / 4;
            res_ids.clear();
            for idx in 0..count {
                res_ids.push(read_u32(&buf, chunk.pos + chunk.header_size + idx * 4)?);
            }
            Ok(false)
        } else {
            Ok(true)
        }
    })?;

    let get_elem_name = |chunk: &ResChunk, cur_buf: &[u8]| -> Result<(String, Option<String>)> {
        let elem = AxmlStartElement::parse(cur_buf, chunk)?;
        let elem_idx = read_u32(cur_buf, elem.ext_off + 4)? as usize;
        let elem_tag = strings.get(elem_idx).cloned().unwrap_or_default();
        let comp_name = match elem.find_attr(cur_buf, &res_ids, ANDROID_ATTR_NAME)? {
            Some(attr_off) => {
                let raw_val = read_u32(cur_buf, attr_off + 8)? as usize;
                strings.get(raw_val).cloned()
            }
            None => None,
        };
        Ok((elem_tag, comp_name))
    };

    let mut stripped_ps_perm = false;
    let mut scan_pos = 8usize;
    let mut depth = 0usize;
    let mut prune_start: Option<usize> = None;
    let mut prune_depth = 0usize;
    while scan_pos + 8 <= buf.len() {
        let kind = read_u16(&buf, scan_pos)?;
        let header_size = read_u16(&buf, scan_pos + 2)? as usize;
        let size = read_u32(&buf, scan_pos + 4)? as usize;
        if size == 0 {
            break;
        }
        let chunk = ResChunk {
            kind,
            pos: scan_pos,
            header_size,
            size,
        };
        if kind == AXML_CHUNK_START_ELEMENT {
            let (tag, comp_name) = get_elem_name(&chunk, &buf)?;
            if prune_start.is_none()
                && tag == "receiver"
                && comp_name.as_deref() == Some(SYSTEM_UI_PROFILE_RECEIVER_CLS)
            {
                prune_start = Some(scan_pos);
                prune_depth = depth;
                depth += 1;
                scan_pos += size;
                continue;
            }
            let is_target_receiver = prune_start.is_none()
                && tag == "receiver"
                && matches!(
                    comp_name.as_deref(),
                    Some(SYSTEM_UI_PS_RECEIVER_CLS)
                        | Some(SYSTEM_UI_STATUS_BAR_RECEIVER_MANIFEST_CLS)
                );
            if is_target_receiver {
                let elem = AxmlStartElement::parse(&buf, &chunk)?;
                let (next_csize, stripped) = if let Some(attr_off) =
                    elem.find_attr(&buf, &res_ids, ANDROID_ATTR_PERMISSION)?
                {
                    (
                        remove_axml_attribute(&mut buf, scan_pos, size, &elem, attr_off)?,
                        true,
                    )
                } else {
                    (size, false)
                };
                if stripped && comp_name.as_deref() == Some(SYSTEM_UI_PS_RECEIVER_CLS) {
                    stripped_ps_perm = true;
                }
                depth += 1;
                scan_pos += next_csize;
                continue;
            }
            depth += 1;
        } else if kind == AXML_CHUNK_END_ELEMENT {
            depth = depth.saturating_sub(1);
            if let Some(p_start) = prune_start
                && depth == prune_depth
            {
                let p_end = scan_pos + size;
                let removed = p_end - p_start;
                buf.drain(p_start..p_end);
                let new_file_sz = read_u32(&buf, 4)? - (removed as u32);
                write_u32(&mut buf, 4, new_file_sz)?;
                prune_start = None;
                scan_pos = p_start;
                continue;
            }
        }
        scan_pos += size;
    }

    if !stripped_ps_perm {
        bail!(
            "Failed stripping android:permission from {SYSTEM_UI_PS_RECEIVER_CLS} in System-UI AndroidManifest.xml"
        );
    }
    Ok(buf)
}
