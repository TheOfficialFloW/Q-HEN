//! Parallel CrAU v2 payload diffing, XZ chunk compression, and RSA SHA-256 signing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use lzma_rust2::{CheckType, XzOptions, XzWriter};
use prost::Message;
use qhen_avb::sha256_mem;
use qhen_ota::{
    CRAU_HEADER_BYTES, CRAU_MAGIC, CRAU_SUPPORTED_VERSION as CRAU_VERSION_V2, InstallOpType,
    OtaPackage,
};
use qhen_sys::{is_all_zero, pread_full};
use rayon::prelude::*;
use rsa::Pkcs1v15Sign;
use sha2::{Digest, Sha256};

use super::metadata::{PAYLOAD_BIN_ENTRY, PAYLOAD_PROPS_ENTRY};
use super::{
    OTA_MAX_TIMESTAMP, OtaBuildConfig, PAYLOAD_BLOCK_SIZE, PartitionSelection, PreparedOtaKeys,
    STREAM_CHUNK_BYTES, payload_proto,
};
use crate::ota::patch::PatchedSystemInfo;

const FULL_CHUNK_BLOCKS: usize = 512;
const PAYLOAD_CHUNK_BYTES: usize = FULL_CHUNK_BLOCKS * PAYLOAD_BLOCK_SIZE;
const DIFF_BATCH_CHUNKS: usize = 16;

pub(crate) struct ModifiedPartInput {
    pub img_path: PathBuf,
    pub orig_op_hashes: Vec<[u8; 32]>,
}

enum OpPlanSlot {
    Reuse {
        op: payload_proto::InstallOperation,
    },
    DirtyPending {
        dirty_idx: usize,
        dst_extents: Vec<payload_proto::Extent>,
    },
}

struct DirtyChunkTask {
    img_idx: usize,
    file_offset: u64,
    len: usize,
}

enum EmitBlob {
    Reuse { old_offset: u64, data_length: u64 },
    Spooled { offset: u64, len: u64 },
}

struct DirtyOpResult {
    op_type: u32,
    spool_offset: u64,
    spool_len: u64,
    sha: Vec<u8>,
}

/// Compresses chunk as an XZ stream without integrity checks (CheckType::None) for update_engine.
pub fn compress_chunk_xz(chunk: &[u8]) -> Result<Vec<u8>> {
    let mut xz_opts = XzOptions::with_preset(0);
    xz_opts.set_check_sum_type(CheckType::None);
    let max_dict = xz_opts.lzma_options.dict_size;
    xz_opts.lzma_options.dict_size = u32::try_from(chunk.len())
        .unwrap_or(max_dict)
        .next_power_of_two()
        .clamp(4096, max_dict);
    let mut xz_writer = XzWriter::new(Vec::new(), xz_opts).context("XZ writer init failed")?;
    xz_writer.write_all(chunk).context("XZ write failed")?;
    xz_writer.finish().context("XZ finish failed")
}

/// Selects ReplaceXz when XZ shrinks chunk, or raw Replace otherwise.
pub fn compress_chunk_best(chunk: &[u8]) -> Result<(u32, Vec<u8>)> {
    let xz_bytes = compress_chunk_xz(chunk)?;
    if xz_bytes.len() < chunk.len() {
        Ok((InstallOpType::ReplaceXz as u32, xz_bytes))
    } else {
        Ok((InstallOpType::Replace as u32, chunk.to_vec()))
    }
}

/// Serializes an AOSP Signatures protobuf message padded with zeros to max_sig_size.
pub fn encode_signatures_proto(raw_sig: &[u8], max_sig_size: usize) -> Result<Vec<u8>> {
    if raw_sig.len() > max_sig_size {
        bail!(
            "signature length {} exceeds maximum signature size {max_sig_size}",
            raw_sig.len()
        );
    }
    let unpadded = u32::try_from(raw_sig.len()).context("signature length exceeds u32")?;
    let mut padded_data = Vec::with_capacity(max_sig_size);
    padded_data.extend_from_slice(raw_sig);
    padded_data.resize(max_sig_size, 0);

    let sig_msg = payload_proto::Signatures {
        signatures: vec![payload_proto::Signature {
            version: None,
            data: Some(padded_data),
            unpadded_signature_size: Some(unpadded),
        }],
    };
    Ok(sig_msg.encode_to_vec())
}

fn sign_digest_bytes(keys: &PreparedOtaKeys, digest: &[u8; 32]) -> Result<Vec<u8>> {
    keys.ota_key
        .priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), digest)
        .context("failed signing CrAU digest with RSA PKCS#1 v1.5 SHA-256")
}

fn count_reusable_prefix_ops(
    orig_ops: &[payload_proto::InstallOperation],
    orig_hashes: &[[u8; 32]],
    patched_len: u64,
) -> Vec<usize> {
    if orig_ops.len() != orig_hashes.len() {
        return Vec::new();
    }
    let mut op_sizes = Vec::with_capacity(orig_ops.len());
    let mut cur_block = 0_u64;
    let mut covered_bytes = 0_u64;

    for orig_op in orig_ops {
        if orig_op.dst_extents.is_empty() {
            break;
        }
        let mut op_blocks = 0_u64;
        let mut contiguous = true;
        for extent in &orig_op.dst_extents {
            let start_blk = extent.start_block.unwrap_or(u64::MAX);
            let num_blks = extent.num_blocks.unwrap_or(0);
            if start_blk != cur_block || num_blks == 0 {
                contiguous = false;
                break;
            }
            cur_block = cur_block.saturating_add(num_blks);
            op_blocks = op_blocks.saturating_add(num_blks);
        }
        if !contiguous || op_blocks == 0 {
            break;
        }
        let Ok(op_bytes) = usize::try_from(op_blocks * (PAYLOAD_BLOCK_SIZE as u64)) else {
            break;
        };
        let Some(next_covered) = covered_bytes.checked_add(op_bytes as u64) else {
            break;
        };
        if next_covered > patched_len {
            break;
        }
        covered_bytes = next_covered;
        op_sizes.push(op_bytes);
    }

    op_sizes
}

/// Diffs a patched partition image against its original OTA operations, scheduling only changed
/// or newly appended chunks for parallel recompression.
fn read_modified_partition_diff(
    part_name: &str,
    img_idx: usize,
    orig_part: &payload_proto::PartitionUpdate,
    mod_info: &ModifiedPartInput,
    dirty_tasks: &mut Vec<DirtyChunkTask>,
) -> Result<(u64, [u8; 32], Vec<OpPlanSlot>)> {
    let patched_len = fs::metadata(&mod_info.img_path)?.len();
    if patched_len == 0 || !patched_len.is_multiple_of(PAYLOAD_BLOCK_SIZE as u64) {
        bail!(
            "patched partition '{part_name}' size {patched_len} is invalid (must be non-zero 4K multiple)"
        );
    }

    let file = File::open(&mod_info.img_path)
        .with_context(|| format!("failed opening patched {}", mod_info.img_path.display()))?;
    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, file);
    let mut full_hasher = Sha256::new();

    let prefix_op_sizes =
        count_reusable_prefix_ops(&orig_part.operations, &mod_info.orig_op_hashes, patched_len);
    let orig_ops = &orig_part.operations;
    let orig_hashes = &mod_info.orig_op_hashes;
    let mut slots = Vec::with_capacity(prefix_op_sizes.len() + 2);
    let mut covered_bytes = 0_u64;

    for batch_start in (0..prefix_op_sizes.len()).step_by(DIFF_BATCH_CHUNKS) {
        let batch_end = (batch_start + DIFF_BATCH_CHUNKS).min(prefix_op_sizes.len());
        let mut batch_bufs = Vec::with_capacity(batch_end - batch_start);
        let mut batch_offsets = Vec::with_capacity(batch_end - batch_start);
        for &dst_bytes in &prefix_op_sizes[batch_start..batch_end] {
            let mut buf = vec![0_u8; dst_bytes];
            reader.read_exact(&mut buf)?;
            batch_offsets.push(covered_bytes);
            covered_bytes += dst_bytes as u64;
            batch_bufs.push(buf);
        }

        let (_, eval_results) = rayon::join(
            || {
                for buf in &batch_bufs {
                    full_hasher.update(buf);
                }
            },
            || -> Vec<bool> {
                batch_bufs
                    .par_iter()
                    .enumerate()
                    .map(|(local_idx, raw_buf)| {
                        sha256_mem(raw_buf) == orig_hashes[batch_start + local_idx]
                    })
                    .collect()
            },
        );

        for (local_idx, is_unchanged) in eval_results.into_iter().enumerate() {
            let orig_op = &orig_ops[batch_start + local_idx];
            if is_unchanged {
                slots.push(OpPlanSlot::Reuse {
                    op: orig_op.clone(),
                });
            } else {
                let dirty_idx = dirty_tasks.len();
                dirty_tasks.push(DirtyChunkTask {
                    img_idx,
                    file_offset: batch_offsets[local_idx],
                    len: prefix_op_sizes[batch_start + local_idx],
                });
                slots.push(OpPlanSlot::DirtyPending {
                    dirty_idx,
                    dst_extents: orig_op.dst_extents.clone(),
                });
            }
        }
    }

    let mut cur_block = covered_bytes / (PAYLOAD_BLOCK_SIZE as u64);
    let mut cur_offset = covered_bytes;
    let mut remaining = patched_len - covered_bytes;
    let mut tail_buf = vec![
        0_u8;
        usize::try_from(remaining.min(PAYLOAD_CHUNK_BYTES as u64))
            .unwrap_or(PAYLOAD_CHUNK_BYTES)
    ];
    while remaining > 0 {
        let chunk_bytes = usize::try_from(remaining.min(PAYLOAD_CHUNK_BYTES as u64))
            .unwrap_or(PAYLOAD_CHUNK_BYTES);
        reader.read_exact(&mut tail_buf[..chunk_bytes])?;
        full_hasher.update(&tail_buf[..chunk_bytes]);
        let num_blocks = (chunk_bytes / PAYLOAD_BLOCK_SIZE) as u64;
        let dirty_idx = dirty_tasks.len();
        dirty_tasks.push(DirtyChunkTask {
            img_idx,
            file_offset: cur_offset,
            len: chunk_bytes,
        });
        slots.push(OpPlanSlot::DirtyPending {
            dirty_idx,
            dst_extents: vec![payload_proto::Extent {
                start_block: Some(cur_block),
                num_blocks: Some(num_blocks),
            }],
        });
        cur_block += num_blocks;
        cur_offset += chunk_bytes as u64;
        remaining -= chunk_bytes as u64;
    }

    let full_hash: [u8; 32] = full_hasher.finalize().into();
    Ok((patched_len, full_hash, slots))
}

fn flush_payload_stream_chunk(
    chunk: &[u8],
    writer: &mut BufWriter<File>,
    pre_sig_hasher: &mut Sha256,
    file_hasher: &mut Sha256,
) -> Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let (write_res, _) = rayon::join(
        || -> Result<()> {
            pre_sig_hasher.update(chunk);
            writer.write_all(chunk)?;
            Ok(())
        },
        || {
            file_hasher.update(chunk);
        },
    );
    write_res
}

fn stream_spooled_range(
    spool_file: Option<&File>,
    offset: u64,
    len: u64,
    read_buf: &mut [u8],
    emit_bytes: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let file = spool_file.context("missing compressed chunk spool file")?;
    let mut cur_off = offset;
    let mut remaining = len;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(read_buf.len() as u64)).unwrap_or(read_buf.len());
        pread_full(file, &mut read_buf[..take], cur_off)
            .map_err(|errno| anyhow::anyhow!("failed reading spooled chunk (errno {errno})"))?;
        emit_bytes(&read_buf[..take])?;
        cur_off += take as u64;
        remaining -= take as u64;
    }
    Ok(())
}

fn stream_blobs_and_hash(
    input_pkg: &OtaPackage,
    spool_file: Option<&File>,
    blob_schedule: &[EmitBlob],
    writer: &mut BufWriter<File>,
    pre_sig_hasher: &mut Sha256,
    file_hasher: &mut Sha256,
) -> Result<()> {
    let mut stage = Vec::with_capacity(STREAM_CHUNK_BYTES);
    let mut spool_buf = if spool_file.is_some() {
        vec![0_u8; STREAM_CHUNK_BYTES]
    } else {
        Vec::new()
    };
    let mut emit_bytes = |chunk: &[u8]| -> Result<()> {
        if stage.is_empty() && chunk.len() >= STREAM_CHUNK_BYTES {
            return flush_payload_stream_chunk(chunk, writer, pre_sig_hasher, file_hasher);
        }
        stage.extend_from_slice(chunk);
        if stage.len() >= STREAM_CHUNK_BYTES {
            flush_payload_stream_chunk(&stage, writer, pre_sig_hasher, file_hasher)?;
            stage.clear();
        }
        Ok(())
    };

    let mut idx = 0_usize;
    while idx < blob_schedule.len() {
        match &blob_schedule[idx] {
            EmitBlob::Spooled { offset, len } => {
                let span_start = *offset;
                let mut span_len = *len;
                let mut next_idx = idx + 1;
                while let Some(EmitBlob::Spooled {
                    offset: next_off,
                    len: next_len,
                }) = blob_schedule.get(next_idx)
                {
                    if *next_off != span_start + span_len {
                        break;
                    }
                    span_len += *next_len;
                    next_idx += 1;
                }
                stream_spooled_range(
                    spool_file,
                    span_start,
                    span_len,
                    &mut spool_buf,
                    &mut emit_bytes,
                )?;
                idx = next_idx;
            }
            EmitBlob::Reuse {
                old_offset,
                data_length,
            } => {
                let span_start = *old_offset;
                let mut span_len = *data_length;
                let mut next_idx = idx + 1;
                while let Some(EmitBlob::Reuse {
                    old_offset: next_off,
                    data_length: next_len,
                }) = blob_schedule.get(next_idx)
                {
                    if *next_off != span_start + span_len {
                        break;
                    }
                    span_len += *next_len;
                    next_idx += 1;
                }
                input_pkg
                    .stream_stored_payload_range(span_start, span_len, |chunk| {
                        emit_bytes(chunk).map_err(|err| qhen_ota::OtaError::Io(format!("{err:#}")))
                    })
                    .context("failed streaming input blobs")?;
                idx = next_idx;
            }
        }
    }
    flush_payload_stream_chunk(&stage, writer, pre_sig_hasher, file_hasher)?;
    Ok(())
}

fn rewrite_reused_op(
    op: &mut payload_proto::InstallOperation,
    cur_blob_off: &mut u64,
    emit_blobs: &mut Vec<EmitBlob>,
) {
    let op_type = op.op_type.unwrap_or(0);
    if op_type == InstallOpType::Zero as u32 {
        op.data_offset = None;
        op.data_length = None;
        op.data_sha256_hash = None;
        return;
    }
    let old_offset = op.data_offset.unwrap_or(0);
    let data_length = op.data_length.unwrap_or(0);
    op.data_offset = Some(*cur_blob_off);
    *cur_blob_off += data_length;
    emit_blobs.push(EmitBlob::Reuse {
        old_offset,
        data_length,
    });
}

fn report_chunk_compress_progress(
    done: usize,
    total_dirty: usize,
    started: Instant,
    last_reported_bucket: &AtomicUsize,
    progress_lock: &Mutex<()>,
    is_tty: bool,
) {
    let pct = (done as f64) * 100.0 / (total_dirty as f64);
    let elapsed = started.elapsed().as_secs_f64();
    if is_tty {
        if let Ok(_lock) = progress_lock.try_lock() {
            print!("\r[*] Compressing chunks: {done}/{total_dirty} ({pct:.1}%, {elapsed:.0}s)");
            let _ = io::stdout().flush();
        }
        return;
    }

    let milestone_total = 20_usize;
    let bucket = if done == total_dirty {
        milestone_total + 1
    } else {
        (done * milestone_total) / total_dirty
    };
    let mut prev = last_reported_bucket.load(Ordering::Relaxed);
    while bucket > prev {
        match last_reported_bucket.compare_exchange_weak(
            prev,
            bucket,
            Ordering::SeqCst,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                let _lock = progress_lock.lock();
                println!("[*] Compressing chunks: {done}/{total_dirty} ({pct:.1}%, {elapsed:.0}s)");
                let _ = io::stdout().flush();
                return;
            }
            Err(actual) => prev = actual,
        }
    }
}

/// Builds and signs payload.bin + payload_properties.txt in payload_dir.
#[allow(clippy::too_many_arguments)]
pub(super) fn generate_and_sign_payload(
    cfg: &OtaBuildConfig,
    keys: &PreparedOtaKeys,
    input_pkg: &OtaPackage,
    input_manifest: &payload_proto::DeltaArchiveManifest,
    modified_parts: &BTreeMap<String, ModifiedPartInput>,
    selection: &PartitionSelection,
    sys_info: Option<&PatchedSystemInfo>,
    payload_dir: &Path,
) -> Result<(PathBuf, PathBuf, payload_proto::DeltaArchiveManifest)> {
    fs::create_dir_all(payload_dir)?;
    let signed_payload = payload_dir.join(PAYLOAD_BIN_ENTRY);
    let props_path = payload_dir.join(PAYLOAD_PROPS_ENTRY);

    let kept_part_names = &selection.kept;
    let mut out_manifest = input_manifest.clone();
    out_manifest.minor_version = Some(0);
    out_manifest.partial_update = None;
    out_manifest.partitions.retain(|orig_part| {
        orig_part
            .partition_name
            .as_deref()
            .is_some_and(|name| kept_part_names.contains(name))
    });

    let input_max_ts = input_manifest.max_timestamp.unwrap_or(0);
    let max_input_part_ts = input_manifest
        .partitions
        .iter()
        .filter_map(|part| part.version.as_deref()?.parse::<i64>().ok())
        .max()
        .unwrap_or(0);
    let custom_sys_utc = sys_info.and_then(|info| info.system_utc).unwrap_or(0);
    let effective_ts = OTA_MAX_TIMESTAMP
        .max(input_max_ts)
        .max(custom_sys_utc)
        .max(max_input_part_ts);
    out_manifest.max_timestamp = Some(effective_ts);

    // Keep the newer SPL so update_engine does not reject a custom GSI as an SPL downgrade,
    // and drop stock apex_info when system is replaced because its APEX versions no longer match
    // the installed system image.
    let input_spl = input_manifest.security_patch_level.as_deref().unwrap_or("");
    let custom_sys_spl = if cfg.system_img.is_some() {
        sys_info
            .and_then(|info| info.security_patch.as_deref())
            .unwrap_or("")
    } else {
        ""
    };
    let effective_spl = match (input_spl.is_empty(), custom_sys_spl.is_empty()) {
        (true, true) => None,
        (false, true) => Some(input_spl.to_owned()),
        (true, false) => Some(custom_sys_spl.to_owned()),
        (false, false) => Some(input_spl.max(custom_sys_spl).to_owned()),
    };
    if let Some(spl) = effective_spl {
        out_manifest.security_patch_level = Some(spl);
    }
    if cfg.system_img.is_some() {
        out_manifest.apex_info.clear();
    }

    if let Some(ref mut dyn_meta) = out_manifest.dynamic_partition_metadata {
        for group in &mut dyn_meta.groups {
            group
                .partition_names
                .retain(|pname| kept_part_names.contains(pname));
        }
        dyn_meta.snapshot_enabled = Some(true);
        dyn_meta.vabc_enabled = Some(false);
        dyn_meta.vabc_compression_param = Some(String::new());
        dyn_meta.cow_version = Some(2);
        dyn_meta.vabc_feature_set = None;
        dyn_meta.vabc_compression_factor = Some(PAYLOAD_BLOCK_SIZE as u64);
    }

    let kept_dyn_names: BTreeSet<String> = out_manifest
        .dynamic_partition_metadata
        .as_ref()
        .map(|dyn_meta| {
            dyn_meta
                .groups
                .iter()
                .flat_map(|grp| grp.partition_names.iter().cloned())
                .collect()
        })
        .unwrap_or_default();

    let zeroed_dyn_names: BTreeSet<String> = if !selection.zeroed.is_empty() {
        out_manifest
            .partitions
            .iter()
            .filter_map(|part| part.partition_name.as_ref())
            .filter(|name| {
                selection.zeroed.contains(*name)
                    && kept_dyn_names.contains(*name)
                    && !modified_parts.contains_key(*name)
            })
            .cloned()
            .collect()
    } else {
        BTreeSet::new()
    };

    let zeroed_note = if zeroed_dyn_names.is_empty() {
        String::new()
    } else {
        let zero_list: Vec<&str> = zeroed_dyn_names.iter().map(String::as_str).collect();
        format!(", zeroed: {}", zero_list.join(", "))
    };
    println!(
        "[*] Diffing modified partitions across {} partitions (input: {}{zeroed_note})...",
        out_manifest.partitions.len(),
        input_manifest.partitions.len(),
    );
    let diff_started = Instant::now();

    let mut dirty_tasks = Vec::new();
    let mut dirty_img_files = Vec::new();
    let mut modified_plans = Vec::new();
    for (part_idx, orig_part) in out_manifest.partitions.iter().enumerate() {
        let name = orig_part
            .partition_name
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("manifest partition #{part_idx} missing name"))?;
        if let Some(mod_info) = modified_parts.get(name) {
            let img_idx = dirty_img_files.len();
            let img_file = File::open(&mod_info.img_path).with_context(|| {
                format!("failed opening patched {}", mod_info.img_path.display())
            })?;
            dirty_img_files.push(img_file);
            let (new_len, new_hash, slots) =
                read_modified_partition_diff(name, img_idx, orig_part, mod_info, &mut dirty_tasks)?;
            modified_plans.push((name.to_owned(), new_len, new_hash, slots));
        }
    }

    let total_mod_ops: usize = modified_plans.iter().map(|(_, _, _, s)| s.len()).sum();
    let reused_mod_ops = total_mod_ops.saturating_sub(dirty_tasks.len());
    let diff_secs = diff_started.elapsed().as_secs_f64();
    let compress_started = Instant::now();
    let untouched_count = out_manifest
        .partitions
        .len()
        .saturating_sub(modified_plans.len())
        .saturating_sub(zeroed_dyn_names.len());
    let total_dirty = dirty_tasks.len();
    println!(
        "[*] Compressing {total_dirty} modified chunks in parallel (reusing {reused_mod_ops} unmodified \
         chunks + {untouched_count} untouched partitions, {} zeroed partitions; diffed in {diff_secs:.2}s)...",
        zeroed_dyn_names.len()
    );

    let completed_chunks = AtomicUsize::new(0);
    let last_reported_bucket = AtomicUsize::new(0);
    let progress_lock = Mutex::new(());
    let is_tty = io::stdout().is_terminal();

    // Compress dirty chunks in bounded batches and spool compressed blobs to disk so neither the
    // full raw image nor all compressed blobs stay resident in RAM simultaneously.
    let spool_path = payload_dir.join("dirty_blobs.tmp");
    let batch_size = (rayon::current_num_threads() * 4).clamp(16, 128);
    let mut spool_writer = if total_dirty > 0 {
        let file = File::create(&spool_path)
            .with_context(|| format!("failed creating {}", spool_path.display()))?;
        Some(BufWriter::with_capacity(STREAM_CHUNK_BYTES, file))
    } else {
        None
    };
    let mut spool_cursor = 0_u64;
    let compressed_dirty: Result<Vec<DirtyOpResult>> = (|| {
        let mut results = Vec::with_capacity(total_dirty);
        for batch in dirty_tasks.chunks(batch_size) {
            let batch_out: Vec<(u32, Vec<u8>, Vec<u8>)> = batch
                .par_iter()
                .map(|task| {
                    let mut raw_data = vec![0_u8; task.len];
                    pread_full(
                        &dirty_img_files[task.img_idx],
                        &mut raw_data,
                        task.file_offset,
                    )
                    .map_err(|errno| {
                        anyhow::anyhow!("failed reading dirty chunk (errno {errno})")
                    })?;
                    let item = if is_all_zero(&raw_data) {
                        (InstallOpType::Zero as u32, Vec::new(), Vec::new())
                    } else {
                        let (op_type, blob) = compress_chunk_best(&raw_data)?;
                        let sha = sha256_mem(&blob).to_vec();
                        (op_type, blob, sha)
                    };
                    let done = completed_chunks.fetch_add(1, Ordering::Relaxed) + 1;
                    report_chunk_compress_progress(
                        done,
                        total_dirty,
                        compress_started,
                        &last_reported_bucket,
                        &progress_lock,
                        is_tty,
                    );
                    Ok(item)
                })
                .collect::<Result<_>>()?;
            let writer = spool_writer.as_mut().expect("spool writer open");
            for (op_type, blob, sha) in batch_out {
                let spool_len = blob.len() as u64;
                let spool_offset = spool_cursor;
                if spool_len > 0 {
                    writer.write_all(&blob)?;
                    spool_cursor += spool_len;
                }
                results.push(DirtyOpResult {
                    op_type,
                    spool_offset,
                    spool_len,
                    sha,
                });
            }
        }
        if let Some(ref mut writer) = spool_writer {
            writer.flush()?;
        }
        Ok(results)
    })();
    drop(spool_writer);
    drop(dirty_img_files);
    if is_tty && total_dirty > 0 {
        if compressed_dirty.is_ok() {
            println!(
                "\r[*] Compressing chunks: {total_dirty}/{total_dirty} (100.0%, {:.0}s)",
                compress_started.elapsed().as_secs_f64()
            );
        } else {
            println!();
        }
    }
    let mut dirty_results: Vec<Option<DirtyOpResult>> = match compressed_dirty {
        Ok(items) => items.into_iter().map(Some).collect(),
        Err(err) => {
            let _ = fs::remove_file(&spool_path);
            return Err(err);
        }
    };
    let compress_secs = compress_started.elapsed().as_secs_f64();
    let stream_started = Instant::now();

    let mut plan_by_part: BTreeMap<String, (u64, [u8; 32], Vec<OpPlanSlot>)> = modified_plans
        .into_iter()
        .map(|(part_name, new_len, new_hash, slots)| (part_name, (new_len, new_hash, slots)))
        .collect();

    let mut part_emit_blobs: Vec<EmitBlob> = Vec::new();
    let mut cur_blob_off = 0_u64;

    for part_update in &mut out_manifest.partitions {
        let name = part_update
            .partition_name
            .as_deref()
            .unwrap_or("")
            .to_owned();
        let had_orig_version = part_update
            .version
            .as_deref()
            .is_some_and(|v| !v.is_empty());
        if name == "system" || had_orig_version {
            let orig_ver = part_update
                .version
                .as_deref()
                .and_then(|val| val.parse::<i64>().ok())
                .unwrap_or(0);
            part_update.version = Some(orig_ver.max(effective_ts).to_string());
        }

        if let Some((new_len, new_hash, slots)) = plan_by_part.remove(&name) {
            part_update.new_partition_info = Some(payload_proto::PartitionInfo {
                size: Some(new_len),
                hash: Some(new_hash.to_vec()),
            });
            let mut new_ops = Vec::with_capacity(slots.len());
            for slot in slots {
                match slot {
                    OpPlanSlot::Reuse { mut op } => {
                        rewrite_reused_op(&mut op, &mut cur_blob_off, &mut part_emit_blobs);
                        new_ops.push(op);
                    }
                    OpPlanSlot::DirtyPending {
                        dirty_idx,
                        dst_extents,
                    } => {
                        let dirty = dirty_results[dirty_idx]
                            .take()
                            .expect("dirty compression entry present");
                        if dirty.op_type == InstallOpType::Zero as u32 {
                            new_ops.push(payload_proto::InstallOperation {
                                op_type: Some(InstallOpType::Zero as u32),
                                dst_extents,
                                ..Default::default()
                            });
                        } else {
                            let blob_len = dirty.spool_len;
                            new_ops.push(payload_proto::InstallOperation {
                                op_type: Some(dirty.op_type),
                                data_offset: Some(cur_blob_off),
                                data_length: Some(blob_len),
                                dst_extents,
                                data_sha256_hash: Some(dirty.sha),
                                ..Default::default()
                            });
                            cur_blob_off += blob_len;
                            part_emit_blobs.push(EmitBlob::Spooled {
                                offset: dirty.spool_offset,
                                len: blob_len,
                            });
                        }
                    }
                }
            }
            part_update.operations = new_ops;
            part_update.estimate_cow_size = None;
            part_update.estimate_op_count_max = None;
            continue;
        }

        if zeroed_dyn_names.contains(&name) {
            *part_update = payload_proto::PartitionUpdate {
                partition_name: part_update.partition_name.take(),
                version: part_update.version.take(),
                new_partition_info: Some(payload_proto::PartitionInfo {
                    size: Some(0),
                    hash: None,
                }),
                ..Default::default()
            };
            continue;
        }

        part_update.estimate_cow_size = None;
        part_update.estimate_op_count_max = None;
        for op in &mut part_update.operations {
            rewrite_reused_op(op, &mut cur_blob_off, &mut part_emit_blobs);
        }
    }

    let max_sig_size = keys.ota_key.signature_size;
    let sig_proto_len = encode_signatures_proto(&vec![0_u8; max_sig_size], max_sig_size)?.len();
    out_manifest.signatures_offset = Some(cur_blob_off);
    out_manifest.signatures_size = Some(sig_proto_len as u64);
    let manifest_bytes = out_manifest.encode_to_vec();

    let mut hdr = [0_u8; CRAU_HEADER_BYTES];
    hdr[..4].copy_from_slice(CRAU_MAGIC);
    hdr[4..12].copy_from_slice(&CRAU_VERSION_V2.to_be_bytes());
    hdr[12..20].copy_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
    let sig_len_u32 = u32::try_from(sig_proto_len).context("signature proto size exceeds u32")?;
    hdr[20..24].copy_from_slice(&sig_len_u32.to_be_bytes());

    let mut meta_hasher = Sha256::new();
    meta_hasher.update(hdr);
    meta_hasher.update(&manifest_bytes);
    let meta_hash: [u8; 32] = meta_hasher.finalize().into();

    let meta_sig_raw = sign_digest_bytes(keys, &meta_hash)?;
    let meta_sig_proto = encode_signatures_proto(&meta_sig_raw, max_sig_size)?;
    if meta_sig_proto.len() != sig_proto_len {
        bail!(
            "metadata signature proto len {} != reserved {sig_proto_len}",
            meta_sig_proto.len()
        );
    }

    let out_file = File::create(&signed_payload)
        .with_context(|| format!("failed creating {}", signed_payload.display()))?;
    let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_file);
    writer.write_all(&hdr)?;
    writer.write_all(&manifest_bytes)?;
    writer.write_all(&meta_sig_proto)?;

    let mut pre_sig_hasher = Sha256::new();
    pre_sig_hasher.update(hdr);
    pre_sig_hasher.update(&manifest_bytes);

    let mut file_hasher = Sha256::new();
    file_hasher.update(hdr);
    file_hasher.update(&manifest_bytes);
    file_hasher.update(&meta_sig_proto);

    let spool_reader = if total_dirty > 0 {
        Some(
            File::open(&spool_path)
                .with_context(|| format!("failed opening {}", spool_path.display()))?,
        )
    } else {
        None
    };
    let stream_res = stream_blobs_and_hash(
        input_pkg,
        spool_reader.as_ref(),
        &part_emit_blobs,
        &mut writer,
        &mut pre_sig_hasher,
        &mut file_hasher,
    );
    drop(spool_reader);
    if total_dirty > 0 {
        let _ = fs::remove_file(&spool_path);
    }
    stream_res?;

    let payload_hash: [u8; 32] = pre_sig_hasher.finalize().into();
    let payload_sig_raw = sign_digest_bytes(keys, &payload_hash)?;
    let payload_sig_proto = encode_signatures_proto(&payload_sig_raw, max_sig_size)?;
    if payload_sig_proto.len() != sig_proto_len {
        bail!(
            "payload signature proto len {} != reserved {sig_proto_len}",
            payload_sig_proto.len()
        );
    }
    writer.write_all(&payload_sig_proto)?;
    file_hasher.update(&payload_sig_proto);
    writer.flush()?;

    let file_hash: [u8; 32] = file_hasher.finalize().into();
    let meta_size = (CRAU_HEADER_BYTES + manifest_bytes.len()) as u64;
    let file_size = meta_size + (sig_proto_len as u64) + cur_blob_off + (sig_proto_len as u64);
    let props_text = format!(
        "FILE_HASH={}\nFILE_SIZE={file_size}\nMETADATA_HASH={}\nMETADATA_SIZE={meta_size}\n",
        BASE64_STANDARD.encode(file_hash),
        BASE64_STANDARD.encode(meta_hash),
    );
    fs::write(&props_path, props_text.as_bytes())?;

    println!(
        "[+] Generated & signed payload.bin ({file_size} B, compress: {compress_secs:.2}s, \
         stream+sign: {:.2}s)",
        stream_started.elapsed().as_secs_f64()
    );
    Ok((signed_payload, props_path, out_manifest))
}
