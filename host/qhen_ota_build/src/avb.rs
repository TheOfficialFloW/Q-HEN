//! AVB 1.x header inspection, footer signing, vbmeta assembly, and verification for full A/B OTA
//! rebuilds.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, bail};
use qhen_avb::{
    AVB_FOOTER_SIZE, AVB_TAG_CHAIN_PARTITION_DESC, AVB_TAG_HASH_DESC, AVB_TAG_HASHTREE_DESC,
    AvbChainDescInfo, AvbDescIter, AvbFooterInfo, AvbFooterSignSpec, AvbFooterTrailer,
    AvbHashDescInfo, AvbHashtreeDescInfo, AvbHeaderInfo, AvbPropDesc, AvbSigningKey,
    avb_calc_max_hashtree_image_size, avb_erase_footer_file, avb_make_vbmeta_image,
    avb_verify_hashtree_footer_desc, avb_verify_image_file, avb_write_hash_footer_file,
    avb_write_hashtree_footer_file, encode_hash_desc, encode_hashtree_desc,
    encode_unsigned_vbmeta_blob, parse_avb_footer_header_info_any, parse_avb_footer_layout_padded,
    parse_avb_footer_trailer, parse_avb_header_info_any, parse_avb_sections,
    parse_chain_desc_entry, parse_hash_desc_entry, parse_hashtree_desc_entry,
    parse_prop_desc_entry, parse_vbmeta_hash_descs, read_vbmeta_rollback_index_location,
};

use crate::gsi::config::DEFAULT_AVB_RELEASE_STRING;

const SYSTEM_BUILD_PROP_KEYS: [&str; 3] = [
    "com.android.build.system.os_version",
    "com.android.build.system.fingerprint",
    "com.android.build.system.security_patch",
];

/// Optional signing credentials for hash-footered partitions (init_boot, recovery).
#[derive(Clone, Copy)]
pub struct HashFooterSignOpts<'key> {
    pub key: &'key AvbSigningKey,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
}

/// Header metadata applied when assembling and signing a standalone vbmeta image.
#[derive(Clone, Copy)]
pub struct VbmetaSignOpts<'key> {
    pub key: &'key AvbSigningKey,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub flags: u32,
    pub release_string: &'key str,
}

/// Expected header metadata verified on readback of a rebuilt standalone vbmeta image.
#[derive(Clone, Copy)]
pub struct ExpectedVbmetaHeader<'meta> {
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub release_string: &'meta str,
}

/// Verification inputs for rebuilt vbmeta_system.img and optional system.img AVB artifacts.
pub struct VbmetaSystemVerifyRequest<'req> {
    pub vbmeta_system_path: &'req Path,
    pub avb_pub_bytes: &'req [u8],
    pub expected_vbmeta_system_header: ExpectedVbmetaHeader<'req>,
    pub expected_vbmeta_system_hashes: &'req [AvbHashDescInfo],
    /// Checks system.img's AVBf footer, bounds, signature, and descriptor against the
    /// just-computed hashtree descriptor instead of recomputing the full Merkle tree and FEC.
    pub system_pair: Option<(&'req Path, &'req AvbHashtreeDescInfo)>,
    pub dropped_parts: &'req [&'req str],
}

/// Verification inputs for all rebuilt AVB artifacts and partition footers.
pub struct AvbVerifyRequest<'req> {
    pub vbmeta_path: &'req Path,
    pub avb_pub_bytes: &'req [u8],
    pub expected_vbmeta_header: ExpectedVbmetaHeader<'req>,
    pub expected_chains: &'req [(String, u32, Vec<u8>)],
    pub system_pair: Option<VbmetaSystemVerifyRequest<'req>>,
    pub init_boot_path: &'req Path,
    pub recovery_path: &'req Path,
    pub recovery_is_chained: bool,
    pub dropped_parts: &'req [&'req str],
}

/// Returns the parent directory of path, defaulting to "." for bare filenames.
pub(crate) fn parent_dir_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Returns release_string when non-empty, otherwise DEFAULT_AVB_RELEASE_STRING ("avbtool 1.3.0").
pub fn effective_release_string(release_string: &str) -> &str {
    if release_string.is_empty() {
        DEFAULT_AVB_RELEASE_STRING
    } else {
        release_string
    }
}

/// Rejects non-zero AVB0 flags so verification-disabled templates are never silently propagated.
pub fn require_zero_vbmeta_flags(header: &AvbHeaderInfo, label: &str) -> Result<()> {
    if header.flags != 0 {
        bail!("unsupported non-zero {label} flags: 0x{:x}", header.flags);
    }
    Ok(())
}

/// Reads and parses a trailing AVBf footer from an open file, returning Ok(None) when absent or
/// not a valid AVBf trailer.
pub(crate) fn read_avb_footer_trailer(
    file: &mut File,
    total_len: u64,
) -> Result<Option<AvbFooterTrailer>> {
    if total_len < AVB_FOOTER_SIZE as u64 {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-(AVB_FOOTER_SIZE as i64)))?;
    let mut trailer = [0_u8; AVB_FOOTER_SIZE];
    file.read_exact(&mut trailer)?;
    Ok(parse_avb_footer_trailer(&trailer, total_len).ok())
}

/// Returns true if img_path ends with a valid AVBf footer trailer.
pub fn has_avb_footer_file(img_path: &Path) -> Result<bool> {
    let mut file =
        File::open(img_path).with_context(|| format!("failed opening {}", img_path.display()))?;
    let total_len = file.metadata()?.len();
    Ok(read_avb_footer_trailer(&mut file, total_len)?.is_some())
}

/// Truncates any AVBf footer metadata back to the clean filesystem/payload size.
pub fn erase_avb_footer(img_path: &Path) -> Result<()> {
    avb_erase_footer_file(img_path)
        .with_context(|| format!("avb erase_footer failed on {}", img_path.display()))
}

/// Reads only the embedded AVB0 footer vbmeta blob from an AVBf-footered partition file.
pub fn read_footer_vbmeta_blob_file(img_path: &Path, label: &str) -> Result<Vec<u8>> {
    let (_footer, vb_blob) = read_footer_info_and_blob(img_path, label)?;
    Ok(vb_blob)
}

fn read_footer_info_and_blob(img_path: &Path, label: &str) -> Result<(AvbFooterInfo, Vec<u8>)> {
    let mut file = File::open(img_path)
        .with_context(|| format!("failed opening {label} at {}", img_path.display()))?;
    let total_len = file.metadata()?.len();
    if total_len < AVB_FOOTER_SIZE as u64 {
        bail!("{label} too small ({total_len} B) for AVBf footer");
    }
    file.seek(SeekFrom::End(-(AVB_FOOTER_SIZE as i64)))?;
    let mut trailer_buf = [0_u8; AVB_FOOTER_SIZE];
    file.read_exact(&mut trailer_buf)?;
    let trailer = parse_avb_footer_trailer(&trailer_buf, total_len)
        .with_context(|| format!("{label} invalid AVBf footer trailer"))?;

    let vb_size = usize::try_from(trailer.vbmeta_size)
        .with_context(|| format!("{label} vbmeta footer size overflows usize"))?;
    let mut vb_blob = vec![0_u8; vb_size];
    file.seek(SeekFrom::Start(trailer.vbmeta_offset))?;
    file.read_exact(&mut vb_blob)?;

    let header = parse_avb_header_info_any(&vb_blob)
        .with_context(|| format!("{label} invalid footer AVB0 header"))?;
    let info = AvbFooterInfo {
        version_major: trailer.version_major,
        version_minor: trailer.version_minor,
        original_image_size: trailer.original_image_size,
        vbmeta_offset: trailer.vbmeta_offset,
        vbmeta_size: trailer.vbmeta_size,
        header,
    };
    Ok((info, vb_blob))
}

/// Reads rollback_index_location from an AVBf-footered image buffer.
pub fn read_footer_rollback_index_location(img_buf: &[u8], label: &str) -> Result<u32> {
    let (_container_end, _orig_sz, vb_start, vb_end) = parse_avb_footer_layout_padded(img_buf)
        .with_context(|| format!("{label} invalid padded AVBf layout"))?;
    read_vbmeta_rollback_index_location(&img_buf[vb_start..vb_end])
        .with_context(|| format!("{label} invalid rollback_index_location"))
}

fn parse_desc_and_props<Desc>(
    vb_blob: &[u8],
    label: &str,
    desc_kind: &str,
    mut match_desc: impl FnMut(u64, usize, &[u8]) -> Option<Desc>,
) -> Result<(Desc, Vec<AvbPropDesc>)> {
    let sections =
        parse_avb_sections(vb_blob).with_context(|| format!("{label} invalid AVB0 blob"))?;
    let mut props = Vec::new();
    let mut matched = None;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, next_bytes, entry)) = iter
        .next_desc()
        .with_context(|| format!("{label} corrupt descriptor table"))?
    {
        if let Some(prop) = parse_prop_desc_entry(tag, next_bytes, entry) {
            props.push(prop);
        } else if let Some(desc) = match_desc(tag, next_bytes, entry) {
            matched = Some(desc);
        }
    }
    let desc = matched.with_context(|| {
        format!("{label} AVB blob missing {desc_kind} descriptor for '{label}'")
    })?;
    Ok((desc, props))
}

/// Parses a HASH descriptor matching label and all PROPERTY descriptors from an AVBf image buffer.
pub fn read_footer_hash_and_props(
    img_buf: &[u8],
    label: &str,
) -> Result<(AvbFooterInfo, AvbHashDescInfo, Vec<AvbPropDesc>)> {
    let footer = parse_avb_footer_header_info_any(img_buf)
        .with_context(|| format!("{label} invalid AVBf footer"))?;
    let (_container_end, _orig_sz, vb_start, vb_end) = parse_avb_footer_layout_padded(img_buf)
        .with_context(|| format!("{label} invalid padded AVBf layout"))?;
    let (hash_desc, props) = parse_desc_and_props(
        &img_buf[vb_start..vb_end],
        label,
        "HASH",
        |tag, next, entry| {
            parse_hash_desc_entry(tag, next, entry).filter(|hash| hash.partition_name == label)
        },
    )?;
    Ok((footer, hash_desc, props))
}

/// Parses a HASHTREE descriptor matching label and all PROPERTY descriptors from an AVB0 blob.
pub fn parse_hashtree_and_props_from_vb_blob(
    vb_blob: &[u8],
    label: &str,
) -> Result<(AvbHashtreeDescInfo, Vec<AvbPropDesc>)> {
    parse_desc_and_props(vb_blob, label, "HASHTREE", |tag, next, entry| {
        parse_hashtree_desc_entry(tag, next, entry).filter(|ht| ht.partition_name == label)
    })
}

/// Reads a partition file's AVBf footer, matching HASHTREE descriptor, and PROPERTY list.
pub fn read_footer_hashtree_and_props_file(
    img_path: &Path,
    label: &str,
) -> Result<(AvbFooterInfo, AvbHashtreeDescInfo, Vec<AvbPropDesc>)> {
    let (footer, vb_blob) = read_footer_info_and_blob(img_path, label)?;
    let (ht_desc, props) = parse_hashtree_and_props_from_vb_blob(&vb_blob, label)?;
    Ok((footer, ht_desc, props))
}

/// Collects partition names referenced by chain, hash, and hashtree descriptors in vb_blob.
pub fn read_referenced_partition_names(vb_blob: &[u8]) -> Result<Vec<String>> {
    let sections =
        parse_avb_sections(vb_blob).context("invalid vbmeta blob while listing partitions")?;
    let mut names = Vec::new();
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, next_bytes, entry)) = iter
        .next_desc()
        .context("corrupt descriptor in vbmeta blob")?
    {
        if let Some(chain) = parse_chain_desc_entry(tag, next_bytes, entry) {
            names.push(chain.partition_name);
        } else if let Some(hash) = parse_hash_desc_entry(tag, next_bytes, entry) {
            names.push(hash.partition_name);
        } else if let Some(ht) = parse_hashtree_desc_entry(tag, next_bytes, entry) {
            names.push(ht.partition_name);
        }
    }
    Ok(names)
}

fn extract_img_descriptor_bytes(vb_blob: &[u8], part_name: &str) -> Result<Vec<u8>> {
    let sections = parse_avb_sections(vb_blob)
        .with_context(|| format!("invalid replacement vbmeta for '{part_name}'"))?;
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, next_bytes, entry)) = iter
        .next_desc()
        .with_context(|| format!("corrupt descriptor in '{part_name}' replacement"))?
    {
        if let Some(hash) = parse_hash_desc_entry(tag, next_bytes, entry)
            && hash.partition_name == part_name
        {
            return Ok(encode_hash_desc(&hash));
        }
        if let Some(ht) = parse_hashtree_desc_entry(tag, next_bytes, entry)
            && ht.partition_name == part_name
        {
            return Ok(encode_hashtree_desc(&ht));
        }
    }
    bail!("replacement vbmeta blob missing hash/hashtree descriptor for '{part_name}'")
}

/// Filters orig_vb descriptors (dropping excluded_chains and dropped_refs and swapping in any
/// inline replacements), emitting an unsigned AVB0 blob suitable for make_signed_vbmeta_image.
pub fn build_ordered_unsigned_vbmeta(
    orig_vb: &[u8],
    excluded_chains: &[&str],
    dropped_refs: &[&str],
    replacements: &[(&str, &[u8])],
) -> Result<Vec<u8>> {
    let header =
        parse_avb_header_info_any(orig_vb).context("failed parsing original vbmeta header")?;
    let sections =
        parse_avb_sections(orig_vb).context("failed parsing original vbmeta sections")?;

    let mut replacement_descs = Vec::with_capacity(replacements.len());
    for &(part_name, repl_blob) in replacements {
        let encoded = extract_img_descriptor_bytes(repl_blob, part_name)?;
        replacement_descs.push((part_name, encoded, false));
    }

    let mut out_descs = Vec::with_capacity(sections.descs.len());
    let mut iter = AvbDescIter::new(sections.descs);
    while let Some((tag, next_bytes, entry)) = iter
        .next_desc()
        .context("corrupt descriptor in original vbmeta")?
    {
        match tag {
            AVB_TAG_CHAIN_PARTITION_DESC => {
                let chain = parse_chain_desc_entry(tag, next_bytes, entry)
                    .context("malformed chain partition descriptor")?;
                if excluded_chains.contains(&chain.partition_name.as_str())
                    || dropped_refs.contains(&chain.partition_name.as_str())
                {
                    continue;
                }
                out_descs.extend_from_slice(entry);
            }
            AVB_TAG_HASH_DESC | AVB_TAG_HASHTREE_DESC => {
                let part_name = if tag == AVB_TAG_HASH_DESC {
                    parse_hash_desc_entry(tag, next_bytes, entry)
                        .context("malformed hash descriptor")?
                        .partition_name
                } else {
                    parse_hashtree_desc_entry(tag, next_bytes, entry)
                        .context("malformed hashtree descriptor")?
                        .partition_name
                };
                if dropped_refs.contains(&part_name.as_str()) {
                    continue;
                }
                if let Some((_, encoded, used)) = replacement_descs
                    .iter_mut()
                    .find(|(name, _, _)| *name == part_name)
                {
                    out_descs.extend_from_slice(encoded);
                    *used = true;
                } else {
                    out_descs.extend_from_slice(entry);
                }
            }
            _ => out_descs.extend_from_slice(entry),
        }
    }

    for (part_name, encoded, used) in replacement_descs {
        if !used && !dropped_refs.contains(&part_name) {
            out_descs.extend_from_slice(&encoded);
        }
    }

    Ok(encode_unsigned_vbmeta_blob(
        &out_descs,
        0,
        sections.flags,
        effective_release_string(&header.release_string),
    ))
}

/// Assembles, signs, pads to exact target_size (when non-zero), and writes a standalone vbmeta
/// image file. Rejects signed blobs that overflow target_size instead of silently rounding up.
pub fn make_signed_vbmeta_image(
    out_path: &Path,
    target_size: usize,
    opts: &VbmetaSignOpts<'_>,
    include_blobs: &[&[u8]],
    chains: &[(String, u32, &[u8])],
) -> Result<()> {
    let chain_descs: Vec<AvbChainDescInfo> = chains
        .iter()
        .map(
            |(partition_name, rollback_index_location, pubkey)| AvbChainDescInfo {
                partition_name: partition_name.clone(),
                rollback_index_location: *rollback_index_location,
                public_key: pubkey.to_vec(),
                flags: 0,
            },
        )
        .collect();

    let spec = AvbFooterSignSpec {
        key: Some(opts.key),
        rollback_index: opts.rollback_index,
        rollback_index_location: opts.rollback_index_location,
        flags: opts.flags,
        release_string: effective_release_string(opts.release_string),
    };
    let mut vb_bytes = avb_make_vbmeta_image(&[], include_blobs, &chain_descs, 0, &spec)
        .with_context(|| format!("failed assembling {}", out_path.display()))?;
    if target_size > 0 {
        if vb_bytes.len() > target_size {
            bail!(
                "re-signed {} ({} B) exceeds target image size ({target_size} B)",
                out_path.display(),
                vb_bytes.len()
            );
        }
        vb_bytes.resize(target_size, 0);
    }
    fs::write(out_path, &vb_bytes).with_context(|| format!("failed writing {}", out_path.display()))
}

/// Attaches a SHA-256 hash footer (AVBf) to a Boot Header v4 image file.
pub fn add_hash_footer(
    img_path: &Path,
    part_size: usize,
    orig_hash: &AvbHashDescInfo,
    props: &[AvbPropDesc],
    sign_opts: Option<&HashFooterSignOpts<'_>>,
    release_string: &str,
) -> Result<()> {
    let spec = AvbFooterSignSpec {
        key: sign_opts.map(|opts| opts.key),
        rollback_index: sign_opts.map_or(0, |opts| opts.rollback_index),
        rollback_index_location: sign_opts.map_or(0, |opts| opts.rollback_index_location),
        flags: 0,
        release_string: effective_release_string(release_string),
    };
    avb_write_hash_footer_file(
        img_path,
        &orig_hash.partition_name,
        part_size as u64,
        &orig_hash.hash_algorithm,
        &orig_hash.salt,
        orig_hash.flags,
        props,
        &spec,
    )
    .with_context(|| format!("add_hash_footer failed on {}", img_path.display()))?;
    Ok(())
}

/// Computes and appends an unsigned AVB hashtree + FEC footer (AVBf) onto sys_path.
pub fn add_system_hashtree_footer_with_size(
    sys_path: &Path,
    part_size: u64,
    template: &AvbHashtreeDescInfo,
    props: &[AvbPropDesc],
    release_string: &str,
) -> Result<AvbHashtreeDescInfo> {
    let spec = AvbFooterSignSpec {
        release_string: effective_release_string(release_string),
        ..Default::default()
    };
    avb_write_hashtree_footer_file(
        sys_path,
        &template.partition_name,
        part_size,
        u64::from(template.data_block_size),
        &template.hash_algorithm,
        &template.salt,
        template.fec_num_roots,
        template.flags,
        props,
        &spec,
    )
    .with_context(|| format!("add_hashtree_footer failed on {}", sys_path.display()))
}

/// Returns the maximum clean filesystem size that fits with hashtree, FEC, and footer in part_size.
pub fn query_hashtree_max_image_size(
    part_size: u64,
    template: &AvbHashtreeDescInfo,
) -> Result<u64> {
    avb_calc_max_hashtree_image_size(
        part_size,
        u64::from(template.data_block_size),
        template.fec_num_roots,
    )
    .context("failed computing max hashtree image size")
}

/// Updates or appends Android system build properties in an AVB property slice.
pub fn merge_system_avb_props(
    existing: &[AvbPropDesc],
    os_version: Option<&str>,
    fingerprint: Option<&str>,
    security_patch: Option<&str>,
) -> Vec<AvbPropDesc> {
    let updates = [os_version, fingerprint, security_patch];
    let mut out = Vec::new();
    let mut seen = [false; 3];

    for prop in existing {
        if let Some(pos) = SYSTEM_BUILD_PROP_KEYS
            .iter()
            .position(|&key| key == prop.key)
        {
            seen[pos] = true;
            if let Some(val) = updates[pos].filter(|val| !val.is_empty()) {
                out.push(AvbPropDesc {
                    key: prop.key.clone(),
                    value: val.to_owned(),
                });
            }
        } else {
            out.push(prop.clone());
        }
    }

    for ((&key, opt_val), was_seen) in SYSTEM_BUILD_PROP_KEYS
        .iter()
        .zip(updates.iter())
        .zip(seen.iter())
    {
        if !was_seen && let Some(val) = opt_val.filter(|val| !val.is_empty()) {
            out.push(AvbPropDesc {
                key: key.to_owned(),
                value: val.to_owned(),
            });
        }
    }

    out
}

/// Verifies that a standalone vbmeta image does not reference any partition in dropped_parts.
pub fn verify_vbmeta_excludes_partitions(
    vb_path: &Path,
    label: &str,
    dropped_parts: &[&str],
) -> Result<()> {
    if dropped_parts.is_empty() {
        return Ok(());
    }
    let vb_blob = fs::read(vb_path)
        .with_context(|| format!("failed reading {label} at {}", vb_path.display()))?;
    let refs: BTreeSet<String> = read_referenced_partition_names(&vb_blob)?
        .into_iter()
        .collect();
    let leaked: Vec<&str> = dropped_parts
        .iter()
        .copied()
        .filter(|part| refs.contains(*part))
        .collect();
    if !leaked.is_empty() {
        bail!(
            "{label} unexpectedly retains references to dropped partition(s): {}",
            leaked.join(", ")
        );
    }
    Ok(())
}

fn verify_vbmeta_header_readback(
    vb_blob: &[u8],
    label: &str,
    expected: ExpectedVbmetaHeader<'_>,
) -> Result<()> {
    let header = parse_avb_header_info_any(vb_blob)
        .with_context(|| format!("failed reparsing output {label} header"))?;
    let rollback_loc = read_vbmeta_rollback_index_location(vb_blob)
        .with_context(|| format!("failed reparsing output {label} rollback_index_location"))?;
    if header.rollback_index != expected.rollback_index {
        bail!(
            "output {label} rollback_index mismatch: {} != {}",
            header.rollback_index,
            expected.rollback_index
        );
    }
    if rollback_loc != expected.rollback_index_location {
        bail!(
            "output {label} rollback_index_location mismatch: {rollback_loc} != {}",
            expected.rollback_index_location
        );
    }
    if header.flags != 0 {
        bail!(
            "output {label} has unexpected non-zero flags: 0x{:x}",
            header.flags
        );
    }
    if header.release_string != expected.release_string {
        bail!(
            "output {label} release_string mismatch: '{}' != '{}'",
            header.release_string,
            expected.release_string
        );
    }
    Ok(())
}

fn verify_preserved_hash_descs(
    vb_blob: &[u8],
    label: &str,
    expected_hashes: &[AvbHashDescInfo],
) -> Result<()> {
    let mut actual = parse_vbmeta_hash_descs(vb_blob)
        .with_context(|| format!("failed reparsing output {label} HASH descriptors"))?;
    let mut expected = expected_hashes.to_vec();
    actual.sort_by(|left, right| left.partition_name.cmp(&right.partition_name));
    expected.sort_by(|left, right| left.partition_name.cmp(&right.partition_name));
    if actual != expected {
        bail!("output {label} HASH descriptors drifted from stock input");
    }
    Ok(())
}

/// Cryptographically verifies a rebuilt vbmeta_system.img (signature, header metadata, excluded
/// partitions, and preserved HASH descriptors) and the paired system.img AVB hashtree footer.
pub fn verify_vbmeta_system_artifacts(req: &VbmetaSystemVerifyRequest<'_>) -> Result<()> {
    avb_verify_image_file(req.vbmeta_system_path, Some(req.avb_pub_bytes), &[])
        .context("vbmeta_system verification failed")?;
    verify_vbmeta_excludes_partitions(req.vbmeta_system_path, "vbmeta_system", req.dropped_parts)?;
    let vbs_blob = fs::read(req.vbmeta_system_path)
        .with_context(|| format!("failed reading back {}", req.vbmeta_system_path.display()))?;
    verify_vbmeta_header_readback(
        &vbs_blob,
        "vbmeta_system",
        req.expected_vbmeta_system_header,
    )?;
    verify_preserved_hash_descs(
        &vbs_blob,
        "vbmeta_system",
        req.expected_vbmeta_system_hashes,
    )?;

    if let Some((system_path, expected_system_hashtree)) = req.system_pair {
        avb_verify_hashtree_footer_desc(system_path, None, expected_system_hashtree)
            .context("system.img AVB footer verification failed")?;
    }
    Ok(())
}

/// Cryptographically verifies all rebuilt AVB vbmeta images, header metadata, preserved HASH
/// descriptors, and partition footers.
pub fn verify_vbmeta_artifacts(req: &AvbVerifyRequest<'_>) -> Result<()> {
    avb_verify_image_file(
        req.vbmeta_path,
        Some(req.avb_pub_bytes),
        req.expected_chains,
    )
    .context("vbmeta verification failed")?;
    verify_vbmeta_excludes_partitions(req.vbmeta_path, "vbmeta", req.dropped_parts)?;
    let vb_blob = fs::read(req.vbmeta_path)
        .with_context(|| format!("failed reading back {}", req.vbmeta_path.display()))?;
    verify_vbmeta_header_readback(&vb_blob, "vbmeta", req.expected_vbmeta_header)?;

    if let Some(ref system_pair) = req.system_pair {
        verify_vbmeta_system_artifacts(system_pair)?;
    }

    avb_verify_image_file(req.init_boot_path, None, &[])
        .context("init_boot.img AVB footer verification failed")?;

    let rec_key = req.recovery_is_chained.then_some(req.avb_pub_bytes);
    avb_verify_image_file(req.recovery_path, rec_key, &[])
        .context("recovery.img AVB footer verification failed")?;

    Ok(())
}
