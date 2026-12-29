//! Resumable GSI archive download, extraction, and working-copy staging.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use lzma_rust2::XzReader;
use qhen_sys::{format_size, sha256_hex};
use ureq::Agent;
use zip::ZipArchive;

use crate::avb::erase_avb_footer;
use crate::gsi::config::{DEFAULT_GSI, gsi_prune_paths};
use crate::gsi::ext4_builder::{inspect_system_image, print_image_summary, prune_gsi_system_img};

const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_BUFFER_BYTES: usize = 1024 * 1024;
const EXTRACT_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Returns the local Q-HEN cache path ($XDG_CACHE_HOME/qhen when set and non-empty, otherwise
/// $HOME/.cache/qhen).
pub fn default_gsi_cache_dir() -> Result<PathBuf> {
    if let Some(xdg_cache) = env::var_os("XDG_CACHE_HOME").filter(|val| !val.is_empty()) {
        return Ok(PathBuf::from(xdg_cache).join("qhen"));
    }
    if let Some(home) = env::var_os("HOME").filter(|val| !val.is_empty()) {
        return Ok(PathBuf::from(home).join(".cache").join("qhen"));
    }
    bail!("Neither XDG_CACHE_HOME nor HOME environment variable is set")
}

fn partial_download_path(dest_path: &Path) -> PathBuf {
    let mut os_path = dest_path.as_os_str().to_os_string();
    os_path.push(".part");
    PathBuf::from(os_path)
}

/// Downloads a URL to dest_path atomically via a sibling .part file, resuming on HTTP 206.
pub fn download_with_resume(url: &str, dest_path: &Path, reset_partial: bool) -> Result<()> {
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let part_path = partial_download_path(dest_path);
    if reset_partial && part_path.exists() {
        fs::remove_file(&part_path)?;
    }
    let mut existing_bytes = fs::metadata(&part_path).map(|meta| meta.len()).unwrap_or(0);

    let agent: Agent = Agent::config_builder()
        .timeout_connect(Some(HTTP_TIMEOUT))
        .timeout_per_read(Some(HTTP_TIMEOUT))
        .build()
        .into();

    let mut request = agent.get(url).header("User-Agent", "qhen_ota_build/1.0");
    if existing_bytes > 0 {
        request = request.header("Range", &format!("bytes={existing_bytes}-"));
        println!(
            "[*] Resuming download from {}: {url}",
            format_size(existing_bytes)
        );
    } else {
        println!("[*] Downloading: {url}");
    }

    let response = request
        .call()
        .with_context(|| format!("HTTP download failed for {url}"))?;
    let status = response.status().as_u16();
    // Only append when the server honors our byte-range request with 206 Partial Content.
    let should_append = existing_bytes > 0 && status == 206;
    if !should_append {
        if status != 200 {
            bail!("Unexpected HTTP status {status} downloading {url}");
        }
        existing_bytes = 0;
    }

    let content_length = response
        .headers()
        .get("Content-Length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let total_bytes = content_length.and_then(|len| existing_bytes.checked_add(len));

    let mut out_file = OpenOptions::new()
        .create(true)
        .write(true)
        .append(should_append)
        .truncate(!should_append)
        .open(&part_path)?;

    let mut reader = response.into_body().into_reader();
    let mut buffer = vec![0_u8; DOWNLOAD_BUFFER_BYTES];
    let mut downloaded = existing_bytes;
    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        out_file.write_all(&buffer[..bytes_read])?;
        downloaded += bytes_read as u64;
        if let Some(expected_total) = total_bytes.filter(|&len| len > 0) {
            let percent = (downloaded as f64) * 100.0 / (expected_total as f64);
            print!(
                "\r[*] {} / {} ({percent:.1}%)",
                format_size(downloaded),
                format_size(expected_total),
            );
        } else {
            print!("\r[*] {}", format_size(downloaded));
        }
        io::stdout().flush()?;
    }
    println!();
    out_file.flush()?;
    drop(out_file);
    fs::rename(&part_path, dest_path)?;
    Ok(())
}

/// Returns the bytes of a cached file matching expected_sha256, downloading (and verifying) it
/// via download_with_resume when absent or corrupted.
pub fn fetch_verified_cached_file(
    label: &str,
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
) -> Result<Vec<u8>> {
    if dest_path.is_file() {
        let cached = fs::read(dest_path)
            .with_context(|| format!("Failed reading cached {label} {}", dest_path.display()))?;
        let actual_sha = sha256_hex(&cached);
        if actual_sha == expected_sha256 {
            println!(
                "[*] Using cached {label}: {} ({})",
                dest_path.display(),
                format_size(cached.len() as u64),
            );
            return Ok(cached);
        }
        println!(
            "[!] Cached {label} digest mismatch at {} (got {actual_sha}, expected \
             {expected_sha256}); re-downloading",
            dest_path.display(),
        );
        fs::remove_file(dest_path)?;
    }

    download_with_resume(url, dest_path, true)?;
    let downloaded = fs::read(dest_path)
        .with_context(|| format!("Failed reading downloaded {label} {}", dest_path.display()))?;
    let actual_sha = sha256_hex(&downloaded);
    if actual_sha != expected_sha256 {
        let _ = fs::remove_file(dest_path);
        bail!(
            "SHA-256 mismatch for downloaded {label} from {url} \
             (got {actual_sha}, expected {expected_sha256})"
        );
    }
    Ok(downloaded)
}

fn copy_stream(source: &mut impl Read, dest: &mut impl Write) -> Result<()> {
    let mut buffer = vec![0_u8; EXTRACT_BUFFER_BYTES];
    loop {
        let bytes_read = source.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        dest.write_all(&buffer[..bytes_read])?;
    }
    dest.flush()?;
    Ok(())
}

fn find_zip_system_img_index(archive: &mut ZipArchive<File>) -> Result<Option<usize>> {
    for idx in 0..archive.len() {
        let entry = archive.by_index(idx)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name()?.into_owned();
        let file_name = Path::new(&name)
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or("");
        if file_name == "system.img" {
            return Ok(Some(idx));
        }
    }
    Ok(None)
}

fn is_compressed_archive(source_path: &Path) -> bool {
    let lower_path = source_path.to_string_lossy().to_ascii_lowercase();
    lower_path.ends_with(".zip") || lower_path.ends_with(".xz")
}

/// Extracts a system.img from a .zip or .xz archive, or copies a raw image to out_img_path.
pub fn extract_system_img(source_path: &Path, out_img_path: &Path) -> Result<()> {
    let lower_path = source_path.to_string_lossy().to_ascii_lowercase();
    if lower_path.ends_with(".zip") {
        println!(
            "[*] Extracting system.img from ZIP archive {}...",
            source_path.display()
        );
        let mut archive = ZipArchive::new(File::open(source_path)?)
            .with_context(|| format!("Failed opening ZIP archive {}", source_path.display()))?;
        let target_idx = find_zip_system_img_index(&mut archive)?
            .with_context(|| format!("No system.img found inside {}", source_path.display()))?;
        let mut entry = archive.by_index(target_idx)?;
        let mut dest = File::create(out_img_path)?;
        return copy_stream(&mut entry, &mut dest);
    }

    if lower_path.ends_with(".xz") {
        println!(
            "[*] Decompressing XZ image {} -> {}...",
            source_path.display(),
            out_img_path.display()
        );
        let file = File::open(source_path)?;
        let mut reader = XzReader::new(BufReader::new(file), false);
        let mut dest = File::create(out_img_path)?;
        return copy_stream(&mut reader, &mut dest);
    }

    println!(
        "[*] Copying raw image {} -> {}...",
        source_path.display(),
        out_img_path.display()
    );
    fs::copy(source_path, out_img_path).with_context(|| {
        format!(
            "Failed copying {} to {}",
            source_path.display(),
            out_img_path.display()
        )
    })?;
    Ok(())
}

fn ensure_owner_writable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(path)?.permissions();
        let mode = perms.mode();
        if mode & 0o200 == 0 {
            perms.set_mode(mode | 0o200);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

/// Resolves the input archive (local path or cached default GSI download), extracts it into
/// work_dir, strips any trailing AVBf footer, and repacks into a compact pruned image by default
/// (or when a --full image exceeds the safe super-partition target size).
pub fn stage_gsi_system_img(
    local_source: Option<&Path>,
    max_safe_ext4_bytes: u64,
    full: bool,
    work_dir: &Path,
) -> Result<PathBuf> {
    fs::create_dir_all(work_dir)?;
    let prune_paths = gsi_prune_paths(full);

    let source_path = match local_source {
        Some(path) => {
            if !path.is_file() {
                bail!("Input GSI image not found: {}", path.display());
            }
            println!("[*] Using local GSI input: {}", path.display());
            path.to_path_buf()
        }
        None => {
            let cache_dir = default_gsi_cache_dir()?;
            println!("[*] Selected GSI: {}", DEFAULT_GSI.name);
            fs::create_dir_all(&cache_dir)?;
            let archive_path = cache_dir.join(DEFAULT_GSI.filename);
            if !archive_path.is_file() {
                download_with_resume(DEFAULT_GSI.url, &archive_path, false)?;
            } else {
                println!("[*] Using cached GSI archive: {}", archive_path.display());
            }
            archive_path
        }
    };

    let raw_img_path = work_dir.join("system_raw.img");
    let staged_img_path = work_dir.join("system.img");

    // Repack local raw ext4 images directly from source_path (read-only; Ext4Fs bounds reads by
    // the superblock block count and ignores any trailing AVBf footer) to avoid an intermediate
    // multi-GiB copy into work_dir.
    if !is_compressed_archive(&source_path) {
        let meta = inspect_system_image(&source_path)?;
        if !full || meta.raw_size > max_safe_ext4_bytes {
            print_image_summary("Input GSI image", &source_path, &meta);
            prune_gsi_system_img(&source_path, &staged_img_path, &prune_paths)?;
            return Ok(staged_img_path);
        }
    }

    extract_system_img(&source_path, &raw_img_path)?;
    ensure_owner_writable(&raw_img_path)?;
    let meta = inspect_system_image(&raw_img_path)?;
    print_image_summary("Staged GSI image", &raw_img_path, &meta);
    if meta.has_avb_footer && meta.raw_size != meta.file_size {
        erase_avb_footer(&raw_img_path)?;
        println!(
            "[*] Stripped trailing AVBf footer ({} -> {})",
            format_size(meta.file_size),
            format_size(meta.raw_size)
        );
    }

    if !full || meta.raw_size > max_safe_ext4_bytes {
        prune_gsi_system_img(&raw_img_path, &staged_img_path, &prune_paths)?;
        let _ = fs::remove_file(&raw_img_path);
    } else {
        fs::rename(&raw_img_path, &staged_img_path)?;
    }

    Ok(staged_img_path)
}
