//! Helpers for locating and invoking e2fsprogs tools in integration tests.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Feature set matching Android's journal-less, uninit_bg ext4 images when passed to mke2fs -t ext2
/// so host mke2fs.conf ext4 defaults do not leak into test fixtures.
const ANDROID_EXT4_FEATURES: &str = "ext_attr,dir_index,filetype,extent,sparse_super,\
    large_file,huge_file,uninit_bg,dir_nlink,extra_isize,^resize_inode";

/// Locates an e2fsprogs binary in standard sbin/bin directories, falling back to PATH lookup.
fn find_e2fsprogs_tool(name: &str) -> PathBuf {
    for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

/// Runs an e2fsprogs binary with args, returning stdout and panicking with diagnostics on failure.
pub fn run_e2fsprogs(tool: &str, args: &[&str]) -> String {
    let bin = find_e2fsprogs_tool(tool);
    let output = Command::new(&bin)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run {}: {err}", bin.display()));
    assert!(
        output.status.success(),
        "{tool} {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn format_ext4_image(
    img_path: &Path,
    size_bytes: u64,
    profile_args: &[&str],
    populate_dir: Option<&Path>,
    extra_args: &[&str],
) {
    File::create(img_path).unwrap().set_len(size_bytes).unwrap();
    let mut args = vec!["-q", "-F", "-b", "4096", "-I", "256", "-E", "nodiscard"];
    args.extend_from_slice(profile_args);
    if let Some(root_dir) = populate_dir {
        args.push("-d");
        args.push(root_dir.to_str().unwrap());
    }
    args.extend_from_slice(extra_args);
    args.push(img_path.to_str().unwrap());
    run_e2fsprogs("mke2fs", &args);
}

/// Creates a journal-less 4 KiB-block ext4 image labeled "system" at img_path.
pub fn create_ext4_image(
    img_path: &Path,
    size_bytes: u64,
    populate_dir: Option<&Path>,
    extra_args: &[&str],
) {
    format_ext4_image(
        img_path,
        size_bytes,
        &["-t", "ext4", "-O", "^has_journal", "-L", "system"],
        populate_dir,
        extra_args,
    );
}

/// Creates an Android-style 4 KiB-block ext4 image using ANDROID_EXT4_FEATURES and zero reserved
/// blocks at img_path.
pub fn create_android_ext4_image(img_path: &Path, size_bytes: u64, populate_dir: Option<&Path>) {
    format_ext4_image(
        img_path,
        size_bytes,
        &["-t", "ext2", "-m", "0", "-O", ANDROID_EXT4_FEATURES],
        populate_dir,
        &[],
    );
}

/// Runs a forced read-only e2fsck check on img_path and panics if any error is reported.
pub fn assert_e2fsck_clean(img_path: &Path) {
    run_e2fsprogs("e2fsck", &["-f", "-n", img_path.to_str().unwrap()]);
}
