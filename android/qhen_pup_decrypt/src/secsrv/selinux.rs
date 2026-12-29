//! SELinux domain transition and staging directory handling for platform_app child writes.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use qhen_sys::{chmod_path, getpid, last_errno, rm_rf_path};

pub const SECTRACE_CLIENT_CTX: &str = "u:r:platform_app:s0:c512,c768";
pub const OTA_STAGE_CTX: &str = "u:object_r:ota_package_file:s0";
pub const ATTR_CURRENT_PATH: &str = "/proc/self/attr/current";
const SELINUX_XATTR_NAME: &[u8] = b"security.selinux\0";

pub fn ensure_sectrace_context() -> Result<(), String> {
    ensure_sectrace_context_at(Path::new(ATTR_CURRENT_PATH))
}

fn format_ctx_error(err: &io::Error) -> String {
    format!("Failed to set SELinux context {SECTRACE_CLIENT_CTX} (is SELinux permissive?): {err}")
}

#[doc(hidden)]
pub fn ensure_sectrace_context_at(attr_path: &Path) -> Result<(), String> {
    if let Ok(current) = fs::read_to_string(attr_path) {
        let trimmed = current.trim_end_matches('\0').trim();
        if trimmed.starts_with("u:r:platform_app:") {
            return Ok(());
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .open(attr_path)
        .map_err(|err| format_ctx_error(&err))?;
    file.write_all(SECTRACE_CLIENT_CTX.as_bytes())
        .map_err(|err| format_ctx_error(&err))?;
    Ok(())
}

pub(crate) fn is_selinux_enforcing() -> bool {
    fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|val| val.trim() == "1")
        .unwrap_or(false)
}

fn read_selinux_context(path: &Path) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = vec![0_u8; 256];
    let len = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            SELINUX_XATTR_NAME.as_ptr().cast::<libc::c_char>(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(buf)
}

fn write_selinux_context(path: &Path, ctx_bytes: &[u8]) -> Result<(), String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "Path contains interior NUL".to_owned())?;
    let mut raw_ctx = ctx_bytes.to_vec();
    if !raw_ctx.ends_with(&[0]) {
        raw_ctx.push(0);
    }
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            SELINUX_XATTR_NAME.as_ptr().cast::<libc::c_char>(),
            raw_ctx.as_ptr().cast::<libc::c_void>(),
            raw_ctx.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!(
            "lsetxattr({}, security.selinux) failed (errno {})",
            path.display(),
            last_errno()
        ));
    }
    Ok(())
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed creating output directory '{}': {err}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

/// Temporary 0700 staging directory labeled ota_package_file under enforcing SELinux.
pub struct OutputStage {
    stage_dir: Option<PathBuf>,
    write_target: PathBuf,
    final_output: PathBuf,
}

impl OutputStage {
    pub fn prepare(output_path: &Path, use_staging: bool) -> Result<Self, String> {
        Self::prepare_in(output_path, use_staging, Path::new("/data/local/tmp"))
    }

    pub fn prepare_in(
        output_path: &Path,
        use_staging: bool,
        stage_root: &Path,
    ) -> Result<Self, String> {
        ensure_parent_dir(output_path)?;
        if !use_staging {
            return Ok(Self {
                stage_dir: None,
                write_target: output_path.to_path_buf(),
                final_output: output_path.to_path_buf(),
            });
        }

        if !stage_root.is_dir() {
            return Err(format!(
                "Staging root directory '{}' does not exist",
                stage_root.display()
            ));
        }

        let stage_dir = stage_root.join(format!(".qhen_pup_stage_{}", getpid()));
        let _ = rm_rf_path(&stage_dir);
        fs::create_dir_all(&stage_dir).map_err(|err| {
            format!(
                "Failed creating staging directory '{}': {err}",
                stage_dir.display()
            )
        })?;
        chmod_path(&stage_dir, 0o700);
        if is_selinux_enforcing() {
            write_selinux_context(&stage_dir, OTA_STAGE_CTX.as_bytes())?;
        }

        Ok(Self {
            write_target: stage_dir.join("output.zip"),
            stage_dir: Some(stage_dir),
            final_output: output_path.to_path_buf(),
        })
    }

    pub fn target_path(&self) -> &Path {
        &self.write_target
    }

    /// Disarms Drop cleanup in the forked worker so only the parent owns removal.
    pub fn disarm(&mut self) {
        self.stage_dir = None;
    }

    pub fn commit(&mut self) -> Result<(), String> {
        let Some(stage_dir) = self.stage_dir.take() else {
            return Ok(());
        };
        chmod_path(&self.write_target, 0o644);

        let dest_parent = self
            .final_output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_ctx = is_selinux_enforcing()
            .then(|| read_selinux_context(dest_parent))
            .flatten();

        if let Err(err) = fs::rename(&self.write_target, &self.final_output) {
            if err.raw_os_error() != Some(libc::EXDEV) {
                let _ = rm_rf_path(&stage_dir);
                return Err(format!(
                    "Failed moving decrypted output to '{}': {err}",
                    self.final_output.display()
                ));
            }
            fs::copy(&self.write_target, &self.final_output).map_err(|copy_err| {
                let _ = rm_rf_path(&stage_dir);
                format!(
                    "Failed copying decrypted output to '{}': {copy_err}",
                    self.final_output.display()
                )
            })?;
            let _ = fs::remove_file(&self.write_target);
        }

        if let Some(ctx_bytes) = parent_ctx {
            let _ = write_selinux_context(&self.final_output, &ctx_bytes);
        }
        let _ = rm_rf_path(&stage_dir);
        Ok(())
    }
}

impl Drop for OutputStage {
    fn drop(&mut self) {
        if let Some(stage_dir) = self.stage_dir.take() {
            let _ = rm_rf_path(&stage_dir);
        }
    }
}
