//! Dynamic loader for libSecSrvWrapper.so and forked local/URL decryption orchestration.

mod ipc;
mod selinux;

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use qhen_sys::{
    WakeLock, abort_signal_number, exit_process, fork_process, install_abort_signal_handlers,
    last_errno, reset_abort_signal,
};

use crate::cli::is_url;
use crate::fuse_stream::{FuseMount, FuseServerHandle};
use crate::http_stream::{PupHttpBuffer, PupHttpSession};
use crate::pup::{PupHeader, format_progress_line, read_local_pup_header};

pub use ipc::{SharedWorkerIpc, WorkerOutcome};
pub use selinux::{
    ATTR_CURRENT_PATH, OTA_STAGE_CTX, OutputStage, SECTRACE_CLIENT_CTX, ensure_sectrace_context,
    ensure_sectrace_context_at,
};

pub const LIBSECSRV_PATH: &str = "/system/lib64/libSecSrvWrapper.so";
pub const OTA_DECRYPT_SYM: &str = "_Z11ota_decryptPK18ota_decrypt_args_tPFvfPvEPFviS2_ES2_";
pub const OTA_CANCEL_SYMS: &[&str] = &["_Z18ota_decrypt_cancelv", "_Z14decrypt_cancelv"];
pub const OTA_STOP_SYM: &str = "_Z4stopv";

const EVENT_POLL_TIMEOUT_MS: u64 = 100;
const CHILD_CANCEL_POLL_MS: u64 = 50;
const PROGRESS_REDRAW_SECS: f64 = 0.1;

type ProgressCallbackFn = unsafe extern "C" fn(f32, *mut libc::c_void);
type CompleteCallbackFn = unsafe extern "C" fn(libc::c_int, *mut libc::c_void);
type OtaDecryptFn = unsafe extern "C" fn(
    *const OtaDecryptArgs,
    ProgressCallbackFn,
    CompleteCallbackFn,
    *mut libc::c_void,
) -> libc::c_int;
type OtaCancelFn = unsafe extern "C" fn() -> libc::c_int;
type OtaStopFn = unsafe extern "C" fn();

#[repr(C)]
struct OtaDecryptArgs {
    input_path: *const libc::c_char,
    output_path: *const libc::c_char,
    expected_version_major: libc::c_int,
    expected_version_minor: libc::c_int,
    expected_version_patch: libc::c_int,
}

struct CallbackState {
    progress: f32,
    done: bool,
    result: libc::c_int,
}

struct CallbackSync {
    state: Mutex<CallbackState>,
    cvar: Condvar,
}

unsafe extern "C" fn on_progress_cb(progress: f32, user_arg: *mut libc::c_void) {
    if user_arg.is_null() {
        return;
    }
    let sync = unsafe { &*user_arg.cast::<CallbackSync>() };
    let mut guard = sync.state.lock().unwrap_or_else(|p| p.into_inner());
    guard.progress = progress;
    sync.cvar.notify_all();
}

unsafe extern "C" fn on_complete_cb(result: libc::c_int, user_arg: *mut libc::c_void) {
    if user_arg.is_null() {
        return;
    }
    let sync = unsafe { &*user_arg.cast::<CallbackSync>() };
    let mut guard = sync.state.lock().unwrap_or_else(|p| p.into_inner());
    if result == 0 {
        guard.progress = 1.0;
    }
    guard.result = result;
    guard.done = true;
    sync.cvar.notify_all();
}

pub struct SecSrvLib {
    handle: *mut libc::c_void,
    ota_decrypt: OtaDecryptFn,
    ota_cancel: OtaCancelFn,
    ota_stop: OtaStopFn,
}

fn take_dlerror() -> String {
    unsafe {
        let ptr = libc::dlerror();
        if ptr.is_null() {
            "unknown dynamic linker error".to_owned()
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}

unsafe fn lookup_symbol(handle: *mut libc::c_void, name: &str) -> Option<*mut libc::c_void> {
    let c_name = CString::new(name).ok()?;
    unsafe {
        libc::dlerror();
        let sym = libc::dlsym(handle, c_name.as_ptr());
        (!sym.is_null()).then_some(sym)
    }
}

impl SecSrvLib {
    pub fn open_path(path: &Path) -> Result<Self, String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "Library path contains interior NUL".to_owned())?;
        let handle = unsafe {
            libc::dlerror();
            libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW)
        };
        if handle.is_null() {
            return Err(format!(
                "dlopen({}) failed: {}",
                path.display(),
                take_dlerror()
            ));
        }

        let Some(decrypt_ptr) = (unsafe { lookup_symbol(handle, OTA_DECRYPT_SYM) }) else {
            unsafe { libc::dlclose(handle) };
            return Err(format!("Failed to resolve symbol {OTA_DECRYPT_SYM}"));
        };
        let Some(cancel_ptr) = OTA_CANCEL_SYMS
            .iter()
            .find_map(|sym| unsafe { lookup_symbol(handle, sym) })
        else {
            unsafe { libc::dlclose(handle) };
            return Err("Failed to resolve ota_decrypt cancel symbol".to_owned());
        };
        let Some(stop_ptr) = (unsafe { lookup_symbol(handle, OTA_STOP_SYM) }) else {
            unsafe { libc::dlclose(handle) };
            return Err(format!("Failed to resolve symbol {OTA_STOP_SYM}"));
        };

        unsafe {
            Ok(Self {
                handle,
                ota_decrypt: std::mem::transmute::<*mut libc::c_void, OtaDecryptFn>(decrypt_ptr),
                ota_cancel: std::mem::transmute::<*mut libc::c_void, OtaCancelFn>(cancel_ptr),
                ota_stop: std::mem::transmute::<*mut libc::c_void, OtaStopFn>(stop_ptr),
            })
        }
    }

    fn start_decrypt(
        &self,
        input_path: &Path,
        output_path: &Path,
        header: &PupHeader,
        sync: &CallbackSync,
    ) -> Result<(), String> {
        let in_c = CString::new(input_path.as_os_str().as_bytes())
            .map_err(|_| "Input path contains interior NUL".to_owned())?;
        let out_c = CString::new(output_path.as_os_str().as_bytes())
            .map_err(|_| "Output path contains interior NUL".to_owned())?;
        let args = OtaDecryptArgs {
            input_path: in_c.as_ptr(),
            output_path: out_c.as_ptr(),
            expected_version_major: header.version_major,
            expected_version_minor: header.version_minor,
            expected_version_patch: header.version_patch,
        };
        let ctx_ptr = (sync as *const CallbackSync)
            .cast::<libc::c_void>()
            .cast_mut();
        let rc =
            unsafe { (self.ota_decrypt)(&raw const args, on_progress_cb, on_complete_cb, ctx_ptr) };
        if rc != 0 {
            return Err(format!("ota_decrypt() failed immediately: {rc}"));
        }
        Ok(())
    }

    fn cancel(&self) {
        unsafe {
            let _ = (self.ota_cancel)();
        }
    }

    fn stop(&self) {
        unsafe {
            (self.ota_stop)();
        }
    }
}

impl Drop for SecSrvLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

fn report_progress(progress: f32, total_mb: f64, elapsed_sec: f64) {
    let line = format_progress_line(progress, total_mb, elapsed_sec);
    print!("\r{line}");
    let _ = io::stdout().flush();
}

fn wait_child_pid(pid: libc::pid_t, block: bool) -> Option<i32> {
    let mut status: libc::c_int = 0;
    let flags = if block { 0 } else { libc::WNOHANG };
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, flags) };
        if rc < 0 && last_errno() == libc::EINTR {
            continue;
        }
        if !block {
            return (rc == pid).then_some(status);
        }
        return Some(status);
    }
}

fn run_decrypt_child(
    input_path: &Path,
    output_path: &Path,
    header: &PupHeader,
    ipc: &SharedWorkerIpc,
) -> i32 {
    if let Err(err) = ensure_sectrace_context() {
        ipc.set_error(&err);
        return 1;
    }
    let secsrv = match SecSrvLib::open_path(Path::new(LIBSECSRV_PATH)) {
        Ok(lib) => lib,
        Err(err) => {
            ipc.set_error(&err);
            return 1;
        }
    };

    let sync = CallbackSync {
        state: Mutex::new(CallbackState {
            progress: 0.0,
            done: false,
            result: 0,
        }),
        cvar: Condvar::new(),
    };
    if let Err(err) = secsrv.start_decrypt(input_path, output_path, header, &sync) {
        ipc.set_error(&err);
        return 1;
    }
    ipc.mark_started();

    let mut cancel_sent = false;
    let mut last_progress = -1.0_f32;
    let final_result = {
        let mut guard = sync.state.lock().unwrap_or_else(|p| p.into_inner());
        while !guard.done {
            if !cancel_sent && (abort_signal_number() != 0 || ipc.is_cancel_requested()) {
                cancel_sent = true;
                drop(guard);
                secsrv.cancel();
                guard = sync.state.lock().unwrap_or_else(|p| p.into_inner());
                continue;
            }
            let (next, _) = sync
                .cvar
                .wait_timeout(guard, Duration::from_millis(CHILD_CANCEL_POLL_MS))
                .unwrap_or_else(|p| p.into_inner());
            guard = next;
            if guard.progress != last_progress {
                last_progress = guard.progress;
                ipc.set_progress(last_progress);
            }
        }
        guard.result
    };

    secsrv.stop();
    drop(secsrv);
    ipc.set_complete(final_result);
    if final_result == 0 { 0 } else { 1 }
}

enum DecryptInput<'a> {
    Local(&'a Path),
    Url(PupHttpSession),
}

struct UrlStreamSetup {
    session: PupHttpSession,
    fuse_mount: FuseMount,
}

struct ActiveUrlStream {
    buffer: PupHttpBuffer,
    fuse_server: FuseServerHandle,
    fuse_mount: FuseMount,
    downloader: JoinHandle<()>,
}

impl ActiveUrlStream {
    fn cancel(&self) {
        self.buffer.cancel();
    }

    fn stop_and_join(mut self) -> Option<String> {
        self.fuse_server.stop_and_join(&mut self.fuse_mount);
        let _ = self.downloader.join();
        self.buffer.error_message()
    }
}

fn decrypt_forked(
    input_label: &str,
    header: &PupHeader,
    input: DecryptInput<'_>,
    output_path: &Path,
) -> Result<(), String> {
    let total_mb = header.body_size_mb();
    println!(
        "[*] Input:  {input_label} (FW {}.{}.{})",
        header.version_major, header.version_minor, header.version_patch
    );
    println!("[*] Output: {} ({:.1} MB)", output_path.display(), total_mb);

    let use_staging = selinux::is_selinux_enforcing();
    let mut stage = OutputStage::prepare(output_path, use_staging)?;
    let write_target = stage.target_path().to_path_buf();

    let (worker_input, stream_setup) = match input {
        DecryptInput::Local(path) => (path.to_path_buf(), None),
        DecryptInput::Url(session) => {
            let fuse_mount = FuseMount::create()?;
            (
                fuse_mount.input_file_path(),
                Some(UrlStreamSetup {
                    session,
                    fuse_mount,
                }),
            )
        }
    };

    let ipc = SharedWorkerIpc::new()?;
    reset_abort_signal();
    install_abort_signal_handlers();

    let child_pid = fork_process().map_err(|errno| format!("fork() failed (errno {errno})"))?;
    if child_pid == 0 {
        unsafe {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::signal(libc::SIGINT, libc::SIG_IGN);
        }
        stage.disarm();
        if let Some(mut setup) = stream_setup {
            drop(setup.session);
            setup.fuse_mount.close_fd_in_child();
        }
        exit_process(run_decrypt_child(
            &worker_input,
            &write_target,
            header,
            &ipc,
        ));
    }

    let active_stream = match stream_setup {
        Some(mut setup) => {
            let buffer = setup.session.buffer();
            match setup.fuse_mount.spawn_server(buffer.clone()) {
                Ok(fuse_server) => Some(ActiveUrlStream {
                    buffer,
                    fuse_server,
                    fuse_mount: setup.fuse_mount,
                    downloader: setup.session.spawn_downloader(),
                }),
                Err(err) => {
                    drop(setup.session);
                    ipc.request_cancel();
                    setup.fuse_mount.unmount_and_cleanup();
                    let _ = wait_child_pid(child_pid, true);
                    return Err(err);
                }
            }
        }
        None => None,
    };

    let start = Instant::now();
    let mut cancel_sent = false;
    let mut started = false;
    let mut last_draw_sec = 0.0_f64;
    let mut last_progress = -1.0_f32;
    let mut final_result: Option<i32> = None;
    let mut child_error: Option<String> = None;
    let mut reaped_status: Option<i32> = None;

    loop {
        if !cancel_sent && abort_signal_number() != 0 {
            cancel_sent = true;
            if let Some(stream) = active_stream.as_ref() {
                stream.cancel();
            }
            ipc.request_cancel();
        }
        if !started && ipc.is_started() {
            started = true;
            report_progress(0.0, total_mb, 0.0);
        }
        if let Some(progress) = ipc.progress() {
            let elapsed = start.elapsed().as_secs_f64();
            if progress != last_progress && elapsed - last_draw_sec >= PROGRESS_REDRAW_SECS {
                last_progress = progress;
                last_draw_sec = elapsed;
                report_progress(progress, total_mb, elapsed);
            }
        }
        match ipc.outcome() {
            Some(WorkerOutcome::Complete(code)) => {
                final_result = Some(code);
                break;
            }
            Some(WorkerOutcome::Error(msg)) => {
                child_error = Some(msg);
                break;
            }
            None => {}
        }
        if let Some(status) = wait_child_pid(child_pid, false) {
            reaped_status = Some(status);
            match ipc.outcome() {
                Some(WorkerOutcome::Complete(code)) => final_result = Some(code),
                Some(WorkerOutcome::Error(msg)) => child_error = Some(msg),
                None => {}
            }
            break;
        }
        thread::sleep(Duration::from_millis(EVENT_POLL_TIMEOUT_MS));
    }

    if let Some(stream) = active_stream.as_ref() {
        stream.cancel();
    }
    let wait_status = reaped_status.unwrap_or_else(|| wait_child_pid(child_pid, true).unwrap_or(0));
    let http_error = active_stream.and_then(ActiveUrlStream::stop_and_join);
    let total_elapsed = start.elapsed().as_secs_f64();

    if final_result == Some(0) && !cancel_sent {
        stage.commit()?;
        report_progress(1.0, total_mb, total_elapsed);
        println!(
            "\n[+] Decrypted to {} in {:.1}s.",
            output_path.display(),
            total_elapsed
        );
        return Ok(());
    }

    if !use_staging {
        let _ = fs::remove_file(output_path);
    }
    if started {
        println!();
    }
    if cancel_sent {
        return Err("Decryption cancelled.".to_owned());
    }
    if let Some(http_err) = http_error {
        return Err(http_err);
    }
    if let Some(err_msg) = child_error {
        return Err(err_msg);
    }
    if let Some(code) = final_result {
        if use_staging {
            return Err(format!(
                "Decryption failed (error {code}). Note: SELinux is enforcing; platform_app may \
                 lack write permission to staging path '{}'.",
                write_target.display()
            ));
        }
        return Err(format!("Decryption failed (error {code})."));
    }
    Err(format!(
        "Decryption worker exited unexpectedly (status {wait_status})"
    ))
}

pub fn decrypt_local_pup(input_path: &Path, output_path: &Path) -> Result<(), String> {
    let header = read_local_pup_header(input_path)?;
    decrypt_forked(
        &input_path.display().to_string(),
        &header,
        DecryptInput::Local(input_path),
        output_path,
    )
}

pub fn decrypt_url_pup(url: &str, output_path: &Path) -> Result<(), String> {
    let session = PupHttpSession::connect(url)?;
    let header = session.header();
    decrypt_forked(url, &header, DecryptInput::Url(session), output_path)
}

pub fn run_decrypt(input: &str, output_path: &Path) -> Result<(), String> {
    let _wake = WakeLock::acquire("qhen_pup_decrypt");
    if is_url(input) {
        decrypt_url_pup(input, output_path)
    } else {
        decrypt_local_pup(Path::new(input), output_path)
    }
}
