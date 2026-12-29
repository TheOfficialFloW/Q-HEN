//! MAP_SHARED | MAP_ANONYMOUS cross-domain IPC page between privileged parent and platform_app child.

use std::cell::UnsafeCell;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use qhen_sys::last_errno;

const WORKER_COMPLETE: u32 = 1;
const WORKER_ERROR: u32 = 2;
const MAX_EVENT_MSG_BYTES: usize = 1024;

#[repr(C)]
struct WorkerIpcData {
    started: AtomicU32,
    progress_bits: AtomicU32,
    done_kind: AtomicU32,
    result_code: AtomicI32,
    cancel: AtomicU32,
    err_len: AtomicU32,
    err_buf: UnsafeCell<[u8; MAX_EVENT_MSG_BYTES]>,
}

#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub enum WorkerOutcome {
    Complete(i32),
    Error(String),
}

#[doc(hidden)]
pub struct SharedWorkerIpc {
    ptr: *mut WorkerIpcData,
}

impl SharedWorkerIpc {
    pub fn new() -> Result<Self, String> {
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size_of::<WorkerIpcData>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format!(
                "Failed mapping shared worker IPC (errno {})",
                last_errno()
            ));
        }
        let ptr = raw.cast::<WorkerIpcData>();
        unsafe {
            (*ptr)
                .progress_bits
                .store((-1.0_f32).to_bits(), Ordering::Relaxed);
        }
        Ok(Self { ptr })
    }

    fn data(&self) -> &WorkerIpcData {
        unsafe { &*self.ptr }
    }

    pub fn mark_started(&self) {
        self.data().started.store(1, Ordering::Release);
    }

    pub fn is_started(&self) -> bool {
        self.data().started.load(Ordering::Acquire) != 0
    }

    pub fn set_progress(&self, progress: f32) {
        self.data()
            .progress_bits
            .store(progress.to_bits(), Ordering::Relaxed);
    }

    pub fn progress(&self) -> Option<f32> {
        let val = f32::from_bits(self.data().progress_bits.load(Ordering::Relaxed));
        (val >= 0.0).then_some(val)
    }

    pub fn request_cancel(&self) {
        self.data().cancel.store(1, Ordering::Release);
    }

    pub fn is_cancel_requested(&self) -> bool {
        self.data().cancel.load(Ordering::Acquire) != 0
    }

    pub fn set_complete(&self, code: i32) {
        let data = self.data();
        data.result_code.store(code, Ordering::Relaxed);
        data.done_kind.store(WORKER_COMPLETE, Ordering::Release);
    }

    pub fn set_error(&self, msg: &str) {
        let data = self.data();
        let bytes = msg.as_bytes();
        let copy_len = bytes.len().min(MAX_EVENT_MSG_BYTES);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), data.err_buf.get().cast::<u8>(), copy_len);
        }
        data.err_len.store(copy_len as u32, Ordering::Relaxed);
        data.done_kind.store(WORKER_ERROR, Ordering::Release);
    }

    pub fn outcome(&self) -> Option<WorkerOutcome> {
        let data = self.data();
        match data.done_kind.load(Ordering::Acquire) {
            WORKER_COMPLETE => Some(WorkerOutcome::Complete(
                data.result_code.load(Ordering::Relaxed),
            )),
            WORKER_ERROR => {
                let len = (data.err_len.load(Ordering::Relaxed) as usize).min(MAX_EVENT_MSG_BYTES);
                let slice =
                    unsafe { std::slice::from_raw_parts(data.err_buf.get().cast::<u8>(), len) };
                Some(WorkerOutcome::Error(
                    String::from_utf8_lossy(slice).into_owned(),
                ))
            }
            _ => None,
        }
    }
}

impl Drop for SharedWorkerIpc {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), size_of::<WorkerIpcData>());
        }
    }
}
