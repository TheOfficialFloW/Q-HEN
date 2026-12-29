//! POSIX signal handling and abort flag helpers.

use std::sync::atomic::{AtomicI32, Ordering};

static ABORT_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_abort_signal(signum: libc::c_int) {
    ABORT_SIGNAL.store(signum, Ordering::SeqCst);
}

pub fn reset_abort_signal() {
    ABORT_SIGNAL.store(0, Ordering::SeqCst);
}

pub fn abort_signal_number() -> i32 {
    ABORT_SIGNAL.load(Ordering::SeqCst)
}

pub fn install_abort_signal_handlers() {
    ignore_sigpipe();
    reset_sigchld_default();
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        install_signal_handler(sig, handle_abort_signal, 0);
    }
}

pub fn ignore_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

pub fn reset_sigchld_default() {
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}

pub fn install_signal_handler(
    signum: libc::c_int,
    handler: extern "C" fn(libc::c_int),
    flags: libc::c_int,
) {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        // Strip SA_SIGINFO because handler uses the 1-arg sa_handler ABI.
        action.sa_flags = flags & !libc::SA_SIGINFO;
        libc::sigaction(signum, &action, std::ptr::null_mut());
    }
}

pub fn block_abort_signals() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, sig);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}
