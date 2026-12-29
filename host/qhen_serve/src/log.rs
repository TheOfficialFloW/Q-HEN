//! Timestamp formatting and session log file appending.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::mem;
use std::path::Path;
use std::ptr;

fn current_local_tm() -> libc::tm {
    unsafe {
        let now = libc::time(ptr::null_mut());
        let mut tm: libc::tm = mem::zeroed();
        libc::localtime_r(&raw const now, &raw mut tm);
        tm
    }
}

pub fn format_hms_timestamp() -> String {
    let tm = current_local_tm();
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn format_iso_timestamp() -> String {
    let tm = current_local_tm();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

pub fn append_log_line(path: &Path, message: &str) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "[{}] {message}", format_hms_timestamp());
    }
}
