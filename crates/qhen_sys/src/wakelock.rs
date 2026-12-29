//! Kernel sysfs wake lock RAII guard with in-process reference counting.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_WAKE_LOCK_PATH: &str = "/sys/power/wake_lock";
pub const DEFAULT_WAKE_UNLOCK_PATH: &str = "/sys/power/wake_unlock";

const MAX_WAKE_LOCK_NAME_LEN: usize = 64;

type WakeLockKey = (PathBuf, PathBuf, String);

fn wake_lock_registry() -> &'static Mutex<BTreeMap<WakeLockKey, usize>> {
    static ACTIVE_WAKE_LOCKS: OnceLock<Mutex<BTreeMap<WakeLockKey, usize>>> = OnceLock::new();
    ACTIVE_WAKE_LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn is_valid_wake_lock_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WAKE_LOCK_NAME_LEN
        && name.bytes().all(|b| b.is_ascii_graphic())
}

// Open existing sysfs node O_WRONLY without O_CREAT so missing host paths fail cleanly.
// Write name and newline in one buffer so sysfs receives a single write(2) syscall;
// writeln! on an unbuffered File writes "\n" separately, which fails with EINVAL on
// /sys/power/wake_lock after the first write has already acquired the lock.
fn write_wake_line(path: &Path, name: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    let line = format!("{name}\n");
    file.write_all(line.as_bytes())
}

/// Holds a kernel /sys/power/wake_lock entry active until the last matching guard drops.
#[derive(Debug)]
pub struct WakeLock {
    lock_path: PathBuf,
    unlock_path: PathBuf,
    name: String,
    active: bool,
}

impl WakeLock {
    pub fn inactive() -> Self {
        Self {
            lock_path: PathBuf::new(),
            unlock_path: PathBuf::new(),
            name: String::new(),
            active: false,
        }
    }

    pub fn acquire(name: &str) -> Self {
        Self::acquire_at(DEFAULT_WAKE_LOCK_PATH, DEFAULT_WAKE_UNLOCK_PATH, name)
    }

    pub fn acquire_if(enabled: bool, name: &str) -> Self {
        if enabled {
            Self::acquire(name)
        } else {
            Self::inactive()
        }
    }

    pub fn acquire_at(
        lock_path: impl AsRef<Path>,
        unlock_path: impl AsRef<Path>,
        name: &str,
    ) -> Self {
        if !is_valid_wake_lock_name(name) {
            return Self::inactive();
        }

        let lock_path = lock_path.as_ref().to_path_buf();
        let unlock_path = unlock_path.as_ref().to_path_buf();
        let key = (lock_path.clone(), unlock_path.clone(), name.to_owned());

        let mut registry = wake_lock_registry()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        if let Some(count) = registry.get_mut(&key) {
            *count = count.saturating_add(1);
        } else {
            if write_wake_line(&lock_path, name).is_err() {
                return Self::inactive();
            }
            registry.insert(key, 1);
        }

        Self {
            lock_path,
            unlock_path,
            name: name.to_owned(),
            active: true,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn release(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;

        let key = (
            self.lock_path.clone(),
            self.unlock_path.clone(),
            self.name.clone(),
        );
        let mut registry = wake_lock_registry()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        match registry.get_mut(&key) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                registry.remove(&key);
                let _ = write_wake_line(&self.unlock_path, &self.name);
            }
            None => {}
        }
    }
}

impl Drop for WakeLock {
    fn drop(&mut self) {
        self.release();
    }
}
