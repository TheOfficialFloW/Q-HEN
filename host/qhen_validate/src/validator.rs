//! Validation runner accounting and shell output parsing helpers.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;

use crate::adb::AdbClient;

pub trait ValidatorTransport {
    fn wait_device(&self) -> Result<()>;
    fn connect_root(&self) -> Result<bool>;
    fn unroot(&self);
    fn shell(&self, sh_cmd: &str) -> String;

    fn shell_with_timeout(&self, sh_cmd: &str, _timeout: Duration) -> String {
        self.shell(sh_cmd)
    }
}

impl ValidatorTransport for AdbClient {
    fn wait_device(&self) -> Result<()> {
        self.wait_device()
    }

    fn connect_root(&self) -> Result<bool> {
        self.connect_root()
    }

    fn unroot(&self) {
        self.unroot();
    }

    fn shell(&self, sh_cmd: &str) -> String {
        self.shell_out(sh_cmd)
    }

    fn shell_with_timeout(&self, sh_cmd: &str, timeout: Duration) -> String {
        self.shell_out_with_timeout(sh_cmd, timeout)
    }
}

pub struct Validator {
    transport: Box<dyn ValidatorTransport>,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
}

impl Validator {
    pub fn new(serial: Option<String>) -> Self {
        Self::with_transport(AdbClient::new(serial))
    }

    pub fn with_transport(transport: impl ValidatorTransport + 'static) -> Self {
        Self {
            transport: Box::new(transport),
            passed: 0,
            warned: 0,
            failed: 0,
        }
    }

    pub fn wait_device(&self) -> Result<()> {
        self.transport.wait_device()
    }

    pub fn connect_root(&self) -> Result<bool> {
        self.transport.connect_root()
    }

    pub fn unroot(&self) {
        self.transport.unroot();
    }

    pub fn shell(&self, sh_cmd: &str) -> String {
        self.transport.shell(sh_cmd)
    }

    pub fn shell_with_timeout(&self, sh_cmd: &str, timeout: Duration) -> String {
        self.transport.shell_with_timeout(sh_cmd, timeout)
    }

    pub fn check(&mut self, title: &str, ok: bool, detail: &str) {
        self.check_with_warn(title, ok, detail, false);
    }

    pub fn check_with_warn(&mut self, title: &str, ok: bool, detail: &str, warn_only: bool) {
        let tag = if ok {
            self.passed += 1;
            "\x1b[32m[PASS]\x1b[0m"
        } else if warn_only {
            self.warned += 1;
            "\x1b[33m[WARN]\x1b[0m"
        } else {
            self.failed += 1;
            "\x1b[31m[FAIL]\x1b[0m"
        };
        if detail.is_empty() {
            println!("{tag} {title}");
        } else {
            println!("{tag} {title} — {detail}");
        }
    }

    pub fn print_summary(&self) -> ExitCode {
        let prefix = match (self.failed, self.warned) {
            (0, 0) => "[+]",
            (0, _) => "[!]",
            _ => "[-]",
        };
        println!(
            "\n{prefix} Validation Summary: {} passed, {} warnings, {} failed",
            self.passed, self.warned, self.failed
        );
        if self.failed == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

pub fn parse_kv_lines(text: &str) -> BTreeMap<String, String> {
    qhen_sys::parse_kv_map(text, false)
}

pub fn parse_i64(text: &str, default_val: i64) -> i64 {
    text.trim().parse::<i64>().unwrap_or(default_val)
}

pub fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}
