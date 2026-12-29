//! Host-side ADB CLI wrapper with TCP reconnect and root/unroot escalation helpers.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

const ADB_BIN: &str = "adb";
const WAIT_DEVICE_TIMEOUT: Duration = Duration::from_secs(30);
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const WAIT_ROOT_STEP_TIMEOUT: Duration = Duration::from_secs(5);
const ROOT_ESCALATION_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ADB_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-command timeout for ADB shell probes.
pub const DEFAULT_SHELL_TIMEOUT: Duration = Duration::from_secs(30);

/// Extended timeout for multi-step interactive probes such as standby cycles and Bluetooth toggles.
pub const LONG_SHELL_TIMEOUT: Duration = Duration::from_secs(60);

/// Prefix returned by shell_out_with_timeout when ADB itself fails or times out, ensuring
/// empty-output checks fail loudly instead of treating a lost transport as a clean pass.
pub const ADB_ERROR_PREFIX: &str = "__ADB_ERROR__:";

pub fn extract_tcp_host(serial: &str) -> Option<&str> {
    let trimmed = serial.trim();
    if trimmed.starts_with('/') || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let (host, port) = trimmed.rsplit_once(':')?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        return None;
    }
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return (!inner.is_empty()).then_some(inner);
    }
    if host.contains([':', '[', ']']) {
        return None;
    }
    Some(host)
}

pub fn extract_remote_tcp_serial(serial: &str) -> Option<&str> {
    let trimmed = serial.trim();
    let host = extract_tcp_host(trimmed)?;
    (!matches!(host, "localhost" | "127.0.0.1" | "::1")).then_some(trimmed)
}

#[derive(Clone, Debug)]
pub struct AdbClient {
    serial: Option<String>,
}

impl AdbClient {
    pub fn new(serial: Option<String>) -> Self {
        Self { serial }
    }

    pub fn base_args(&self, args: &[&str]) -> Vec<String> {
        let mut full = Vec::with_capacity(args.len() + 2);
        if let Some(ref serial) = self.serial {
            full.push("-s".to_owned());
            full.push(serial.clone());
        }
        full.extend(args.iter().copied().map(str::to_owned));
        full
    }

    /// Runs an adb subcommand with a bounded timeout, draining stdout and stderr on helper threads
    /// so large dumpsys outputs cannot fill the OS pipe buffer and deadlock try_wait.
    pub fn run_output_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<Output> {
        let mut child = Command::new(ADB_BIN)
            .args(self.base_args(args))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| {
                format!(
                    "Failed executing {ADB_BIN} {}",
                    args.first().copied().unwrap_or("")
                )
            })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_reader = thread::spawn(move || read_pipe_to_end(stdout_pipe));
        let stderr_reader = thread::spawn(move || read_pipe_to_end(stderr_pipe));

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(exit_status)) => break exit_status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    bail!(
                        "Timed out after {}s executing {ADB_BIN} {}",
                        timeout.as_secs(),
                        args.first().copied().unwrap_or("")
                    );
                }
                Ok(None) => thread::sleep(WAIT_POLL_INTERVAL),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(err).context("Failed waiting for adb child process");
                }
            }
        };

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    pub fn run_capture_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let out = self.run_output_with_timeout(args, timeout)?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.stderr.is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&String::from_utf8_lossy(&out.stderr));
        }
        Ok(text)
    }

    pub fn shell_out_with_timeout(&self, sh_cmd: &str, timeout: Duration) -> String {
        let out = match self.run_output_with_timeout(&["shell", sh_cmd], timeout) {
            Ok(output) => output,
            Err(err) => return format!("{ADB_ERROR_PREFIX} {err:#}"),
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr_trimmed = stderr.trim();
        // Detect host-side adb transport failures (as opposed to remote shell exit codes such as
        // grep returning 1 on zero matches) so callers never mistake an offline device for empty
        // output.
        if !out.status.success()
            && stdout.trim().is_empty()
            && (stderr_trimmed.starts_with("adb:") || stderr_trimmed.starts_with("error:"))
        {
            return format!("{ADB_ERROR_PREFIX} {stderr_trimmed}");
        }
        let mut text = stdout.into_owned();
        if !stderr_trimmed.is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(stderr_trimmed);
        }
        text.trim().to_owned()
    }

    pub fn shell_out(&self, sh_cmd: &str) -> String {
        self.shell_out_with_timeout(sh_cmd, DEFAULT_SHELL_TIMEOUT)
    }

    fn is_root_shell(&self) -> bool {
        self.shell_out_with_timeout("id", ADB_CONTROL_TIMEOUT)
            .contains("uid=0(root)")
    }

    fn resolve_tcp_serial(&self) -> Option<String> {
        let candidate = match &self.serial {
            Some(serial) => serial.clone(),
            None => self
                .run_capture_with_timeout(&["get-serialno"], ADB_CONTROL_TIMEOUT)
                .unwrap_or_default(),
        };
        extract_remote_tcp_serial(candidate.trim()).map(str::to_owned)
    }

    fn reconnect_tcp(&self, serial: Option<&str>) {
        let Some(target) = serial else {
            return;
        };
        thread::sleep(Duration::from_millis(800));
        let Ok(mut child) = Command::new(ADB_BIN)
            .args(["connect", target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let deadline = Instant::now() + TCP_CONNECT_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                Ok(None) => thread::sleep(WAIT_POLL_INTERVAL),
            }
        }
    }

    pub fn wait_device_with_timeout(&self, timeout: Duration) -> Result<()> {
        let out = self.run_output_with_timeout(&["wait-for-device"], timeout)?;
        if out.status.success() {
            return Ok(());
        }
        bail!("adb wait-for-device failed with status {}", out.status)
    }

    pub fn wait_device(&self) -> Result<()> {
        self.wait_device_with_timeout(WAIT_DEVICE_TIMEOUT)
    }

    pub fn connect_root(&self) -> Result<bool> {
        println!("[*] Waiting for PlayStation Portal over ADB...");
        self.wait_device()?;
        let tcp_serial = self.resolve_tcp_serial();
        if self.is_root_shell() {
            return Ok(false);
        }

        let root_out = self.run_output_with_timeout(&["root"], ADB_CONTROL_TIMEOUT)?;
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&root_out.stdout),
            String::from_utf8_lossy(&root_out.stderr)
        );
        if combined.contains("cannot run as root") {
            bail!("adb root failed: {}", combined.trim());
        }

        let deadline = Instant::now() + ROOT_ESCALATION_TIMEOUT;
        while Instant::now() < deadline {
            self.reconnect_tcp(tcp_serial.as_deref());
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                let _ = self.wait_device_with_timeout(remaining.min(WAIT_ROOT_STEP_TIMEOUT));
            }
            if self.is_root_shell() {
                return Ok(true);
            }
            thread::sleep(Duration::from_millis(500));
        }
        let id_out = self.shell_out_with_timeout("id", ADB_CONTROL_TIMEOUT);
        bail!("ADB shell does not have root privileges (got: {id_out})")
    }

    pub fn unroot(&self) {
        let tcp_serial = self.resolve_tcp_serial();
        let _ = self.run_capture_with_timeout(&["unroot"], ADB_CONTROL_TIMEOUT);
        for _ in 0..10 {
            self.reconnect_tcp(tcp_serial.as_deref());
            let _ = self.wait_device_with_timeout(WAIT_ROOT_STEP_TIMEOUT);
            if self
                .shell_out_with_timeout("id", ADB_CONTROL_TIMEOUT)
                .contains("uid=2000(shell)")
            {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
        eprintln!("[!] Warning: could not confirm adbd returned to uid=2000(shell)");
    }
}

fn read_pipe_to_end(pipe: Option<impl Read>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        let _ = reader.read_to_end(&mut buf);
    }
    buf
}
