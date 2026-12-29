//! Sliding-window HTTP/HTTPS .pup downloader with backpressure and Range fallback.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ureq::Agent;

use crate::pup::{MAX_PREFIX_BYTES, PUP_HEADER_SIZE, PupHeader};

const HTTP_CONNECT_TIMEOUT_SECS: u64 = 30;
const HTTP_READ_TIMEOUT_SECS: u64 = 60;
const MAX_REDIRECTS: u32 = 8;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const MAX_WINDOW_BYTES: usize = 16 * 1024 * 1024;
const RETAIN_BEHIND_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RESUME_ATTEMPTS: u32 = 5;
const CONDVAR_POLL_MS: u64 = 100;
const USER_AGENT: &str = "qhen_pup_decrypt/1.0";

struct StreamInner {
    prefix: Vec<u8>,
    window: VecDeque<u8>,
    window_start: u64,
    downloaded_end: u64,
    max_read_end: u64,
    total_size: u64,
    done: bool,
    cancelled: bool,
    error: Option<String>,
}

#[derive(Clone)]
pub struct PupHttpBuffer {
    url: String,
    agent: Agent,
    inner: Arc<(Mutex<StreamInner>, Condvar)>,
    max_window_bytes: usize,
    retain_behind_bytes: u64,
}

pub struct PupHttpSession {
    buffer: PupHttpBuffer,
    header: PupHeader,
    reader: Box<dyn Read + Send>,
}

fn build_agent() -> Agent {
    Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS)))
        .timeout_per_read(Some(Duration::from_secs(HTTP_READ_TIMEOUT_SECS)))
        .max_redirects(MAX_REDIRECTS)
        .http_status_as_error(false)
        .build()
        .into()
}

fn parse_content_range_start(header_val: &str) -> Option<u64> {
    let spec = header_val.trim().strip_prefix("bytes ")?;
    let (start_str, _) = spec.split_once('-')?;
    start_str.trim().parse::<u64>().ok()
}

fn open_checked_range_reader(
    agent: &Agent,
    url: &str,
    range_hdr: &str,
    expected_start: u64,
    context: &str,
) -> Result<Box<dyn Read + Send>, String> {
    let resp = agent
        .get(url)
        .header("Accept-Encoding", "identity")
        .header("User-Agent", USER_AGENT)
        .header("Range", range_hdr)
        .call()
        .map_err(|err| format!("HTTP Range {context} failed: {err}"))?;

    let status = resp.status().as_u16();
    if status != 206 {
        return Err(format!(
            "Expected HTTP 206 Partial Content for {range_hdr} ({context}), got {status}"
        ));
    }

    let actual = resp
        .headers()
        .get("Content-Range")
        .and_then(|val| val.to_str().ok())
        .and_then(parse_content_range_start)
        .ok_or_else(|| {
            format!("Missing or malformed Content-Range header for HTTP 206 ({context})")
        })?;
    if actual != expected_start {
        return Err(format!(
            "Content-Range start mismatch ({context}): expected {expected_start}, got {actual}"
        ));
    }

    Ok(Box::new(resp.into_body().into_reader()))
}

impl PupHttpSession {
    pub fn connect(url: &str) -> Result<Self, String> {
        Self::connect_with_limits(url, MAX_WINDOW_BYTES, RETAIN_BEHIND_BYTES)
    }

    #[doc(hidden)]
    pub fn connect_with_limits(
        url: &str,
        max_window_bytes: usize,
        retain_behind_bytes: u64,
    ) -> Result<Self, String> {
        let agent = build_agent();
        let resp = agent
            .get(url)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(|err| format!("HTTP request failed for {url}: {err}"))?;

        let status = resp.status().as_u16();
        if status != 200 {
            return Err(format!("HTTP {status} fetching {url}"));
        }

        let content_length = resp
            .headers()
            .get("Content-Length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());

        let mut reader: Box<dyn Read + Send> = Box::new(resp.into_body().into_reader());
        let mut raw_hdr = [0_u8; PUP_HEADER_SIZE];
        reader
            .read_exact(&mut raw_hdr)
            .map_err(|err| format!("Failed reading PUP header from {url}: {err}"))?;

        let header = PupHeader::from_bytes(&raw_hdr)
            .map_err(|err| format!("Invalid remote PUP header at {url}: {err}"))?;

        if let Some(remote_len) = content_length
            && remote_len != header.pup_size
        {
            return Err(format!(
                "Remote Content-Length ({remote_len} bytes) does not match PUP size ({} bytes)",
                header.pup_size
            ));
        }

        let body_offset = header.body_offset() as usize;
        if !(PUP_HEADER_SIZE..=MAX_PREFIX_BYTES).contains(&body_offset) {
            return Err(format!(
                "Implausible PUP metadata prefix size: {body_offset}"
            ));
        }

        let mut prefix = vec![0_u8; body_offset];
        prefix[..PUP_HEADER_SIZE].copy_from_slice(&raw_hdr);
        reader
            .read_exact(&mut prefix[PUP_HEADER_SIZE..])
            .map_err(|err| format!("Failed reading PUP page table from {url}: {err}"))?;

        let start_offset = body_offset as u64;
        let inner = StreamInner {
            prefix,
            window: VecDeque::new(),
            window_start: start_offset,
            downloaded_end: start_offset,
            max_read_end: start_offset,
            total_size: header.pup_size,
            done: start_offset >= header.pup_size,
            cancelled: false,
            error: None,
        };

        let buffer = PupHttpBuffer {
            url: url.to_owned(),
            agent,
            inner: Arc::new((Mutex::new(inner), Condvar::new())),
            max_window_bytes: max_window_bytes.max(1),
            retain_behind_bytes,
        };
        Ok(Self {
            buffer,
            header,
            reader,
        })
    }

    pub fn header(&self) -> PupHeader {
        self.header
    }

    pub fn buffer(&self) -> PupHttpBuffer {
        self.buffer.clone()
    }

    pub fn spawn_downloader(self) -> JoinHandle<()> {
        thread::spawn(move || run_download_loop(self.buffer, self.reader))
    }
}

fn fetch_evicted_range(
    agent: &Agent,
    url: &str,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, String> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let end = offset + (length as u64) - 1;
    let range_hdr = format!("bytes={offset}-{end}");
    let mut last_err = String::new();

    for attempt in 0..3_u32 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(200 * u64::from(attempt)));
        }
        let mut reader =
            match open_checked_range_reader(agent, url, &range_hdr, offset, "evicted read") {
                Ok(r) => r,
                Err(err) => {
                    // Non-206 status or mismatched Content-Range is deterministic; fail fast.
                    if err.starts_with("Expected HTTP 206") || err.starts_with("Content-Range") {
                        return Err(err);
                    }
                    last_err = err;
                    continue;
                }
            };
        let mut buf = vec![0_u8; length];
        match reader.read_exact(&mut buf) {
            Ok(()) => return Ok(buf),
            Err(err) => last_err = format!("HTTP read error: {err}"),
        }
    }
    Err(last_err)
}

fn try_reopen_after_drop(
    buffer: &PupHttpBuffer,
    cur_end: u64,
    resume_attempts: &mut u32,
    err_detail: &str,
) -> Option<Box<dyn Read + Send>> {
    if *resume_attempts >= MAX_RESUME_ATTEMPTS {
        buffer.fail(format!("{err_detail} at offset {cur_end}"));
        return None;
    }
    *resume_attempts += 1;
    thread::sleep(Duration::from_millis(200 * u64::from(*resume_attempts)));
    let range_hdr = format!("bytes={cur_end}-");
    match open_checked_range_reader(&buffer.agent, &buffer.url, &range_hdr, cur_end, "resume") {
        Ok(next) => Some(next),
        Err(err) => {
            buffer.fail(err);
            None
        }
    }
}

fn run_download_loop(buffer: PupHttpBuffer, mut reader: Box<dyn Read + Send>) {
    let (lock, cvar) = &*buffer.inner;
    // Cap each read to max_window_bytes so smaller windows still enforce backpressure.
    let mut chunk = vec![0_u8; STREAM_CHUNK_BYTES.min(buffer.max_window_bytes)];
    let mut resume_attempts = 0_u32;

    loop {
        let remaining = {
            let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !guard.cancelled && !guard.done && guard.window.len() >= buffer.max_window_bytes {
                let (next, _) = cvar
                    .wait_timeout(guard, Duration::from_millis(CONDVAR_POLL_MS))
                    .unwrap_or_else(|p| p.into_inner());
                guard = next;
            }
            if guard.cancelled || guard.done {
                return;
            }
            guard.total_size.saturating_sub(guard.downloaded_end)
        };

        if remaining == 0 {
            let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            guard.done = true;
            cvar.notify_all();
            return;
        }

        let cap = (chunk.len() as u64).min(remaining) as usize;
        match reader.read(&mut chunk[..cap]) {
            Ok(0) => {
                let cur_end = {
                    let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.cancelled {
                        return;
                    }
                    if guard.downloaded_end >= guard.total_size {
                        guard.done = true;
                        cvar.notify_all();
                        return;
                    }
                    guard.downloaded_end
                };
                let Some(next) = try_reopen_after_drop(
                    &buffer,
                    cur_end,
                    &mut resume_attempts,
                    "HTTP stream ended prematurely",
                ) else {
                    return;
                };
                reader = next;
            }
            Ok(n) => {
                resume_attempts = 0;
                let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                if guard.cancelled {
                    return;
                }
                guard.window.extend(&chunk[..n]);
                guard.downloaded_end = guard.downloaded_end.saturating_add(n as u64);
                if guard.downloaded_end >= guard.total_size {
                    guard.done = true;
                }
                cvar.notify_all();
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let cur_end = {
                    let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.cancelled {
                        return;
                    }
                    guard.downloaded_end
                };
                let msg = format!("HTTP download failed after retries ({err})");
                let Some(next) =
                    try_reopen_after_drop(&buffer, cur_end, &mut resume_attempts, &msg)
                else {
                    return;
                };
                reader = next;
            }
        }
    }
}

fn trim_window_before(guard: &mut StreamInner, target_start: u64, cvar: &Condvar) {
    let clamped = target_start
        .max(guard.window_start)
        .min(guard.downloaded_end);
    let drop_len = ((clamped - guard.window_start) as usize).min(guard.window.len());
    if drop_len > 0 {
        guard.window.drain(..drop_len);
        guard.window_start += drop_len as u64;
        cvar.notify_all();
    }
}

impl PupHttpBuffer {
    pub fn cancel(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.cancelled = true;
        cvar.notify_all();
    }

    pub fn error_message(&self) -> Option<String> {
        let (lock, _) = &*self.inner;
        lock.lock().unwrap_or_else(|p| p.into_inner()).error.clone()
    }

    pub fn total_size(&self) -> u64 {
        let (lock, _) = &*self.inner;
        lock.lock().unwrap_or_else(|p| p.into_inner()).total_size
    }

    fn fail(&self, message: String) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        if guard.error.is_none() {
            guard.error = Some(message);
        }
        guard.done = true;
        cvar.notify_all();
    }

    fn fetch_evicted_combined(
        &self,
        prefix_part: Option<Vec<u8>>,
        body_start: u64,
        body_len: usize,
    ) -> Result<Vec<u8>, i32> {
        match fetch_evicted_range(&self.agent, &self.url, body_start, body_len) {
            Ok(body_bytes) => {
                let mut out = prefix_part.unwrap_or_default();
                out.extend_from_slice(&body_bytes);
                Ok(out)
            }
            Err(err) => {
                self.fail(err);
                Err(libc::EIO)
            }
        }
    }

    pub fn read_at(&self, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());

        if offset >= guard.total_size {
            return Ok(Vec::new());
        }
        let req_len = (guard.total_size - offset).min(size as u64) as usize;
        let end = offset + (req_len as u64);
        let prefix_len = guard.prefix.len() as u64;

        if end <= prefix_len {
            return Ok(guard.prefix[offset as usize..end as usize].to_vec());
        }
        if guard.cancelled {
            return Err(libc::EINTR);
        }

        let prefix_part = (offset < prefix_len).then(|| guard.prefix[offset as usize..].to_vec());
        let body_start = offset.max(prefix_len);
        let body_len = (end - body_start) as usize;

        loop {
            if body_start < guard.window_start {
                drop(guard);
                return self.fetch_evicted_combined(prefix_part, body_start, body_len);
            }
            if guard.cancelled {
                return Err(libc::EINTR);
            }
            if guard.error.is_some() {
                return Err(libc::EIO);
            }
            if guard.downloaded_end >= end {
                break;
            }
            if guard.done {
                return Err(libc::EIO);
            }

            let ahead_keep = offset
                .saturating_sub(self.retain_behind_bytes)
                .max(prefix_len);
            trim_window_before(&mut guard, ahead_keep, cvar);

            let (next, _) = cvar
                .wait_timeout(guard, Duration::from_millis(CONDVAR_POLL_MS))
                .unwrap_or_else(|p| p.into_inner());
            guard = next;
        }

        let mut out = Vec::with_capacity(req_len);
        if let Some(p) = prefix_part {
            out.extend_from_slice(&p);
        }
        let rel_start = (body_start - guard.window_start) as usize;
        let rel_end = rel_start + body_len;
        let (first, second) = guard.window.as_slices();
        if rel_end <= first.len() {
            out.extend_from_slice(&first[rel_start..rel_end]);
        } else if rel_start >= first.len() {
            let s = rel_start - first.len();
            out.extend_from_slice(&second[s..s + body_len]);
        } else {
            out.extend_from_slice(&first[rel_start..]);
            let rem = body_len - (first.len() - rel_start);
            out.extend_from_slice(&second[..rem]);
        }

        guard.max_read_end = guard.max_read_end.max(end);
        let retain_from = guard
            .max_read_end
            .saturating_sub(self.retain_behind_bytes)
            .max(prefix_len);
        trim_window_before(&mut guard, retain_from, cvar);
        Ok(out)
    }
}
