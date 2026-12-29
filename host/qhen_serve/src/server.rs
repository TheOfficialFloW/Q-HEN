//! Loopback HTTP/1.1 static asset, beacon, and `.pup` policy server.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::log::append_log_line;
use crate::pup::evaluate_pup_url;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub fn content_type_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|val| val.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

pub fn decode_chunked<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            bail!("Unexpected EOF reading chunk size");
        }
        let token = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(token, 16)
            .with_context(|| format!("invalid chunk size: {token}"))?;
        if chunk_len == 0 {
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0
                    || line.trim_end_matches(['\r', '\n']).is_empty()
                {
                    return Ok(output);
                }
            }
        }
        if output.len().saturating_add(chunk_len) > max_bytes {
            bail!("Chunked body exceeds limit of {max_bytes} bytes");
        }
        let start = output.len();
        output.resize(start + chunk_len, 0);
        reader.read_exact(&mut output[start..])?;
        reader.read_exact(&mut [0u8; 2])?;
    }
}

struct ServerState {
    web_dir: Option<PathBuf>,
    log_file: Option<PathBuf>,
    log_lock: Mutex<()>,
    announce_client: bool,
    last_client_ip: Mutex<Option<String>>,
}

impl ServerState {
    fn log(&self, message: &str) {
        let _guard = self.log_lock.lock().unwrap_or_else(|err| err.into_inner());
        println!("{message}");
        if let Some(ref path) = self.log_file {
            append_log_line(path, message);
        }
    }

    fn record_client_ip(&self, ip: Option<&str>) {
        let Some(ip) = ip else {
            return;
        };
        let mut guard = self
            .last_client_ip
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if guard.as_deref() != Some(ip) {
            *guard = Some(ip.to_owned());
            drop(guard);
            if self.announce_client {
                self.log(&format!("[+] Portal connected: {ip}"));
            }
        }
    }

    fn client_ip_for_request(&self, req: &HttpRequest) -> String {
        if let Some(ref ip) = req.client_ip {
            return ip.clone();
        }
        self.last_client_ip
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_owned())
    }
}

pub struct AssetServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl AssetServer {
    pub fn spawn(
        web_dir: Option<PathBuf>,
        log_file: Option<PathBuf>,
        announce_client: bool,
    ) -> Result<Self> {
        let state = Arc::new(ServerState {
            web_dir: web_dir.and_then(|dir| fs::canonicalize(dir).ok()),
            log_file,
            log_lock: Mutex::new(()),
            announce_client,
            last_client_ip: Mutex::new(None),
        });
        let listener = TcpListener::bind("127.0.0.1:0")
            .context("failed to bind loopback HTTP asset server")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let accept_thread = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let conn_state = Arc::clone(&state);
                thread::spawn(move || {
                    let _ = handle_connection(stream, &conn_state);
                });
            }
        });
        Ok(Self {
            addr,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for AssetServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    body: Vec<u8>,
    keep_alive: bool,
    client_ip: Option<String>,
}

fn parse_client_ipv4(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let candidate = trimmed.strip_prefix("::ffff:").unwrap_or(trimmed);
    match candidate.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip.to_string()),
        _ => None,
    }
}

fn has_header_token(value: &str, wanted: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(wanted))
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Result<Option<HttpRequest>> {
    let mut line = String::new();
    let mut header_bytes = reader.read_line(&mut line)?;
    if header_bytes == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let target = parts.next().context("missing HTTP target")?.to_owned();
    let is_http_10 = parts
        .next()
        .is_some_and(|version| version.eq_ignore_ascii_case("HTTP/1.0"));

    let mut content_length = 0usize;
    let mut chunked = false;
    let mut keep_alive = !is_http_10;
    let mut client_ip = None;
    loop {
        line.clear();
        let read_len = reader.read_line(&mut line)?;
        header_bytes += read_len;
        if header_bytes > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if read_len == 0 || trimmed.is_empty() {
            break;
        }
        let Some((name, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let value = raw_val.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => content_length = value.parse().context("invalid Content-Length")?,
            "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                chunked = true;
            }
            "connection" if has_header_token(value, "close") => keep_alive = false,
            "connection" if is_http_10 && has_header_token(value, "keep-alive") => {
                keep_alive = true;
            }
            "x-qhen-client" => client_ip = parse_client_ipv4(value),
            _ => {}
        }
    }

    let body = if chunked {
        decode_chunked(reader, MAX_BODY_BYTES)?
    } else if content_length > MAX_BODY_BYTES {
        bail!("Request body exceeds {MAX_BODY_BYTES} bytes");
    } else {
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf)?;
        buf
    };
    Ok(Some(HttpRequest {
        method,
        target,
        body,
        keep_alive,
        client_ip,
    }))
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: Option<&str>,
    body: &[u8],
    send_body: bool,
    keep_alive: bool,
) -> Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut header_buf = String::with_capacity(256);
    let _ = write!(
        header_buf,
        "HTTP/1.1 {status}\r\nCache-Control: no-store\r\nConnection: {conn}\r\n"
    );
    if !status.starts_with("204") {
        let _ = write!(header_buf, "Content-Length: {}\r\n", body.len());
    }
    if let Some(mime) = content_type {
        let _ = write!(header_buf, "Content-Type: {mime}\r\n");
    }
    header_buf.push_str("\r\n");

    stream.write_all(header_buf.as_bytes())?;
    if send_body && !body.is_empty() {
        stream.write_all(body)?;
    }
    Ok(stream.flush()?)
}

fn read_live_asset(root: &Path, name: &str) -> Option<Vec<u8>> {
    let rel = Path::new(name);
    if rel.as_os_str().is_empty()
        || !rel
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    let resolved = fs::canonicalize(root.join(rel)).ok()?;
    resolved
        .starts_with(root)
        .then(|| fs::read(resolved).ok())?
}

fn serve_asset(
    stream: &mut TcpStream,
    name: &str,
    bytes: Option<&[u8]>,
    head_only: bool,
    keep_alive: bool,
) -> Result<bool> {
    let (found, status, mime, body) = match bytes {
        Some(data) => (true, "200 OK", content_type_for(Path::new(name)), data),
        None => (
            false,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found\n".as_slice(),
        ),
    };
    write_response(stream, status, Some(mime), body, !head_only, keep_alive)?;
    Ok(found)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[idx + 1..idx + 3]).unwrap_or(""),
                16,
            )
        {
            out.push(val);
            idx += 3;
            continue;
        }
        out.push(if bytes[idx] == b'+' { b' ' } else { bytes[idx] });
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_param(target: &str, key: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| percent_decode(value))
    })
}

fn handle_report(stream: &mut TcpStream, req: &HttpRequest, state: &ServerState) -> Result<()> {
    let tag = parse_query_param(&req.target, "t").unwrap_or_default();
    let msg = parse_query_param(&req.target, "m").unwrap_or_default();
    let body_text = String::from_utf8_lossy(&req.body).trim().to_owned();
    let detail = match (msg.is_empty(), body_text.is_empty()) {
        (false, false) => format!("{msg} ({body_text})"),
        (false, true) => msg,
        (true, _) => body_text,
    };
    match (tag.is_empty(), detail.is_empty()) {
        (false, false) => state.log(&format!("[REPORT] {tag}: {detail}")),
        (false, true) => state.log(&format!("[REPORT] {tag}")),
        (true, false) => state.log(&format!("[REPORT] {detail}")),
        (true, true) => {}
    }
    write_response(stream, "204 No Content", None, b"", false, req.keep_alive)
}

fn handle_pup_check(
    stream: &mut TcpStream,
    req: &HttpRequest,
    head_only: bool,
    state: &ServerState,
) -> Result<()> {
    let pup_url = parse_query_param(&req.target, "url").unwrap_or_default();
    let decision = evaluate_pup_url(&pup_url);
    state.log(&decision.log_message(&pup_url));
    let status = if decision.is_allowed() {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    write_response(
        stream,
        status,
        Some("text/plain; charset=utf-8"),
        b"",
        !head_only,
        req.keep_alive,
    )
}

fn handle_connection(stream: TcpStream, state: &Arc<ServerState>) -> Result<()> {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);

    loop {
        let Some(req) = read_request(&mut reader)? else {
            return Ok(());
        };
        state.record_client_ip(req.client_ip.as_deref());
        let req_path = req.target.split('?').next().unwrap_or("");
        let head_only = req.method.eq_ignore_ascii_case("HEAD");
        let stream = reader.get_mut();

        match req_path {
            "/_report" => handle_report(stream, &req, state)?,
            "/_beacon" | "/_hb" => {
                write_response(stream, "204 No Content", None, b"", false, req.keep_alive)?;
            }
            "/__client" => {
                let text = String::from_utf8_lossy(&req.body);
                state.record_client_ip(parse_client_ipv4(&text).as_deref());
                write_response(stream, "204 No Content", None, b"", false, req.keep_alive)?;
            }
            "/__req" => {
                let req_line = String::from_utf8_lossy(&req.body).trim().to_owned();
                if !req_line.is_empty() {
                    state.log(&format!("[*] {req_line}"));
                }
                write_response(stream, "204 No Content", None, b"", false, req.keep_alive)?;
            }
            "/__pup" => handle_pup_check(stream, &req, head_only, state)?,
            _ if req.target.starts_with("/__page/") || req_path == "/" => {
                let label = req.target.strip_prefix("/__page/").unwrap_or(&req.target);
                let client_ip = state.client_ip_for_request(&req);
                let bytes = state
                    .web_dir
                    .as_deref()
                    .and_then(|root| read_live_asset(root, "index.html"))
                    .and_then(|raw| String::from_utf8(raw).ok())
                    .map(|html| html.replace("{{CLIENT}}", &client_ip).into_bytes());
                let found = serve_asset(
                    stream,
                    "index.html",
                    bytes.as_deref(),
                    head_only,
                    req.keep_alive,
                )?;
                let prefix = if found { "[+] Serving" } else { "[-] Missing" };
                state.log(&format!("{prefix} index.html for: {label}"));
            }
            _ => {
                let rel = req_path.trim_start_matches('/');
                let bytes = state
                    .web_dir
                    .as_deref()
                    .and_then(|root| read_live_asset(root, rel));
                if bytes.is_none() && rel == "favicon.ico" {
                    write_response(stream, "204 No Content", None, b"", false, req.keep_alive)?;
                } else if !serve_asset(stream, rel, bytes.as_deref(), head_only, req.keep_alive)? {
                    state.log(&format!("[-] Asset not found: {rel}"));
                }
            }
        }

        if !req.keep_alive {
            return Ok(());
        }
    }
}
