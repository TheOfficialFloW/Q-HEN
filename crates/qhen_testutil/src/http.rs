//! Loopback HTTP/1.1 byte-range server for integration tests.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

// Write full bodies in modest chunks so client disconnects and shutdown stop promptly.
const BODY_CHUNK_BYTES: usize = 16 * 1024;

struct ParsedRequest {
    is_head: bool,
    range: Option<String>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedRequest> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let is_head = request_line.starts_with("HEAD ");
    let mut range = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((key, val)) = trimmed.split_once(':')
            && key.trim().eq_ignore_ascii_case("range")
        {
            range = Some(val.trim().to_owned());
        }
    }
    Some(ParsedRequest { is_head, range })
}

fn resolve_byte_range(range_val: &str, total: usize) -> (usize, usize) {
    let last = total.saturating_sub(1);
    let spec = range_val.strip_prefix("bytes=").unwrap_or("");
    let (start_str, end_str) = spec.split_once('-').unwrap_or(("0", ""));
    let start = start_str.parse::<usize>().unwrap_or(0).min(last);
    let end = if end_str.is_empty() {
        last
    } else {
        end_str.parse::<usize>().unwrap_or(last).min(last)
    };
    (start, end.max(start))
}

fn serve_connection(
    mut stream: TcpStream,
    data: &[u8],
    stop: &AtomicBool,
    ranges_served: &AtomicUsize,
) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };
    let total = data.len();
    let (status, content_range, body) = match req.range {
        Some(range_val) if total > 0 => {
            ranges_served.fetch_add(1, Ordering::Relaxed);
            let (start, end) = resolve_byte_range(&range_val, total);
            (
                "206 Partial Content",
                Some(format!("bytes {start}-{end}/{total}")),
                &data[start..=end],
            )
        }
        _ => ("200 OK", None, data),
    };

    let mut header = format!(
        "HTTP/1.1 {status}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(range_header) = content_range {
        header.push_str(&format!("Content-Range: {range_header}\r\n"));
    }
    header.push_str("\r\n");
    if stream.write_all(header.as_bytes()).is_err() || req.is_head {
        let _ = stream.flush();
        return;
    }
    for chunk in body.chunks(BODY_CHUNK_BYTES) {
        if stop.load(Ordering::Acquire) || stream.write_all(chunk).is_err() {
            break;
        }
    }
    let _ = stream.flush();
}

/// Ephemeral loopback HTTP/1.1 server supporting HEAD, full GET (200), and Range GET (206).
///
/// Dropping the server signals shutdown, wakes the accept loop, and joins its worker thread.
pub struct RangeHttpServer {
    addr: SocketAddr,
    url: String,
    stop: Arc<AtomicBool>,
    ranges_served: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RangeHttpServer {
    /// Spawns a server bound to 127.0.0.1:0 serving data at the given URL path.
    pub fn spawn(data: impl Into<Arc<Vec<u8>>>, path: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let payload = data.into();
        let stop = Arc::new(AtomicBool::new(false));
        let ranges_served = Arc::new(AtomicUsize::new(0));

        let stop_flag = Arc::clone(&stop);
        let range_counter = Arc::clone(&ranges_served);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                serve_connection(stream, &payload, &stop_flag, &range_counter);
            }
        });

        let trimmed_path = path.trim_start_matches('/');
        Self {
            addr,
            url: format!("http://{addr}/{trimmed_path}"),
            stop,
            ranges_served,
            handle: Some(handle),
        }
    }

    /// Returns the full HTTP URL pointing at the served resource.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the number of HTTP 206 byte-range responses served so far.
    pub fn ranges_served(&self) -> usize {
        self.ranges_served.load(Ordering::Relaxed)
    }

    /// Signals shutdown, wakes the listener, and waits for the worker thread to exit.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        let _ = handle.join();
    }
}

impl Drop for RangeHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
