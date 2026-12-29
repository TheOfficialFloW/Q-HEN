//! Integration tests for the loopback HTTP/1.1 `AssetServer`.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::Path;

use qhen_serve::server::{AssetServer, content_type_for, decode_chunked};
use tempfile::tempdir;

fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn maps_expected_content_types() {
    assert_eq!(
        content_type_for(Path::new("index.html")),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        content_type_for(Path::new("main.js")),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(
        content_type_for(Path::new("mod.mjs")),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(content_type_for(Path::new("code.wasm")), "application/wasm");
    assert_eq!(
        content_type_for(Path::new("data.json")),
        "application/json; charset=utf-8"
    );
    assert_eq!(
        content_type_for(Path::new("style.css")),
        "text/css; charset=utf-8"
    );
    assert_eq!(content_type_for(Path::new("icon.png")), "image/png");
    assert_eq!(content_type_for(Path::new("logo.svg")), "image/svg+xml");
    assert_eq!(
        content_type_for(Path::new("notes.txt")),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        content_type_for(Path::new("blob.bin")),
        "application/octet-stream"
    );
}

#[test]
fn decodes_chunked_transfer_encoding() {
    let raw = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\nNEXT";
    let mut cursor = Cursor::new(&raw[..]);
    let decoded = decode_chunked(&mut cursor, 1024).unwrap();
    assert_eq!(decoded, b"hello world");
    assert_eq!(&raw[cursor.position() as usize..], b"NEXT");

    let mut too_big = Cursor::new(&raw[..]);
    assert!(decode_chunked(&mut too_big, 8).is_err());
}

#[test]
fn serves_live_web_assets_substitutes_client_and_logs_beacons() {
    let dir = tempdir().unwrap();
    let web_dir = dir.path().join("site");
    fs::create_dir_all(&web_dir).unwrap();
    fs::write(web_dir.join("index.html"), "<h1>portal {{CLIENT}}</h1>").unwrap();
    fs::write(web_dir.join("main.js"), "var ok = 1;").unwrap();
    fs::write(web_dir.join("payload.bin"), b"BIN-payload").unwrap();
    fs::write(dir.path().join("outside.txt"), "secret").unwrap();
    let log_file = dir.path().join("visited.log");

    let server = AssetServer::spawn(Some(web_dir), Some(log_file.clone()), true).unwrap();
    let addr = server.addr();

    let bin_resp = send_raw_http(addr, "GET /payload.bin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(bin_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(bin_resp.contains("Content-Type: application/octet-stream\r\n"));
    assert!(bin_resp.ends_with("\r\n\r\nBIN-payload"));

    let asset_resp = send_raw_http(
        addr,
        "GET /main.js?v=20261224 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(asset_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(asset_resp.contains("Content-Type: application/javascript; charset=utf-8\r\n"));
    assert!(asset_resp.contains("Cache-Control: no-store\r\n"));
    assert!(asset_resp.ends_with("\r\n\r\nvar ok = 1;"));

    let traversal = send_raw_http(
        addr,
        "GET /../outside.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(traversal.starts_with("HTTP/1.1 404 Not Found\r\n"));

    let page_resp = send_raw_http(
        addr,
        "GET /__page/www.playstation.com/update/notes HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QHen-Client: 10.42.0.55\r\n\r\n",
    );
    assert!(page_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(page_resp.contains("Content-Type: text/html; charset=utf-8\r\n"));
    assert!(page_resp.ends_with("\r\n\r\n<h1>portal 10.42.0.55</h1>"));

    let head_resp = send_raw_http(
        addr,
        "HEAD /__page/www.playstation.com/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(head_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(head_resp.ends_with("\r\n\r\n"));

    let report_resp = send_raw_http(
        addr,
        "POST /_report?t=stage1&m=hello%20world HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(report_resp.starts_with("HTTP/1.1 204 No Content\r\n"));
    assert!(!report_resp.contains("Content-Length:"));

    let favicon_resp = send_raw_http(addr, "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(favicon_resp.starts_with("HTTP/1.1 204 No Content\r\n"));

    let chunked_resp = send_raw_http(
        addr,
        "POST /_report?t=chunk HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nchunked\r\n0\r\n\r\n",
    );
    assert!(chunked_resp.starts_with("HTTP/1.1 204 No Content\r\n"));

    let blocked_unknown = send_raw_http(
        addr,
        "GET /__pup?url=https%3A%2F%2Funknown.example.com%2Ffirmware_unknown.pup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(blocked_unknown.starts_with("HTTP/1.1 403 Forbidden\r\n"));

    drop(server);

    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(log_text.contains("[+] Portal connected: 10.42.0.55\n"));
    assert!(log_text.contains("[REPORT] stage1: hello world\n"));
    assert!(log_text.contains("[REPORT] chunk: chunked\n"));
    assert!(log_text.contains("[-] Asset not found: ../outside.txt\n"));
    assert!(!log_text.contains("favicon.ico"));
    assert!(log_text.contains("[+] Serving index.html for: www.playstation.com/update/notes\n"));
    assert!(
        log_text.contains("[!] Blocked PUP: https://unknown.example.com/firmware_unknown.pup\n")
    );
}

#[test]
fn reuses_single_connection_with_keep_alive() {
    let dir = tempdir().unwrap();
    let web_dir = dir.path().join("site");
    fs::create_dir_all(&web_dir).unwrap();
    fs::write(web_dir.join("a.js"), "a").unwrap();
    let log_file = dir.path().join("session.log");

    let server = AssetServer::spawn(Some(web_dir), Some(log_file.clone()), false).unwrap();
    let mut stream = TcpStream::connect(server.addr()).unwrap();
    let combined = concat!(
        "GET /a.js HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "POST /_report?t=one HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "5\r\nfirst\r\n0\r\n\r\n",
        "POST /_report?t=two HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 6\r\n",
        "Connection: close\r\n\r\nsecond",
    );
    stream.write_all(combined.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert_eq!(resp.matches("HTTP/1.1 200 OK\r\n").count(), 1);
    assert_eq!(resp.matches("HTTP/1.1 204 No Content\r\n").count(), 2);
    assert_eq!(resp.matches("Connection: keep-alive\r\n").count(), 2);
    assert_eq!(resp.matches("Connection: close\r\n").count(), 1);
    assert!(resp.contains("\r\n\r\naHTTP/1.1 204 No Content\r\n"));

    drop(server);
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(log_text.contains("[REPORT] one: first\n"));
    assert!(log_text.contains("[REPORT] two: second\n"));
}

#[test]
fn logs_proxied_requests_and_client_announces_once() {
    let dir = tempdir().unwrap();
    let log_file = dir.path().join("requests.log");
    let server = AssetServer::spawn(None, Some(log_file.clone()), true).unwrap();
    let addr = server.addr();

    for ip in ["192.168.1.88", "192.168.1.88"] {
        let resp = send_raw_http(
            addr,
            &format!(
                "POST /__client HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{ip}",
                ip.len()
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 204 No Content\r\n"));
    }

    for payload in [
        "GET http://example.com/check",
        "TLS passthrough: other.sony.net (1.2.3.4:443)",
        "   \n",
    ] {
        let resp = send_raw_http(
            addr,
            &format!(
                "POST /__req HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 204 No Content\r\n"));
    }

    drop(server);
    let host_log = fs::read_to_string(&log_file).unwrap();
    assert_eq!(
        host_log
            .matches("[+] Portal connected: 192.168.1.88\n")
            .count(),
        1
    );
    assert!(host_log.contains("[*] GET http://example.com/check\n"));
    assert!(host_log.contains("[*] TLS passthrough: other.sony.net (1.2.3.4:443)\n"));
    assert_eq!(host_log.lines().count(), 3);
}
