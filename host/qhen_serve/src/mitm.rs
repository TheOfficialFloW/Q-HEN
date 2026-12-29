//! `mitmdump` allow-hosts/`map-remote` rule generation and subprocess lifecycle.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::ap;
use crate::cli::{BLOCKED_HOSTS, SIGNIN_HOST, SigninMode, TARGET_HOSTS};
use crate::platform::all_pup_guard_hosts;

const TERM_GRACE_PERIOD: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub const PUP_WATCH_ADDON_NAME: &str = "pup_watch.py";

/// Configuration for launching an eMudhra `mitmdump` process.
#[derive(Debug, Clone)]
pub struct MitmConfig {
    pub conf_dir: PathBuf,
    pub listen_host: Option<String>,
    pub port: u16,
    pub asset_server_port: u16,
    pub proxy: bool,
    pub signin: SigninMode,
}

fn suffix_alternation(hosts: &[&str]) -> String {
    hosts
        .iter()
        .map(|host| host.replace('.', r"\."))
        .collect::<Vec<_>>()
        .join("|")
}

fn all_allow_hosts() -> Vec<&'static str> {
    let mut hosts: Vec<&'static str> = TARGET_HOSTS.to_vec();
    if !hosts.contains(&SIGNIN_HOST) {
        hosts.push(SIGNIN_HOST);
    }
    for host in all_pup_guard_hosts() {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

pub fn build_allow_hosts_regex(hosts: &[&str]) -> String {
    format!(
        r"(?i)^(?:(?:.+\.)?(?:{})(?::\d+)?|[^:]+:80)$",
        suffix_alternation(hosts)
    )
}

pub fn build_blocked_hosts_regex(hosts: &[&str]) -> String {
    format!(r"(?i)^(?:.+\.)?(?:{})(?::\d+)?$", suffix_alternation(hosts))
}

pub fn render_pup_watch_addon(local_port: u16, proxy_port: u16) -> String {
    let allow_hosts_re = build_allow_hosts_regex(&all_allow_hosts());
    let blocked_hosts_re = build_blocked_hosts_regex(BLOCKED_HOSTS);
    format!(
        r##"import re
import threading
import urllib.parse
import urllib.request

from mitmproxy import http
from mitmproxy.proxy import commands, layer
from mitmproxy.proxy.layers.tls import parse_client_hello

ALLOW_HOSTS_RE = re.compile(r"{allow_hosts_re}")
BLOCKED_HOSTS_RE = re.compile(r"{blocked_hosts_re}")
INTERNAL_PREFIXES = ("/_report",)
SIGNIN_HOST = "{SIGNIN_HOST}"
SSO_REFUSED_BODY = (
    b'{{"error":"invalid_grant","error_description":"Invalid refresh token",'
    b'"error_code":4159,"error_uri":"https://auth.api.sonyentertainmentnetwork.com/openapi/docs"}}'
)
TLS_HANDSHAKE_RECORD = 0x16
PROXY_PORT = {proxy_port}
SELF_PROXY_BODY = b"Direct request to proxy address rejected.\n"
LOCAL_HOSTS = ("localhost", "0.0.0.0", "::", "::1")
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))


def _is_blocked_host(host: str | None) -> bool:
    return bool(host and BLOCKED_HOSTS_RE.match(host))


def _normalize_host(host: str | None) -> str:
    if not host:
        return ""
    return host.strip().strip("[]").removeprefix("::ffff:").lower()


def _is_self_proxy(flow) -> bool:
    if flow.request.port != PROXY_PORT:
        return False
    host = _normalize_host(flow.request.host)
    if not host:
        return False
    if host in LOCAL_HOSTS or host.startswith("127."):
        return True
    sock = flow.client_conn.sockname
    return bool(sock and host == _normalize_host(sock[0]))


def _reject_self_proxy(flow) -> None:
    flow.response = http.Response.make(
        400, SELF_PROXY_BODY, {{"Content-Length": str(len(SELF_PROXY_BODY))}}
    )


class _DropLayer(layer.Layer):
    def _handle_event(self, event):
        yield commands.CloseConnection(self.context.client)


def _notify(path: str, payload: str) -> None:
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{local_port}{{path}}",
            data=payload.encode("utf-8"),
            method="POST",
        )
        NO_PROXY_OPENER.open(req, timeout=1.0).close()
    except Exception:
        pass


def _notify_async(path: str, payload: str) -> None:
    threading.Thread(target=_notify, args=(path, payload), daemon=True).start()


def _check_pup_allowed(pup_url: str) -> bool:
    query = urllib.parse.urlencode({{"url": pup_url}})
    try:
        NO_PROXY_OPENER.open(f"http://127.0.0.1:{local_port}/__pup?{{query}}", timeout=1.0).close()
        return True
    except Exception:
        return False


def _format_tls_target(address, sni: str | None) -> str | None:
    if not address:
        return sni
    host, port = address[0], address[1]
    host_port = f"{{host}}:{{port}}"
    if not sni or sni.lower() == host.lower():
        return host_port
    return f"{{sni}} ({{host_port}})"


class PupWatch:
    def __init__(self) -> None:
        self.seen_clients: set[str] = set()
        self.seen_passthrough: set[str] = set()

    def _record_client(self, flow) -> None:
        peer = flow.client_conn.peername
        if not peer:
            return
        ip = peer[0].removeprefix("::ffff:")
        if ip.startswith("127.") or ip == "::1":
            return
        if ip not in self.seen_clients:
            self.seen_clients.add(ip)
            _notify_async("/__client", ip)
        flow.request.headers["X-QHen-Client"] = ip

    def http_connect(self, flow) -> None:
        if _is_self_proxy(flow):
            _reject_self_proxy(flow)
            return
        host = flow.request.host
        if _is_blocked_host(host):
            _notify_async("/__req", f"Blocked host (CONNECT): {{host}}:{{flow.request.port}}")
            flow.kill()

    def next_layer(self, data) -> None:
        server = data.context.server
        if not server or not server.address:
            return
        host, port = server.address[0], server.address[1]
        if host == "127.0.0.1" and port == {local_port}:
            return
        if _is_blocked_host(host):
            data.layer = _DropLayer(data.context)
            if server.id not in self.seen_passthrough:
                self.seen_passthrough.add(server.id)
                _notify_async("/__req", f"Blocked host: {{host}}:{{port}}")
            return
        raw = data.data_client()
        if not raw or raw[0] != TLS_HANDSHAKE_RECORD:
            return
        try:
            client_hello = parse_client_hello(raw)
        except Exception:
            return
        if client_hello is None:
            return
        sni = client_hello.sni
        if _is_blocked_host(sni):
            data.layer = _DropLayer(data.context)
            if server.id not in self.seen_passthrough:
                self.seen_passthrough.add(server.id)
                target = _format_tls_target(server.address, sni)
                _notify_async("/__req", f"Blocked TLS: {{target}}")
            return
        if server.id in self.seen_passthrough:
            return
        host_port = f"{{host}}:{{port}}"
        if ALLOW_HOSTS_RE.match(host_port) or (sni and ALLOW_HOSTS_RE.match(sni)):
            return
        self.seen_passthrough.add(server.id)
        target = _format_tls_target(server.address, sni)
        if target:
            _notify_async("/__req", f"TLS passthrough: {{target}}")

    def server_disconnected(self, data) -> None:
        self.seen_passthrough.discard(data.server.id)

    def tls_failed_client(self, data) -> None:
        target = _format_tls_target(data.context.server.address, data.context.client.sni)
        if not target:
            return
        err = data.context.client.error
        detail = f"TLS failed: {{target}} ({{err}})" if err else f"TLS failed: {{target}}"
        _notify_async("/__req", detail)

    def request(self, flow) -> None:
        if flow.request.host == "127.0.0.1" and flow.request.port == {local_port}:
            self._record_client(flow)
            return
        if _is_self_proxy(flow):
            _reject_self_proxy(flow)
            return
        self._record_client(flow)
        pretty_host = _normalize_host(flow.request.pretty_host)
        raw_host = _normalize_host(flow.request.host)
        if _is_blocked_host(pretty_host) or _is_blocked_host(raw_host):
            flow.response = http.Response.make(204, b"", {{"Content-Length": "0"}})
            _notify_async("/__req", f"Blocked: {{flow.request.method}} {{flow.request.pretty_url}}")
            return
        if pretty_host == SIGNIN_HOST or raw_host == SIGNIN_HOST:
            flow.response = http.Response.make(
                400,
                SSO_REFUSED_BODY,
                {{
                    "Content-Type": "application/json",
                    "Content-Length": str(len(SSO_REFUSED_BODY)),
                }},
            )
            _notify_async(
                "/__req",
                f"Refused sign-in: {{flow.request.method}} {{flow.request.pretty_url}}",
            )
            return
        path = flow.request.path.split("?", 1)[0].split("#", 1)[0]
        lower_path = path.lower()
        if lower_path.endswith("/info.json"):
            _notify_async("/__req", f"Fetching info.json: {{flow.request.pretty_url}}")
            return
        if lower_path.endswith(".pup"):
            if not _check_pup_allowed(flow.request.pretty_url):
                flow.response = http.Response.make(404, b"", {{"Content-Length": "0"}})
            return
        if lower_path.startswith(INTERNAL_PREFIXES):
            return
        _notify_async("/__req", f"{{flow.request.method}} {{flow.request.pretty_url}}")


addons = [PupWatch()]
"##
    )
}

pub fn build_map_remote_rules(hosts: &[&str], local_port: u16, signin: SigninMode) -> Vec<String> {
    let mut routed_hosts: Vec<&str> = hosts.to_vec();
    if signin == SigninMode::Page && !routed_hosts.contains(&SIGNIN_HOST) {
        routed_hosts.push(SIGNIN_HOST);
    }
    let routed_re = format!(
        r"(?:[a-zA-Z0-9-]+\.)*(?:{})(?::\d+)?",
        suffix_alternation(&routed_hosts)
    );
    let page_re = format!(
        r"(?:[a-zA-Z0-9-]+\.)*(?:{})(?::\d+)?",
        suffix_alternation(hosts)
    );
    let pup_hosts = all_pup_guard_hosts();
    let exclude_pup_re = if pup_hosts.is_empty() {
        String::new()
    } else {
        format!(
            r"(?!(?:[a-zA-Z0-9-]+\.)*(?:{})(?::\d+)?/)",
            suffix_alternation(&pup_hosts)
        )
    };
    let base = format!("http://127.0.0.1:{local_port}");
    let mut rules = vec![
        format!(r"#(?i)^https?://({routed_re})(/_report(?:\?.*)?)$#{base}\2"),
        format!(
            r"@(?i)^https?://{exclude_pup_re}({routed_re})(/[^?#]+\.(?:js|mjs|wasm|json|css|bin|so|png|webp|svg|ico|txt)(?:\?.*)?)$@{base}\2"
        ),
        format!(r"#~hq ^accept:.*text/html#(?i)^https?://({page_re})(/.*)$#{base}/__page/\1\2"),
        format!(r"#~m ^GET$#(?i)^https?://({page_re})/?((?:\?.*)?)$#{base}/__page/\1/\2"),
    ];
    if signin == SigninMode::Page {
        let signin_re = SIGNIN_HOST.replace('.', r"\.");
        for method in ["GET", "HEAD"] {
            rules.push(format!(
                r"#~m ^{method}$#(?i)^https?://({signin_re}(?::\d+)?)(/api/authz/v3/oauth/authorize(?:/.*)?(?:\?.*)?|/?(?:\?.*)?)$#{base}/__page/\1\2"
            ));
        }
    }
    rules
}

pub fn build_mitmdump_args(config: &MitmConfig) -> Vec<String> {
    let port = config.port.to_string();
    let mode = if config.proxy {
        "regular"
    } else {
        "transparent"
    };
    let confdir = format!("confdir={}", config.conf_dir.display());
    let addon_path = config.conf_dir.join(PUP_WATCH_ADDON_NAME);
    let mut args: Vec<String> = [
        "-p",
        &port,
        "--mode",
        mode,
        "--showhost",
        "--emudhra",
        "-s",
        &addon_path.to_string_lossy(),
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if let Some(ref host) = config.listen_host {
        args.extend(["--listen-host".into(), host.clone()]);
    }

    for opt in [
        confdir.as_str(),
        "connection_strategy=lazy",
        "upstream_cert=false",
        "flow_detail=0",
        "termlog_verbosity=warn",
    ] {
        args.extend(["--set".into(), opt.into()]);
    }
    args.extend([
        "--allow-hosts".into(),
        build_allow_hosts_regex(&all_allow_hosts()),
    ]);
    for rule in build_map_remote_rules(TARGET_HOSTS, config.asset_server_port, config.signin) {
        args.extend(["--map-remote".into(), rule]);
    }
    args
}

pub fn run_mitmdump(config: &MitmConfig) -> Result<ExitStatus> {
    let addon_path = config.conf_dir.join(PUP_WATCH_ADDON_NAME);
    fs::write(
        &addon_path,
        render_pup_watch_addon(config.asset_server_port, config.port),
    )
    .with_context(|| format!("failed writing mitmdump addon {}", addon_path.display()))?;
    let mut child = Command::new("mitmdump")
        .args(build_mitmdump_args(config))
        .spawn()
        .context("failed to spawn mitmdump (install mitmproxy 12.3+ in PATH)")?;
    let mut term_deadline: Option<Instant> = None;
    loop {
        if let Some(status) = child.try_wait().context("failed waiting for mitmdump")? {
            return Ok(status);
        }
        if term_deadline.is_none() && ap::termination_requested() {
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            term_deadline = Some(Instant::now() + TERM_GRACE_PERIOD);
        } else if let Some(deadline) = term_deadline
            && Instant::now() >= deadline
        {
            let _ = child.kill();
            return child.wait().context("failed reaping killed mitmdump");
        }
        thread::sleep(POLL_INTERVAL);
    }
}
