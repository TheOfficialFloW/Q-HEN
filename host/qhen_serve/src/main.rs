//! CLI entry point for `qhen_serve`.

use std::collections::HashSet;
use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::ptr;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use qhen_serve::ap::{self, ApSession, DnsmasqPaths};
use qhen_serve::cli::{AP_CON_NAME, AP_GATEWAY_IP, Cli, UPSTREAM_DNS};
use qhen_serve::log::{append_log_line, format_iso_timestamp};
use qhen_serve::mitm::{self, MitmConfig};
use qhen_serve::server::AssetServer;
use tempfile::Builder as TempDirBuilder;

fn default_route_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn iface_ipv4(target: &str) -> Result<Ipv4Addr> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        bail!("failed to enumerate network interfaces");
    }
    let required = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let mut found = None;
    let mut cursor = head;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if (entry.ifa_flags & required) != required
            || entry.ifa_name.is_null()
            || entry.ifa_addr.is_null()
            || i32::from(unsafe { (*entry.ifa_addr).sa_family }) != libc::AF_INET
        {
            continue;
        }
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        if name == target {
            let addr_in =
                unsafe { ptr::read_unaligned(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
            found = Some(Ipv4Addr::from(u32::from_be(addr_in.sin_addr.s_addr)));
            break;
        }
    }
    unsafe { libc::freeifaddrs(head) };
    found.ok_or_else(|| {
        anyhow::anyhow!("interface {target} is not up or has no active IPv4 address")
    })
}

fn resolve_web_dir(raw: &Path) -> Result<PathBuf> {
    if !raw.is_dir() {
        bail!(
            "web directory {} does not exist (pass --web-dir <DIR>)",
            raw.display()
        );
    }
    if !raw.join("index.html").is_file() {
        bail!(
            "web directory {} does not contain index.html (pass --web-dir <DIR>)",
            raw.display()
        );
    }
    fs::canonicalize(raw)
        .with_context(|| format!("failed to canonicalize web directory {}", raw.display()))
}

fn parse_arp_clients(raw: &str, iface: &str) -> HashSet<String> {
    let mut clients = HashSet::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let (ip, flags, dev) = (cols[0], cols[2], cols[5]);
        if ip == AP_GATEWAY_IP || flags == "0x0" || dev != iface {
            continue;
        }
        if let Ok(parsed) = ip.parse::<Ipv4Addr>()
            && !parsed.is_loopback()
            && !parsed.is_unspecified()
        {
            clients.insert(ip.to_owned());
        }
    }
    clients
}

fn parse_station_macs(raw: &str) -> HashSet<String> {
    raw.lines()
        .filter_map(|line| line.strip_prefix("Station "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn spawn_arp_watcher(iface: String, log_file: Option<PathBuf>) {
    thread::spawn(move || {
        let mut seen_ips = HashSet::new();
        let mut seen_macs = HashSet::new();
        while !ap::termination_requested() {
            if let Ok(out) = Command::new("iw")
                .args(["dev", &iface, "station", "dump"])
                .output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let current_macs = parse_station_macs(&text);
                for mac in &current_macs {
                    if !seen_macs.contains(mac) {
                        let msg = format!("[+] Wi-Fi station associated: {mac}");
                        println!("{msg}");
                        if let Some(ref path) = log_file {
                            append_log_line(path, &msg);
                        }
                    }
                }
                seen_macs = current_macs;
            }
            if let Ok(raw) = fs::read_to_string("/proc/net/arp") {
                let current_ips = parse_arp_clients(&raw, &iface);
                for ip in &current_ips {
                    if !seen_ips.contains(ip) {
                        let msg = format!("[+] Portal connected: {ip}");
                        println!("{msg}");
                        if let Some(ref path) = log_file {
                            append_log_line(path, &msg);
                        }
                    }
                }
                seen_ips = current_ips;
            }
            thread::sleep(Duration::from_millis(500));
        }
    });
}

fn print_proxy_banner(port: u16, iface: Option<&str>, bind_ip: Option<Ipv4Addr>) {
    if let Some(ip) = bind_ip {
        let name = iface.unwrap_or("");
        println!("[+] Configure HTTP proxy on Portal: {ip}:{port} (iface: {name})");
        return;
    }
    match default_route_ipv4() {
        Some(ip) => println!("[+] Configure HTTP proxy on Portal: {ip}:{port}"),
        None => println!("[+] HTTP proxy listening on port {port}"),
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if !cli.proxy && unsafe { libc::geteuid() } != 0 {
        bail!("Must run with sudo (needed for dnsmasq DNS config and firewall rules)");
    }

    let web_dir = resolve_web_dir(&cli.web_dir)?;
    let ap_iface = if cli.proxy {
        None
    } else {
        Some(cli.iface.clone().map_or_else(ap::detect_wifi_iface, Ok)?)
    };
    let proxy_bind_ip = match (cli.proxy, cli.iface.as_deref()) {
        (true, Some(name)) => Some(iface_ipv4(name)?),
        _ => None,
    };

    if let Some(ref path) = cli.log_file {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open log file {}", path.display()))?;
        writeln!(file, "\n=== session start {} ===", format_iso_timestamp())?;
    }

    ap::install_signal_handlers()?;
    let asset_server = AssetServer::spawn(Some(web_dir.clone()), cli.log_file.clone(), cli.proxy)?;

    let _session = if let Some(ref ap_iface) = ap_iface {
        let mut session = ApSession::new(AP_CON_NAME.into(), DnsmasqPaths::system());
        session.setup_dnsmasq(UPSTREAM_DNS)?;
        session.start_ap(ap_iface, &cli.ssid, cli.password.as_deref())?;
        session.configure_firewall(ap_iface, cli.port)?;
        spawn_arp_watcher(ap_iface.clone(), cli.log_file.clone());
        Some(session)
    } else {
        None
    };

    if let Some(ref path) = cli.log_file {
        println!("[*] Log file: {}", path.display());
    }
    if cli.proxy {
        println!("[*] Starting mitmdump in proxy mode (Ctrl+C to stop)...");
        print_proxy_banner(cli.port, cli.iface.as_deref(), proxy_bind_ip);
    } else {
        println!("[*] Starting mitmdump (Ctrl+C to stop and tear down AP)...");
        println!("[+] Connect to Wi-Fi AP on Portal: {}", cli.ssid);
    }

    let mitm_conf_dir = TempDirBuilder::new()
        .prefix("qhen-mitm-")
        .tempdir()
        .context("failed creating scratch mitmdump confdir")?;
    let status = mitm::run_mitmdump(&MitmConfig {
        conf_dir: mitm_conf_dir.path().to_path_buf(),
        listen_host: proxy_bind_ip.map(|ip| ip.to_string()),
        port: cli.port,
        asset_server_port: asset_server.addr().port(),
        proxy: cli.proxy,
        signin: cli.signin,
    })?;

    drop(mitm_conf_dir);
    drop(asset_server);
    drop(_session);

    Ok(if status.success() || ap::termination_requested() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("[-] {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arp_clients_ignoring_gateway_and_incomplete() {
        let arp = "\
IP address       HW type     Flags       HW address            Mask     Device
10.42.0.1        0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan0
10.42.0.42       0x1         0x2         aa:bb:cc:dd:ee:02     *        wlan0
10.42.0.43       0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.99     0x1         0x2         aa:bb:cc:dd:ee:03     *        eth0
";
        let clients = parse_arp_clients(arp, "wlan0");
        assert_eq!(clients.len(), 1);
        assert!(clients.contains("10.42.0.42"));
    }
}
