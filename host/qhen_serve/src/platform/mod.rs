//! Declarative per-platform PUP CDN host and firmware ceiling policies.

/// Per-platform firmware update ceiling enforced on `.pup` downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformProfile {
    pub name: &'static str,
    pub pup_guard_hosts: &'static [&'static str],
    pub max_pup_version: (u32, u32, u32),
}

include!(concat!(env!("OUT_DIR"), "/platforms.rs"));

fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let bare = host.split(':').next().unwrap_or(host);
    bare.eq_ignore_ascii_case(suffix)
        || (bare.len() > suffix.len()
            && bare.as_bytes()[bare.len() - suffix.len() - 1] == b'.'
            && bare[bare.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
}

/// Finds the compiled-in platform profile matching a request host.
pub fn profile_for_pup_host(host: &str) -> Option<&'static PlatformProfile> {
    ALL_PROFILES.iter().copied().find(|profile| {
        profile
            .pup_guard_hosts
            .iter()
            .any(|suffix| host_matches_suffix(host, suffix))
    })
}

/// Collects all compiled-in PUP CDN guard host suffixes across active platforms.
pub fn all_pup_guard_hosts() -> Vec<&'static str> {
    let mut hosts = Vec::new();
    for profile in ALL_PROFILES {
        for &host in profile.pup_guard_hosts {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    hosts
}
