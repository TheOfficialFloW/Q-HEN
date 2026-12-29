//! Firmware `.pup` target version parsing and platform ceiling enforcement.

use crate::platform::profile_for_pup_host;

/// Decision for a `.pup` download URL based on compiled-in platform policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PupDecision {
    Allow {
        target_version: String,
        max_version: String,
    },
    Block {
        target_version: Option<String>,
        max_version: Option<String>,
    },
}

impl PupDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    pub fn log_message(&self, pup_url: &str) -> String {
        match self {
            Self::Allow {
                target_version,
                max_version,
            } => format!(
                "[+] Allowing PUP targeting firmware {target_version} (max {max_version}): {pup_url}"
            ),
            Self::Block {
                target_version: Some(target),
                max_version: Some(max),
            } => format!("[!] Blocked PUP targeting firmware {target} (max {max}): {pup_url}"),
            Self::Block {
                target_version: Some(target),
                max_version: None,
            } => format!("[!] Blocked PUP targeting firmware {target}: {pup_url}"),
            Self::Block {
                target_version: None,
                ..
            } => format!("[!] Blocked PUP: {pup_url}"),
        }
    }
}

fn parse_u32_no_leading_zero(seg: &str) -> Option<u32> {
    if seg.is_empty()
        || !seg.bytes().all(|b| b.is_ascii_digit())
        || (seg.len() > 1 && seg.starts_with('0'))
    {
        return None;
    }
    seg.parse().ok()
}

pub fn parse_pup_version_tuple(raw: &str) -> Option<(u32, u32, u32, &str)> {
    let (num_part, suffix) = match raw.split_once('-') {
        Some((ver, rest))
            if !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) =>
        {
            (ver, rest)
        }
        Some(_) => return None,
        None => (raw, ""),
    };
    let mut parts = num_part.split('.');
    let major = parse_u32_no_leading_zero(parts.next()?)?;
    let minor = parse_u32_no_leading_zero(parts.next()?)?;
    let patch = match parts.next() {
        Some(seg) => parse_u32_no_leading_zero(seg)?,
        None => 0,
    };
    parts
        .next()
        .is_none()
        .then_some((major, minor, patch, suffix))
}

fn split_delta_marker(stem: &str) -> Option<(&str, &str)> {
    match (stem.rsplit_once("_to_"), stem.rsplit_once("-to-")) {
        (Some((lp, lt)), Some((rp, _))) if lp.len() >= rp.len() => Some((lp, lt)),
        (Some(_), Some(pair)) | (Some(pair), None) | (None, Some(pair)) => Some(pair),
        (None, None) => None,
    }
}

/// Extracts optional source and destination firmware versions from a full or delta `.pup` URL.
pub fn infer_update_versions_from_pup(pup_url: &str) -> Option<(Option<String>, String)> {
    let url_path = pup_url.split(['?', '#']).next()?;
    let file_name = url_path.rsplit('/').next()?;
    let (stem, ext) = file_name.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("pup") {
        return None;
    }
    match split_delta_marker(stem) {
        Some((prefix, target)) => {
            parse_pup_version_tuple(target)?;
            let src = prefix
                .rsplit_once(['_', '-'])
                .map(|(_pfx, ver)| ver)
                .filter(|ver| parse_pup_version_tuple(ver).is_some())
                .map(str::to_owned);
            Some((src, target.to_owned()))
        }
        None => {
            let target = stem
                .rmatch_indices(['_', '-'])
                .map(|(idx, _sep)| &stem[idx + 1..])
                .find(|candidate| parse_pup_version_tuple(candidate).is_some())?;
            Some((None, target.to_owned()))
        }
    }
}

/// Extracts the destination firmware version from a full or delta `.pup` URL.
pub fn infer_target_version_from_pup(pup_url: &str) -> Option<String> {
    infer_update_versions_from_pup(pup_url).map(|(_src, target)| target)
}

fn extract_url_host(pup_url: &str) -> Option<&str> {
    let rest = pup_url
        .split_once("://")
        .map_or(pup_url, |(_scheme, after)| after);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!host.is_empty()).then_some(host)
}

/// Evaluates whether a `.pup` URL is permitted under the compiled-in platform policies.
pub fn evaluate_pup_url(pup_url: &str) -> PupDecision {
    let target_str = infer_target_version_from_pup(pup_url);
    let parsed_ver = target_str
        .as_deref()
        .and_then(parse_pup_version_tuple)
        .map(|(maj, min, pat, _suffix)| (maj, min, pat));
    let profile = extract_url_host(pup_url).and_then(profile_for_pup_host);
    let max_str = profile.map(|p| {
        format!(
            "{}.{}.{}",
            p.max_pup_version.0, p.max_pup_version.1, p.max_pup_version.2
        )
    });

    if let (Some(prof), Some(ver_str), Some(ver_tuple)) = (profile, &target_str, parsed_ver)
        && ver_tuple <= prof.max_pup_version
    {
        return PupDecision::Allow {
            target_version: ver_str.clone(),
            max_version: max_str.unwrap_or_default(),
        };
    }

    PupDecision::Block {
        target_version: target_str,
        max_version: max_str,
    }
}
