//! Two-phase early-boot kernel module loader (minimal VolUp trigger + storage).
//!
//! Resolves transitive dependencies from vendor_boot modules.dep and modules.softdep, skips
//! entries listed in modules.blocklist, and orders every load batch to match the stock
//! modules.load topological sequence with no inversions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};

use qhen_sys::sleep_ms;

use crate::early_sys::finit_module_file;
use crate::keys::has_volume_up_device;
use crate::platform::InitProfile;
use crate::recovery_boot::{RecoveryDiskTarget, find_live_recovery_disk};

// Generous recursion cap for deep vendor_boot dependency chains (cycles are already broken by
// the visiting set).
const MAX_MODULE_DEP_DEPTH: usize = 64;

const MODULES_DEP_PATH: &str = "/lib/modules/modules.dep";
const MODULES_SOFTDEP_PATH: &str = "/lib/modules/modules.softdep";
const MODULES_BLOCKLIST_PATH: &str = "/lib/modules/modules.blocklist";
const MODULES_LOAD_PATH: &str = "/lib/modules/modules.load";

pub struct ModuleState {
    deps_map: BTreeMap<String, Vec<String>>,
    blocklist: BTreeSet<String>,
    modules_load_text: String,
    loaded: BTreeSet<String>,
}

impl ModuleState {
    /// Reads vendor_boot module metadata tables from /lib/modules in the current rootfs.
    pub fn from_rootfs() -> Self {
        let dep_text = fs::read_to_string(MODULES_DEP_PATH).unwrap_or_default();
        let softdep_text = fs::read_to_string(MODULES_SOFTDEP_PATH).unwrap_or_default();
        let blocklist_text = fs::read_to_string(MODULES_BLOCKLIST_PATH).unwrap_or_default();
        let modules_load_text = fs::read_to_string(MODULES_LOAD_PATH).unwrap_or_default();
        Self {
            deps_map: parse_modules_dep_and_softdep_from_strs(&dep_text, &softdep_text),
            blocklist: parse_modules_blocklist_from_str(&blocklist_text),
            modules_load_text,
            loaded: BTreeSet::new(),
        }
    }

    fn load_ordered(&mut self, roots: &[String], extra_skip: &[&str]) {
        let plan = if extra_skip.is_empty() {
            plan_ordered_module_loads(
                roots,
                &self.deps_map,
                &self.blocklist,
                &self.modules_load_text,
            )
        } else {
            let mut effective_blocklist = self.blocklist.clone();
            for name in extra_skip {
                effective_blocklist.insert(canonical_mod_name(name));
            }
            plan_ordered_module_loads(
                roots,
                &self.deps_map,
                &effective_blocklist,
                &self.modules_load_text,
            )
        };
        for path in plan {
            if self.loaded.contains(&path) {
                continue;
            }
            let Ok(file) = File::open(&path) else {
                continue;
            };
            match finit_module_file(&file) {
                Ok(()) => {
                    self.loaded.insert(path);
                }
                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                    self.loaded.insert(path);
                }
                Err(_) => {}
            }
        }
    }
}

fn normalize_module_path(entry: &str) -> String {
    if entry.starts_with('/') {
        entry.to_owned()
    } else {
        format!("/lib/modules/{entry}")
    }
}

fn canonical_mod_name(entry: &str) -> String {
    let base = entry.rsplit('/').next().unwrap_or(entry);
    base.strip_suffix(".ko").unwrap_or(base).replace('-', "_")
}

fn to_owned_roots(roots: &[&str]) -> Vec<String> {
    roots.iter().map(|entry| (*entry).to_owned()).collect()
}

/// Parses a newline-delimited module list (such as modules.load) into normalized paths.
pub fn parse_module_list_from_str(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(normalize_module_path)
        .collect()
}

/// Parses modules.blocklist lines into canonical underscore-separated module names.
pub fn parse_modules_blocklist_from_str(text: &str) -> BTreeSet<String> {
    let mut blocked = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };
        if keyword != "blocklist" {
            continue;
        }
        if let Some(mod_name) = tokens.next() {
            blocked.insert(canonical_mod_name(mod_name));
        }
    }
    blocked
}

fn parse_softdep_pre_deps(
    line: &str,
    name_to_path: &BTreeMap<String, String>,
) -> Option<(String, Vec<String>)> {
    let mut tokens = line.split_whitespace();
    if tokens.next() != Some("softdep") {
        return None;
    }
    let mod_token = tokens.next()?;
    let target = name_to_path.get(&canonical_mod_name(mod_token))?.clone();
    let mut in_pre = false;
    let mut pre_deps = Vec::new();
    for token in tokens {
        match token {
            "pre:" => in_pre = true,
            "post:" => in_pre = false,
            _ if in_pre => {
                if let Some(dep_path) = name_to_path.get(&canonical_mod_name(token)) {
                    pre_deps.push(dep_path.clone());
                }
            }
            _ => {}
        }
    }
    if pre_deps.is_empty() {
        None
    } else {
        Some((target, pre_deps))
    }
}

/// Builds a map from normalized module path to ordered dependency paths (softdep pre: first).
pub fn parse_modules_dep_and_softdep_from_strs(
    dep_text: &str,
    softdep_text: &str,
) -> BTreeMap<String, Vec<String>> {
    let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut name_to_path: BTreeMap<String, String> = BTreeMap::new();

    for line in dep_text.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let target = normalize_module_path(lhs.trim());
        name_to_path.insert(canonical_mod_name(&target), target.clone());
        let deps = rhs
            .split_whitespace()
            .map(|dep| {
                let dep_path = normalize_module_path(dep);
                name_to_path
                    .entry(canonical_mod_name(&dep_path))
                    .or_insert_with(|| dep_path.clone());
                dep_path
            })
            .collect();
        deps_map.insert(target, deps);
    }

    for raw in softdep_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((target, pre_deps)) = parse_softdep_pre_deps(line, &name_to_path) else {
            continue;
        };
        let entry = deps_map.entry(target).or_default();
        for dep in pre_deps.into_iter().rev() {
            if !entry.contains(&dep) {
                entry.insert(0, dep);
            }
        }
    }
    deps_map
}

fn collect_module_rec(
    path: &str,
    depth: usize,
    deps_map: &BTreeMap<String, Vec<String>>,
    blocklist: &BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    emitted: &mut BTreeSet<String>,
    mut out: Option<&mut Vec<String>>,
) {
    if depth > MAX_MODULE_DEP_DEPTH
        || emitted.contains(path)
        || blocklist.contains(&canonical_mod_name(path))
        || !visiting.insert(path.to_owned())
    {
        return;
    }
    if let Some(deps) = deps_map.get(path) {
        for dep in deps {
            collect_module_rec(
                dep,
                depth + 1,
                deps_map,
                blocklist,
                visiting,
                emitted,
                out.as_deref_mut(),
            );
        }
    }
    visiting.remove(path);
    emitted.insert(path.to_owned());
    if let Some(list) = out {
        list.push(path.to_owned());
    }
}

/// Computes a blocklist-filtered, dependency-ordered load sequence for roots that preserves the
/// exact topological DFS ordering of modules_load_text for every module covered by it, appending
/// recovery-only roots (such as pinctrl-spmi-gpio.ko) afterward in declaration order.
pub fn plan_ordered_module_loads(
    roots: &[String],
    deps_map: &BTreeMap<String, Vec<String>>,
    blocklist: &BTreeSet<String>,
    modules_load_text: &str,
) -> Vec<String> {
    let normalized_roots: Vec<String> = roots
        .iter()
        .map(|root| normalize_module_path(root))
        .collect();

    let mut needed = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    for root in &normalized_roots {
        collect_module_rec(
            root,
            0,
            deps_map,
            blocklist,
            &mut visiting,
            &mut needed,
            None,
        );
    }

    let mut stock_seen = BTreeSet::new();
    let mut stock_order = Vec::new();
    for entry in parse_module_list_from_str(modules_load_text) {
        collect_module_rec(
            &entry,
            0,
            deps_map,
            blocklist,
            &mut visiting,
            &mut stock_seen,
            Some(&mut stock_order),
        );
    }

    let mut planned = BTreeSet::new();
    let mut plan = Vec::new();
    for path in stock_order {
        if !needed.contains(&path) {
            continue;
        }
        collect_module_rec(
            &path,
            0,
            deps_map,
            blocklist,
            &mut visiting,
            &mut planned,
            Some(&mut plan),
        );
    }
    // Emit any requested modules absent from modules.load (and fall back cleanly when empty).
    for root in &normalized_roots {
        collect_module_rec(
            root,
            0,
            deps_map,
            blocklist,
            &mut visiting,
            &mut planned,
            Some(&mut plan),
        );
    }
    plan
}

/// Loads the minimal Volume Up DT driver closure for profile into an existing ModuleState and
/// waits briefly for a KEY_VOLUMEUP evdev node.
pub fn load_trigger_modules_into(state: &mut ModuleState, profile: &InitProfile) {
    state.load_ordered(&to_owned_roots(profile.trigger_modules), &[]);
    // Wait specifically for KEY_VOLUMEUP so deferred probing can complete, capped at 500 ms.
    for _ in 0..20 {
        if has_volume_up_device() {
            break;
        }
        sleep_ms(25);
    }
}

/// Loads only the minimal restart-handler drivers for fallback reboot recovery.
pub fn load_restart_modules(state: &mut ModuleState, restart_modules: &[&str]) {
    state.load_ordered(&to_owned_roots(restart_modules), &[]);
}

fn wait_until_ready(polls: usize, mut ready: impl FnMut() -> bool) -> bool {
    for _ in 0..polls {
        if ready() {
            return true;
        }
        sleep_ms(100);
    }
    false
}

/// Loads roots in stock modules.load order and polls ready (100 ms per poll). If ready stays
/// false after initial_polls, falls back strictly to stock modules.load (never
/// modules.load.recovery) while skipping fallback_skip entries. Returns true if the full
/// modules.load fallback ran.
pub fn load_extra_modules_with_fallback(
    state: &mut ModuleState,
    roots: &[&str],
    fallback_skip: &[&str],
    initial_polls: usize,
    fallback_polls: usize,
    mut ready: impl FnMut() -> bool,
) -> bool {
    state.load_ordered(&to_owned_roots(roots), fallback_skip);
    if wait_until_ready(initial_polls, &mut ready) {
        return false;
    }
    let fallback_roots = parse_module_list_from_str(&state.modules_load_text);
    state.load_ordered(&fallback_roots, fallback_skip);
    let _ = wait_until_ready(fallback_polls, &mut ready);
    true
}

/// Loads storage drivers for profile in stock modules.load order and waits until the active
/// recovery disk appears, falling back strictly to stock modules.load (never
/// modules.load.recovery) while skipping profile.storage_fallback_skip. Returns whether the full
/// modules.load fallback ran along with the resolved recovery target (if found) so callers do not
/// reload GPTs afterward.
pub fn load_storage_modules(
    state: &mut ModuleState,
    profile: &InitProfile,
) -> (bool, Option<RecoveryDiskTarget>) {
    let platform = profile.platform;
    let mut found = None;
    let used_fallback = load_extra_modules_with_fallback(
        state,
        profile.storage_modules,
        profile.storage_fallback_skip,
        30,
        30,
        || {
            found = find_live_recovery_disk(platform);
            found.is_some()
        },
    );
    (used_fallback, found)
}
