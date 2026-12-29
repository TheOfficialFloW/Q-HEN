//! Early-boot PID 1 init shim embedded in init_boot.
//!
//! Detects the hardware platform from the root devicetree compatible allowlist and fails open to
//! /init.stock with zero modules loaded if the devicetree is unreadable, unknown, or ambiguous.
//! When Volume Up is held at boot, loads storage modules (strictly from stock modules.load),
//! discovers the active recovery partition, overlays the patched recovery ramdisk into rootfs
//! purely in memory (without writing misc or any block device), and execs recovery /init.
//! Otherwise performs a clean handoff to /init.stock. On handoff failure, reboots
//! cleanly so ABL decrements trial-boot tries and falls back to the untouched slot.

fn main() {
    qhen_init::run_boot();
}
