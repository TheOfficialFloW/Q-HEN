//! Binary byte-size formatting with rounding-safe unit promotion.

const KIB_BYTES: u64 = 1024;
const MIB_BYTES: u64 = 1024 * KIB_BYTES;
const GIB_BYTES: u64 = 1024 * MIB_BYTES;
const UNIT_THRESHOLD_TENTHS: u128 = 1024 * 10;

fn rounded_tenths(bytes: u64, unit_bytes: u64) -> u128 {
    (u128::from(bytes) * 10 + u128::from(unit_bytes / 2)) / u128::from(unit_bytes)
}

/// Format a byte count using B, KB, MB, or GB (1024-based), promoting
/// before rounded values reach 1024.0 in any intermediate unit.
pub fn format_size(bytes: u64) -> String {
    if bytes < KIB_BYTES {
        return format!("{bytes} B");
    }

    for (unit_bytes, label) in [(KIB_BYTES, "KB"), (MIB_BYTES, "MB")] {
        let tenths = rounded_tenths(bytes, unit_bytes);
        if tenths < UNIT_THRESHOLD_TENTHS {
            return format!("{}.{} {label}", tenths / 10, tenths % 10);
        }
    }

    let tenths = rounded_tenths(bytes, GIB_BYTES);
    format!("{}.{} GB", tenths / 10, tenths % 10)
}
