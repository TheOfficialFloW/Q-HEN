//! Hardware identity metadata for bengal (bengal_515, Khaje).

use super::PlatformSpec;

pub const SPEC: PlatformSpec = PlatformSpec {
    name: "bengal",
    vendor_device: "bengal_515",
    board_platform: "bengal",
    dt_compatibles: &[
        b"qcom,khaje",
        b"qcom,khajeg",
        b"qcom,khajep",
        b"qcom,khajeq",
    ],
};
