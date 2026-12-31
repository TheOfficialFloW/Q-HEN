//! Android 15 GSI download, configuration, init RC rendering, and offline ext4 patching.

pub mod apk_sign;
pub mod arm64_asm;
pub mod config;
pub mod dex_patches;
pub mod download;
pub mod elf_patches;
pub mod ext4_builder;
pub mod qmaster_patches;
pub mod rc;
pub mod text_patches;
