//! Native AVB 1.x signing, Merkle hashtree + FEC footer generation, and verification.

mod keys;
mod merkle;
mod vbmeta;

pub use keys::{
    AvbSigningKey, avb_algorithm_for_pubkey, avb_is_top_vbmeta_testkey_signed,
    encode_avb_pubkey_from_rsa, normalize_x509_cert_pem_strict, verify_vbmeta_blob_with_avbpubkey,
};
pub use merkle::{
    avb_calc_max_hash_image_size, avb_calc_max_hashtree_image_size, avb_erase_footer_file,
    avb_predict_hashtree_image_size_for, avb_verify_hashtree_footer_desc, avb_verify_image_file,
    avb_write_hash_footer_file, avb_write_hashtree_footer_file, avb_write_hashtree_footer_io,
    build_merkle_tree_from_reader,
};
pub use vbmeta::{
    AvbFooterSignSpec, avb_build_patched_top_vbmeta_flexible,
    avb_build_patched_top_vbmeta_preserving_chains, avb_build_patched_top_vbmeta_with_options,
    avb_build_patched_vbmeta_system_flexible, avb_build_patched_vbmeta_system_with_drops,
    avb_build_vbmeta_blob, avb_estimate_footer_reserve_bytes, avb_make_vbmeta_image,
    avb_resign_avbf_footer_with_key_in_buf, avb_update_hash_footer_preserving_in_buf,
    build_signed_vbmeta_blob,
};
