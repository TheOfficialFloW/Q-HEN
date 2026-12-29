use std::fs::{self, File};
use std::path::{Path, PathBuf};

use qhen_ext4::extent::{ExtentRun, build_extent_tree, normalize_extent_runs};
use qhen_ext4::xattr::{
    Ext4Xattr, parse_xattr_name, read_block_xattrs, read_inline_xattrs, sort_xattrs,
    try_encode_block_xattrs, try_encode_inline_xattrs,
};
use qhen_ext4::{Ext4Error, Ext4Fs, read_volume_label, update_superblock_checksum};
use qhen_testutil::ext4::{assert_e2fsck_clean, create_ext4_image};
use tempfile::TempDir;

fn make_ext4_image(
    dir: &Path,
    name: &str,
    size_mib: u64,
    populate_dir: Option<&Path>,
    extra: &[&str],
) -> PathBuf {
    let img = dir.join(name);
    create_ext4_image(&img, size_mib * 1024 * 1024, populate_dir, extra);
    img
}

#[test]
fn extent_normalize_and_tree_roundtrip() {
    let runs = vec![
        ExtentRun {
            logical: 5,
            physical: 105,
            len: 2,
            unwritten: false,
        },
        ExtentRun {
            logical: 0,
            physical: 100,
            len: 3,
            unwritten: false,
        },
        ExtentRun {
            logical: 3,
            physical: 103,
            len: 2,
            unwritten: false,
        },
    ];
    let merged = normalize_extent_runs(runs);
    assert_eq!(
        merged,
        vec![ExtentRun {
            logical: 0,
            physical: 100,
            len: 7,
            unwritten: false,
        }]
    );

    let fragmented: Vec<ExtentRun> = (0..10)
        .map(|i| ExtentRun {
            logical: i,
            physical: 200 + u64::from(i) * 3,
            len: 1,
            unwritten: false,
        })
        .collect();
    let sb = [0_u8; 1024];
    let mut next_blk = 500_u64;
    let (inline_root, allocated_blocks) = build_extent_tree(
        &sb,
        12,
        0,
        fragmented,
        &mut || {
            let blk = next_blk;
            next_blk += 1;
            Ok(blk)
        },
        &mut |_blk, _buf| Ok(()),
    )
    .unwrap();
    assert!(!allocated_blocks.is_empty());
    assert!(u16::from_le_bytes([inline_root[6], inline_root[7]]) >= 1);
}

#[test]
fn xattr_inline_and_block_roundtrip() {
    let (idx, short) = parse_xattr_name("security.selinux").unwrap();
    let mut entries = vec![Ext4Xattr {
        name_index: idx,
        name: short,
        value: b"u:object_r:system_file:s0\0".to_vec(),
    }];
    sort_xattrs(&mut entries);

    let mut inode = vec![0_u8; 256];
    inode[0x80..0x82].copy_from_slice(&32_u16.to_le_bytes());
    assert!(try_encode_inline_xattrs(&mut inode, &entries));
    let parsed_inline = read_inline_xattrs(&inode).unwrap();
    assert_eq!(parsed_inline, entries);

    let mut blk = vec![0_u8; 4096];
    let sb = [0_u8; 1024];
    assert!(try_encode_block_xattrs(&sb, 10, 1, &mut blk, &entries));
    let parsed_blk = read_block_xattrs(&blk).unwrap();
    assert_eq!(parsed_blk, entries);
}

#[test]
fn ext4_patch_session_cow_and_fsck_oracle() {
    let tmp = TempDir::new().unwrap();
    let seed_dir = tmp.path().join("seed");
    fs::create_dir_all(seed_dir.join("etc/security")).unwrap();
    fs::write(
        seed_dir.join("etc/security/otacerts.zip"),
        b"orig-cert-bytes-0123456789",
    )
    .unwrap();
    fs::create_dir_all(seed_dir.join("old_junk/nested")).unwrap();
    fs::write(
        seed_dir.join("old_junk/nested/file.bin"),
        vec![0xaa; 10_000],
    )
    .unwrap();

    let img = make_ext4_image(tmp.path(), "sys.img", 2, Some(&seed_dir), &[]);

    let mut fs = Ext4Fs::open(&img).unwrap();
    assert_eq!(
        fs.read_file("/etc/security/otacerts.zip").unwrap(),
        b"orig-cert-bytes-0123456789"
    );
    fs.patch_regular_file("/etc/security/otacerts.zip", |old| {
        assert_eq!(old, b"orig-cert-bytes-0123456789");
        Ok(vec![0x5a; 9000])
    })
    .unwrap();

    fs.mkdir_all(
        "/qhen/bin/sub",
        0o755,
        0,
        2000,
        Some(b"u:object_r:system_file:s0\0"),
    )
    .unwrap();
    let big_payload: Vec<u8> = (0..120_000_usize).map(|i| (i % 251) as u8).collect();
    fs.write_file(
        "/qhen/bin/sub/payload.bin",
        &big_payload,
        0o755,
        0,
        0,
        Some(b"u:object_r:system_file:s0\0"),
    )
    .unwrap();
    // Force external xattr block overflow with multiple attributes.
    for idx in 0..8 {
        let key = format!("user.attr_{idx}");
        let val = format!("value_{idx}_{}", "x".repeat(24));
        fs.set_xattr("/qhen/bin/sub/payload.bin", &key, val.as_bytes())
            .unwrap();
    }
    fs.set_inode_attrs(
        "/qhen/bin/sub/payload.bin",
        Some(0o4755),
        Some(1000),
        Some(1000),
    )
    .unwrap();

    fs.create_symlink("/qhen/fast_link", "/system/bin/sh", 0, 0, None)
        .unwrap();
    let long_target = format!("/{}", "segment/".repeat(12));
    fs.create_symlink("/qhen/slow_link", &long_target, 0, 0, None)
        .unwrap();

    fs.remove_recursive("/old_junk", false).unwrap();
    fs.set_volume_label("qhen_sys").unwrap();
    fs.flush().unwrap();
    drop(fs);

    assert_e2fsck_clean(&img);

    let mut ro = Ext4Fs::open_read_only(&img).unwrap();
    assert_eq!(
        ro.read_file("/etc/security/otacerts.zip").unwrap(),
        vec![0x5a; 9000]
    );
    let big_expected: Vec<u8> = (0..120_000_usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        ro.read_file("/qhen/bin/sub/payload.bin").unwrap(),
        big_expected
    );
    assert_eq!(
        ro.read_symlink("/qhen/fast_link").unwrap(),
        "/system/bin/sh"
    );
    assert_eq!(
        ro.read_symlink("/qhen/slow_link").unwrap(),
        format!("/{}", "segment/".repeat(12))
    );
    assert!(!ro.exists("/old_junk"));

    let st = ro.stat("/qhen/bin/sub/payload.bin").unwrap();
    assert_eq!(st.mode & 0o7777, 0o4755);
    assert_eq!(ro.read_inode_uid_gid(st.ino).unwrap(), (1000, 1000));
    let xattrs = ro.read_inode_xattrs(st.ino).unwrap();
    assert!(xattrs.len() >= 9);

    let label = read_volume_label(&File::open(&img).unwrap()).unwrap();
    assert_eq!(label, "qhen_sys");

    let err = ro.write_file("/x", b"1", 0o644, 0, 0, None).unwrap_err();
    assert_eq!(err, Ext4Error::ReadOnly);
    assert_eq!(err.errno(), libc::EROFS);
    assert_eq!(
        ro.resolve_path("no_leading_slash").unwrap_err(),
        Ext4Error::InvalidArg
    );
}

#[test]
fn ext4_shrink_sparse_and_many_dir_entries() {
    let tmp = TempDir::new().unwrap();
    let img = make_ext4_image(tmp.path(), "plain.img", 4, None, &["-N", "512"]);
    {
        let mut fs = Ext4Fs::open(&img).unwrap();
        let big = vec![0x77_u8; 32 * 4096];
        fs.write_file("/blob.bin", &big, 0o644, 0, 0, None).unwrap();
        fs.patch_regular_file("/blob.bin", |_| Ok(b"tiny".to_vec()))
            .unwrap();

        fs.mkdir_all("/many", 0o755, 0, 0, None).unwrap();
        for idx in 0..160 {
            let p = format!("/many/entry_{idx:03}_long_filename_test");
            fs.write_file(&p, b"v", 0o644, 0, 0, None).unwrap();
        }
        for idx in 0..80 {
            let p = format!("/many/entry_{idx:03}_long_filename_test");
            fs.remove_file_or_symlink(&p).unwrap();
        }
        fs.flush().unwrap();
    }
    assert_e2fsck_clean(&img);

    let ro = Ext4Fs::open_read_only(&img).unwrap();
    assert_eq!(ro.read_file("/blob.bin").unwrap(), b"tiny");
    assert_eq!(ro.read_dir("/many").unwrap().len(), 80 + 2);
}

#[test]
fn ext4_shared_blocks_image_dedup_cow() {
    let tmp = TempDir::new().unwrap();
    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let dup = vec![0x3c_u8; 8192];
    fs::write(seed.join("a.bin"), &dup).unwrap();
    fs::write(seed.join("b.bin"), &dup).unwrap();

    let img = make_ext4_image(tmp.path(), "shared.img", 2, Some(&seed), &[]);
    // Share a.bin's inline extents into b.bin and enable RO_COMPAT_SHARED_BLOCKS.
    {
        let mut fs = Ext4Fs::open(&img).unwrap();
        let a_ino = fs.resolve_path("/a.bin").unwrap();
        let b_ino = fs.resolve_path("/b.bin").unwrap();
        let a_inode = fs.read_inode(a_ino).unwrap();
        let mut b_inode = fs.read_inode(b_ino).unwrap();
        b_inode[0x28..0x64].copy_from_slice(&a_inode[0x28..0x64]);
        let ro_compat = u32::from_le_bytes(fs.sb[0x64..0x68].try_into().unwrap())
            | qhen_ext4::EXT4_RO_COMPAT_SHARED_BLOCKS;
        fs.sb[0x64..0x68].copy_from_slice(&ro_compat.to_le_bytes());
        update_superblock_checksum(&mut fs.sb);
        fs.write_inode(b_ino, &mut b_inode).unwrap();
        fs.flush().unwrap();
    }

    {
        let mut fs = Ext4Fs::open(&img).unwrap();
        assert!(fs.has_shared_blocks());
        // Patching a.bin must CoW into fresh blocks instead of overwriting b.bin's shared blocks.
        fs.patch_regular_file("/a.bin", |_| Ok(b"modified-a".to_vec()))
            .unwrap();
        assert_eq!(fs.read_file("/b.bin").unwrap(), dup);
        // Removing b.bin after CoW should decrement refcount cleanly without corrupting a.bin.
        fs.remove_file_or_symlink("/b.bin").unwrap();
        fs.flush().unwrap();
    }

    let ro = Ext4Fs::open_read_only(&img).unwrap();
    assert_eq!(ro.read_file("/a.bin").unwrap(), b"modified-a");
    assert!(!ro.exists("/b.bin"));
}

#[test]
fn chunked_io_and_inode_based_streaming_copy_preserve_data_and_holes() {
    let tmp = TempDir::new().unwrap();
    let src_img = make_ext4_image(tmp.path(), "src.img", 16, None, &[]);
    let dst_img = make_ext4_image(tmp.path(), "dst.img", 16, None, &[]);

    // 5 MiB + 1337 bytes crosses the 4 MiB internal I/O chunk size and ends in a partial block.
    let large_len = 5 * 1024 * 1024 + 1337;
    let large_data: Vec<u8> = (0..large_len)
        .map(|idx| ((idx * 31 + 7) & 0xFF) as u8)
        .collect();
    // Sparse-like payload with leading, middle, and trailing zero blocks plus a partial tail.
    let mut sparse_data = vec![0_u8; 4096 * 7 + 500];
    sparse_data[4096 * 2..4096 * 3].fill(0xA5);
    sparse_data[4096 * 5..4096 * 6].fill(0x5A);
    sparse_data[4096 * 7..].fill(0x3C);
    let long_target = "/system/lib64/".to_owned() + &"x".repeat(80);

    {
        let mut src = Ext4Fs::open(&src_img).unwrap();
        src.write_file("/large.bin", &large_data, 0o640, 1000, 2000, None)
            .unwrap();
        src.write_file("/empty.bin", b"", 0o644, 0, 0, None)
            .unwrap();
        // patch_regular_file turns all-zero blocks into ext4 sparse holes.
        src.write_file("/sparse.bin", b"seed", 0o600, 0, 0, None)
            .unwrap();
        src.patch_regular_file("/sparse.bin", |_| Ok(sparse_data.clone()))
            .unwrap();
        src.flush().unwrap();
    }
    assert_e2fsck_clean(&src_img);

    {
        let src = Ext4Fs::open_read_only(&src_img).unwrap();
        assert_eq!(src.read_file("/large.bin").unwrap(), large_data);
        assert_eq!(src.read_file("/sparse.bin").unwrap(), sparse_data);

        let mut dst = Ext4Fs::open(&dst_img).unwrap();
        let dir_ino = dst
            .create_dir_in(qhen_ext4::EXT4_ROOT_INO, b"sub", 0o750, 0, 2000, None)
            .unwrap();
        // Use a small 2-block scratch buffer to force multi-window streaming across holes and runs.
        let mut small_scratch = vec![0xEE_u8; 4096 * 2];
        let sparse_ino = dst
            .copy_file_from_in(
                dir_ino,
                b"sparse.bin",
                &src,
                src.resolve_path("/sparse.bin").unwrap(),
                0o600,
                0,
                0,
                &mut small_scratch,
            )
            .unwrap();
        dst.set_xattrs_by_ino(
            sparse_ino,
            &[
                ("security.selinux", b"u:object_r:system_file:s0\0"),
                ("user.tag", b"v1"),
            ],
        )
        .unwrap();

        let mut large_scratch = vec![0xEE_u8; 4 * 1024 * 1024];
        dst.copy_file_from_in(
            dir_ino,
            b"large.bin",
            &src,
            src.resolve_path("/large.bin").unwrap(),
            0o640,
            1000,
            2000,
            &mut large_scratch,
        )
        .unwrap();
        dst.copy_file_from_in(
            dir_ino,
            b"empty.bin",
            &src,
            src.resolve_path("/empty.bin").unwrap(),
            0o644,
            0,
            0,
            &mut small_scratch,
        )
        .unwrap();
        dst.create_symlink_in(dir_ino, b"fast", "empty.bin", 0o777, 0, 0)
            .unwrap();
        dst.create_symlink_in(dir_ino, b"slow", &long_target, 0o755, 1000, 1000)
            .unwrap();
        // Populate enough entries to span multiple directory blocks (exercises reverse scan).
        for idx in 0..220 {
            let name = format!("entry_{idx:03}");
            dst.create_symlink_in(dir_ino, name.as_bytes(), "empty.bin", 0o777, 0, 0)
                .unwrap();
        }
        dst.flush().unwrap();
    }
    assert_e2fsck_clean(&dst_img);

    let dst = Ext4Fs::open_read_only(&dst_img).unwrap();
    assert_eq!(dst.read_file("/sub/large.bin").unwrap(), large_data);
    assert_eq!(dst.read_file("/sub/sparse.bin").unwrap(), sparse_data);
    assert!(dst.read_file("/sub/empty.bin").unwrap().is_empty());
    assert_eq!(dst.read_symlink("/sub/fast").unwrap(), "empty.bin");
    assert_eq!(dst.read_symlink("/sub/slow").unwrap(), long_target);
    assert_eq!(dst.stat("/sub/slow").unwrap().mode & 0o7777, 0o755);
    let sparse_xattrs = dst
        .read_inode_xattrs(dst.resolve_path("/sub/sparse.bin").unwrap())
        .unwrap();
    assert_eq!(sparse_xattrs.len(), 2);
    // 220 numbered symlinks + 5 named entries + "." + "..".
    assert_eq!(dst.read_dir("/sub").unwrap().len(), 227);
}
