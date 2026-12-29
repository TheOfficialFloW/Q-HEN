use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use clap::Parser;
use qhen_pup_decrypt::cli::{Cli, derive_output_path, is_url};
use qhen_pup_decrypt::fuse_stream::{FuseByteSource, FuseProtocol, PUP_FUSE_FILENAME};
use qhen_pup_decrypt::http_stream::PupHttpSession;
use qhen_pup_decrypt::pup::{
    BODY_PAGE_SIZE, DWCP_FULL_HEADER_SIZE, PAGE_ENTRY_SIZE, PUP_HEADER_SIZE, PUP_MAGIC, PupHeader,
    SIGNATURE_SIZE, TRAILER_HASH_SIZE, format_progress_line, read_local_pup_header,
};
use qhen_pup_decrypt::secsrv::{
    OutputStage, SECTRACE_CLIENT_CTX, SecSrvLib, SharedWorkerIpc, WorkerOutcome,
    ensure_sectrace_context_at,
};
use qhen_sys::{read_u32_le, read_u64_le};
use qhen_testutil::http::RangeHttpServer;
use tempfile::{NamedTempFile, tempdir};

fn expected_pup_size(body_size: u64) -> (usize, u64) {
    let num_pages = body_size.div_ceil(BODY_PAGE_SIZE);
    let body_offset =
        DWCP_FULL_HEADER_SIZE + (num_pages as usize) * PAGE_ENTRY_SIZE + SIGNATURE_SIZE;
    let total = (body_offset as u64) + body_size + (TRAILER_HASH_SIZE as u64);
    (body_offset, total)
}

fn raw_dwcp_header(
    magic: &[u8; 4],
    fmt_ver: u32,
    pup_size: u64,
    body_size: u64,
    major: u32,
    minor: u32,
    patch: u32,
) -> [u8; PUP_HEADER_SIZE] {
    let mut raw = [0_u8; PUP_HEADER_SIZE];
    raw[..4].copy_from_slice(magic);
    raw[4..8].copy_from_slice(&fmt_ver.to_be_bytes());
    raw[8..16].copy_from_slice(&pup_size.to_be_bytes());
    raw[16..24].copy_from_slice(&body_size.to_be_bytes());
    raw[32..36].copy_from_slice(&major.to_be_bytes());
    raw[36..40].copy_from_slice(&minor.to_be_bytes());
    raw[40..44].copy_from_slice(&patch.to_be_bytes());
    raw
}

fn synthetic_pup(body_size: usize) -> (Vec<u8>, usize) {
    let (body_offset, total_size) = expected_pup_size(body_size as u64);
    // 31 is coprime to 256 so every byte within a block is distinct; stamping the block index
    // keeps every block unique across the full image so offset mismatches are caught.
    let mut pattern = [0_u8; 256];
    for (offset, byte) in pattern.iter_mut().enumerate() {
        *byte = (offset.wrapping_mul(31) & 0xFF) as u8;
    }
    let mut image = vec![0_u8; total_size as usize];
    for (block_idx, block) in image.chunks_mut(pattern.len()).enumerate() {
        block.copy_from_slice(&pattern[..block.len()]);
        let tag = (block_idx as u32).to_le_bytes();
        let tag_len = tag.len().min(block.len());
        block[..tag_len].copy_from_slice(&tag[..tag_len]);
    }
    let hdr = raw_dwcp_header(PUP_MAGIC, 1, total_size, body_size as u64, 8, 0, 0);
    image[..PUP_HEADER_SIZE].copy_from_slice(&hdr);
    (image, body_offset)
}

#[derive(Clone)]
struct MemFuseSource(Arc<Vec<u8>>);

impl FuseByteSource for MemFuseSource {
    fn file_size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_range(&self, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        let start = usize::try_from(offset)
            .unwrap_or(self.0.len())
            .min(self.0.len());
        let end = start.saturating_add(size).min(self.0.len());
        Ok(self.0[start..end].to_vec())
    }
}

fn build_fuse_packet(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
    let total_len = (40 + body.len()) as u32;
    let mut pkt = vec![0_u8; total_len as usize];
    pkt[0..4].copy_from_slice(&total_len.to_le_bytes());
    pkt[4..8].copy_from_slice(&opcode.to_le_bytes());
    pkt[8..16].copy_from_slice(&unique.to_le_bytes());
    pkt[16..24].copy_from_slice(&nodeid.to_le_bytes());
    pkt[40..].copy_from_slice(body);
    pkt
}

#[test]
fn cli_and_pup_header_parsing_work() {
    let url = "https://cdn.example.com/path/PS_Portal_remote_player_8.0.0.pup?t=1#h";
    assert!(is_url(url));
    assert!(is_url("HTTP://EXAMPLE.COM/a.pup"));
    assert!(!is_url("/data/local/tmp/a.pup"));
    assert_eq!(
        derive_output_path(url, None),
        Path::new("PS_Portal_remote_player_8.0.0.zip")
    );
    assert_eq!(
        derive_output_path("UPDATE.PUP", None),
        Path::new("UPDATE.zip")
    );
    assert_eq!(
        derive_output_path("https://example.com/", None),
        Path::new("output.zip")
    );

    let cli = Cli::try_parse_from(["qhen_pup_decrypt", "-i", "in.pup", "-o", "out.zip"]).unwrap();
    assert_eq!(cli.input, "in.pup");
    assert_eq!(cli.output.as_deref(), Some(Path::new("out.zip")));
    assert!(Cli::try_parse_from(["qhen_pup_decrypt", "in.pup"]).is_err());
    assert!(Cli::try_parse_from(["qhen_pup_decrypt", "-i", "in.pup", "out.zip"]).is_err());

    let body_sz = 2 * BODY_PAGE_SIZE + 513;
    let (_, total) = expected_pup_size(body_sz);
    let raw = raw_dwcp_header(PUP_MAGIC, 1, total, body_sz, 8, 1, 2);
    let parsed = PupHeader::from_bytes(&raw).expect("valid header");
    assert_eq!(
        (
            parsed.version_major,
            parsed.version_minor,
            parsed.version_patch
        ),
        (8, 1, 2)
    );
    assert_eq!(parsed.num_pages(), 3);
    assert!(PupHeader::from_bytes(&raw_dwcp_header(b"NOPE", 1, total, body_sz, 8, 0, 0)).is_err());
    assert!(
        PupHeader::from_bytes(&raw_dwcp_header(PUP_MAGIC, 2, total, body_sz, 8, 0, 0)).is_err()
    );

    let (pup_bytes, _) = synthetic_pup(1024);
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(&pup_bytes).unwrap();
    tmp.flush().unwrap();
    let local = read_local_pup_header(tmp.path()).expect("local pup");
    assert_eq!(local.body_size, 1024);
    tmp.as_file().set_len(pup_bytes.len() as u64 - 1).unwrap();
    assert!(read_local_pup_header(tmp.path()).is_err());

    let bar = format_progress_line(0.5, 100.0, 10.0);
    assert!(bar.contains("50.0%") && bar.contains("5.0 MB/s") && bar.contains("ETA 00:10"));
    assert!(!format_progress_line(f32::NAN, 10.0, 1.0).contains("NaN"));
}

#[test]
fn secsrv_selinux_staging_and_ipc_work() {
    let mut attr = NamedTempFile::new().unwrap();
    attr.write_all(b"u:r:su:s0\0").unwrap();
    attr.flush().unwrap();
    ensure_sectrace_context_at(attr.path()).unwrap();
    assert!(
        fs::read_to_string(attr.path())
            .unwrap()
            .contains(SECTRACE_CLIENT_CTX)
    );

    let dir = tempdir().unwrap();
    let ro = dir.path().join("current");
    fs::write(&ro, b"u:r:platform_app:s0:c512\0").unwrap();
    let mut perms = fs::metadata(&ro).unwrap().permissions();
    perms.set_mode(0o444);
    fs::set_permissions(&ro, perms).unwrap();
    ensure_sectrace_context_at(&ro).unwrap();

    assert!(SecSrvLib::open_path(Path::new("/nonexistent/libSecSrvWrapper.so")).is_err());

    let dest = dir.path().join("sub/final.zip");
    let mut stage = OutputStage::prepare_in(&dest, true, dir.path()).unwrap();
    fs::write(stage.target_path(), b"PK\x03\x04test").unwrap();
    stage.commit().unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"PK\x03\x04test");

    let aborted = dir.path().join("sub/aborted.zip");
    {
        let st = OutputStage::prepare_in(&aborted, true, dir.path()).unwrap();
        fs::write(st.target_path(), b"partial").unwrap();
    }
    assert!(!aborted.exists());

    let ipc = SharedWorkerIpc::new().unwrap();
    assert_eq!(ipc.progress(), None);
    ipc.mark_started();
    ipc.set_progress(0.75);
    ipc.request_cancel();
    ipc.set_complete(0);
    assert!(ipc.is_started());
    assert_eq!(ipc.progress(), Some(0.75));
    assert!(ipc.is_cancel_requested());
    assert_eq!(ipc.outcome(), Some(WorkerOutcome::Complete(0)));

    let err_ipc = SharedWorkerIpc::new().unwrap();
    err_ipc.set_error("dlopen boom");
    assert_eq!(
        err_ipc.outcome(),
        Some(WorkerOutcome::Error("dlopen boom".to_owned()))
    );
}

#[test]
fn fuse_protocol_handles_opcodes_and_interrupts() {
    let data: Vec<u8> = (0..8192).map(|i| (i & 0xFF) as u8).collect();
    let proto = FuseProtocol::new(MemFuseSource(Arc::new(data.clone())));

    let dispatch_opt = |pkt: &[u8]| -> (bool, Option<(i32, Vec<u8>)>) {
        let out = RefCell::new(None);
        let keep = proto
            .handle_packet(pkt, |_, err, payload| {
                *out.borrow_mut() = Some((err, payload.to_vec()));
                Ok(())
            })
            .unwrap();
        (keep, out.into_inner())
    };
    let dispatch = |pkt: &[u8]| -> (bool, i32, Vec<u8>) {
        let (keep, reply) = dispatch_opt(pkt);
        let (err, payload) = reply.expect("expected FUSE reply");
        (keep, err, payload)
    };

    // FUSE_INIT (26)
    let mut init_body = [0_u8; 64];
    init_body[0..4].copy_from_slice(&7_u32.to_le_bytes());
    init_body[4..8].copy_from_slice(&99_u32.to_le_bytes());
    init_body[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    let (keep, err, p) = dispatch(&build_fuse_packet(26, 1, 0, &init_body));
    assert!(keep && err == 0 && read_u32_le(&p, 4) == 36);

    // FUSE_LOOKUP (1)
    let mut name_c = PUP_FUSE_FILENAME.as_bytes().to_vec();
    name_c.push(0);
    let (_, err, p) = dispatch(&build_fuse_packet(1, 2, 1, &name_c));
    assert_eq!(err, 0);
    assert_eq!(read_u64_le(&p, 0), 2);
    let (_, err_miss, _) = dispatch(&build_fuse_packet(1, 3, 1, b"nope\0"));
    assert_eq!(err_miss, -libc::ENOENT);

    // FUSE_OPEN (14) readonly vs rw
    let (_, err, _) = dispatch(&build_fuse_packet(
        14,
        4,
        2,
        &(libc::O_RDONLY as u32).to_le_bytes(),
    ));
    assert_eq!(err, 0);
    let (_, err_wr, _) = dispatch(&build_fuse_packet(
        14,
        5,
        2,
        &(libc::O_RDWR as u32).to_le_bytes(),
    ));
    assert_eq!(err_wr, -libc::EACCES);

    // FUSE_READ (15)
    let mut rbody = [0_u8; 20];
    rbody[8..16].copy_from_slice(&100_u64.to_le_bytes());
    rbody[16..20].copy_from_slice(&16_u32.to_le_bytes());
    let (_, err, bytes) = dispatch(&build_fuse_packet(15, 6, 2, &rbody));
    assert_eq!(err, 0);
    assert_eq!(bytes, data[100..116]);

    // FUSE_INTERRUPT (36) is acknowledged without emitting a reply packet.
    let (keep_intr, intr_reply) =
        dispatch_opt(&build_fuse_packet(36, 78, 2, &77_u64.to_le_bytes()));
    assert!(keep_intr && intr_reply.is_none());

    // FUSE_READDIR (28)
    let mut rd_body = [0_u8; 20];
    rd_body[16..20].copy_from_slice(&4096_u32.to_le_bytes());
    let (_, err, dir_payload) = dispatch(&build_fuse_packet(28, 7, 1, &rd_body));
    assert_eq!(err, 0);
    assert!(
        dir_payload
            .windows(PUP_FUSE_FILENAME.len())
            .any(|w| w == PUP_FUSE_FILENAME.as_bytes())
    );

    // Unsupported opcode -> -ENOSYS, FUSE_DESTROY -> keep=false
    let (_, err_nosys, _) = dispatch(&build_fuse_packet(22, 8, 2, &[]));
    assert_eq!(err_nosys, -libc::ENOSYS);
    let (keep_destroy, _, _) = dispatch(&build_fuse_packet(38, 9, 0, &[]));
    assert!(!keep_destroy);
}

#[test]
fn http_sliding_window_and_evicted_range_fallback_work() {
    let body_size = 256 * 1024;
    let max_window_bytes = 64 * 1024;
    let retain_behind_bytes = 16 * 1024;
    // Keep retain_behind_bytes + read_chunk_bytes <= max_window_bytes so the reader can always
    // trim enough space to unblock a full downloader window.
    let read_chunk_bytes = 16 * 1024;
    let (pup_data, body_offset) = synthetic_pup(body_size);
    let pup_arc = Arc::new(pup_data);

    let server = RangeHttpServer::spawn(Arc::clone(&pup_arc), "fw.pup");
    let session =
        PupHttpSession::connect_with_limits(server.url(), max_window_bytes, retain_behind_bytes)
            .expect("connect pup session");
    let buf = session.buffer();
    let dl = session.spawn_downloader();

    // Prefix read
    assert_eq!(buf.read_at(0, 48).unwrap(), &pup_arc[..48]);

    // Stream sequentially past the sliding window and retain-behind threshold so early body
    // offsets evict and downloader backpressure is exercised.
    let mut off = body_offset as u64;
    let total = pup_arc.len() as u64;
    while off < total {
        let got = buf.read_at(off, read_chunk_bytes).unwrap();
        assert!(!got.is_empty());
        assert_eq!(got, &pup_arc[off as usize..off as usize + got.len()]);
        off += got.len() as u64;
    }

    // Read an early body offset that has already been evicted -> must transparently Range fetch!
    let evicted = buf.read_at(body_offset as u64, 4096).unwrap();
    assert_eq!(evicted, &pup_arc[body_offset..body_offset + 4096]);
    assert!(server.ranges_served() >= 1);

    buf.cancel();
    let _ = dl.join();
    server.stop();
}
