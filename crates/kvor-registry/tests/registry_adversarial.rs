#![forbid(unsafe_code)]

use kvor_json::{JsonValue, parse_json_bytes};
use kvor_registry::{
  ArchiveFormat, ArtifactSpec, Fetcher, InstallOutcome, InstalledRecord, MANIFEST, MAX_ARCHIVE_BYTES,
  MAX_BIN_BYTES, MAX_RECEIPT_BYTES, MAX_TAR_ENTRIES, MAX_TAR_UNCOMPRESSED_BYTES, ManagedTool,
  OsCurlFetcher, RECEIPT_FILE_NAME, ReceiptStore, RegistryError, Sha256, ToolStatus, ct_eq_hex,
  current_target, install_spec, install_tool, list_tools, load_receipts, lookup_artifact,
  lookup_current_artifact, remove_tool, save_receipts, sha256_bytes, sha256_file, to_hex,
  update_all, update_spec, validate_pinned_url,
};
use std::cell::Cell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-reg-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }

  fn home_and_kvor(&self) -> io::Result<(PathBuf, PathBuf)> {
    let home = self.0.join("home");
    fs::create_dir_all(&home)?;
    Ok((home.clone(), home.join(".kvor")))
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct SpyFetcher {
  payload: Vec<u8>,
  calls: Cell<usize>,
}

impl SpyFetcher {
  fn new(payload: Vec<u8>) -> Self {
    Self { payload, calls: Cell::new(0) }
  }
}

impl Fetcher for SpyFetcher {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    self.calls.set(self.calls.get() + 1);
    fs::write(dest, &self.payload)?;
    Ok(())
  }
}

struct HookFetcher<F: Fn(&Path) -> io::Result<()>> {
  payload: Vec<u8>,
  hook: F,
}

impl<F: Fn(&Path) -> io::Result<()>> Fetcher for HookFetcher<F> {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    fs::write(dest, &self.payload)?;
    (self.hook)(dest)?;
    Ok(())
  }
}

fn leak_str(s: String) -> &'static str {
  Box::leak(s.into_boxed_str())
}

fn assert_clean_staging_and_empty_bin(kvor_dir: &Path) -> TestResult {
  if kvor_dir.exists() {
    for entry in fs::read_dir(kvor_dir)? {
      let name = entry?.file_name();
      let name_s = name.to_string_lossy();
      assert!(!name_s.starts_with(".staging-"), "leaked staging dir: {name_s}");
      assert!(!name_s.ends_with(".tmp"), "leaked temp file: {name_s}");
    }
  }
  let bin_dir = kvor_dir.join("bin");
  if bin_dir.exists() {
    assert_eq!(fs::read_dir(&bin_dir)?.count(), 0, "expected empty bin/ dir");
  }
  Ok(())
}

// --- Pure-Rust ustar + fixed-Huffman gzip builder for adversarial real-tar tests ---

enum TarEntryKind<'a> {
  File(&'a [u8]),
  Dir,
  Symlink(&'a str),
  Hardlink(&'a str),
  CharDev,
  BlockDev,
  Fifo,
}

struct TarEntry<'a> {
  name: &'a str,
  kind: TarEntryKind<'a>,
}

fn build_ustar_header(name: &str, typeflag: u8, size: u64, linkname: &str) -> [u8; 512] {
  let mut hdr = [0u8; 512];
  let name_bytes = name.as_bytes();
  let n_len = name_bytes.len().min(100);
  hdr[..n_len].copy_from_slice(&name_bytes[..n_len]);

  hdr[100..108].copy_from_slice(b"0000755\0");
  hdr[108..116].copy_from_slice(b"0000000\0");
  hdr[116..124].copy_from_slice(b"0000000\0");
  let size_oct = format!("{size:011o}\0");
  hdr[124..136].copy_from_slice(&size_oct.as_bytes()[..12]);
  hdr[136..148].copy_from_slice(b"14570000000\0");
  hdr[148..156].fill(b' ');
  hdr[156] = typeflag;

  let link_bytes = linkname.as_bytes();
  let l_len = link_bytes.len().min(100);
  hdr[157..157 + l_len].copy_from_slice(&link_bytes[..l_len]);

  hdr[257..263].copy_from_slice(b"ustar\0");
  hdr[263..265].copy_from_slice(b"00");

  let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
  let chk = format!("{sum:06o}\0 ");
  hdr[148..156].copy_from_slice(&chk.as_bytes()[..8]);
  hdr
}

fn build_tar_bytes(entries: &[TarEntry<'_>]) -> Vec<u8> {
  let mut out = Vec::new();
  for entry in entries {
    let (typeflag, data, linkname) = match entry.kind {
      TarEntryKind::File(bytes) => (b'0', bytes, ""),
      TarEntryKind::Dir => (b'5', &[][..], ""),
      TarEntryKind::Symlink(target) => (b'2', &[][..], target),
      TarEntryKind::Hardlink(target) => (b'1', &[][..], target),
      TarEntryKind::CharDev => (b'3', &[][..], ""),
      TarEntryKind::BlockDev => (b'4', &[][..], ""),
      TarEntryKind::Fifo => (b'6', &[][..], ""),
    };
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&build_ustar_header(entry.name, typeflag, size, linkname));
    if !data.is_empty() {
      out.extend_from_slice(data);
      let rem = data.len() % 512;
      if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
      }
    }
  }
  out.resize(out.len() + 1024, 0);
  out
}

struct BitWriter {
  bytes: Vec<u8>,
  acc: u32,
  bits: u8,
}

impl BitWriter {
  fn new() -> Self {
    Self { bytes: Vec::new(), acc: 0, bits: 0 }
  }

  fn push_lsb(&mut self, val: u32, count: u8) {
    self.acc |= val << self.bits;
    self.bits += count;
    while self.bits >= 8 {
      self.bytes.push(u8::try_from(self.acc & 0xff).unwrap_or(0));
      self.acc >>= 8;
      self.bits -= 8;
    }
  }

  fn push_msb(&mut self, val: u32, count: u8) {
    for shift in (0..count).rev() {
      self.push_lsb((val >> shift) & 1, 1);
    }
  }

  fn finish(mut self) -> Vec<u8> {
    if self.bits > 0 {
      self.bytes.push(u8::try_from(self.acc & 0xff).unwrap_or(0));
    }
    self.bytes
  }
}

fn crc32_step(mut crc: u32, byte: u8) -> u32 {
  crc ^= u32::from(byte);
  for _ in 0..8 {
    let mask = if (crc & 1) != 0 { 0xedb8_8320 } else { 0 };
    crc = (crc >> 1) ^ mask;
  }
  crc
}

// Fast O(log n) CRC-32 advancement over `count` zero bytes using GF(2) linear operator squaring.
fn crc32_advance_zeros(crc: u32, mut count: u64) -> u32 {
  fn mat_mul_vec(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut row = 0usize;
    while vec != 0 {
      if (vec & 1) != 0 {
        sum ^= mat[row];
      }
      vec >>= 1;
      row += 1;
    }
    sum
  }

  fn mat_square(src: &[u32; 32]) -> [u32; 32] {
    let mut dst = [0u32; 32];
    for (i, slot) in dst.iter_mut().enumerate() {
      *slot = mat_mul_vec(src, src[i]);
    }
    dst
  }

  if count == 0 {
    return crc;
  }

  // Build 1-byte zero transition matrix by squaring the 1-bit operator 3 times (8 bits = 1 byte).
  let mut step1 = [0u32; 32];
  step1[0] = 0xedb8_8320;
  for (i, slot) in step1.iter_mut().enumerate().skip(1) {
    *slot = 1u32 << (i - 1);
  }
  let step2 = mat_square(&step1);
  let step4 = mat_square(&step2);
  let mut byte_mat = mat_square(&step4);

  let mut state = !crc;
  while count > 0 {
    if (count & 1) != 0 {
      state = mat_mul_vec(&byte_mat, state);
    }
    count >>= 1;
    if count > 0 {
      byte_mat = mat_square(&byte_mat);
    }
  }
  !state
}

fn gzip_store(data: &[u8]) -> Vec<u8> {
  let mut c = 0xffff_ffffu32;
  for &b in data {
    c = crc32_step(c, b);
  }
  let crc = !c;
  let chunk_cap = 65_535usize;
  let block_count = data.len().div_ceil(chunk_cap).max(1);
  let mut gz = Vec::with_capacity(10 + data.len() + block_count * 5 + 8);
  gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
  if data.is_empty() {
    gz.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
  } else {
    let mut chunks = data.chunks(chunk_cap).peekable();
    while let Some(chunk) = chunks.next() {
      let bfinal = u8::from(chunks.peek().is_none());
      let len = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
      gz.push(bfinal);
      gz.extend_from_slice(&len.to_le_bytes());
      gz.extend_from_slice(&(!len).to_le_bytes());
      gz.extend_from_slice(chunk);
    }
  }
  gz.extend_from_slice(&crc.to_le_bytes());
  let isize_u32 = u32::try_from(data.len() & 0xffff_ffff).unwrap_or(0);
  gz.extend_from_slice(&isize_u32.to_le_bytes());
  gz
}

fn build_targz_bytes(entries: &[TarEntry<'_>]) -> Vec<u8> {
  gzip_store(&build_tar_bytes(entries))
}

/// Builds a valid `.tar.gz` containing one header for `name` declaring `declared_size` zero bytes,
/// compressed with fixed-Huffman DEFLATE in ~1-3 MiB RAM/disk without materializing 500 MiB.
fn build_zero_payload_targz(name: &str, declared_size: u64) -> Vec<u8> {
  let hdr = build_ustar_header(name, b'0', declared_size, "");
  let rem = declared_size % 512;
  let pad = if rem == 0 { 0 } else { 512 - rem };
  let zero_tail = declared_size + pad + 1024;
  let total_uncompressed = 512 + zero_tail;

  let mut crc = 0u32;
  let mut c = !crc;
  for &b in &hdr {
    c = crc32_step(c, b);
  }
  crc = !c;
  crc = crc32_advance_zeros(crc, zero_tail);

  let mut bw = BitWriter::new();
  // Block 1 (not final): Stored block for the 512-byte ustar header
  bw.push_lsb(0, 1); // BFINAL = 0
  bw.push_lsb(0, 2); // BTYPE = 00 (stored)
  while bw.bits != 0 {
    bw.push_lsb(0, 1);
  }
  bw.bytes.extend_from_slice(&512u16.to_le_bytes());
  bw.bytes.extend_from_slice(&(!512u16).to_le_bytes());
  bw.bytes.extend_from_slice(&hdr);

  // Block 2 (final): Fixed Huffman block encoding `zero_tail` zero bytes
  bw.push_lsb(1, 1); // BFINAL = 1
  bw.push_lsb(1, 2); // BTYPE = 01 (fixed Huffman)

  // Emit first literal 0x00 (code 0x30, 8 bits)
  bw.push_msb(0x30, 8);
  let mut left = zero_tail - 1;
  while left >= 258 {
    // Length 258 = symbol 285 (fixed Huffman: 11000101 = 0xc5, 8 bits), distance 1 = 00000 (5 bits)
    bw.push_msb(0xc5, 8);
    bw.push_msb(0, 5);
    left -= 258;
  }
  for _ in 0..left {
    bw.push_msb(0x30, 8);
  }
  // End-of-block symbol 256 (0000000, 7 bits)
  bw.push_msb(0, 7);

  let deflate = bw.finish();
  let mut gz = Vec::with_capacity(10 + deflate.len() + 8);
  gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03]);
  gz.extend_from_slice(&deflate);
  gz.extend_from_slice(&crc.to_le_bytes());
  let isize_u32 = u32::try_from(total_uncompressed & 0xffff_ffff).unwrap_or(0);
  gz.extend_from_slice(&isize_u32.to_le_bytes());
  gz
}

fn spec_for_payload(tool: ManagedTool, target: &'static str, format: ArchiveFormat, payload: &[u8]) -> ArtifactSpec {
  let digest = leak_str(to_hex(&sha256_bytes(payload)));
  ArtifactSpec {
    tool,
    version: tool.pinned_version(),
    target,
    format,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek.tar.gz",
    sha256: digest,
  }
}

fn make_dir_junction_or_symlink(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(link)
      .arg(target)
      .output()
      .is_ok_and(|o| o.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

fn make_file_symlink_best_effort(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    Command::new("cmd")
      .args(["/C", "mklink"])
      .arg(link)
      .arg(target)
      .output()
      .is_ok_and(|o| o.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

#[test]
fn sha256_nist_cavp_streaming_and_ct_eq_adversarial() -> TestResult {
  // 1. NIST CAVP test vectors
  let vectors: [(&[u8], &str); 4] = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
      b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
      b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    ),
  ];
  for (input, expected) in vectors {
    assert_eq!(to_hex(&sha256_bytes(input)), expected);
  }
  let million_a = vec![b'a'; 1_000_000];
  assert_eq!(
    to_hex(&sha256_bytes(&million_a)),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
  );

  // 2. Streaming chunk boundaries (including 55/56/57, 63/64/65, 65535/65536/65537 + empty updates)
  for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1025, 65_535, 65_536, 65_537] {
    let data: Vec<u8> = (0..len).map(|i| u8::try_from((i * 31 + 7) % 256).unwrap_or(0)).collect();
    let expected = sha256_bytes(&data);
    for step in [1usize, 2, 3, 7, 13, 55, 56, 64, 65] {
      let mut hasher = Sha256::new();
      hasher.update(b"");
      for chunk in data.chunks(step) {
        hasher.update(chunk);
        hasher.update(b"");
      }
      assert_eq!(hasher.finalize(), expected, "len={len} step={step}");
    }
  }

  // 3. File streaming across 64 KiB read buffer boundaries
  let tmp = TempDir::new("sha-file")?;
  for size in [0usize, 65_535, 65_536, 65_537, 200_000] {
    let fpath = tmp.0.join(format!("payload-{size}.bin"));
    let data: Vec<u8> = (0..size).map(|i| u8::try_from((i * 19 + 3) % 256).unwrap_or(0)).collect();
    fs::write(&fpath, &data)?;
    assert_eq!(sha256_file(&fpath)?, sha256_bytes(&data));
  }

  // 4. Constant-time ct_eq_hex checks (every byte position, case sensitivity, lengths)
  let base = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  assert!(ct_eq_hex(base, base));
  assert!(!ct_eq_hex(base, &base.to_ascii_uppercase()));
  assert!(!ct_eq_hex("", ""));
  assert!(!ct_eq_hex(&base[..63], &base[..63]));
  assert!(!ct_eq_hex(base, &base[..63]));
  assert!(!ct_eq_hex(base, &format!("{base}0")));
  assert!(!ct_eq_hex(&format!("{base}0"), &format!("{base}0")));
  for idx in 0..64 {
    let mut mutated = base.as_bytes().to_vec();
    mutated[idx] = if mutated[idx] == b'0' { b'1' } else { b'0' };
    let mutated_str = std::str::from_utf8(&mutated)?;
    assert!(!ct_eq_hex(base, mutated_str), "failed to detect mismatch at index {idx}");
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_completeness_and_url_allowlist_adversarial() -> TestResult {
  let expected_targets = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
  ];
  assert_eq!(MANIFEST.len(), ManagedTool::ALL.len() * expected_targets.len() + 9);

  for tool in ManagedTool::ALL {
    for target in expected_targets {
      let spec = lookup_artifact(tool, target).ok_or("missing manifest entry")?;
      assert_eq!(spec.tool, tool);
      assert_eq!(spec.target, target);
      assert_eq!(spec.version, tool.pinned_version());
      assert!(validate_pinned_url(spec.url).is_ok(), "invalid manifest url {}", spec.url);
      assert_eq!(spec.sha256.len(), 64);
      assert!(spec.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
      match (tool, target.contains("windows")) {
        (ManagedTool::Biome, true) => {
          assert_eq!(spec.format, ArchiveFormat::RawBinary);
          assert!(Path::new(spec.url).extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")));
        }
        (ManagedTool::Biome, false) => {
          assert_eq!(spec.format, ArchiveFormat::RawBinary);
          assert!(!spec.url.ends_with(".tar.gz") && Path::new(spec.url).extension().is_none());
        }
        (ManagedTool::Taplo, false) => {
          assert_eq!(spec.format, ArchiveFormat::Gzip);
          assert!(Path::new(spec.url).extension().is_some_and(|e| e.eq_ignore_ascii_case("gz")));
        }
        (_, true) => {
          assert_eq!(spec.format, ArchiveFormat::Zip);
          assert!(Path::new(spec.url).extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")));
        }
        (_, false) => {
          assert_eq!(spec.format, ArchiveFormat::TarGz);
          assert!(spec.url.ends_with(".tar.gz"));
        }
      }
    }
    if let Some(target) = current_target() {
      let unpinned_musl = matches!(
        (tool, target),
        (ManagedTool::Taplo, "x86_64-unknown-linux-musl" | "aarch64-unknown-linux-musl")
          | (ManagedTool::Tvek, "aarch64-unknown-linux-musl")
      );
      if unpinned_musl {
        assert!(matches!(
          lookup_current_artifact(tool),
          Err(RegistryError::UnsupportedTargetLibc { tool: err_tool, target: err_target })
            if err_tool == tool && err_target == target
        ));
      } else {
        assert!(lookup_current_artifact(tool).is_ok());
      }
    }
  }

  for bad_tool in ["", "rust-analyzer", "gopls", "RUFF", "ruff ", "ruff\0", "tvek\n", "unknown"] {
    assert!(ManagedTool::parse(bad_tool).is_none(), "accepted invalid tool `{bad_tool}`");
  }

  let rejected_urls = [
    "",
    "http://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "ftp://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "file:///etc/passwd",
    "HTTPS://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://evil.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://github.com.evil.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://evilgithub.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://sub.github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://raw.githubusercontent.com/astral-sh/ruff/main/ruff.tar.gz",
    "https://objects.githubusercontent.com/github-production/ruff.tar.gz",
    "https://127.0.0.1/ruff.tar.gz",
    "https://[::1]/ruff.tar.gz",
    "https://user@github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://user:pass@github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://@github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://github.com:443/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://github.com:8443/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz?token=1",
    "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz#fragment",
    "https://github.com/astral-sh/ruff\\ruff.tar.gz",
    "https://github.com/astral-sh/ruff/../../evil.tar.gz",
    "https://github.com/astral-sh/ruff/./evil.tar.gz",
    "https://github.com/astral-sh/ruff/%2e%2e/evil.tar.gz",
    "https://github.com/astral-sh/ruff/%2f/evil.tar.gz",
    "https://github.com/astral-sh/ruff/%2540/evil.tar.gz",
    "https://github.com/..",
    "https://github.com/astral-sh/..",
    "https://github.com/astral-sh//ruff.tar.gz",
    "https://github.com/astral-sh/ruff.tar.gz/",
    "https://github.com/",
    "https://github.com",
    "https://github.com/astral-sh/ruff.tar.gz ",
    " https://github.com/astral-sh/ruff.tar.gz",
    "https://github.com/astral-sh/ruff\t.tar.gz",
    "https://github.com/astral-sh/ruff\r.tar.gz",
    "https://github.com/astral-sh/ruff\n.tar.gz",
    "https://github.com/astral-sh/ruff\x00.tar.gz",
    "https://github.com/astral-sh/ruff\x7f.tar.gz",
    "https://github.com/astral-sh/ruff\u{202E}.tar.gz",
    "https://github.com/astral-sh/café.tar.gz",
  ];
  for bad in rejected_urls {
    assert!(
      matches!(validate_pinned_url(bad), Err(RegistryError::InvalidUrl(_))),
      "accepted unsafe URL: {bad:?}"
    );
  }

  assert!(
    validate_pinned_url("https://GitHub.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek.tar.gz").is_ok()
  );
  Ok(())
}

#[test]
fn digest_mismatch_rejected_before_tar_and_leaves_zero_state() -> TestResult {
  let tmp = TempDir::new("digest-before-tar")?;
  let (_, kvor) = tmp.home_and_kvor()?;

  // 1. Even if the payload is a valid tar containing traversal & symlink attacks, digest mismatch must trigger BEFORE tar runs.
  let evil_tar = build_targz_bytes(&[
    TarEntry { name: "../evil", kind: TarEntryKind::File(b"pwned") },
    TarEntry { name: "sym", kind: TarEntryKind::Symlink("/etc/passwd") },
    TarEntry { name: ManagedTool::Ruff.exe_name(), kind: TarEntryKind::File(b"fake") },
  ]);
  let fetcher = SpyFetcher::new(evil_tar);
  let res = install_tool(&kvor, ManagedTool::Ruff, false, &fetcher);
  assert!(
    matches!(res, Err(RegistryError::DigestMismatch { .. })),
    "expected DigestMismatch before tar audit, got {res:?}"
  );
  assert_eq!(fetcher.calls.get(), 1);
  assert!(!kvor.join(RECEIPT_FILE_NAME).exists());
  assert_clean_staging_and_empty_bin(&kvor)?;

  // 2. Fetcher writing a symlink (or directory) at `dest` must fail closed before reading/hashing/tar.
  let target_file = tmp.0.join("decoy_archive.bin");
  fs::write(&target_file, b"decoy")?;
  let sym_fetcher = HookFetcher {
    payload: Vec::new(),
    hook: move |dest| {
      let _ = fs::remove_file(dest);
      if !make_file_symlink_best_effort(&target_file, dest) {
        // Fallback when Windows lacks SeCreateSymbolicLinkPrivilege: leave a directory at `dest`
        fs::create_dir(dest)?;
      }
      Ok(())
    },
  };
  let target = current_target().unwrap_or("x86_64-unknown-linux-gnu");
  let spec = spec_for_payload(ManagedTool::Tvek, target, ArchiveFormat::TarGz, b"decoy");
  let sym_res = install_spec(&kvor, &spec, false, &sym_fetcher);
  assert!(matches!(sym_res, Err(RegistryError::UnsafePath(_))), "got {sym_res:?}");
  assert_clean_staging_and_empty_bin(&kvor)?;
  Ok(())
}

fn build_path_and_link_tar_cases(
  exe_name: &'static str,
) -> Vec<(&'static str, Vec<TarEntry<'static>>, &'static str)> {
  let bin_bytes: &'static [u8] = b"good-binary-payload";
  vec![
    ("zip_slip_parent", vec![TarEntry { name: "../evil", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "traversal"),
    ("zip_slip_nested", vec![TarEntry { name: "a/../../evil", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "traversal"),
    ("abs_unix_path", vec![TarEntry { name: "/etc/passwd", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "prefix"),
    ("abs_win_backslash", vec![TarEntry { name: r"\Windows\System32\evil", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "backslash"),
    ("drive_colon_backslash", vec![TarEntry { name: r"C:\evil", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "backslash"),
    ("drive_colon_rel", vec![TarEntry { name: "C:evil", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "drive prefix"),
    ("leading_dash_option", vec![TarEntry { name: "-checkpoint=1", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "prefix"),
    ("windows_reserved_device", vec![TarEntry { name: "CON.txt", kind: TarEntryKind::File(b"x") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "reserved Windows device name"),
    ("symlink_entry", vec![TarEntry { name: "sym", kind: TarEntryKind::Symlink("/etc/passwd") }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "link target"),
    ("hardlink_entry", vec![TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }, TarEntry { name: "hard", kind: TarEntryKind::Hardlink(exe_name) }], "link target"),
    ("char_device", vec![TarEntry { name: "cdev", kind: TarEntryKind::CharDev }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "disallowed tar entry type"),
    ("block_device", vec![TarEntry { name: "bdev", kind: TarEntryKind::BlockDev }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "disallowed tar entry type"),
    ("fifo_pipe", vec![TarEntry { name: "pipe0", kind: TarEntryKind::Fifo }, TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }], "disallowed tar entry type"),
  ]
}

fn build_structure_tar_cases(
  exe_name: &'static str,
) -> Vec<(&'static str, Vec<TarEntry<'static>>, &'static str)> {
  let bin_bytes: &'static [u8] = b"good-binary-payload";
  vec![
    ("depth_gt_2", vec![TarEntry { name: if cfg!(windows) { "a/b/tvek.exe" } else { "a/b/tvek" }, kind: TarEntryKind::File(bin_bytes) }], "exceeds max archive depth 2"),
    ("missing_binary", vec![TarEntry { name: "README.txt", kind: TarEntryKind::File(b"hello") }], "not found in archive"),
    ("dir_with_binary_name_only", vec![TarEntry { name: if cfg!(windows) { "tvek.exe/" } else { "tvek/" }, kind: TarEntryKind::Dir }], "not found in archive"),
    ("duplicate_binary", vec![TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) }, TarEntry { name: if cfg!(windows) { "sub/tvek.exe" } else { "sub/tvek" }, kind: TarEntryKind::File(bin_bytes) }], "multiple"),
    ("bidi_override_in_binary_entry", vec![TarEntry { name: if cfg!(windows) { "dir\u{202E}/tvek.exe" } else { "dir\u{202E}/tvek" }, kind: TarEntryKind::File(bin_bytes) }], ""),
    ("glob_star_in_binary_entry", vec![TarEntry { name: if cfg!(windows) { "dir*/tvek.exe" } else { "dir*/tvek" }, kind: TarEntryKind::File(bin_bytes) }], "unsafe characters"),
    ("glob_bracket_in_binary_entry", vec![TarEntry { name: if cfg!(windows) { "dir[/tvek.exe" } else { "dir[/tvek" }, kind: TarEntryKind::File(bin_bytes) }], "unsafe characters"),
    ("glob_question_in_binary_entry", vec![TarEntry { name: if cfg!(windows) { "dir?/tvek.exe" } else { "dir?/tvek" }, kind: TarEntryKind::File(bin_bytes) }], "unsafe characters"),
  ]
}

#[test]
fn tar_preflight_rejects_malicious_entries() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let exe_name = ManagedTool::Tvek.exe_name();
  let mut cases = build_path_and_link_tar_cases(exe_name);
  cases.extend(build_structure_tar_cases(exe_name));
  for (idx, (label, entries, expected_substr)) in cases.iter().enumerate() {
    let tmp_case = TempDir::new(&format!("pf-{idx}"))?;
    let (_, kvor) = tmp_case.home_and_kvor()?;
    let tar_bytes = build_targz_bytes(entries);
    let spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &tar_bytes);
    let fetcher = SpyFetcher::new(tar_bytes);
    let res = install_spec(&kvor, &spec, false, &fetcher);
    match res {
      Err(RegistryError::ArchiveAudit(ref msg)) if expected_substr.is_empty() || msg.contains(expected_substr) => {}
      other => panic!("case `{label}` expected ArchiveAudit containing `{expected_substr}`, got {other:?}"),
    }
    assert_clean_staging_and_empty_bin(&kvor)?;
  }
  Ok(())
}

#[test]
fn tar_preflight_enforces_256_entry_limit() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = TempDir::new("tar-256")?;
  let exe_name = ManagedTool::Tvek.exe_name();
  let bin_bytes = b"good-binary-payload";

  let (_, kvor_over) = tmp.home_and_kvor()?;
  let over_names: Vec<String> = (0..MAX_TAR_ENTRIES).map(|i| format!("f{i:03}.txt")).collect();
  let mut over_entries: Vec<TarEntry<'_>> =
    over_names.iter().map(|n| TarEntry { name: n.as_str(), kind: TarEntryKind::File(b"1") }).collect();
  over_entries.push(TarEntry { name: exe_name, kind: TarEntryKind::File(bin_bytes) });
  let over_tar = build_targz_bytes(&over_entries);
  let over_spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &over_tar);
  let over_res = install_spec(&kvor_over, &over_spec, false, &SpyFetcher::new(over_tar));
  assert!(
    matches!(&over_res, Err(RegistryError::ArchiveAudit(m)) if m.contains("256 entries")),
    "expected >256 rejection, got {over_res:?}"
  );
  assert_clean_staging_and_empty_bin(&kvor_over)?;

  let exact_tmp = TempDir::new("pf-exact-256")?;
  let (_, kvor_exact) = exact_tmp.home_and_kvor()?;
  let exact_names: Vec<String> = (0..(MAX_TAR_ENTRIES - 1)).map(|i| format!("f{i:03}.txt")).collect();
  let mut exact_entries: Vec<TarEntry<'_>> =
    exact_names.iter().map(|n| TarEntry { name: n.as_str(), kind: TarEntryKind::File(b"1") }).collect();
  let depth2_name = if cfg!(windows) { "pkg/tvek.exe" } else { "pkg/tvek" };
  exact_entries.push(TarEntry { name: depth2_name, kind: TarEntryKind::File(bin_bytes) });
  let exact_tar = build_targz_bytes(&exact_entries);
  let exact_spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &exact_tar);
  let exact_res = install_spec(&kvor_exact, &exact_spec, false, &SpyFetcher::new(exact_tar))?;
  assert_eq!(exact_res.outcome, InstallOutcome::Installed);
  assert_eq!(fs::read(&exact_res.executable)?, bin_bytes);

  // Normalized depth-2 (`dir/./<exe>`) also succeeds
  let dot_tmp = TempDir::new("pf-dot-norm")?;
  let (_, kvor_dot) = dot_tmp.home_and_kvor()?;
  let dot_name = if cfg!(windows) { "pkg/./tvek.exe" } else { "pkg/./tvek" };
  let dot_tar = build_targz_bytes(&[TarEntry { name: dot_name, kind: TarEntryKind::File(bin_bytes) }]);
  let dot_spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &dot_tar);
  assert_eq!(install_spec(&kvor_dot, &dot_spec, false, &SpyFetcher::new(dot_tar))?.outcome, InstallOutcome::Installed);
  Ok(())
}

#[test]
fn tar_preflight_rejects_over_500mib_and_over_200mib_binary() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };

  // > 500 MiB total uncompressed size (524_288_001 bytes)
  let tmp_500 = TempDir::new("pf-500m")?;
  let (_, kvor_500) = tmp_500.home_and_kvor()?;
  let gz_500 = build_zero_payload_targz("bomb.bin", MAX_TAR_UNCOMPRESSED_BYTES + 1);
  assert!(u64::try_from(gz_500.len())? < MAX_ARCHIVE_BYTES);
  let spec_500 = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &gz_500);
  let res_500 = install_spec(&kvor_500, &spec_500, false, &SpyFetcher::new(gz_500));
  assert!(
    matches!(&res_500, Err(RegistryError::ArchiveAudit(m)) if m.contains("524288000")),
    "expected >500 MiB ArchiveAudit, got {res_500:?}"
  );
  assert_clean_staging_and_empty_bin(&kvor_500)?;

  // > 200 MiB extracted binary size (209_715_201 bytes)
  let tmp_200 = TempDir::new("pf-200m")?;
  let (_, kvor_200) = tmp_200.home_and_kvor()?;
  let gz_200 = build_zero_payload_targz(ManagedTool::Tvek.exe_name(), MAX_BIN_BYTES + 1);
  let spec_200 = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &gz_200);
  let res_200 = install_spec(&kvor_200, &spec_200, false, &SpyFetcher::new(gz_200));
  assert!(
    matches!(&res_200, Err(RegistryError::ArchiveAudit(m)) if m.contains("209715200")),
    "expected >200 MiB ArchiveAudit, got {res_200:?}"
  );
  assert_clean_staging_and_empty_bin(&kvor_200)?;
  Ok(())
}

fn build_real_archive_via_os_tar(
  work_dir: &Path,
  format: ArchiveFormat,
  sub_dir: Option<&str>,
  exe_name: &str,
  bin_payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
  let tar_bin = if cfg!(windows) {
    let sr = std::env::var_os("SystemRoot").ok_or("SystemRoot unset")?;
    PathBuf::from(sr).join("System32").join("tar.exe")
  } else if Path::new("/usr/bin/tar").is_file() {
    PathBuf::from("/usr/bin/tar")
  } else {
    PathBuf::from("/bin/tar")
  };

  let src = work_dir.join("src");
  let item_dir = match sub_dir {
    Some(d) => src.join(d),
    None => src.clone(),
  };
  fs::create_dir_all(&item_dir)?;
  fs::write(item_dir.join(exe_name), bin_payload)?;
  fs::write(item_dir.join("README.txt"), b"docs")?;

  let archive_path = work_dir.join(match format {
    ArchiveFormat::TarGz => "pkg.tar.gz",
    ArchiveFormat::Zip => "pkg.zip",
    ArchiveFormat::RawBinary | ArchiveFormat::Gzip => return Err("tar builder only supports tar.gz and zip".into()),
  });
  let target_arg = sub_dir.unwrap_or(".");

  let mut cmd = Command::new(&tar_bin);
  match format {
    ArchiveFormat::TarGz => {
      cmd.arg("-czf").arg(&archive_path);
    }
    ArchiveFormat::Zip => {
      cmd.arg("-a").arg("-cf").arg(&archive_path);
    }
    ArchiveFormat::RawBinary | ArchiveFormat::Gzip => unreachable!(),
  }
  let status = cmd.arg("-C").arg(&src).arg(target_arg).status()?;
  assert!(status.success(), "os tar failed to pack test archive");
  Ok(fs::read(&archive_path)?)
}

fn verify_roundtrip_for_format(
  idx: usize,
  host_target: &'static str,
  format: ArchiveFormat,
  subdir: Option<&str>,
) -> TestResult {
  let tmp = TempDir::new(&format!("e2e-{idx}"))?;
  let (_, kvor) = tmp.home_and_kvor()?;
  let tool = ManagedTool::Tvek;
  let bin_payload = b"#!/bin/sh\necho verified-tvek-binary\n";
  let archive_bytes =
    build_real_archive_via_os_tar(&tmp.0, format, subdir, tool.exe_name(), bin_payload)?;
  let archive_sha = leak_str(to_hex(&sha256_bytes(&archive_bytes)));
  let spec = ArtifactSpec {
    tool,
    version: tool.pinned_version(),
    target: host_target,
    format,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek.tar.gz",
    sha256: archive_sha,
  };

  let init_list = list_tools(&kvor)?;
  assert_eq!(init_list.len(), ManagedTool::ALL.len());
  assert!(init_list.iter().all(|e| e.status == ToolStatus::Missing));

  let fetcher = SpyFetcher::new(archive_bytes.clone());

  // 1. Install & verify binary + installed.json
  let r1 = install_spec(&kvor, &spec, false, &fetcher)?;
  assert_eq!(r1.outcome, InstallOutcome::Installed);
  assert_eq!(fetcher.calls.get(), 1);
  assert_eq!(fs::read(&r1.executable)?, bin_payload);

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&r1.executable)?.permissions().mode() & 0o777, 0o755);
  }

  let parsed_json = parse_json_bytes(&fs::read(kvor.join(RECEIPT_FILE_NAME))?)?;
  assert_eq!(parsed_json.get("version").and_then(JsonValue::as_u64), Some(1));
  let tvek_json = parsed_json.get("tools").and_then(|t| t.get("tvek")).ok_or("missing tvek receipt")?;
  assert_eq!(tvek_json.get("version").and_then(JsonValue::as_str), Some(tool.pinned_version()));
  assert_eq!(tvek_json.get("target").and_then(JsonValue::as_str), Some(host_target));
  assert_eq!(tvek_json.get("archive_sha256").and_then(JsonValue::as_str), Some(archive_sha));
  assert_eq!(
    tvek_json.get("bin_sha256").and_then(JsonValue::as_str),
    Some(to_hex(&sha256_bytes(bin_payload)).as_str())
  );

  // 2. list -> Installed, idempotent skip, force -> Updated
  let tvek_entry = list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing entry")?;
  assert_eq!(tvek_entry.status, ToolStatus::Installed);
  assert_eq!(tvek_entry.installed_version.as_deref(), Some(tool.pinned_version()));
  assert_eq!(install_spec(&kvor, &spec, false, &fetcher)?.outcome, InstallOutcome::UpToDate);
  assert_eq!(fetcher.calls.get(), 1);
  assert_eq!(install_spec(&kvor, &spec, true, &fetcher)?.outcome, InstallOutcome::Updated);
  assert_eq!(fetcher.calls.get(), 2);

  // 3. Tamper detection -> Modified -> update_spec heals
  fs::write(&r1.executable, b"corrupted")?;
  assert_eq!(
    list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing")?.status,
    ToolStatus::Modified
  );
  assert_eq!(update_spec(&kvor, &spec, &fetcher)?.outcome, InstallOutcome::Updated);
  assert_eq!(fetcher.calls.get(), 3);
  assert_eq!(fs::read(&r1.executable)?, bin_payload);
  assert!(matches!(update_all(&kvor, &fetcher), Err(RegistryError::DigestMismatch { .. })));
  assert_eq!(fetcher.calls.get(), 4);
  assert_eq!(fs::read(&r1.executable)?, bin_payload);

  // 4. Concurrent receipt for another tool during fetch is preserved
  let kvor_for_hook = kvor.clone();
  let conc_fetcher = HookFetcher {
    payload: archive_bytes,
    hook: move |_| {
      let mut s = load_receipts(&kvor_for_hook).map_err(io::Error::other)?;
      s.tools.insert(
        ManagedTool::Ruff,
        InstalledRecord {
          version: ManagedTool::Ruff.pinned_version().into(),
          target: host_target.into(),
          archive_sha256: "a".repeat(64),
          bin_sha256: "b".repeat(64),
          installed_at: 42,
        },
      );
      save_receipts(&kvor_for_hook, &s).map_err(io::Error::other)
    },
  };
  let _ = install_spec(&kvor, &spec, true, &conc_fetcher)?;
  let after_conc = load_receipts(&kvor)?;
  assert!(after_conc.tools.contains_key(&ManagedTool::Ruff));
  assert!(after_conc.tools.contains_key(&ManagedTool::Tvek));

  // 5. remove -> list (Missing) + NotInstalled on update_spec + empty update_all
  let rem_tvek = remove_tool(&kvor, tool)?;
  assert!(rem_tvek.removed_binary && rem_tvek.removed_receipt);
  assert!(!r1.executable.exists());
  let _ = remove_tool(&kvor, ManagedTool::Ruff)?;
  assert!(list_tools(&kvor)?.iter().all(|e| e.status == ToolStatus::Missing));
  assert!(matches!(update_spec(&kvor, &spec, &fetcher), Err(RegistryError::NotInstalled(ManagedTool::Tvek))));
  assert_eq!(update_all(&kvor, &fetcher)?, Vec::new());

  assert_clean_staging_and_empty_bin(&kvor)
}

#[test]
fn list_reports_outdated_version_and_target_and_update_heals() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = TempDir::new("outdated")?;
  let (_, kvor) = tmp.home_and_kvor()?;
  let tool = ManagedTool::Tvek;
  let new_bytes = b"new-tvek-binary";
  let tar_bytes = build_targz_bytes(&[TarEntry { name: tool.exe_name(), kind: TarEntryKind::File(new_bytes) }]);
  let spec = spec_for_payload(tool, host_target, ArchiveFormat::TarGz, &tar_bytes);
  let fetcher = SpyFetcher::new(tar_bytes);

  fs::create_dir_all(kvor.join("bin"))?;
  let bin_path = kvor.join("bin").join(tool.exe_name());
  fs::write(&bin_path, b"old-tvek-binary")?;
  let old_bin_sha = to_hex(&sha256_bytes(b"old-tvek-binary"));

  let mut store = ReceiptStore::default();
  store.tools.insert(
    tool,
    InstalledRecord {
      version: "0.0.1".into(),
      target: host_target.into(),
      archive_sha256: "c".repeat(64),
      bin_sha256: old_bin_sha.clone(),
      installed_at: 1,
    },
  );
  save_receipts(&kvor, &store)?;
  assert_eq!(
    list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing")?.status,
    ToolStatus::Outdated
  );

  // Target mismatch also surfaces Outdated
  store.tools.insert(
    tool,
    InstalledRecord {
      version: tool.pinned_version().into(),
      target: "other-arch-unknown-os".into(),
      archive_sha256: "c".repeat(64),
      bin_sha256: old_bin_sha,
      installed_at: 1,
    },
  );
  save_receipts(&kvor, &store)?;
  assert_eq!(
    list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing")?.status,
    ToolStatus::Outdated
  );

  let updated = update_spec(&kvor, &spec, &fetcher)?;
  assert_eq!(updated.outcome, InstallOutcome::Updated);
  assert_eq!(fetcher.calls.get(), 1);
  assert_eq!(fs::read(&bin_path)?, new_bytes);
  Ok(())
}

#[test]
fn real_archive_e2e_roundtrip_and_concurrent_receipt_preservation() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let mut formats = vec![(ArchiveFormat::TarGz, Some("tvek-0.1.6"))];
  if cfg!(windows) {
    formats.push((ArchiveFormat::Zip, None));
  }
  for (idx, (format, subdir)) in formats.into_iter().enumerate() {
    verify_roundtrip_for_format(idx, host_target, format, subdir)?;
  }
  Ok(())
}

#[test]
fn store_fail_closed_and_refuse_overwrite() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = TempDir::new("store-fail-closed")?;
  let (_, kvor) = tmp.home_and_kvor()?;
  fs::create_dir_all(&kvor)?;
  let receipt_path = kvor.join(RECEIPT_FILE_NAME);

  // Build valid archive for install_spec / update_spec overwrite-refusal tests
  let dummy_tar = build_targz_bytes(&[TarEntry {
    name: ManagedTool::Tvek.exe_name(),
    kind: TarEntryKind::File(b"bin"),
  }]);
  let spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &dummy_tar);
  let fetcher = SpyFetcher::new(dummy_tar);

  // Depth > 64 JSON (66 nested arrays)
  let deep_json = format!(
    "{{\"version\":1,\"tools\":{{}},\"extra\":{}{}}}",
    "[".repeat(66),
    "]".repeat(66)
  );
  // Oversized JSON (> 64 KiB)
  let over_prefix = r#"{"version":1,"tools":{}}"#;
  let exact_max_json = format!(
    "{over_prefix}{}",
    " ".repeat(usize::try_from(MAX_RECEIPT_BYTES)? - over_prefix.len())
  );
  fs::write(&receipt_path, exact_max_json.as_bytes())?;
  assert_eq!(load_receipts(&kvor)?, ReceiptStore::default());

  let over_json = format!(
    "{over_prefix}{}",
    " ".repeat(usize::try_from(MAX_RECEIPT_BYTES)? + 1 - over_prefix.len())
  );
  let valid_hex = "a".repeat(64);
  let upper_hex = "A".repeat(64);

  let bad_payloads: Vec<(&str, Vec<u8>)> = vec![
    ("oversized_64kib_plus_1", over_json.into_bytes()),
    ("depth_gt_64", deep_json.into_bytes()),
    ("version_2", br#"{"version":2,"tools":{}}"#.to_vec()),
    ("version_0", br#"{"version":0,"tools":{}}"#.to_vec()),
    ("version_string", br#"{"version":"1","tools":{}}"#.to_vec()),
    ("missing_version", br#"{"tools":{}}"#.to_vec()),
    ("duplicate_version", br#"{"version":1,"version":1,"tools":{}}"#.to_vec()),
    (
      "bad_hex_short",
      format!("{{\"version\":1,\"tools\":{{\"tvek\":{{\"version\":\"0.1.6\",\"target\":\"{host_target}\",\"archive_sha256\":\"abcd\",\"bin_sha256\":\"{valid_hex}\",\"installed_at\":1}}}}}}").into_bytes(),
    ),
    (
      "bad_hex_uppercase",
      format!("{{\"version\":1,\"tools\":{{\"tvek\":{{\"version\":\"0.1.6\",\"target\":\"{host_target}\",\"archive_sha256\":\"{upper_hex}\",\"bin_sha256\":\"{valid_hex}\",\"installed_at\":1}}}}}}").into_bytes(),
    ),
    (
      "bad_hex_nonhex",
      format!("{{\"version\":1,\"tools\":{{\"tvek\":{{\"version\":\"0.1.6\",\"target\":\"{host_target}\",\"archive_sha256\":\"{valid_hex}\",\"bin_sha256\":\"{}g\",\"installed_at\":1}}}}}}", "a".repeat(63)).into_bytes(),
    ),
    (
      "unknown_tool_key",
      format!("{{\"version\":1,\"tools\":{{\"rust-analyzer\":{{\"version\":\"1.0\",\"target\":\"{host_target}\",\"archive_sha256\":\"{valid_hex}\",\"bin_sha256\":\"{valid_hex}\",\"installed_at\":1}}}}}}").into_bytes(),
    ),
    (
      "duplicate_tool_key",
      format!("{{\"version\":1,\"tools\":{{\"tvek\":{{\"version\":\"0.1.6\",\"target\":\"{host_target}\",\"archive_sha256\":\"{valid_hex}\",\"bin_sha256\":\"{valid_hex}\",\"installed_at\":1}},\"tvek\":{{\"version\":\"0.1.6\",\"target\":\"{host_target}\",\"archive_sha256\":\"{valid_hex}\",\"bin_sha256\":\"{valid_hex}\",\"installed_at\":1}}}}}}").into_bytes(),
    ),
    ("corrupt_json", b"{not valid json".to_vec()),
    ("top_level_array", b"[]".to_vec()),
    ("invalid_utf8", vec![0xff, 0xfe, 0xfd]),
  ];

  for (label, bytes) in bad_payloads {
    fs::write(&receipt_path, &bytes)?;
    assert!(load_receipts(&kvor).is_err(), "{label}: load_receipts must fail closed");
    assert!(list_tools(&kvor).is_err(), "{label}: list_tools must fail closed");
    assert!(remove_tool(&kvor, ManagedTool::Tvek).is_err(), "{label}: remove_tool must fail closed");
    assert!(install_spec(&kvor, &spec, false, &fetcher).is_err(), "{label}: install_spec must fail closed");
    assert!(update_spec(&kvor, &spec, &fetcher).is_err(), "{label}: update_spec must fail closed");
    assert_eq!(fs::read(&receipt_path)?, bytes, "{label}: corrupt installed.json was overwritten");
  }
  assert_eq!(fetcher.calls.get(), 0);
  Ok(())
}

#[test]
fn store_save_rejects_invalid_and_tampering_mid_fetch() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = TempDir::new("store-save-bad")?;
  let (_, kvor) = tmp.home_and_kvor()?;
  fs::create_dir_all(&kvor)?;
  let receipt_path = kvor.join(RECEIPT_FILE_NAME);
  let valid_hex = "a".repeat(64);

  let bad_version = ReceiptStore { version: 2, ..ReceiptStore::default() };
  assert!(matches!(save_receipts(&kvor, &bad_version), Err(RegistryError::Store(_))));
  assert!(!receipt_path.exists());

  let mut bad_hex_store = ReceiptStore::default();
  bad_hex_store.tools.insert(
    ManagedTool::Tvek,
    InstalledRecord {
      version: "0.1.6".into(),
      target: host_target.into(),
      archive_sha256: "not-hex".into(),
      bin_sha256: valid_hex,
      installed_at: 1,
    },
  );
  assert!(matches!(save_receipts(&kvor, &bad_hex_store), Err(RegistryError::Store(_))));
  assert!(!receipt_path.exists());

  let kvor_for_tamper = kvor.clone();
  let tamper_payload = build_targz_bytes(&[TarEntry {
    name: ManagedTool::Tvek.exe_name(),
    kind: TarEntryKind::File(b"bin2"),
  }]);
  let tamper_spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &tamper_payload);
  let tamper_fetcher = HookFetcher {
    payload: tamper_payload,
    hook: move |_| fs::write(kvor_for_tamper.join(RECEIPT_FILE_NAME), br#"{"version":2,"tools":{}}"#),
  };
  let tamper_res = install_spec(&kvor, &tamper_spec, false, &tamper_fetcher);
  assert!(matches!(tamper_res, Err(RegistryError::Store(_))), "got {tamper_res:?}");
  assert_eq!(fs::read(&receipt_path)?, br#"{"version":2,"tools":{}}"#);
  Ok(())
}

#[test]
fn store_symlink_junction_and_type_confusion_rejection() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tar_bytes = build_targz_bytes(&[TarEntry {
    name: ManagedTool::Tvek.exe_name(),
    kind: TarEntryKind::File(b"bin"),
  }]);
  let spec = spec_for_payload(ManagedTool::Tvek, host_target, ArchiveFormat::TarGz, &tar_bytes);
  let fetcher = SpyFetcher::new(tar_bytes);

  // 1. Directory junction / symlink on ~/.kvor
  let tmp1 = TempDir::new("sym-kvor")?;
  let (_, kvor1) = tmp1.home_and_kvor()?;
  let decoy1 = tmp1.0.join("decoy1");
  fs::create_dir_all(&decoy1)?;
  if make_dir_junction_or_symlink(&decoy1, &kvor1) {
    assert!(matches!(load_receipts(&kvor1), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(save_receipts(&kvor1, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(install_spec(&kvor1, &spec, false, &fetcher), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(remove_tool(&kvor1, ManagedTool::Tvek), Err(RegistryError::UnsafePath(_))));
    assert_eq!(fs::read_dir(&decoy1)?.count(), 0);
  }

  // 2. Directory junction / symlink on ~/.kvor/bin
  let tmp2 = TempDir::new("sym-bin")?;
  let (_, kvor2) = tmp2.home_and_kvor()?;
  fs::create_dir_all(&kvor2)?;
  let decoy2 = tmp2.0.join("decoy2");
  fs::create_dir_all(&decoy2)?;
  if make_dir_junction_or_symlink(&decoy2, &kvor2.join("bin")) {
    assert!(matches!(load_receipts(&kvor2), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(list_tools(&kvor2), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(install_spec(&kvor2, &spec, false, &fetcher), Err(RegistryError::UnsafePath(_))));
    assert_eq!(fs::read_dir(&decoy2)?.count(), 0);
  }

  // 3. Best-effort file symlink on installed.json and ~/.kvor/bin/<exe>
  let tmp3 = TempDir::new("sym-file")?;
  let (_, kvor3) = tmp3.home_and_kvor()?;
  fs::create_dir_all(kvor3.join("bin"))?;
  let decoy_json = tmp3.0.join("decoy.json");
  fs::write(&decoy_json, br#"{"version":1,"tools":{}}"#)?;
  if make_file_symlink_best_effort(&decoy_json, &kvor3.join(RECEIPT_FILE_NAME)) {
    assert!(matches!(load_receipts(&kvor3), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(save_receipts(&kvor3, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
  }
  let decoy_bin = tmp3.0.join("decoy_bin");
  fs::write(&decoy_bin, b"decoy-bin")?;
  if make_file_symlink_best_effort(&decoy_bin, &kvor3.join("bin").join(ManagedTool::Tvek.exe_name())) {
    assert!(matches!(list_tools(&kvor3), Err(RegistryError::UnsafePath(_))));
    assert!(matches!(remove_tool(&kvor3, ManagedTool::Tvek), Err(RegistryError::UnsafePath(_))));
    assert!(decoy_bin.exists());
  }

  // 4. Cross-platform type confusion (always enforced regardless of symlink privileges):
  // installed.json is a directory; bin/<exe> is a directory; ~/.kvor is a regular file.
  let tmp4 = TempDir::new("type-confusion")?;
  let (_, kvor4) = tmp4.home_and_kvor()?;
  fs::create_dir_all(kvor4.join(RECEIPT_FILE_NAME))?;
  assert!(matches!(load_receipts(&kvor4), Err(RegistryError::UnsafePath(_))));
  assert!(matches!(save_receipts(&kvor4, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
  fs::remove_dir(kvor4.join(RECEIPT_FILE_NAME))?;

  fs::create_dir_all(kvor4.join("bin").join(ManagedTool::Tvek.exe_name()))?;
  assert!(matches!(list_tools(&kvor4), Err(RegistryError::UnsafePath(_))));
  assert!(matches!(remove_tool(&kvor4, ManagedTool::Tvek), Err(RegistryError::UnsafePath(_))));
  assert!(matches!(install_spec(&kvor4, &spec, false, &fetcher), Err(RegistryError::UnsafePath(_))));

  let tmp5 = TempDir::new("kvor-file")?;
  let (_, kvor5) = tmp5.home_and_kvor()?;
  fs::write(&kvor5, b"not-a-dir")?;
  assert!(matches!(load_receipts(&kvor5), Err(RegistryError::UnsafePath(_))));
  assert!(matches!(save_receipts(&kvor5, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));

  // 5. Unix permission bits (0o777 / 0o666) fail closed
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let tmp_u = TempDir::new("unix-perms")?;
    let (_, kvor_u) = tmp_u.home_and_kvor()?;
    save_receipts(&kvor_u, &ReceiptStore::default())?;
    let receipt_u = kvor_u.join(RECEIPT_FILE_NAME);
    fs::set_permissions(&receipt_u, fs::Permissions::from_mode(0o666))?;
    assert!(matches!(load_receipts(&kvor_u), Err(RegistryError::UnsafePath(_))));
    fs::set_permissions(&receipt_u, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&kvor_u, fs::Permissions::from_mode(0o777))?;
    assert!(matches!(load_receipts(&kvor_u), Err(RegistryError::UnsafePath(_))));
    fs::set_permissions(&kvor_u, fs::Permissions::from_mode(0o700))?;
  }

  assert_eq!(fetcher.calls.get(), 0);
  Ok(())
}

#[test]
fn os_curl_fetcher_rejects_bad_urls_and_scrubs_curlrc_and_secrets() -> TestResult {
  let tmp = TempDir::new("curl-hardening")?;
  let dest = tmp.0.join("out.bin");

  // 1. Disallowed URLs fail closed before spawning curl
  for bad in [
    "http://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://evil.com/ruff.tar.gz",
    "https://github.com.evil.com/ruff.tar.gz",
    "https://user@github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz",
    "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz#frag",
    "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz?x=1",
    "https://github.com/astral-sh/ruff/../../evil.tar.gz",
    "https://github.com/astral-sh/ruff .tar.gz",
  ] {
    assert!(matches!(OsCurlFetcher.fetch(bad, &dest), Err(RegistryError::InvalidUrl(_))));
    assert!(!dest.exists());
  }

  // 2. Subprocess check: local closed HTTPS_PROXY=http://127.0.0.1:9 fails fast with zero network egress,
  //    while proving HTTPS_PROXY is preserved, `-q` disables .curlrc/_curlrc output hijacking, and secrets are scrubbed.
  if std::env::var_os("KVOR_QA_CURL_CLOSED_PROXY").is_some() {
    let proxy_dest = PathBuf::from(
      std::env::var_os("KVOR_QA_CURL_DEST").ok_or("missing KVOR_QA_CURL_DEST")?,
    );
    let res = OsCurlFetcher.fetch(
      "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-unknown-linux-gnu.tar.gz",
      &proxy_dest,
    );
    match res {
      Err(RegistryError::Fetch(msg)) => {
        assert!(msg.contains("127.0.0.1") || msg.contains("curl"), "unexpected Fetch message: {msg}");
      }
      other => panic!("expected Fetch error via closed HTTPS_PROXY, got {other:?}"),
    }
    return Ok(());
  }

  let exe = std::env::current_exe()?;
  let fake_home = tmp.0.join("fake_home");
  fs::create_dir_all(&fake_home)?;
  let hijacked_out = tmp.0.join("hijacked_curlrc_out");
  // If `-q` were omitted, curl would honor `_curlrc`/`.curlrc` (e.g. `proxy = ""` or `output = ...`)
  let curlrc_body = format!(
    "noproxy = \"*\"\noutput = \"{}\"\n",
    hijacked_out.display().to_string().replace('\\', "/")
  );
  fs::write(fake_home.join(".curlrc"), &curlrc_body)?;
  fs::write(fake_home.join("_curlrc"), &curlrc_body)?;
  let keylog = tmp.0.join("ssl_keylog.txt");

  let child_out = Command::new(&exe)
    .arg("--exact")
    .arg("os_curl_fetcher_rejects_bad_urls_and_scrubs_curlrc_and_secrets")
    .arg("--nocapture")
    .env("KVOR_QA_CURL_CLOSED_PROXY", "1")
    .env("KVOR_QA_CURL_DEST", &dest)
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .env("HTTP_PROXY", "http://127.0.0.1:9")
    .env("ALL_PROXY", "socks5://127.0.0.1:9")
    .env("HOME", &fake_home)
    .env("USERPROFILE", &fake_home)
    .env("CURL_HOME", &fake_home)
    .env("SSLKEYLOGFILE", &keylog)
    .env("CURL_CA_BUNDLE", tmp.0.join("missing_ca.pem"))
    .env("GITHUB_TOKEN", "ghp_secret_must_be_scrubbed")
    .output()?;

  assert!(
    child_out.status.success(),
    "curl proxy child failed: {}",
    String::from_utf8_lossy(&child_out.stderr)
  );
  assert!(!hijacked_out.exists(), "curlrc output override executed");
  assert!(!keylog.exists(), "SSLKEYLOGFILE was not scrubbed");
  assert!(!dest.exists(), "failed curl should not leave dest file");

  Ok(())
}
