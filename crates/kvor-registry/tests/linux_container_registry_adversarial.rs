#![forbid(unsafe_code)]

use kvor_registry::{
  ArchiveFormat, ArtifactSpec, Fetcher, MAX_PROC_STATUS_BYTES, MAX_TAR_ENTRIES, ManagedTool,
  RegistryError, TargetTriple, install_spec, install_tool_for_target, list_tools,
  lookup_artifact_for_target, parse_elf64_interp, parse_proc_status_ids, remove_tool,
  resolve_kvor_dir_with_platform, sha256_bytes, to_hex, update_all,
};
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-lcs-reg-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("home"))?;
    Ok(Self(dir))
  }

  fn kvor_dir(&self) -> PathBuf {
    self.0.join("home").join(".kvor")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct SpyFetcher {
  payload: Vec<u8>,
  calls: Cell<usize>,
}

impl Fetcher for SpyFetcher {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    self.calls.set(self.calls.get() + 1);
    fs::write(dest, &self.payload)?;
    Ok(())
  }
}

fn put_u16(buf: &mut [u8], off: usize, v: u16, is_le: bool) {
  let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
  buf[off..off + 2].copy_from_slice(&b);
}

fn put_u32(buf: &mut [u8], off: usize, v: u32, is_le: bool) {
  let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
  buf[off..off + 4].copy_from_slice(&b);
}

fn put_u64(buf: &mut [u8], off: usize, v: u64, is_le: bool) {
  let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
  buf[off..off + 8].copy_from_slice(&b);
}

fn make_elf64(
  is_le: bool,
  e_phentsize: u16,
  phdr_types: &[u32],
  interp_idx: Option<usize>,
  interp: &[u8],
) -> Vec<u8> {
  let ph_off = 64usize;
  let ph_table_len = usize::from(e_phentsize) * phdr_types.len();
  let interp_off = ph_off + ph_table_len;
  let mut img = vec![0u8; interp_off + interp.len()];
  img[0..4].copy_from_slice(b"\x7fELF");
  img[4] = 2; // ELFCLASS64
  img[5] = if is_le { 1 } else { 2 };
  put_u64(&mut img, 32, ph_off as u64, is_le);
  put_u16(&mut img, 54, e_phentsize, is_le);
  put_u16(&mut img, 56, u16::try_from(phdr_types.len()).unwrap_or(0), is_le);
  for (idx, &ptype) in phdr_types.iter().enumerate() {
    let base = ph_off + idx * usize::from(e_phentsize);
    put_u32(&mut img, base, ptype, is_le);
    if interp_idx == Some(idx) {
      put_u64(&mut img, base + 8, interp_off as u64, is_le);
      put_u64(&mut img, base + 32, interp.len() as u64, is_le);
    }
  }
  img[interp_off..].copy_from_slice(interp);
  img
}

/// Builds a minimal POSIX ustar tar archive (uncompressed; accepted by bsdtar/GNU tar with `-tvf` via `Zip` format).
fn tar_append_entry(archive: &mut Vec<u8>, name: &str, typeflag: u8, linkname: &str, data: &[u8]) {
  let mut hdr = [0u8; 512];
  let nb = name.as_bytes();
  hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
  hdr[100..108].copy_from_slice(b"0000755\0");
  hdr[108..116].copy_from_slice(b"0000000\0");
  hdr[116..124].copy_from_slice(b"0000000\0");
  let size_oct = format!("{:011o}\0", data.len());
  hdr[124..136].copy_from_slice(size_oct.as_bytes());
  hdr[136..148].copy_from_slice(b"14700000000\0");
  hdr[148..156].copy_from_slice(b"        ");
  hdr[156] = typeflag;
  let lb = linkname.as_bytes();
  hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
  hdr[257..263].copy_from_slice(b"ustar\0");
  hdr[263..265].copy_from_slice(b"00");
  hdr[265..269].copy_from_slice(b"root");
  hdr[297..301].copy_from_slice(b"root");
  let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
  let chk_oct = format!("{chksum:06o}\0 ");
  hdr[148..156].copy_from_slice(chk_oct.as_bytes());
  archive.extend_from_slice(&hdr);
  if !data.is_empty() {
    archive.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
      archive.resize(archive.len() + (512 - rem), 0);
    }
  }
}

fn finish_tar(mut archive: Vec<u8>) -> Vec<u8> {
  archive.resize(archive.len() + 1024, 0);
  archive
}

#[test]
fn elf64_interp_parser_adversarial_boundaries_and_fuzz() {
  // Valid LE & BE musl/glibc at non-zero phdr index and larger e_phentsize (64).
  let ok_le = make_elf64(true, 64, &[1, 3], Some(1), b"/lib/ld-musl-x86_64.so.1\0");
  assert_eq!(parse_elf64_interp(&ok_le).as_deref(), Some("/lib/ld-musl-x86_64.so.1"));

  let be_elf = make_elf64(false, 56, &[1, 2, 3], Some(2), b"/lib64/ld-linux-x86-64.so.2\0");
  assert_eq!(parse_elf64_interp(&be_elf).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));

  // Exact index 127 (last allowed within ELF64_MAX_PHDRS = 128) succeeds; index 128 is ignored (None).
  let mut types_128 = vec![1u32; 128];
  types_128[127] = 3;
  let at_127 = make_elf64(true, 56, &types_128, Some(127), b"/lib/ld-musl-aarch64.so.1\0");
  assert_eq!(parse_elf64_interp(&at_127).as_deref(), Some("/lib/ld-musl-aarch64.so.1"));

  let mut types_129 = vec![1u32; 129];
  types_129[128] = 3;
  let at_128 = make_elf64(true, 56, &types_129, Some(128), b"/lib/ld-musl-aarch64.so.1\0");
  assert_eq!(parse_elf64_interp(&at_128), None);

  // Every truncated prefix 0..64 returns None cleanly.
  for len in 0..64 {
    assert_eq!(parse_elf64_interp(&ok_le[..len]), None, "len={len}");
  }

  // Bad EI_CLASS, EI_DATA, e_phentsize bounds, e_phnum == 0.
  for (off, val) in [(0, b'X'), (4, 1), (4, 0), (5, 0), (5, 3), (5, 255)] {
    let mut bad = ok_le.clone();
    bad[off] = val;
    assert_eq!(parse_elf64_interp(&bad), None);
  }
  for bad_entsize in [0u16, 1, 55, 4097, u16::MAX] {
    let mut bad = ok_le.clone();
    put_u16(&mut bad, 54, bad_entsize, true);
    assert_eq!(parse_elf64_interp(&bad), None);
  }
  let mut zero_phnum = ok_le.clone();
  put_u16(&mut zero_phnum, 56, 0, true);
  assert_eq!(parse_elf64_interp(&zero_phnum), None);

  // Integer overflow cases for e_phoff, p_offset, p_filesz.
  for bad_phoff in [u64::MAX, u64::MAX - 55, i64::MAX as u64 + 1] {
    let mut bad = ok_le.clone();
    put_u64(&mut bad, 32, bad_phoff, true);
    assert_eq!(parse_elf64_interp(&bad), None);
  }
  let mut bad_p_off = make_elf64(true, 56, &[3], Some(0), b"/lib/ld-musl.so.1\0");
  for bad_off in [u64::MAX, u64::MAX - 4, bad_p_off.len() as u64] {
    put_u64(&mut bad_p_off, 64 + 8, bad_off, true);
    assert_eq!(parse_elf64_interp(&bad_p_off), None);
  }
  for bad_sz in [0u64, 257, u64::MAX] {
    let mut bad = make_elf64(true, 56, &[3], Some(0), &[b'a'; 257]);
    put_u64(&mut bad, 64 + 32, bad_sz, true);
    assert_eq!(parse_elf64_interp(&bad), None);
  }

  // Exact 256-byte interpreter with trailing NUL succeeds.
  let mut interp_256 = vec![b'a'; 255];
  interp_256.push(0);
  let ok_256 = make_elf64(true, 56, &[3], Some(0), &interp_256);
  assert_eq!(parse_elf64_interp(&ok_256).map(|s| s.len()), Some(255));

  // Missing NUL terminator in PT_INTERP must be rejected (ELF gABI requires NUL-terminated path).
  let no_nul = make_elf64(true, 56, &[3], Some(0), b"/lib/ld-musl-x86_64.so.1");
  assert_eq!(
    parse_elf64_interp(&no_nul),
    None,
    "ELF64 PT_INTERP without NUL terminator should be rejected"
  );

  // Empty string, control chars, invalid UTF-8 rejected.
  assert_eq!(parse_elf64_interp(&make_elf64(true, 56, &[3], Some(0), b"\0")), None);
  assert_eq!(parse_elf64_interp(&make_elf64(true, 56, &[3], Some(0), b"/lib/ld\x1b-musl\0")), None);
  assert_eq!(parse_elf64_interp(&make_elf64(true, 56, &[3], Some(0), b"/lib/\xff\xfe\0")), None);

  // Deterministic xorshift64 mutation fuzz (zero panics).
  let mut state = 0x9E37_79B9_7F4A_7C15_u64;
  let mut next_u64 = || {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
  };
  for _ in 0..5_000 {
    let mut buf = ok_le.clone();
    let muts = (next_u64() % 8) + 1;
    for _ in 0..muts {
      let idx = usize::try_from(next_u64() % (buf.len() as u64)).unwrap_or(0);
      buf[idx] = u8::try_from(next_u64() & 0xFF).unwrap_or(0);
    }
    let cut = usize::try_from(next_u64() % (buf.len() as u64 + 1)).unwrap_or(buf.len());
    let _ = parse_elf64_interp(&buf[..cut]);
  }
}

#[test]
fn target_triples_and_all_musl_tools_fail_closed() -> TestResult {
  let tmp = Tmp::new("musl")?;
  let kvor = tmp.kvor_dir();
  let fetcher = SpyFetcher { payload: Vec::new(), calls: Cell::new(0) };

  for triple in TargetTriple::ALL {
    assert_eq!(TargetTriple::parse(triple.as_str()), Some(triple));
    let expected_musl = triple.as_str().ends_with("-musl");
    assert_eq!(triple.is_musl(), expected_musl);
  }
  for bad in ["", "x86_64-unknown-linux-musl\n", "x86_64-unknown-linux-musl ", "X86_64-UNKNOWN-LINUX-GNU", "../evil", "https://evil.com"] {
    assert_eq!(TargetTriple::parse(bad), None, "must reject target {bad:?}");
  }

  let pinned_musl = [
    (ManagedTool::Tvek, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Svol, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Svol, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Ruff, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Ruff, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Ty, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Ty, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Biome, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Biome, TargetTriple::X86_64UnknownLinuxMusl),
  ];
  for (tool, musl) in pinned_musl {
    assert!(
      lookup_artifact_for_target(tool, musl).is_ok(),
      "expected verified musl pin for ({tool:?}, {musl:?})"
    );
  }
  for (tool, musl) in [
    (ManagedTool::Tvek, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::Aarch64UnknownLinuxMusl),
  ] {
    assert!(matches!(
      lookup_artifact_for_target(tool, musl),
      Err(RegistryError::UnsupportedTargetLibc { tool: t, target }) if t == tool && target == musl.as_str()
    ));
    assert!(matches!(
      install_tool_for_target(&kvor, tool, musl, false, &fetcher),
      Err(RegistryError::UnsupportedTargetLibc { tool: t, target }) if t == tool && target == musl.as_str()
    ));
  }
  assert_eq!(fetcher.calls.get(), 0, "musl fail-closed must never invoke fetcher");
  Ok(())
}

#[test]
fn store_ignores_staging_dirs_and_validates_proc_status_and_kvor_home() -> TestResult {
  let tmp = Tmp::new("staging")?;
  let kvor = tmp.kvor_dir();
  let staging_out = kvor.join("bin").join(".staging-999-123-0").join("out");
  fs::create_dir_all(&staging_out)?;
  for tool in ManagedTool::ALL {
    fs::write(staging_out.join(tool.exe_name()), b"decoy-staged")?;
  }

  let listed = list_tools(&kvor)?;
  assert_eq!(listed.len(), ManagedTool::ALL.len());
  for entry in listed {
    assert_eq!(entry.status, kvor_registry::ToolStatus::Missing, "tool {:?} must stay missing", entry.tool);
    assert!(entry.executable.is_none());
  }
  let fetcher = SpyFetcher { payload: Vec::new(), calls: Cell::new(0) };
  assert_eq!(update_all(&kvor, &fetcher)?, [] as [kvor_registry::InstallResult; 0]);
  assert_eq!(fetcher.calls.get(), 0);
  assert!(!remove_tool(&kvor, ManagedTool::Ruff)?.removed_binary);

  // Proc status boundary parity.
  assert_eq!(parse_proc_status_ids("Uid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\n"), Some((2, 6)));
  assert_eq!(parse_proc_status_ids(&"x".repeat(MAX_PROC_STATUS_BYTES + 1)), None);
  assert_eq!(parse_proc_status_ids("Uid:\t1\t4294967296\nGid:\t1\t2\n"), None);

  // Invalid KVOR_HOME with control chars (C0/DEL/C1) and interior/trailing `/./` segments must be rejected in kvor-registry too.
  let h = tmp.0.join("home");
  for bad_val in [
    format!("{}/kvor\nbad", tmp.0.display()),
    format!("{}/kvor\x7fbad", tmp.0.display()),
    format!("{}/kvor\u{0085}bad", tmp.0.display()),
    format!("{}/./kvor", tmp.0.display()),
    format!("{}/kvor/.", tmp.0.display()),
    format!(r"{}\.\kvor", tmp.0.display()),
    format!("{}/trusted-workspaces.json", tmp.0.display()),
    format!("{}/installed.json", tmp.0.display()),
    r"\\192.0.2.9\share\kvor".to_owned(),
    r"/\192.0.2.9\share\kvor".to_owned(),
    r"\/192.0.2.9\share\kvor".to_owned(),
    r"\\?\UNC\192.0.2.9\share\kvor".to_owned(),
    r"\\attacker\share\kvor".to_owned(),
    r"\\.\pipe\kvor".to_owned(),
    r"\??\C:\kvor".to_owned(),
    r"C:\CON".to_owned(),
  ] {
    let m: HashMap<String, OsString> = [
      ("KVOR_HOME".to_owned(), OsString::from(&bad_val)),
      ("HOME".to_owned(), h.as_os_str().to_os_string()),
    ]
    .into_iter()
    .collect();
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), false).is_none(),
      "registry resolver must reject KVOR_HOME={bad_val:?}"
    );
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), true).is_none(),
      "registry resolver must reject KVOR_HOME={bad_val:?} on windows"
    );
  }
  Ok(())
}

#[test]
fn real_tar_archive_preflight_blocks_zip_slip_links_devices_and_entry_overflow() -> TestResult {
  let Some(host_target) = kvor_registry::current_target() else {
    return Ok(());
  };
  let tmp = Tmp::new("mal-tar")?;
  let kvor = tmp.kvor_dir();
  let exe = ManagedTool::Ruff.exe_name();

  let build_spec = |bytes: &[u8]| -> ArtifactSpec {
    let sha: &'static str = to_hex(&sha256_bytes(bytes)).leak();
    ArtifactSpec {
      tool: ManagedTool::Ruff,
      version: ManagedTool::Ruff.pinned_version(),
      target: host_target,
      // ArchiveFormat::Zip invokes `tar -tvf` (no `-z`), which parses uncompressed ustar archives across bsdtar/GNU/BusyBox tar.
      format: ArchiveFormat::Zip,
      url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.zip",
      sha256: sha,
    }
  };

  // 1. Zip-Slip (`../evil`)
  let mut slip = Vec::new();
  tar_append_entry(&mut slip, "../evil.txt", b'0', "", b"boom");
  tar_append_entry(&mut slip, exe, b'0', "", b"bin");
  let slip = finish_tar(slip);

  // 2. Absolute path (`/tmp/evil`)
  let mut abs_tar = Vec::new();
  tar_append_entry(&mut abs_tar, "/tmp/evil.txt", b'0', "", b"boom");
  tar_append_entry(&mut abs_tar, exe, b'0', "", b"bin");
  let abs_tar = finish_tar(abs_tar);

  // 3. Symlink (`typeflag = b'2'`)
  let mut sym_tar = Vec::new();
  tar_append_entry(&mut sym_tar, "escape", b'2', "/etc/passwd", &[]);
  tar_append_entry(&mut sym_tar, exe, b'0', "", b"bin");
  let sym_tar = finish_tar(sym_tar);

  // 4. Hardlink (`typeflag = b'1'`)
  let mut hard_tar = Vec::new();
  tar_append_entry(&mut hard_tar, exe, b'0', "", b"bin");
  tar_append_entry(&mut hard_tar, "hard", b'1', exe, &[]);
  let hard_tar = finish_tar(hard_tar);

  // 5. Entry count overflow (`MAX_TAR_ENTRIES + 1 = 257`)
  let mut many_tar = Vec::new();
  for i in 0..MAX_TAR_ENTRIES {
    tar_append_entry(&mut many_tar, &format!("f{i}.txt"), b'0', "", b"x");
  }
  tar_append_entry(&mut many_tar, exe, b'0', "", b"bin");
  let many_tar = finish_tar(many_tar);

  for (label, archive) in [
    ("zip-slip", slip),
    ("absolute", abs_tar),
    ("symlink", sym_tar),
    ("hardlink", hard_tar),
    ("entry-overflow", many_tar),
  ] {
    let spec = build_spec(&archive);
    let fetcher = SpyFetcher { payload: archive, calls: Cell::new(0) };
    let res = install_spec(&kvor, &spec, false, &fetcher);
    assert!(
      matches!(res, Err(RegistryError::ArchiveAudit(_))),
      "{label} archive must fail ArchiveAudit, got {res:?}"
    );
    assert!(!kvor.join("bin").join(exe).exists(), "{label} must not install binary");
  }

  // Ensure zero leftover staging dirs.
  let bin_dir = kvor.join("bin");
  if bin_dir.exists() {
    for entry in fs::read_dir(&bin_dir)? {
      let name = entry?.file_name().to_string_lossy().into_owned();
      assert!(!name.starts_with(".staging-"), "leaked staging dir {name}");
    }
  }
  Ok(())
}

#[cfg(unix)]
#[test]
fn unix_store_permissions_fail_closed_and_linux_euid_allows_temp_parent() -> TestResult {
  use kvor_registry::{ReceiptStore, load_receipts, save_receipts};
  use std::os::unix::fs::PermissionsExt;

  let tmp = Tmp::new("unix-store")?;
  let kvor = tmp.kvor_dir();
  save_receipts(&kvor, &ReceiptStore::default())?;
  assert_eq!(load_receipts(&kvor)?.tools, std::collections::BTreeMap::new());

  fs::set_permissions(&kvor, fs::Permissions::from_mode(0o775))?;
  assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));
  fs::set_permissions(&kvor, fs::Permissions::from_mode(0o700))?;
  fs::set_permissions(kvor.join("installed.json"), fs::Permissions::from_mode(0o664))?;
  assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));

  #[cfg(target_os = "linux")]
  {
    let direct_tmp_kvor = std::env::temp_dir().join(format!(
      "qa-lcs-reg-euid-{}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&direct_tmp_kvor);
    save_receipts(&direct_tmp_kvor, &ReceiptStore::default())?;
    let loaded = load_receipts(&direct_tmp_kvor);
    let _ = fs::remove_dir_all(&direct_tmp_kvor);
    assert_eq!(loaded?.tools, std::collections::BTreeMap::new());
  }
  Ok(())
}
