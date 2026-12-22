#![forbid(unsafe_code)]

use kvor_registry::{
  ArchiveFormat, ArtifactSpec, Fetcher, MAX_ARCHIVE_BYTES, ManagedTool, RegistryError,
  current_target, install_spec, sha256_bytes, to_hex,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-v011-reg-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct BytesFetcher(Vec<u8>);

impl Fetcher for BytesFetcher {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    fs::write(dest, &self.0)?;
    Ok(())
  }
}

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_lf(path: &Path) -> io::Result<String> {
  Ok(fs::read_to_string(path)?.replace("\r\n", "\n"))
}

fn build_ustar_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
  let mut out = Vec::new();
  for &(name, data) in entries {
    let mut hdr = [0u8; 512];
    let name_bytes = name.as_bytes();
    hdr[..name_bytes.len().min(100)].copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
    hdr[100..108].copy_from_slice(b"0000755\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let sum_oct = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(sum_oct.as_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
      out.resize(out.len() + (512 - rem), 0);
    }
  }
  out.resize(out.len() + 1024, 0);
  out
}

fn spec_for_tar(target: &'static str, sha: &'static str) -> ArtifactSpec {
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: ManagedTool::Ruff.pinned_version(),
    target,
    // `ArchiveFormat::Zip` invokes `tar -tvf` (reads uncompressed ustar tar across GNU tar, BusyBox tar, and bsdtar).
    format: ArchiveFormat::Zip,
    url: "https://github.com/astral-sh/ruff/releases/download/0.11.0/ruff.tar",
    sha256: sha,
  }
}

#[test]
fn tar_preflight_rejects_leading_slash_traversal_and_entry_overflow() -> TestResult {
  let Some(target) = current_target() else {
    return Ok(());
  };
  let tmp = Tmp::new("tar-audit")?;
  let kvor_dir = tmp.0.join(".kvor");
  let exe = ManagedTool::Ruff.exe_name();

  // 1. Absolute path entry triggers either tar stderr "Removing leading" or absolute-entry audit.
  let abs_name = format!("/tmp/evil/{exe}");
  let abs_tar = build_ustar_archive(&[(abs_name.as_str(), b"stub-binary")]);
  let abs_sha: &'static str = to_hex(&sha256_bytes(&abs_tar)).leak();
  let err_abs = install_spec(&kvor_dir, &spec_for_tar(target, abs_sha), false, &BytesFetcher(abs_tar));
  assert!(
    matches!(err_abs, Err(RegistryError::ArchiveAudit(_))),
    "expected ArchiveAudit for absolute tar entry, got {err_abs:?}"
  );

  // 2. Parent traversal entry must fail closed with ArchiveAudit.
  let trav_name = format!("../escape/{exe}");
  let trav_tar = build_ustar_archive(&[(trav_name.as_str(), b"stub-binary")]);
  let trav_sha: &'static str = to_hex(&sha256_bytes(&trav_tar)).leak();
  let err_trav = install_spec(&kvor_dir, &spec_for_tar(target, trav_sha), false, &BytesFetcher(trav_tar));
  assert!(
    matches!(err_trav, Err(RegistryError::ArchiveAudit(_))),
    "expected ArchiveAudit for traversal tar entry, got {err_trav:?}"
  );

  // 3. > MAX_TAR_ENTRIES (256) archive fails closed.
  let names: Vec<String> = (0..260).map(|i| format!("pkg/f_{i:03}")).collect();
  let mut entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
  let bin_name = format!("pkg/{exe}");
  entries.push((bin_name.as_str(), b"stub-binary"));
  let flood_tar = build_ustar_archive(&entries);
  let flood_sha: &'static str = to_hex(&sha256_bytes(&flood_tar)).leak();
  let err_flood = install_spec(&kvor_dir, &spec_for_tar(target, flood_sha), false, &BytesFetcher(flood_tar));
  assert!(
    matches!(err_flood, Err(RegistryError::ArchiveAudit(_))),
    "expected ArchiveAudit for entry-count overflow tar, got {err_flood:?}"
  );

  assert!(!kvor_dir.join("bin").join(exe).exists());
  Ok(())
}

#[test]
fn install_sh_sentinel_newline_and_curl_max_filesize_contract() -> TestResult {
  let root = repo_root();
  let install_sh = read_lf(&root.join("scripts/install.sh"))?;
  assert_eq!(MAX_ARCHIVE_BYTES, 262_144_000);
  assert!(install_sh.contains("--max-filesize 262144000"));
  assert!(install_sh.contains("--proto '=https' --tlsv1.2 --proto-redir '=https'"));
  assert!(install_sh.contains("tr -dc '\\000-\\037\\177'; printf x"));
  assert!(install_sh.contains("[ \"${bad_ctrl}\" != \"x\" ]"));
  assert!(install_sh.contains("*/../*|*/./*"));

  // Extract validate_install_dir and run it directly on Unix (Linux/macOS/Alpine CI).
  // Windows MSYS2 sh.exe performs path conversion/CRLF handling unsuitable for POSIX shell checks.
  #[cfg(unix)]
  {
    let fn_start = install_sh.find("validate_install_dir() {").ok_or("missing validate_install_dir")?;
    let fn_end = install_sh[fn_start..].find("\n}\n").ok_or("missing validate_install_dir end")? + fn_start + 3;
    let snippet = format!(
      "set -eu\ndie() {{ printf '%s\\n' \"$1\" >&2; exit 1; }}\n{}\nvalidate_install_dir \"$1\"\n",
      &install_sh[fn_start..fn_end]
    );

    let ok_out = Command::new("sh").args(["-c", &snippet, "sh", "/tmp/kvor-ok/bin"]).output()?;
    assert!(ok_out.status.success(), "valid dir failed: {}", String::from_utf8_lossy(&ok_out.stderr));

    for bad in [
      "",
      "relative/bin",
      "/tmp/kvor/bin\n",
      "/tmp/kvor\n/bin",
      "/tmp/kvor\t/bin",
      "/tmp/kvor/../bin",
      "/tmp/kvor/./bin",
    ] {
      let out = Command::new("sh").args(["-c", &snippet, "sh", bad]).output()?;
      assert!(!out.status.success(), "validate_install_dir accepted bad input: {bad:?}");
    }
  }
  Ok(())
}
