#![forbid(unsafe_code)]

use kvor_registry::{
  ArchiveFormat, ArtifactSpec, Fetcher, InstallOutcome, InstalledRecord, MANIFEST,
  MAX_ARCHIVE_BYTES, MAX_BIN_BYTES, ManagedTool, RECEIPT_FILE_NAME, RegistryError, ToolStatus,
  current_target, install_spec, list_tools, load_receipts, lookup_artifact,
  lookup_current_artifact, remove_tool, save_receipts, sha256_bytes, to_hex, update_spec,
  validate_pinned_url,
};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s3-reg-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }

  fn kvor_dir(&self) -> io::Result<PathBuf> {
    let home = self.0.join("home");
    fs::create_dir_all(&home)?;
    Ok(home.join(".kvor"))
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
  hook: F,
  calls: Cell<usize>,
}

impl<F: Fn(&Path) -> io::Result<()>> Fetcher for HookFetcher<F> {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    self.calls.set(self.calls.get() + 1);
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

fn assert_clean_staging_only(kvor_dir: &Path) -> TestResult {
  if kvor_dir.exists() {
    for entry in fs::read_dir(kvor_dir)? {
      let name = entry?.file_name();
      let name_s = name.to_string_lossy();
      assert!(!name_s.starts_with(".staging-"), "leaked staging dir: {name_s}");
      assert!(!name_s.ends_with(".tmp"), "leaked temp file: {name_s}");
    }
  }
  Ok(())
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
#[allow(clippy::too_many_lines)]
fn manifest_45_entries_uniqueness_formats_and_parse_surface() -> TestResult {
  let core_targets = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
  ];
  let musl_targets = [
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
  ];
  let pinned_musl = [
    (ManagedTool::Tvek, "x86_64-unknown-linux-musl"),
    (ManagedTool::Svol, "aarch64-unknown-linux-musl"),
    (ManagedTool::Svol, "x86_64-unknown-linux-musl"),
    (ManagedTool::Ruff, "aarch64-unknown-linux-musl"),
    (ManagedTool::Ruff, "x86_64-unknown-linux-musl"),
    (ManagedTool::Ty, "aarch64-unknown-linux-musl"),
    (ManagedTool::Ty, "x86_64-unknown-linux-musl"),
    (ManagedTool::Biome, "aarch64-unknown-linux-musl"),
    (ManagedTool::Biome, "x86_64-unknown-linux-musl"),
  ];
  assert_eq!(ManagedTool::ALL.len(), 6);
  assert_eq!(MANIFEST.len(), 45);

  let mut pairs = BTreeSet::new();
  for spec in &MANIFEST {
    assert!(pairs.insert((spec.tool, spec.target)), "duplicate manifest entry: {:?}", (spec.tool, spec.target));
    assert!(
      core_targets.contains(&spec.target) || musl_targets.contains(&spec.target),
      "unexpected target: {}",
      spec.target
    );
    assert!(validate_pinned_url(spec.url).is_ok(), "invalid url: {}", spec.url);
    assert_eq!(spec.sha256.len(), 64);
    assert!(spec.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "bad sha256: {}", spec.sha256);
    assert_eq!(spec.version, spec.tool.pinned_version());
  }
  assert_eq!(pairs.len(), 45);

  for (tool, target) in pinned_musl {
    let spec = lookup_artifact(tool, target).ok_or("missing pinned musl entry")?;
    if tool == ManagedTool::Biome {
      assert_eq!(spec.format, ArchiveFormat::RawBinary);
      assert!(spec.url.ends_with("-musl"));
    } else {
      assert_eq!(spec.format, ArchiveFormat::TarGz);
      assert!(spec.url.ends_with(".tar.gz"));
    }
  }
  for unpinned in [
    (ManagedTool::Tvek, "aarch64-unknown-linux-musl"),
    (ManagedTool::Taplo, "aarch64-unknown-linux-musl"),
    (ManagedTool::Taplo, "x86_64-unknown-linux-musl"),
  ] {
    assert!(lookup_artifact(unpinned.0, unpinned.1).is_none(), "unexpected pin for {unpinned:?}");
  }

  for tool in ManagedTool::ALL {
    for target in core_targets {
      let spec = lookup_artifact(tool, target).ok_or("missing (tool, target)")?;
      let is_win = target.contains("windows");
      match (tool, is_win) {
        (ManagedTool::Biome, true) => {
          assert_eq!(spec.format, ArchiveFormat::RawBinary);
          assert!(
            std::path::Path::new(spec.url)
              .extension()
              .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
          );
        }
        (ManagedTool::Biome, false) => {
          assert_eq!(spec.format, ArchiveFormat::RawBinary);
          assert!(spec.url.contains("%40biomejs/biome%402.6.11"));
        }
        (ManagedTool::Taplo, false) => {
          assert_eq!(spec.format, ArchiveFormat::Gzip);
          assert!(
            std::path::Path::new(spec.url)
              .extension()
              .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
          );
        }
        (_, true) => {
          assert_eq!(spec.format, ArchiveFormat::Zip);
          assert!(
            std::path::Path::new(spec.url)
              .extension()
              .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
          );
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

  for (name, expected) in [
    ("tvek", ManagedTool::Tvek),
    ("svol", ManagedTool::Svol),
    ("ruff", ManagedTool::Ruff),
    ("ty", ManagedTool::Ty),
    ("biome", ManagedTool::Biome),
    ("taplo", ManagedTool::Taplo),
  ] {
    assert_eq!(ManagedTool::parse(name), Some(expected));
  }
  for bad in ["Biome", "TAPLO", "biome ", "taplo\0", "typescript-language-server", "svelteserver", "astro-ls"] {
    assert!(ManagedTool::parse(bad).is_none(), "unexpectedly parsed `{bad}`");
  }
  Ok(())
}

#[test]
fn validate_pinned_url_boundary_cases() {
  let valid_urls = [
    "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
    "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-win32-x64.exe",
    "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
    "https://GitHub.com/org/repo/releases/download/v1%40/tool%40",
    "https://github.com/%40scope/pkg/releases/tag%401.0.0/bin",
    "https://github.com/org/repo/.../tool",
  ];
  for url in valid_urls {
    assert!(validate_pinned_url(url).is_ok(), "rejected valid url: {url}");
  }

  let rejected_urls = [
    "http://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
    "HTTPS://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
    "ftp://github.com/org/repo/tool",
    "https://api.github.com/repos/org/repo/releases",
    "https://github.com./org/repo/tool",
    "https://github.com.evil.com/org/repo/tool",
    "https://evil.github.com/org/repo/tool",
    "https://raw.githubusercontent.com/org/repo/main/tool",
    "https://127.0.0.1/org/repo/tool",
    "https://[::1]/org/repo/tool",
    "https://user@github.com/org/repo/tool",
    "https://user%40github.com/org/repo/tool",
    "https://%40github.com/org/repo/tool",
    "https://github.com:443/org/repo/tool",
    "https://github.com:/org/repo/tool",
    "https://github.com/org/repo/tool?download=1",
    "https://github.com/org/repo/tool?",
    "https://github.com/org/repo/tool#frag",
    "https://github.com/org/repo/tool#",
    "https://github.com/org/repo\\tool",
    "https://github.com/.",
    "https://github.com/..",
    "https://github.com/./tool",
    "https://github.com/../tool",
    "https://github.com/org/./tool",
    "https://github.com/org/../tool",
    "https://github.com/org/tool/.",
    "https://github.com/org/tool/..",
    "https://github.com/org//tool",
    "https://github.com/org/tool/",
    "https://github.com/",
    "https://github.com",
    "https://github.com/org/%2e/tool",
    "https://github.com/org/%2E/tool",
    "https://github.com/org/%2e%2e/tool",
    "https://github.com/org/%2f/tool",
    "https://github.com/org/%2F/tool",
    "https://github.com/org/%5c/tool",
    "https://github.com/org/%5C/tool",
    "https://github.com/org/%00/tool",
    "https://github.com/org/%20/tool",
    "https://github.com/org/%25/tool",
    "https://github.com/org/%2540/tool",
    "https://github.com/org/%3f/tool",
    "https://github.com/org/%23/tool",
    "https://github.com/org/%3a/tool",
    "https://github.com/org/%41/tool",
    "https://github.com/org/%",
    "https://github.com/org/%4",
    "https://github.com/org/%%40",
    "https://github.com/org/%4%40",
    "https://github.com/org/tool%4",
    "https://github.com/org/tool%",
    "https://github.com/org/tool\x00",
    "https://github.com/org/tool\x7f",
    "https://github.com/org/tool ",
    "https://github.com/org/tool\t",
    "https://github.com/org/tool\u{202E}",
    "https://github.com/org/caf\u{00E9}",
  ];
  for url in rejected_urls {
    assert!(
      matches!(validate_pinned_url(url), Err(RegistryError::InvalidUrl(_))),
      "accepted unsafe url: {url:?}"
    );
  }
}

#[test]
fn validate_pinned_url_deterministic_fuzz() {
  // Deterministic PRNG fuzz over percent-escapes and segment/authority mutations
  let mut state = 0x9e37_79b9_7f4a_7c15_u64;
  let mut next_u64 = || {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
  };
  let hex = b"0123456789abcdefABCDEF";
  for _ in 0..512 {
    let hi = hex[usize::try_from(next_u64() % 22).unwrap_or(0)];
    let lo = hex[usize::try_from(next_u64() % 22).unwrap_or(0)];
    let esc = [b'%', hi, lo];
    let esc_str = std::str::from_utf8(&esc).unwrap_or("%00");
    let candidate = format!("https://github.com/biomejs/biome/releases/download/{esc_str}biomejs/tool");
    if esc == *b"%40" {
      assert!(validate_pinned_url(&candidate).is_ok());
    } else {
      assert!(
        matches!(validate_pinned_url(&candidate), Err(RegistryError::InvalidUrl(_))),
        "fuzz accepted {candidate}"
      );
    }
    let auth_cand = format!("https://biome{esc_str}github.com/biomejs/biome/tool");
    assert!(matches!(validate_pinned_url(&auth_cand), Err(RegistryError::InvalidUrl(_))));
  }
}

#[test]
fn raw_binary_rejects_digest_mismatch_size_bounds_and_zero_bytes() -> TestResult {
  let host_target = current_target().unwrap_or("x86_64-unknown-linux-gnu");
  let tmp = TempDir::new("raw-bin")?;
  let kvor = tmp.kvor_dir()?;

  let payload = b"#!/bin/sh\necho biome 2.6.11\n".to_vec();
  let sha = leak_str(to_hex(&sha256_bytes(&payload)));
  let spec = ArtifactSpec {
    tool: ManagedTool::Biome,
    version: ManagedTool::Biome.pinned_version(),
    target: host_target,
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
    sha256: sha,
  };

  // 1. Digest mismatch BEFORE raw install (0-byte wrong digest and bad payload wrong digest)
  let bad_fetcher_empty = SpyFetcher::new(Vec::new());
  assert!(matches!(
    install_spec(&kvor, &spec, false, &bad_fetcher_empty),
    Err(RegistryError::DigestMismatch { .. })
  ));
  assert!(!kvor.join(RECEIPT_FILE_NAME).exists());
  assert_clean_staging_and_empty_bin(&kvor)?;

  let bad_fetcher_bytes = SpyFetcher::new(b"corrupted-raw-binary".to_vec());
  assert!(matches!(
    install_spec(&kvor, &spec, false, &bad_fetcher_bytes),
    Err(RegistryError::DigestMismatch { .. })
  ));
  assert_clean_staging_and_empty_bin(&kvor)?;

  // 2. Oversized archive (> MAX_ARCHIVE_BYTES) rejected before hashing
  let over_archive_spec = ArtifactSpec { sha256: leak_str("a".repeat(64)), ..spec };
  let over_archive_fetcher = HookFetcher {
    calls: Cell::new(0),
    hook: |dest| {
      let f = File::create(dest)?;
      f.set_len(MAX_ARCHIVE_BYTES + 1)
    },
  };
  assert!(matches!(
    install_spec(&kvor, &over_archive_spec, false, &over_archive_fetcher),
    Err(RegistryError::Fetch(_))
  ));
  assert_clean_staging_and_empty_bin(&kvor)?;

  // 3. > MAX_BIN_BYTES (< MAX_ARCHIVE_BYTES) with matching SHA-256 rejected by RawBinary stage
  let over_bin_path = tmp.0.join("over_bin_probe");
  File::create(&over_bin_path)?.set_len(MAX_BIN_BYTES + 1)?;
  let over_bin_sha = leak_str(to_hex(&kvor_registry::sha256_file(&over_bin_path)?));
  let over_bin_spec = ArtifactSpec { sha256: over_bin_sha, ..spec };
  let over_bin_fetcher = HookFetcher {
    calls: Cell::new(0),
    hook: |dest| File::create(dest)?.set_len(MAX_BIN_BYTES + 1),
  };
  assert!(
    matches!(install_spec(&kvor, &over_bin_spec, false, &over_bin_fetcher), Err(RegistryError::ArchiveAudit(_))),
    "RawBinary > MAX_BIN_BYTES must fail closed with ArchiveAudit"
  );
  assert_clean_staging_and_empty_bin(&kvor)?;

  // 4. Matching 0-byte payload rejected with ArchiveAudit
  let zero_sha = leak_str(to_hex(&sha256_bytes(&[])));
  let zero_spec = ArtifactSpec { sha256: zero_sha, ..spec };
  assert!(matches!(
    install_spec(&kvor, &zero_spec, false, &SpyFetcher::new(Vec::new())),
    Err(RegistryError::ArchiveAudit(_))
  ));
  assert_clean_staging_and_empty_bin(&kvor)?;
  Ok(())
}

#[test]
fn raw_binary_atomic_install_tamper_concurrency_and_toctou() -> TestResult {
  let host_target = current_target().unwrap_or("x86_64-unknown-linux-gnu");
  let tmp = TempDir::new("raw-bin-life")?;
  let kvor = tmp.kvor_dir()?;

  let payload = b"#!/bin/sh\necho biome 2.6.11\n".to_vec();
  let sha = leak_str(to_hex(&sha256_bytes(&payload)));
  let spec = ArtifactSpec {
    tool: ManagedTool::Biome,
    version: ManagedTool::Biome.pinned_version(),
    target: host_target,
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
    sha256: sha,
  };

  // 5. Valid RawBinary install -> receipt, binary, 0o755 on Unix, idempotent skip, force update
  let ok_fetcher = SpyFetcher::new(payload.clone());
  let r1 = install_spec(&kvor, &spec, false, &ok_fetcher)?;
  assert_eq!(r1.outcome, InstallOutcome::Installed);
  assert_eq!(ok_fetcher.calls.get(), 1);
  assert_eq!(fs::read(&r1.executable)?, payload);
  assert_eq!(r1.archive_sha256, sha);
  assert_eq!(r1.bin_sha256, sha);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&r1.executable)?.permissions().mode() & 0o777, 0o755);
  }

  let r2 = install_spec(&kvor, &spec, false, &ok_fetcher)?;
  assert_eq!(r2.outcome, InstallOutcome::UpToDate);
  assert_eq!(ok_fetcher.calls.get(), 1);

  let r3 = install_spec(&kvor, &spec, true, &ok_fetcher)?;
  assert_eq!(r3.outcome, InstallOutcome::Updated);
  assert_eq!(ok_fetcher.calls.get(), 2);

  // 6. Tamper detection -> Modified -> update_spec heals
  fs::write(&r1.executable, b"tampered-biome")?;
  let entry = list_tools(&kvor)?.into_iter().find(|e| e.tool == ManagedTool::Biome).ok_or("missing biome")?;
  assert_eq!(entry.status, ToolStatus::Modified);
  let healed = update_spec(&kvor, &spec, &ok_fetcher)?;
  assert_eq!(healed.outcome, InstallOutcome::Updated);
  assert_eq!(fs::read(&r1.executable)?, payload);

  // 7. Concurrent Taplo receipt during Biome install is preserved
  let kvor_conc = kvor.clone();
  let conc_fetcher = HookFetcher {
    calls: Cell::new(0),
    hook: move |dest| {
      fs::write(dest, &payload)?;
      let mut s = load_receipts(&kvor_conc).map_err(io::Error::other)?;
      s.tools.insert(
        ManagedTool::Taplo,
        InstalledRecord {
          version: ManagedTool::Taplo.pinned_version().into(),
          target: host_target.into(),
          archive_sha256: "b".repeat(64),
          bin_sha256: "c".repeat(64),
          installed_at: 99,
        },
      );
      save_receipts(&kvor_conc, &s).map_err(io::Error::other)
    },
  };
  let _ = install_spec(&kvor, &spec, true, &conc_fetcher)?;
  let receipts = load_receipts(&kvor)?;
  assert!(receipts.tools.contains_key(&ManagedTool::Biome));
  assert!(receipts.tools.contains_key(&ManagedTool::Taplo));

  // 8. TOCTOU symlink/dir swap at fetched archive path fails closed before hashing
  let decoy_file = tmp.0.join("decoy");
  fs::write(&decoy_file, b"decoy")?;
  let toctou_fetcher = HookFetcher {
    calls: Cell::new(0),
    hook: move |dest| {
      if !make_file_symlink_best_effort(&decoy_file, dest) {
        fs::create_dir(dest)?;
      }
      Ok(())
    },
  };
  assert!(matches!(
    install_spec(&kvor, &spec, true, &toctou_fetcher),
    Err(RegistryError::UnsafePath(_))
  ));
  assert_clean_staging_only(&kvor)?;

  // 9. Remove cleans binary & receipt
  let rem = remove_tool(&kvor, ManagedTool::Biome)?;
  assert!(rem.removed_binary && rem.removed_receipt);
  assert!(!r1.executable.exists());
  assert!(matches!(update_spec(&kvor, &spec, &ok_fetcher), Err(RegistryError::NotInstalled(ManagedTool::Biome))));
  Ok(())
}

#[test]
fn gzip_verifies_sha256_before_decompression_and_fails_closed() -> TestResult {
  let host_target = current_target().unwrap_or("x86_64-unknown-linux-gnu");
  let tmp = TempDir::new("gzip-pipeline")?;
  let kvor = tmp.kvor_dir()?;

  // Minimal valid gzip bytes wrapping "taplo-0.10.0\n" (RFC 1952 stored DEFLATE block)
  let raw_payload = b"taplo-0.10.0\n";
  let valid_gz: Vec<u8> = {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03];
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    let len = u16::try_from(raw_payload.len())?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(raw_payload);
    // CRC32 + ISIZE for "taplo-0.10.0\n"
    let mut crc = 0xffff_ffff_u32;
    for &b in raw_payload {
      crc ^= u32::from(b);
      for _ in 0..8 {
        let m = if (crc & 1) != 0 { 0xedb8_8320 } else { 0 };
        crc = (crc >> 1) ^ m;
      }
    }
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&u32::from(len).to_le_bytes());
    out
  };
  let gz_sha = leak_str(to_hex(&sha256_bytes(&valid_gz)));
  let spec = ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: ManagedTool::Taplo.pinned_version(),
    target: host_target,
    format: ArchiveFormat::Gzip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
    sha256: gz_sha,
  };

  // 1. Digest mismatch MUST fail BEFORE decompression (both Windows & Unix)
  let bad_gz = b"not-a-gzip-stream".to_vec();
  let res_mismatch = install_spec(&kvor, &spec, false, &SpyFetcher::new(bad_gz));
  assert!(
    matches!(res_mismatch, Err(RegistryError::DigestMismatch { .. })),
    "expected DigestMismatch before gzip decompression, got {res_mismatch:?}"
  );
  assert!(!kvor.join(RECEIPT_FILE_NAME).exists());
  assert_clean_staging_and_empty_bin(&kvor)?;

  // 2. Platform-specific behavior when SHA-256 matches
  #[cfg(not(unix))]
  {
    // On Windows, ArchiveFormat::Gzip must fail closed without touching bin/ or installed.json
    let win_res = install_spec(&kvor, &spec, false, &SpyFetcher::new(valid_gz));
    assert!(
      matches!(win_res, Err(RegistryError::ArchiveAudit(_))),
      "expected ArchiveAudit fail-closed on Windows for Gzip format, got {win_res:?}"
    );
    assert!(!kvor.join(RECEIPT_FILE_NAME).exists());
    assert_clean_staging_and_empty_bin(&kvor)?;
  }
  #[cfg(unix)]
  {
    let res = install_spec(&kvor, &spec, false, &SpyFetcher::new(valid_gz))?;
    assert_eq!(res.outcome, InstallOutcome::Installed);
    assert_eq!(fs::read(&res.executable)?, raw_payload);

    // Corrupt gz matching SHA-256 fails closed and preserves existing binary
    let corrupt = b"corrupt-gzip-payload".to_vec();
    let corrupt_sha = leak_str(to_hex(&sha256_bytes(&corrupt)));
    let corrupt_spec = ArtifactSpec { sha256: corrupt_sha, ..spec };
    assert!(matches!(
      install_spec(&kvor, &corrupt_spec, true, &SpyFetcher::new(corrupt)),
      Err(RegistryError::ArchiveAudit(_))
    ));
    assert_eq!(fs::read(&res.executable)?, raw_payload);
    assert_clean_staging_only(&kvor)?;
  }

  Ok(())
}
