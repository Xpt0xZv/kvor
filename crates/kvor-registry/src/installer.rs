#![forbid(unsafe_code)]
//! Verified binary fetcher (`OsCurlFetcher`), `tar -tvf` preflight auditor,
//! private staging extraction, and atomic `install` / `update` / `list` / `remove` operations.

use crate::manifest::{
  ArchiveFormat, ArtifactSpec, ManagedTool, TargetTriple, current_target,
  current_target_triple, lookup_artifact_for_target, lookup_current_artifact, validate_pinned_url,
};
use crate::sha256::{ct_eq_hex, is_sha256_hex, sha256_file, to_hex};
use crate::store::{
  InstalledRecord, create_private_dir, ensure_private_dir, ensure_private_kvor_dir, home_parent,
  load_receipts, rename_with_retry, save_receipts, verify_dir_hardened,
};
use crate::{RegistryError, clean_term};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum archive download size (`250 MiB`).
pub const MAX_ARCHIVE_BYTES: u64 = 262_144_000;
/// Maximum `tar -tvf` stdout size (`1 MiB`).
pub const MAX_TAR_LIST_BYTES: usize = 1_048_576;
/// Maximum number of entries allowed in an archive TOC.
pub const MAX_TAR_ENTRIES: usize = 256;
/// Maximum total uncompressed bytes allowed across all archive entries (`500 MiB`).
pub const MAX_TAR_UNCOMPRESSED_BYTES: u64 = 524_288_000;
/// Maximum extracted binary size (`200 MiB`).
pub const MAX_BIN_BYTES: u64 = 209_715_200;

const MAX_STDERR_BYTES: u64 = 16 * 1024;
const MAX_CA_ENV_BYTES: usize = 4096;
const WINDOWS_RESERVED_NAMES: [&str; 22] = [
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Network artifact transport abstraction (implemented by [`OsCurlFetcher`] and test mocks).
pub trait Fetcher {
  /// Downloads `url` into `dest`.
  ///
  /// # Errors
  /// Returns [`RegistryError`] if validation or download fails.
  fn fetch(&self, url: &str, dest: &Path) -> Result<(), RegistryError>;
}

/// OS-pinned `curl` downloader (`%SystemRoot%\System32\curl.exe` on Windows, `/usr/bin/curl`, `/bin/curl`, or `/usr/local/bin/curl` on Unix).
#[derive(Copy, Clone, Debug, Default)]
pub struct OsCurlFetcher;

impl Fetcher for OsCurlFetcher {
  fn fetch(&self, url: &str, dest: &Path) -> Result<(), RegistryError> {
    validate_pinned_url(url)?;
    let curl_path = resolve_os_curl()?;
    let mut cmd = build_curl_command(&curl_path, url, dest);
    let mut child = cmd
      .spawn()
      .map_err(|e| RegistryError::Fetch(format!("failed to spawn curl: {}", e.kind())))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stderr_bytes = thread::scope(|scope| {
      let out_handle = scope.spawn(move || drain_bounded(stdout, 4096));
      let err_bytes = drain_bounded(stderr, MAX_STDERR_BYTES);
      let _ = out_handle.join();
      err_bytes
    });

    let status = child
      .wait()
      .map_err(|e| RegistryError::Fetch(format!("failed waiting for curl: {}", e.kind())))?;
    if !status.success() {
      let msg = clean_term(String::from_utf8_lossy(&stderr_bytes).trim());
      return Err(RegistryError::Fetch(if msg.is_empty() {
        format!("curl exited with {status}")
      } else {
        format!("curl failed ({status}): {msg}")
      }));
    }
    Ok(())
  }
}

/// Outcome of an `install` or `update` call for one tool.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
  Installed,
  Updated,
  UpToDate,
}

impl InstallOutcome {
  /// Machine-readable outcome label.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Installed => "installed",
      Self::Updated => "updated",
      Self::UpToDate => "up-to-date",
    }
  }
}

/// Detailed result from installing or updating a single managed tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallResult {
  pub tool: ManagedTool,
  pub outcome: InstallOutcome,
  pub version: &'static str,
  pub target: &'static str,
  pub executable: PathBuf,
  pub archive_sha256: &'static str,
  pub bin_sha256: String,
}

/// Local verification status reported by [`list_tools`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToolStatus {
  Installed,
  Outdated,
  Modified,
  Missing,
}

impl ToolStatus {
  /// Machine-readable status label.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Installed => "installed",
      Self::Outdated => "outdated",
      Self::Modified => "modified",
      Self::Missing => "missing",
    }
  }
}

/// Per-tool inspection record returned by [`list_tools`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolEntry {
  pub tool: ManagedTool,
  pub status: ToolStatus,
  pub pinned_version: &'static str,
  pub installed_version: Option<String>,
  pub target: Option<String>,
  pub executable: Option<PathBuf>,
  pub bin_sha256: Option<String>,
}

/// Result returned by [`remove_tool`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RemoveResult {
  pub tool: ManagedTool,
  pub removed_binary: bool,
  pub removed_receipt: bool,
}

struct StagingDir {
  path: PathBuf,
  out_dir: PathBuf,
  archive_path: PathBuf,
  cleanup_empty_bin_dir: Option<PathBuf>,
}

impl StagingDir {
  fn create_in_kvor(kvor_dir: &Path, home: &Path) -> Result<(Self, PathBuf), RegistryError> {
    let bin_dir = kvor_dir.join("bin");
    let bin_existed = verify_dir_hardened(&bin_dir, home, "~/.kvor/bin")?;
    if !bin_existed {
      ensure_private_dir(&bin_dir, home, "~/.kvor/bin")?;
    }
    let staging = Self::create(&bin_dir, !bin_existed)?;
    Ok((staging, bin_dir))
  }

  fn create(bin_dir: &Path, created_bin_dir: bool) -> Result<Self, RegistryError> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = bin_dir.join(format!(".staging-{}-{nanos}-{seq}", std::process::id()));
    if let Err(e) = create_private_dir(&path) {
      if created_bin_dir {
        let _ = fs::remove_dir(bin_dir);
      }
      return Err(e.into());
    }
    let out_dir = path.join("out");
    if let Err(e) = create_private_dir(&out_dir) {
      let _ = fs::remove_dir_all(&path);
      if created_bin_dir {
        let _ = fs::remove_dir(bin_dir);
      }
      return Err(e.into());
    }
    let archive_path = path.join("archive");
    let cleanup_empty_bin_dir = created_bin_dir.then(|| bin_dir.to_path_buf());
    Ok(Self { path, out_dir, archive_path, cleanup_empty_bin_dir })
  }
}

impl Drop for StagingDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.path);
    if let Some(ref bin_dir) = self.cleanup_empty_bin_dir {
      let _ = fs::remove_dir(bin_dir);
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedTarLine<'a> {
  is_dir: bool,
  size: u64,
  raw_name: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
struct SelectedArchiveEntry {
  raw_entry: String,
  components: Vec<String>,
  expected_size: u64,
}

/// Installs `tool` for the current host target into `<kvor_dir>/bin`.
///
/// # Errors
/// Returns [`RegistryError`] if host target is unsupported, verification fails, or I/O fails.
pub fn install_tool(
  kvor_dir: &Path,
  tool: ManagedTool,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<InstallResult, RegistryError> {
  let spec = lookup_current_artifact(tool)?;
  install_spec(kvor_dir, spec, force, fetcher)
}

/// Installs `tool` for an explicit validated [`TargetTriple`] into `<kvor_dir>/bin`.
///
/// # Errors
/// Returns [`RegistryError::UnsupportedTargetLibc`] when no verified pin exists for a musl target,
/// or [`RegistryError`] if verification or I/O fails.
pub fn install_tool_for_target(
  kvor_dir: &Path,
  tool: ManagedTool,
  target: TargetTriple,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<InstallResult, RegistryError> {
  let spec = lookup_artifact_for_target(tool, target)?;
  install_spec(kvor_dir, spec, force, fetcher)
}

/// Installs all 6 managed tools for the current host target into `<kvor_dir>/bin`.
///
/// # Errors
/// Returns [`RegistryError`] on the first tool installation failure.
pub fn install_all(
  kvor_dir: &Path,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<Vec<InstallResult>, RegistryError> {
  let target = current_target_triple().ok_or(RegistryError::UnsupportedTarget)?;
  install_all_for_target(kvor_dir, target, force, fetcher)
}

/// Installs all 6 managed tools for an explicit validated [`TargetTriple`] into `<kvor_dir>/bin`.
///
/// # Errors
/// Returns [`RegistryError`] on the first tool installation failure.
pub fn install_all_for_target(
  kvor_dir: &Path,
  target: TargetTriple,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<Vec<InstallResult>, RegistryError> {
  let mut out = Vec::with_capacity(ManagedTool::ALL.len());
  for tool in ManagedTool::ALL {
    out.push(install_tool_for_target(kvor_dir, tool, target, force, fetcher)?);
  }
  Ok(out)
}

/// Updates an already-installed `tool` to the compiled-in pinned version.
///
/// # Errors
/// Returns [`RegistryError::NotInstalled`] when neither receipt nor binary exists, or [`RegistryError`] on failure.
pub fn update_tool(
  kvor_dir: &Path,
  tool: ManagedTool,
  fetcher: &dyn Fetcher,
) -> Result<InstallResult, RegistryError> {
  let spec = lookup_current_artifact(tool)?;
  update_spec(kvor_dir, spec, fetcher)
}

/// Updates all currently installed managed tools to their compiled-in pinned versions.
///
/// # Errors
/// Returns [`RegistryError`] if store verification or any tool update fails.
pub fn update_all(kvor_dir: &Path, fetcher: &dyn Fetcher) -> Result<Vec<InstallResult>, RegistryError> {
  let store = load_receipts(kvor_dir)?;
  let bin_dir = kvor_dir.join("bin");
  let mut targets = Vec::new();

  for tool in ManagedTool::ALL {
    let dest = bin_dir.join(tool.exe_name());
    let has_bin = check_bin_dest(&dest)?;
    if store.tools.contains_key(&tool) || has_bin {
      targets.push(tool);
    }
  }

  let mut results = Vec::with_capacity(targets.len());
  if targets.is_empty() {
    return Ok(results);
  }
  let host_target = current_target_triple().ok_or(RegistryError::UnsupportedTarget)?;
  for tool in targets {
    let spec = lookup_artifact_for_target(tool, host_target)?;
    results.push(update_spec(kvor_dir, spec, fetcher)?);
  }
  Ok(results)
}

/// Inspects all 6 managed tools against `<kvor_dir>/installed.json` and `<kvor_dir>/bin` without network I/O.
///
/// # Errors
/// Returns [`RegistryError`] on symlinked directories/binaries or invalid store permissions/schema.
pub fn list_tools(kvor_dir: &Path) -> Result<Vec<ToolEntry>, RegistryError> {
  let store = load_receipts(kvor_dir)?;
  let bin_dir = kvor_dir.join("bin");
  let host_target = current_target();
  let mut entries = Vec::with_capacity(ManagedTool::ALL.len());

  for tool in ManagedTool::ALL {
    let pinned_version = tool.pinned_version();
    let rec = store.tools.get(&tool);
    let bin_path = bin_dir.join(tool.exe_name());
    let has_bin = check_bin_dest(&bin_path)?;

    if !has_bin {
      entries.push(ToolEntry {
        tool,
        status: ToolStatus::Missing,
        pinned_version,
        installed_version: rec.map(|r| r.version.clone()),
        target: rec.map(|r| r.target.clone()),
        executable: None,
        bin_sha256: None,
      });
      continue;
    }

    let actual_sha = to_hex(&sha256_file(&bin_path)?);
    let status = match rec {
      None => ToolStatus::Modified,
      Some(r) if !ct_eq_hex(&actual_sha, &r.bin_sha256) => ToolStatus::Modified,
      Some(r) if r.version != pinned_version => ToolStatus::Outdated,
      Some(r) if host_target.is_some_and(|t| r.target != t) => ToolStatus::Outdated,
      Some(_) => ToolStatus::Installed,
    };

    entries.push(ToolEntry {
      tool,
      status,
      pinned_version,
      installed_version: rec.map(|r| r.version.clone()),
      target: rec.map(|r| r.target.clone()),
      executable: Some(bin_path),
      bin_sha256: Some(actual_sha),
    });
  }

  Ok(entries)
}

/// Removes `tool` from `<kvor_dir>/bin` (if present) and `<kvor_dir>/installed.json` without network I/O.
///
/// # Errors
/// Returns [`RegistryError`] if `<kvor_dir>`, `<kvor_dir>/bin`, `installed.json`, or `<kvor_dir>/bin/<exe>` is a symlink/unsafe.
pub fn remove_tool(kvor_dir: &Path, tool: ManagedTool) -> Result<RemoveResult, RegistryError> {
  let mut store = load_receipts(kvor_dir)?;
  let bin_path = kvor_dir.join("bin").join(tool.exe_name());
  let removed_binary = if check_bin_dest(&bin_path)? {
    remove_file_with_retry(&bin_path)?;
    true
  } else {
    false
  };

  let removed_receipt = store.tools.remove(&tool).is_some();
  if removed_receipt {
    save_receipts(kvor_dir, &store)?;
  }

  Ok(RemoveResult { tool, removed_binary, removed_receipt })
}

/// Executes the verified install pipeline for an explicit [`ArtifactSpec`].
///
/// # Errors
/// Returns [`RegistryError`] on URL validation, download, SHA-256 mismatch, archive audit failure, or I/O error.
pub fn install_spec(
  kvor_dir: &Path,
  spec: &ArtifactSpec,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<InstallResult, RegistryError> {
  validate_pinned_url(spec.url)?;
  if !is_sha256_hex(spec.sha256) {
    return Err(RegistryError::Store("artifact spec has invalid sha256".into()));
  }

  let mut store = load_receipts(kvor_dir)?;
  let dest_path = kvor_dir.join("bin").join(spec.tool.exe_name());
  let dest_exists = check_bin_dest(&dest_path)?;

  if !force
    && dest_exists
    && let Some(rec) = store.tools.get(&spec.tool)
    && rec.version == spec.version
    && rec.target == spec.target
    && ct_eq_hex(&rec.archive_sha256, spec.sha256)
  {
    let actual_bin_sha = to_hex(&sha256_file(&dest_path)?);
    if ct_eq_hex(&actual_bin_sha, &rec.bin_sha256) {
      return Ok(InstallResult {
        tool: spec.tool,
        outcome: InstallOutcome::UpToDate,
        version: spec.version,
        target: spec.target,
        executable: dest_path,
        archive_sha256: spec.sha256,
        bin_sha256: actual_bin_sha,
      });
    }
  }

  let had_prior = dest_exists || store.tools.contains_key(&spec.tool);
  let home = home_parent(kvor_dir)?;
  ensure_private_kvor_dir(kvor_dir, home, "~/.kvor")?;
  let (mut staging, bin_dir) = StagingDir::create_in_kvor(kvor_dir, home)?;
  fetcher.fetch(spec.url, &staging.archive_path)?;

  let archive_meta = fs::symlink_metadata(&staging.archive_path)?;
  if archive_meta.file_type().is_symlink() || !archive_meta.is_file() {
    return Err(RegistryError::UnsafePath("downloaded archive is not a regular file".into()));
  }
  if archive_meta.len() > MAX_ARCHIVE_BYTES {
    return Err(RegistryError::Fetch(format!(
      "downloaded archive ({} B) exceeds {MAX_ARCHIVE_BYTES} B",
      archive_meta.len()
    )));
  }

  let actual_archive_sha = to_hex(&sha256_file(&staging.archive_path)?);
  if !ct_eq_hex(&actual_archive_sha, spec.sha256) {
    return Err(RegistryError::DigestMismatch {
      expected: spec.sha256.to_owned(),
      actual: actual_archive_sha,
    });
  }

  let extracted_bin = match spec.format {
    ArchiveFormat::TarGz | ArchiveFormat::Zip => {
      let tar_path = resolve_os_tar()?;
      let listing = run_tar_list(&tar_path, &staging.archive_path, spec.format)?;
      let selected = audit_tar_listing(&listing, spec.tool.exe_name())?;
      run_tar_extract(&tar_path, &staging.archive_path, &staging.out_dir, &selected.raw_entry, spec.format)?;
      verify_extracted_binary(&staging.out_dir, &selected)?
    }
    ArchiveFormat::RawBinary => {
      stage_raw_binary(&staging.archive_path, &staging.out_dir, spec.tool.exe_name())?
    }
    ArchiveFormat::Gzip => {
      decompress_gzip_bounded(&staging.archive_path, &staging.out_dir, spec.tool.exe_name())?
    }
  };

  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755))?;
  }

  let bin_sha256 = to_hex(&sha256_file(&extracted_bin)?);
  ensure_private_dir(&bin_dir, home, "~/.kvor/bin")?;
  let _ = check_bin_dest(&dest_path)?;

  rename_with_retry(&extracted_bin, &dest_path)?;
  staging.cleanup_empty_bin_dir = None;

  // Reload store right before writing so concurrent updates to other tools are preserved and tampering fails closed.
  store = load_receipts(kvor_dir)?;
  store.tools.insert(
    spec.tool,
    InstalledRecord {
      version: spec.version.to_owned(),
      target: spec.target.to_owned(),
      archive_sha256: spec.sha256.to_owned(),
      bin_sha256: bin_sha256.clone(),
      installed_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
    },
  );
  save_receipts(kvor_dir, &store)?;

  let outcome = if had_prior { InstallOutcome::Updated } else { InstallOutcome::Installed };
  Ok(InstallResult {
    tool: spec.tool,
    outcome,
    version: spec.version,
    target: spec.target,
    executable: dest_path,
    archive_sha256: spec.sha256,
    bin_sha256,
  })
}

/// Executes [`update_tool`] logic against an explicit [`ArtifactSpec`].
///
/// # Errors
/// Returns [`RegistryError::NotInstalled`] when the tool is not installed, or [`RegistryError`] on failure.
pub fn update_spec(
  kvor_dir: &Path,
  spec: &ArtifactSpec,
  fetcher: &dyn Fetcher,
) -> Result<InstallResult, RegistryError> {
  let store = load_receipts(kvor_dir)?;
  let dest = kvor_dir.join("bin").join(spec.tool.exe_name());
  let bin_exists = check_bin_dest(&dest)?;
  if !store.tools.contains_key(&spec.tool) && !bin_exists {
    return Err(RegistryError::NotInstalled(spec.tool));
  }
  install_spec(kvor_dir, spec, false, fetcher)
}

fn check_bin_dest(path: &Path) -> Result<bool, RegistryError> {
  match fs::symlink_metadata(path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
    Err(e) => Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => {
      Err(RegistryError::UnsafePath(format!("binary `{}` is a symlink", clean_term(&path.display().to_string()))))
    }
    Ok(m) if !m.is_file() => {
      Err(RegistryError::UnsafePath(format!("binary `{}` is not a regular file", clean_term(&path.display().to_string()))))
    }
    Ok(_) => Ok(true),
  }
}

fn remove_file_with_retry(path: &Path) -> io::Result<()> {
  for attempt in 0..=5u8 {
    match fs::remove_file(path) {
      Ok(()) => return Ok(()),
      Err(e) if cfg!(windows) && attempt < 5 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
        thread::sleep(std::time::Duration::from_millis(15));
      }
      Err(e) => return Err(e),
    }
  }
  unreachable!("loop returns on final attempt")
}

#[cfg(unix)]
fn is_trusted_usr_local_bin_dir() -> bool {
  is_trusted_system_bin_pair(Path::new("/usr/local"), Path::new("/usr/local/bin"))
}

#[cfg(unix)]
fn is_trusted_system_bin_pair(parent_dir: &Path, bin_dir: &Path) -> bool {
  use std::os::unix::fs::MetadataExt;
  let Ok(pm) = fs::symlink_metadata(parent_dir) else { return false };
  if pm.file_type().is_symlink() || !pm.is_dir() || (pm.mode() & 0o022 != 0) {
    return false;
  }
  let Some(grandparent) = parent_dir.parent() else { return false };
  if !crate::store::is_owned_by_root_or_current_user(grandparent, pm.uid()).unwrap_or(false) {
    return false;
  }
  let Ok(bm) = fs::symlink_metadata(bin_dir) else { return false };
  if bm.file_type().is_symlink() || !bm.is_dir() || (bm.mode() & 0o022 != 0) {
    return false;
  }
  crate::store::is_owned_by_root_or_current_user(parent_dir, bm.uid()).unwrap_or(false)
}

#[cfg(unix)]
fn verify_unix_local_bin_entry(path: &Path) -> Option<PathBuf> {
  use std::os::unix::fs::MetadataExt;
  let link_meta = fs::symlink_metadata(path).ok()?;
  let link_parent = path.parent()?;
  if !crate::store::is_owned_by_root_or_current_user(link_parent, link_meta.uid()).unwrap_or(false) {
    return None;
  }
  let resolved = if link_meta.file_type().is_symlink() {
    let target = fs::canonicalize(path).ok()?;
    let target_parent = target.parent()?;
    let mut anc_opt = Some(target_parent);
    while let Some(anc) = anc_opt {
      let anc_meta = fs::symlink_metadata(anc).ok()?;
      if anc_meta.file_type().is_symlink()
        || !anc_meta.is_dir()
        || (anc_meta.mode() & 0o022 != 0)
      {
        return None;
      }
      let owner_ref = anc.parent().unwrap_or(anc);
      if !crate::store::is_owned_by_root_or_current_user(owner_ref, anc_meta.uid()).unwrap_or(false) {
        return None;
      }
      anc_opt = anc.parent();
    }
    target
  } else {
    path.to_path_buf()
  };
  let meta = fs::metadata(&resolved).ok()?;
  if !meta.is_file() || (meta.mode() & 0o111 == 0) || (meta.mode() & 0o022 != 0) {
    return None;
  }
  let parent = resolved.parent()?;
  if !crate::store::is_owned_by_root_or_current_user(parent, meta.uid()).unwrap_or(false) {
    return None;
  }
  Some(resolved)
}

#[cfg(unix)]
fn resolve_unix_system_tool(candidates: &[&str], err_msg: &str, is_archive: bool) -> Result<PathBuf, RegistryError> {
  use std::os::unix::fs::MetadataExt;
  for candidate in candidates {
    let path = PathBuf::from(candidate);
    if candidate.starts_with("/usr/local/bin/") {
      if !is_trusted_usr_local_bin_dir() {
        continue;
      }
      if let Some(verified) = verify_unix_local_bin_entry(&path) {
        return Ok(verified);
      }
      continue;
    }
    let Ok(meta) = fs::metadata(&path) else { continue };
    if !meta.is_file() || (meta.mode() & 0o111 == 0) { continue; }
    return Ok(path);
  }
  Err(if is_archive {
    RegistryError::ArchiveAudit(err_msg.into())
  } else {
    RegistryError::Fetch(err_msg.into())
  })
}

fn resolve_os_curl() -> Result<PathBuf, RegistryError> {
  #[cfg(windows)]
  {
    let sr = std::env::var_os("SystemRoot")
      .ok_or_else(|| RegistryError::Fetch("SystemRoot environment variable is unset".into()))?;
    let sr_path = PathBuf::from(sr);
    if !sr_path.is_absolute() {
      return Err(RegistryError::Fetch("SystemRoot is not an absolute path".into()));
    }
    let curl = sr_path.join("System32").join("curl.exe");
    if !fs::metadata(&curl).is_ok_and(|m| m.is_file()) {
      return Err(RegistryError::Fetch("OS curl.exe not found in System32".into()));
    }
    Ok(curl)
  }
  #[cfg(not(windows))]
  {
    resolve_unix_system_tool(
      &["/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"],
      "OS curl not found in /usr/bin, /bin, or /usr/local/bin",
      false,
    )
  }
}

fn build_curl_command(curl_path: &Path, url: &str, dest: &Path) -> Command {
  let mut cmd = Command::new(curl_path);
  cmd.env_clear();
  preserve_curl_env(&mut cmd);
  cmd
    .arg("-q")
    .args([
      "--proto", "=https",
      "--tlsv1.2",
      "--proto-redir", "=https",
      "--fail",
      "--location",
      "--max-redirs", "5",
      "--max-filesize", "262144000",
      "--connect-timeout", "15",
      "--max-time", "180",
      "--silent",
      "--show-error",
      "--output",
    ])
    .arg(dest)
    .arg("--")
    .arg(url)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  cmd
}

fn preserve_curl_env(cmd: &mut Command) {
  preserve_curl_env_from(cmd, std::env::vars_os(), cfg!(windows));
}

fn preserve_curl_env_from<I>(cmd: &mut Command, vars: I, is_windows: bool)
where
  I: IntoIterator<Item = (OsString, OsString)>,
{
  for (key, val) in vars {
    let Some(name) = key.to_str() else { continue };
    let keep_basic = if is_windows {
      ["SystemRoot", "TEMP", "TMP", "HTTPS_PROXY", "NO_PROXY"]
        .iter()
        .any(|allowed| name.eq_ignore_ascii_case(allowed))
    } else {
      matches!(name, "HTTPS_PROXY" | "https_proxy" | "NO_PROXY" | "no_proxy")
    };
    if keep_basic || is_valid_ca_env_path(name, &val, is_windows) {
      cmd.env(key, val);
    }
  }
}

fn is_valid_ca_env_path(name: &str, val: &OsStr, is_windows: bool) -> bool {
  let expect_dir = if is_windows {
    if name.eq_ignore_ascii_case("SSL_CERT_DIR") {
      true
    } else if name.eq_ignore_ascii_case("SSL_CERT_FILE")
      || name.eq_ignore_ascii_case("CURL_CA_BUNDLE")
    {
      false
    } else {
      return false;
    }
  } else {
    match name {
      "SSL_CERT_DIR" => true,
      "SSL_CERT_FILE" | "CURL_CA_BUNDLE" => false,
      _ => return false,
    }
  };
  let Some(raw) = val.to_str() else { return false };
  if raw.is_empty() || raw.len() > MAX_CA_ENV_BYTES {
    return false;
  }
  if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
    return false;
  }
  if matches!(raw.as_bytes(), [b'\\' | b'/', b'\\' | b'/', ..])
    || raw.starts_with(r"\??\")
    || raw == r"\??"
    || raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
  {
    return false;
  }
  let path = Path::new(raw);
  if crate::store::is_unc_or_leading_double_slash(path)
    || crate::store::has_reserved_device_name(path)
    || !path.is_absolute()
    || path
      .components()
      .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
  {
    return false;
  }
  let Ok(meta) = fs::metadata(path) else { return false };
  if expect_dir { meta.is_dir() } else { meta.is_file() }
}

fn resolve_os_tar() -> Result<PathBuf, RegistryError> {
  #[cfg(windows)]
  {
    let sr = std::env::var_os("SystemRoot")
      .ok_or_else(|| RegistryError::ArchiveAudit("SystemRoot environment variable is unset".into()))?;
    let sr_path = PathBuf::from(sr);
    if !sr_path.is_absolute() {
      return Err(RegistryError::ArchiveAudit("SystemRoot is not an absolute path".into()));
    }
    let tar = sr_path.join("System32").join("tar.exe");
    if !fs::metadata(&tar).is_ok_and(|m| m.is_file()) {
      return Err(RegistryError::ArchiveAudit("OS tar.exe not found in System32".into()));
    }
    Ok(tar)
  }
  #[cfg(not(windows))]
  {
    resolve_unix_system_tool(
      &["/usr/bin/tar", "/bin/tar", "/usr/local/bin/tar"],
      "OS tar not found in /usr/bin, /bin, or /usr/local/bin",
      true,
    )
  }
}

fn build_tar_command(tar_path: &Path) -> Command {
  let mut cmd = Command::new(tar_path);
  cmd.env_clear();
  if cfg!(windows) {
    for (key, val) in std::env::vars_os() {
      let Some(name) = key.to_str() else { continue };
      if ["SystemRoot", "TEMP", "TMP"].iter().any(|allowed| name.eq_ignore_ascii_case(allowed)) {
        cmd.env(key, val);
      }
    }
  }
  #[cfg(unix)]
  {
    let safe_path = if is_trusted_usr_local_bin_dir() {
      "/usr/bin:/bin:/usr/local/bin"
    } else {
      "/usr/bin:/bin"
    };
    cmd.env("PATH", safe_path);
  }
  cmd.env("LC_ALL", "C").env("TZ", "UTC").stdin(Stdio::null());
  cmd
}

fn stage_raw_binary(archive_path: &Path, out_dir: &Path, exe_name: &str) -> Result<PathBuf, RegistryError> {
  let meta = fs::symlink_metadata(archive_path)?;
  if meta.file_type().is_symlink() || !meta.is_file() {
    return Err(RegistryError::UnsafePath("downloaded raw binary is not a regular file".into()));
  }
  if meta.len() == 0 {
    return Err(RegistryError::ArchiveAudit("downloaded binary is empty (0 bytes)".into()));
  }
  if meta.len() > MAX_BIN_BYTES {
    return Err(RegistryError::ArchiveAudit(format!(
      "binary size ({} B) exceeds {MAX_BIN_BYTES} B",
      meta.len()
    )));
  }
  let dest = out_dir.join(exe_name);
  rename_with_retry(archive_path, &dest)?;
  Ok(dest)
}

fn resolve_os_gzip() -> Result<PathBuf, RegistryError> {
  #[cfg(unix)]
  {
    resolve_unix_system_tool(
      &["/usr/bin/gzip", "/bin/gzip", "/usr/local/bin/gzip"],
      "OS gzip not found in /usr/bin, /bin, or /usr/local/bin",
      true,
    )
  }
  #[cfg(not(unix))]
  {
    Err(RegistryError::ArchiveAudit(
      "OS gzip decompression is only supported on Unix targets".into(),
    ))
  }
}

fn build_gzip_command(gzip_path: &Path, archive_path: &Path) -> Command {
  let mut cmd = Command::new(gzip_path);
  cmd.env_clear();
  cmd
    .env("LC_ALL", "C")
    .env("TZ", "UTC")
    .arg("-dc")
    .arg("--")
    .arg(archive_path)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  cmd
}

fn decompress_gzip_bounded(archive_path: &Path, out_dir: &Path, exe_name: &str) -> Result<PathBuf, RegistryError> {
  const STREAM_BUF_BYTES: usize = 64 * 1024;
  let archive_meta = fs::symlink_metadata(archive_path)?;
  if archive_meta.file_type().is_symlink() || !archive_meta.is_file() {
    return Err(RegistryError::UnsafePath("downloaded gzip archive is not a regular file".into()));
  }
  let gzip_path = resolve_os_gzip()?;

  let dest_path = out_dir.join(exe_name);
  let mut out_opts = fs::OpenOptions::new();
  out_opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    out_opts.mode(0o600);
  }
  let mut out_file = out_opts.open(&dest_path)?;

  let mut child = build_gzip_command(&gzip_path, archive_path)
    .spawn()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed to spawn gzip: {}", e.kind())))?;
  let mut stdout = child
    .stdout
    .take()
    .ok_or_else(|| RegistryError::ArchiveAudit("gzip missing stdout pipe".into()))?;
  let stderr = child.stderr.take();

  let (stream_res, stderr_bytes) = thread::scope(|scope| {
    let err_handle = scope.spawn(move || drain_bounded(stderr, MAX_STDERR_BYTES));
    let res: Result<u64, RegistryError> = (|| {
      let mut buf = vec![0u8; STREAM_BUF_BYTES];
      let mut total = 0u64;
      loop {
        let n = match stdout.read(&mut buf) {
          Ok(0) => break,
          Ok(n) => n,
          Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
          Err(e) => return Err(e.into()),
        };
        let next_total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if next_total > MAX_BIN_BYTES {
          return Err(RegistryError::ArchiveAudit(format!(
            "decompressed binary exceeds {MAX_BIN_BYTES} B"
          )));
        }
        out_file.write_all(&buf[..n])?;
        total = next_total;
      }
      out_file.flush()?;
      Ok(total)
    })();
    if res.is_err() {
      let _ = child.kill();
    }
    drop(stdout);
    let err_bytes = err_handle.join().unwrap_or_default();
    (res, err_bytes)
  });

  let status = child
    .wait()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed waiting for gzip: {}", e.kind())))?;
  let total = stream_res?;
  if !status.success() {
    let err_msg = clean_term(String::from_utf8_lossy(&stderr_bytes).trim());
    return Err(RegistryError::ArchiveAudit(if err_msg.is_empty() {
      format!("gzip failed ({status})")
    } else {
      format!("gzip failed ({status}): {err_msg}")
    }));
  }
  if total == 0 {
    return Err(RegistryError::ArchiveAudit("decompressed binary is empty (0 bytes)".into()));
  }

  let out_meta = fs::symlink_metadata(&dest_path)?;
  if out_meta.file_type().is_symlink() || !out_meta.is_file() || out_meta.len() > MAX_BIN_BYTES {
    return Err(RegistryError::ArchiveAudit("decompressed output failed safety audit".into()));
  }
  Ok(dest_path)
}

fn run_tar_list(tar_path: &Path, archive_path: &Path, format: ArchiveFormat) -> Result<String, RegistryError> {
  let mut cmd = build_tar_command(tar_path);
  let flag = if format == ArchiveFormat::TarGz { "-ztvf" } else { "-tvf" };
  cmd.arg(flag).arg(archive_path).stdout(Stdio::piped()).stderr(Stdio::piped());

  let mut child = cmd
    .spawn()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed to spawn tar: {}", e.kind())))?;

  let stdout = child.stdout.take();
  let stderr = child.stderr.take();
  let limit = u64::try_from(MAX_TAR_LIST_BYTES).unwrap_or(u64::MAX);

  let (stdout_bytes, stderr_bytes) = thread::scope(|scope| {
    let err_handle = scope.spawn(move || drain_bounded(stderr, MAX_STDERR_BYTES));
    let out_bytes = drain_bounded(stdout, limit + 1);
    let err_bytes = err_handle.join().unwrap_or_default();
    (out_bytes, err_bytes)
  });

  if stdout_bytes.len() > MAX_TAR_LIST_BYTES {
    let _ = child.kill();
    let _ = child.wait();
    return Err(RegistryError::ArchiveAudit(format!(
      "tar listing exceeded {MAX_TAR_LIST_BYTES} bytes"
    )));
  }

  let status = child
    .wait()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed waiting for tar: {}", e.kind())))?;
  if !status.success() {
    let err_msg = clean_term(String::from_utf8_lossy(&stderr_bytes).trim());
    return Err(RegistryError::ArchiveAudit(format!("tar -tvf failed ({status}): {err_msg}")));
  }

  String::from_utf8(stdout_bytes)
    .map_err(|_| RegistryError::ArchiveAudit("tar listing contains invalid UTF-8".into()))
}

fn build_tar_extract_command(
  tar_path: &Path,
  format: ArchiveFormat,
  archive_path: &Path,
  out_dir: &Path,
  raw_entry: &str,
) -> Command {
  let mut cmd = build_tar_command(tar_path);
  let flag = if cfg!(unix) {
    if format == ArchiveFormat::TarGz { "-zxof" } else { "-xof" }
  } else if format == ArchiveFormat::TarGz {
    "-zxf"
  } else {
    "-xf"
  };
  cmd
    .current_dir(out_dir)
    .arg(flag)
    .arg(archive_path)
    .arg("-C")
    .arg(out_dir)
    .arg("--")
    .arg(OsStr::new(raw_entry))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
  cmd
}

fn run_tar_extract(
  tar_path: &Path,
  archive_path: &Path,
  out_dir: &Path,
  raw_entry: &str,
  format: ArchiveFormat,
) -> Result<(), RegistryError> {
  if raw_entry.starts_with('-') || raw_entry.contains('\0') {
    return Err(RegistryError::ArchiveAudit("unsafe raw archive entry".into()));
  }

  let mut cmd = build_tar_extract_command(tar_path, format, archive_path, out_dir, raw_entry);

  let mut child = cmd
    .spawn()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed to spawn tar extract: {}", e.kind())))?;

  let stdout = child.stdout.take();
  let stderr = child.stderr.take();
  let stderr_bytes = thread::scope(|scope| {
    let out_handle = scope.spawn(move || drain_bounded(stdout, 4096));
    let err_bytes = drain_bounded(stderr, MAX_STDERR_BYTES);
    let _ = out_handle.join();
    err_bytes
  });

  let status = child
    .wait()
    .map_err(|e| RegistryError::ArchiveAudit(format!("failed waiting for tar extract: {}", e.kind())))?;
  if !status.success() {
    let err_msg = clean_term(String::from_utf8_lossy(&stderr_bytes).trim());
    return Err(RegistryError::ArchiveAudit(format!("tar extract failed ({status}): {err_msg}")));
  }
  Ok(())
}

fn drain_bounded<R: Read>(pipe: Option<R>, max_bytes: u64) -> Vec<u8> {
  let Some(reader) = pipe else {
    return Vec::new();
  };
  let cap = usize::try_from(max_bytes.min(64 * 1024)).unwrap_or(4096);
  let mut buf = Vec::with_capacity(cap);
  let _ = reader.take(max_bytes).read_to_end(&mut buf);
  buf
}

fn verify_extracted_binary(
  out_dir: &Path,
  selected: &SelectedArchiveEntry,
) -> Result<PathBuf, RegistryError> {
  let mut cur = out_dir.to_path_buf();
  for (idx, comp) in selected.components.iter().enumerate() {
    cur.push(comp);
    let meta = fs::symlink_metadata(&cur).map_err(|e| {
      RegistryError::ArchiveAudit(format!(
        "extracted path component `{}` failed metadata check: {}",
        clean_term(comp),
        e.kind()
      ))
    })?;
    if meta.file_type().is_symlink() {
      return Err(RegistryError::UnsafePath(format!(
        "extracted entry `{}` is a symlink",
        clean_term(comp)
      )));
    }
    let is_leaf = idx + 1 == selected.components.len();
    if is_leaf {
      if !meta.is_file() {
        return Err(RegistryError::ArchiveAudit("extracted entry is not a regular file".into()));
      }
      if meta.len() > MAX_BIN_BYTES {
        return Err(RegistryError::ArchiveAudit(format!(
          "extracted binary ({} B) exceeds {MAX_BIN_BYTES} B",
          meta.len()
        )));
      }
      if meta.len() != selected.expected_size {
        return Err(RegistryError::ArchiveAudit(format!(
          "extracted binary size ({} B) does not match tar listing ({} B)",
          meta.len(),
          selected.expected_size
        )));
      }
      #[cfg(unix)]
      {
        use std::os::unix::fs::MetadataExt;
        if !crate::store::verify_owner_uid(out_dir, meta.uid())? {
          return Err(RegistryError::UnsafePath(
            "extracted binary owner does not match current user".into(),
          ));
        }
      }
    } else if !meta.is_dir() {
      return Err(RegistryError::ArchiveAudit("extracted parent component is not a directory".into()));
    }
  }
  Ok(cur)
}

fn audit_tar_listing(listing: &str, exe_name: &str) -> Result<SelectedArchiveEntry, RegistryError> {
  if listing.trim().is_empty() {
    return Err(RegistryError::ArchiveAudit("archive listing is empty".into()));
  }

  let mut entry_count = 0usize;
  let mut total_bytes = 0u64;
  let mut selected: Option<SelectedArchiveEntry> = None;

  for line in listing.lines() {
    if line.is_empty() {
      return Err(RegistryError::ArchiveAudit("empty line in tar listing".into()));
    }
    if has_control_or_bidi(line) {
      return Err(RegistryError::ArchiveAudit("control or bidi character in tar listing".into()));
    }
    if line.contains(" -> ") || line.contains(" link to ") {
      return Err(RegistryError::ArchiveAudit("link target rejected in tar listing".into()));
    }

    entry_count += 1;
    if entry_count > MAX_TAR_ENTRIES {
      return Err(RegistryError::ArchiveAudit(format!(
        "archive exceeds {MAX_TAR_ENTRIES} entries"
      )));
    }

    let parsed = parse_tar_tvf_line(line)?;
    total_bytes = total_bytes
      .checked_add(parsed.size)
      .ok_or_else(|| RegistryError::ArchiveAudit("archive uncompressed byte count overflow".into()))?;
    if total_bytes > MAX_TAR_UNCOMPRESSED_BYTES {
      return Err(RegistryError::ArchiveAudit(format!(
        "archive total uncompressed bytes ({total_bytes}) exceeds {MAX_TAR_UNCOMPRESSED_BYTES}"
      )));
    }

    let components = normalize_archive_entry_path(parsed.raw_name, parsed.is_dir)?;
    if !parsed.is_dir {
      let Some(leaf) = components.last() else {
        return Err(RegistryError::ArchiveAudit("regular file entry has empty path".into()));
      };
      if *leaf == exe_name {
        if components.len() > 2 {
          return Err(RegistryError::ArchiveAudit(format!(
            "binary `{}` exceeds max archive depth 2",
            clean_term(parsed.raw_name)
          )));
        }
        if parsed.raw_name.contains(['*', '?', '[', ']', '\\']) {
          return Err(RegistryError::ArchiveAudit("binary entry contains unsafe characters".into()));
        }
        if selected.is_some() {
          return Err(RegistryError::ArchiveAudit(format!(
            "archive contains multiple `{exe_name}` binaries"
          )));
        }
        selected = Some(SelectedArchiveEntry {
          raw_entry: parsed.raw_name.to_owned(),
          components: components.into_iter().map(str::to_owned).collect(),
          expected_size: parsed.size,
        });
      }
    }
  }

  let sel = selected.ok_or_else(|| {
    RegistryError::ArchiveAudit(format!("binary `{exe_name}` not found in archive"))
  })?;
  if sel.expected_size > MAX_BIN_BYTES {
    return Err(RegistryError::ArchiveAudit(format!(
      "binary size ({} B) exceeds {MAX_BIN_BYTES} B",
      sel.expected_size
    )));
  }
  Ok(sel)
}

fn parse_tar_tvf_line(line: &str) -> Result<ParsedTarLine<'_>, RegistryError> {
  let first = line.as_bytes().first().copied();
  let is_dir = match first {
    Some(b'-') => false,
    Some(b'd') => true,
    Some(other) => {
      return Err(RegistryError::ArchiveAudit(format!(
        "disallowed tar entry type `{}`",
        char::from(other)
      )));
    }
    None => return Err(RegistryError::ArchiveAudit("empty tar line".into())),
  };

  let spans = space_token_spans(line);
  if spans.is_empty() {
    return Err(RegistryError::ArchiveAudit("malformed tar mode field".into()));
  }
  let mode = &line[spans[0].0..spans[0].1];
  if !is_valid_mode_str(mode) {
    return Err(RegistryError::ArchiveAudit("malformed tar permissions string".into()));
  }

  // GNU tar format: <mode> <owner/group> <size> <YYYY-MM-DD> <HH:MM[:SS]> <name>
  if spans.len() >= 6 {
    let owner_group = &line[spans[1].0..spans[1].1];
    let size_tok = &line[spans[2].0..spans[2].1];
    let date_tok = &line[spans[3].0..spans[3].1];
    let time_tok = &line[spans[4].0..spans[4].1];
    if owner_group.contains('/')
      && is_ascii_digits(size_tok)
      && is_iso_date(date_tok)
      && is_hh_mm(time_tok)
      && let Some(raw_name) = extract_name_after(line, spans[4].1)
    {
      let size = size_tok
        .parse::<u64>()
        .map_err(|_| RegistryError::ArchiveAudit("invalid tar entry size".into()))?;
      return Ok(ParsedTarLine { is_dir, size, raw_name });
    }
  }

  // bsdtar format: <mode> <nlink> <uname> <gname> <size> <Mon> <day> <HH:MM|YYYY> <name>
  if spans.len() >= 9 {
    let nlink_tok = &line[spans[1].0..spans[1].1];
    let size_tok = &line[spans[4].0..spans[4].1];
    let dt_a = &line[spans[5].0..spans[5].1];
    let dt_b = &line[spans[6].0..spans[6].1];
    let time_or_yr = &line[spans[7].0..spans[7].1];
    let valid_date_pair = (is_month_tok(dt_a) && is_day_tok(dt_b)) || (is_day_tok(dt_a) && is_month_tok(dt_b));
    if is_ascii_digits(nlink_tok)
      && is_ascii_digits(size_tok)
      && valid_date_pair
      && (is_hh_mm(time_or_yr) || is_four_digit_year(time_or_yr))
      && let Some(raw_name) = extract_name_after(line, spans[7].1)
    {
      let size = size_tok
        .parse::<u64>()
        .map_err(|_| RegistryError::ArchiveAudit("invalid tar entry size".into()))?;
      return Ok(ParsedTarLine { is_dir, size, raw_name });
    }
  }

  Err(RegistryError::ArchiveAudit("unrecognized tar -tvf line format".into()))
}

fn extract_name_after(line: &str, field_end: usize) -> Option<&str> {
  if line.as_bytes().get(field_end) != Some(&b' ') {
    return None;
  }
  let name = line.get(field_end + 1..)?;
  (!name.is_empty()).then_some(name)
}

fn space_token_spans(s: &str) -> Vec<(usize, usize)> {
  let bytes = s.as_bytes();
  let mut spans = Vec::with_capacity(10);
  let mut i = 0usize;
  while i < bytes.len() {
    while i < bytes.len() && bytes[i] == b' ' {
      i += 1;
    }
    if i >= bytes.len() {
      break;
    }
    let start = i;
    while i < bytes.len() && bytes[i] != b' ' {
      i += 1;
    }
    spans.push((start, i));
  }
  spans
}

fn is_valid_mode_str(mode: &str) -> bool {
  let b = mode.as_bytes();
  if !(10..=11).contains(&b.len()) {
    return false;
  }
  if !matches!(b[0], b'-' | b'd') {
    return false;
  }
  if !b[1..10].iter().all(|c| matches!(c, b'r' | b'w' | b'x' | b's' | b'S' | b't' | b'T' | b'-')) {
    return false;
  }
  b.len() == 10 || matches!(b[10], b'+' | b'.' | b'@')
}

fn is_ascii_digits(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_iso_date(s: &str) -> bool {
  let b = s.as_bytes();
  b.len() == 10
    && b[0..4].iter().all(u8::is_ascii_digit)
    && b[4] == b'-'
    && b[5..7].iter().all(u8::is_ascii_digit)
    && b[7] == b'-'
    && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_hh_mm(s: &str) -> bool {
  let b = s.as_bytes();
  let hh_mm = b.len() == 5 && b[0].is_ascii_digit() && b[1].is_ascii_digit() && b[2] == b':' && b[3].is_ascii_digit() && b[4].is_ascii_digit();
  let hh_mm_ss = b.len() == 8
    && b[0].is_ascii_digit()
    && b[1].is_ascii_digit()
    && b[2] == b':'
    && b[3].is_ascii_digit()
    && b[4].is_ascii_digit()
    && b[5] == b':'
    && b[6].is_ascii_digit()
    && b[7].is_ascii_digit();
  hh_mm || hh_mm_ss
}

fn is_four_digit_year(s: &str) -> bool {
  s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_day_tok(s: &str) -> bool {
  (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_month_tok(s: &str) -> bool {
  (3..=8).contains(&s.len()) && s.chars().all(|c| c.is_alphabetic() || c == '.')
}

fn normalize_archive_entry_path(raw: &str, is_dir: bool) -> Result<Vec<&str>, RegistryError> {
  if raw.is_empty() {
    return Err(RegistryError::ArchiveAudit("empty archive entry path".into()));
  }
  if raw.starts_with('/') || raw.starts_with('\\') || raw.starts_with('-') {
    return Err(RegistryError::ArchiveAudit(format!(
      "disallowed archive entry prefix `{}`",
      clean_term(raw)
    )));
  }
  if has_windows_drive_prefix(raw) || raw.contains(':') {
    return Err(RegistryError::ArchiveAudit(format!(
      "drive prefix or colon rejected in archive entry `{}`",
      clean_term(raw)
    )));
  }

  let trimmed = if is_dir {
    raw.strip_suffix('/').or_else(|| raw.strip_suffix('\\')).unwrap_or(raw)
  } else {
    if raw.ends_with('/') || raw.ends_with('\\') {
      return Err(RegistryError::ArchiveAudit(format!(
        "regular file entry ends with path separator `{}`",
        clean_term(raw)
      )));
    }
    raw
  };

  let mut out = Vec::new();
  for seg in trimmed.split(['/', '\\']) {
    if seg.is_empty() {
      return Err(RegistryError::ArchiveAudit(format!(
        "empty path segment in archive entry `{}`",
        clean_term(raw)
      )));
    }
    if seg == ".." {
      return Err(RegistryError::ArchiveAudit(format!(
        "path traversal `..` in archive entry `{}`",
        clean_term(raw)
      )));
    }
    if has_windows_drive_prefix(seg) || seg.contains(':') {
      return Err(RegistryError::ArchiveAudit("drive prefix in path segment".into()));
    }
    if seg != "." {
      if is_windows_reserved_device_name(seg) {
        return Err(RegistryError::ArchiveAudit(format!(
          "reserved Windows device name `{}` in archive entry",
          clean_term(seg)
        )));
      }
      out.push(seg);
    }
  }
  Ok(out)
}

fn has_windows_drive_prefix(s: &str) -> bool {
  let b = s.as_bytes();
  b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
  let stem = seg.split('.').next().unwrap_or(seg);
  WINDOWS_RESERVED_NAMES.iter().any(|r| stem.eq_ignore_ascii_case(r))
}

fn has_control_or_bidi(s: &str) -> bool {
  s.chars().any(|c| {
    matches!(
      c,
      '\x00'..='\x1F' | '\x7F' | '\u{0080}'..='\u{009F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::manifest::ArchiveFormat;
  use std::cell::Cell;

  struct TempEnv(PathBuf);
  impl TempEnv {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
      let root = std::env::temp_dir().join(format!("kvor-reg-inst-{tag}-{}-{nanos}-{seq}", std::process::id()));
      fs::create_dir_all(root.join("home"))?;
      Ok(Self(root))
    }
    fn kvor_dir(&self) -> PathBuf {
      self.0.join("home").join(".kvor")
    }
  }
  impl Drop for TempEnv {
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

  #[test]
  fn curl_command_has_q_first_and_scrubbed_env() {
    let curl = Path::new(if cfg!(windows) { r"C:\Windows\System32\curl.exe" } else { "/usr/bin/curl" });
    let cmd = build_curl_command(curl, "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff.tar.gz", Path::new("/tmp/archive"));
    let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    assert_eq!(args.first().map(String::as_str), Some("-q"));
    assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
    assert!(args.contains(&"--tlsv1.2".to_owned()));
    assert!(args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
    assert!(args.windows(2).any(|w| w == ["--max-filesize", "262144000"]));
    assert!(args.windows(2).any(|w| w == ["--max-redirs", "5"]));
    assert!(args.windows(2).any(|w| w == ["--connect-timeout", "15"]));
    assert!(args.windows(2).any(|w| w == ["--max-time", "180"]));
    for (k, _) in cmd.get_envs() {
      let ks = k.to_string_lossy();
      assert!(
        ["SystemRoot", "TEMP", "TMP", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE"]
          .iter()
          .any(|ok| ks.eq_ignore_ascii_case(ok)),
        "unexpected preserved env var: {ks}"
      );
    }
  }

  #[test]
  fn tar_audit_accepts_gnu_and_bsdtar_and_rejects_attacks() -> Result<(), Box<dyn std::error::Error>> {
    let gnu_ok = "\
drwxr-xr-x runner/docker 0 2024-03-15 12:34 ruff-x86_64-unknown-linux-gnu/
-rwxr-xr-x runner/docker 1048576 2024-03-15 12:34 ruff-x86_64-unknown-linux-gnu/ruff
-rw-r--r-- runner/docker 120 2024-03-15 12:34 ruff-x86_64-unknown-linux-gnu/README.md
";
    let sel = audit_tar_listing(gnu_ok, "ruff")?;
    assert_eq!(sel.raw_entry, "ruff-x86_64-unknown-linux-gnu/ruff");
    assert_eq!(sel.components, vec!["ruff-x86_64-unknown-linux-gnu", "ruff"]);
    assert_eq!(sel.expected_size, 1_048_576);

    let bsd_ok = "\
drwxrwxrwx  0 0      0           0 Dec 14 09:51 ./
-rwxrwxrwx  0 0      0       12345 Jan 05  2020 ./ruff.exe
";
    let sel_bsd = audit_tar_listing(bsd_ok, "ruff.exe")?;
    assert_eq!(sel_bsd.raw_entry, "./ruff.exe");
    assert_eq!(sel_bsd.components, vec!["ruff.exe"]);

    let bad_listings = [
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 ../evil\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 a/../../evil\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 /etc/passwd\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 \\Windows\\System32\\evil\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 C:evil\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 -checkpoint=1\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "lrwxr-xr-x 0/0 0 2024-03-15 12:34 link -> /etc/passwd\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "hrwxr-xr-x 0/0 0 2024-03-15 12:34 hard link to ruff\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "brw-rw---- 0/0 1,3 2024-03-15 12:34 devnode\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "crw-rw---- 0/0 1,3 2024-03-15 12:34 chnode\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "prw-rw---- 0/0 0 2024-03-15 12:34 pipe\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 524288001 2024-03-15 12:34 big.txt\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 a/b/ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 ruff\n-rwxr-xr-x 0/0 100 2024-03-15 12:34 sub/ruff\n",
      "-rwxr-xr-x 0/0 100 2024-03-15 12:34 other.txt\n",
    ];
    for bad in bad_listings {
      assert!(audit_tar_listing(bad, "ruff").is_err(), "accepted unsafe listing: {bad}");
    }

    let mut over_entries = String::new();
    for i in 0..=256 {
      use std::fmt::Write as _;
      let _ = writeln!(over_entries, "-rw-r--r-- 0/0 1 2024-03-15 12:34 f{i}.txt");
    }
    assert!(audit_tar_listing(&over_entries, "ruff").is_err());
    Ok(())
  }

  #[test]
  fn tar_audit_accepts_busybox_format_and_rejects_attacks() -> Result<(), Box<dyn std::error::Error>> {
    let busybox_ok = "\
drwxr-xr-x 0/0         0 2025-01-15 12:34:56 ruff-x86_64/
-rwxr-xr-x 0/0     12345 2025-01-15 12:34:56 ruff-x86_64/ruff
-rw-r--r-- 1000/1000 50 2025-01-15 00:01:02 ruff-x86_64/LICENSE
";
    let sel = audit_tar_listing(busybox_ok, "ruff")?;
    assert_eq!(sel.raw_entry, "ruff-x86_64/ruff");
    assert_eq!(sel.components, vec!["ruff-x86_64", "ruff"]);
    assert_eq!(sel.expected_size, 12_345);

    for bad in [
      "-rwxr-xr-x 0/0\t12345 2025-01-15 12:34:56 ruff\n",
      "-rwxr-xr-x 0/0 12345 2025-01-15 12:34:56 ../ruff\n",
      "lrwxr-xr-x 0/0 0 2025-01-15 12:34:56 ruff -> /bin/sh\n",
      "hrwxr-xr-x 0/0 0 2025-01-15 12:34:56 ruff link to /bin/sh\n",
      "crw-rw-rw- 0/0 1,3 2025-01-15 12:34:56 null\n-rwxr-xr-x 0/0 10 2025-01-15 12:34:56 ruff\n",
      "-rwxr-xr-x 0/0 10 2025-01-15 12:34:56 a/b/ruff\n",
      "-rwxr-xr-x 0/0 524288001 2025-01-15 12:34:56 ruff\n",
    ] {
      assert!(audit_tar_listing(bad, "ruff").is_err(), "accepted bad busybox listing: {bad}");
    }
    Ok(())
  }

  #[test]
  fn preserve_curl_env_validates_ca_paths_strictly() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempEnv::new("ca-env")?;
    let ca_file = tmp.0.join("ca.pem");
    let ca_dir = tmp.0.join("certs");
    fs::write(&ca_file, b"-----BEGIN CERTIFICATE-----\n")?;
    fs::create_dir_all(&ca_dir)?;
    let missing = tmp.0.join("missing.pem");
    let dotdot = tmp.0.join("a").join("..").join("ca.pem");
    let ca_newline = format!("{}\n", ca_file.display());
    let ca_nul = format!("{}\0", ca_file.display());

    // Valid values preserved
    let mut cmd_ok = Command::new("curl");
    cmd_ok.env_clear();
    preserve_curl_env_from(
      &mut cmd_ok,
      [
        (OsString::from("SSL_CERT_FILE"), ca_file.as_os_str().to_os_string()),
        (OsString::from("CURL_CA_BUNDLE"), ca_file.as_os_str().to_os_string()),
        (OsString::from("SSL_CERT_DIR"), ca_dir.as_os_str().to_os_string()),
        (OsString::from("GITHUB_TOKEN"), OsString::from("secret")),
      ],
      false,
    );
    let kept: Vec<String> = cmd_ok.get_envs().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    assert!(kept.contains(&"SSL_CERT_FILE".to_owned()));
    assert!(kept.contains(&"CURL_CA_BUNDLE".to_owned()));
    assert!(kept.contains(&"SSL_CERT_DIR".to_owned()));
    assert!(!kept.contains(&"GITHUB_TOKEN".to_owned()));

    // Invalid values dropped
    for (k, v) in [
      ("SSL_CERT_FILE", OsString::from("relative/ca.pem")),
      ("SSL_CERT_FILE", dotdot.as_os_str().to_os_string()),
      ("SSL_CERT_FILE", missing.as_os_str().to_os_string()),
      ("SSL_CERT_FILE", ca_dir.as_os_str().to_os_string()),
      ("SSL_CERT_FILE", OsString::from(ca_newline)),
      ("SSL_CERT_FILE", OsString::from(ca_nul)),
      ("SSL_CERT_FILE", OsString::from("a".repeat(MAX_CA_ENV_BYTES + 1))),
      ("CURL_CA_BUNDLE", ca_dir.as_os_str().to_os_string()),
      ("SSL_CERT_DIR", ca_file.as_os_str().to_os_string()),
      ("SSL_CERT_DIR", missing.as_os_str().to_os_string()),
      ("SSL_CERT_FILE", OsString::from(r"\\192.0.2.9\share\ca.pem")),
      ("SSL_CERT_FILE", OsString::from(r"/\192.0.2.9\share\ca.pem")),
      ("SSL_CERT_FILE", OsString::from(r"\/192.0.2.9\share\ca.pem")),
      ("SSL_CERT_FILE", OsString::from(r"\\?\UNC\192.0.2.9\share\ca.pem")),
      ("SSL_CERT_FILE", OsString::from(r"\\.\pipe\evil")),
      ("SSL_CERT_FILE", OsString::from(r"\??\pipe\evil")),
      ("SSL_CERT_FILE", OsString::from(r"\??\C:\ca.pem")),
      ("SSL_CERT_FILE", OsString::from(r"C:\CON")),
      ("SSL_CERT_FILE", OsString::from(format!("{}/./ca.pem", tmp.0.display()))),
    ] {
      let mut cmd_bad = Command::new("curl");
      cmd_bad.env_clear();
      preserve_curl_env_from(&mut cmd_bad, [(OsString::from(k), v)], false);
      assert_eq!(cmd_bad.get_envs().count(), 0, "should drop invalid {k}");
    }
    Ok(())
  }

  #[test]
  fn staging_dir_lives_under_bin_and_musl_target_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempEnv::new("staging-bin")?;
    let bin_dir = tmp.kvor_dir().join("bin");
    fs::create_dir_all(&bin_dir)?;
    let staged_path = {
      let staging = StagingDir::create(&bin_dir, false)?;
      assert_eq!(staging.path.parent(), Some(bin_dir.as_path()));
      assert!(staging.path.exists());
      staging.path.clone()
    };
    assert!(!staged_path.exists(), "StagingDir Drop must clean up");

    let ephemeral_bin = tmp.kvor_dir().join("ephemeral_bin");
    fs::create_dir_all(&ephemeral_bin)?;
    {
      let staging = StagingDir::create(&ephemeral_bin, true)?;
      assert!(staging.path.exists());
    }
    assert!(!ephemeral_bin.exists(), "newly created empty bin dir must be removed on failure");

    let fetcher = SpyFetcher { payload: Vec::new(), calls: Cell::new(0) };
    let err = install_tool_for_target(&tmp.kvor_dir(), ManagedTool::Ruff, TargetTriple::X86_64UnknownLinuxMusl, false, &fetcher);
    assert!(matches!(err, Err(RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Ruff, target: "x86_64-unknown-linux-musl" })));
    assert_eq!(fetcher.calls.get(), 0, "musl without verified pin must never fetch");
    Ok(())
  }

  #[test]
  fn tar_extract_command_places_archive_immediately_after_f_flag() {
    let tar = Path::new("/usr/bin/tar");
    let archive = Path::new("/tmp/staging/archive");
    let out_dir = Path::new("/tmp/staging/out");
    for format in [ArchiveFormat::TarGz, ArchiveFormat::Zip] {
      let cmd = build_tar_extract_command(tar, format, archive, out_dir, "ruff");
      assert_eq!(cmd.get_current_dir(), Some(out_dir));
      let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
      assert_eq!(args.get(1).map(String::as_str), Some("/tmp/staging/archive"), "archive must directly follow -f flag: {args:?}");
      let flag = args.first().map_or("", String::as_str);
      assert!(flag.ends_with('f') && flag.starts_with('-'), "expected combined flag ending in 'f', got {flag:?}");
      if cfg!(unix) {
        assert!(flag.contains('o'), "Unix tar extract must include -o before -f: {flag:?}");
      }
      assert!(!args.iter().any(|a| a == "-o"), "-o must never appear as standalone arg after -f: {args:?}");
    }
  }

  #[test]
  fn corrupted_digest_rejected_before_tar_and_staging_cleaned() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempEnv::new("digest")?;
    let kvor = tmp.kvor_dir();
    let fetcher = SpyFetcher { payload: b"not-a-tar-or-zip-archive".to_vec(), calls: Cell::new(0) };
    let res = install_tool(&kvor, ManagedTool::Ruff, false, &fetcher);
    assert!(matches!(res, Err(RegistryError::DigestMismatch { .. })));
    assert_eq!(fetcher.calls.get(), 1);
    let bin_dir = kvor.join("bin");
    if bin_dir.exists() {
      for entry in fs::read_dir(&bin_dir)? {
        let name = entry?.file_name();
        assert!(!name.to_string_lossy().starts_with(".staging-"), "leaked staging dir in bin");
      }
    }
    for entry in fs::read_dir(&kvor)? {
      let name = entry?.file_name();
      assert!(!name.to_string_lossy().starts_with(".staging-"), "leaked staging dir");
    }
    Ok(())
  }

  #[test]
  fn end_to_end_roundtrip_with_real_tar_and_mock_fetcher() -> Result<(), Box<dyn std::error::Error>> {
    let Some(host_target) = current_target() else {
      return Ok(());
    };
    let tmp = TempEnv::new("e2e")?;
    let kvor = tmp.kvor_dir();

    // Build a real archive using OS-pinned tar.
    let src_dir = tmp.0.join("src").join("tvek-0.1.6");
    fs::create_dir_all(&src_dir)?;
    let tool = ManagedTool::Tvek;
    let bin_payload = b"#!/bin/sh\necho tvek 0.1.6\n";
    fs::write(src_dir.join(tool.exe_name()), bin_payload)?;
    fs::write(src_dir.join("README.txt"), b"readme")?;

    let archive_path = tmp.0.join("tvek.tar.gz");
    let tar = resolve_os_tar()?;
    let st = build_tar_command(&tar)
      .arg("-czf")
      .arg(&archive_path)
      .arg("-C")
      .arg(tmp.0.join("src"))
      .arg("tvek-0.1.6")
      .status()?;
    assert!(st.success());

    let archive_bytes = fs::read(&archive_path)?;
    let archive_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&archive_bytes)).leak();
    let spec = ArtifactSpec {
      tool,
      version: tool.pinned_version(),
      target: host_target,
      format: ArchiveFormat::TarGz,
      url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek.tar.gz",
      sha256: archive_sha,
    };

    let fetcher = SpyFetcher { payload: archive_bytes, calls: Cell::new(0) };

    // 1. Install
    let r1 = install_spec(&kvor, &spec, false, &fetcher)?;
    assert_eq!(r1.outcome, InstallOutcome::Installed);
    assert_eq!(fetcher.calls.get(), 1);
    assert_eq!(fs::read(&r1.executable)?, bin_payload);

    // 2. Idempotent skip (zero network)
    let r2 = install_spec(&kvor, &spec, false, &fetcher)?;
    assert_eq!(r2.outcome, InstallOutcome::UpToDate);
    assert_eq!(fetcher.calls.get(), 1);

    // 3. Force reinstall
    let r3 = install_spec(&kvor, &spec, true, &fetcher)?;
    assert_eq!(r3.outcome, InstallOutcome::Updated);
    assert_eq!(fetcher.calls.get(), 2);

    // 4. List reports Installed
    let listed = list_tools(&kvor)?;
    let tvek_entry = listed.iter().find(|e| e.tool == tool).ok_or("missing list entry")?;
    assert_eq!(tvek_entry.status, ToolStatus::Installed);

    // 5. Drift detection -> Modified
    fs::write(&r1.executable, b"tampered")?;
    let listed_mod = list_tools(&kvor)?;
    let tvek_mod = listed_mod.iter().find(|e| e.tool == tool).ok_or("missing list entry")?;
    assert_eq!(tvek_mod.status, ToolStatus::Modified);

    // 6. Update heals drift
    let r4 = update_spec(&kvor, &spec, &fetcher)?;
    assert_eq!(r4.outcome, InstallOutcome::Updated);
    assert_eq!(fs::read(&r1.executable)?, bin_payload);
    assert_eq!(fetcher.calls.get(), 3);

    // 7. Remove cleans binary + receipt
    let rem = remove_tool(&kvor, tool)?;
    assert!(rem.removed_binary && rem.removed_receipt);
    assert!(!r1.executable.exists());
    assert!(matches!(update_spec(&kvor, &spec, &fetcher), Err(RegistryError::NotInstalled(_))));

    // 8. Untracked binary in ~/.kvor/bin reports Modified; missing binary with receipt reports Missing; outdated version reports Outdated.
    let bin_dir = kvor.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let untracked = bin_dir.join(tool.exe_name());
    fs::write(&untracked, b"untracked")?;
    let mod_entry = list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing entry")?;
    assert_eq!(mod_entry.status, ToolStatus::Modified);

    // 9. Update_all heals untracked binary when using pinned spec or remove_tool cleans it.
    let rem2 = remove_tool(&kvor, tool)?;
    assert!(rem2.removed_binary && !rem2.removed_receipt);
    let missing_entry = list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing entry")?;
    assert_eq!(missing_entry.status, ToolStatus::Missing);

    let mut outdated_store = crate::store::ReceiptStore::default();
    let bin_sha = to_hex(&crate::sha256::sha256_bytes(b"oldbin"));
    fs::write(&untracked, b"oldbin")?;
    outdated_store.tools.insert(
      tool,
      InstalledRecord {
        version: "0.0.1".into(),
        target: host_target.into(),
        archive_sha256: archive_sha.into(),
        bin_sha256: bin_sha,
        installed_at: 1,
      },
    );
    save_receipts(&kvor, &outdated_store)?;
    let out_entry = list_tools(&kvor)?.into_iter().find(|e| e.tool == tool).ok_or("missing entry")?;
    assert_eq!(out_entry.status, ToolStatus::Outdated);
    let _ = remove_tool(&kvor, tool)?;

    // Verify no leftover staging/temp files in ~/.kvor
    for entry in fs::read_dir(&kvor)? {
      let name = entry?.file_name();
      let s = name.to_string_lossy();
      assert!(!s.starts_with(".staging-") && !s.ends_with(".tmp"), "leaked temp path {s}");
    }
    Ok(())
  }

  #[cfg(windows)]
  #[test]
  fn windows_zip_roundtrip_via_bsdtar() -> Result<(), Box<dyn std::error::Error>> {
    let Some(host_target) = current_target() else {
      return Ok(());
    };
    let tmp = TempEnv::new("win-zip")?;
    let kvor = tmp.kvor_dir();
    let src_dir = tmp.0.join("src");
    fs::create_dir_all(&src_dir)?;
    let tool = ManagedTool::Svol;
    let bin_payload = b"MZ-dummy-svol-exe";
    fs::write(src_dir.join(tool.exe_name()), bin_payload)?;

    let zip_path = tmp.0.join("svol.zip");
    let tar = resolve_os_tar()?;
    let st = build_tar_command(&tar)
      .arg("-a")
      .arg("-cf")
      .arg(&zip_path)
      .arg("-C")
      .arg(&src_dir)
      .arg(tool.exe_name())
      .status()?;
    assert!(st.success());

    let zip_bytes = fs::read(&zip_path)?;
    let zip_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&zip_bytes)).leak();
    let spec = ArtifactSpec {
      tool,
      version: tool.pinned_version(),
      target: host_target,
      format: ArchiveFormat::Zip,
      url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol.zip",
      sha256: zip_sha,
    };
    let fetcher = SpyFetcher { payload: zip_bytes, calls: Cell::new(0) };
    let res = install_spec(&kvor, &spec, false, &fetcher)?;
    assert_eq!(res.outcome, InstallOutcome::Installed);
    assert_eq!(fs::read(&res.executable)?, bin_payload);
    Ok(())
  }

  #[test]
  fn raw_binary_install_roundtrip_and_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let Some(host_target) = current_target() else {
      return Ok(());
    };
    let tmp = TempEnv::new("raw-bin")?;
    let kvor = tmp.kvor_dir();
    let payload = b"#!/bin/sh\necho biome 2.6.11\n";
    let sha: &'static str = to_hex(&crate::sha256::sha256_bytes(payload)).leak();
    let spec = ArtifactSpec {
      tool: ManagedTool::Biome,
      version: ManagedTool::Biome.pinned_version(),
      target: host_target,
      format: ArchiveFormat::RawBinary,
      url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
      sha256: sha,
    };
    let res = install_spec(&kvor, &spec, false, &SpyFetcher { payload: payload.to_vec(), calls: Cell::new(0) })?;
    assert_eq!(res.outcome, InstallOutcome::Installed);
    assert_eq!(fs::read(&res.executable)?, payload);
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(fs::metadata(&res.executable)?.permissions().mode() & 0o777, 0o755);
    }

    // 0-byte raw binary rejected
    let empty_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&[])).leak();
    let empty_spec = ArtifactSpec { sha256: empty_sha, ..spec };
    let empty_res = install_spec(&kvor, &empty_spec, true, &SpyFetcher { payload: Vec::new(), calls: Cell::new(0) });
    assert!(matches!(empty_res, Err(RegistryError::ArchiveAudit(_))));
    assert_eq!(fs::read(&res.executable)?, payload, "failed reinstall must preserve existing binary");

    // > MAX_BIN_BYTES raw binary rejected by stage_raw_binary
    let big_file = tmp.0.join("oversized.bin");
    fs::File::create(&big_file)?.set_len(MAX_BIN_BYTES + 1)?;
    let big_out = tmp.0.join("big_out");
    fs::create_dir_all(&big_out)?;
    assert!(matches!(stage_raw_binary(&big_file, &big_out, ManagedTool::Biome.exe_name()), Err(RegistryError::ArchiveAudit(_))));

    #[cfg(not(unix))]
    {
      let gz_dummy = tmp.0.join("dummy.gz");
      fs::write(&gz_dummy, b"\x1f\x8b\x08\x00")?;
      assert!(matches!(
        decompress_gzip_bounded(&gz_dummy, &big_out, ManagedTool::Taplo.exe_name()),
        Err(RegistryError::ArchiveAudit(_))
      ));
    }
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn gzip_roundtrip_bomb_and_corruption_on_unix() -> Result<(), Box<dyn std::error::Error>> {
    let Some(host_target) = current_target() else {
      return Ok(());
    };
    let tmp = TempEnv::new("gzip")?;
    let kvor = tmp.kvor_dir();
    let gzip = resolve_os_gzip()?;
    let payload = b"#!/bin/sh\necho taplo 0.10.0\n";
    let raw_file = tmp.0.join("taplo.raw");
    fs::write(&raw_file, payload)?;
    let gz_out = Command::new(&gzip).arg("-c").arg(&raw_file).output()?;
    assert!(gz_out.status.success());
    let gz_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&gz_out.stdout)).leak();
    let spec = ArtifactSpec {
      tool: ManagedTool::Taplo,
      version: ManagedTool::Taplo.pinned_version(),
      target: host_target,
      format: ArchiveFormat::Gzip,
      url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
      sha256: gz_sha,
    };
    let res = install_spec(&kvor, &spec, false, &SpyFetcher { payload: gz_out.stdout, calls: Cell::new(0) })?;
    assert_eq!(res.outcome, InstallOutcome::Installed);
    assert_eq!(fs::read(&res.executable)?, payload);

    // Corrupt gz payload (matching sha256) fails closed
    let bad_gz = b"not-valid-gzip".to_vec();
    let bad_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&bad_gz)).leak();
    let bad_spec = ArtifactSpec { sha256: bad_sha, ..spec };
    assert!(matches!(install_spec(&kvor, &bad_spec, true, &SpyFetcher { payload: bad_gz, calls: Cell::new(0) }), Err(RegistryError::ArchiveAudit(_))));

    // 0-byte uncompressed payload inside valid .gz fails closed
    let zero_file = tmp.0.join("empty.raw");
    fs::write(&zero_file, [])?;
    let zero_gz = Command::new(&gzip).arg("-c").arg(&zero_file).output()?;
    assert!(zero_gz.status.success());
    let zero_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&zero_gz.stdout)).leak();
    let zero_spec = ArtifactSpec { sha256: zero_sha, ..spec };
    assert!(matches!(install_spec(&kvor, &zero_spec, true, &SpyFetcher { payload: zero_gz.stdout, calls: Cell::new(0) }), Err(RegistryError::ArchiveAudit(_))));

    // > MAX_BIN_BYTES gzip bomb fails closed + kills child + preserves existing binary
    let bomb_file = tmp.0.join("bomb.raw");
    fs::File::create(&bomb_file)?.set_len(MAX_BIN_BYTES + 1)?;
    let bomb_gz = Command::new(&gzip).arg("-c").arg(&bomb_file).output()?;
    assert!(bomb_gz.status.success());
    let bomb_sha: &'static str = to_hex(&crate::sha256::sha256_bytes(&bomb_gz.stdout)).leak();
    let bomb_spec = ArtifactSpec { sha256: bomb_sha, ..spec };
    assert!(matches!(install_spec(&kvor, &bomb_spec, true, &SpyFetcher { payload: bomb_gz.stdout, calls: Cell::new(0) }), Err(RegistryError::ArchiveAudit(_))));
    assert_eq!(fs::read(&res.executable)?, payload);
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_trusted_system_bin_pair_rejects_symlinks_and_writable_dirs() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempEnv::new("sys-bin")?;
    let parent = tmp.0.join("local");
    let bin = parent.join("bin");
    fs::create_dir_all(&bin)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    #[cfg(target_os = "linux")]
    assert!(is_trusted_system_bin_pair(&parent, &bin));

    fs::set_permissions(&parent, fs::Permissions::from_mode(0o775))?;
    assert!(!is_trusted_system_bin_pair(&parent, &bin));
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))?;

    fs::set_permissions(&bin, fs::Permissions::from_mode(0o775))?;
    assert!(!is_trusted_system_bin_pair(&parent, &bin));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;

    let sym_parent = tmp.0.join("sym_local");
    std::os::unix::fs::symlink(&parent, &sym_parent)?;
    assert!(!is_trusted_system_bin_pair(&sym_parent, &sym_parent.join("bin")));

    let sym_bin = parent.join("sym_bin");
    std::os::unix::fs::symlink(&bin, &sym_bin)?;
    assert!(!is_trusted_system_bin_pair(&parent, &sym_bin));
    Ok(())
  }
}
