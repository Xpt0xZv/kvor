#![forbid(unsafe_code)]
//! Fail-closed `~/.kvor/installed.json` receipt store and directory/file permission hardening.

use crate::RegistryError;
use crate::manifest::ManagedTool;
use crate::sha256::is_sha256_hex;
use kvor_json::{JsonValue, obj, parse_json_bytes, to_json_string};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Receipt file name inside `~/.kvor`.
pub const RECEIPT_FILE_NAME: &str = "installed.json";
/// Hard cap on `installed.json` size (`64 KiB`).
pub const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
/// Supported receipt schema version.
pub const RECEIPT_STORE_VERSION: u32 = 1;
/// Maximum bytes read from `/proc/self/status` (`16 KiB`).
pub const MAX_PROC_STATUS_BYTES: usize = 16 * 1024;
/// Directory name appended to `XDG_STATE_HOME` / `XDG_DATA_HOME`.
pub const KVOR_XDG_DIR: &str = "kvor";
const KVOR_STATE_DIR: &str = ".kvor";
pub const SECRET_DIRS: &[&str] = &[".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure", ".gcloud", ".m2", KVOR_STATE_DIR];

/// Canonicalized state directory location and its verified existing ancestor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedStateDir {
  /// Target `kvor` state directory (canonicalized existing ancestor plus any missing leaf tail).
  pub kvor_dir: PathBuf,
  /// Canonicalized longest existing ancestor directory (or `kvor_dir` itself if it already exists).
  pub existing_ancestor: PathBuf,
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Recorded installation state for a single managed tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledRecord {
  pub version: String,
  pub target: String,
  pub archive_sha256: String,
  pub bin_sha256: String,
  pub installed_at: u64,
}

/// Receipt store persisted at `~/.kvor/installed.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptStore {
  pub version: u32,
  pub tools: BTreeMap<ManagedTool, InstalledRecord>,
}

impl Default for ReceiptStore {
  fn default() -> Self {
    Self { version: RECEIPT_STORE_VERSION, tools: BTreeMap::new() }
  }
}

/// Resolves the `kvor` state directory from the current process environment.
#[must_use]
pub fn resolve_kvor_dir() -> Option<ResolvedStateDir> {
  resolve_kvor_dir_with(|key| std::env::var_os(key))
}

/// Resolves the `kvor` state directory using an injected env lookup (parity contract with `kvor_core::state`).
#[must_use]
pub fn resolve_kvor_dir_with<F>(get_env: F) -> Option<ResolvedStateDir>
where
  F: Fn(&str) -> Option<OsString>,
{
  resolve_kvor_dir_with_platform(get_env, cfg!(windows))
}

/// Platform-parameterized state directory resolver matching `kvor_core::state::resolve_kvor_dir_with_platform`.
#[must_use]
pub fn resolve_kvor_dir_with_platform<F>(get_env: F, is_windows: bool) -> Option<ResolvedStateDir>
where
  F: Fn(&str) -> Option<OsString>,
{
  if let Some(raw_kvor_home) = get_env("KVOR_HOME").filter(|v| !v.is_empty()) {
    let clean = clean_valid_base_path(&raw_kvor_home)?;
    return canonicalize_state_target(&clean, true);
  }

  let home_raw = if is_windows {
    get_env("USERPROFILE")
      .filter(|v| !v.is_empty())
      .or_else(|| get_env("HOME").filter(|v| !v.is_empty()))
  } else {
    get_env("HOME").filter(|v| !v.is_empty())
  };
  let canon_home = home_raw.as_deref().and_then(canonicalize_existing_home);
  if let Some(ref home) = canon_home {
    let candidate = home.join(KVOR_STATE_DIR);
    match fs::symlink_metadata(&candidate) {
      Err(e) if e.kind() == io::ErrorKind::NotFound => {}
      Ok(_) | Err(_) => {
        return Some(ResolvedStateDir {
          kvor_dir: candidate,
          existing_ancestor: home.clone(),
        });
      }
    }
  }

  if !is_windows {
    for key in ["XDG_STATE_HOME", "XDG_DATA_HOME"] {
      if let Some(raw_xdg) = get_env(key).filter(|v| !v.is_empty())
        && let Some(clean_xdg) = clean_valid_base_path(&raw_xdg)
        && let Some(resolved_xdg) = canonicalize_state_target(&clean_xdg, false)
      {
        let kvor_dir = resolved_xdg.kvor_dir.join(KVOR_XDG_DIR);
        if !has_reserved_device_name(&kvor_dir)
          && !is_secret_or_vcs_path_allowing_kvor_state(&kvor_dir)
        {
          return Some(ResolvedStateDir {
            kvor_dir,
            existing_ancestor: resolved_xdg.existing_ancestor,
          });
        }
      }
    }
  }

  canon_home.map(|home| ResolvedStateDir {
    kvor_dir: home.join(KVOR_STATE_DIR),
    existing_ancestor: home,
  })
}

/// Returns the resolved `kvor` state directory (`KVOR_HOME`, existing `~/.kvor`, Unix XDG fallback, or default `~/.kvor`).
#[must_use]
pub fn default_kvor_dir() -> Option<PathBuf> {
  resolve_kvor_dir().map(|r| r.kvor_dir)
}

/// Parses effective UID and GID (field index 1 of `Uid:` and `Gid:`) from Linux `/proc/self/status`.
#[must_use]
pub fn parse_proc_status_ids(raw: &str) -> Option<(u32, u32)> {
  if raw.len() > MAX_PROC_STATUS_BYTES {
    return None;
  }
  let mut user_id = None;
  let mut group_id = None;
  for line in raw.lines() {
    if let Some(rest) = line.strip_prefix("Uid:") {
      if user_id.is_some() {
        return None;
      }
      user_id = Some(parse_effective_id_field(rest)?);
    } else if let Some(rest) = line.strip_prefix("Gid:") {
      if group_id.is_some() {
        return None;
      }
      group_id = Some(parse_effective_id_field(rest)?);
    }
  }
  Some((user_id?, group_id?))
}

fn parse_effective_id_field(rest: &str) -> Option<u32> {
  let mut parts = rest.split_ascii_whitespace();
  let _real = parts.next()?.parse::<u32>().ok()?;
  parts.next()?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn effective_uid() -> io::Result<u32> {
  let file = File::open("/proc/self/status")?;
  let mut raw = Vec::with_capacity(2048.min(MAX_PROC_STATUS_BYTES));
  file
    .take((MAX_PROC_STATUS_BYTES as u64) + 1)
    .read_to_end(&mut raw)?;
  if raw.len() > MAX_PROC_STATUS_BYTES {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "/proc/self/status exceeded byte limit",
    ));
  }
  let text = std::str::from_utf8(&raw)
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "/proc/self/status is not valid UTF-8"))?;
  parse_proc_status_ids(text)
    .map(|(uid, _)| uid)
    .ok_or_else(|| {
      io::Error::new(
        io::ErrorKind::InvalidData,
        "missing or invalid Uid/Gid in /proc/self/status",
      )
    })
}

#[cfg(unix)]
pub(crate) fn verify_owner_uid(parent: &Path, actual_uid: u32) -> io::Result<bool> {
  #[cfg(target_os = "linux")]
  {
    let _ = parent;
    Ok(actual_uid == effective_uid()?)
  }
  #[cfg(not(target_os = "linux"))]
  {
    Ok(actual_uid == non_linux_reference_uid(parent)?)
  }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn non_linux_reference_uid(parent: &Path) -> io::Result<u32> {
  non_linux_reference_uid_with(
    parent,
    std::env::var_os("HOME").as_deref(),
    &std::env::temp_dir(),
  )
}

#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn select_reference_uid(home_uid: Option<u32>, temp_uid: Option<u32>, parent_uid: Option<u32>) -> io::Result<u32> {
  if let Some(uid) = home_uid {
    return Ok(uid);
  }
  if let Some(uid) = temp_uid.filter(|&u| u != 0) {
    return Ok(uid);
  }
  if let Some(uid) = parent_uid.filter(|&u| u != 0) {
    return Ok(uid);
  }
  Err(io::Error::new(
    io::ErrorKind::PermissionDenied,
    "cannot determine non-root reference UID for kvor state dir",
  ))
}

#[cfg(any(all(unix, not(target_os = "linux")), all(unix, test)))]
fn non_linux_reference_uid_with(
  parent: &Path,
  home_env: Option<&OsStr>,
  temp_dir: &Path,
) -> io::Result<u32> {
  use std::os::unix::fs::MetadataExt;
  let home_uid = home_env
    .filter(|v| !v.is_empty())
    .and_then(clean_valid_base_path)
    .and_then(|clean_home| {
      let meta = fs::symlink_metadata(clean_home).ok()?;
      (!meta.file_type().is_symlink() && meta.is_dir()).then(|| meta.uid())
    });
  let temp_uid = clean_valid_base_path(temp_dir.as_os_str()).and_then(|clean_tmp| {
    let meta = fs::symlink_metadata(clean_tmp).ok()?;
    (!meta.file_type().is_symlink() && meta.is_dir()).then(|| meta.uid())
  });
  let parent_uid = fs::symlink_metadata(parent).ok().and_then(|meta| {
    (!meta.file_type().is_symlink() && meta.is_dir()).then(|| meta.uid())
  });
  select_reference_uid(home_uid, temp_uid, parent_uid)
}

#[cfg(unix)]
pub(crate) fn is_owned_by_root_or_current_user(parent: &Path, actual_uid: u32) -> io::Result<bool> {
  if actual_uid == 0 {
    return Ok(true);
  }
  verify_owner_uid(parent, actual_uid)
}

pub(crate) fn is_unc_or_leading_double_slash(raw: &Path) -> bool {
  #[cfg(unix)]
  {
    use std::os::unix::ffi::OsStrExt;
    if matches!(raw.as_os_str().as_bytes(), [b'\\' | b'/', b'\\' | b'/', ..]) {
      return true;
    }
  }
  let lossy = raw.as_os_str().to_string_lossy();
  if matches!(lossy.as_bytes(), [b'\\' | b'/', b'\\' | b'/', ..]) {
    return true;
  }
  raw.components().any(|c| {
    matches!(
      c,
      Component::Prefix(pfx) if matches!(pfx.kind(), std::path::Prefix::UNC(..) | std::path::Prefix::VerbatimUNC(..))
    )
  })
}

fn clean_valid_base_path(raw: &OsStr) -> Option<PathBuf> {
  if raw.is_empty() {
    return None;
  }
  #[cfg(unix)]
  {
    use std::os::unix::ffi::OsStrExt;
    if raw.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7F) {
      return None;
    }
  }
  if raw.to_string_lossy().chars().any(char::is_control) {
    return None;
  }
  let raw_path = Path::new(raw);
  if is_unc_or_leading_double_slash(raw_path) || has_reserved_device_name(raw_path) {
    return None;
  }
  let clean = strip_windows_verbatim_prefix(raw_path);
  if clean.as_os_str().is_empty()
    || !clean.is_absolute()
    || clean
      .components()
      .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    || clean
      .to_string_lossy()
      .split(['/', '\\'])
      .any(|seg| seg == "." || seg == "..")
    || !clean
      .components()
      .any(|c| matches!(c, Component::Normal(_)))
    || has_reserved_device_name(&clean)
    || is_secret_or_vcs_path_allowing_kvor_state(&clean)
  {
    return None;
  }
  Some(clean)
}

fn canonicalize_existing_home(raw: &OsStr) -> Option<PathBuf> {
  let clean = clean_valid_base_path(raw)?;
  let canon = strip_windows_verbatim_prefix(&fs::canonicalize(&clean).ok()?);
  if !canon.components().any(|c| matches!(c, Component::Normal(_)))
    || has_reserved_device_name(&canon)
    || is_secret_or_vcs_path_allowing_kvor_state(&canon)
    || !fs::metadata(&canon).is_ok_and(|m| m.is_dir())
  {
    return None;
  }
  Some(canon)
}

fn canonicalize_state_target(clean: &Path, reject_symlink_leaf: bool) -> Option<ResolvedStateDir> {
  let mut tail = Vec::new();
  let mut cur = clean;
  loop {
    match fs::symlink_metadata(cur) {
      Ok(meta) => {
        if tail.is_empty() {
          if reject_symlink_leaf && (meta.file_type().is_symlink() || !meta.is_dir()) {
            return None;
          }
          if !reject_symlink_leaf && !fs::metadata(cur).is_ok_and(|m| m.is_dir()) {
            return None;
          }
        } else if !fs::metadata(cur).is_ok_and(|m| m.is_dir()) {
          return None;
        }
        break;
      }
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        let seg = cur.file_name()?;
        tail.push(seg.to_os_string());
        cur = cur.parent()?;
      }
      Err(_) => return None,
    }
  }
  let canon_anc = strip_windows_verbatim_prefix(&fs::canonicalize(cur).ok()?);
  if has_reserved_device_name(&canon_anc) || is_secret_or_vcs_path_allowing_kvor_state(&canon_anc) {
    return None;
  }
  let mut kvor_dir = canon_anc.clone();
  for seg in tail.into_iter().rev() {
    kvor_dir.push(seg);
  }
  if !kvor_dir.starts_with(&canon_anc)
    || !kvor_dir
      .components()
      .any(|c| matches!(c, Component::Normal(_)))
    || has_reserved_device_name(&kvor_dir)
    || is_secret_or_vcs_path_allowing_kvor_state(&kvor_dir)
  {
    return None;
  }
  Some(ResolvedStateDir {
    kvor_dir,
    existing_ancestor: canon_anc,
  })
}

pub(crate) fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
  p.to_str().map_or_else(|| p.to_path_buf(), |s| {
    let b = s.as_bytes();
    if b.len() >= 8 && &b[..4] == br"\\?\" && b[4..8].eq_ignore_ascii_case(b"UNC\\") {
      return PathBuf::from(s);
    }
    if b.len() >= 6
      && &b[..4] == br"\\?\"
      && b[4].is_ascii_alphabetic()
      && b[5] == b':'
      && (b.len() == 6 || b[6] == b'\\' || b[6] == b'/')
    {
      return PathBuf::from(&s[4..]);
    }
    PathBuf::from(s)
  })
}

fn to_backslashes(s: &str) -> Cow<'_, str> {
  if s.contains('/') { Cow::Owned(s.replace('/', r"\")) } else { Cow::Borrowed(s) }
}

pub(crate) fn has_reserved_device_name(p: &Path) -> bool {
  let raw = p.as_os_str().to_string_lossy();
  let norm = to_backslashes(&raw);
  if norm.starts_with(r"\\.\") || norm == r"\\." || norm.starts_with(r"\??\") || norm == r"\??" || norm.starts_with(r"\\??\") || norm == r"\\??" {
    return true;
  }
  let b = norm.as_bytes();
  let body = if norm.starts_with(r"\\?\") || norm == r"\\?" {
    if b.len() >= 8 && b[4..8].eq_ignore_ascii_case(b"UNC\\") {
      &norm[8..]
    } else if b.len() >= 6 && b[4].is_ascii_alphabetic() && b[5] == b':' && (b.len() == 6 || b[6] == b'\\') {
      &norm[6..]
    } else {
      return true;
    }
  } else if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
    &norm[2..]
  } else {
    &norm
  };
  for seg in body.split('\\') {
    if seg.is_empty() { continue; }
    if seg != "." && seg != ".." && seg.ends_with([' ', '.']) { return true; }
    let no_ads = seg.split(':').next().unwrap_or("");
    let stem = no_ads.split('.').next().unwrap_or("").trim_end_matches([' ', '.']);
    if is_reserved_stem(stem) || seg.contains(':') { return true; }
  }
  false
}

fn is_reserved_stem(stem: &str) -> bool {
  let b = stem.as_bytes();
  if b.len() < 3 || b.len() > 7 { return false; }
  if ["CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"].iter().any(|d| stem.eq_ignore_ascii_case(d)) {
    return true;
  }
  let pfx = matches!(
    [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase(), b[2].to_ascii_uppercase()],
    [b'C', b'O', b'M'] | [b'L', b'P', b'T']
  );
  pfx && ((b.len() == 4 && matches!(b[3], b'1'..=b'9')) || matches!(&b[3..], b"\xC2\xB9" | b"\xC2\xB2" | b"\xC2\xB3"))
}

#[must_use]
pub fn is_secret_filename(raw_name: &str) -> bool {
  let l_raw = raw_name.to_ascii_lowercase();
  let l = l_raw.trim_end_matches([' ', '.']);
  if l.is_empty() { return false; }
  if l.starts_with(".env") { return !matches!(l, ".env.example" | ".env.sample" | ".env.template"); }
  let ext = Path::new(l).extension().and_then(|e| e.to_str());
  matches!(
    l,
    ".npmrc"
      | ".pypirc"
      | ".netrc"
      | "credentials.json"
      | "application_default_credentials.json"
      | "settings-security.xml"
      | "auth.json"
      | ".tfvars"
      | ".tfvars.json"
      | "trusted-workspaces.json"
      | "installed.json"
  )
    || l.starts_with("id_rsa") || l.starts_with("id_ed25519") || l.starts_with("id_ecdsa")
    || (l.starts_with("client_secret") && ext == Some("json"))
    || l.contains(".tfstate")
    || (ext == Some("json") && l[..l.len() - 5].ends_with(".tfvars"))
    || matches!(ext, Some("env" | "pem" | "key" | "pfx" | "p12" | "tfvars"))
}

pub(crate) fn is_secret_or_vcs_path(p: &Path) -> bool {
  let mut last_seg: Option<String> = None;
  for c in p.components() {
    if let Component::Normal(s) = c {
      let ls = s.to_string_lossy();
      for seg in ls.split(['/', '\\']) {
        let tr = seg.trim_end_matches([' ', '.']);
        if tr.is_empty() { continue; }
        last_seg = Some(tr.to_owned());
        if SECRET_DIRS.iter().any(|d| tr.eq_ignore_ascii_case(d)) { return true; }
      }
    }
  }
  if let Some(ref seg) = last_seg
    && is_secret_filename(seg)
  {
    return true;
  }
  p.file_name().is_some_and(|raw_n| is_secret_filename(&raw_n.to_string_lossy()))
}

fn is_secret_or_vcs_path_allowing_kvor_state(p: &Path) -> bool {
  let mut last_seg: Option<String> = None;
  for c in p.components() {
    if let Component::Normal(s) = c {
      let ls = s.to_string_lossy();
      for seg in ls.split(['/', '\\']) {
        let tr = seg.trim_end_matches([' ', '.']);
        if tr.is_empty() { continue; }
        last_seg = Some(tr.to_owned());
        if tr.eq_ignore_ascii_case(KVOR_STATE_DIR) { continue; }
        if SECRET_DIRS.iter().any(|d| tr.eq_ignore_ascii_case(d)) { return true; }
      }
    }
  }
  if let Some(ref seg) = last_seg
    && is_secret_filename(seg)
  {
    return true;
  }
  p.file_name().is_some_and(|raw_n| is_secret_filename(&raw_n.to_string_lossy()))
}

/// Loads and strictly validates `~/.kvor/installed.json`. Missing `~/.kvor` or `installed.json` yields an empty store.
///
/// # Errors
/// Returns [`RegistryError`] on symlinked directories/files, unsafe Unix permissions or ownership,
/// oversized files (`> 64 KiB`), or malformed/invalid receipt schemas.
pub fn load_receipts(kvor_dir: &Path) -> Result<ReceiptStore, RegistryError> {
  let home = home_parent(kvor_dir)?;
  if !verify_dir_hardened(kvor_dir, home, "kvor state dir")? {
    return Ok(ReceiptStore::default());
  }
  let _ = verify_dir_hardened(&kvor_dir.join("bin"), home, "kvor bin dir")?;

  let receipt_path = kvor_dir.join(RECEIPT_FILE_NAME);
  let link_meta = match fs::symlink_metadata(&receipt_path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ReceiptStore::default()),
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => {
      return Err(RegistryError::UnsafePath("installed.json is a symlink".into()));
    }
    Ok(m) if !m.is_file() => {
      return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
    }
    Ok(m) => m,
  };

  let file = File::open(&receipt_path)?;
  let open_meta = file.metadata()?;
  if !open_meta.is_file() {
    return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
  }
  verify_opened_file_hardened(home, &link_meta, &open_meta)?;

  let mut raw = Vec::new();
  file.take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut raw)?;
  if (raw.len() as u64) > MAX_RECEIPT_BYTES {
    return Err(RegistryError::Store(format!("installed.json exceeds {MAX_RECEIPT_BYTES} bytes")));
  }

  parse_receipts(&raw)
}

/// Atomically writes `store` to `~/.kvor/installed.json` (`0o700` dir, `0o600` temp + `sync_all` + `rename`).
///
/// # Errors
/// Returns [`RegistryError`] when `store` fails validation, directory hardening fails, or I/O fails.
pub fn save_receipts(kvor_dir: &Path, store: &ReceiptStore) -> Result<(), RegistryError> {
  validate_store(store)?;
  let body = serialize_receipts(store);
  if (body.len() + 1) as u64 > MAX_RECEIPT_BYTES {
    return Err(RegistryError::Store(format!("serialized installed.json exceeds {MAX_RECEIPT_BYTES} bytes")));
  }

  let home = home_parent(kvor_dir)?;
  ensure_private_kvor_dir(kvor_dir, home, "kvor state dir")?;

  let receipt_path = kvor_dir.join(RECEIPT_FILE_NAME);
  match fs::symlink_metadata(&receipt_path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => {
      return Err(RegistryError::UnsafePath("installed.json is a symlink".into()));
    }
    Ok(m) if !m.is_file() => {
      return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
    }
    Ok(_) => {}
  }

  let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
  let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let temp_path = kvor_dir.join(format!("{RECEIPT_FILE_NAME}.{}.{nanos}.{seq}.tmp", std::process::id()));

  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }

  let write_res = opts.open(&temp_path).and_then(|mut file| {
    file.write_all(body.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
  });

  if let Err(err) = write_res.and_then(|()| rename_with_retry(&temp_path, &receipt_path)) {
    let _ = fs::remove_file(&temp_path);
    return Err(err.into());
  }

  Ok(())
}

pub(crate) fn home_parent(kvor_dir: &Path) -> Result<&Path, RegistryError> {
  if kvor_dir.as_os_str().is_empty() {
    return Err(RegistryError::HomeUnavailable);
  }
  kvor_dir.parent().ok_or(RegistryError::HomeUnavailable)
}

pub(crate) fn verify_dir_hardened(dir: &Path, home_dir: &Path, label: &str) -> Result<bool, RegistryError> {
  let meta = match fs::symlink_metadata(dir) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
    Err(e) => return Err(e.into()),
    Ok(m) => m,
  };
  if meta.file_type().is_symlink() {
    return Err(RegistryError::UnsafePath(format!("{label} is a symlink")));
  }
  if !meta.is_dir() {
    return Err(RegistryError::UnsafePath(format!("{label} is not a directory")));
  }
  verify_dir_unix(home_dir, &meta, label)?;
  Ok(true)
}

pub(crate) fn ensure_private_kvor_dir(dir: &Path, home_dir: &Path, label: &str) -> Result<(), RegistryError> {
  if !verify_dir_hardened(dir, home_dir, label)? {
    match create_private_dir_all(dir) {
      Ok(()) => {}
      Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
      Err(e) => return Err(e.into()),
    }
    if !verify_dir_hardened(dir, home_dir, label)? {
      return Err(RegistryError::UnsafePath(format!("{label} vanished after creation")));
    }
    let canon = strip_windows_verbatim_prefix(&fs::canonicalize(dir)?);
    let clean = strip_windows_verbatim_prefix(dir);
    if canon != clean {
      return Err(RegistryError::UnsafePath(format!(
        "{label} resolved through a symlink after creation"
      )));
    }
  }
  Ok(())
}

pub(crate) fn ensure_private_dir(dir: &Path, home_dir: &Path, label: &str) -> Result<(), RegistryError> {
  if !verify_dir_hardened(dir, home_dir, label)? {
    match create_private_dir(dir) {
      Ok(()) => {}
      Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
      Err(e) => return Err(e.into()),
    }
    if !verify_dir_hardened(dir, home_dir, label)? {
      return Err(RegistryError::UnsafePath(format!("{label} vanished after creation")));
    }
  }
  Ok(())
}

#[cfg(unix)]
pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
  use std::os::unix::fs::DirBuilderExt;
  fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
  fs::DirBuilder::new().recursive(true).create(dir)
}

#[cfg(unix)]
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
  use std::os::unix::fs::DirBuilderExt;
  fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
  fs::DirBuilder::new().create(dir)
}

#[cfg(unix)]
fn verify_dir_unix(home_dir: &Path, dir_meta: &fs::Metadata, label: &str) -> Result<(), RegistryError> {
  use std::os::unix::fs::MetadataExt;
  use std::sync::atomic::AtomicBool;
  static WARNED_DIR_READABLE: AtomicBool = AtomicBool::new(false);
  let mode = dir_meta.mode();
  if mode & 0o022 != 0 {
    return Err(RegistryError::UnsafePath(format!(
      "{label} is group/world-writable; chmod 700/600 or set KVOR_HOME to a private POSIX path"
    )));
  }
  if !verify_owner_uid(home_dir, dir_meta.uid())? {
    return Err(RegistryError::UnsafePath(format!(
      "{label} is not owned by the current user or home directory owner"
    )));
  }
  if mode & 0o044 != 0 && !WARNED_DIR_READABLE.swap(true, Ordering::Relaxed) {
    eprintln!(
      "kvor: warning: {label} is group/world-readable (mode {:04o}); consider chmod 700",
      mode & 0o777
    );
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_dir_unix(_home_dir: &Path, _dir_meta: &fs::Metadata, _label: &str) -> Result<(), RegistryError> {
  Ok(())
}

#[cfg(unix)]
fn verify_opened_file_hardened(
  home_dir: &Path,
  link_meta: &fs::Metadata,
  open_meta: &fs::Metadata,
) -> Result<(), RegistryError> {
  use std::os::unix::fs::MetadataExt;
  use std::sync::atomic::AtomicBool;
  static WARNED_RECEIPT_READABLE: AtomicBool = AtomicBool::new(false);
  if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
    return Err(RegistryError::UnsafePath("installed.json changed while opening".into()));
  }
  let mode = open_meta.mode();
  if mode & 0o022 != 0 {
    return Err(RegistryError::UnsafePath(
      "installed.json is group/world-writable; chmod 700/600 or set KVOR_HOME to a private POSIX path".into(),
    ));
  }
  if !verify_owner_uid(home_dir, open_meta.uid())? {
    return Err(RegistryError::UnsafePath(
      "installed.json is not owned by the current user or home directory owner".into(),
    ));
  }
  if mode & 0o044 != 0 && !WARNED_RECEIPT_READABLE.swap(true, Ordering::Relaxed) {
    eprintln!(
      "kvor: warning: installed.json is group/world-readable (mode {:04o}); consider chmod 600",
      mode & 0o777
    );
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_opened_file_hardened(
  _home_dir: &Path,
  _link_meta: &fs::Metadata,
  _open_meta: &fs::Metadata,
) -> Result<(), RegistryError> {
  Ok(())
}

pub(crate) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
  for attempt in 0..=5u8 {
    match fs::rename(from, to) {
      Ok(()) => return Ok(()),
      Err(e) if cfg!(windows) && attempt < 5 && is_windows_sharing_error(&e) => {
        thread::sleep(Duration::from_millis(15));
      }
      Err(e) => return Err(e),
    }
  }
  unreachable!("loop returns on final attempt")
}

fn is_windows_sharing_error(err: &io::Error) -> bool {
  matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

fn parse_receipts(raw: &[u8]) -> Result<ReceiptStore, RegistryError> {
  let doc = parse_json_bytes(raw).map_err(|_| RegistryError::Store("installed.json is not valid JSON".into()))?;
  let JsonValue::Object(top_fields) = &doc else {
    return Err(RegistryError::Store("installed.json top level must be an object".into()));
  };

  let mut version = None;
  let mut tools_val = None;
  for (key, val) in top_fields {
    match key.as_str() {
      "version" => {
        if version.is_some() {
          return Err(RegistryError::Store("duplicate `version` key".into()));
        }
        let v = val.as_u64().ok_or_else(|| RegistryError::Store("`version` must be an integer".into()))?;
        if v != u64::from(RECEIPT_STORE_VERSION) {
          return Err(RegistryError::Store(format!("unsupported receipt schema version {v}")));
        }
        version = Some(RECEIPT_STORE_VERSION);
      }
      "tools" => {
        if tools_val.is_some() {
          return Err(RegistryError::Store("duplicate `tools` key".into()));
        }
        tools_val = Some(val);
      }
      other => {
        return Err(RegistryError::Store(format!("unexpected top-level key `{other}`")));
      }
    }
  }

  let version = version.ok_or_else(|| RegistryError::Store("missing `version`".into()))?;
  let Some(JsonValue::Object(entries)) = tools_val else {
    return Err(RegistryError::Store("`tools` must be an object".into()));
  };

  let mut tools = BTreeMap::new();
  for (tool_name, entry_val) in entries {
    let tool = ManagedTool::parse(tool_name)
      .ok_or_else(|| RegistryError::Store(format!("unknown managed tool `{tool_name}`")))?;
    if tools.contains_key(&tool) {
      return Err(RegistryError::Store(format!("duplicate tool entry `{tool_name}`")));
    }
    let rec = parse_record(entry_val)?;
    tools.insert(tool, rec);
  }

  Ok(ReceiptStore { version, tools })
}

fn parse_record(val: &JsonValue) -> Result<InstalledRecord, RegistryError> {
  let JsonValue::Object(fields) = val else {
    return Err(RegistryError::Store("tool receipt must be an object".into()));
  };

  let mut version = None;
  let mut target = None;
  let mut archive_sha256 = None;
  let mut bin_sha256 = None;
  let mut installed_at = None;

  for (k, v) in fields {
    match k.as_str() {
      "version" => {
        if version.is_some() {
          return Err(RegistryError::Store("duplicate `version` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`version` must be a string".into()))?;
        validate_token_field(s, "version")?;
        version = Some(s.to_owned());
      }
      "target" => {
        if target.is_some() {
          return Err(RegistryError::Store("duplicate `target` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`target` must be a string".into()))?;
        validate_token_field(s, "target")?;
        target = Some(s.to_owned());
      }
      "archive_sha256" => {
        if archive_sha256.is_some() {
          return Err(RegistryError::Store("duplicate `archive_sha256` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`archive_sha256` must be a string".into()))?;
        if !is_sha256_hex(s) {
          return Err(RegistryError::Store("invalid `archive_sha256` hex digest".into()));
        }
        archive_sha256 = Some(s.to_owned());
      }
      "bin_sha256" => {
        if bin_sha256.is_some() {
          return Err(RegistryError::Store("duplicate `bin_sha256` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`bin_sha256` must be a string".into()))?;
        if !is_sha256_hex(s) {
          return Err(RegistryError::Store("invalid `bin_sha256` hex digest".into()));
        }
        bin_sha256 = Some(s.to_owned());
      }
      "installed_at" => {
        if installed_at.is_some() {
          return Err(RegistryError::Store("duplicate `installed_at` field".into()));
        }
        let ts = v.as_u64().ok_or_else(|| RegistryError::Store("`installed_at` must be an unsigned integer".into()))?;
        installed_at = Some(ts);
      }
      other => return Err(RegistryError::Store(format!("unexpected receipt field `{other}`"))),
    }
  }

  Ok(InstalledRecord {
    version: version.ok_or_else(|| RegistryError::Store("missing `version`".into()))?,
    target: target.ok_or_else(|| RegistryError::Store("missing `target`".into()))?,
    archive_sha256: archive_sha256.ok_or_else(|| RegistryError::Store("missing `archive_sha256`".into()))?,
    bin_sha256: bin_sha256.ok_or_else(|| RegistryError::Store("missing `bin_sha256`".into()))?,
    installed_at: installed_at.ok_or_else(|| RegistryError::Store("missing `installed_at`".into()))?,
  })
}

fn validate_store(store: &ReceiptStore) -> Result<(), RegistryError> {
  if store.version != RECEIPT_STORE_VERSION {
    return Err(RegistryError::Store(format!("unsupported receipt schema version {}", store.version)));
  }
  for rec in store.tools.values() {
    validate_token_field(&rec.version, "version")?;
    validate_token_field(&rec.target, "target")?;
    if !is_sha256_hex(&rec.archive_sha256) {
      return Err(RegistryError::Store("invalid `archive_sha256` hex digest".into()));
    }
    if !is_sha256_hex(&rec.bin_sha256) {
      return Err(RegistryError::Store("invalid `bin_sha256` hex digest".into()));
    }
  }
  Ok(())
}

fn validate_token_field(s: &str, name: &str) -> Result<(), RegistryError> {
  if s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_graphic()) {
    return Err(RegistryError::Store(format!("invalid `{name}` field")));
  }
  Ok(())
}

fn serialize_receipts(store: &ReceiptStore) -> String {
  let tool_entries = store.tools.iter().map(|(tool, rec)| {
    (
      tool.bin_name(),
      obj([
        ("version", rec.version.as_str().into()),
        ("target", rec.target.as_str().into()),
        ("archive_sha256", rec.archive_sha256.as_str().into()),
        ("bin_sha256", rec.bin_sha256.as_str().into()),
        ("installed_at", JsonValue::from(rec.installed_at)),
      ]),
    )
  });

  to_json_string(&obj([
    ("version", JsonValue::from(store.version)),
    ("tools", obj(tool_entries)),
  ]))
}

#[cfg(test)]
mod tests {
  use super::*;

  struct TempHome(PathBuf);
  impl TempHome {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
      let root = std::env::temp_dir().join(format!("kvor-reg-store-{tag}-{}-{nanos}-{seq}", std::process::id()));
      fs::create_dir_all(root.join("home"))?;
      let canon = strip_windows_verbatim_prefix(&fs::canonicalize(&root)?);
      Ok(Self(canon))
    }
    fn kvor_dir(&self) -> PathBuf {
      self.0.join("home").join(".kvor")
    }
  }
  impl Drop for TempHome {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  #[test]
  fn missing_store_loads_empty_and_roundtrips_atomically() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("roundtrip")?;
    let kvor = tmp.kvor_dir();
    assert_eq!(load_receipts(&kvor)?, ReceiptStore::default());

    let mut store = ReceiptStore::default();
    store.tools.insert(
      ManagedTool::Ruff,
      InstalledRecord {
        version: "0.17.7".into(),
        target: "x86_64-unknown-linux-gnu".into(),
        archive_sha256: "1dedddb9cf7cf14b1e15192a5b8fc916a0fcab9517ada3a1a861f9cbcdd3a3cf".into(),
        bin_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        installed_at: 1_700_000_000,
      },
    );
    save_receipts(&kvor, &store)?;
    let loaded = load_receipts(&kvor)?;
    assert_eq!(loaded, store);
    Ok(())
  }

  #[test]
  fn malformed_unknown_oversized_and_bad_version_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("failclosed")?;
    let kvor = tmp.kvor_dir();
    fs::create_dir_all(&kvor)?;
    let receipt = kvor.join(RECEIPT_FILE_NAME);

    for bad in [
      br"{not json".as_slice(),
      br#"{"version":2,"tools":{}}"#.as_slice(),
      br#"{"version":1,"version":1,"tools":{}}"#.as_slice(),
      br#"{"version":1,"tools":{},"extra":1}"#.as_slice(),
      br#"{"version":1,"tools":{"evil":{"version":"1.0","target":"x","archive_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","installed_at":1}}}"#.as_slice(),
      br#"{"version":1,"tools":{"ruff":{"version":"1.0","target":"x","archive_sha256":"badhex","bin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","installed_at":1}}}"#.as_slice(),
    ] {
      fs::write(&receipt, bad)?;
      assert!(load_receipts(&kvor).is_err());
    }

    fs::write(&receipt, vec![b' '; usize::try_from(MAX_RECEIPT_BYTES).unwrap_or(0) + 1])?;
    assert!(load_receipts(&kvor).is_err());
    Ok(())
  }

  #[cfg(windows)]
  #[test]
  fn windows_directory_junction_on_kvor_or_bin_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("win-junction")?;
    let decoy = tmp.0.join("decoy");
    fs::create_dir_all(&decoy)?;
    let kvor = tmp.kvor_dir();

    let ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&kvor)
      .arg(&decoy)
      .output()
      .is_ok_and(|o| o.status.success());
    if ok {
      assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));
      let _ = fs::remove_dir(&kvor);
    }

    fs::create_dir_all(&kvor)?;
    let bin = kvor.join("bin");
    let bin_ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&bin)
      .arg(&decoy)
      .output()
      .is_ok_and(|o| o.status.success());
    if bin_ok {
      assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));
    }
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_symlink_and_world_writable_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempHome::new("unix-perms")?;
    let kvor = tmp.kvor_dir();
    save_receipts(&kvor, &ReceiptStore::default())?;

    let receipt = kvor.join(RECEIPT_FILE_NAME);
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o666))?;
    assert!(load_receipts(&kvor).is_err());
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600))?;

    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o720))?;
    assert!(load_receipts(&kvor).is_err());
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o777))?;
    assert!(load_receipts(&kvor).is_err());
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o700))?;

    let target = tmp.0.join("decoy");
    fs::write(&target, b"{}")?;
    fs::remove_file(&receipt)?;
    std::os::unix::fs::symlink(&target, &receipt)?;
    assert!(load_receipts(&kvor).is_err());

    let sym_mid = tmp.0.join("sym_mid");
    let real_mid = tmp.0.join("real_mid");
    fs::create_dir_all(&real_mid)?;
    std::os::unix::fs::symlink(&real_mid, &sym_mid)?;
    let nested_kvor = sym_mid.join("nested_kvor");
    assert!(matches!(save_receipts(&nested_kvor, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
    Ok(())
  }

  #[test]
  fn non_linux_reference_uid_precedence_prefers_temp_dir_over_parent() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(select_reference_uid(Some(501), Some(502), Some(503))?, 501);
    assert_eq!(select_reference_uid(Some(0), Some(502), Some(503))?, 0);
    assert_eq!(select_reference_uid(None, Some(502), Some(503))?, 502);
    assert_eq!(select_reference_uid(None, Some(0), Some(503))?, 503);
    assert_eq!(select_reference_uid(None, None, Some(503))?, 503);
    let err = select_reference_uid(None, Some(0), Some(0));
    assert!(matches!(err, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    let err_none = select_reference_uid(None, None, None);
    assert!(matches!(err_none, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_owned_by_root_or_current_user_and_ref_uid_fallback() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let tmp = TempHome::new("ref-uid")?;
    let home = tmp.0.join("home");
    let parent = tmp.0.join("parent");
    fs::create_dir_all(&parent)?;
    let uid = fs::metadata(&home)?.uid();
    assert!(is_owned_by_root_or_current_user(&parent, 0)?);
    assert!(is_owned_by_root_or_current_user(&parent, uid)?);
    assert_eq!(non_linux_reference_uid_with(&parent, Some(home.as_os_str()), Path::new("/"))?, uid);
    if uid != 0 {
      let missing = tmp.0.join("missing");
      assert_eq!(non_linux_reference_uid_with(&missing, None, &home)?, uid);
      assert_eq!(non_linux_reference_uid_with(Path::new("/"), None, &home)?, uid);
      assert_eq!(non_linux_reference_uid_with(&parent, None, Path::new("/"))?, uid);
    }
    if fs::metadata("/")?.uid() == 0 {
      let err = non_linux_reference_uid_with(Path::new("/"), None, Path::new("/"));
      assert!(matches!(err, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    }
    Ok(())
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn linux_receipt_store_accepts_parent_with_different_uid_when_euid_matches() -> Result<(), Box<dyn std::error::Error>> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = strip_windows_verbatim_prefix(&fs::canonicalize(std::env::temp_dir())?);
    let kvor = base.join(format!("kvor-reg-euid-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&kvor);
    save_receipts(&kvor, &ReceiptStore::default())?;
    assert_eq!(load_receipts(&kvor)?, ReceiptStore::default());
    let _ = fs::remove_dir_all(&kvor);
    Ok(())
  }
}
