//! Unified `kvor` state directory resolution and Linux `/proc/self/status` EUID/EGID parsing.

use crate::path::{
  KVOR_STATE_DIR, has_reserved_device_name, is_inside_any_state_dir,
  is_secret_or_vcs_path_allowing_kvor_state, lex_norm, strip_windows_verbatim_prefix,
};
use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Maximum bytes read from `/proc/self/status` (`16 KiB`).
pub const MAX_PROC_STATUS_BYTES: usize = 16 * 1024;
/// Directory name appended to `XDG_STATE_HOME` / `XDG_DATA_HOME`.
pub const KVOR_XDG_DIR: &str = "kvor";

/// Canonicalized state directory location and its verified existing ancestor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedStateDir {
  /// Target `kvor` state directory (canonicalized existing ancestor plus any missing leaf tail).
  pub kvor_dir: PathBuf,
  /// Canonicalized longest existing ancestor directory (or `kvor_dir` itself if it already exists).
  pub existing_ancestor: PathBuf,
}

/// Resolves the `kvor` state directory from the current process environment.
#[must_use]
pub fn resolve_kvor_dir() -> Option<ResolvedStateDir> {
  resolve_kvor_dir_with(|key| std::env::var_os(key))
}

/// Collects normalized and canonicalized paths of all active `kvor` state directories
/// (`resolve_kvor_dir()`, `KVOR_HOME`, `KVOR_STATS_DIR`, and any injected trust/stats dirs)
/// so MCP/check operations never read or mutate relocated state outside `~/.kvor`.
#[must_use]
pub fn protected_state_dirs(extra_trust_dir: Option<&Path>, extra_stats_dir: Option<&Path>) -> Vec<PathBuf> {
  let mut out = Vec::new();
  if let Some(resolved) = resolve_kvor_dir() {
    push_protected_dir(&mut out, &resolved.kvor_dir);
  }
  if let Some(raw) = std::env::var_os("KVOR_HOME").filter(|v| !v.is_empty()) {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
      push_protected_dir(&mut out, &path);
    }
  }
  if let Some(raw) = std::env::var_os("KVOR_STATS_DIR").filter(|v| !v.is_empty()) {
    let path = PathBuf::from(raw);
    let abs = if path.is_absolute() {
      Some(path)
    } else {
      std::env::current_dir().ok().map(|cwd| cwd.join(path))
    };
    if let Some(abs_path) = abs {
      push_protected_dir(&mut out, &abs_path);
    }
  }
  if let Some(dir) = extra_trust_dir {
    push_protected_dir(&mut out, dir);
  }
  if let Some(dir) = extra_stats_dir {
    push_protected_dir(&mut out, dir);
  }
  out
}

/// Returns `true` when `path` equals or falls inside any entry of `protected` (component-wise).
#[must_use]
pub fn is_inside_protected_state_dir(path: &Path, protected: &[PathBuf]) -> bool {
  is_inside_any_state_dir(path, protected)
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

fn push_protected_dir(out: &mut Vec<PathBuf>, raw: &Path) {
  if is_unc_or_leading_double_slash(raw) || has_reserved_device_name(raw) {
    return;
  }
  let clean = strip_windows_verbatim_prefix(raw);
  let norm = lex_norm(&clean).unwrap_or(clean);
  if norm.is_absolute() && norm.components().any(|c| matches!(c, Component::Normal(_))) {
    if out.contains(&norm) {
      return;
    }
    out.push(norm.clone());
  }
  if let Some(canon) = canonicalize_longest_ancestor(&norm)
    && canon.is_absolute()
    && canon.components().any(|c| matches!(c, Component::Normal(_)))
    && !out.contains(&canon)
  {
    out.push(canon);
  }
}

fn canonicalize_longest_ancestor(clean: &Path) -> Option<PathBuf> {
  let mut tail = Vec::new();
  let mut cur = clean;
  loop {
    match fs::symlink_metadata(cur) {
      Ok(_) => break,
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        tail.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
      }
      Err(_) => return None,
    }
  }
  let mut canon = strip_windows_verbatim_prefix(&fs::canonicalize(cur).ok()?);
  for seg in tail.into_iter().rev() {
    canon.push(seg);
  }
  Some(canon)
}

/// Resolves the `kvor` state directory using an injected env lookup for deterministic testing.
///
/// Precedence:
/// 1. `KVOR_HOME` (if set and non-empty): exclusive override; fails closed (`None`) if invalid or symlinked.
/// 2. Existing `$HOME/.kvor` (`%USERPROFILE%` then `HOME` on Windows): backwards compatibility.
/// 3. Unix `XDG_STATE_HOME`, then `XDG_DATA_HOME` (`<canon_xdg>/kvor`).
/// 4. Default `$HOME/.kvor` when `$HOME` is a valid existing non-root directory.
/// 5. `None`.
#[must_use]
pub fn resolve_kvor_dir_with<F>(get_env: F) -> Option<ResolvedStateDir>
where
  F: Fn(&str) -> Option<OsString>,
{
  resolve_kvor_dir_with_platform(get_env, cfg!(windows))
}

/// Platform-parameterized state directory resolver used by unit and cross-crate parity tests.
#[must_use]
pub fn resolve_kvor_dir_with_platform<F>(get_env: F, is_windows: bool) -> Option<ResolvedStateDir>
where
  F: Fn(&str) -> Option<OsString>,
{
  // 1. KVOR_HOME (exclusive override; never falls back if set and non-empty).
  if let Some(raw_kvor_home) = get_env("KVOR_HOME").filter(|v| !v.is_empty()) {
    let clean = clean_valid_base_path(&raw_kvor_home)?;
    return canonicalize_state_target(&clean, true);
  }

  // 2. Validate HOME (USERPROFILE -> HOME on Windows) and prefer an existing <canon_home>/.kvor.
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
      // Return existing entry (even if symlinked/non-dir) or non-NotFound errors (e.g.
      // PermissionDenied) so callers fail closed instead of silently switching to XDG.
      Err(e) if e.kind() == io::ErrorKind::NotFound => {}
      Ok(_) | Err(_) => {
        return Some(ResolvedStateDir {
          kvor_dir: candidate,
          existing_ancestor: home.clone(),
        });
      }
    }
  }

  // 3. Unix XDG fallback when HOME is unset/root/missing or <canon_home>/.kvor does not yet exist.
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

  // 4. Default <canon_home>/.kvor when HOME was a valid existing non-root directory.
  canon_home.map(|home| ResolvedStateDir {
    kvor_dir: home.join(KVOR_STATE_DIR),
    existing_ancestor: home,
  })
}

fn clean_valid_base_path(raw: &std::ffi::OsStr) -> Option<PathBuf> {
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

fn canonicalize_existing_home(raw: &std::ffi::OsStr) -> Option<PathBuf> {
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

/// Reads the current process's effective `(uid, gid)` from `/proc/self/status` on Linux.
///
/// # Errors
/// Returns [`io::Error`] if `/proc/self/status` cannot be read, exceeds `MAX_PROC_STATUS_BYTES`, or lacks valid `Uid:`/`Gid:` lines.
#[cfg(target_os = "linux")]
pub fn effective_ids() -> io::Result<(u32, u32)> {
  let file = fs::File::open("/proc/self/status")?;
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
  parse_proc_status_ids(text).ok_or_else(|| {
    io::Error::new(
      io::ErrorKind::InvalidData,
      "missing or invalid Uid/Gid in /proc/self/status",
    )
  })
}

/// Reads the current process's effective UID from `/proc/self/status` on Linux.
///
/// # Errors
/// Returns [`io::Error`] when `/proc/self/status` cannot be read or parsed.
#[cfg(target_os = "linux")]
pub fn effective_uid() -> io::Result<u32> {
  effective_ids().map(|(uid, _)| uid)
}

/// Verifies directory/file ownership: against process EUID on Linux, or on non-Linux Unix against
/// (1) validated non-symlinked `$HOME` dir UID, (2) valid non-symlinked `std::env::temp_dir()` UID
/// if non-zero, or (3) non-symlinked `parent` dir UID if non-zero (failing closed otherwise).
///
/// # Errors
/// Returns [`io::Error`] if `/proc/self/status` (Linux) cannot be read or no non-root reference UID can be determined (non-Linux Unix).
#[cfg(unix)]
pub fn verify_owner_uid(parent: &Path, actual_uid: u32) -> io::Result<bool> {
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
  home_env: Option<&std::ffi::OsStr>,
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

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::{SystemTime, UNIX_EPOCH};

  static SEQ: AtomicU64 = AtomicU64::new(0);

  struct Tmp(PathBuf);
  impl Tmp {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let dir = std::env::temp_dir().join(format!(
        "kv-state-{tag}-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
      ));
      fs::create_dir_all(&dir)?;
      Ok(Self(dir))
    }
  }
  impl Drop for Tmp {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  fn env_from(pairs: &[(&str, &str)]) -> HashMap<String, OsString> {
    pairs
      .iter()
      .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
      .collect()
  }

  #[test]
  fn proc_status_parser_handles_valid_and_adversarial_inputs() {
    let valid = "Name:\tkvor\nState:\tR (running)\nUid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n";
    assert_eq!(parse_proc_status_ids(valid), Some((1001, 2001)));

    let minimal = "Uid: 0 10001 10001 10001\nGid: 0 0 0 0\n";
    assert_eq!(parse_proc_status_ids(minimal), Some((10001, 0)));

    let oversized = format!("{valid}{}", "x".repeat(MAX_PROC_STATUS_BYTES));
    let bad_cases = [
      "",
      "Uid:\t1000\nGid:\t2000\t2000\n",
      "Uid:\t1000\t1001\n",
      "Uid:\tabc\t1001\nGid:\t2000\t2001\n",
      "Uid:\t1000\t-1\nGid:\t2000\t2001\n",
      "Uid:\t1000\t1001\nUid:\t1000\t1002\nGid:\t2000\t2001\n",
      "Uid:\t1000\t1001\nGid:\t2000\t2001\nGid:\t2000\t2002\n",
      oversized.as_str(),
    ];
    for bad in bad_cases {
      assert_eq!(parse_proc_status_ids(bad), None, "accepted bad proc status");
    }
  }

  #[test]
  fn resolve_kvor_dir_precedence_and_fail_closed_kvor_home() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("prec")?;
    let home = tmp.0.join("home");
    let xdg_state = tmp.0.join("xdg_state");
    let xdg_data = tmp.0.join("xdg_data");
    let custom = tmp.0.join("custom_kvor");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&xdg_state)?;
    fs::create_dir_all(&xdg_data)?;
    let canon_home = strip_windows_verbatim_prefix(&fs::canonicalize(&home)?);
    let canon_xdg_state = strip_windows_verbatim_prefix(&fs::canonicalize(&xdg_state)?);
    let canon_xdg_data = strip_windows_verbatim_prefix(&fs::canonicalize(&xdg_data)?);
    let canon_tmp = strip_windows_verbatim_prefix(&fs::canonicalize(&tmp.0)?);

    let h_s = home.to_str().ok_or("utf8")?;
    let state_str = xdg_state.to_str().ok_or("utf8")?;
    let data_str = xdg_data.to_str().ok_or("utf8")?;
    let cu_s = custom.to_str().ok_or("utf8")?;

    // 1. KVOR_HOME overrides everything (even when target does not yet exist).
    let env = env_from(&[
      ("KVOR_HOME", cu_s),
      ("HOME", h_s),
      ("USERPROFILE", h_s),
      ("XDG_STATE_HOME", state_str),
      ("XDG_DATA_HOME", data_str),
    ]);
    let res = resolve_kvor_dir_with_platform(|k| env.get(k).cloned(), false).ok_or("expected dir")?;
    assert_eq!(res.kvor_dir, canon_tmp.join("custom_kvor"));
    assert_eq!(res.existing_ancestor, canon_tmp);

    // 2. Empty KVOR_HOME is treated as unset.
    let empty_kh = env_from(&[("KVOR_HOME", ""), ("HOME", h_s), ("USERPROFILE", h_s)]);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| empty_kh.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_home.join(".kvor"))
    );

    // 3. Without existing ~/.kvor, Unix prefers XDG_STATE_HOME over XDG_DATA_HOME and default ~/.kvor.
    let xdg_both = env_from(&[("HOME", h_s), ("XDG_STATE_HOME", state_str), ("XDG_DATA_HOME", data_str)]);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| xdg_both.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_xdg_state.join("kvor"))
    );
    // On Windows, XDG is ignored and default USERPROFILE/.kvor is selected.
    let win_env = env_from(&[("USERPROFILE", h_s), ("XDG_STATE_HOME", state_str)]);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| win_env.get(k).cloned(), true).map(|r| r.kvor_dir),
      Some(canon_home.join(".kvor"))
    );

    // 4. HOME=/ (or fs root) falls through to XDG_STATE_HOME -> XDG_DATA_HOME -> None.
    let fs_root = tmp.0.ancestors().last().ok_or("root")?.to_str().ok_or("utf8")?;
    let root_state = env_from(&[("HOME", fs_root), ("XDG_STATE_HOME", state_str), ("XDG_DATA_HOME", data_str)]);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| root_state.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_xdg_state.join("kvor"))
    );
    let root_data = env_from(&[("HOME", fs_root), ("XDG_DATA_HOME", data_str)]);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| root_data.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_xdg_data.join("kvor"))
    );
    let all_bad = env_from(&[("HOME", fs_root), ("XDG_STATE_HOME", "relative/state")]);
    assert!(resolve_kvor_dir_with_platform(|k| all_bad.get(k).cloned(), false).is_none());
    let all_unset: HashMap<String, OsString> = HashMap::new();
    assert!(resolve_kvor_dir_with_platform(|k| all_unset.get(k).cloned(), false).is_none());

    // 5. Existing ~/.kvor takes precedence over XDG_STATE_HOME.
    fs::create_dir_all(home.join(".kvor"))?;
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| xdg_both.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_home.join(".kvor"))
    );

    // 6. Regular file at KVOR_HOME fails closed without fallback.
    let file_kh = tmp.0.join("not_a_dir");
    fs::write(&file_kh, b"x")?;
    let file_env = env_from(&[
      ("KVOR_HOME", file_kh.to_str().ok_or("utf8")?),
      ("HOME", h_s),
      ("XDG_STATE_HOME", state_str),
    ]);
    assert!(resolve_kvor_dir_with_platform(|k| file_env.get(k).cloned(), false).is_none());

    Ok(())
  }

  #[test]
  fn resolve_kvor_dir_rejects_invalid_and_unc_kvor_home() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("bad-kh")?;
    let home = tmp.0.join("home");
    let xdg_state = tmp.0.join("xdg_state");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&xdg_state)?;
    let h_s = home.to_str().ok_or("utf8")?;
    let state_str = xdg_state.to_str().ok_or("utf8")?;
    let fs_root = tmp.0.ancestors().last().ok_or("root")?.to_str().ok_or("utf8")?;
    let ssh_dir = tmp.0.join(".ssh").join("kvor");
    let dotdot = tmp.0.join("a").join("..").join("b");
    let dot_seg = format!("{}/./b", tmp.0.display());
    let ctrl_nl = format!("{}/kvor\nbad", tmp.0.display());
    let ctrl_del = format!("{}/kvor\x7fbad", tmp.0.display());
    let ctrl_esc = format!("{}/kvor\x1b[31m", tmp.0.display());
    let ctrl_c1 = format!("{}/kvor\u{0085}bad", tmp.0.display());
    for bad in [
      "relative/kvor",
      fs_root,
      "/",
      ssh_dir.to_str().ok_or("utf8")?,
      dotdot.to_str().ok_or("utf8")?,
      dot_seg.as_str(),
      ctrl_nl.as_str(),
      ctrl_del.as_str(),
      ctrl_esc.as_str(),
      ctrl_c1.as_str(),
      "C:\\tmp\\kvor\0bad",
      r"C:\CON\kvor",
      r"C:\NUL",
      r"C:\COM1\kvor",
      r"\\192.0.2.9\share\kvor",
      r"//192.0.2.9/share/kvor",
      r"/\192.0.2.9\share\kvor",
      r"\/192.0.2.9\share\kvor",
      r"\\?\UNC\192.0.2.9\share\kvor",
    ] {
      let bad_env = env_from(&[
        ("KVOR_HOME", bad),
        ("HOME", h_s),
        ("USERPROFILE", h_s),
        ("XDG_STATE_HOME", state_str),
      ]);
      assert!(resolve_kvor_dir_with_platform(|k| bad_env.get(k).cloned(), false).is_none(), "must reject {bad}");
      assert!(resolve_kvor_dir_with_platform(|k| bad_env.get(k).cloned(), true).is_none(), "must reject {bad} on windows");
    }
    // Valid KVOR_HOME outside $HOME succeeds even when $HOME and XDG are unset.
    let outside = tmp.0.join("outside_kvor");
    let kh_only = env_from(&[("KVOR_HOME", outside.to_str().ok_or("utf8")?)]);
    let canon_tmp = strip_windows_verbatim_prefix(&fs::canonicalize(&tmp.0)?);
    assert_eq!(
      resolve_kvor_dir_with_platform(|k| kh_only.get(k).cloned(), false).map(|r| r.kvor_dir),
      Some(canon_tmp.join("outside_kvor"))
    );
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
  fn non_linux_reference_uid_fallback_skips_root_and_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let tmp = Tmp::new("ref-uid")?;
    let home = tmp.0.join("home");
    let sym_home = tmp.0.join("sym_home");
    let parent = tmp.0.join("parent");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&parent)?;
    std::os::unix::fs::symlink(&home, &sym_home)?;
    let home_uid = fs::metadata(&home)?.uid();
    let parent_uid = fs::metadata(&parent)?.uid();

    // 1. Valid non-symlinked HOME wins.
    assert_eq!(non_linux_reference_uid_with(&parent, Some(home.as_os_str()), Path::new("/"))?, home_uid);
    // 2. Unset/symlinked HOME prefers non-root temp_dir over missing/root parent.
    if home_uid != 0 {
      let missing = tmp.0.join("does_not_exist");
      assert_eq!(non_linux_reference_uid_with(&missing, None, &home)?, home_uid);
      assert_eq!(non_linux_reference_uid_with(Path::new("/"), Some(sym_home.as_os_str()), &home)?, home_uid);
    }
    // 3. When temp_dir is root-owned or symlinked, falls back to non-root parent.
    if parent_uid != 0 {
      assert_eq!(non_linux_reference_uid_with(&parent, Some(sym_home.as_os_str()), Path::new("/"))?, parent_uid);
      assert_eq!(non_linux_reference_uid_with(&parent, None, &sym_home)?, parent_uid);
    }
    // 4. Root-owned parent and root-owned temp_dir fail closed with PermissionDenied.
    if fs::metadata("/")?.uid() == 0 {
      let err = non_linux_reference_uid_with(Path::new("/"), None, Path::new("/"));
      assert!(matches!(err, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    }
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_symlinked_home_resolves_and_symlinked_kvor_home_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("unix-sym")?;
    let real_home = tmp.0.join("real_home");
    let sym_home = tmp.0.join("sym_home");
    let decoy = tmp.0.join("decoy");
    let sym_kh = tmp.0.join("sym_kvor_home");
    fs::create_dir_all(real_home.join(".kvor"))?;
    fs::create_dir_all(&decoy)?;
    std::os::unix::fs::symlink(&real_home, &sym_home)?;
    std::os::unix::fs::symlink(&decoy, &sym_kh)?;

    let env_home = env_from(&[("HOME", sym_home.to_str().ok_or("utf8")?)]);
    let resolved = resolve_kvor_dir_with_platform(|k| env_home.get(k).cloned(), false).ok_or("expected resolved dir")?;
    assert_eq!(resolved.kvor_dir, fs::canonicalize(real_home.join(".kvor"))?);

    let env_kh = env_from(&[
      ("KVOR_HOME", sym_kh.to_str().ok_or("utf8")?),
      ("HOME", real_home.to_str().ok_or("utf8")?),
    ]);
    assert!(resolve_kvor_dir_with_platform(|k| env_kh.get(k).cloned(), false).is_none());
    Ok(())
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn linux_effective_uid_matches_proc_self_status() -> Result<(), Box<dyn std::error::Error>> {
    let uid = effective_uid()?;
    let (euid, _egid) = effective_ids()?;
    assert_eq!(uid, euid);
    assert!(verify_owner_uid(Path::new("/"), uid)?);
    Ok(())
  }
}
