use std::borrow::Cow;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_RAW_HOST_URIS: usize = 64;
pub const MAX_HOST_ROOTS: usize = 32;
pub const MAX_HOST_URI_BYTES: usize = 4096;
const HEX_U: &[u8; 16] = b"0123456789ABCDEF";
pub const SECRET_DIRS: &[&str] = &[".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure", ".gcloud", ".m2", KVOR_STATE_DIR];
/// `~/.kvor` holds the trust store and telemetry; agent-driven tools must never read or write it.
pub(crate) const KVOR_STATE_DIR: &str = ".kvor";

#[derive(Debug)]
pub enum PathError {
  EmptyPath, NullByte, ReservedDeviceName(String), DeniedSecretPath(PathBuf),
  OutsideWorkspace(PathBuf), OutsideAllowedRoots(PathBuf), NotARegularFile(PathBuf),
  NotADirectory(PathBuf), FileTooLarge(PathBuf, u64), InvalidUri(String), Io(PathBuf, std::io::Error),
}

impl fmt::Display for PathError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::EmptyPath => f.write_str("empty path"),
      Self::NullByte => f.write_str("path contains NUL byte"),
      Self::ReservedDeviceName(_) => f.write_str("reserved device or ADS path rejected"),
      Self::DeniedSecretPath(_) => f.write_str("access to secret or VCS path denied"),
      Self::OutsideWorkspace(_) => f.write_str("path escapes workspace root"),
      Self::OutsideAllowedRoots(_) => f.write_str("path is outside allowed roots"),
      Self::NotARegularFile(_) => f.write_str("not a regular file"),
      Self::NotADirectory(_) => f.write_str("not a directory"),
      Self::FileTooLarge(_, n) => write!(f, "file size ({n} B) exceeds {MAX_FILE_BYTES} B"),
      Self::InvalidUri(_) => f.write_str("invalid file URI"),
      Self::Io(_, e) => write!(f, "filesystem I/O error: {}", e.kind()),
    }
  }
}
impl std::error::Error for PathError {}

#[must_use]
pub fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
  p.to_str().map_or_else(|| p.to_path_buf(), |s| PathBuf::from(strip_windows_verbatim_prefix_str(s)))
}

#[must_use]
pub fn strip_windows_verbatim_prefix_str(s: &str) -> &str {
  let b = s.as_bytes();
  if b.len() >= 8 && &b[..4] == br"\\?\" && b[4..8].eq_ignore_ascii_case(b"UNC\\") { return s; }
  if b.len() >= 6 && &b[..4] == br"\\?\" && b[4].is_ascii_alphabetic() && b[5] == b':' && (b.len() == 6 || b[6] == b'\\' || b[6] == b'/') { return &s[4..]; }
  s
}

#[derive(Clone, Debug)]
pub struct AllowedRoots { roots: Vec<PathBuf> }

impl AllowedRoots {
  /// # Errors
  /// Returns [`PathError`] if `roots` is empty or any entry is invalid or not a directory.
  pub fn new<I: IntoIterator<Item = P>, P: AsRef<Path>>(roots: I) -> Result<Self, PathError> {
    let mut out = Vec::new();
    for raw in roots {
      let r = raw.as_ref();
      let r_str = r.as_os_str().to_string_lossy();
      let r_norm = to_backslashes(&r_str);
      if let Some(bad) = check_device_or_ads(&r_norm) { return Err(PathError::ReservedDeviceName(bad)); }
      let c = canon_dir(r, None)?;
      if !out.contains(&c) { out.push(c); }
    }
    if out.is_empty() { Err(PathError::EmptyPath) } else { Ok(Self { roots: out }) }
  }

  /// Builds an [`AllowedRoots`] directly from already-validated canonical directory paths.
  ///
  /// # Errors
  /// Returns [`PathError::EmptyPath`] if `roots` is empty.
  pub fn from_canonical_roots(roots: Vec<PathBuf>) -> Result<Self, PathError> {
    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
      if !out.contains(&root) {
        out.push(root);
      }
    }
    if out.is_empty() { Err(PathError::EmptyPath) } else { Ok(Self { roots: out }) }
  }

  /// # Errors
  /// Returns [`PathError`] if `dir` escapes allowed roots, is protected/secret, or is not a directory.
  pub fn validate_workspace_dir(&self, dir: &Path) -> Result<PathBuf, PathError> {
    self.validate_workspace_dir_inner(dir, None)
  }

  /// # Errors
  /// Returns [`PathError`] if `dir` escapes allowed roots, is inside `protected`, or is not a directory.
  pub fn validate_workspace_dir_with_protected(&self, dir: &Path, protected: &[PathBuf]) -> Result<PathBuf, PathError> {
    self.validate_workspace_dir_inner(dir, Some(protected))
  }

  fn validate_workspace_dir_inner(&self, dir: &Path, protected: Option<&[PathBuf]>) -> Result<PathBuf, PathError> {
    validate_raw_path_with_roots(dir, Some(self))?;
    let abs = if dir.is_absolute() {
      dir.to_path_buf()
    } else {
      std::env::current_dir().map_err(|e| PathError::Io(dir.to_path_buf(), e))?.join(dir)
    };
    validate_raw_path_with_roots(&abs, Some(self))?;
    let clean_abs = strip_windows_verbatim_prefix(&abs);
    if !self.roots.iter().any(|r| path_starts_with_in_root(&clean_abs, r)) {
      return Err(PathError::OutsideAllowedRoots(abs));
    }
    if is_secret_or_vcs_path(&clean_abs) {
      return Err(PathError::DeniedSecretPath(clean_abs));
    }
    let canon = canon_clean(&abs)?;
    if !self.contains(&canon) { return Err(PathError::OutsideAllowedRoots(canon)); }
    if has_reserved_device_name(&canon) { return Err(PathError::ReservedDeviceName(canon.display().to_string())); }
    if is_secret_or_vcs_path(&canon) {
      return Err(PathError::DeniedSecretPath(canon));
    }
    let inside_protected = match protected {
      Some(p) => is_inside_any_state_dir(&canon, p),
      None => is_inside_any_state_dir(&canon, &crate::state::protected_state_dirs(None, None)),
    };
    if inside_protected {
      return Err(PathError::DeniedSecretPath(canon));
    }
    let meta = fs::metadata(&canon).map_err(|e| PathError::Io(canon.clone(), e))?;
    meta.is_dir().then_some(canon.clone()).ok_or(PathError::NotADirectory(canon))
  }

  #[must_use] pub fn contains(&self, p: &Path) -> bool { self.roots.iter().any(|r| p.starts_with(r)) }

  #[must_use]
  pub fn longest_matching_root(&self, candidate: &Path) -> Option<PathBuf> {
    if !candidate.is_absolute() { return None; }
    let clean = strip_windows_verbatim_prefix(candidate);
    lex_norm(&clean)?;
    self.roots
      .iter()
      .filter(|r| path_starts_with_in_root(&clean, r))
      .max_by_key(|r| (r.components().count(), r.as_os_str().len()))
      .cloned()
  }

  #[must_use]
  pub fn allows_unc(&self, server: &str, share: &str) -> bool {
    if server.is_empty() || share.is_empty() { return false; }
    self.roots.iter().any(|r| {
      let raw = r.as_os_str().to_string_lossy();
      let rn = to_backslashes(&raw);
      unc_share(&rn).is_some_and(|(s, sh)| s.eq_ignore_ascii_case(server) && sh.eq_ignore_ascii_case(share))
    })
  }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedWorkspacePath { canonical: Arc<PathBuf>, rel_slash: Arc<str>, file_uri: Arc<str> }

impl ValidatedWorkspacePath {
  /// # Errors
  /// Returns [`PathError`] on confinement/symlink escape, reserved device names, secret files, or size > 10 MiB.
  pub fn resolve(allowed: &AllowedRoots, ws_dir: &Path, candidate: &Path) -> Result<Self, PathError> {
    validate_raw_path_with_roots(candidate, Some(allowed))?;
    if !candidate.is_absolute() { check_rel_escape(candidate)?; }
    let protected = crate::state::protected_state_dirs(None, None);
    let ws = allowed.validate_workspace_dir_with_protected(ws_dir, &protected)?;
    Self::resolve_under_canonical_workspace_with_protected(allowed, &ws, candidate, &protected)
  }

  /// # Errors
  /// Returns [`PathError`] if confinement or file-safety invariants fail.
  pub fn resolve_under_canonical_workspace(allowed: &AllowedRoots, ws: &Path, candidate: &Path) -> Result<Self, PathError> {
    let joined = prep_raw_joined(allowed, ws, candidate)?;
    let protected = crate::state::protected_state_dirs(None, None);
    Self::resolve_under_canonical_workspace_joined(allowed, ws, joined, &protected)
  }

  /// # Errors
  /// Returns [`PathError`] if confinement, secret/state-dir exclusion, or file-safety invariants fail.
  pub fn resolve_under_canonical_workspace_with_protected(
    allowed: &AllowedRoots,
    ws: &Path,
    candidate: &Path,
    protected: &[PathBuf],
  ) -> Result<Self, PathError> {
    let joined = prep_raw_joined(allowed, ws, candidate)?;
    Self::resolve_under_canonical_workspace_joined(allowed, ws, joined, protected)
  }

  fn resolve_under_canonical_workspace_joined(
    allowed: &AllowedRoots,
    ws: &Path,
    joined: PathBuf,
    protected: &[PathBuf],
  ) -> Result<Self, PathError> {
    if is_inside_any_state_dir(&joined, protected) {
      return Err(PathError::DeniedSecretPath(joined));
    }
    let canon = match canon_clean(&joined) {
      Ok(c) => c,
      Err(_) if !path_starts_with_in_root(&joined, ws) => return Err(PathError::OutsideWorkspace(joined)),
      Err(e) => return Err(e),
    };
    check_canon_with_protected(allowed, ws, &canon, protected)?;
    let m = fs::metadata(&canon).map_err(|e| PathError::Io(canon.clone(), e))?;
    if !m.is_file() { return Err(PathError::NotARegularFile(canon)); }
    if m.len() > MAX_FILE_BYTES { return Err(PathError::FileTooLarge(canon, m.len())); }
    Self::from_canon_in_ws(ws, canon)
  }

  /// # Errors
  /// Returns [`PathError`] if confinement, symlink ancestor, device-name, or secret invariants fail.
  pub fn resolve_allow_missing(allowed: &AllowedRoots, ws: &Path, candidate: &Path) -> Result<(Self, bool), PathError> {
    let joined = prep_raw_joined(allowed, ws, candidate)?;
    let protected = crate::state::protected_state_dirs(None, None);
    Self::resolve_allow_missing_joined(allowed, ws, joined, &protected)
  }

  /// # Errors
  /// Returns [`PathError`] if confinement, symlink ancestor, device-name, or secret/state-dir invariants fail.
  pub fn resolve_allow_missing_with_protected(
    allowed: &AllowedRoots,
    ws: &Path,
    candidate: &Path,
    protected: &[PathBuf],
  ) -> Result<(Self, bool), PathError> {
    let joined = prep_raw_joined(allowed, ws, candidate)?;
    Self::resolve_allow_missing_joined(allowed, ws, joined, protected)
  }

  fn resolve_allow_missing_joined(
    allowed: &AllowedRoots,
    ws: &Path,
    joined: PathBuf,
    protected: &[PathBuf],
  ) -> Result<(Self, bool), PathError> {
    if is_inside_any_state_dir(&joined, protected) {
      return Err(PathError::DeniedSecretPath(joined));
    }
    match fs::symlink_metadata(&joined) {
      Ok(_) => Self::resolve_under_canonical_workspace_joined(allowed, ws, joined, protected).map(|v| (v, true)),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        if !path_starts_with_in_root(&joined, ws) { return Err(PathError::OutsideWorkspace(joined)); }
        let lex = lex_norm(&joined).ok_or_else(|| PathError::OutsideWorkspace(joined.clone()))?;
        let (mut tail, mut cur) = (Vec::new(), lex.as_path());
        while fs::symlink_metadata(cur).is_err() {
          tail.push(cur.file_name().ok_or_else(|| PathError::OutsideWorkspace(lex.clone()))?.to_os_string());
          cur = cur.parent().ok_or_else(|| PathError::OutsideWorkspace(lex.clone()))?;
        }
        if tail.is_empty() { return Err(PathError::NotARegularFile(lex)); }
        let mut canon = canon_dir(cur, Some(allowed))?;
        if !canon.starts_with(ws) { return Err(PathError::OutsideWorkspace(canon)); }
        for seg in tail.into_iter().rev() { canon.push(seg); }
        check_canon_with_protected(allowed, ws, &canon, protected)?;
        Ok((Self::from_canon_in_ws(ws, canon)?, false))
      }
      Err(e) => Err(PathError::Io(joined, e)),
    }
  }

  fn from_canon_in_ws(ws: &Path, canon: PathBuf) -> Result<Self, PathError> {
    let rel = canon.strip_prefix(ws).map_err(|_| PathError::OutsideWorkspace(canon.clone()))?;
    if rel.as_os_str().is_empty() { return Err(PathError::NotARegularFile(canon)); }
    let mut rs = String::new();
    for c in rel.components() {
      let Component::Normal(seg) = c else { return Err(PathError::InvalidUri(rel.display().to_string())); };
      let s = seg.to_str().ok_or_else(|| PathError::InvalidUri(rel.display().to_string()))?;
      if !rs.is_empty() { rs.push('/'); }
      rs.push_str(s);
    }
    let uri = path_to_file_uri(&canon)?;
    Ok(Self { canonical: Arc::new(canon), rel_slash: Arc::from(rs), file_uri: Arc::from(uri) })
  }

  #[must_use] pub fn canonical(&self) -> &Path { &self.canonical }
  #[must_use] pub fn rel_slash(&self) -> &str { &self.rel_slash }
  #[must_use] pub fn file_uri(&self) -> &str { &self.file_uri }
}

fn prep_raw_joined(allowed: &AllowedRoots, ws: &Path, candidate: &Path) -> Result<PathBuf, PathError> {
  validate_raw_path_with_roots(candidate, Some(allowed))?;
  if !candidate.is_absolute() { check_rel_escape(candidate)?; }
  let joined = if candidate.is_absolute() { candidate.to_path_buf() } else { ws.join(candidate) };
  validate_raw_path_with_roots(&joined, Some(allowed))?;
  if is_secret_or_vcs_path(&joined) {
    return Err(PathError::DeniedSecretPath(joined));
  }
  Ok(joined)
}

pub(crate) fn prep_candidate_with_protected(
  allowed: &AllowedRoots,
  ws: &Path,
  candidate: &Path,
  protected: &[PathBuf],
) -> Result<PathBuf, PathError> {
  let joined = prep_raw_joined(allowed, ws, candidate)?;
  if is_inside_any_state_dir(&joined, protected) {
    return Err(PathError::DeniedSecretPath(joined));
  }
  Ok(joined)
}

fn check_canon_with_protected(allowed: &AllowedRoots, ws: &Path, canon: &Path, protected: &[PathBuf]) -> Result<(), PathError> {
  if has_reserved_device_name(canon) { return Err(PathError::ReservedDeviceName(canon.display().to_string())); }
  if is_secret_or_vcs_path(canon) || is_inside_any_state_dir(canon, protected) {
    return Err(PathError::DeniedSecretPath(canon.to_path_buf()));
  }
  if !canon.starts_with(ws) { return Err(PathError::OutsideWorkspace(canon.to_path_buf())); }
  if !allowed.contains(canon) { return Err(PathError::OutsideAllowedRoots(canon.to_path_buf())); }
  Ok(())
}

pub(crate) fn is_inside_any_state_dir(p: &Path, state_dirs: &[PathBuf]) -> bool {
  if state_dirs.is_empty() { return false; }
  if needs_path_norm(p) {
    let clean = strip_windows_verbatim_prefix(p);
    let norm = lex_norm(&clean).unwrap_or(clean);
    state_dirs.iter().any(|sd| normalized_starts_with(&norm, sd))
  } else {
    state_dirs.iter().any(|sd| normalized_starts_with(p, sd))
  }
}

fn needs_path_norm(p: &Path) -> bool {
  p.components().any(|c| match c {
    Component::CurDir | Component::ParentDir => true,
    Component::Prefix(pfx) => matches!(pfx.kind(), std::path::Prefix::Verbatim(..) | std::path::Prefix::VerbatimDisk(..)),
    Component::RootDir | Component::Normal(_) => false,
  })
}

fn normalized_starts_with(norm_child: &Path, norm_base: &Path) -> bool {
  let mut ci = norm_child.components();
  for bc in norm_base.components() {
    let Some(cc) = ci.next() else { return false };
    let eq = if cfg!(any(windows, target_os = "macos")) {
      cc.as_os_str().to_string_lossy().eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy())
    } else {
      cc == bc
    };
    if !eq { return false; }
  }
  true
}

#[must_use]
pub fn is_secret_or_vcs_path(p: &Path) -> bool { is_secret_path_impl(p, false) }

/// Same as [`is_secret_or_vcs_path`] but permits the `.kvor` state directory component, so kvor's own
/// telemetry store under `~/.kvor/stats` stays usable while every other secret rule still applies.
pub(crate) fn is_secret_or_vcs_path_allowing_kvor_state(p: &Path) -> bool { is_secret_path_impl(p, true) }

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

fn is_secret_path_impl(p: &Path, allow_kvor_state: bool) -> bool {
  let mut last_seg: Option<String> = None;
  for c in p.components() {
    if let Component::Normal(s) = c {
      let ls = s.to_string_lossy();
      // Split on both `/` and `\` so backslash-delimited secret/VCS paths like `.kvor\...` are denied on Unix too.
      for seg in ls.split(['/', '\\']) {
        let tr = seg.trim_end_matches([' ', '.']);
        if tr.is_empty() { continue; }
        last_seg = Some(tr.to_owned());
        if allow_kvor_state && tr.eq_ignore_ascii_case(KVOR_STATE_DIR) { continue; }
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

/// # Errors
/// Returns [`PathError`] if `path` is relative, non-UTF-8, or contains NUL.
pub fn path_to_file_uri(path: &Path) -> Result<String, PathError> {
  let clean = strip_windows_verbatim_prefix(path);
  let raw = clean.to_str().ok_or_else(|| PathError::InvalidUri(path.display().to_string()))?;
  if raw.contains('\0') { return Err(PathError::NullByte); }
  if !clean.is_absolute() { return Err(PathError::InvalidUri(raw.to_owned())); }
  if let Some(unc) = raw.strip_prefix(r"\\?\UNC\").or_else(|| raw.strip_prefix(r"\\?\unc\")).or_else(|| raw.strip_prefix(r"\\")) {
    let mut o = String::from("file://");
    for (i, s) in unc.split(['\\', '/']).enumerate() { if i > 0 { o.push('/'); } pct_enc(&mut o, s); }
    return Ok(o);
  }
  let rb = raw.as_bytes();
  if cfg!(windows) && rb.len() >= 3 && rb[0].is_ascii_alphabetic() && rb[1] == b':' && matches!(rb[2], b'\\' | b'/') {
    let rest = raw[2..].trim_start_matches(['\\', '/']);
    let mut o = format!("file:///{}:", char::from(rb[0]).to_ascii_uppercase());
    if rest.is_empty() { o.push('/'); } else { for s in rest.split(['\\', '/']) { o.push('/'); pct_enc(&mut o, s); } }
    return Ok(o);
  }
  if !cfg!(windows)
    && let Some(ur) = raw.strip_prefix('/')
  {
    let mut o = String::from("file://");
    if ur.is_empty() { o.push('/'); } else { for s in ur.split('/') { o.push('/'); pct_enc(&mut o, s); } }
    return Ok(o);
  }
  Err(PathError::InvalidUri(raw.to_owned()))
}

/// # Errors
/// Returns [`PathError`] on invalid scheme, non-`localhost` authority, malformed `%XX`, or `%00`.
pub fn file_uri_to_path(uri: &str) -> Result<PathBuf, PathError> {
  file_uri_to_path_with_roots(uri, None)
}

/// # Errors
/// Returns [`PathError`] on invalid scheme, disallowed authority, malformed `%XX`, or `%00`.
pub fn file_uri_to_path_with_roots(uri: &str, allowed: Option<&AllowedRoots>) -> Result<PathBuf, PathError> {
  let after = uri.strip_prefix("file://").ok_or_else(|| PathError::InvalidUri(uri.to_owned()))?;
  let out = if let Some(sb) = after.strip_prefix('/') {
    decode_local_uri_body(sb)?
  } else {
    let Some((auth, rest)) = after.split_once('/') else { return Err(PathError::InvalidUri(uri.to_owned())); };
    if auth.eq_ignore_ascii_case("localhost") {
      decode_local_uri_body(rest)?
    } else if cfg!(windows) && !auth.is_empty() {
      let dec_auth = pct_dec(auth)?;
      let dec_rest = pct_dec(rest)?;
      if dec_auth.contains(['/', '\\']) { return Err(PathError::InvalidUri(uri.to_owned())); }
      let share = dec_rest.split(['/', '\\']).find(|s| !s.is_empty()).unwrap_or("");
      if !allowed.is_some_and(|al| al.allows_unc(&dec_auth, share)) {
        return Err(PathError::InvalidUri(uri.to_owned()));
      }
      PathBuf::from(format!(r"\\{}\{}", dec_auth, dec_rest.replace('/', r"\")))
    } else {
      return Err(PathError::InvalidUri(uri.to_owned()));
    }
  };
  if !out.is_absolute() { return Err(PathError::InvalidUri(uri.to_owned())); }
  Ok(out)
}

fn decode_local_uri_body(sb: &str) -> Result<PathBuf, PathError> {
  let dec = pct_dec(sb)?;
  decode_local_uri_body_str(&dec, sb)
}

fn decode_local_uri_body_str(dec: &str, raw_body: &str) -> Result<PathBuf, PathError> {
  if dec.starts_with(['/', '\\']) { return Err(PathError::InvalidUri(raw_body.to_owned())); }
  let full = format!("/{dec}");
  if cfg!(windows) {
    let b = full.as_bytes();
    if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && matches!(b.get(3), Some(b'/' | b'\\')) {
      return Ok(PathBuf::from(full[1..].replace('/', r"\")));
    }
    return Err(PathError::InvalidUri(raw_body.to_owned()));
  }
  Ok(PathBuf::from(full))
}

#[must_use]
fn is_filesystem_root(p: &Path) -> bool {
  !p.components().any(|c| matches!(c, Component::Normal(_)))
}

/// Validates a host-provided MCP `roots/list` `file://` URI into a canonical non-root local directory.
///
/// Rejects non-`file://` schemes, non-`localhost` authorities (including all UNC paths),
/// malformed percent-encoding, NUL/control/bidi characters, `.`/`..` segments, reserved device names/ADS,
/// filesystem roots (`/` or `X:\`), symlinks, non-directories, secret/VCS paths, and protected state dirs.
///
/// # Errors
/// Returns [`PathError`] if any URI, confinement, symlink, or secret/protected-dir invariant fails.
pub fn validate_host_root_uri(uri: &str, protected: &[PathBuf]) -> Result<PathBuf, PathError> {
  if uri.is_empty() || uri.len() > MAX_HOST_URI_BYTES {
    return Err(PathError::InvalidUri(uri.to_owned()));
  }
  if uri.bytes().any(|b| b < 0x20 || b == 0x7F) || crate::trust::has_control_or_bidi(uri) {
    return Err(PathError::InvalidUri(uri.to_owned()));
  }
  let after = uri.strip_prefix("file://").ok_or_else(|| PathError::InvalidUri(uri.to_owned()))?;
  let body = if let Some(sb) = after.strip_prefix('/') {
    sb
  } else {
    let Some((auth, rest)) = after.split_once('/') else {
      return Err(PathError::InvalidUri(uri.to_owned()));
    };
    if !auth.eq_ignore_ascii_case("localhost") {
      return Err(PathError::InvalidUri(uri.to_owned()));
    }
    rest
  };
  let dec = pct_dec(body)?;
  if dec.bytes().any(|b| b < 0x20 || b == 0x7F) || crate::trust::has_control_or_bidi(&dec) {
    return Err(PathError::InvalidUri(uri.to_owned()));
  }
  if dec.starts_with(['/', '\\']) || dec.split(['/', '\\']).any(|seg| seg == "." || seg == "..") {
    return Err(PathError::InvalidUri(uri.to_owned()));
  }
  let raw_path = decode_local_uri_body_str(&dec, body)?;
  if is_filesystem_root(&raw_path) {
    return Err(PathError::OutsideAllowedRoots(raw_path));
  }
  let raw_str = raw_path.to_str().ok_or_else(|| PathError::InvalidUri(uri.to_owned()))?;
  // Strip trailing separators before `symlink_metadata` so POSIX `lstat` never follows a leaf symlink.
  let trimmed = raw_str.trim_end_matches(['/', '\\']);
  let path = PathBuf::from(trimmed);
  if is_filesystem_root(&path) {
    return Err(PathError::OutsideAllowedRoots(path));
  }
  validate_raw_path_with_roots(&path, None)?;
  let norm_raw = to_backslashes(trimmed);
  if unc_share(&norm_raw).is_some() || norm_raw.starts_with(r"\\") {
    return Err(PathError::OutsideAllowedRoots(path));
  }
  if is_secret_or_vcs_path(&path) || is_inside_any_state_dir(&path, protected) {
    return Err(PathError::DeniedSecretPath(path));
  }
  let meta = fs::symlink_metadata(&path).map_err(|e| PathError::Io(path.clone(), e))?;
  if meta.file_type().is_symlink() || !meta.is_dir() {
    return Err(PathError::NotADirectory(path));
  }
  let canon = canon_clean(&path)?;
  if is_filesystem_root(&canon) {
    return Err(PathError::OutsideAllowedRoots(canon));
  }
  let canon_raw = canon.as_os_str().to_string_lossy();
  let canon_norm = to_backslashes(&canon_raw);
  if unc_share(&canon_norm).is_some() || canon_norm.starts_with(r"\\") {
    return Err(PathError::OutsideAllowedRoots(canon));
  }
  if has_reserved_device_name(&canon) {
    return Err(PathError::ReservedDeviceName(canon_raw.into_owned()));
  }
  if is_secret_or_vcs_path(&canon) || is_inside_any_state_dir(&canon, protected) {
    return Err(PathError::DeniedSecretPath(canon));
  }
  let canon_meta = fs::metadata(&canon).map_err(|e| PathError::Io(canon.clone(), e))?;
  if !canon_meta.is_dir() {
    return Err(PathError::NotADirectory(canon));
  }
  Ok(canon)
}

fn canon_clean(p: &Path) -> Result<PathBuf, PathError> {
  fs::canonicalize(p).map(|c| strip_windows_verbatim_prefix(&c)).map_err(|e| PathError::Io(p.to_path_buf(), e))
}
fn canon_dir(p: &Path, allowed: Option<&AllowedRoots>) -> Result<PathBuf, PathError> {
  validate_raw_path_with_roots(p, allowed)?;
  let c = canon_clean(p)?;
  fs::metadata(&c).map_err(|e| PathError::Io(c.clone(), e))?.is_dir().then_some(c.clone()).ok_or(PathError::NotADirectory(c))
}

fn to_backslashes(s: &str) -> Cow<'_, str> {
  if s.contains('/') { Cow::Owned(s.replace('/', r"\")) } else { Cow::Borrowed(s) }
}

fn unc_share(norm: &str) -> Option<(&str, &str)> {
  let b = norm.as_bytes();
  let tail = if b.len() >= 8 && &b[..4] == br"\\?\" && b[4..8].eq_ignore_ascii_case(b"UNC\\") {
    &norm[8..]
  } else if norm.starts_with(r"\\") && !norm.starts_with(r"\\.\") && !norm.starts_with(r"\\?\") {
    &norm[2..]
  } else {
    return None;
  };
  let mut it = tail.split('\\').filter(|s| !s.is_empty());
  Some((it.next().unwrap_or(""), it.next().unwrap_or("")))
}

#[must_use]
pub fn is_unc_or_leading_double_slash(p: &Path) -> bool {
  let raw = p.as_os_str().to_string_lossy();
  let norm = to_backslashes(&raw);
  let b = norm.as_bytes();
  if b.len() >= 8 && &b[..4] == br"\\?\" && b[4..8].eq_ignore_ascii_case(b"UNC\\") {
    return true;
  }
  norm.starts_with(r"\\")
}

#[must_use]
pub fn has_reserved_device_name(p: &Path) -> bool {
  let raw = p.as_os_str().to_string_lossy();
  let norm = to_backslashes(&raw);
  check_device_or_ads(&norm).is_some()
}

#[must_use]
pub fn is_safe_cli_rel_probe(p: &Path) -> bool {
  if !p.is_relative() { return false; }
  let raw = p.as_os_str().to_string_lossy();
  if raw.is_empty() || raw.contains('\0') { return false; }
  let norm = to_backslashes(&raw);
  !norm.starts_with('\\') && !is_drive_relative(&norm) && check_device_or_ads(&norm).is_none()
}

pub(crate) fn validate_raw_path_with_roots(p: &Path, allowed: Option<&AllowedRoots>) -> Result<(), PathError> {
  let raw = p.as_os_str().to_string_lossy();
  if raw.is_empty() { return Err(PathError::EmptyPath); }
  if raw.contains('\0') { return Err(PathError::NullByte); }
  let norm = to_backslashes(&raw);
  if let Some(bad) = check_device_or_ads(&norm) { return Err(PathError::ReservedDeviceName(bad)); }
  if is_drive_relative(&norm) { return Err(PathError::OutsideWorkspace(p.to_path_buf())); }
  if let Some((srv, sh)) = unc_share(&norm) {
    if srv.is_empty() || sh.is_empty() { return Err(PathError::OutsideAllowedRoots(p.to_path_buf())); }
    if let Some(al) = allowed
      && !al.allows_unc(srv, sh)
    {
      return Err(PathError::OutsideAllowedRoots(p.to_path_buf()));
    }
  }
  Ok(())
}

fn is_drive_relative(norm: &str) -> bool {
  let b = norm.as_bytes();
  b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b.get(2) != Some(&b'\\')
}

pub(crate) fn check_rel_escape(candidate: &Path) -> Result<(), PathError> {
  if candidate.has_root() { return Err(PathError::OutsideWorkspace(candidate.to_path_buf())); }
  let mut depth = 0usize;
  for c in candidate.components() {
    match c {
      Component::CurDir => {}
      Component::Normal(_) => depth += 1,
      Component::ParentDir => {
        let Some(next) = depth.checked_sub(1) else { return Err(PathError::OutsideWorkspace(candidate.to_path_buf())); };
        depth = next;
      }
      Component::Prefix(_) | Component::RootDir => return Err(PathError::OutsideWorkspace(candidate.to_path_buf())),
    }
  }
  Ok(())
}

pub(crate) fn lex_norm(p: &Path) -> Option<PathBuf> {
  let mut segs: Vec<Component<'_>> = Vec::new();
  for c in p.components() {
    match c {
      Component::Prefix(pfx) => { segs.clear(); segs.push(Component::Prefix(pfx)); }
      Component::RootDir => { segs.retain(|x| matches!(x, Component::Prefix(_))); segs.push(Component::RootDir); }
      Component::CurDir => {}
      Component::Normal(s) => segs.push(Component::Normal(s)),
      Component::ParentDir => match segs.last() {
        Some(Component::Normal(_)) => { segs.pop(); }
        _ => return None,
      },
    }
  }
  Some(segs.into_iter().collect())
}

pub(crate) fn path_starts_with_in_root(child: &Path, base: &Path) -> bool {
  lex_starts_with(child, base) || canon_prefix_starts_with(child, base)
}

#[cfg(windows)]
fn same_windows_root_prefix(a: &Path, b: &Path) -> bool {
  match (a.components().next(), b.components().next()) {
    (Some(Component::Prefix(pa)), Some(Component::Prefix(pb))) => {
      pa.as_os_str().to_string_lossy().eq_ignore_ascii_case(&pb.as_os_str().to_string_lossy())
    }
    _ => false,
  }
}

/// Resolves OS path aliases above/at `base` (Windows 8.3 short paths such as `RUNNER~1`,
/// macOS `/var` -> `/private/var`) without crossing symlinks or junctions at or below `base`
/// and without leaking host existence oracles outside `base`.
fn canon_prefix_starts_with(child: &Path, base: &Path) -> bool {
  let child_clean = strip_windows_verbatim_prefix(child);
  let base_clean = strip_windows_verbatim_prefix(base);
  let Some(lex) = lex_norm(&child_clean) else {
    return false;
  };
  if !lex.is_absolute() {
    return false;
  }
  #[cfg(windows)]
  if !same_windows_root_prefix(&lex, &base_clean) {
    return false;
  }

  let mut prefix = PathBuf::new();
  let mut matched_base = false;
  for comp in lex.components() {
    prefix.push(comp);
    if matches!(comp, Component::Prefix(_) | Component::RootDir) {
      continue;
    }
    match fs::symlink_metadata(&prefix) {
      Ok(m) => {
        let is_sym = m.file_type().is_symlink();
        if matched_base {
          if is_sym {
            return false;
          }
          continue;
        }
        #[cfg(windows)]
        if is_sym {
          return false;
        }
        if !is_sym
          && canon_clean(&prefix)
            .is_ok_and(|canon| lex_starts_with(&canon, &base_clean) && lex_starts_with(&base_clean, &canon))
        {
          matched_base = true;
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return matched_base,
      Err(_) => return false,
    }
  }
  matched_base
}

fn lex_starts_with(child: &Path, base: &Path) -> bool {
  let (child_clean, base_clean) = (strip_windows_verbatim_prefix(child), strip_windows_verbatim_prefix(base));
  let (Some(cn), Some(bn)) = (lex_norm(&child_clean), lex_norm(&base_clean)) else { return false };
  let mut ci = cn.components();
  for bc in bn.components() {
    let Some(cc) = ci.next() else { return false };
    let eq = if cfg!(windows) {
      cc.as_os_str().to_string_lossy().eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy())
    } else {
      cc == bc
    };
    if !eq { return false; }
  }
  true
}

fn check_device_or_ads(norm: &str) -> Option<String> {
  if norm.starts_with(r"\\.\") || norm == r"\\." || norm.starts_with(r"\??\") || norm == r"\??" || norm.starts_with(r"\\??\") || norm == r"\\??" {
    return Some(norm.to_owned());
  }
  let b = norm.as_bytes();
  let body = if norm.starts_with(r"\\?\") || norm == r"\\?" {
    if b.len() >= 8 && b[4..8].eq_ignore_ascii_case(b"UNC\\") {
      &norm[8..]
    } else if b.len() >= 6 && b[4].is_ascii_alphabetic() && b[5] == b':' && (b.len() == 6 || b[6] == b'\\') {
      &norm[6..]
    } else {
      return Some(norm.to_owned());
    }
  } else if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
    &norm[2..]
  } else {
    norm
  };

  for seg in body.split('\\') {
    if seg.is_empty() { continue; }
    if seg != "." && seg != ".." && seg.ends_with([' ', '.']) { return Some(seg.to_owned()); }
    let no_ads = seg.split(':').next().unwrap_or("");
    let stem = no_ads.split('.').next().unwrap_or("").trim_end_matches([' ', '.']);
    if is_reserved_stem(stem) || seg.contains(':') { return Some(seg.to_owned()); }
  }
  None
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

fn pct_enc(out: &mut String, seg: &str) {
  for &b in seg.as_bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { out.push(char::from(b)); }
    else { out.extend(['%', char::from(HEX_U[usize::from(b >> 4)]), char::from(HEX_U[usize::from(b & 0x0F)])]); }
  }
}

fn pct_dec(src: &str) -> Result<String, PathError> {
  let (bytes, mut out, mut i) = (src.as_bytes(), Vec::with_capacity(src.len()), 0);
  let hx = |x: u8| match x { b'0'..=b'9' => Some(x - b'0'), b'a'..=b'f' => Some(x - b'a' + 10), b'A'..=b'F' => Some(x - b'A' + 10), _ => None };
  while i < bytes.len() {
    if bytes[i] == b'%' {
      if i + 2 >= bytes.len() { return Err(PathError::InvalidUri(src.to_owned())); }
      let (Some(hi), Some(lo)) = (hx(bytes[i + 1]), hx(bytes[i + 2])) else { return Err(PathError::InvalidUri(src.to_owned())); };
      let val = (hi << 4) | lo;
      if val == 0 { return Err(PathError::NullByte); }
      out.push(val); i += 3;
    } else { out.push(bytes[i]); i += 1; }
  }
  String::from_utf8(out).map_err(|_| PathError::InvalidUri(src.to_owned()))
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn path_uri_unc_mixed_slash_and_denylists() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(strip_windows_verbatim_prefix_str(r"\\?\C:\r\a.json"), r"C:\r\a.json");
    assert_eq!(strip_windows_verbatim_prefix_str(r"\\?\UNC\s\sh\a.json"), r"\\?\UNC\s\sh\a.json");
    if cfg!(windows) {
      let w = Path::new(r"C:\Users\Dev\my dir#1\cfg.json");
      let u = path_to_file_uri(w)?;
      assert_eq!(u, "file:///C:/Users/Dev/my%20dir%231/cfg.json");
      assert_eq!(file_uri_to_path(&u)?, w);
      assert_eq!(file_uri_to_path("file://LOCALHOST/c%3A/a.json")?, Path::new(r"c:\a.json"));
      for bad_w in ["file:///c:../x.json", "file:///C:evil.json", "file:///foo.json"] {
        assert!(matches!(file_uri_to_path(bad_w), Err(PathError::InvalidUri(_))), "accepted {bad_w}");
      }
      assert!(matches!(path_to_file_uri(Path::new("C:evil.json")), Err(PathError::InvalidUri(_))));
    } else {
      assert_eq!(file_uri_to_path("file:///a:b/x.json")?, Path::new("/a:b/x.json"));
    }
    assert!(matches!(path_to_file_uri(Path::new("rel/a.json")), Err(PathError::InvalidUri(_))));
    for u_bad in ["file://evil.example/share/a.json", "file:////evil.example/share/a.json", "file:///%5c%5cevil.example/share/a.json"] {
      assert!(matches!(file_uri_to_path(u_bad), Err(PathError::InvalidUri(_))), "accepted {u_bad}");
    }
    for bad in [".env", ".env.", "prod.env", "prod.env ", "x/.env.local", r"x\.env", "k.pem", "k.p12", "id_ecdsa", ".ssh/config", ".aws/credentials", ".azure/accessTokens.json", ".azure /x.json", ".docker./config.json", ".m2/settings.xml", ".gcloud/credentials.db", "application_default_credentials.json", "settings-security.xml", "auth.json", "a.tfvars", "x.tfstate.backup", ".npmrc", "credentials.json", r"x\credentials.json", "client_secret_1.json", ".kvor/trusted-workspaces.json", r".kvor\trusted-workspaces.json", "state/trusted-workspaces.json", "sub/installed.json", r".git\config", ".KVOR./bin/x.json"] {
      assert!(is_secret_or_vcs_path(Path::new(bad)), "missed secret {bad}");
    }
    assert!(!is_secret_or_vcs_path_allowing_kvor_state(Path::new("/home/u/.kvor/stats")) && is_secret_or_vcs_path_allowing_kvor_state(Path::new("/home/u/.kvor/.ssh")));
    assert!(!is_secret_or_vcs_path(Path::new(".kvorignore")));
    for ok in [".env.example", ".env.sample", ".env.template", "a.json"] { assert!(!is_secret_or_vcs_path(Path::new(ok))); }
    for dev in ["CON.json", "CLOCK$.json", "ok.json:$DATA", ".docker./config.json", ".azure /x.json", "foo.", "bar ", r"/\.\pipe\evil", r"\\?\pipe\x", r"\\?\GLOBALROOT\x", r"\??\UNC\198.51.100.7\share", r"\??\pipe\x"] {
      assert!(has_reserved_device_name(Path::new(dev)), "missed device {dev}");
    }
    let al = AllowedRoots::new([std::env::temp_dir()])?;
    for dr in ["C:foo.json", "c:../x.json", "D:"] {
      assert!(!is_safe_cli_rel_probe(Path::new(dr)));
      assert!(matches!(ValidatedWorkspacePath::resolve(&al, &std::env::temp_dir(), Path::new(dr)), Err(PathError::OutsideWorkspace(_))));
    }
    assert!(matches!(ValidatedWorkspacePath::resolve(&al, &std::env::temp_dir(), Path::new("../definitely_missing_kvor_host_probe_99999.json")), Err(PathError::OutsideWorkspace(_))));
    assert!(matches!(al.validate_workspace_dir(Path::new(r"\??\UNC\198.51.100.7\share")), Err(PathError::ReservedDeviceName(_))));
    assert!(matches!(al.validate_workspace_dir(Path::new(r"\\198.51.100.7\share")), Err(PathError::OutsideAllowedRoots(_))));
    assert!(!PathError::OutsideWorkspace(PathBuf::from("/etc/shadow")).to_string().contains("shadow"));
    Ok(())
  }

  #[test]
  fn longest_matching_root_nested_and_case_insensitive() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("kv-lmr-{}-{nonce}", std::process::id()));
    let outer = base.join("repos");
    let inner = outer.join("service-a");
    let sibling = outer.join("service-a-evil");
    std::fs::create_dir_all(&inner)?;
    std::fs::create_dir_all(&sibling)?;
    let al = AllowedRoots::new([&outer, &inner])?;
    let outer_c = strip_windows_verbatim_prefix(&fs::canonicalize(&outer)?);
    let inner_c = strip_windows_verbatim_prefix(&fs::canonicalize(&inner)?);

    assert_eq!(al.longest_matching_root(&inner_c.join("src/lib.rs")), Some(inner_c.clone()));
    assert_eq!(al.longest_matching_root(&outer_c.join("service-a-evil/main.rs")), Some(outer_c.clone()));
    assert_eq!(al.longest_matching_root(Path::new("relative/a.rs")), None);
    assert_eq!(al.longest_matching_root(&outer_c.join("../outside/a.rs")), None);
    if cfg!(windows) {
      let s = inner_c.display().to_string();
      let toggled = format!("{}{}", s[..1].to_ascii_lowercase(), s[1..].to_ascii_uppercase());
      assert_eq!(al.longest_matching_root(&PathBuf::from(toggled).join("a.rs")), Some(inner_c.clone()));
      let verbatim = PathBuf::from(format!(r"\\?\{}", inner_c.display())).join("a.rs");
      assert_eq!(al.longest_matching_root(&verbatim), Some(inner_c));
    }
    let _ = fs::remove_dir_all(&base);
    Ok(())
  }

  #[cfg(windows)]
  #[test]
  fn windows_short_path_8_3_confinement_and_secret_denial() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("kvor long workspace {}-{nonce}", std::process::id()));
    let ws = base.join("nested very long project root");
    let outside = base.join("outside long sibling");
    fs::create_dir_all(&ws)?;
    fs::create_dir_all(&outside)?;
    fs::write(ws.join(".env"), "K=1\n")?;
    fs::write(ws.join("ok.json"), "{}\n")?;
    fs::write(outside.join("secret.json"), "{}\n")?;

    let short_ws_out = Command::new("cmd")
      .args(["/C", "for %I in (.) do @echo %~sI"])
      .current_dir(&ws)
      .output()?;
    let short_out_out = Command::new("cmd")
      .args(["/C", "for %I in (.) do @echo %~sI"])
      .current_dir(&outside)
      .output()?;
    let short_ws = PathBuf::from(String::from_utf8(short_ws_out.stdout)?.trim());
    let short_outside = PathBuf::from(String::from_utf8(short_out_out.stdout)?.trim());
    if short_ws == strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?) {
      let _ = fs::remove_dir_all(&base);
      return Ok(());
    }

    let al = AllowedRoots::new([&short_ws])?;
    let ws_canon = al.validate_workspace_dir(&short_ws)?;
    assert_eq!(al.longest_matching_root(&short_ws.join("ok.json")), Some(ws_canon.clone()));
    assert!(al.longest_matching_root(&short_outside.join("secret.json")).is_none());
    assert!(matches!(
      al.validate_workspace_dir(&short_outside),
      Err(PathError::OutsideAllowedRoots(_))
    ));
    assert!(matches!(
      ValidatedWorkspacePath::resolve(&al, &short_ws, &short_ws.join(".env")),
      Err(PathError::DeniedSecretPath(_))
    ));
    assert!(ValidatedWorkspacePath::resolve(&al, &short_ws, &short_ws.join("ok.json")).is_ok());
    let (_, exists_missing) = ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &short_ws.join("sub/new.json"))?;
    assert!(!exists_missing);
    let _ = fs::remove_dir_all(&base);
    Ok(())
  }

  #[test]
  fn host_root_uri_validator_and_from_canonical_roots() -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(AllowedRoots::from_canonical_roots(Vec::new()), Err(PathError::EmptyPath)));
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("kv-hru-{}-{nonce}", std::process::id()));
    let repo = base.join("repo");
    let secret = base.join(".git");
    let kvor_dir = base.join(".kvor");
    let custom_state = base.join("custom_state");
    let file_path = base.join("not_a_dir.txt");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&secret)?;
    fs::create_dir_all(&kvor_dir)?;
    fs::create_dir_all(&custom_state)?;
    fs::write(&file_path, "x")?;

    let repo_canon = strip_windows_verbatim_prefix(&fs::canonicalize(&repo)?);
    let protected = vec![strip_windows_verbatim_prefix(&fs::canonicalize(&custom_state)?)];
    let ok_uri = path_to_file_uri(&repo_canon)?;
    assert_eq!(validate_host_root_uri(&ok_uri, &protected)?, repo_canon);
    assert_eq!(
      validate_host_root_uri(&format!("{ok_uri}/"), &protected)?,
      repo_canon
    );
    let localhost_uri = ok_uri.replacen("file:///", "file://LOCALHOST/", 1);
    assert_eq!(validate_host_root_uri(&localhost_uri, &protected)?, repo_canon);

    let dedup = AllowedRoots::from_canonical_roots(vec![repo_canon.clone(), repo_canon.clone()])?;
    assert_eq!(dedup.roots.len(), 1);

    let fs_root_uri = if cfg!(windows) { "file:///C:/" } else { "file:///" };
    let bad_uris = [
      String::new(),
      "http://example.com/repo".to_owned(),
      "file://server/share/repo".to_owned(),
      "file:////server/share/repo".to_owned(),
      format!("{ok_uri}%00"),
      format!("{ok_uri}%0a"),
      format!("{ok_uri}%e2%80%ae"),
      format!("{ok_uri}/../repo"),
      format!("{ok_uri}/./"),
      format!("{ok_uri}%2f..%2frepo"),
      fs_root_uri.to_owned(),
      path_to_file_uri(&secret)?,
      path_to_file_uri(&kvor_dir)?,
      path_to_file_uri(&custom_state)?,
      path_to_file_uri(&file_path)?,
      format!("file:///{}", "a".repeat(MAX_HOST_URI_BYTES)),
    ];
    for bad in &bad_uris {
      assert!(validate_host_root_uri(bad, &protected).is_err(), "accepted bad host URI: {bad}");
    }

    #[cfg(unix)]
    {
      let sym = base.join("sym_repo");
      std::os::unix::fs::symlink(&repo_canon, &sym)?;
      let sym_uri = path_to_file_uri(&sym)?;
      assert!(validate_host_root_uri(&sym_uri, &protected).is_err());
      assert!(validate_host_root_uri(&format!("{sym_uri}/"), &protected).is_err());
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
  }
}
