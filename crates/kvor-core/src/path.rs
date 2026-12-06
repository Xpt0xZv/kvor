use std::borrow::Cow;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const HEX_U: &[u8; 16] = b"0123456789ABCDEF";
const SECRET_DIRS: &[&str] = &[".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker"];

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

  /// # Errors
  /// Returns [`PathError`] if `dir` escapes allowed roots or is not a directory.
  pub fn validate_workspace_dir(&self, dir: &Path) -> Result<PathBuf, PathError> {
    validate_raw_path_with_roots(dir, Some(self))?;
    let c = canon_dir(dir, Some(self))?;
    self.contains(&c).then_some(c.clone()).ok_or(PathError::OutsideAllowedRoots(c))
  }

  #[must_use] pub fn contains(&self, p: &Path) -> bool { self.roots.iter().any(|r| p.starts_with(r)) }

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
    Self::resolve_under_canonical_workspace(allowed, &allowed.validate_workspace_dir(ws_dir)?, candidate)
  }

  /// # Errors
  /// Returns [`PathError`] if confinement or file-safety invariants fail.
  pub fn resolve_under_canonical_workspace(allowed: &AllowedRoots, ws: &Path, candidate: &Path) -> Result<Self, PathError> {
    validate_raw_path_with_roots(candidate, Some(allowed))?;
    let joined = if candidate.is_absolute() { candidate.to_path_buf() } else { ws.join(candidate) };
    validate_raw_path_with_roots(&joined, Some(allowed))?;
    if is_secret_or_vcs_path(&joined) { return Err(PathError::DeniedSecretPath(joined)); }
    let canon = canon_clean(&joined)?;
    if has_reserved_device_name(&canon) { return Err(PathError::ReservedDeviceName(canon.display().to_string())); }
    if is_secret_or_vcs_path(&canon) { return Err(PathError::DeniedSecretPath(canon)); }
    if !canon.starts_with(ws) { return Err(PathError::OutsideWorkspace(canon)); }
    if !allowed.contains(&canon) { return Err(PathError::OutsideAllowedRoots(canon)); }
    let m = fs::metadata(&canon).map_err(|e| PathError::Io(canon.clone(), e))?;
    if !m.is_file() { return Err(PathError::NotARegularFile(canon)); }
    if m.len() > MAX_FILE_BYTES { return Err(PathError::FileTooLarge(canon, m.len())); }

    let rel = canon.strip_prefix(ws).map_err(|_| PathError::OutsideWorkspace(canon.clone()))?;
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

#[must_use]
pub fn is_secret_or_vcs_path(p: &Path) -> bool {
  for c in p.components() {
    if let Component::Normal(s) = c {
      let ls = s.to_string_lossy();
      if SECRET_DIRS.iter().any(|d| ls.eq_ignore_ascii_case(d)) { return true; }
    }
  }
  let Some(l) = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) else { return false };
  if l.starts_with(".env") { return !matches!(l.as_str(), ".env.example" | ".env.sample" | ".env.template"); }
  let ext = Path::new(&l).extension().and_then(|e| e.to_str());
  matches!(l.as_str(), ".npmrc" | ".pypirc" | ".netrc" | "credentials.json" | ".tfvars" | ".tfvars.json")
    || l.starts_with("id_rsa") || l.starts_with("id_ed25519") || l.starts_with("id_ecdsa")
    || (l.starts_with("client_secret") && ext == Some("json"))
    || l.contains(".tfstate")
    || (ext == Some("json") && l[..l.len() - 5].ends_with(".tfvars"))
    || matches!(ext, Some("pem" | "key" | "pfx" | "p12" | "tfvars"))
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
  if !cfg!(windows) {
    if let Some(ur) = raw.strip_prefix('/') {
      let mut o = String::from("file://");
      if ur.is_empty() { o.push('/'); } else { for s in ur.split('/') { o.push('/'); pct_enc(&mut o, s); } }
      return Ok(o);
    }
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
  if dec.starts_with(['/', '\\']) { return Err(PathError::InvalidUri(sb.to_owned())); }
  let full = format!("/{dec}");
  if cfg!(windows) {
    let b = full.as_bytes();
    if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && matches!(b.get(3), Some(b'/' | b'\\')) {
      return Ok(PathBuf::from(full[1..].replace('/', r"\")));
    }
    return Err(PathError::InvalidUri(sb.to_owned()));
  }
  Ok(PathBuf::from(full))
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
  !norm.starts_with('\\') && check_device_or_ads(&norm).is_none()
}

pub(crate) fn validate_raw_path_with_roots(p: &Path, allowed: Option<&AllowedRoots>) -> Result<(), PathError> {
  let raw = p.as_os_str().to_string_lossy();
  if raw.is_empty() { return Err(PathError::EmptyPath); }
  if raw.contains('\0') { return Err(PathError::NullByte); }
  let norm = to_backslashes(&raw);
  if let Some(bad) = check_device_or_ads(&norm) { return Err(PathError::ReservedDeviceName(bad)); }
  if let Some((srv, sh)) = unc_share(&norm) {
    if srv.is_empty() || sh.is_empty() { return Err(PathError::OutsideAllowedRoots(p.to_path_buf())); }
    if let Some(al) = allowed {
      if !al.allows_unc(srv, sh) { return Err(PathError::OutsideAllowedRoots(p.to_path_buf())); }
    }
  }
  Ok(())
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
    for bad in [".env", "x/.env.local", "k.pem", "k.p12", "id_ecdsa", ".ssh/config", ".aws/credentials", "a.tfvars", "x.tfstate.backup", ".npmrc", "credentials.json", "client_secret_1.json"] {
      assert!(is_secret_or_vcs_path(Path::new(bad)), "missed secret {bad}");
    }
    for ok in [".env.example", ".env.sample", ".env.template", "a.json"] { assert!(!is_secret_or_vcs_path(Path::new(ok))); }
    for dev in ["CON.json", "CLOCK$.json", "ok.json:$DATA", r"/\.\pipe\evil", r"\\?\pipe\x", r"\\?\GLOBALROOT\x", r"\??\UNC\198.51.100.7\share", r"\??\pipe\x"] {
      assert!(has_reserved_device_name(Path::new(dev)), "missed device {dev}");
    }
    let al = AllowedRoots::new([std::env::temp_dir()])?;
    assert!(matches!(al.validate_workspace_dir(Path::new(r"\??\UNC\198.51.100.7\share")), Err(PathError::ReservedDeviceName(_))));
    assert!(matches!(al.validate_workspace_dir(Path::new(r"\\198.51.100.7\share")), Err(PathError::OutsideAllowedRoots(_))));
    assert!(!PathError::OutsideWorkspace(PathBuf::from("/etc/shadow")).to_string().contains("shadow"));
    Ok(())
  }
}
