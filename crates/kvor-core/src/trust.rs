//! Workspace trust gate (ADR 0003 §3.5).
//!
//! Servers that execute repository code ([`ToolId::executes_repo_code`]) only spawn inside a trusted subroot.
//! Trust is granted by a human through `kvor trust <dir>` (persisted in `~/.kvor/trusted-workspaces.json`) or
//! per process through `--trust-workspace`. Nothing reachable from MCP can create, widen or persist trust.

use crate::path::{has_reserved_device_name, is_secret_or_vcs_path, strip_windows_verbatim_prefix};
use crate::state::{is_unc_or_leading_double_slash, resolve_kvor_dir};
use crate::toolchain::{ToolId, home_dir};
use kvor_json::{JsonValue, obj, parse_json, to_json_string};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TRUST_STORE_FILE_NAME: &str = "trusted-workspaces.json";
pub const MAX_TRUST_STORE_BYTES: u64 = 64 * 1024;
pub const MAX_TRUST_ROOTS: usize = 256;
pub const MAX_TRUST_ROOT_BYTES: usize = 4096;
pub const MAX_TRUST_HINT_BYTES: usize = 200;
pub const MAX_CLI_TRUST_ROOTS: usize = 64;
const TRUST_STORE_VERSION: i64 = 1;

/// Why a directory cannot become a [`TrustRoot`].
#[derive(Debug)]
pub enum TrustRootError {
  Io(io::Error),
  NotADirectory,
  SecretOrVcsPath,
  FilesystemRoot,
  HomeDirectory,
}

impl fmt::Display for TrustRootError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Io(e) => write!(f, "cannot resolve directory: {}", e.kind()),
      Self::NotADirectory => f.write_str("not a directory"),
      Self::SecretOrVcsPath => f.write_str("secret or VCS directories cannot be trusted"),
      Self::FilesystemRoot => f.write_str("a filesystem root cannot be trusted"),
      Self::HomeDirectory => f.write_str("the home directory itself cannot be trusted"),
    }
  }
}
impl std::error::Error for TrustRootError {}

/// Why the trust store was rejected. The message names the reason only, never the store contents.
#[derive(Debug)]
pub enum TrustStoreError {
  HomeUnavailable,
  Symlinked,
  NotADirectory,
  NotARegularFile,
  ChangedWhileOpening,
  InsecurePermissions,
  WrongOwner,
  TooLarge,
  Malformed,
  Schema(&'static str),
  Io(io::ErrorKind),
}

impl fmt::Display for TrustStoreError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::HomeUnavailable => f.write_str("KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path"),
      Self::Symlinked => f.write_str("trust store or kvor state dir is a symlink"),
      Self::NotADirectory => f.write_str("kvor state dir is not a directory"),
      Self::NotARegularFile => f.write_str("trust store is not a regular file"),
      Self::ChangedWhileOpening => f.write_str("trust store changed while opening"),
      Self::InsecurePermissions => f.write_str("trust store is group/world-writable; chmod 700/600 or set KVOR_HOME to a private POSIX path"),
      Self::WrongOwner => f.write_str("trust store is not owned by the current user or home directory owner"),
      Self::TooLarge => write!(f, "trust store exceeds {MAX_TRUST_STORE_BYTES} bytes"),
      Self::Malformed => f.write_str("trust store is not valid JSON"),
      Self::Schema(reason) => write!(f, "trust store schema violation: {reason}"),
      Self::Io(kind) => write!(f, "trust store I/O error: {kind}"),
    }
  }
}
impl std::error::Error for TrustStoreError {}

impl From<io::Error> for TrustStoreError {
  fn from(e: io::Error) -> Self { Self::Io(e.kind()) }
}

/// A canonical, drive-normalised directory that a human has trusted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustRoot(PathBuf);

/// Cached state-directory and home-directory context for validating batches of [`TrustRoot`]s.
#[derive(Clone, Debug)]
pub struct TrustRootContext {
  protected: Vec<PathBuf>,
  canonical_home: Option<PathBuf>,
}

impl TrustRootContext {
  /// Snapshots the active protected state directories and canonical `$HOME` once.
  #[must_use]
  pub fn current() -> Self {
    Self {
      protected: crate::state::protected_state_dirs(None, None),
      canonical_home: home_dir().and_then(|h| fs::canonicalize(h).ok()).map(|h| normalize_trust_path(&h)),
    }
  }

  /// Canonicalises and validates `dir` against this cached context.
  ///
  /// # Errors
  /// Returns [`TrustRootError`] when `dir` cannot be resolved or must never be trusted.
  pub fn resolve(&self, dir: &Path) -> Result<TrustRoot, TrustRootError> {
    TrustRoot::from_dir_with_context(dir, &self.protected, self.canonical_home.as_deref())
  }
}

impl TrustRoot {
  /// Canonicalises `dir` and rejects non-directories, secret/VCS paths, filesystem roots and the home directory.
  ///
  /// # Errors
  /// Returns [`TrustRootError`] when `dir` cannot be resolved or must never be trusted.
  pub fn from_dir(dir: &Path) -> Result<Self, TrustRootError> {
    TrustRootContext::current().resolve(dir)
  }

  fn from_dir_with_context(dir: &Path, protected: &[PathBuf], canonical_home: Option<&Path>) -> Result<Self, TrustRootError> {
    if is_unc_or_leading_double_slash(dir) || has_reserved_device_name(dir) {
      return Err(TrustRootError::SecretOrVcsPath);
    }
    let canonical = fs::canonicalize(dir).map_err(TrustRootError::Io)?;
    if !fs::metadata(&canonical).map_err(TrustRootError::Io)?.is_dir() { return Err(TrustRootError::NotADirectory); }
    let normalized = normalize_trust_path(&canonical);
    if is_secret_or_vcs_path(&normalized) { return Err(TrustRootError::SecretOrVcsPath); }
    if crate::state::is_inside_protected_state_dir(&normalized, protected) {
      return Err(TrustRootError::SecretOrVcsPath);
    }
    if !normalized.components().any(|c| matches!(c, Component::Normal(_))) { return Err(TrustRootError::FilesystemRoot); }
    if canonical_home == Some(normalized.as_path()) { return Err(TrustRootError::HomeDirectory); }
    Ok(Self(normalized))
  }

  #[must_use]
  pub fn as_path(&self) -> &Path { &self.0 }

  /// Component-wise containment: `/x/repo` contains `/x/repo/sub` but not `/x/repo-evil`.
  #[must_use]
  pub fn contains(&self, subroot: &Path) -> bool { subroot.starts_with(&self.0) }

  fn to_store_entry(&self) -> Result<String, TrustStoreError> {
    let entry = self.0.to_str().ok_or(TrustStoreError::Schema("root is not valid UTF-8"))?;
    if entry.len() > MAX_TRUST_ROOT_BYTES { return Err(TrustStoreError::Schema("root path too long")); }
    Ok(entry.to_owned())
  }
}

/// Immutable snapshot of who is trusted: persisted store roots plus ephemeral per-process CLI roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustPolicy { store: Vec<TrustRoot>, cli: Vec<TrustRoot> }

impl TrustPolicy {
  /// Nothing is trusted; gated servers never spawn.
  #[must_use]
  pub fn untrusted() -> Self { Self::default() }

  #[must_use]
  pub fn new(store: Vec<TrustRoot>, cli: Option<TrustRoot>) -> Self { Self { store, cli: cli.into_iter().collect() } }

  /// Returns a copy of this policy with `roots` appended to the ephemeral CLI roots, deduplicated and capped at [`MAX_CLI_TRUST_ROOTS`].
  #[must_use]
  pub fn with_cli_trust_roots(mut self, roots: impl IntoIterator<Item = TrustRoot>) -> Self {
    for root in roots {
      if !self.cli.contains(&root) {
        if self.cli.len() >= MAX_CLI_TRUST_ROOTS { break; }
        self.cli.push(root);
      }
    }
    self
  }

  /// Trusts only `dir` (canonicalised), in memory, as `--trust-workspace` does.
  ///
  /// # Errors
  /// Returns [`TrustRootError`] when `dir` cannot be trusted.
  pub fn for_cli_root(dir: &Path) -> Result<Self, TrustRootError> { Ok(Self { store: Vec::new(), cli: vec![TrustRoot::from_dir(dir)?] }) }

  /// Loads store roots from `kvor_dir` (fail closed: any rejection yields an empty store plus one stderr line).
  #[must_use]
  pub fn load(kvor_dir: Option<&Path>, cli: Option<TrustRoot>) -> Self {
    Self::load_with_cli_roots(kvor_dir, cli.into_iter().collect())
  }

  /// Loads store roots from `kvor_dir` with multiple deduplicated ephemeral CLI roots (capped at [`MAX_CLI_TRUST_ROOTS`]).
  #[must_use]
  pub fn load_with_cli_roots(kvor_dir: Option<&Path>, cli: Vec<TrustRoot>) -> Self {
    let store = kvor_dir.map(load_store_roots_fail_closed).unwrap_or_default();
    Self { store, cli: Vec::new() }.with_cli_trust_roots(cli)
  }

  /// [`TrustPolicy::load`] from the resolved `kvor` state directory.
  #[must_use]
  pub fn load_default(cli: Option<TrustRoot>) -> Self { Self::load(default_kvor_dir().as_deref(), cli) }

  /// [`TrustPolicy::load_with_cli_roots`] from the resolved `kvor` state directory.
  #[must_use]
  pub fn load_default_with_cli_roots(cli: Vec<TrustRoot>) -> Self { Self::load_with_cli_roots(default_kvor_dir().as_deref(), cli) }

  /// Same CLI roots, store reloaded from `kvor_dir`.
  #[must_use]
  pub fn reloaded(&self, kvor_dir: &Path) -> Self { Self::load_with_cli_roots(Some(kvor_dir), self.cli.clone()) }

  #[must_use]
  pub fn store_roots(&self) -> &[TrustRoot] { &self.store }

  #[must_use]
  pub fn cli_root(&self) -> Option<&TrustRoot> { self.cli.first() }

  #[must_use]
  pub fn cli_roots(&self) -> &[TrustRoot] { &self.cli }

  /// Whether `subroot` lies inside a trusted root (component-wise, no case folding beyond the drive letter).
  #[must_use]
  pub fn is_trusted(&self, subroot: &Path) -> bool {
    if self.cli.is_empty() && self.store.is_empty() { return false; }
    let normalized = normalize_trust_path(subroot);
    self.cli.iter().chain(&self.store).any(|root| root.contains(&normalized))
  }

  /// Whether `tool` may spawn in `subroot`: always for servers that never run repo code, else only when trusted.
  #[must_use]
  pub fn allows(&self, tool: ToolId, subroot: &Path) -> bool { !tool.executes_repo_code() || self.is_trusted(subroot) }
}

/// Resolved `kvor` state directory (`KVOR_HOME`, existing `~/.kvor`, Unix XDG fallback, or default `~/.kvor`).
#[must_use]
pub fn default_kvor_dir() -> Option<PathBuf> { resolve_kvor_dir().map(|r| r.kvor_dir) }

/// Strict store read used by the CLI. A missing `~/.kvor` or store file is an empty store.
///
/// # Errors
/// Returns [`TrustStoreError`] on symlinks, non-regular files, unsafe ownership/permissions, size or schema violations.
pub fn load_store(kvor_dir: &Path) -> Result<Vec<String>, TrustStoreError> {
  match fs::symlink_metadata(kvor_dir) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => return Err(TrustStoreError::Symlinked),
    Ok(m) if !m.is_dir() => return Err(TrustStoreError::NotADirectory),
    Ok(m) => verify_dir_ownership(kvor_dir, &m)?,
  }
  let store_path = kvor_dir.join(TRUST_STORE_FILE_NAME);
  let link_meta = match fs::symlink_metadata(&store_path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => return Err(TrustStoreError::Symlinked),
    Ok(m) if !m.is_file() => return Err(TrustStoreError::NotARegularFile),
    Ok(m) => m,
  };
  let file = File::open(&store_path)?;
  let open_meta = file.metadata()?;
  if !open_meta.is_file() { return Err(TrustStoreError::NotARegularFile); }
  verify_store_ownership(kvor_dir, &link_meta, &open_meta)?;
  let mut raw = Vec::new();
  file.take(MAX_TRUST_STORE_BYTES + 1).read_to_end(&mut raw)?;
  if raw.len() as u64 > MAX_TRUST_STORE_BYTES { return Err(TrustStoreError::TooLarge); }
  parse_store(&raw)
}

/// Atomically replaces the store with `entries` (deduplicated and sorted) via temp file + `rename`.
///
/// # Errors
/// Returns [`TrustStoreError`] when `~/.kvor` is unsafe, the entries violate the schema, or I/O fails.
pub fn write_store(kvor_dir: &Path, entries: &[String]) -> Result<(), TrustStoreError> {
  let mut roots = entries.to_vec();
  roots.sort();
  roots.dedup();
  if roots.len() > MAX_TRUST_ROOTS { return Err(TrustStoreError::Schema("too many roots")); }
  for root in &roots { validate_store_entry(root)?; }
  let body = to_json_string(&obj([
    ("version", JsonValue::from(TRUST_STORE_VERSION)),
    ("roots", JsonValue::Array(roots.iter().map(|r| JsonValue::from(r.as_str())).collect())),
  ]));
  if body.len() as u64 >= MAX_TRUST_STORE_BYTES { return Err(TrustStoreError::TooLarge); }
  ensure_kvor_dir(kvor_dir)?;
  let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
  let temp_path = kvor_dir.join(format!("{TRUST_STORE_FILE_NAME}.{}.{nanos}.tmp", std::process::id()));
  let mut options = OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
  }
  let written = options.open(&temp_path).and_then(|mut f| {
    f.write_all(body.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
  });
  if let Err(e) = written.and_then(|()| fs::rename(&temp_path, kvor_dir.join(TRUST_STORE_FILE_NAME))) {
    let _ = fs::remove_file(&temp_path);
    return Err(e.into());
  }
  Ok(())
}

/// Adds `root` to the store. Returns `false` when it was already present.
///
/// # Errors
/// Returns [`TrustStoreError`] when the existing store is unreadable (symlinked, oversized, unparsable) or the write fails.
pub fn add_trusted_root(kvor_dir: &Path, root: &TrustRoot) -> Result<bool, TrustStoreError> {
  let mut entries = load_store(kvor_dir)?;
  let entry = root.to_store_entry()?;
  if entries.contains(&entry) { return Ok(false); }
  entries.push(entry);
  write_store(kvor_dir, &entries)?;
  Ok(true)
}

/// Removes `dir` from the store, matching its canonical form, or the exact stored string when `dir` no longer exists.
/// Returns the removed entry, if any.
///
/// # Errors
/// Returns [`TrustStoreError`] when the existing store is unreadable or the write fails.
pub fn remove_trusted_root(kvor_dir: &Path, dir: &Path) -> Result<Option<String>, TrustStoreError> {
  let mut entries = load_store(kvor_dir)?;
  let position = match fs::canonicalize(dir) {
    Ok(canonical) => {
      let normalized = normalize_trust_path(&canonical);
      entries.iter().position(|e| Path::new(e) == normalized)
    }
    Err(_) => dir.to_str().and_then(|raw| entries.iter().position(|e| e == raw)),
  };
  let Some(index) = position else { return Ok(None) };
  let removed = entries.remove(index);
  write_store(kvor_dir, &entries)?;
  Ok(Some(removed))
}

/// The single response hint shown when gated servers were skipped, at most [`MAX_TRUST_HINT_BYTES`] bytes.
#[must_use]
pub fn untrusted_hint(skipped_bins: &[&str], workspace: &Path) -> Option<String> {
  if skipped_bins.is_empty() { return None; }
  let names = skipped_bins.join(", ");
  let workspace_text = strip_control_and_bidi(&workspace.display().to_string());
  let full = format!("{names} skipped: untrusted workspace. Ask the user to run: kvor trust \"{workspace_text}\"");
  if full.len() <= MAX_TRUST_HINT_BYTES { return Some(full); }
  let mut short = format!("{names} skipped: untrusted workspace. Ask the user to run: kvor trust <workspace>");
  if short.len() > MAX_TRUST_HINT_BYTES {
    let mut cut = MAX_TRUST_HINT_BYTES;
    while !short.is_char_boundary(cut) { cut -= 1; }
    short.truncate(cut);
  }
  Some(short)
}

const fn is_control_or_bidi(c: char) -> bool {
  matches!(
    c,
    '\x00'..='\x1F'
      | '\x7F'
      | '\u{0080}'..='\u{009F}'
      | '\u{200B}'..='\u{200D}'
      | '\u{202A}'..='\u{202E}'
      | '\u{2066}'..='\u{2069}'
      | '\u{200E}'
      | '\u{200F}'
      | '\u{061C}'
      | '\u{FEFF}'
  )
}

/// Returns true if `text` contains any C0/C1 control character or Unicode bidi control character.
#[must_use]
pub fn has_control_or_bidi(text: &str) -> bool {
  text.chars().any(is_control_or_bidi)
}

/// Removes C0/C1 control characters and bidi overrides so untrusted path text cannot spoof a terminal or UI.
#[must_use]
pub fn strip_control_and_bidi(text: &str) -> String {
  text.chars().filter(|&c| !is_control_or_bidi(c)).collect()
}

/// Strips the Windows verbatim prefix and uppercases a lowercase drive letter (`\\?\c:\x` → `C:\x`).
fn normalize_trust_path(path: &Path) -> PathBuf {
  let stripped = strip_windows_verbatim_prefix(path);
  if !cfg!(windows) { return stripped; }
  let Some(text) = stripped.to_str() else { return stripped };
  let bytes = text.as_bytes();
  if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1] == b':' {
    let mut upper = String::with_capacity(text.len());
    upper.push(char::from(bytes[0].to_ascii_uppercase()));
    upper.push_str(&text[1..]);
    return PathBuf::from(upper);
  }
  stripped
}

fn load_store_roots_fail_closed(kvor_dir: &Path) -> Vec<TrustRoot> {
  match load_store(kvor_dir) {
    Ok(entries) => {
      let protected = crate::state::protected_state_dirs(Some(kvor_dir), None);
      let canonical_home = home_dir().and_then(|h| fs::canonicalize(h).ok()).map(|h| normalize_trust_path(&h));
      entries
        .iter()
        .filter_map(|entry| stored_entry_to_root(entry, &protected, canonical_home.as_deref()))
        .collect()
    }
    Err(e) => {
      eprintln!("kvor: ignoring workspace trust store ({e}); gated language servers stay disabled");
      Vec::new()
    }
  }
}

/// A stored entry only counts when it still canonicalises to exactly itself (no symlink retargeting, no case drift).
fn stored_entry_to_root(entry: &str, protected: &[PathBuf], canonical_home: Option<&Path>) -> Option<TrustRoot> {
  let root = TrustRoot::from_dir_with_context(Path::new(entry), protected, canonical_home).ok()?;
  (root.as_path() == normalize_trust_path(Path::new(entry))).then_some(root)
}

fn parse_store(raw: &[u8]) -> Result<Vec<String>, TrustStoreError> {
  let text = std::str::from_utf8(raw).map_err(|_| TrustStoreError::Malformed)?;
  let doc = parse_json(text).map_err(|_| TrustStoreError::Malformed)?;
  if !matches!(doc, JsonValue::Object(_)) { return Err(TrustStoreError::Schema("top level must be an object")); }
  if doc.get("version").and_then(JsonValue::as_i64) != Some(TRUST_STORE_VERSION) { return Err(TrustStoreError::Schema("unsupported version")); }
  let roots = doc.get("roots").and_then(JsonValue::as_array).ok_or(TrustStoreError::Schema("roots must be an array"))?;
  if roots.len() > MAX_TRUST_ROOTS { return Err(TrustStoreError::Schema("too many roots")); }
  roots.iter().map(|value| {
    let entry = value.as_str().ok_or(TrustStoreError::Schema("root must be a string"))?;
    validate_store_entry(entry)?;
    Ok(entry.to_owned())
  }).collect()
}

fn validate_store_entry(entry: &str) -> Result<(), TrustStoreError> {
  if entry.is_empty() || entry.len() > MAX_TRUST_ROOT_BYTES { return Err(TrustStoreError::Schema("root length out of bounds")); }
  if entry.contains('\0') { return Err(TrustStoreError::Schema("root contains NUL")); }
  let path = Path::new(entry);
  if is_unc_or_leading_double_slash(path) || has_reserved_device_name(path) {
    return Err(TrustStoreError::Schema("root must not be a UNC or device path"));
  }
  if !path.is_absolute() { return Err(TrustStoreError::Schema("root must be absolute")); }
  if path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) { return Err(TrustStoreError::Schema("root must not contain `..`")); }
  Ok(())
}

fn ensure_kvor_dir(kvor_dir: &Path) -> Result<(), TrustStoreError> {
  match fs::symlink_metadata(kvor_dir) {
    Ok(m) if m.file_type().is_symlink() => Err(TrustStoreError::Symlinked),
    Ok(m) if !m.is_dir() => Err(TrustStoreError::NotADirectory),
    Ok(m) => verify_dir_ownership(kvor_dir, &m),
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      create_private_dir_all(kvor_dir)?;
      let m = fs::symlink_metadata(kvor_dir)?;
      if m.file_type().is_symlink() { return Err(TrustStoreError::Symlinked); }
      if !m.is_dir() { return Err(TrustStoreError::NotADirectory); }
      verify_dir_ownership(kvor_dir, &m)
    }
    Err(e) => Err(e.into()),
  }
}

#[cfg(unix)]
fn create_private_dir_all(dir: &Path) -> io::Result<()> {
  use std::os::unix::fs::DirBuilderExt;
  fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir_all(dir: &Path) -> io::Result<()> { fs::DirBuilder::new().recursive(true).create(dir) }

#[cfg(unix)]
fn verify_dir_ownership(kvor_dir: &Path, dir_meta: &fs::Metadata) -> Result<(), TrustStoreError> {
  use std::os::unix::fs::MetadataExt;
  if dir_meta.mode() & 0o022 != 0 { return Err(TrustStoreError::InsecurePermissions); }
  let parent = kvor_dir.parent().ok_or(TrustStoreError::HomeUnavailable)?;
  if !crate::state::verify_owner_uid(parent, dir_meta.uid())? { return Err(TrustStoreError::WrongOwner); }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_dir_ownership(_kvor_dir: &Path, _dir_meta: &fs::Metadata) -> Result<(), TrustStoreError> { Ok(()) }

#[cfg(unix)]
fn verify_store_ownership(kvor_dir: &Path, link_meta: &fs::Metadata, open_meta: &fs::Metadata) -> Result<(), TrustStoreError> {
  use std::os::unix::fs::MetadataExt;
  if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) { return Err(TrustStoreError::ChangedWhileOpening); }
  if open_meta.mode() & 0o022 != 0 { return Err(TrustStoreError::InsecurePermissions); }
  let parent = kvor_dir.parent().ok_or(TrustStoreError::HomeUnavailable)?;
  if !crate::state::verify_owner_uid(parent, open_meta.uid())? { return Err(TrustStoreError::WrongOwner); }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_store_ownership(_kvor_dir: &Path, _link_meta: &fs::Metadata, _open_meta: &fs::Metadata) -> Result<(), TrustStoreError> { Ok(()) }

#[cfg(test)]
mod tests {
  use super::*;
  use crate::path::KVOR_STATE_DIR;
  use std::sync::atomic::{AtomicUsize, Ordering};

  static SEQ: AtomicUsize = AtomicUsize::new(0);

  struct TempTree(PathBuf);
  impl TempTree {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let dir = std::env::temp_dir().join(format!("kv-trust-{tag}-{}-{nanos}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
      fs::create_dir_all(&dir)?;
      Ok(Self(dir))
    }
    fn kvor_dir(&self) -> io::Result<PathBuf> {
      let dir = self.0.join("home").join(KVOR_STATE_DIR);
      fs::create_dir_all(&dir)?;
      Ok(dir)
    }
  }
  impl Drop for TempTree { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

  fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    { std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().is_ok_and(|o| o.status.success()) }
    #[cfg(unix)]
    { std::os::unix::fs::symlink(target, link).is_ok() }
  }

  fn make_file_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    { std::os::windows::fs::symlink_file(target, link).is_ok() }
    #[cfg(unix)]
    { std::os::unix::fs::symlink(target, link).is_ok() }
  }

  #[test]
  fn component_wise_matching_rejects_sibling_prefixes() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("prefix")?;
    for rel in ["x/repo/sub", "x/repo-evil", "x/rep"] { fs::create_dir_all(tree.0.join(rel))?; }
    let repo = TrustRoot::from_dir(&tree.0.join("x/repo"))?;
    let canonical = |rel: &str| fs::canonicalize(tree.0.join(rel)).map(|p| strip_windows_verbatim_prefix(&p));
    let policy = TrustPolicy::new(vec![repo.clone()], None);
    assert!(policy.is_trusted(&canonical("x/repo")?) && policy.is_trusted(&canonical("x/repo/sub")?));
    assert!(!policy.is_trusted(&canonical("x/repo-evil")?) && !policy.is_trusted(&canonical("x/rep")?));
    assert!(policy.allows(ToolId::Ruff, &canonical("x/rep")?) && !policy.allows(ToolId::RustAnalyzer, &canonical("x/rep")?));
    assert!(!TrustPolicy::untrusted().is_trusted(&canonical("x/repo")?));

    let cli_only = TrustPolicy::for_cli_root(&tree.0.join("x/repo"))?;
    assert!(cli_only.is_trusted(&canonical("x/repo/sub")?) && !cli_only.is_trusted(&canonical("x/repo-evil")?));
    assert!(cli_only.store_roots().is_empty() && cli_only.cli_root() == Some(&repo));

    if cfg!(windows) && let Some(text) = repo.as_path().to_str() {
      let verbatim_lower = format!(r"\\?\{}{}", text[..1].to_ascii_lowercase(), &text[1..]);
      assert!(policy.is_trusted(Path::new(&verbatim_lower)), "verbatim lowercase drive must match stored drive form");
    }
    Ok(())
  }

  #[test]
  fn trust_root_rejects_roots_files_and_secret_dirs() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("root")?;
    fs::create_dir_all(tree.0.join(".git"))?;
    fs::write(tree.0.join("file.txt"), b"x")?;
    assert!(matches!(TrustRoot::from_dir(&tree.0.join(".git")), Err(TrustRootError::SecretOrVcsPath)));
    assert!(matches!(TrustRoot::from_dir(&tree.0.join("file.txt")), Err(TrustRootError::NotADirectory)));
    assert!(matches!(TrustRoot::from_dir(&tree.0.join("missing")), Err(TrustRootError::Io(_))));
    let fs_root: PathBuf = tree.0.ancestors().last().map(Path::to_path_buf).ok_or("no root")?;
    assert!(matches!(TrustRoot::from_dir(&fs_root), Err(TrustRootError::FilesystemRoot)));
    Ok(())
  }

  #[test]
  fn store_roundtrip_dedupes_sorts_and_removes() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("rw")?;
    let kvor_dir = tree.0.join("home").join(KVOR_STATE_DIR);
    fs::create_dir_all(tree.0.join("home"))?;
    fs::create_dir_all(tree.0.join("b"))?; fs::create_dir_all(tree.0.join("a"))?;
    assert!(load_store(&kvor_dir)?.is_empty(), "missing ~/.kvor is an empty store");
    let (root_a, root_b) = (TrustRoot::from_dir(&tree.0.join("a"))?, TrustRoot::from_dir(&tree.0.join("b"))?);
    assert!(add_trusted_root(&kvor_dir, &root_b)? && add_trusted_root(&kvor_dir, &root_a)? && !add_trusted_root(&kvor_dir, &root_a)?);
    let entries = load_store(&kvor_dir)?;
    assert_eq!(entries.len(), 2);
    assert!(entries[0] < entries[1]);
    let leftovers = fs::read_dir(&kvor_dir)?.filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).count();
    assert_eq!(leftovers, 0);

    let policy = TrustPolicy::load(Some(&kvor_dir), None);
    assert_eq!(policy.store_roots().len(), 2);
    assert!(policy.is_trusted(root_a.as_path()) && policy.is_trusted(root_b.as_path()));

    assert!(remove_trusted_root(&kvor_dir, &tree.0.join("a"))?.is_some());
    fs::remove_dir_all(tree.0.join("b"))?;
    let stored_b = root_b.as_path().to_str().ok_or("utf8")?.to_owned();
    assert_eq!(remove_trusted_root(&kvor_dir, Path::new(&stored_b))?, Some(stored_b.clone()), "gone dir matches exact stored string");
    assert_eq!(load_store(&kvor_dir)?, Vec::<String>::new());

    write_store(&kvor_dir, &[stored_b])?;
    assert!(TrustPolicy::load(Some(&kvor_dir), None).store_roots().is_empty(), "entries that no longer resolve stay untrusted");
    Ok(())
  }

  #[test]
  fn malformed_oversized_and_symlinked_stores_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("bad")?;
    let kvor_dir = tree.kvor_dir()?;
    let store = kvor_dir.join(TRUST_STORE_FILE_NAME);
    fs::create_dir_all(tree.0.join("repo"))?;
    let repo = TrustRoot::from_dir(&tree.0.join("repo"))?;
    let repo_json = to_json_string(&JsonValue::from(repo.as_path().to_str().ok_or("utf8")?));

    let valid = format!("{{\"version\":1,\"roots\":[{repo_json}]}}");
    fs::write(&store, &valid)?;
    assert!(TrustPolicy::load(Some(&kvor_dir), None).is_trusted(repo.as_path()));

    let mut oversized = valid.clone().into_bytes();
    oversized.resize(usize::try_from(MAX_TRUST_STORE_BYTES)? + 1, b' ');
    let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let too_many = format!("{{\"version\":1,\"roots\":[{}]}}", vec![repo_json.as_str(); MAX_TRUST_ROOTS + 1].join(","));
    let cases: [(&str, Vec<u8>); 7] = [
      ("oversized", oversized),
      ("depth-65", deep.into_bytes()),
      ("version-2", format!("{{\"version\":2,\"roots\":[{repo_json}]}}").into_bytes()),
      ("257 roots", too_many.into_bytes()),
      ("relative", br#"{"version":1,"roots":["relative/dir"]}"#.to_vec()),
      ("parent", format!("{{\"version\":1,\"roots\":[{}]}}", to_json_string(&JsonValue::from(format!("{}/../repo", repo.as_path().display()).as_str()))).into_bytes()),
      ("garbage", b"not json".to_vec()),
    ];
    for (label, bytes) in cases {
      fs::write(&store, &bytes)?;
      assert!(load_store(&kvor_dir).is_err(), "{label} must be rejected");
      assert!(!TrustPolicy::load(Some(&kvor_dir), None).is_trusted(repo.as_path()), "{label} must fail closed");
      assert!(add_trusted_root(&kvor_dir, &repo).is_err(), "{label}: writes must refuse a corrupt store");
    }
    let mut oversized_exact = valid.clone().into_bytes();
    oversized_exact.resize(usize::try_from(MAX_TRUST_STORE_BYTES)? + 1, b' ');
    fs::write(&store, &oversized_exact)?;
    assert!(matches!(load_store(&kvor_dir), Err(TrustStoreError::TooLarge)));

    fs::remove_file(&store)?;
    let outside = tree.0.join("outside.json");
    fs::write(&outside, &valid)?;
    if make_file_link(&outside, &store) {
      assert!(matches!(load_store(&kvor_dir), Err(TrustStoreError::Symlinked)));
      assert!(!TrustPolicy::load(Some(&kvor_dir), None).is_trusted(repo.as_path()));
      fs::remove_file(&store)?;
    }

    let real_state = tree.0.join("real_state");
    fs::create_dir_all(&real_state)?;
    fs::write(real_state.join(TRUST_STORE_FILE_NAME), &valid)?;
    let linked_home = tree.0.join("linked_home");
    fs::create_dir_all(&linked_home)?;
    let linked_kvor = linked_home.join(KVOR_STATE_DIR);
    if make_dir_link(&real_state, &linked_kvor) {
      assert!(matches!(load_store(&linked_kvor), Err(TrustStoreError::Symlinked)));
      assert!(!TrustPolicy::load(Some(&linked_kvor), None).is_trusted(repo.as_path()));
      assert!(matches!(write_store(&linked_kvor, &[]), Err(TrustStoreError::Symlinked)));
    }

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      fs::write(&store, &valid)?;
      fs::set_permissions(&store, fs::Permissions::from_mode(0o666))?;
      assert!(matches!(load_store(&kvor_dir), Err(TrustStoreError::InsecurePermissions)));
      assert!(!TrustPolicy::load(Some(&kvor_dir), None).is_trusted(repo.as_path()));
    }
    Ok(())
  }

  #[test]
  fn hint_is_bounded_and_strips_controls() {
    assert!(untrusted_hint(&[], Path::new("/w")).is_none());
    let hint = untrusted_hint(&["rust-analyzer"], Path::new("/w/re\u{202E}po\x1b[31m")).unwrap_or_default();
    assert_eq!(hint, "rust-analyzer skipped: untrusted workspace. Ask the user to run: kvor trust \"/w/repo[31m\"");
    let long = format!("/{}", "deep/".repeat(80));
    let bounded = untrusted_hint(&["rust-analyzer"], Path::new(&long)).unwrap_or_default();
    assert!(bounded.len() <= MAX_TRUST_HINT_BYTES && bounded.contains("kvor trust"));
    assert!(has_control_or_bidi("a\u{200B}b"));
    assert!(has_control_or_bidi("a\u{200C}b"));
    assert!(has_control_or_bidi("a\u{200D}b"));
    assert!(has_control_or_bidi("\u{FEFF}abc"));
    assert_eq!(strip_control_and_bidi("\u{FEFF}a\u{200B}b\u{200C}c\u{200D}d"), "abcd");
  }

  #[test]
  fn cli_trust_roots_deduplicate_cap_and_survive_reload() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("multi-cli")?;
    let kvor_dir = tree.kvor_dir()?;
    write_store(&kvor_dir, &[])?;
    let mut roots = Vec::with_capacity(MAX_CLI_TRUST_ROOTS + 2);
    for idx in 0..(MAX_CLI_TRUST_ROOTS + 2) {
      let dir = tree.0.join(format!("r{idx}"));
      fs::create_dir_all(&dir)?;
      roots.push(TrustRoot::from_dir(&dir)?);
    }
    let dup = roots[0].clone();
    let policy = TrustPolicy::untrusted().with_cli_trust_roots(std::iter::once(dup).chain(roots.iter().cloned()));
    assert_eq!(policy.cli_roots().len(), MAX_CLI_TRUST_ROOTS);
    assert!(policy.is_trusted(roots[0].as_path()));
    assert!(policy.is_trusted(roots[MAX_CLI_TRUST_ROOTS - 1].as_path()));
    assert!(!policy.is_trusted(roots[MAX_CLI_TRUST_ROOTS].as_path()));
    let reloaded = policy.reloaded(&kvor_dir);
    assert_eq!(reloaded.cli_roots().len(), MAX_CLI_TRUST_ROOTS);
    assert_eq!(reloaded.cli_root(), Some(&roots[0]));
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_group_writable_kvor_dir_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let tree = TempTree::new("dir-perms")?;
    let kvor_dir = tree.kvor_dir()?;
    write_store(&kvor_dir, &[])?;
    fs::set_permissions(&kvor_dir, fs::Permissions::from_mode(0o775))?;
    assert!(matches!(load_store(&kvor_dir), Err(TrustStoreError::InsecurePermissions)));
    assert!(matches!(write_store(&kvor_dir, &[]), Err(TrustStoreError::InsecurePermissions)));
    fs::set_permissions(&kvor_dir, fs::Permissions::from_mode(0o700))?;
    assert_eq!(load_store(&kvor_dir)?, Vec::<String>::new());
    Ok(())
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn linux_trust_store_accepts_parent_with_different_uid_when_euid_matches() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("kv-trust-euid-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    write_store(&dir, &[])?;
    assert_eq!(load_store(&dir)?, Vec::<String>::new());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
  }

  #[test]
  fn trust_root_and_store_reject_unc_and_device_paths() {
    let ctx = TrustRootContext::current();
    for bad in [
      r"\\192.0.2.9\share\repo",
      r"//192.0.2.9/share/repo",
      r"/\192.0.2.9\share\repo",
      r"\/192.0.2.9\share\repo",
      r"\\?\UNC\192.0.2.9\share\repo",
      r"C:\CON",
      r"\??\C:\repo",
    ] {
      assert!(matches!(ctx.resolve(Path::new(bad)), Err(TrustRootError::SecretOrVcsPath)), "must reject {bad}");
      assert!(matches!(validate_store_entry(bad), Err(TrustStoreError::Schema(_))), "store must reject {bad}");
    }
  }

  #[test]
  fn trust_root_context_matches_from_dir_for_batch_resolution() -> Result<(), Box<dyn std::error::Error>> {
    let tree = TempTree::new("ctx-batch")?;
    let a = tree.0.join("a");
    let b = tree.0.join("b");
    fs::create_dir_all(&a)?;
    fs::create_dir_all(&b)?;
    let ctx = TrustRootContext::current();
    assert_eq!(ctx.resolve(&a)?, TrustRoot::from_dir(&a)?);
    assert_eq!(ctx.resolve(&b)?, TrustRoot::from_dir(&b)?);
    assert!(matches!(ctx.resolve(Path::new(r"\\192.0.2.9\share\repo")), Err(TrustRootError::SecretOrVcsPath)));
    Ok(())
  }
}
