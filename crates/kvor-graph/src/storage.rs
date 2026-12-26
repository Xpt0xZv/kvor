//! `KVGR` v1 binary snapshot persistence with SHA-256 integrity, strict bounds, and atomic writes.

use crate::model::{
  CodeGraph, Edge, EdgeKind, FileMeta, GraphError, MAX_EDGES, MAX_FILES, MAX_NODES, MAX_STRINGS,
  MAX_STRING_BYTES, Node, NodeId, NodeKind, StrId,
};
use kvor_core::WorkspaceId;
use kvor_hash::Sha256;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_MAGIC: &[u8; 4] = b"KVGR";
pub const SNAPSHOT_VERSION: u16 = 1;
pub const SNAPSHOT_FLAGS: u16 = 0;
pub const HEADER_BYTES: usize = 64;
pub const FILE_RECORD_BYTES: usize = 41;
pub const NODE_RECORD_BYTES: usize = 33;
pub const EDGE_RECORD_BYTES: usize = 17;
pub const TRAILER_BYTES: usize = 32;
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
pub const GRAPHS_DIR_NAME: &str = "graphs";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub enum SnapshotError {
  NotFound,
  Symlinked,
  NotARegularFile,
  NotADirectory,
  ChangedWhileOpening,
  InsecurePermissions,
  WrongOwner,
  TooLarge,
  Truncated,
  BadMagic,
  UnsupportedVersion(u16),
  NonZeroFlags(u16),
  NonZeroReserved,
  InvalidWorkspaceHash,
  WorkspaceMismatch,
  ChecksumMismatch,
  LimitExceeded(&'static str),
  Malformed(&'static str),
  TrailingBytes,
  Graph(GraphError),
  Io(io::ErrorKind),
}

impl fmt::Display for SnapshotError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotFound => f.write_str("graph snapshot not found"),
      Self::Symlinked => f.write_str("graph snapshot or directory is a symlink"),
      Self::NotARegularFile => f.write_str("graph snapshot is not a regular file"),
      Self::NotADirectory => f.write_str("graph directory is not a directory"),
      Self::ChangedWhileOpening => f.write_str("graph snapshot changed while opening"),
      Self::InsecurePermissions => f.write_str("graph snapshot or directory has group/world-writable permissions"),
      Self::WrongOwner => f.write_str("graph snapshot or directory owner mismatch"),
      Self::TooLarge => write!(f, "graph snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes"),
      Self::Truncated => f.write_str("graph snapshot is truncated"),
      Self::BadMagic => f.write_str("invalid graph snapshot magic"),
      Self::UnsupportedVersion(v) => write!(f, "unsupported graph snapshot version: {v}"),
      Self::NonZeroFlags(fl) => write!(f, "unsupported graph snapshot flags: {fl}"),
      Self::NonZeroReserved => f.write_str("graph snapshot reserved header bytes must be zero"),
      Self::InvalidWorkspaceHash => f.write_str("invalid workspace hash in graph snapshot header"),
      Self::WorkspaceMismatch => f.write_str("graph snapshot workspace hash does not match workspace"),
      Self::ChecksumMismatch => f.write_str("graph snapshot SHA-256 checksum mismatch"),
      Self::LimitExceeded(lim) => write!(f, "graph snapshot limit exceeded: {lim}"),
      Self::Malformed(msg) => write!(f, "malformed graph snapshot: {msg}"),
      Self::TrailingBytes => f.write_str("graph snapshot contains unexpected trailing bytes"),
      Self::Graph(e) => write!(f, "{e}"),
      Self::Io(kind) => write!(f, "graph snapshot I/O error: {kind}"),
    }
  }
}

impl std::error::Error for SnapshotError {}

impl From<GraphError> for SnapshotError {
  fn from(e: GraphError) -> Self {
    Self::Graph(e)
  }
}

impl From<io::Error> for SnapshotError {
  fn from(e: io::Error) -> Self {
    if e.kind() == io::ErrorKind::NotFound {
      Self::NotFound
    } else {
      Self::Io(e.kind())
    }
  }
}

#[derive(Clone, Debug)]
pub struct LoadedSnapshot {
  pub built_at_unix_secs: u64,
  pub workspace_hash: [u8; 16],
  pub graph: CodeGraph,
}

#[must_use]
pub fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| d.as_secs())
}

/// Computes `<kvor_dir>/graphs/<workspace_id.leaf>-<workspace_id.hash>.kgraph`.
#[must_use]
pub fn snapshot_path(kvor_dir: &Path, ws_id: &WorkspaceId) -> PathBuf {
  let safe_leaf: String = ws_id
    .leaf
    .bytes()
    .take(32)
    .map(|b| if b.is_ascii_alphanumeric() || b"._-".contains(&b) { char::from(b) } else { '_' })
    .collect();
  let leaf = if safe_leaf.is_empty() { "root" } else { safe_leaf.as_str() };
  kvor_dir
    .join(GRAPHS_DIR_NAME)
    .join(format!("{leaf}-{}.kgraph", ws_id.hash))
}

fn ws_hash_bytes(ws_id: &WorkspaceId) -> Result<[u8; 16], SnapshotError> {
  let bytes = ws_id.hash.as_bytes();
  let arr: [u8; 16] = bytes.try_into().map_err(|_| SnapshotError::InvalidWorkspaceHash)?;
  if !is_lower_hex16(&arr) {
    return Err(SnapshotError::InvalidWorkspaceHash);
  }
  Ok(arr)
}

fn is_lower_hex16(bytes: &[u8; 16]) -> bool {
  bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
  let mut diff = 0u8;
  for (&x, &y) in a.iter().zip(b.iter()) {
    diff |= std::hint::black_box(x ^ y);
  }
  std::hint::black_box(diff) == 0
}

struct TempFileGuard {
  path: Option<PathBuf>,
}

impl TempFileGuard {
  fn new(path: PathBuf) -> Self {
    Self { path: Some(path) }
  }

  fn disarm(&mut self) {
    self.path = None;
  }
}

impl Drop for TempFileGuard {
  fn drop(&mut self) {
    if let Some(p) = self.path.take() {
      let _ = fs::remove_file(p);
    }
  }
}

struct HashingWriter<W> {
  inner: W,
  hasher: Sha256,
  written: usize,
}

impl<W: Write> HashingWriter<W> {
  fn new(inner: W) -> Self {
    Self { inner, hasher: Sha256::new(), written: 0 }
  }

  fn write_checked(&mut self, bytes: &[u8]) -> Result<(), SnapshotError> {
    let next = self
      .written
      .checked_add(bytes.len())
      .and_then(|n| n.checked_add(TRAILER_BYTES))
      .ok_or(SnapshotError::TooLarge)?;
    if next > MAX_SNAPSHOT_BYTES {
      return Err(SnapshotError::TooLarge);
    }
    self.inner.write_all(bytes).map_err(|e| SnapshotError::Io(e.kind()))?;
    self.hasher.update(bytes);
    self.written += bytes.len();
    Ok(())
  }

  fn finish(mut self) -> Result<W, SnapshotError> {
    let digest = self.hasher.finalize();
    self.inner.write_all(&digest).map_err(|e| SnapshotError::Io(e.kind()))?;
    Ok(self.inner)
  }
}

#[cfg(unix)]
fn create_private_dir_all(dir: &Path) -> io::Result<()> {
  use std::os::unix::fs::DirBuilderExt;
  fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir_all(dir: &Path) -> io::Result<()> {
  fs::DirBuilder::new().recursive(true).create(dir)
}

#[cfg(unix)]
fn warn_if_file_readable(mode: u32) {
  use std::sync::atomic::AtomicBool;
  static WARNED_FILE_READABLE: AtomicBool = AtomicBool::new(false);
  if mode & 0o044 != 0 && !WARNED_FILE_READABLE.swap(true, Ordering::Relaxed) {
    eprintln!(
      "kvor: warning: graph snapshot file is group/world-readable (mode {:04o}); consider chmod 600",
      mode & 0o777
    );
  }
}

#[cfg(unix)]
fn verify_dir_security(dir: &Path, meta: &fs::Metadata) -> Result<(), SnapshotError> {
  use std::os::unix::fs::MetadataExt;
  use std::sync::atomic::AtomicBool;
  static WARNED_DIR_READABLE: AtomicBool = AtomicBool::new(false);
  let mode = meta.mode();
  if mode & 0o022 != 0 {
    return Err(SnapshotError::InsecurePermissions);
  }
  let parent = dir.parent().ok_or(SnapshotError::Io(io::ErrorKind::InvalidInput))?;
  if !kvor_core::state::verify_owner_uid(parent, meta.uid())? {
    return Err(SnapshotError::WrongOwner);
  }
  if mode & 0o044 != 0 && !WARNED_DIR_READABLE.swap(true, Ordering::Relaxed) {
    eprintln!(
      "kvor: warning: graph cache directory is group/world-readable (mode {:04o}); consider chmod 700",
      mode & 0o777
    );
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_dir_security(_dir: &Path, _meta: &fs::Metadata) -> Result<(), SnapshotError> {
  Ok(())
}

#[cfg(unix)]
fn verify_file_security(dir: &Path, link_meta: &fs::Metadata, open_meta: &fs::Metadata) -> Result<(), SnapshotError> {
  use std::os::unix::fs::MetadataExt;
  if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
    return Err(SnapshotError::ChangedWhileOpening);
  }
  if open_meta.mode() & 0o022 != 0 {
    return Err(SnapshotError::InsecurePermissions);
  }
  let parent = dir.parent().ok_or(SnapshotError::Io(io::ErrorKind::InvalidInput))?;
  if !kvor_core::state::verify_owner_uid(parent, open_meta.uid())? {
    return Err(SnapshotError::WrongOwner);
  }
  warn_if_file_readable(open_meta.mode());
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_file_security(_dir: &Path, _link_meta: &fs::Metadata, _open_meta: &fs::Metadata) -> Result<(), SnapshotError> {
  Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), SnapshotError> {
  match fs::symlink_metadata(dir) {
    Ok(m) if m.file_type().is_symlink() => Err(SnapshotError::Symlinked),
    Ok(m) if !m.is_dir() => Err(SnapshotError::NotADirectory),
    Ok(m) => verify_dir_security(dir, &m),
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      create_private_dir_all(dir).map_err(|ioe| SnapshotError::Io(ioe.kind()))?;
      let m = fs::symlink_metadata(dir).map_err(|ioe| SnapshotError::Io(ioe.kind()))?;
      if m.file_type().is_symlink() {
        return Err(SnapshotError::Symlinked);
      }
      if !m.is_dir() {
        return Err(SnapshotError::NotADirectory);
      }
      verify_dir_security(dir, &m)
    }
    Err(e) => Err(SnapshotError::Io(e.kind())),
  }
}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
  for attempt in 0..=5u8 {
    match fs::rename(src, dst) {
      Ok(()) => return Ok(()),
      Err(e) if cfg!(windows) && attempt < 5 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
        thread::sleep(Duration::from_millis(15));
      }
      Err(e) => return Err(e),
    }
  }
  Err(io::Error::other("rename failed"))
}

fn write_snapshot_tables<W: Write>(
  writer: &mut HashingWriter<W>,
  graph: &CodeGraph,
  ws_hash: &[u8; 16],
  built_at_unix_secs: u64,
) -> Result<(), SnapshotError> {
  let str_count = u32::try_from(graph.strings.len()).map_err(|_| SnapshotError::LimitExceeded("MAX_STRINGS"))?;
  let file_count = u32::try_from(graph.files.len()).map_err(|_| SnapshotError::LimitExceeded("MAX_FILES"))?;
  let node_count = u32::try_from(graph.nodes.len()).map_err(|_| SnapshotError::LimitExceeded("MAX_NODES"))?;
  let edge_count = u32::try_from(graph.edges.len()).map_err(|_| SnapshotError::LimitExceeded("MAX_EDGES"))?;

  if graph.strings.len() > MAX_STRINGS {
    return Err(SnapshotError::LimitExceeded("MAX_STRINGS"));
  }
  if graph.files.len() > MAX_FILES {
    return Err(SnapshotError::LimitExceeded("MAX_FILES"));
  }
  if graph.nodes.len() > MAX_NODES {
    return Err(SnapshotError::LimitExceeded("MAX_NODES"));
  }
  if graph.edges.len() > MAX_EDGES {
    return Err(SnapshotError::LimitExceeded("MAX_EDGES"));
  }

  let mut header = [0u8; HEADER_BYTES];
  header[0..4].copy_from_slice(SNAPSHOT_MAGIC);
  header[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
  header[6..8].copy_from_slice(&SNAPSHOT_FLAGS.to_le_bytes());
  header[8..16].copy_from_slice(&built_at_unix_secs.to_le_bytes());
  header[16..20].copy_from_slice(&str_count.to_le_bytes());
  header[20..24].copy_from_slice(&file_count.to_le_bytes());
  header[24..28].copy_from_slice(&node_count.to_le_bytes());
  header[28..32].copy_from_slice(&edge_count.to_le_bytes());
  header[32..48].copy_from_slice(ws_hash);
  writer.write_checked(&header)?;

  for s in &graph.strings {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_STRING_BYTES {
      return Err(SnapshotError::LimitExceeded("MAX_STRING_BYTES"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| SnapshotError::LimitExceeded("MAX_STRING_BYTES"))?;
    writer.write_checked(&len.to_le_bytes())?;
    writer.write_checked(bytes)?;
  }

  let mut fbuf = [0u8; FILE_RECORD_BYTES];
  for meta in graph.files.values() {
    fbuf[0..4].copy_from_slice(&meta.node_id.0.to_le_bytes());
    fbuf[4..8].copy_from_slice(&meta.rel_path.0.to_le_bytes());
    fbuf[8..40].copy_from_slice(&meta.content_sha256);
    fbuf[40] = u8::from(meta.edges_hydrated);
    writer.write_checked(&fbuf)?;
  }

  let mut nbuf = [0u8; NODE_RECORD_BYTES];
  for node in &graph.nodes {
    nbuf[0] = node.kind as u8;
    nbuf[1..5].copy_from_slice(&node.name.0.to_le_bytes());
    nbuf[5..9].copy_from_slice(&node.file.0.to_le_bytes());
    let container_raw = node.container.map_or(u32::MAX, |c| c.0);
    nbuf[9..13].copy_from_slice(&container_raw.to_le_bytes());
    nbuf[13..17].copy_from_slice(&node.start_line.to_le_bytes());
    nbuf[17..21].copy_from_slice(&node.start_col.to_le_bytes());
    nbuf[21..25].copy_from_slice(&node.end_line.to_le_bytes());
    nbuf[25..29].copy_from_slice(&node.end_col.to_le_bytes());
    nbuf[29..33].copy_from_slice(&node.lang.0.to_le_bytes());
    writer.write_checked(&nbuf)?;
  }

  let mut ebuf = [0u8; EDGE_RECORD_BYTES];
  for edge in &graph.edges {
    ebuf[0..4].copy_from_slice(&edge.from.0.to_le_bytes());
    ebuf[4..8].copy_from_slice(&edge.to.0.to_le_bytes());
    ebuf[8..12].copy_from_slice(&edge.site_file.0.to_le_bytes());
    ebuf[12] = edge.kind.discriminant();
    ebuf[13..17].copy_from_slice(&edge.kind.site_count().to_le_bytes());
    writer.write_checked(&ebuf)?;
  }
  Ok(())
}

/// Compacts `graph` when tombstones exist and atomically writes a `KVGR` v1 snapshot to `path`.
///
/// # Errors
/// Returns [`SnapshotError`] on permission/symlink checks, cap overflow, or I/O failure.
pub fn save_snapshot(
  path: &Path,
  ws_id: &WorkspaceId,
  graph: &mut CodeGraph,
  built_at_unix_secs: u64,
) -> Result<(), SnapshotError> {
  let _compacted = save_snapshot_reporting_compaction(path, ws_id, graph, built_at_unix_secs)?;
  Ok(())
}

/// Same as [`save_snapshot`], returning `true` iff `graph` was compacted (remapping `NodeId`s).
///
/// # Errors
/// Returns [`SnapshotError`] on permission/symlink checks, cap overflow, or I/O failure.
pub(crate) fn save_snapshot_reporting_compaction(
  path: &Path,
  ws_id: &WorkspaceId,
  graph: &mut CodeGraph,
  built_at_unix_secs: u64,
) -> Result<bool, SnapshotError> {
  let ws_hash = ws_hash_bytes(ws_id)?;
  let graphs_dir = path.parent().ok_or(SnapshotError::Io(io::ErrorKind::InvalidInput))?;
  if let Some(kvor_dir) = graphs_dir.parent() {
    ensure_private_dir(kvor_dir)?;
  }
  ensure_private_dir(graphs_dir)?;

  match fs::symlink_metadata(path) {
    Ok(m) if m.file_type().is_symlink() => return Err(SnapshotError::Symlinked),
    Ok(m) if !m.is_file() => return Err(SnapshotError::NotARegularFile),
    Ok(_) => {}
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => return Err(SnapshotError::Io(e.kind())),
  }

  let compacted = if graph.has_tombstones() {
    graph.compact();
    true
  } else {
    false
  };

  let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp_path = graphs_dir.join(format!(".tmp-{}-{seq}.kgraph", std::process::id()));
  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let file = opts.open(&tmp_path).map_err(|e| SnapshotError::Io(e.kind()))?;
  let mut guard = TempFileGuard::new(tmp_path.clone());
  let mut writer = HashingWriter::new(BufWriter::with_capacity(64 * 1024, file));

  write_snapshot_tables(&mut writer, graph, &ws_hash, built_at_unix_secs)?;

  let mut buf_writer = writer.finish()?;
  buf_writer.flush().map_err(|e| SnapshotError::Io(e.kind()))?;
  let raw_file = buf_writer.into_inner().map_err(|_| SnapshotError::Io(io::ErrorKind::Other))?;
  raw_file.sync_all().map_err(|e| SnapshotError::Io(e.kind()))?;
  drop(raw_file);

  // Re-verify parent and target before atomic rename.
  let dir_meta = fs::symlink_metadata(graphs_dir).map_err(|e| SnapshotError::Io(e.kind()))?;
  if dir_meta.file_type().is_symlink() {
    return Err(SnapshotError::Symlinked);
  }
  if !dir_meta.is_dir() {
    return Err(SnapshotError::NotADirectory);
  }
  match fs::symlink_metadata(path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
    Ok(m) if m.file_type().is_symlink() => return Err(SnapshotError::Symlinked),
    Ok(_) => return Err(SnapshotError::NotARegularFile),
    Err(e) => return Err(SnapshotError::Io(e.kind())),
  }

  rename_with_retry(&tmp_path, path).map_err(|e| SnapshotError::Io(e.kind()))?;
  guard.disarm();
  Ok(compacted)
}

fn validate_snapshot_dirs(path: &Path) -> Result<&Path, SnapshotError> {
  let graphs_dir = path.parent().ok_or(SnapshotError::Io(io::ErrorKind::InvalidInput))?;
  if let Some(kvor_dir) = graphs_dir.parent()
    && !kvor_dir.as_os_str().is_empty()
  {
    let kvor_meta = fs::symlink_metadata(kvor_dir)?;
    if kvor_meta.file_type().is_symlink() {
      return Err(SnapshotError::Symlinked);
    }
    if !kvor_meta.is_dir() {
      return Err(SnapshotError::NotADirectory);
    }
    verify_dir_security(kvor_dir, &kvor_meta)?;
  }
  let dir_meta = fs::symlink_metadata(graphs_dir)?;
  if dir_meta.file_type().is_symlink() {
    return Err(SnapshotError::Symlinked);
  }
  if !dir_meta.is_dir() {
    return Err(SnapshotError::NotADirectory);
  }
  verify_dir_security(graphs_dir, &dir_meta)?;
  Ok(graphs_dir)
}

#[cfg(unix)]
fn verify_link_meta_security(dir: &Path, link_meta: &fs::Metadata) -> Result<(), SnapshotError> {
  use std::os::unix::fs::MetadataExt;
  if link_meta.mode() & 0o022 != 0 {
    return Err(SnapshotError::InsecurePermissions);
  }
  let parent = dir.parent().ok_or(SnapshotError::Io(io::ErrorKind::InvalidInput))?;
  if !kvor_core::state::verify_owner_uid(parent, link_meta.uid())? {
    return Err(SnapshotError::WrongOwner);
  }
  warn_if_file_readable(link_meta.mode());
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_link_meta_security(_dir: &Path, _link_meta: &fs::Metadata) -> Result<(), SnapshotError> {
  Ok(())
}

/// Validates `kvor_dir`, `graphs_dir`, and `path` (non-symlink, regular file, size, permissions)
/// and returns the snapshot's `(mtime, len)` stamp without reading the snapshot bytes.
///
/// # Errors
/// Returns [`SnapshotError`] if missing, symlinked, insecure, non-regular, or oversized.
pub fn snapshot_file_stamp(path: &Path) -> Result<crate::query::FileStatStamp, SnapshotError> {
  let graphs_dir = validate_snapshot_dirs(path)?;
  let link_meta = fs::symlink_metadata(path)?;
  if link_meta.file_type().is_symlink() {
    return Err(SnapshotError::Symlinked);
  }
  if !link_meta.is_file() {
    return Err(SnapshotError::NotARegularFile);
  }
  verify_link_meta_security(graphs_dir, &link_meta)?;
  if link_meta.len() > MAX_SNAPSHOT_BYTES as u64 {
    return Err(SnapshotError::TooLarge);
  }
  Ok(crate::query::FileStatStamp {
    mtime: link_meta.modified().ok(),
    len: link_meta.len(),
  })
}

/// Loads, verifies, and parses a `KVGR` v1 snapshot from disk with fail-closed security and bounds checks.
///
/// # Errors
/// Returns [`SnapshotError`] if missing, symlinked, insecure, oversized, checksum-invalid, or malformed.
pub fn load_snapshot(
  path: &Path,
  expected_ws_id: Option<&WorkspaceId>,
) -> Result<LoadedSnapshot, SnapshotError> {
  let graphs_dir = validate_snapshot_dirs(path)?;

  let link_meta = fs::symlink_metadata(path)?;
  if link_meta.file_type().is_symlink() {
    return Err(SnapshotError::Symlinked);
  }
  if !link_meta.is_file() {
    return Err(SnapshotError::NotARegularFile);
  }
  if link_meta.len() > MAX_SNAPSHOT_BYTES as u64 {
    return Err(SnapshotError::TooLarge);
  }

  let file = File::open(path)?;
  let open_meta = file.metadata()?;
  if !open_meta.is_file() {
    return Err(SnapshotError::NotARegularFile);
  }
  verify_file_security(graphs_dir, &link_meta, &open_meta)?;
  if open_meta.len() > MAX_SNAPSHOT_BYTES as u64 {
    return Err(SnapshotError::TooLarge);
  }

  let mut raw = Vec::with_capacity(usize::try_from(open_meta.len()).unwrap_or(0).min(MAX_SNAPSHOT_BYTES));
  file
    .take(MAX_SNAPSHOT_BYTES as u64 + 1)
    .read_to_end(&mut raw)
    .map_err(|e| SnapshotError::Io(e.kind()))?;
  if raw.len() > MAX_SNAPSHOT_BYTES {
    return Err(SnapshotError::TooLarge);
  }

  let tables = decode_snapshot_tables(&raw, expected_ws_id)?;
  // Release raw snapshot bytes (up to 64 MiB) before allocating graph index tables.
  drop(raw);
  let graph = CodeGraph::from_dense_tables(
    tables.strings,
    tables.file_entries,
    tables.nodes,
    tables.edges,
  )?;
  Ok(LoadedSnapshot {
    built_at_unix_secs: tables.built_at_unix_secs,
    workspace_hash: tables.workspace_hash,
    graph,
  })
}

struct DecodedSnapshotTables {
  built_at_unix_secs: u64,
  workspace_hash: [u8; 16],
  strings: Vec<String>,
  file_entries: Vec<FileMeta>,
  nodes: Vec<Node>,
  edges: Vec<Edge>,
}

/// Decodes and strictly validates an in-memory `KVGR` v1 snapshot buffer.
///
/// # Errors
/// Returns [`SnapshotError`] on checksum mismatch, cap violations, malformed records, or trailing bytes.
pub fn decode_snapshot(
  raw: &[u8],
  expected_ws_id: Option<&WorkspaceId>,
) -> Result<LoadedSnapshot, SnapshotError> {
  let tables = decode_snapshot_tables(raw, expected_ws_id)?;
  let graph = CodeGraph::from_dense_tables(
    tables.strings,
    tables.file_entries,
    tables.nodes,
    tables.edges,
  )?;
  Ok(LoadedSnapshot {
    built_at_unix_secs: tables.built_at_unix_secs,
    workspace_hash: tables.workspace_hash,
    graph,
  })
}

#[allow(clippy::too_many_lines)]
fn decode_snapshot_tables(
  raw: &[u8],
  expected_ws_id: Option<&WorkspaceId>,
) -> Result<DecodedSnapshotTables, SnapshotError> {
  if raw.len() > MAX_SNAPSHOT_BYTES {
    return Err(SnapshotError::TooLarge);
  }
  if raw.len() < HEADER_BYTES + TRAILER_BYTES {
    return Err(SnapshotError::Truncated);
  }
  let payload_len = raw.len() - TRAILER_BYTES;
  let (payload, trailer) = raw.split_at(payload_len);
  let expected_digest: [u8; 32] = trailer.try_into().map_err(|_| SnapshotError::Truncated)?;
  let mut hasher = Sha256::new();
  hasher.update(payload);
  let actual_digest = hasher.finalize();
  if !ct_eq_32(&actual_digest, &expected_digest) {
    return Err(SnapshotError::ChecksumMismatch);
  }

  let mut cur = Cursor::new(payload);
  let magic = cur.read_bytes::<4>()?;
  if &magic != SNAPSHOT_MAGIC {
    return Err(SnapshotError::BadMagic);
  }
  let version = cur.read_u16()?;
  if version != SNAPSHOT_VERSION {
    return Err(SnapshotError::UnsupportedVersion(version));
  }
  let flags = cur.read_u16()?;
  if flags != SNAPSHOT_FLAGS {
    return Err(SnapshotError::NonZeroFlags(flags));
  }
  let built_at_unix_secs = cur.read_u64()?;
  let str_count = cur.read_u32()? as usize;
  let file_count = cur.read_u32()? as usize;
  let node_count = cur.read_u32()? as usize;
  let edge_count = cur.read_u32()? as usize;
  let workspace_hash = cur.read_bytes::<16>()?;
  let reserved = cur.read_bytes::<16>()?;
  if reserved != [0u8; 16] {
    return Err(SnapshotError::NonZeroReserved);
  }
  if !is_lower_hex16(&workspace_hash) {
    return Err(SnapshotError::InvalidWorkspaceHash);
  }
  if let Some(ws_id) = expected_ws_id
    && workspace_hash != ws_hash_bytes(ws_id)?
  {
    return Err(SnapshotError::WorkspaceMismatch);
  }

  if str_count > MAX_STRINGS {
    return Err(SnapshotError::LimitExceeded("MAX_STRINGS"));
  }
  if file_count > MAX_FILES {
    return Err(SnapshotError::LimitExceeded("MAX_FILES"));
  }
  if node_count > MAX_NODES {
    return Err(SnapshotError::LimitExceeded("MAX_NODES"));
  }
  if edge_count > MAX_EDGES {
    return Err(SnapshotError::LimitExceeded("MAX_EDGES"));
  }

  // Verify minimum payload byte requirement BEFORE any Vec::with_capacity allocation.
  let min_bytes = str_count
    .checked_mul(4)
    .and_then(|s| file_count.checked_mul(FILE_RECORD_BYTES).and_then(|v| s.checked_add(v)))
    .and_then(|s| node_count.checked_mul(NODE_RECORD_BYTES).and_then(|v| s.checked_add(v)))
    .and_then(|s| edge_count.checked_mul(EDGE_RECORD_BYTES).and_then(|v| s.checked_add(v)))
    .ok_or(SnapshotError::Truncated)?;
  if cur.remaining() < min_bytes {
    return Err(SnapshotError::Truncated);
  }

  let mut strings = Vec::with_capacity(str_count);
  for _ in 0..str_count {
    let len = cur.read_u32()? as usize;
    if len > MAX_STRING_BYTES {
      return Err(SnapshotError::LimitExceeded("MAX_STRING_BYTES"));
    }
    let slice = cur.read_slice(len)?;
    let text = std::str::from_utf8(slice).map_err(|_| SnapshotError::Malformed("invalid UTF-8 string"))?;
    strings.push(text.to_owned());
  }

  let mut file_entries = Vec::with_capacity(file_count);
  for _ in 0..file_count {
    let node_id = NodeId(cur.read_u32()?);
    let rel_path = StrId(cur.read_u32()?);
    let content_sha256 = cur.read_bytes::<32>()?;
    let hydrated_raw = cur.read_u8()?;
    let edges_hydrated = match hydrated_raw {
      0 => false,
      1 => true,
      _ => return Err(SnapshotError::Malformed("invalid edges_hydrated flag")),
    };
    file_entries.push(FileMeta {
      node_id,
      rel_path,
      content_sha256,
      edges_hydrated,
    });
  }

  let mut nodes = Vec::with_capacity(node_count);
  for idx in 0..node_count {
    let kind_raw = cur.read_u8()?;
    let kind = NodeKind::from_u8(kind_raw).ok_or(SnapshotError::Malformed("invalid NodeKind"))?;
    let name = StrId(cur.read_u32()?);
    let file = NodeId(cur.read_u32()?);
    let container_raw = cur.read_u32()?;
    let container = (container_raw != u32::MAX).then_some(StrId(container_raw));
    let start_line = cur.read_u32()?;
    let start_col = cur.read_u32()?;
    let end_line = cur.read_u32()?;
    let end_col = cur.read_u32()?;
    let lang = StrId(cur.read_u32()?);
    let id = NodeId(u32::try_from(idx).map_err(|_| SnapshotError::LimitExceeded("MAX_NODES"))?);
    nodes.push(Node {
      id,
      kind,
      name,
      file,
      container,
      start_line,
      start_col,
      end_line,
      end_col,
      lang,
    });
  }

  let mut edges = Vec::with_capacity(edge_count);
  for _ in 0..edge_count {
    let from = NodeId(cur.read_u32()?);
    let to = NodeId(cur.read_u32()?);
    let site_file = NodeId(cur.read_u32()?);
    let disc = cur.read_u8()?;
    let site_count = cur.read_u32()?;
    let kind = EdgeKind::from_parts(disc, site_count)
      .ok_or(SnapshotError::Malformed("invalid EdgeKind or site_count"))?;
    edges.push(Edge { from, to, kind, site_file });
  }

  if cur.remaining() != 0 {
    return Err(SnapshotError::TrailingBytes);
  }

  Ok(DecodedSnapshotTables {
    built_at_unix_secs,
    workspace_hash,
    strings,
    file_entries,
    nodes,
    edges,
  })
}

struct Cursor<'a> {
  buf: &'a [u8],
  pos: usize,
}

impl<'a> Cursor<'a> {
  const fn new(buf: &'a [u8]) -> Self {
    Self { buf, pos: 0 }
  }

  const fn remaining(&self) -> usize {
    self.buf.len().saturating_sub(self.pos)
  }

  fn read_slice(&mut self, len: usize) -> Result<&'a [u8], SnapshotError> {
    let end = self.pos.checked_add(len).ok_or(SnapshotError::Truncated)?;
    let slice = self.buf.get(self.pos..end).ok_or(SnapshotError::Truncated)?;
    self.pos = end;
    Ok(slice)
  }

  fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N], SnapshotError> {
    let slice = self.read_slice(N)?;
    slice.try_into().map_err(|_| SnapshotError::Truncated)
  }

  fn read_u8(&mut self) -> Result<u8, SnapshotError> {
    Ok(self.read_bytes::<1>()?[0])
  }

  fn read_u16(&mut self) -> Result<u16, SnapshotError> {
    Ok(u16::from_le_bytes(self.read_bytes::<2>()?))
  }

  fn read_u32(&mut self) -> Result<u32, SnapshotError> {
    Ok(u32::from_le_bytes(self.read_bytes::<4>()?))
  }

  fn read_u64(&mut self) -> Result<u64, SnapshotError> {
    Ok(u64::from_le_bytes(self.read_bytes::<8>()?))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::model::SymbolInput;

  struct TmpDir(PathBuf);

  impl TmpDir {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let dir = std::env::temp_dir().join(format!(
        "kv-graph-store-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
      ));
      fs::create_dir_all(&dir)?;
      Ok(Self(dir))
    }
  }

  impl Drop for TmpDir {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  fn resign(mut payload: Vec<u8>) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(&payload);
    payload.extend_from_slice(&h.finalize());
    payload
  }

  fn sample_ws_id() -> WorkspaceId {
    WorkspaceId {
      leaf: "demo".to_owned(),
      hash: "0123456789abcdef".to_owned(),
    }
  }

  fn sample_graph() -> Result<CodeGraph, GraphError> {
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [0xAA; 32], "rust", true)?;
    let fb = g.add_file("src/b.rs", [0xBB; 32], "rust", false)?;
    let sa = g.add_symbol(
      fa,
      &SymbolInput {
        kind: NodeKind::Function,
        name: "alpha".to_owned(),
        container: None,
        start_line: 1,
        start_col: 1,
        end_line: 5,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    let sb = g.add_symbol(
      fb,
      &SymbolInput {
        kind: NodeKind::Type,
        name: "Beta".to_owned(),
        container: Some("mod_b".to_owned()),
        start_line: 2,
        start_col: 1,
        end_line: 10,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    g.add_edge(sa, sb, EdgeKind::References { site_count: 3 }, fa)?;
    Ok(g)
  }

  #[test]
  fn snapshot_roundtrip_and_workspace_check() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpDir::new("rt")?;
    let ws_id = sample_ws_id();
    let path = snapshot_path(&tmp.0, &ws_id);
    let mut graph = sample_graph()?;
    save_snapshot(&path, &ws_id, &mut graph, 1_700_000_000)?;

    let loaded = load_snapshot(&path, Some(&ws_id))?;
    assert_eq!(loaded.built_at_unix_secs, 1_700_000_000);
    assert_eq!(loaded.workspace_hash, *b"0123456789abcdef");
    assert_eq!(loaded.graph.file_count(), 2);
    assert_eq!(loaded.graph.node_count(), 4);
    assert_eq!(loaded.graph.edge_count(), 3);

    let wrong = WorkspaceId { leaf: "other".to_owned(), hash: "fedcba9876543210".to_owned() };
    assert!(matches!(load_snapshot(&path, Some(&wrong)), Err(SnapshotError::WorkspaceMismatch)));
    Ok(())
  }

  #[test]
  fn adversarial_snapshots_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpDir::new("adv")?;
    let ws_id = sample_ws_id();
    let path = snapshot_path(&tmp.0, &ws_id);
    let mut graph = sample_graph()?;
    save_snapshot(&path, &ws_id, &mut graph, 100)?;
    let valid_bytes = fs::read(&path)?;

    // Corrupted SHA-256
    let mut bad_sha = valid_bytes.clone();
    bad_sha[10] ^= 0xFF;
    assert!(matches!(decode_snapshot(&bad_sha, Some(&ws_id)), Err(SnapshotError::ChecksumMismatch)));

    let valid_payload = valid_bytes[..valid_bytes.len() - TRAILER_BYTES].to_vec();

    // Bad magic
    let mut bad_magic = valid_payload.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(decode_snapshot(&resign(bad_magic), None), Err(SnapshotError::BadMagic)));

    // Unsupported version
    let mut bad_ver = valid_payload.clone();
    bad_ver[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(decode_snapshot(&resign(bad_ver), None), Err(SnapshotError::UnsupportedVersion(2))));

    // Non-zero flags
    let mut bad_flags = valid_payload.clone();
    bad_flags[6..8].copy_from_slice(&1u16.to_le_bytes());
    assert!(matches!(decode_snapshot(&resign(bad_flags), None), Err(SnapshotError::NonZeroFlags(1))));

    // Non-zero reserved
    let mut bad_res = valid_payload.clone();
    bad_res[48] = 1;
    assert!(matches!(decode_snapshot(&resign(bad_res), None), Err(SnapshotError::NonZeroReserved)));

    // Claimed node_count > MAX_NODES
    let mut too_many_nodes = valid_payload.clone();
    too_many_nodes[24..28].copy_from_slice(&u32::try_from(MAX_NODES + 1)?.to_le_bytes());
    assert!(matches!(decode_snapshot(&resign(too_many_nodes), None), Err(SnapshotError::LimitExceeded("MAX_NODES"))));

    // Claimed valid node_count with truncated payload (must not pre-allocate)
    let mut trunc_nodes = vec![0u8; HEADER_BYTES];
    trunc_nodes[0..4].copy_from_slice(SNAPSHOT_MAGIC);
    trunc_nodes[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    trunc_nodes[24..28].copy_from_slice(&500_000u32.to_le_bytes());
    trunc_nodes[32..48].copy_from_slice(b"0123456789abcdef");
    assert!(matches!(decode_snapshot(&resign(trunc_nodes), None), Err(SnapshotError::Truncated)));

    // Trailing bytes
    let mut trailing = valid_payload;
    trailing.push(0x42);
    assert!(matches!(decode_snapshot(&resign(trailing), None), Err(SnapshotError::TrailingBytes)));

    // Symlinked snapshot fails closed
    let sym_dir = tmp.0.join(GRAPHS_DIR_NAME);
    let outside = tmp.0.join("outside.kgraph");
    fs::write(&outside, &valid_bytes)?;
    let sym_path = sym_dir.join("sym.kgraph");
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&outside, &sym_path).is_ok();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&outside, &sym_path).is_ok();
    if made {
      assert!(matches!(load_snapshot(&sym_path, None), Err(SnapshotError::Symlinked)));
    }
    Ok(())
  }

  #[test]
  fn adversarial_cross_table_invariants_fail_closed() {
    // Build a minimal graph with 1 File node (id 0), 1 Function node (id 1),
    // and an edge whose site_file points to node 1 (non-File).
    let mut p = Vec::new();
    p.extend_from_slice(SNAPSHOT_MAGIC);
    p.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes()); // flags
    p.extend_from_slice(&0u64.to_le_bytes()); // built_at
    p.extend_from_slice(&3u32.to_le_bytes()); // str_count
    p.extend_from_slice(&1u32.to_le_bytes()); // file_count
    p.extend_from_slice(&2u32.to_le_bytes()); // node_count
    p.extend_from_slice(&1u32.to_le_bytes()); // edge_count
    p.extend_from_slice(b"0123456789abcdef");
    p.extend_from_slice(&[0u8; 16]);
    for s in ["src/a.rs", "rust", "f"] {
      p.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_le_bytes());
      p.extend_from_slice(s.as_bytes());
    }
    // file entry
    p.extend_from_slice(&0u32.to_le_bytes()); // node_id
    p.extend_from_slice(&0u32.to_le_bytes()); // rel_path
    p.extend_from_slice(&[0u8; 32]); // sha
    p.push(1); // hydrated
    // node 0 (File)
    p.push(0);
    p.extend_from_slice(&0u32.to_le_bytes()); // name
    p.extend_from_slice(&0u32.to_le_bytes()); // file
    p.extend_from_slice(&u32::MAX.to_le_bytes()); // container
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes()); // lang
    // node 1 (Function)
    p.push(1);
    p.extend_from_slice(&2u32.to_le_bytes()); // name
    p.extend_from_slice(&0u32.to_le_bytes()); // file
    p.extend_from_slice(&u32::MAX.to_le_bytes()); // container
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&2u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes()); // lang
    // edge with site_file = 1 (non-File!)
    p.extend_from_slice(&1u32.to_le_bytes()); // from
    p.extend_from_slice(&1u32.to_le_bytes()); // to
    p.extend_from_slice(&1u32.to_le_bytes()); // site_file = non-File
    p.push(1); // Calls
    p.extend_from_slice(&1u32.to_le_bytes()); // site_count
    assert!(matches!(
      decode_snapshot(&resign(p), None),
      Err(SnapshotError::Graph(GraphError::Invariant("edge.site_file must reference a File node")))
    ));
  }

  #[test]
  fn adversarial_rel_path_parent_dir_rejected() {
    let mut p = Vec::new();
    p.extend_from_slice(SNAPSHOT_MAGIC);
    p.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&2u32.to_le_bytes()); // str_count
    p.extend_from_slice(&1u32.to_le_bytes()); // file_count
    p.extend_from_slice(&1u32.to_le_bytes()); // node_count
    p.extend_from_slice(&0u32.to_le_bytes()); // edge_count
    p.extend_from_slice(b"0123456789abcdef");
    p.extend_from_slice(&[0u8; 16]);
    for s in ["../evil.rs", "rust"] {
      p.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_le_bytes());
      p.extend_from_slice(s.as_bytes());
    }
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&[0u8; 32]);
    p.push(0);
    p.push(0);
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&u32::MAX.to_le_bytes());
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
      decode_snapshot(&resign(p), None),
      Err(SnapshotError::Graph(GraphError::InvalidPath(_)))
    ));
  }

  #[test]
  fn load_snapshot_validates_kvor_dir_non_dir_and_symlink() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpDir::new("kvor-parent")?;
    let dir = tmp.0.as_path();
    let ws = WorkspaceId::from_canonical_dir(dir);

    // Non-directory `kvor_dir` must fail with NotADirectory.
    let fake_kvor_file = dir.join("kvor_file");
    fs::write(&fake_kvor_file, b"not a dir")?;
    let bad_path = fake_kvor_file.join(GRAPHS_DIR_NAME).join("x.kgraph");
    assert!(matches!(
      load_snapshot(&bad_path, Some(&ws)),
      Err(SnapshotError::NotADirectory)
    ));
    assert!(matches!(
      snapshot_file_stamp(&bad_path),
      Err(SnapshotError::NotADirectory)
    ));

    // Symlinked/junctioned `kvor_dir` must fail with Symlinked.
    let real_kvor = dir.join("real_kvor");
    fs::create_dir_all(real_kvor.join(GRAPHS_DIR_NAME))?;
    let real_snap = snapshot_path(&real_kvor, &ws);
    let mut g = CodeGraph::new();
    save_snapshot(&real_snap, &ws, &mut g, 1)?;
    let link_kvor = dir.join("link_kvor");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&link_kvor)
      .arg(&real_kvor)
      .output()
      .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&real_kvor, &link_kvor).is_ok();
    #[cfg(not(any(windows, unix)))]
    let linked = false;
    if linked {
      let via_link = snapshot_path(&link_kvor, &ws);
      assert!(matches!(load_snapshot(&via_link, Some(&ws)), Err(SnapshotError::Symlinked)));
      assert!(matches!(snapshot_file_stamp(&via_link), Err(SnapshotError::Symlinked)));
    }
    Ok(())
  }

  #[test]
  fn decode_snapshot_rejects_duplicate_strings() {
    let mut p = Vec::new();
    p.extend_from_slice(SNAPSHOT_MAGIC);
    p.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&2u32.to_le_bytes()); // str_count
    p.extend_from_slice(&0u32.to_le_bytes()); // file_count
    p.extend_from_slice(&0u32.to_le_bytes()); // node_count
    p.extend_from_slice(&0u32.to_le_bytes()); // edge_count
    p.extend_from_slice(b"0123456789abcdef");
    p.extend_from_slice(&[0u8; 16]);
    for s in ["dup", "dup"] {
      p.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_le_bytes());
      p.extend_from_slice(s.as_bytes());
    }
    assert!(matches!(
      decode_snapshot(&resign(p), None),
      Err(SnapshotError::Graph(GraphError::DuplicateEntry("string table")))
    ));
  }

  #[test]
  fn load_snapshot_drops_edge_dedup_for_read_only() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpDir::new("ro-dedup")?;
    let ws = WorkspaceId { leaf: "ro".to_owned(), hash: "0123456789abcdef".to_owned() };
    let path = snapshot_path(&tmp.0, &ws);
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let sa = g.add_symbol(
      fa,
      &SymbolInput {
        kind: NodeKind::Function,
        name: "f".to_owned(),
        container: None,
        start_line: 1,
        start_col: 1,
        end_line: 2,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    assert!(g.has_edge_dedup());
    save_snapshot(&path, &ws, &mut g, 1)?;
    let mut loaded = load_snapshot(&path, Some(&ws))?;
    assert!(!loaded.graph.has_edge_dedup());
    // Re-adding existing edge lazily rebuilds and merges cleanly.
    loaded.graph.add_edge(fa, sa, EdgeKind::Defines, fa)?;
    assert!(loaded.graph.has_edge_dedup());
    assert_eq!(loaded.graph.edge_count(), 1);
    Ok(())
  }
}
