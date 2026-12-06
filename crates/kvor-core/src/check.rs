use crate::path::{
  AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, check_rel_escape,
  is_secret_or_vcs_path, path_to_file_uri, strip_windows_verbatim_prefix, validate_raw_path_with_roots,
};
use crate::telemetry::trace_hit;
use crate::toolchain::{ToolId, resolve_tool};
use kvor_json::{JsonValue, obj};
use kvor_lsp::{
  BatchDoc, ByteSpan, DocVersion, LspError, LspServerHandle, LspSpawnConfig, PositionEncoding,
  RawLspDiagnostic, SymbolResolveError, TextBuffer,
};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;

const MAX_CHUNK_FILES: usize = 64;
const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const PRUNED: &[&str] = &[
  ".git", ".ssh", ".aws", ".kube", ".gnupg", ".docker", ".azure", ".gcloud", ".m2",
  "target", "node_modules", ".venv", "__pycache__", "dist", "build",
];

#[derive(Debug)]
pub enum KvorError {
  Path(PathError),
  ToolNotInstalled { tool: &'static str, extension: String },
  UnsupportedFileType(PathBuf),
  BinaryOrInvalidUtf8(PathBuf),
  Busy(String),
  EditConflict(String),
  SymbolNotFound(SymbolResolveError),
  Lsp(LspError),
  WalkLimitExceeded(usize),
  Io(PathBuf, std::io::Error),
}
impl fmt::Display for KvorError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::ToolNotInstalled { tool, extension } => write!(f, "required tool `{tool}` is not installed for `.{extension}`"),
      Self::Path(e) => write!(f, "{e}"),
      Self::UnsupportedFileType(_) => f.write_str("unsupported file extension"),
      Self::BinaryOrInvalidUtf8(_) => f.write_str("binary or non-UTF-8 file rejected"),
      Self::Busy(m) | Self::EditConflict(m) => f.write_str(m),
      Self::SymbolNotFound(e) => write!(f, "{e}"),
      Self::Lsp(e) => write!(f, "{e}"),
      Self::WalkLimitExceeded(n) => write!(f, "directory walk limit ({n}) exceeded"),
      Self::Io(_, e) => write!(f, "filesystem I/O error: {}", e.kind()),
    }
  }
}
impl std::error::Error for KvorError {}
impl From<PathError> for KvorError { fn from(v: PathError) -> Self { Self::Path(v) } }
impl From<LspError> for KvorError { fn from(v: LspError) -> Self { Self::Lsp(v) } }
impl From<SymbolResolveError> for KvorError { fn from(v: SymbolResolveError) -> Self { Self::SymbolNotFound(v) } }

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagSeverity { Error = 1, Warning = 2, Information = 3, Hint = 4 }
impl DiagSeverity {
  #[must_use] pub const fn from_lsp(c: u8) -> Self { match c { 1 => Self::Error, 2 => Self::Warning, 3 => Self::Information, _ => Self::Hint } }
  #[must_use] pub const fn as_str(self) -> &'static str { match self { Self::Error => "error", Self::Warning => "warning", Self::Information => "info", Self::Hint => "hint" } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedDiagnostic {
  pub file: String, pub line: u32, pub column: u32, pub end_line: u32, pub end_column: u32,
  pub byte_span: ByteSpan, pub severity: DiagSeverity, pub source: String, pub code: Option<String>, pub message: String,
}
impl NormalizedDiagnostic {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    obj([
      ("file", self.file.as_str().into()), ("line", self.line.into()), ("column", self.column.into()),
      ("end_line", self.end_line.into()), ("end_column", self.end_column.into()),
      ("severity", self.severity.as_str().into()), ("source", self.source.as_str().into()),
      ("code", self.code.as_deref().map_or(JsonValue::Null, JsonValue::from)), ("message", self.message.as_str().into()),
    ])
  }
}

#[derive(Clone, Debug)]
pub struct CheckReport { pub workspace: String, pub checked_files: usize, pub error_count: usize, pub warning_count: usize, pub diagnostics: Vec<NormalizedDiagnostic> }
impl CheckReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    obj([
      ("workspace", self.workspace.as_str().into()), ("checked_files", self.checked_files.into()),
      ("error_count", self.error_count.into()), ("warning_count", self.warning_count.into()),
      ("diagnostics", JsonValue::Array(self.diagnostics.iter().map(NormalizedDiagnostic::to_json).collect())),
    ])
  }
}

#[derive(Clone, Debug)] pub(crate) struct Target { pub path: ValidatedWorkspacePath, pub tool: ToolId, pub lang: &'static str, pub ext: String }

pub(crate) const ROUTABLE_LANG_COUNT: usize = 3;

#[must_use]
pub fn route_extension(p: &Path) -> Option<(ToolId, &'static str, String)> {
  let e = p.extension()?.to_str()?.to_ascii_lowercase();
  match e.as_str() {
    "json" => Some((ToolId::Tvek, "json", e)),
    "jsonc" => Some((ToolId::Tvek, "jsonc", e)),
    "xml" | "xsd" | "svg" => Some((ToolId::Svol, "xml", e)),
    _ => None,
  }
}

/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or LSP failures.
pub fn run_check(ws_dir: &Path, raw_targets: &[PathBuf]) -> Result<CheckReport, KvorError> {
  let allowed = AllowedRoots::new([ws_dir])?;
  let ws = allowed.validate_workspace_dir(ws_dir)?;
  let root_uri = path_to_file_uri(&ws)?;
  let targets = collect_targets(&allowed, &ws, raw_targets)?;

  let mut by_tool: BTreeMap<ToolId, Vec<Target>> = BTreeMap::new();
  for t in &targets { by_tool.entry(t.tool).or_default().push(t.clone()); }

  let mut exes = BTreeMap::new();
  for (&tool, grp) in &by_tool {
    let Some(r) = resolve_tool(tool) else {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: grp.first().map_or_else(String::new, |t| t.ext.clone()) });
    };
    exes.insert(tool, r.executable);
  }

  let group_results: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
    let hs: Vec<_> = by_tool.into_iter().filter_map(|(tool, grp)| {
      let exe = exes.get(&tool)?.clone();
      let (r_uri, ws_c) = (root_uri.clone(), ws.clone());
      Some(s.spawn(move || -> Result<Vec<NormalizedDiagnostic>, KvorError> {
        let args = tool.default_lsp_args().iter().map(|&a| a.to_owned()).collect();
        let mut h = LspServerHandle::spawn(LspSpawnConfig::new(tool.bin_name(), exe, args, r_uri, ws_c))?;
        let res = run_group(&h, tool, &grp);
        h.shutdown();
        res
      }))
    }).collect();
    hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
  });

  let (mut seen, mut diags): (HashSet<DiagKey>, Vec<NormalizedDiagnostic>) = (HashSet::new(), Vec::new());
  for res in group_results {
    for n in res? {
      if seen.insert((n.file.clone(), n.byte_span, n.severity, n.code.clone(), n.source.clone(), n.message.clone())) {
        diags.push(n);
      }
    }
  }

  diags.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.column.cmp(&b.column)).then(a.severity.cmp(&b.severity)));
  let error_count = diags.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let warning_count = diags.iter().filter(|d| d.severity == DiagSeverity::Warning).count();
  Ok(CheckReport { workspace: ws.display().to_string(), checked_files: targets.len(), error_count, warning_count, diagnostics: diags })
}

type DiagKey = (String, ByteSpan, DiagSeverity, Option<String>, String, String);

pub(crate) fn run_group(h: &LspServerHandle, tool: ToolId, grp: &[Target]) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
  let (mut out, mut pending) = (Vec::new(), None::<(&Target, TextBuffer)>);
  let mut it = grp.iter();
  loop {
    let mut chunk: Vec<(&Target, TextBuffer)> = Vec::new();
    let mut bytes = 0usize;
    if let Some(p) = pending.take() {
      bytes += p.1.as_str().len();
      chunk.push(p);
    }
    while chunk.len() < MAX_CHUNK_FILES && bytes < MAX_CHUNK_BYTES {
      let Some(t) = it.next() else { break };
      let buf = TextBuffer::from_string(read_utf8(t.path.canonical())?);
      trace_hit(false);
      let len = buf.as_str().len();
      if !chunk.is_empty() && bytes + len > MAX_CHUNK_BYTES {
        pending = Some((t, buf));
        break;
      }
      bytes += len;
      chunk.push((t, buf));
    }
    if chunk.is_empty() { break; }
    let batch: Vec<BatchDoc<'_>> = chunk.iter().map(|(t, b)| (t.path.file_uri(), t.lang, DocVersion::INITIAL, b)).collect();
    let (caps, results) = h.check_documents_batch(&batch)?;
    for ((t, buf), raw_list) in chunk.iter().zip(results) {
      for raw in raw_list {
        out.push(norm_diag(t.path.rel_slash(), tool.bin_name(), buf, caps.position_encoding, raw));
      }
    }
    for (t, _) in &chunk {
      let _ = h.close_document(t.path.file_uri());
    }
  }
  Ok(out)
}

pub(crate) fn norm_diag(file: &str, def_src: &str, buf: &TextBuffer, enc: PositionEncoding, raw: RawLspDiagnostic) -> NormalizedDiagnostic {
  let (line, column, sb) = buf.lsp_to_human_line_col(raw.range.start, enc);
  let (end_line, end_column, eb) = buf.lsp_to_human_line_col(raw.range.end, enc);
  NormalizedDiagnostic {
    file: file.to_owned(), line, column, end_line, end_column, byte_span: ByteSpan { start: sb, end: eb.max(sb) },
    severity: DiagSeverity::from_lsp(raw.severity), source: raw.source.unwrap_or_else(|| def_src.to_owned()),
    code: raw.code, message: raw.message,
  }
}

pub(crate) fn read_utf8(p: &Path) -> Result<String, KvorError> {
  let mut b = Vec::new();
  File::open(p).map_err(|e| KvorError::Io(p.to_path_buf(), e))?.take(MAX_FILE_BYTES + 1).read_to_end(&mut b).map_err(|e| KvorError::Io(p.to_path_buf(), e))?;
  if b.len() as u64 > MAX_FILE_BYTES { return Err(KvorError::Path(PathError::FileTooLarge(p.to_path_buf(), b.len() as u64))); }
  if b[..b.len().min(8192)].contains(&0) { return Err(KvorError::BinaryOrInvalidUtf8(p.to_path_buf())); }
  String::from_utf8(b).map_err(|_| KvorError::BinaryOrInvalidUtf8(p.to_path_buf()))
}

pub(crate) fn collect_targets(allowed: &AllowedRoots, ws: &Path, raw_targets: &[PathBuf]) -> Result<Vec<Target>, KvorError> {
  let inputs = if raw_targets.is_empty() { vec![ws.to_path_buf()] } else { raw_targets.to_vec() };
  let (mut seen, mut out, mut visited) = (HashSet::new(), Vec::new(), 0usize);
  for raw in &inputs {
    validate_raw_path_with_roots(raw, Some(allowed))?;
    if !raw.is_absolute() { check_rel_escape(raw)?; }
    let joined = if raw.is_absolute() { raw.clone() } else { ws.join(raw) };
    validate_raw_path_with_roots(&joined, Some(allowed))?;
    if fs::symlink_metadata(&joined).is_ok_and(|m| m.is_dir()) {
      let dc = allowed.validate_workspace_dir(&joined)?;
      if !dc.starts_with(ws) { return Err(KvorError::Path(PathError::OutsideWorkspace(dc))); }
      walk_dir(allowed, ws, &dc, &mut visited, &mut seen, &mut out)?;
    } else {
      let v = ValidatedWorkspacePath::resolve_under_canonical_workspace(allowed, ws, raw)?;
      let Some((tool, lang, ext)) = route_extension(v.canonical()) else { return Err(KvorError::UnsupportedFileType(v.canonical().to_path_buf())); };
      if seen.insert(v.canonical().to_path_buf()) { out.push(Target { path: v, tool, lang, ext }); }
    }
  }
  out.sort_by(|a, b| a.path.rel_slash().cmp(b.path.rel_slash()));
  Ok(out)
}

fn walk_dir(allowed: &AllowedRoots, ws: &Path, start: &Path, visited: &mut usize, seen: &mut HashSet<PathBuf>, out: &mut Vec<Target>) -> Result<(), KvorError> {
  let mut stack = vec![(start.to_path_buf(), 0usize)];
  while let Some((dir, d)) = stack.pop() {
    if d > 32 { continue; }
    for er in fs::read_dir(&dir).map_err(|e| KvorError::Io(dir.clone(), e))? {
      *visited += 1;
      if *visited > 50_000 { return Err(KvorError::WalkLimitExceeded(50_000)); }
      let entry = er.map_err(|e| KvorError::Io(dir.clone(), e))?;
      let Ok(ft) = entry.file_type() else { continue };
      if ft.is_symlink() { continue; }
      let nm = entry.file_name();
      if ft.is_dir() {
        let ls = nm.to_string_lossy();
        let tr = ls.trim_end_matches([' ', '.']);
        if tr.is_empty() || PRUNED.iter().any(|p| tr.eq_ignore_ascii_case(p)) { continue; }
        let sub = strip_windows_verbatim_prefix(&entry.path());
        if sub.starts_with(ws) { stack.push((sub, d + 1)); }
        continue;
      }
      if !ft.is_file() { continue; }
      let nm_path = Path::new(&nm);
      let Some((tool, lang, ext)) = route_extension(nm_path) else { continue };
      if is_secret_or_vcs_path(nm_path) { continue; }
      let path = entry.path();
      if is_secret_or_vcs_path(&path) { continue; }
      let Ok(v) = ValidatedWorkspacePath::resolve_under_canonical_workspace(allowed, ws, &path) else { continue };
      if seen.insert(v.canonical().to_path_buf()) {
        if out.len() >= 10_000 { return Err(KvorError::WalkLimitExceeded(10_000)); }
        out.push(Target { path: v, tool, lang, ext });
      }
    }
  }
  Ok(())
}

pub(crate) fn probe_workspace_languages(allowed: &AllowedRoots, ws: &Path) -> ( std::collections::BTreeSet<String>, std::collections::BTreeSet<ToolId> ) {
  let (mut stack, mut visited) = (vec![(ws.to_path_buf(), 0usize)], 0usize);
  let (mut langs, mut tools) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
  while let Some((dir, d)) = stack.pop() {
    if d > 32 { continue; }
    let Ok(rd) = fs::read_dir(&dir) else { continue };
    for er in rd {
      visited += 1;
      if visited > 50_000 { return (langs, tools); }
      let Ok(entry) = er else { continue };
      let Ok(ft) = entry.file_type() else { continue };
      if ft.is_symlink() { continue; }
      let nm = entry.file_name();
      if ft.is_dir() {
        let ls = nm.to_string_lossy();
        let tr = ls.trim_end_matches([' ', '.']);
        if tr.is_empty() || PRUNED.iter().any(|p| tr.eq_ignore_ascii_case(p)) { continue; }
        let sub = strip_windows_verbatim_prefix(&entry.path());
        if sub.starts_with(ws) { stack.push((sub, d + 1)); }
        continue;
      }
      if !ft.is_file() { continue; }
      let nm_path = Path::new(&nm);
      let Some((tool, lang, _)) = route_extension(nm_path) else { continue };
      if langs.contains(lang) && tools.contains(&tool) { continue; }
      if is_secret_or_vcs_path(nm_path) { continue; }
      let path = entry.path();
      if is_secret_or_vcs_path(&path) { continue; }
      if ValidatedWorkspacePath::resolve_under_canonical_workspace(allowed, ws, &path).is_err() { continue; }
      langs.insert(lang.to_owned());
      tools.insert(tool);
      if langs.len() >= ROUTABLE_LANG_COUNT { return (langs, tools); }
    }
  }
  (langs, tools)
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn ext_routing() {
    assert_eq!(route_extension(Path::new("a.json")), Some((ToolId::Tvek, "json", "json".into())));
    assert_eq!(route_extension(Path::new("a.JSONC")), Some((ToolId::Tvek, "jsonc", "jsonc".into())));
    assert_eq!(route_extension(Path::new("a.svg")), Some((ToolId::Svol, "xml", "svg".into())));
    assert!(route_extension(Path::new("a.rs")).is_none());
  }
}
