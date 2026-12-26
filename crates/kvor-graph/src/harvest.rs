//! Two-tier incremental LSP harvester with `TrustPolicy` parity, safe walking, and checkpointing.

use crate::model::{
  CodeGraph, EdgeKind, GraphError, MAX_STRING_BYTES, NodeId, NodeKind, SymbolInput,
  filter_function_local_variables,
};
use crate::query::{FileHashCache, FileStatStamp, StalenessReport, sha256_file_with_cache};
use crate::storage::{SnapshotError, now_unix_secs, save_snapshot, save_snapshot_reporting_compaction};
use kvor_core::{
  AllowedRoots, CallOptions, DEFAULT_COLD_WAIT_READY_MS, IgnoreStack, KvorError, MAX_FILE_BYTES,
  MAX_WALK_DEPTH, SemanticHandleOutcome, SemanticRouteCache, ServerState, ToolId,
  ValidatedWorkspacePath, WorkspaceId, WorkspaceSession, file_uri_to_path_with_roots,
  has_reserved_device_name, is_pruned_dir_name, is_secret_or_vcs_path,
  is_unc_or_leading_double_slash, route_path, state::is_inside_protected_state_dir,
  strip_control_and_bidi, strip_windows_verbatim_prefix,
};
use kvor_json::{JsonValue, obj};
use kvor_lsp::{
  COLD_START_GRACE, LspDocumentSymbol, LspPosition, OneBasedLine, PositionEncoding, SymbolAnchor,
  TextBuffer, norm_uri,
};
use kvor_hash::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub const DEFAULT_MAX_EDGE_SYMBOLS: usize = 200;
pub const MAX_MAX_EDGE_SYMBOLS: usize = 50_000;
pub const DEFAULT_CHECKPOINT_FILES: usize = 25;
pub const DEFAULT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_GRAPH_WAIT_READY_MS: u64 = 120_000;
pub const MAX_GRAPH_WAIT_READY_MS: u64 = 600_000;
pub const MAX_DISCOVERY_VISITED_ENTRIES: usize = 500_000;
pub const MAX_STALENESS_VISITED_ENTRIES: usize = 50_000;
const INDEXING_SETTLE_WINDOW: Duration = Duration::from_millis(250);
const MAX_DISCOVERED_FILES: usize = crate::model::MAX_FILES;
const MAX_ERRORS_RECORDED: usize = 64;
const MAX_URI_CACHE_ENTRIES: usize = 65_536;
const HASH_BUF_BYTES: usize = 64 * 1024;
const MAX_LINE_SCAN_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub struct HarvestOptions {
  pub scope: Vec<PathBuf>,
  pub max_edge_symbols: usize,
  pub full: bool,
  pub force: bool,
  pub wait_ready_ms: Option<u64>,
  pub snapshot_path: Option<PathBuf>,
  pub checkpoint_files: usize,
  pub checkpoint_interval: Duration,
  pub emit_progress: bool,
  pub max_dirty_files: Option<usize>,
  pub deadline: Option<Instant>,
}

impl Default for HarvestOptions {
  fn default() -> Self {
    Self {
      scope: Vec::new(),
      max_edge_symbols: DEFAULT_MAX_EDGE_SYMBOLS,
      full: false,
      force: false,
      wait_ready_ms: None,
      snapshot_path: None,
      checkpoint_files: DEFAULT_CHECKPOINT_FILES,
      checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
      emit_progress: false,
      max_dirty_files: None,
      deadline: None,
    }
  }
}

#[derive(Clone, Debug, Default)]
pub struct HarvestReport {
  pub workspace: PathBuf,
  pub workspace_id: Option<WorkspaceId>,
  pub discovered_files: usize,
  pub added_files: usize,
  pub modified_files: usize,
  pub deleted_files: usize,
  pub unchanged_files: usize,
  pub hydrated_files: usize,
  pub hydrated_symbols: usize,
  pub total_files: usize,
  pub total_nodes: usize,
  pub total_edges: usize,
  pub dirty_files_remaining: usize,
  pub skipped_untrusted: BTreeSet<&'static str>,
  pub skipped_inactive_files: usize,
  pub skipped_unsupported_files: usize,
  pub skipped_missing_tools: BTreeSet<&'static str>,
  pub errors: Vec<String>,
  pub checkpoints_written: usize,
  pub capped: bool,
  pub remaining_staleness: Option<StalenessReport>,
}

impl HarvestReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let untrusted: Vec<JsonValue> = self.skipped_untrusted.iter().copied().map(JsonValue::from).collect();
    let missing: Vec<JsonValue> = self.skipped_missing_tools.iter().copied().map(JsonValue::from).collect();
    let errs: Vec<JsonValue> = self.errors.iter().map(|s| JsonValue::from(s.as_str())).collect();
    obj([
      ("workspace", strip_control_and_bidi(&self.workspace.display().to_string()).into()),
      ("discovered_files", self.discovered_files.into()),
      ("added_files", self.added_files.into()),
      ("modified_files", self.modified_files.into()),
      ("deleted_files", self.deleted_files.into()),
      ("unchanged_files", self.unchanged_files.into()),
      ("hydrated_files", self.hydrated_files.into()),
      ("hydrated_symbols", self.hydrated_symbols.into()),
      ("total_files", self.total_files.into()),
      ("total_nodes", self.total_nodes.into()),
      ("total_edges", self.total_edges.into()),
      ("dirty_files_remaining", self.dirty_files_remaining.into()),
      ("skipped_untrusted", JsonValue::Array(untrusted)),
      ("skipped_inactive_files", self.skipped_inactive_files.into()),
      ("skipped_unsupported_files", self.skipped_unsupported_files.into()),
      ("skipped_missing_tools", JsonValue::Array(missing)),
      ("errors", JsonValue::Array(errs)),
      ("checkpoints_written", self.checkpoints_written.into()),
      ("capped", self.capped.into()),
    ])
  }

  fn push_error(&mut self, msg: &str) {
    if self.errors.len() < MAX_ERRORS_RECORDED {
      self.errors.push(strip_control_and_bidi(msg));
    }
  }
}

#[derive(Clone, Debug)]
pub(crate) struct DiscoveredFile {
  pub rel_slash: String,
  pub path: PathBuf,
  pub stat_stamp: Option<FileStatStamp>,
}

enum WalkStep {
  Enter { dir: PathBuf, depth: usize },
  Leave { checkpoint: usize },
}

pub(crate) struct DiscoveryResult {
  pub files: Vec<DiscoveredFile>,
  pub truncated: bool,
}

/// Bounded workspace walk enforcing a total visited-entries cap, optional deadline, and symlink
/// re-verification on every entered directory.
#[must_use]
pub(crate) fn discover_workspace_files_bounded(
  ws: &Path,
  protected: &[PathBuf],
  max_visited: usize,
  deadline: Option<Instant>,
) -> DiscoveryResult {
  let mut out = Vec::new();
  let mut visited = 0usize;
  let mut truncated = false;
  let mut ignore_stack = IgnoreStack::empty(ws);
  let mut stack = vec![WalkStep::Enter { dir: ws.to_path_buf(), depth: 0 }];
  while let Some(step) = stack.pop() {
    match step {
      WalkStep::Leave { checkpoint } => ignore_stack.truncate(checkpoint),
      WalkStep::Enter { dir, depth } => {
        if depth > MAX_WALK_DEPTH {
          continue;
        }
        if out.len() >= MAX_DISCOVERED_FILES
          || visited >= max_visited
          || deadline.is_some_and(|at| Instant::now() >= at)
        {
          truncated = true;
          break;
        }
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else { continue };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() { continue; }
        let checkpoint = ignore_stack.push_dir(&dir);
        stack.push(WalkStep::Leave { checkpoint });
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut subdirs = Vec::new();
        for entry_res in rd {
          if out.len() >= MAX_DISCOVERED_FILES || visited >= max_visited {
            truncated = true;
            break;
          }
          visited += 1;
          if visited.is_multiple_of(64) && deadline.is_some_and(|at| Instant::now() >= at) {
            truncated = true;
            break;
          }
          let Ok(entry) = entry_res else { continue };
          let Ok(ft) = entry.file_type() else { continue };
          if ft.is_symlink() { continue; }
          let name = entry.file_name();
          let name_lossy = name.to_string_lossy();
          let clean_path = strip_windows_verbatim_prefix(&entry.path());
          if has_reserved_device_name(&clean_path) { continue; }
          if ft.is_dir() {
            if !is_pruned_dir_name(&name_lossy)
              && clean_path.starts_with(ws)
              && !ignore_stack.is_ignored(&clean_path, true)
              && !is_secret_or_vcs_path(&clean_path)
              && !is_inside_protected_state_dir(&clean_path, protected)
            {
              subdirs.push(clean_path);
            }
            continue;
          }
          if !ft.is_file() { continue; }
          let name_path = Path::new(&name);
          let Some((_spec, _)) = route_path(name_path) else { continue };
          if is_secret_or_vcs_path(name_path)
            || is_secret_or_vcs_path(&clean_path)
            || ignore_stack.is_ignored(&clean_path, false)
            || is_inside_protected_state_dir(&clean_path, protected)
          {
            continue;
          }
          let Ok(meta) = entry.metadata() else { continue };
          if !meta.is_file() || meta.len() > MAX_FILE_BYTES { continue; }
          let stat_stamp = Some(FileStatStamp {
            mtime: meta.modified().ok(),
            len: meta.len(),
          });
          let Some(rel_slash) = path_to_rel_slash(ws, &clean_path) else { continue };
          if !crate::model::is_valid_rel_path(&rel_slash) { continue; }
          out.push(DiscoveredFile { rel_slash, path: clean_path, stat_stamp });
        }
        if truncated { break; }
        // Push subdirs in reverse lexical order for deterministic DFS traversal.
        subdirs.sort();
        for sub in subdirs.into_iter().rev() {
          stack.push(WalkStep::Enter { dir: sub, depth: depth + 1 });
        }
      }
    }
  }
  out.sort_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
  DiscoveryResult { files: out, truncated }
}

pub(crate) fn path_to_rel_slash(ws: &Path, path: &Path) -> Option<String> {
  let rel = path.strip_prefix(ws).ok()?;
  if rel.as_os_str().is_empty() {
    return None;
  }
  let mut out = String::new();
  for comp in rel.components() {
    let Component::Normal(seg) = comp else { return None };
    let text = seg.to_str()?;
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(text);
  }
  (!out.is_empty()).then_some(out)
}

/// Streams a regular non-symlink file through SHA-256 using an already-fetched `link_meta`,
/// enforcing `MAX_FILE_BYTES`.
pub(crate) fn sha256_file_with_meta(
  path: &Path,
  link_meta: &fs::Metadata,
  buf: &mut [u8],
) -> io::Result<[u8; 32]> {
  if link_meta.file_type().is_symlink() || !link_meta.is_file() {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
  }
  if link_meta.len() > MAX_FILE_BYTES {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
  }
  let mut file = File::open(path)?;
  let open_meta = file.metadata()?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "file replaced while opening"));
    }
  }
  if !open_meta.is_file() || open_meta.len() > MAX_FILE_BYTES {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "file changed or too large"));
  }
  let mut hasher = Sha256::new();
  let mut total: u64 = 0;
  loop {
    match file.read(buf) {
      Ok(0) => break,
      Ok(n) => {
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_BYTES {
          return Err(io::Error::new(io::ErrorKind::InvalidData, "file grew past size cap"));
        }
        hasher.update(&buf[..n]);
      }
      Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
      Err(e) => return Err(e),
    }
  }
  Ok(hasher.finalize())
}

fn normalize_scopes(ws: &Path, scopes: &[PathBuf]) -> Option<Vec<String>> {
  if scopes.is_empty() {
    return None;
  }
  let mut out = Vec::with_capacity(scopes.len());
  for raw in scopes {
    let stripped = strip_windows_verbatim_prefix(raw);
    if has_reserved_device_name(raw) || is_unc_or_leading_double_slash(&stripped) {
      continue;
    }
    let abs = if raw.is_absolute() {
      stripped
    } else {
      ws.join(raw)
    };
    if is_unc_or_leading_double_slash(&abs) {
      continue;
    }
    let clean = fs::canonicalize(&abs)
      .map(|p| strip_windows_verbatim_prefix(&p))
      .unwrap_or(abs);
    if let Some(rel) = path_to_rel_slash(ws, &clean) {
      out.push(rel);
    } else if clean == ws {
      return None; // Explicit scope covers entire workspace.
    }
  }
  out.sort();
  out.dedup();
  Some(out)
}

fn matches_scope(rel_path: &str, scopes: Option<&[String]>) -> bool {
  let Some(list) = scopes else {
    return true;
  };
  // Non-empty --scope where nothing resolved inside the workspace fails closed (matches 0 files).
  list.iter().any(|s| {
    rel_path == s
      || rel_path
        .strip_prefix(s.as_str())
        .is_some_and(|rest| rest.starts_with('/'))
  })
}

fn clamp_utf8_bytes(s: &str, max_bytes: usize) -> String {
  if s.len() <= max_bytes {
    return s.to_owned();
  }
  let mut end = max_bytes;
  while end > 0 && !s.is_char_boundary(end) {
    end -= 1;
  }
  s[..end].to_owned()
}

fn lsp_to_utf8_line_col(buf: &TextBuffer, pos: LspPosition, enc: PositionEncoding) -> (u32, u32) {
  let (line_1b, _char_col_1b, byte_off) = buf.lsp_to_human_line_col(pos, enc);
  let line_0b = line_1b.saturating_sub(1) as usize;
  let line_start = buf.line_bounds(line_0b).map_or(byte_off, |(s, _)| s);
  let utf8_col_1b = u32::try_from(byte_off.saturating_sub(line_start).saturating_add(1)).unwrap_or(u32::MAX);
  (line_1b.max(1), utf8_col_1b.max(1))
}

fn lsp_pos_from_1b_utf8(
  buf: &TextBuffer,
  line_1b: u32,
  utf8_col_1b: u32,
  enc: PositionEncoding,
) -> LspPosition {
  let line_0b = line_1b.saturating_sub(1) as usize;
  let (ls, le) = buf.line_bounds(line_0b).unwrap_or((0, 0));
  let rel = (utf8_col_1b.saturating_sub(1) as usize).min(le.saturating_sub(ls));
  let mut bo = ls + rel;
  let text = buf.as_str();
  while bo > ls && !text.is_char_boundary(bo) {
    bo -= 1;
  }
  buf.byte_offset_to_lsp(bo, enc)
}

fn is_ident_char(c: char) -> bool {
  c.is_alphanumeric() || c == '_' || c == '$'
}

fn first_ident_hit(line: &str, name: &str) -> Option<usize> {
  if name.is_empty() {
    return None;
  }
  let cl = name.chars().next().is_some_and(is_ident_char);
  let cr = name.chars().next_back().is_some_and(is_ident_char);
  let mut from = 0usize;
  while let Some(rel) = line[from..].find(name) {
    let start = from + rel;
    let end = start + name.len();
    let left_ok = !cl || line[..start].chars().next_back().is_none_or(|c| !is_ident_char(c));
    let right_ok = !cr || line[end..].chars().next().is_none_or(|c| !is_ident_char(c));
    if left_ok && right_ok {
      return Some(start);
    }
    from = start + line[start..].chars().next().map_or(1, char::len_utf8);
  }
  None
}

fn advance_attr_brackets(s: &str, mut depth: usize, mut in_str: bool) -> (usize, bool, &str) {
  let mut escaped = false;
  for (idx, ch) in s.char_indices() {
    if in_str {
      if escaped {
        escaped = false;
      } else if ch == '\\' {
        escaped = true;
      } else if ch == '"' {
        in_str = false;
      }
      continue;
    }
    match ch {
      '"' => in_str = true,
      '[' => depth = depth.saturating_add(1),
      ']' => {
        depth = depth.saturating_sub(1);
        if depth == 0 {
          return (0, false, &s[idx + 1..]);
        }
      }
      _ => {}
    }
  }
  (depth, in_str, "")
}

fn advance_block_comment(s: &str, mut depth: usize, nested: bool) -> (usize, &str) {
  let bytes = s.as_bytes();
  let mut i = 0usize;
  while i + 1 < bytes.len() {
    if nested && bytes[i] == b'/' && bytes[i + 1] == b'*' {
      depth = depth.saturating_add(1);
      i += 2;
    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
      depth = depth.saturating_sub(1);
      i += 2;
      if depth == 0 {
        return (0, &s[i..]);
      }
    } else {
      i += 1;
    }
  }
  (depth, "")
}

fn resolve_symbol_lsp_pos(
  buf: &TextBuffer,
  enc: PositionEncoding,
  lang: &str,
  name: &str,
  start_line: u32,
  start_col: u32,
  end_line: u32,
) -> LspPosition {
  let mut window_capped = false;
  if !name.is_empty() && start_line >= 1 {
    let is_python = lang == "python";
    let nested_block_comments = lang == "rust";
    let scan_end = end_line.min(start_line.saturating_add(64));
    let text = buf.as_str();
    let mut block_comment_depth = 0usize;
    let mut attr_bracket_depth = 0usize;
    let mut in_attr_string = false;

    for line_1b in start_line..=scan_end {
      let line_0b = line_1b.saturating_sub(1) as usize;
      let Some((ls, le)) = buf.line_bounds(line_0b) else {
        break;
      };
      let raw_line = &text[ls..le];
      let mut col_start = if line_1b == start_line && start_col > 1 {
        (start_col.saturating_sub(1) as usize).min(raw_line.len())
      } else {
        0
      };
      while col_start > 0 && !raw_line.is_char_boundary(col_start) {
        col_start -= 1;
      }
      let mut col_end = col_start.saturating_add(MAX_LINE_SCAN_BYTES).min(raw_line.len());
      while col_end > col_start && !raw_line.is_char_boundary(col_end) {
        col_end -= 1;
      }
      if col_start > 0 || col_end < raw_line.len() {
        window_capped = true;
      }
      let window = &raw_line[col_start..col_end];
      let mut rest = window;

      loop {
        if attr_bracket_depth > 0 {
          let (next_depth, next_in_str, after) =
            advance_attr_brackets(rest, attr_bracket_depth, in_attr_string);
          attr_bracket_depth = next_depth;
          in_attr_string = next_in_str;
          if attr_bracket_depth > 0 {
            rest = "";
            break;
          }
          rest = after;
          continue;
        }
        if block_comment_depth > 0 {
          let (next_depth, after) =
            advance_block_comment(rest, block_comment_depth, nested_block_comments);
          block_comment_depth = next_depth;
          if block_comment_depth > 0 {
            rest = "";
            break;
          }
          rest = after;
          continue;
        }
        rest = rest.trim_start();
        if rest.is_empty()
          || rest.starts_with("//")
          || rest.starts_with('@')
          || (is_python && rest.starts_with('#'))
        {
          rest = "";
          break;
        }
        if rest.starts_with("/*") {
          let (next_depth, after) = advance_block_comment(&rest[2..], 1, nested_block_comments);
          block_comment_depth = next_depth;
          rest = after;
          continue;
        }
        if rest.starts_with('*') {
          rest = "";
          break;
        }
        if rest.starts_with("#[") || rest.starts_with("#![") {
          let (next_depth, next_in_str, after) = advance_attr_brackets(&rest[1..], 0, false);
          attr_bracket_depth = next_depth;
          in_attr_string = next_in_str;
          rest = after;
          continue;
        }
        if rest.starts_with("#!") {
          rest = "";
          break;
        }
        break;
      }

      if rest.is_empty() {
        continue;
      }
      if let Some(rel) = first_ident_hit(rest, name) {
        let rest_start = ls + col_start + (window.len() - rest.len());
        return buf.byte_offset_to_lsp(rest_start + rel, enc);
      }
    }
  }
  if !window_capped
    && !name.is_empty()
    && let Some(line_1b) = OneBasedLine::new(start_line)
    && let Ok(anc) = (SymbolAnchor {
      line: line_1b,
      symbol: Some(name),
      occurrence: 0,
      col_hint: None,
    })
    .resolve(buf, enc)
    && anc.matched_line.get() >= start_line
    && anc.matched_line.get() <= end_line
  {
    return anc.lsp_pos;
  }
  lsp_pos_from_1b_utf8(buf, start_line, start_col, enc)
}

fn map_document_symbols(
  raw_syms: &[LspDocumentSymbol],
  buf: &TextBuffer,
  enc: PositionEncoding,
  lang: &str,
) -> Vec<SymbolInput> {
  let mut mapped = Vec::with_capacity(raw_syms.len());
  for sym in raw_syms {
    let Some(kind) = NodeKind::from_lsp_symbol_kind(sym.kind) else {
      continue;
    };
    let (start_line, start_col) = lsp_to_utf8_line_col(buf, sym.range.start, enc);
    let (end_line_raw, end_col_raw) = lsp_to_utf8_line_col(buf, sym.range.end, enc);
    let end_line = end_line_raw.max(start_line);
    let end_col = if end_line == start_line {
      end_col_raw.max(start_col)
    } else {
      end_col_raw.max(1)
    };
    mapped.push(SymbolInput {
      kind,
      name: clamp_utf8_bytes(&sym.name, MAX_STRING_BYTES),
      container: sym.container.as_deref().map(|c| clamp_utf8_bytes(c, MAX_STRING_BYTES)),
      start_line,
      start_col,
      end_line,
      end_col,
      lang: lang.to_owned(),
    });
  }
  filter_function_local_variables(&mapped)
}

struct UriResolver<'a> {
  allowed: &'a AllowedRoots,
  ws: &'a Path,
  protected: &'a [PathBuf],
  cache: HashMap<String, Option<NodeId>>,
}

impl<'a> UriResolver<'a> {
  fn new(allowed: &'a AllowedRoots, ws: &'a Path, protected: &'a [PathBuf]) -> Self {
    Self { allowed, ws, protected, cache: HashMap::new() }
  }

  fn clear_cache(&mut self) {
    self.cache.clear();
  }

  fn resolve(&mut self, graph: &CodeGraph, raw_uri: &str) -> Option<NodeId> {
    let key = norm_uri(raw_uri);
    if let Some(&cached) = self.cache.get(&key) {
      return cached;
    }
    let resolved = file_uri_to_path_with_roots(raw_uri, Some(self.allowed))
      .ok()
      .and_then(|p| {
        ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(
          self.allowed,
          self.ws,
          &p,
          self.protected,
        )
        .ok()
      })
      .and_then(|vp| graph.file_id_by_path(vp.rel_slash()));
    if self.cache.len() < MAX_URI_CACHE_ENTRIES {
      self.cache.insert(key, resolved);
    }
    resolved
  }
}

fn tier2_wait_budget(opts: &HarvestOptions) -> Duration {
  let base_ms = opts
    .wait_ready_ms
    .map_or(DEFAULT_COLD_WAIT_READY_MS, |ms| ms.min(MAX_GRAPH_WAIT_READY_MS));
  let budget = Duration::from_millis(base_ms);
  match opts.deadline {
    Some(at) => budget.min(at.saturating_duration_since(Instant::now())),
    None => budget,
  }
}

fn wait_for_tool_ready(sem: &kvor_core::SemanticFileHandle, opts: &HarvestOptions) {
  let budget = tier2_wait_budget(opts);
  let has_bg = sem.tool.has_background_indexing();
  let cold_grace = if has_bg && !budget.is_zero() {
    COLD_START_GRACE
  } else {
    Duration::ZERO
  };
  let settle = if has_bg && !budget.is_zero() {
    INDEXING_SETTLE_WINDOW
  } else {
    Duration::ZERO
  };
  if opts.emit_progress && !budget.is_zero() && (has_bg || sem.handle.has_active_progress()) {
    eprintln!(
      "[kvor graph] waiting for {} to finish indexing...",
      sem.tool.bin_name()
    );
  }
  let _ = sem.handle.wait_ready_settled(budget, cold_grace, settle);
}

fn tool_not_ready(sem: &kvor_core::SemanticFileHandle) -> bool {
  let bin = sem.tool.bin_name();
  sem
    .server_status
    .iter()
    .any(|s| s.tool == bin && !matches!(s.state, ServerState::Ready | ServerState::Indexing))
    || sem.handle.has_active_progress()
}

fn record_unvisited_staleness(
  graph: &CodeGraph,
  unvisited: &[DiscoveredFile],
  rem_added: &mut Vec<String>,
  rem_stale: &mut Vec<String>,
) {
  for df in unvisited {
    if graph.file_id_by_path(&df.rel_slash).is_none() {
      rem_added.push(df.rel_slash.clone());
    } else {
      rem_stale.push(df.rel_slash.clone());
    }
  }
}

fn try_with_compact_retry<T>(
  graph: &mut CodeGraph,
  mut op: impl FnMut(&mut CodeGraph) -> Result<T, GraphError>,
) -> Result<T, GraphError> {
  match op(graph) {
    Err(GraphError::LimitExceeded(_)) if graph.has_tombstones() => {
      graph.compact();
      op(graph)
    }
    other => other,
  }
}

fn collect_file_symbols(
  graph: &CodeGraph,
  file_id: NodeId,
) -> Vec<(NodeId, NodeKind, String, u32, u32, u32)> {
  graph
    .symbols_in_file(file_id)
    .filter_map(|sid| {
      let n = graph.node(sid)?;
      Some((
        sid,
        n.kind,
        graph.str_of(n.name).to_owned(),
        n.start_line,
        n.start_col,
        n.end_line,
      ))
    })
    .collect()
}

/// Runs two-tier incremental harvesting against `session` and updates `graph` in place.
///
/// # Errors
/// Returns [`SnapshotError`] if writing a checkpoint or final snapshot fails.
pub fn harvest_workspace(
  session: &WorkspaceSession,
  ws: &Path,
  graph: &mut CodeGraph,
  opts: &HarvestOptions,
) -> Result<HarvestReport, SnapshotError> {
  let mut hash_cache = FileHashCache::new();
  harvest_workspace_cached(session, ws, graph, opts, &mut hash_cache)
}

/// Same as [`harvest_workspace`], reusing `hash_cache` for racy-clean `(mtime, len)` hashing and
/// populating `report.remaining_staleness` without a second workspace walk.
///
/// # Errors
/// Returns [`SnapshotError`] if writing a checkpoint or final snapshot fails.
#[allow(clippy::too_many_lines)]
pub fn harvest_workspace_cached(
  session: &WorkspaceSession,
  ws: &Path,
  graph: &mut CodeGraph,
  opts: &HarvestOptions,
  hash_cache: &mut FileHashCache,
) -> Result<HarvestReport, SnapshotError> {
  let ws_id = WorkspaceId::from_canonical_dir(ws);
  let protected = session.protected_state_dirs();
  let allowed = session.allowed_roots();
  let max_edge_symbols = opts.max_edge_symbols.clamp(1, MAX_MAX_EDGE_SYMBOLS);
  let mut route_cache = SemanticRouteCache::new();
  let now_sys = SystemTime::now();

  let mut report = HarvestReport {
    workspace: ws.to_path_buf(),
    workspace_id: Some(ws_id.clone()),
    ..HarvestReport::default()
  };

  // Tier 1: Discover files, prune deleted (only when walk completed), re-index dirty files via documentSymbol.
  let max_visited = if opts.deadline.is_some() {
    MAX_STALENESS_VISITED_ENTRIES
  } else {
    MAX_DISCOVERY_VISITED_ENTRIES
  };
  let discovery = discover_workspace_files_bounded(ws, &protected, max_visited, opts.deadline);
  let discovered = discovery.files;
  report.discovered_files = discovered.len();
  if discovery.truncated {
    report.capped = true;
  }
  let discovered_set: HashSet<&str> = discovered.iter().map(|d| d.rel_slash.as_str()).collect();

  if !discovery.truncated {
    hash_cache.retain(|k, _| discovered_set.contains(k.as_str()));
    let deleted_ids: Vec<NodeId> = graph
      .files_iter()
      .filter(|m| !discovered_set.contains(graph.str_of(m.rel_path)))
      .map(|m| m.node_id)
      .collect();
    for fid in deleted_ids {
      if graph.invalidate_file(fid) {
        report.deleted_files += 1;
      }
    }
  }

  let mut hash_buf = vec![0u8; HASH_BUF_BYTES];
  let mut dirty_handled: HashSet<String> = HashSet::new();
  let mut rem_stale: Vec<String> = Vec::new();
  let mut rem_added: Vec<String> = Vec::new();
  let mut rem_truncated = discovery.truncated;
  let mut tier1_attempted = 0usize;
  let mut stop_tier2 = false;
  for (idx, df) in discovered.iter().enumerate() {
    if idx > 0 && idx.is_multiple_of(64) && opts.deadline.is_some_and(|at| Instant::now() >= at) {
      report.capped = true;
      stop_tier2 = true;
      rem_truncated = true;
      record_unvisited_staleness(graph, &discovered[idx..], &mut rem_added, &mut rem_stale);
      break;
    }
    let sha = match sha256_file_with_cache(
      &df.path,
      &df.rel_slash,
      df.stat_stamp,
      hash_cache,
      now_sys,
      opts.deadline,
      &mut hash_buf,
    ) {
      Ok(Some(s)) => s,
      Ok(None) => {
        report.capped = true;
        stop_tier2 = true;
        rem_truncated = true;
        record_unvisited_staleness(graph, &discovered[idx..], &mut rem_added, &mut rem_stale);
        break;
      }
      Err(e) => {
        hash_cache.remove(&df.rel_slash);
        rem_stale.push(df.rel_slash.clone());
        report.push_error(&format!("{}: hash failed ({})", df.rel_slash, e.kind()));
        continue;
      }
    };
    let existing_id = graph.file_id_by_path(&df.rel_slash);
    if let Some(fid) = existing_id
      && graph.file_meta(fid).is_some_and(|m| m.content_sha256 == sha)
    {
      report.unchanged_files += 1;
      continue;
    }

    if opts.max_dirty_files.is_some_and(|lim| dirty_handled.len() >= lim) {
      report.capped = true;
      rem_truncated = true;
      if existing_id.is_some() {
        rem_stale.push(df.rel_slash.clone());
      } else {
        rem_added.push(df.rel_slash.clone());
      }
      for unvisited in &discovered[idx + 1..] {
        if graph.file_id_by_path(&unvisited.rel_slash).is_none() {
          rem_added.push(unvisited.rel_slash.clone());
        }
      }
      break;
    }
    if tier1_attempted > 0 && opts.deadline.is_some_and(|at| Instant::now() >= at) {
      report.capped = true;
      stop_tier2 = true;
      rem_truncated = true;
      if existing_id.is_some() {
        rem_stale.push(df.rel_slash.clone());
      } else {
        rem_added.push(df.rel_slash.clone());
      }
      for unvisited in &discovered[idx + 1..] {
        if graph.file_id_by_path(&unvisited.rel_slash).is_none() {
          rem_added.push(unvisited.rel_slash.clone());
        } else {
          rem_stale.push(unvisited.rel_slash.clone());
        }
      }
      break;
    }
    if opts.max_dirty_files.is_some() {
      dirty_handled.insert(df.rel_slash.clone());
    }
    tier1_attempted += 1;
    // Tier 1 only needs syntactic documentSymbol; never block on background indexing.
    let call_opts = CallOptions { workspace: Some(ws), wait_ready_ms: Some(0) };

    let mut updated_in_graph = false;
    match session.acquire_semantic_handle_cached(ws, &df.path, call_opts, &mut route_cache) {
      Ok(SemanticHandleOutcome::UntrustedSkipped { skipped_untrusted, .. }) => {
        // Preserve existing cached file/symbols when trust gating prevents re-indexing.
        report.skipped_untrusted.extend(skipped_untrusted);
      }
      Ok(SemanticHandleOutcome::StackInactive { .. }) => {
        // Preserve existing cached file/symbols when stack is inactive.
        report.skipped_inactive_files += 1;
      }
      Ok(SemanticHandleOutcome::Ready(sem)) => {
        report.skipped_untrusted.extend(sem.skipped_untrusted.iter().copied());
        match sem.handle.document_symbols(sem.vp.file_uri()) {
          Ok(None) => {
            if let Some(fid) = existing_id {
              graph.invalidate_file(fid);
            }
            report.skipped_unsupported_files += 1;
          }
          Ok(Some(raw_syms)) => {
            let filtered = map_document_symbols(&raw_syms, &sem.buffer, sem.caps.position_encoding, sem.spec.lang);
            let was_modified = existing_id.is_some();
            if let Some(fid) = existing_id {
              graph.invalidate_file(fid);
            }
            match try_with_compact_retry(graph, |g| g.add_file(&df.rel_slash, sha, sem.spec.lang, false)) {
              Ok(mut file_id) => {
                updated_in_graph = true;
                let mut sym_limit_hit = false;
                for sym in &filtered {
                  let mut sym_res = graph.add_symbol(file_id, sym);
                  if matches!(sym_res, Err(GraphError::LimitExceeded(_))) && graph.has_tombstones() {
                    graph.compact();
                    if let Some(refreshed_fid) = graph.file_id_by_path(&df.rel_slash) {
                      file_id = refreshed_fid;
                      sym_res = graph.add_symbol(file_id, sym);
                    }
                  }
                  if let Err(err) = sym_res {
                    if matches!(err, GraphError::LimitExceeded(_)) {
                      report.capped = true;
                      sym_limit_hit = true;
                      break;
                    }
                    report.push_error(&format!("{}: {err}", df.rel_slash));
                  }
                }
                if was_modified {
                  report.modified_files += 1;
                } else {
                  report.added_files += 1;
                }
                if sym_limit_hit {
                  stop_tier2 = true;
                  rem_truncated = true;
                  break;
                }
              }
              Err(GraphError::LimitExceeded(_)) => {
                report.capped = true;
                stop_tier2 = true;
                rem_truncated = true;
                break;
              }
              Err(err) => {
                report.push_error(&format!("{}: {err}", df.rel_slash));
              }
            }
          }
          Err(err) => {
            report.push_error(&format!("{}: documentSymbol failed ({err})", df.rel_slash));
          }
        }
      }
      Err(KvorError::ToolNotInstalled { tool, .. }) => {
        // Preserve existing cached file/symbols when the tool is unavailable.
        report.skipped_missing_tools.insert(tool);
      }
      Err(err) => {
        report.push_error(&format!("{}: {err}", df.rel_slash));
      }
    }
    if !updated_in_graph {
      if existing_id.is_some() {
        rem_stale.push(df.rel_slash.clone());
      } else {
        rem_added.push(df.rel_slash.clone());
      }
    }
  }

  // Tier 2: Hydrate edges for dirty files (using rel_paths so compaction/checkpointing never invalidates queue).
  let scopes = normalize_scopes(ws, &opts.scope);
  let dirty_paths: Vec<String> = graph
    .files_iter()
    .filter(|m| !m.edges_hydrated)
    .map(|m| graph.str_of(m.rel_path).to_owned())
    .filter(|rel| matches_scope(rel, scopes.as_deref()))
    .collect();
  let dirty_total = dirty_paths.len();

  let mut uri_resolver = UriResolver::new(&allowed, ws, &protected);
  let mut waited_handles: HashSet<u64> = HashSet::new();
  let mut tier2_indexing_routes: HashSet<(ToolId, PathBuf)> = HashSet::new();
  let mut since_checkpoint_files = 0usize;
  let mut last_checkpoint_at = Instant::now();
  let mut printed_progress = false;

  for (file_idx, rel_path) in dirty_paths.iter().enumerate() {
    if stop_tier2 {
      break;
    }
    if opts.deadline.is_some_and(|at| Instant::now() >= at)
      || (!opts.full && report.hydrated_symbols >= max_edge_symbols)
    {
      report.capped = true;
      break;
    }
    if let Some(lim) = opts.max_dirty_files
      && !dirty_handled.contains(rel_path)
    {
      if dirty_handled.len() >= lim {
        report.capped = true;
        continue;
      }
      dirty_handled.insert(rel_path.clone());
    }
    let Some(mut file_id) = graph.file_id_by_path(rel_path) else {
      continue;
    };
    let mut symbols = collect_file_symbols(graph, file_id);

    if symbols.is_empty() {
      graph.set_file_hydrated(file_id, true);
      report.hydrated_files += 1;
      since_checkpoint_files += 1;
    } else {
      let abs_path = ws.join(rel_path);
      if !tier2_indexing_routes.is_empty()
        && let Some((spec, _)) = route_path(&abs_path)
        && let Some(parent_dir) = abs_path.parent()
        && spec.semantic.iter().any(|&t| {
          route_cache
            .cached_subroot(parent_dir, t)
            .is_some_and(|sr| tier2_indexing_routes.contains(&(t, sr.to_path_buf())))
        })
      {
        continue;
      }
      let call_opts = CallOptions { workspace: Some(ws), wait_ready_ms: Some(0) };
      let file_complete = match session.acquire_semantic_handle_cached(ws, &abs_path, call_opts, &mut route_cache) {
        Ok(SemanticHandleOutcome::Ready(sem)) => {
          let route_key = (sem.tool, sem.handle.workspace_dir().to_path_buf());
          if tier2_indexing_routes.contains(&route_key) {
            false
          } else {
            let hid = sem.handle.handle_id();
            if !waited_handles.contains(&hid) {
              let needs_wait = sem.handle.has_active_progress()
                || !sem.handle.has_completed_initial_wait();
              waited_handles.insert(hid);
              if needs_wait {
                wait_for_tool_ready(&sem, opts);
              }
            }
            if sem.handle.has_active_progress() {
              if tier2_indexing_routes.insert(route_key) {
                report.push_error(&format!(
                  "{}: {} is still indexing (not ready); edges not cached",
                  sem.vp.rel_slash(),
                  sem.tool.bin_name()
                ));
              }
              false
            } else {
              report.skipped_untrusted.extend(sem.skipped_untrusted.iter().copied());
              let mut start_sym_idx = 0usize;
              let mut compact_retried = false;
              let mut acc_complete = true;
              let ok = loop {
                match hydrate_file_symbols(
                  &sem,
                  file_id,
                  &symbols,
                  start_sym_idx,
                  acc_complete,
                  graph,
                  &mut uri_resolver,
                  opts,
                  max_edge_symbols,
                  &mut report,
                  &mut stop_tier2,
                ) {
                  HydrateOutcome::Complete => break true,
                  HydrateOutcome::Incomplete => break false,
                  HydrateOutcome::CompactAndRetry { at_sym_idx, complete_so_far }
                    if !compact_retried && graph.has_tombstones() =>
                  {
                    compact_retried = true;
                    acc_complete = complete_so_far;
                    start_sym_idx = at_sym_idx;
                    graph.compact();
                    uri_resolver.clear_cache();
                    let Some(new_fid) = graph.file_id_by_path(rel_path) else {
                      break false;
                    };
                    file_id = new_fid;
                    symbols = collect_file_symbols(graph, file_id);
                  }
                  HydrateOutcome::CompactAndRetry { .. } => {
                    report.capped = true;
                    stop_tier2 = true;
                    break false;
                  }
                }
              };
              if !ok && tool_not_ready(&sem) {
                tier2_indexing_routes.insert(route_key);
              }
              ok
            }
          }
        }
        Ok(SemanticHandleOutcome::UntrustedSkipped { skipped_untrusted, .. }) => {
          report.skipped_untrusted.extend(skipped_untrusted);
          false
        }
        Ok(SemanticHandleOutcome::StackInactive { .. }) => {
          report.skipped_inactive_files += 1;
          false
        }
        Err(KvorError::ToolNotInstalled { tool, .. }) => {
          report.skipped_missing_tools.insert(tool);
          false
        }
        Err(err) => {
          report.push_error(&format!("{rel_path}: {err}"));
          false
        }
      };

      if file_complete {
        graph.set_file_hydrated(file_id, true);
        report.hydrated_files += 1;
        since_checkpoint_files += 1;
      }
    }

    if opts.full {
      if opts.emit_progress {
        eprint!(
          "\r[kvor graph] {}/{} files ({} hydrated, {} syms, {} edges)",
          file_idx + 1,
          dirty_total,
          report.hydrated_files,
          report.hydrated_symbols,
          graph.edge_count()
        );
        printed_progress = true;
      }
      if let Some(snap_path) = opts.snapshot_path.as_deref()
        && since_checkpoint_files > 0
        && last_checkpoint_at.elapsed() >= opts.checkpoint_interval
      {
        if save_snapshot_reporting_compaction(snap_path, &ws_id, graph, now_unix_secs())? {
          uri_resolver.clear_cache();
        }
        since_checkpoint_files = 0;
        last_checkpoint_at = Instant::now();
        report.checkpoints_written += 1;
      }
    }
  }

  if printed_progress {
    eprintln!();
  }

  rem_stale.sort();
  rem_added.sort();
  let stale_file_count = rem_stale.len() + rem_added.len();
  report.remaining_staleness = Some(StalenessReport {
    stale_file_count,
    stale_files: rem_stale,
    added_files: rem_added,
    deleted_files: Vec::new(),
    truncated: rem_truncated,
  });

  report.dirty_files_remaining = graph.files_iter().filter(|m| !m.edges_hydrated).count();
  report.total_files = graph.file_count();
  report.total_nodes = graph.node_count();
  report.total_edges = graph.edge_count();

  if let Some(snap_path) = opts.snapshot_path.as_deref() {
    let snap_meta = fs::symlink_metadata(snap_path).ok();
    let snap_present = snap_meta.is_some();
    let snap_is_symlink = snap_meta.is_some_and(|m| m.file_type().is_symlink());
    let skip_empty_untrusted =
      !snap_present && graph.file_count() == 0 && !report.skipped_untrusted.is_empty();
    let force_purge_empty =
      opts.force && report.skipped_untrusted.is_empty() && snap_present;
    let changed = report.added_files > 0
      || report.modified_files > 0
      || report.deleted_files > 0
      || report.hydrated_files > 0
      || graph.has_tombstones()
      || !snap_present
      || snap_is_symlink
      || force_purge_empty;
    if changed && !skip_empty_untrusted {
      save_snapshot(snap_path, &ws_id, graph, now_unix_secs())?;
      report.checkpoints_written += 1;
    }
  }

  Ok(report)
}

enum EdgeRecordResult {
  Ok,
  Err,
  LimitHit,
}

fn record_call_hierarchy_edges(
  sym_id: NodeId,
  file_id: NodeId,
  outgoing: Vec<kvor_lsp::LspOutgoingCall>,
  incoming: Vec<kvor_lsp::LspIncomingCall>,
  graph: &mut CodeGraph,
  uri_resolver: &mut UriResolver<'_>,
  report: &mut HarvestReport,
) -> EdgeRecordResult {
  let mut result = EdgeRecordResult::Ok;
  for oc in outgoing {
    let Some(target_file_id) = uri_resolver.resolve(graph, &oc.uri) else {
      continue;
    };
    let target_line = oc.selection_range.start.line.saturating_add(1);
    let target_col = oc.selection_range.start.character.saturating_add(1);
    graph.ensure_file_symbol_index(target_file_id);
    let target_node = graph
      .find_symbol_in_file(target_file_id, &oc.name, target_line)
      .or_else(|| graph.enclosing_symbol(target_file_id, target_line, target_col))
      .unwrap_or(target_file_id);
    if let Err(err) = graph.add_edge(sym_id, target_node, EdgeKind::Calls { site_count: 1 }, file_id) {
      if matches!(err, GraphError::LimitExceeded(_)) {
        return EdgeRecordResult::LimitHit;
      }
      report.push_error(&format!("edge add failed: {err}"));
      result = EdgeRecordResult::Err;
    }
  }
  for ic in incoming {
    let Some(caller_file_id) = uri_resolver.resolve(graph, &ic.uri) else {
      continue;
    };
    let caller_range = ic.call_site.unwrap_or(ic.selection_range);
    let caller_line = ic.selection_range.start.line.saturating_add(1);
    let site_line = caller_range.start.line.saturating_add(1);
    let site_col = caller_range.start.character.saturating_add(1);
    graph.ensure_file_symbol_index(caller_file_id);
    let caller_node = graph
      .find_symbol_in_file(caller_file_id, &ic.name, caller_line)
      .or_else(|| graph.enclosing_symbol(caller_file_id, site_line, site_col))
      .unwrap_or(caller_file_id);
    // INVARIANT: attribute incoming call edge to the caller's file (`caller_file_id`).
    if let Err(err) = graph.add_edge(caller_node, sym_id, EdgeKind::Calls { site_count: 1 }, caller_file_id) {
      if matches!(err, GraphError::LimitExceeded(_)) {
        return EdgeRecordResult::LimitHit;
      }
      report.push_error(&format!("edge add failed: {err}"));
      result = EdgeRecordResult::Err;
    }
  }
  result
}

fn record_reference_edges(
  sym_id: NodeId,
  file_id: NodeId,
  sem: &kvor_core::SemanticFileHandle,
  locs: Vec<kvor_lsp::LspLocation>,
  graph: &mut CodeGraph,
  uri_resolver: &mut UriResolver<'_>,
  report: &mut HarvestReport,
) -> EdgeRecordResult {
  let mut counts: BTreeMap<(NodeId, NodeId), u32> = BTreeMap::new();
  for loc in locs {
    let Some(ref_file_id) = uri_resolver.resolve(graph, &loc.uri) else {
      continue;
    };
    let (ref_line, ref_col) = if ref_file_id == file_id {
      lsp_to_utf8_line_col(&sem.buffer, loc.range.start, sem.caps.position_encoding)
    } else {
      (
        loc.range.start.line.saturating_add(1),
        loc.range.start.character.saturating_add(1),
      )
    };
    graph.ensure_file_symbol_index(ref_file_id);
    let from_node = graph
      .enclosing_symbol(ref_file_id, ref_line, ref_col)
      .unwrap_or(ref_file_id);
    let slot = counts.entry((from_node, ref_file_id)).or_insert(0);
    *slot = slot.saturating_add(1);
  }
  let mut result = EdgeRecordResult::Ok;
  for ((from_node, ref_file_id), site_count) in counts {
    // INVARIANT: attribute reference edge to `ref_file_id` (`loc.uri`).
    if let Err(err) = graph.add_edge(
      from_node,
      sym_id,
      EdgeKind::References { site_count: site_count.max(1) },
      ref_file_id,
    ) {
      if matches!(err, GraphError::LimitExceeded(_)) {
        return EdgeRecordResult::LimitHit;
      }
      report.push_error(&format!("ref edge add failed: {err}"));
      result = EdgeRecordResult::Err;
    }
  }
  result
}

enum HydrateOutcome {
  Complete,
  Incomplete,
  CompactAndRetry { at_sym_idx: usize, complete_so_far: bool },
}

enum CallHierarchyOutcome {
  Used { complete: bool },
  FallbackToRefs,
  LimitHit,
  DeadlineHit,
}

#[allow(clippy::too_many_arguments)]
fn try_hydrate_call_hierarchy(
  sem: &kvor_core::SemanticFileHandle,
  file_id: NodeId,
  sym_id: NodeId,
  name: &str,
  pos: LspPosition,
  graph: &mut CodeGraph,
  uri_resolver: &mut UriResolver<'_>,
  deadline: Option<Instant>,
  report: &mut HarvestReport,
) -> CallHierarchyOutcome {
  let uri = sem.vp.file_uri();
  let deadline_hit = || deadline.is_some_and(|at| Instant::now() >= at);
  let item = match sem.handle.prepare_call_hierarchy(uri, pos) {
    Ok(Some(Some(item))) => item,
    Ok(Some(None) | None) => return CallHierarchyOutcome::FallbackToRefs,
    Err(err) => {
      report.push_error(&format!("{name}: prepareCallHierarchy failed ({err})"));
      return CallHierarchyOutcome::Used { complete: false };
    }
  };
  if deadline_hit() {
    return CallHierarchyOutcome::DeadlineHit;
  }
  // Evaluate outgoing calls first; skip incoming calls on Err or Ok(None).
  let outgoing = match sem.handle.outgoing_calls_for_item(item.clone()) {
    Ok(Some(outgoing)) => outgoing,
    Ok(None) => return CallHierarchyOutcome::FallbackToRefs,
    Err(err) => {
      report.push_error(&format!("{name}: callHierarchy failed ({err})"));
      return CallHierarchyOutcome::Used { complete: false };
    }
  };
  if deadline_hit() {
    return CallHierarchyOutcome::DeadlineHit;
  }
  match sem.handle.incoming_calls_for_item(item) {
    Ok(Some(incoming)) => {
      match record_call_hierarchy_edges(sym_id, file_id, outgoing, incoming, graph, uri_resolver, report) {
        EdgeRecordResult::Ok => CallHierarchyOutcome::Used { complete: true },
        EdgeRecordResult::Err => CallHierarchyOutcome::Used { complete: false },
        EdgeRecordResult::LimitHit => CallHierarchyOutcome::LimitHit,
      }
    }
    Ok(None) => CallHierarchyOutcome::FallbackToRefs,
    Err(err) => {
      report.push_error(&format!("{name}: callHierarchy failed ({err})"));
      CallHierarchyOutcome::Used { complete: false }
    }
  }
}

#[allow(clippy::too_many_arguments)]
fn hydrate_file_symbols(
  sem: &kvor_core::SemanticFileHandle,
  file_id: NodeId,
  symbols: &[(NodeId, NodeKind, String, u32, u32, u32)],
  start_sym_idx: usize,
  initial_complete: bool,
  graph: &mut CodeGraph,
  uri_resolver: &mut UriResolver<'_>,
  opts: &HarvestOptions,
  max_edge_symbols: usize,
  report: &mut HarvestReport,
  stop_tier2: &mut bool,
) -> HydrateOutcome {
  let uri = sem.vp.file_uri();
  let enc = sem.caps.position_encoding;
  let deadline_hit = || opts.deadline.is_some_and(|at| Instant::now() >= at);
  if tool_not_ready(sem) {
    report.push_error(&format!(
      "{}: {} is still indexing (not ready); edges not cached",
      sem.vp.rel_slash(),
      sem.tool.bin_name()
    ));
    return HydrateOutcome::Incomplete;
  }
  let mut file_complete = initial_complete;

  for (sym_idx, (sym_id, kind, name, start_line, start_col, end_line)) in
    symbols.iter().enumerate().skip(start_sym_idx)
  {
    if deadline_hit() || (!opts.full && report.hydrated_symbols >= max_edge_symbols) {
      report.capped = true;
      *stop_tier2 = true;
      return HydrateOutcome::Incomplete;
    }
    let pos = resolve_symbol_lsp_pos(
      &sem.buffer,
      enc,
      sem.spec.lang,
      name,
      *start_line,
      *start_col,
      *end_line,
    );
    let mut used_call_hierarchy = false;

    if *kind == NodeKind::Function && sem.caps.call_hierarchy_provider {
      match try_hydrate_call_hierarchy(
        sem,
        file_id,
        *sym_id,
        name,
        pos,
        graph,
        uri_resolver,
        opts.deadline,
        report,
      ) {
        CallHierarchyOutcome::Used { complete } => {
          used_call_hierarchy = true;
          file_complete &= complete;
        }
        CallHierarchyOutcome::FallbackToRefs => {}
        CallHierarchyOutcome::LimitHit => {
          return HydrateOutcome::CompactAndRetry {
            at_sym_idx: sym_idx,
            complete_so_far: file_complete,
          };
        }
        CallHierarchyOutcome::DeadlineHit => {
          report.capped = true;
          *stop_tier2 = true;
          return HydrateOutcome::Incomplete;
        }
      }
    }

    if !used_call_hierarchy && sem.caps.references_provider {
      if deadline_hit() {
        report.capped = true;
        *stop_tier2 = true;
        return HydrateOutcome::Incomplete;
      }
      match sem.handle.references(uri, pos) {
        Ok(locs) => {
          match record_reference_edges(*sym_id, file_id, sem, locs, graph, uri_resolver, report) {
            EdgeRecordResult::Ok => {}
            EdgeRecordResult::Err => file_complete = false,
            EdgeRecordResult::LimitHit => {
              return HydrateOutcome::CompactAndRetry {
                at_sym_idx: sym_idx,
                complete_so_far: file_complete,
              };
            }
          }
        }
        Err(err) => {
          report.push_error(&format!("{name}: references failed ({err})"));
          file_complete = false;
        }
      }
    }

    report.hydrated_symbols += 1;
  }

  if file_complete && tool_not_ready(sem) {
    report.push_error(&format!(
      "{}: {} is still indexing (not ready); edges not cached",
      sem.vp.rel_slash(),
      sem.tool.bin_name()
    ));
    return HydrateOutcome::Incomplete;
  }

  if file_complete { HydrateOutcome::Complete } else { HydrateOutcome::Incomplete }
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_core::{CustomSpawner, TrustPolicy, path_to_file_uri};
  use kvor_json::{JsonValue, obj, rpc_response_ok};
  use kvor_lsp::{LspServerHandle, LspSpawnConfig};
  use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
  use std::io::{BufReader, BufWriter, Cursor, Write};
  use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex, mpsc};
  use std::thread;
  use std::time::{SystemTime, UNIX_EPOCH};

  static SEQ: AtomicU64 = AtomicU64::new(1);

  struct TmpWs(PathBuf);
  impl TmpWs {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let dir = std::env::temp_dir().join(format!(
        "kv-harvest-{tag}-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
      ));
      fs::create_dir_all(&dir)?;
      Ok(Self(dir))
    }
  }
  impl Drop for TmpWs {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
  impl Read for ChR {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      loop {
        let n = self.1.read(buf)?;
        if n > 0 {
          return Ok(n);
        }
        let Ok(chunk) = self.0.recv() else {
          return Ok(0);
        };
        if chunk.is_empty() {
          return Ok(0);
        }
        self.1 = Cursor::new(chunk);
      }
    }
  }
  struct ChW(mpsc::Sender<Vec<u8>>);
  impl Write for ChW {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
      let _ = self.0.send(buf.to_vec());
      Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  fn range_json(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
    obj([
      ("start", obj([("line", sl.into()), ("character", sc.into())])),
      ("end", obj([("line", el.into()), ("character", ec.into())])),
    ])
  }

  #[allow(clippy::too_many_lines)]
  fn make_mock_spawner(
    a_calls_b: Arc<AtomicBool>,
    use_references_fallback: bool,
    uri_a: String,
    uri_b: String,
  ) -> Arc<CustomSpawner> {
    Arc::new(move |tool, subroot, ext| {
      if tool != kvor_core::ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let flag = Arc::clone(&a_calls_b);
      let ua = uri_a.clone();
      let ub = uri_b.clone();
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            continue;
          };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", (!use_references_fallback).into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
            }
            "textDocument/documentSymbol" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let syms = if norm_uri(doc_uri) == norm_uri(&ua) {
                JsonValue::Array(vec![obj([
                  ("name", "caller".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 2, 1)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              } else {
                JsonValue::Array(vec![obj([
                  ("name", "target".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 0, 18)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/prepareCallHierarchy" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_b = norm_uri(doc_uri) == norm_uri(&ub);
              let item = obj([
                ("name", if is_b { "target" } else { "caller" }.into()),
                ("kind", 12u32.into()),
                ("uri", if is_b { ub.as_str() } else { ua.as_str() }.into()),
                ("range", range_json(0, 0, 0, 15)),
                ("selectionRange", range_json(0, 7, 0, 13)),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
            "callHierarchy/incomingCalls" => {
              let name = msg
                .get("params")
                .and_then(|p| p.get("item"))
                .and_then(|i| i.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let calls = if name == "target" && flag.load(Ordering::SeqCst) {
                vec![obj([
                  (
                    "from",
                    obj([
                      ("name", "caller".into()),
                      ("kind", 12u32.into()),
                      ("uri", ua.as_str().into()),
                      ("range", range_json(0, 0, 2, 1)),
                      ("selectionRange", range_json(0, 7, 0, 13)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)])),
                ])]
              } else {
                Vec::new()
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
            }
            "callHierarchy/outgoingCalls" => {
              // Intentionally return empty outgoing calls so edge discovery relies purely on incomingCalls(target)!
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "textDocument/references" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let locs = if norm_uri(doc_uri) == norm_uri(&ub) && flag.load(Ordering::SeqCst) {
                vec![obj([("uri", ua.as_str().into()), ("range", range_json(1, 2, 1, 8))])]
              } else {
                Vec::new()
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(locs)), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    })
  }

  #[test]
  fn ghost_edge_regression_for_incoming_calls_and_references_fallback() -> Result<(), Box<dyn std::error::Error>> {
    for use_refs in [false, true] {
      let tmp = TmpWs::new(if use_refs { "ghost-ref" } else { "ghost-ch" })?;
      let ws_raw = tmp.0.join("repo");
      fs::create_dir_all(ws_raw.join("src"))?;
      fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")?;
      let file_a = ws_raw.join("src/a.rs");
      let file_b = ws_raw.join("src/b.rs");
      fs::write(&file_a, "pub fn caller() {\n  target();\n}\n")?;
      fs::write(&file_b, "pub fn target() {}\n")?;
      let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
      let canon_a = strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?);
      let canon_b = strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?);
      let uri_a = path_to_file_uri(&canon_a)?;
      let uri_b = path_to_file_uri(&canon_b)?;
      let allowed = AllowedRoots::new([&canon_ws])?;
      let flag = Arc::new(AtomicBool::new(true));
      let trust = TrustPolicy::for_cli_root(&canon_ws)?;
      let session = WorkspaceSession::with_spawner(
        allowed,
        &canon_ws,
        make_mock_spawner(Arc::clone(&flag), use_refs, uri_a, uri_b),
        64 * 1024 * 1024,
      )?
      .with_trust_policy(trust);

      let mut graph = CodeGraph::new();
      let opts = HarvestOptions::default();
      harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
      let edge_count_before = graph
        .live_edges()
        .filter(|(_, e)| e.kind != EdgeKind::Defines)
        .count();
      assert_eq!(edge_count_before, 1, "expected A -> B edge (use_refs={use_refs})");

      // Edit A to remove call to B::target (B is untouched!).
      flag.store(false, Ordering::SeqCst);
      fs::write(&file_a, "pub fn caller() {\n  // removed\n}\n")?;
      harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
      let edge_count_after = graph
        .live_edges()
        .filter(|(_, e)| e.kind != EdgeKind::Defines)
        .count();
      assert_eq!(edge_count_after, 0, "ghost edge survived edit to A (use_refs={use_refs})");
      session.shutdown();
    }
    Ok(())
  }

  #[test]
  fn untrusted_workspace_skips_gated_lsp_and_reports_tool() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("untrusted")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"u\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws_raw.join("src/lib.rs"), "pub fn secret() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let spawned_tools = Arc::new(Mutex::new(Vec::new()));
    let spawned_tools_c = Arc::clone(&spawned_tools);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, _, ext| {
      if tool != kvor_core::ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      spawned_tools_c.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(tool);
      Err(KvorError::Busy("should not spawn".into()))
    });
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::untrusted());

    let mut graph = CodeGraph::new();
    let rep = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
    assert!(!spawned_tools.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&kvor_core::ToolId::RustAnalyzer));
    assert!(rep.skipped_untrusted.contains("rust-analyzer"));
    assert_eq!(graph.file_count(), 0);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn full_mode_checkpoints_and_resumes_hydrated_files() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("resume")?;
    let ws_raw = tmp.0.join("repo");
    let kvor_dir = tmp.0.join("kvor");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    fs::write(&file_a, "pub fn caller() {}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let canon_a = strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?);
    let canon_b = strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?);
    let allowed = AllowedRoots::new([&canon_ws])?;
    let session = WorkspaceSession::with_spawner(
      allowed,
      &canon_ws,
      make_mock_spawner(
        Arc::new(AtomicBool::new(false)),
        false,
        path_to_file_uri(&canon_a)?,
        path_to_file_uri(&canon_b)?,
      ),
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
    let snap_path = crate::storage::snapshot_path(&kvor_dir, &ws_id);
    let mut graph = CodeGraph::new();
    let opts = HarvestOptions {
      full: true,
      snapshot_path: Some(snap_path.clone()),
      checkpoint_files: 1,
      checkpoint_interval: Duration::from_secs(60),
      emit_progress: false,
      ..HarvestOptions::default()
    };
    let rep1 = harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
    assert_eq!(rep1.hydrated_files, 2);
    assert!(rep1.checkpoints_written >= 1);
    assert!(snap_path.exists());

    // Reload checkpoint and re-run --full: already-hydrated files are skipped.
    let mut loaded = crate::storage::load_snapshot(&snap_path, Some(&ws_id))?.graph;
    let rep2 = harvest_workspace(&session, &canon_ws, &mut loaded, &opts)?;
    assert_eq!(rep2.unchanged_files, 2);
    assert_eq!(rep2.hydrated_files, 0);
    assert_eq!(rep2.dirty_files_remaining, 0);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn max_dirty_files_caps_tier1_and_still_hydrates_added_batch() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("dirty-cap")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"cap\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    let file_c = ws_raw.join("src/c.rs");
    fs::write(&file_a, "pub fn caller() {}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    fs::write(&file_c, "pub fn extra() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let canon_a = strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?);
    let canon_b = strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?);
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      make_mock_spawner(
        Arc::new(AtomicBool::new(false)),
        false,
        path_to_file_uri(&canon_a)?,
        path_to_file_uri(&canon_b)?,
      ),
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let mut graph = CodeGraph::new();
    let opts = HarvestOptions {
      max_dirty_files: Some(3),
      ..HarvestOptions::default()
    };
    // Discovered lexically: Cargo.toml (missing taplo), src/a.rs, src/b.rs, src/c.rs.
    let rep1 = harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
    assert_eq!(rep1.added_files, 2);
    assert_eq!(rep1.hydrated_files, 2);
    assert!(rep1.capped);
    assert_eq!(graph.file_count(), 2);

    let rep2 = harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
    assert_eq!(rep2.unchanged_files, 2);
    assert_eq!(rep2.added_files, 1);
    assert_eq!(rep2.hydrated_files, 1);
    assert!(!rep2.capped);
    assert_eq!(graph.file_count(), 3);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn max_dirty_files_shares_budget_across_tier1_and_tier2() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("shared-cap")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    let file_u1 = ws_raw.join("src/u1.rs");
    let file_u2 = ws_raw.join("src/u2.rs");
    let file_new = ws_raw.join("src/n1.rs");
    let b_u1 = b"pub fn u1() {}\n";
    let b_u2 = b"pub fn u2() {}\n";
    fs::write(&file_u1, b_u1)?;
    fs::write(&file_u2, b_u2)?;
    fs::write(&file_new, b"pub fn n1() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      make_mock_spawner(
        Arc::new(AtomicBool::new(false)),
        false,
        path_to_file_uri(&canon_ws.join("src/u1.rs"))?,
        path_to_file_uri(&canon_ws.join("src/u2.rs"))?,
      ),
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    // Pre-populate two unhydrated files; add 1 new file on disk -> budget 2 handles n1 + 1 unhydrated (not 1 + 2).
    let mut graph = CodeGraph::new();
    let fu1 = graph.add_file("src/u1.rs", kvor_hash::sha256_bytes(b_u1), "rust", false)?;
    let fu2 = graph.add_file("src/u2.rs", kvor_hash::sha256_bytes(b_u2), "rust", false)?;
    let sym = |name: &str| SymbolInput {
      kind: NodeKind::Function,
      name: name.to_owned(),
      container: None,
      start_line: 1,
      start_col: 1,
      end_line: 1,
      end_col: 10,
      lang: "rust".to_owned(),
    };
    graph.add_symbol(fu1, &sym("u1"))?;
    graph.add_symbol(fu2, &sym("u2"))?;

    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        max_dirty_files: Some(2),
        ..HarvestOptions::default()
      },
    )?;
    assert_eq!(rep.added_files, 1);
    assert_eq!(rep.hydrated_files, 2);
    assert_eq!(rep.dirty_files_remaining, 1);
    assert!(rep.capped);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn resolve_symbol_lsp_pos_skips_doc_comments_and_attributes() {
    let rust_src = "\
/// Line 1 doc comment about compute_score.
/// Line 2 doc comment.
/// Line 3 doc comment.
/// Line 4 doc comment.
/// Line 5 doc comment.
/// Line 6 doc comment.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_score(x: i32) -> i32 {
  x
}
";
    let buf = TextBuffer::new(rust_src);
    let pos_u8 = resolve_symbol_lsp_pos(&buf, PositionEncoding::Utf8, "rust", "compute_score", 1, 1, 11);
    assert_eq!(pos_u8, LspPosition { line: 8, character: 7 });
    let pos_u16 = resolve_symbol_lsp_pos(&buf, PositionEncoding::Utf16, "rust", "compute_score", 1, 1, 11);
    assert_eq!(pos_u16, LspPosition { line: 8, character: 7 });

    // Inline attribute on same line as declaration, plus block doc comment mentioning name.
    let rust_inline = "\
/** Block doc mentioning inline_fn.
 * Continuation line.
 */
#[allow(inline_fn)]
#[inline] pub fn inline_fn() {}
";
    let inline_buf = TextBuffer::new(rust_inline);
    let inline_pos = resolve_symbol_lsp_pos(&inline_buf, PositionEncoding::Utf8, "rust", "inline_fn", 1, 1, 5);
    assert_eq!(inline_pos, LspPosition { line: 4, character: 17 });

    // Multi-line attribute whose inner token matches the symbol name.
    let rust_multiline_attr = "\
#[cfg_attr(
  feature = \"x\",
  allow(attr_fn)
)]
pub fn attr_fn() {}
";
    let attr_buf = TextBuffer::new(rust_multiline_attr);
    let attr_pos = resolve_symbol_lsp_pos(&attr_buf, PositionEncoding::Utf8, "rust", "attr_fn", 1, 1, 5);
    assert_eq!(attr_pos, LspPosition { line: 4, character: 7 });

    // Nested Rust block comment and multi-line attribute string containing `]` and symbol name.
    let nested_src = "/* a /* b */ sym */ pub fn sym() {}\n";
    let nested_buf = TextBuffer::new(nested_src);
    assert_eq!(
      resolve_symbol_lsp_pos(&nested_buf, PositionEncoding::Utf8, "rust", "sym", 1, 1, 1),
      LspPosition { line: 0, character: 27 }
    );
    let attr_str_src = "#[doc = \"a\n] attr_str\nb\"]\npub fn attr_str() {}\n";
    let attr_str_buf = TextBuffer::new(attr_str_src);
    assert_eq!(
      resolve_symbol_lsp_pos(&attr_str_buf, PositionEncoding::Utf8, "rust", "attr_str", 1, 1, 4),
      LspPosition { line: 3, character: 7 }
    );

    // Python comment + decorator skipped; JS/TS private field `#secret` preserved.
    let py_src = "# helper py_fn\n@dec(\"py_fn\")\ndef py_fn():\n  pass\n";
    let py_buf = TextBuffer::new(py_src);
    assert_eq!(
      resolve_symbol_lsp_pos(&py_buf, PositionEncoding::Utf8, "python", "py_fn", 1, 1, 4),
      LspPosition { line: 2, character: 4 }
    );
    let ts_src = "class C {\n  #secret = 1;\n}\n";
    let ts_buf = TextBuffer::new(ts_src);
    assert_eq!(
      resolve_symbol_lsp_pos(&ts_buf, PositionEncoding::Utf8, "typescript", "#secret", 2, 1, 2),
      LspPosition { line: 1, character: 2 }
    );
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn indexing_server_does_not_cache_edges_hydrated_and_recovers_when_ready() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;

    let tmp = TmpWs::new("indexing")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"idx\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    fs::write(&file_a, "pub fn caller() {\n  target();\n}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?))?;
    let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?))?;

    let s2c_injector: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let s2c_injector_c = Arc::clone(&s2c_injector);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      *s2c_injector_c.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(s2c_tx.clone());
      let ua = uri_a.clone();
      let ub = uri_b.clone();
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            continue;
          };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", true.into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
            }
            "textDocument/documentSymbol" => {
              write_content_length_frame(
                &mut sw,
                &rpc_notification(
                  "$/progress",
                  obj([
                    ("token", "idx-1".into()),
                    ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())])),
                  ]),
                ),
                &mut wb,
              )?;
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let syms = if norm_uri(doc_uri) == norm_uri(&ua) {
                JsonValue::Array(vec![obj([
                  ("name", "caller".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 2, 1)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              } else {
                JsonValue::Array(vec![obj([
                  ("name", "target".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 0, 18)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/prepareCallHierarchy" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_b = norm_uri(doc_uri) == norm_uri(&ub);
              let item = obj([
                ("name", if is_b { "target" } else { "caller" }.into()),
                ("kind", 12u32.into()),
                ("uri", if is_b { ub.as_str() } else { ua.as_str() }.into()),
                ("range", range_json(0, 0, 0, 15)),
                ("selectionRange", range_json(0, 7, 0, 13)),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
            "callHierarchy/incomingCalls" => {
              let name = msg
                .get("params")
                .and_then(|p| p.get("item"))
                .and_then(|i| i.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let calls = if name == "target" {
                vec![obj([
                  (
                    "from",
                    obj([
                      ("name", "caller".into()),
                      ("kind", 12u32.into()),
                      ("uri", ua.as_str().into()),
                      ("range", range_json(0, 0, 2, 1)),
                      ("selectionRange", range_json(0, 7, 0, 13)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)])),
                ])]
              } else {
                Vec::new()
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
            }
            "callHierarchy/outgoingCalls" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    });

    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let mut graph = CodeGraph::new();
    let opts = HarvestOptions {
      wait_ready_ms: Some(100),
      ..HarvestOptions::default()
    };
    let rep1 = harvest_workspace(&session, &canon_ws, &mut graph, &opts)?;
    assert_eq!(rep1.added_files, 2);
    assert_eq!(rep1.hydrated_files, 0);
    assert_eq!(rep1.dirty_files_remaining, 2);
    assert!(rep1.errors.iter().any(|e| e.contains("indexing")));
    assert!(graph.files_iter().all(|m| !m.edges_hydrated));

    // Finish background indexing and re-run: dirty files should hydrate cleanly.
    let tx = s2c_injector
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
      .take()
      .ok_or("missing mock sender")?;
    let mut end_frame = Vec::new();
    let mut scratch = Vec::new();
    write_content_length_frame(
      &mut end_frame,
      &rpc_notification(
        "$/progress",
        obj([("token", "idx-1".into()), ("value", obj([("kind", "end".into())]))]),
      ),
      &mut scratch,
    )?;
    tx.send(end_frame)?;
    drop(tx);

    let rep2 = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        wait_ready_ms: Some(1_000),
        ..HarvestOptions::default()
      },
    )?;
    assert_eq!(rep2.hydrated_files, 2);
    assert_eq!(rep2.dirty_files_remaining, 0);
    assert!(graph.files_iter().all(|m| m.edges_hydrated));
    let call_edges = graph.live_edges().filter(|(_, e)| e.kind != EdgeKind::Defines).count();
    assert_eq!(call_edges, 1);
    session.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn multi_tool_route_skips_rewait_and_tier2_while_primary_indexing() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;

    let tmp = TmpWs::new("multi-idx")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("pyproject.toml"), "[project]\nname = \"midx\"\nversion = \"0.1.0\"\n")?;
    for stem in ["a", "b", "c"] {
      fs::write(ws_raw.join(format!("src/{stem}.py")), format!("def fn_{stem}():\n  pass\n"))?;
    }
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);

    // Deterministic check on both multi-tool routes: Python ([Ty, Ruff]) and TS ([TsLs, Biome]).
    assert_eq!(
      route_path(Path::new("src/a.py")).map(|(s, _)| s.semantic),
      Some(&[ToolId::Ty, ToolId::Ruff][..])
    );
    assert_eq!(
      route_path(Path::new("src/a.ts")).map(|(s, _)| s.semantic),
      Some(&[ToolId::TypeScriptLanguageServer, ToolId::Biome][..])
    );

    let ref_calls = Arc::new(AtomicU64::new(0));
    let ref_calls_c = Arc::clone(&ref_calls);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != ToolId::Ty {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let refs = Arc::clone(&ref_calls_c);
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let mut sent_begin = false;
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            continue;
          };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", false.into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
              if !sent_begin {
                sent_begin = true;
                write_content_length_frame(
                  &mut sw,
                  &rpc_notification(
                    "$/progress",
                    obj([
                      ("token", "ty-idx-1".into()),
                      ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())])),
                    ]),
                  ),
                  &mut wb,
                )?;
              }
            }
            "textDocument/documentSymbol" => {
              let syms = JsonValue::Array(vec![obj([
                ("name", "fn_x".into()),
                ("kind", 12u32.into()),
                ("range", range_json(0, 0, 1, 6)),
                ("selectionRange", range_json(0, 4, 0, 8)),
              ])]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/references" => {
              refs.fetch_add(1, Ordering::Relaxed);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    });

    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let mut graph = CodeGraph::new();
    let started = Instant::now();
    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        wait_ready_ms: Some(600),
        ..HarvestOptions::default()
      },
    )?;
    let elapsed = started.elapsed();

    // Only the initial file may wait up to 600ms; b.py/c.py must not re-wait or re-enter Tier 2.
    assert!(
      elapsed < Duration::from_millis(1_300),
      "expected at most one wait while ty is indexing, took {elapsed:?}"
    );
    assert_eq!(rep.added_files, 3);
    assert_eq!(rep.hydrated_files, 0);
    assert_eq!(rep.dirty_files_remaining, 3);
    assert_eq!(rep.errors.len(), 1, "expected only first dirty file to enter Tier 2: {:?}", rep.errors);
    assert!(rep.errors[0].contains("indexing"));
    assert_eq!(ref_calls.load(Ordering::Relaxed), 0);
    assert!(graph.files_iter().all(|m| !m.edges_hydrated));
    session.shutdown();
    Ok(())
  }

  #[test]
  fn tier2_wait_budget_defaults_clamps_and_respects_deadline() {
    assert_eq!(
      tier2_wait_budget(&HarvestOptions::default()),
      Duration::from_millis(DEFAULT_COLD_WAIT_READY_MS)
    );
    assert_eq!(
      tier2_wait_budget(&HarvestOptions {
        wait_ready_ms: Some(MAX_GRAPH_WAIT_READY_MS + 50_000),
        ..HarvestOptions::default()
      }),
      Duration::from_millis(MAX_GRAPH_WAIT_READY_MS)
    );
    assert_eq!(
      tier2_wait_budget(&HarvestOptions {
        wait_ready_ms: Some(0),
        ..HarvestOptions::default()
      }),
      Duration::ZERO
    );
    let dl = Instant::now() + Duration::from_millis(50);
    let bounded = tier2_wait_budget(&HarvestOptions {
      wait_ready_ms: Some(MAX_GRAPH_WAIT_READY_MS),
      deadline: Some(dl),
      ..HarvestOptions::default()
    });
    assert!(bounded <= Duration::from_millis(50));
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn tier1_does_not_stall_while_tier2_waits_and_hydrates() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;

    let tmp = TmpWs::new("t1-t2-handoff")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"handoff\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    fs::write(&file_a, "pub fn caller() {\n  target();\n}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?))?;
    let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?))?;

    let first_doc_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let second_doc_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let phase_ended = Arc::new(AtomicBool::new(false));
    let saw_call_hier_before_ready = Arc::new(AtomicBool::new(false));
    let first_doc_slot = Arc::clone(&first_doc_at);
    let second_doc_slot = Arc::clone(&second_doc_at);
    let phase_ended_c = Arc::clone(&phase_ended);
    let early_ch_c = Arc::clone(&saw_call_hier_before_ready);

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let ua = uri_a.clone();
      let ub = uri_b.clone();
      let da = Arc::clone(&first_doc_slot);
      let db = Arc::clone(&second_doc_slot);
      let pe = Arc::clone(&phase_ended_c);
      let early = Arc::clone(&early_ch_c);
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx.clone()));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let mut started_bg = false;
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            continue;
          };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", true.into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
            }
            "textDocument/documentSymbol" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_a = norm_uri(doc_uri) == norm_uri(&ua);
              if is_a && !started_bg {
                started_bg = true;
                *da.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                write_content_length_frame(
                  &mut sw,
                  &rpc_notification(
                    "$/progress",
                    obj([
                      ("token", "ra-idx-1".into()),
                      ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())])),
                    ]),
                  ),
                  &mut wb,
                )?;
                let tx_end = s2c_tx.clone();
                let pe_bg = Arc::clone(&pe);
                thread::spawn(move || {
                  thread::sleep(Duration::from_millis(250));
                  pe_bg.store(true, Ordering::SeqCst);
                  let (mut frame, mut scratch) = (Vec::new(), Vec::new());
                  if write_content_length_frame(
                    &mut frame,
                    &rpc_notification(
                      "$/progress",
                      obj([("token", "ra-idx-1".into()), ("value", obj([("kind", "end".into())]))]),
                    ),
                    &mut scratch,
                  )
                  .is_ok()
                  {
                    let _ = tx_end.send(frame);
                  }
                });
              } else if !is_a {
                *db.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
              }
              let syms = if is_a {
                JsonValue::Array(vec![obj([
                  ("name", "caller".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 2, 1)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              } else {
                JsonValue::Array(vec![obj([
                  ("name", "target".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 0, 18)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/prepareCallHierarchy" => {
              if !pe.load(Ordering::SeqCst) {
                early.store(true, Ordering::SeqCst);
              }
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_b = norm_uri(doc_uri) == norm_uri(&ub);
              let item = obj([
                ("name", if is_b { "target" } else { "caller" }.into()),
                ("kind", 12u32.into()),
                ("uri", if is_b { ub.as_str() } else { ua.as_str() }.into()),
                ("range", range_json(0, 0, 0, 15)),
                ("selectionRange", range_json(0, 7, 0, 13)),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
            "callHierarchy/incomingCalls" => {
              let name = msg
                .get("params")
                .and_then(|p| p.get("item"))
                .and_then(|i| i.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let calls = if name == "target" {
                vec![obj([
                  (
                    "from",
                    obj([
                      ("name", "caller".into()),
                      ("kind", 12u32.into()),
                      ("uri", ua.as_str().into()),
                      ("range", range_json(0, 0, 2, 1)),
                      ("selectionRange", range_json(0, 7, 0, 13)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)])),
                ])]
              } else {
                Vec::new()
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
            }
            "callHierarchy/outgoingCalls" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    });

    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let mut graph = CodeGraph::new();
    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        wait_ready_ms: Some(3_000),
        ..HarvestOptions::default()
      },
    )?;

    let t_first = first_doc_at.lock().unwrap_or_else(std::sync::PoisonError::into_inner).ok_or("missing first doc timestamp")?;
    let t_second = second_doc_at.lock().unwrap_or_else(std::sync::PoisonError::into_inner).ok_or("missing second doc timestamp")?;
    assert!(
      t_second.saturating_duration_since(t_first) < Duration::from_millis(150),
      "Tier 1 stalled waiting for background indexing: {:?}",
      t_second.saturating_duration_since(t_first)
    );
    assert!(!saw_call_hier_before_ready.load(Ordering::SeqCst), "Tier 2 queried before indexing finished");
    assert_eq!(rep.added_files, 2);
    assert_eq!(rep.hydrated_files, 2);
    assert_eq!(rep.dirty_files_remaining, 0);
    assert!(rep.errors.is_empty(), "unexpected errors: {:?}", rep.errors);
    assert_eq!(graph.live_edges().filter(|(_, e)| e.kind != EdgeKind::Defines).count(), 1);
    session.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn tier2_awaits_multi_phase_progress_before_hydrating() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;

    let tmp = TmpWs::new("multi-phase")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"mp\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    fs::write(&file_a, "pub fn caller() {\n  target();\n}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?))?;
    let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?))?;

    let phase2_ended = Arc::new(AtomicBool::new(false));
    let saw_call_hier_before_p2 = Arc::new(AtomicBool::new(false));
    let phase2_ended_c = Arc::clone(&phase2_ended);
    let early_c = Arc::clone(&saw_call_hier_before_p2);

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let ua = uri_a.clone();
      let ub = uri_b.clone();
      let p2 = Arc::clone(&phase2_ended_c);
      let early = Arc::clone(&early_c);
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx.clone()));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let mut started_bg = false;
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
            continue;
          };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", true.into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
            }
            "textDocument/documentSymbol" => {
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_a = norm_uri(doc_uri) == norm_uri(&ua);
              if is_a && !started_bg {
                started_bg = true;
                write_content_length_frame(
                  &mut sw,
                  &rpc_notification(
                    "$/progress",
                    obj([
                      ("token", "phase-1".into()),
                      ("value", obj([("kind", "begin".into()), ("title", "Loading".into())])),
                    ]),
                  ),
                  &mut wb,
                )?;
                let tx_bg = s2c_tx.clone();
                let p2_bg = Arc::clone(&p2);
                thread::spawn(move || {
                  let send_notif = |tok: &str, kind: &str| {
                    let (mut frame, mut scratch) = (Vec::new(), Vec::new());
                    let val = if kind == "begin" {
                      obj([("kind", kind.into()), ("title", "Indexing".into())])
                    } else {
                      obj([("kind", kind.into())])
                    };
                    if write_content_length_frame(
                      &mut frame,
                      &rpc_notification("$/progress", obj([("token", tok.into()), ("value", val)])),
                      &mut scratch,
                    )
                    .is_ok()
                    {
                      let _ = tx_bg.send(frame);
                    }
                  };
                  thread::sleep(Duration::from_millis(80));
                  send_notif("phase-1", "end");
                  // Gap well inside the 250ms settle window before phase-2 begins.
                  thread::sleep(Duration::from_millis(50));
                  send_notif("phase-2", "begin");
                  thread::sleep(Duration::from_millis(120));
                  p2_bg.store(true, Ordering::SeqCst);
                  send_notif("phase-2", "end");
                });
              }
              let syms = if is_a {
                JsonValue::Array(vec![obj([
                  ("name", "caller".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 2, 1)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              } else {
                JsonValue::Array(vec![obj([
                  ("name", "target".into()),
                  ("kind", 12u32.into()),
                  ("range", range_json(0, 0, 0, 18)),
                  ("selectionRange", range_json(0, 7, 0, 13)),
                ])])
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/prepareCallHierarchy" => {
              if !p2.load(Ordering::SeqCst) {
                early.store(true, Ordering::SeqCst);
              }
              let doc_uri = msg
                .get("params")
                .and_then(|p| p.get("textDocument"))
                .and_then(|t| t.get("uri"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let is_b = norm_uri(doc_uri) == norm_uri(&ub);
              let item = obj([
                ("name", if is_b { "target" } else { "caller" }.into()),
                ("kind", 12u32.into()),
                ("uri", if is_b { ub.as_str() } else { ua.as_str() }.into()),
                ("range", range_json(0, 0, 0, 15)),
                ("selectionRange", range_json(0, 7, 0, 13)),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
            "callHierarchy/incomingCalls" => {
              let name = msg
                .get("params")
                .and_then(|p| p.get("item"))
                .and_then(|i| i.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
              let calls = if name == "target" {
                vec![obj([
                  (
                    "from",
                    obj([
                      ("name", "caller".into()),
                      ("kind", 12u32.into()),
                      ("uri", ua.as_str().into()),
                      ("range", range_json(0, 0, 2, 1)),
                      ("selectionRange", range_json(0, 7, 0, 13)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)])),
                ])]
              } else {
                Vec::new()
              };
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
            }
            "callHierarchy/outgoingCalls" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    });

    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let mut graph = CodeGraph::new();
    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        wait_ready_ms: Some(3_000),
        ..HarvestOptions::default()
      },
    )?;

    assert!(
      !saw_call_hier_before_p2.load(Ordering::SeqCst),
      "Tier 2 hydrated before phase-2 progress finished"
    );
    assert!(phase2_ended.load(Ordering::SeqCst));
    assert_eq!(rep.added_files, 2);
    assert_eq!(rep.hydrated_files, 2);
    assert_eq!(rep.dirty_files_remaining, 0);
    assert!(rep.errors.is_empty(), "unexpected errors: {:?}", rep.errors);
    assert_eq!(graph.live_edges().filter(|(_, e)| e.kind != EdgeKind::Defines).count(), 1);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn discovery_visited_cap_sets_truncated_and_normalize_scopes_rejects_unc() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("visit-cap")?;
    let ws = tmp.0.join("repo");
    fs::create_dir_all(ws.join("src"))?;
    for i in 0..10u32 {
      fs::write(ws.join(format!("noise_{i}.txt")), b"x")?;
    }
    fs::write(ws.join("src/a.rs"), b"pub fn a() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?);
    let res = discover_workspace_files_bounded(&canon_ws, &[], 5, None);
    assert!(res.truncated, "expected discovery to truncate at visited cap");
    assert!(normalize_scopes(&canon_ws, &[PathBuf::from(r"\\server\share\src")]).is_some_and(|s| s.is_empty()));
    assert!(normalize_scopes(&canon_ws, &[PathBuf::from("//server/share/src")]).is_some_and(|s| s.is_empty()));
    assert!(normalize_scopes(&canon_ws, &[PathBuf::from(r"\\?\UNC\server\share\src")]).is_some_and(|s| s.is_empty()));
    Ok(())
  }

  #[test]
  fn full_mode_checkpoints_strictly_on_elapsed_interval() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("ckpt-wall")?;
    let ws_raw = tmp.0.join("repo");
    let kvor_dir = tmp.0.join("kvor");
    fs::create_dir_all(ws_raw.join("src"))?;
    let file_a = ws_raw.join("src/a.rs");
    let file_b = ws_raw.join("src/b.rs");
    fs::write(&file_a, "pub fn caller() {}\n")?;
    fs::write(&file_b, "pub fn target() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      make_mock_spawner(
        Arc::new(AtomicBool::new(false)),
        false,
        path_to_file_uri(&canon_ws.join("src/a.rs"))?,
        path_to_file_uri(&canon_ws.join("src/b.rs"))?,
      ),
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
    let snap_path = crate::storage::snapshot_path(&kvor_dir, &ws_id);
    let mut graph = CodeGraph::new();
    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut graph,
      &HarvestOptions {
        full: true,
        snapshot_path: Some(snap_path),
        checkpoint_files: 1,
        checkpoint_interval: Duration::from_secs(60),
        emit_progress: false,
        ..HarvestOptions::default()
      },
    )?;
    assert_eq!(rep.hydrated_files, 2);
    assert_eq!(rep.checkpoints_written, 1, "only final snapshot should write before checkpoint_interval elapses");
    session.shutdown();
    Ok(())
  }

  #[test]
  fn resolve_symbol_lsp_pos_uses_bounded_window_from_start_col() {
    let prefix = "x".repeat(20_000);
    let mid_gap = "y".repeat(20_000);
    let src = format!("{prefix};function target(){{}} {mid_gap} function far(){{}}");
    let buf = TextBuffer::from_string(src);
    let start_col = u32::try_from(prefix.len() + 2).unwrap_or(1);
    let found = resolve_symbol_lsp_pos(&buf, PositionEncoding::Utf8, "javascript", "target", 1, start_col, 1);
    assert_eq!(found.line, 0);
    assert_eq!(found.character, u32::try_from(prefix.len() + 10).unwrap_or(0));
    // `far` lies beyond the 16 KiB window from start_col so fallback returns `start_col` without full scan.
    let miss = resolve_symbol_lsp_pos(&buf, PositionEncoding::Utf8, "javascript", "far", 1, start_col, 1);
    assert_eq!(miss.line, 0);
    assert_eq!(miss.character, start_col - 1);
  }

  #[test]
  fn normalize_scopes_rejects_reserved_device_names() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("scope-dev")?;
    let ws = tmp.0.join("repo");
    fs::create_dir_all(ws.join("src"))?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?);
    for dev in ["CON", "src/nul.rs", "src/com1", "aux.txt"] {
      let res = normalize_scopes(&canon_ws, &[PathBuf::from(dev)]);
      assert!(res.is_some_and(|s| s.is_empty()), "expected reject for {dev}");
    }
    Ok(())
  }

  #[test]
  fn outgoing_calls_error_short_circuits_incoming_calls() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("short-ch")?;
    let ws_raw = tmp.0.join("repo");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"sc\"\nversion = \"0.1.0\"\n")?;
    let file_a = ws_raw.join("src/a.rs");
    fs::write(&file_a, "pub fn alpha() {}\n")?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let canon_a = strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?);
    let uri_a = path_to_file_uri(&canon_a)?;
    let called_incoming = Arc::new(AtomicBool::new(false));
    let inc_flag = Arc::clone(&called_incoming);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != kvor_core::ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let ua = uri_a.clone();
      let inc_c = Arc::clone(&inc_flag);
      thread::spawn(move || -> Result<(), FrameError> {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else { continue };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          match method {
            "initialize" => {
              let caps = obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", true.into()),
                ("referencesProvider", true.into()),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
            }
            "textDocument/documentSymbol" => {
              let syms = JsonValue::Array(vec![obj([
                ("name", "alpha".into()),
                ("kind", 12u32.into()),
                ("range", range_json(0, 0, 0, 17)),
                ("selectionRange", range_json(0, 7, 0, 12)),
              ])]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
            }
            "textDocument/prepareCallHierarchy" => {
              let item = obj([
                ("name", "alpha".into()),
                ("kind", 12u32.into()),
                ("uri", ua.as_str().into()),
                ("range", range_json(0, 0, 0, 17)),
                ("selectionRange", range_json(0, 7, 0, 12)),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
            "callHierarchy/outgoingCalls" => {
              let err = obj([
                ("jsonrpc", "2.0".into()),
                ("id", id),
                ("error", obj([("code", (-32603i64).into()), ("message", "boom".into())])),
              ]);
              write_content_length_frame(&mut sw, &err, &mut wb)?;
            }
            "callHierarchy/incomingCalls" => {
              inc_c.store(true, Ordering::SeqCst);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
            }
            "shutdown" => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
              break;
            }
            _ => {}
          }
        }
        Ok(())
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
      LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
        .map_err(KvorError::Lsp)
    });
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);
    let mut graph = CodeGraph::new();
    let rep = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
    assert!(!called_incoming.load(Ordering::SeqCst), "incomingCalls must be skipped after outgoingCalls error");
    assert_eq!(rep.dirty_files_remaining, 1);
    session.shutdown();
    Ok(())
  }

  #[test]
  fn try_with_compact_retry_compacts_tombstones_once() -> Result<(), Box<dyn std::error::Error>> {
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    assert!(g.invalidate_file(fa));
    assert!(g.has_tombstones());
    let mut attempts = 0usize;
    let out = try_with_compact_retry(&mut g, |gr| {
      attempts += 1;
      if attempts == 1 {
        Err(GraphError::LimitExceeded("MAX_NODES"))
      } else {
        assert!(!gr.has_tombstones());
        Ok(42usize)
      }
    })?;
    assert_eq!(out, 42);
    assert_eq!(attempts, 2);

    // Without tombstones, LimitExceeded is returned immediately without retry.
    let mut no_retry_attempts = 0usize;
    let err = try_with_compact_retry(&mut g, |_| {
      no_retry_attempts += 1;
      Err::<(), _>(GraphError::LimitExceeded("MAX_NODES"))
    });
    assert!(matches!(err, Err(GraphError::LimitExceeded("MAX_NODES"))));
    assert_eq!(no_retry_attempts, 1);
    Ok(())
  }

  #[test]
  fn force_overwrites_existing_snapshot_when_all_files_deleted() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TmpWs::new("force-purge")?;
    let ws_raw = tmp.0.join("repo");
    let kvor_dir = tmp.0.join("kvor");
    fs::create_dir_all(&ws_raw)?;
    let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
    let snap_path = crate::storage::snapshot_path(&kvor_dir, &ws_id);

    let mut old_graph = CodeGraph::new();
    old_graph.add_file("src/deleted.rs", [1; 32], "rust", true)?;
    save_snapshot(&snap_path, &ws_id, &mut old_graph, 1)?;
    assert_eq!(crate::storage::load_snapshot(&snap_path, Some(&ws_id))?.graph.file_count(), 1);

    let spawner: Arc<CustomSpawner> = Arc::new(|tool, _, ext| {
      Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() })
    });
    let session = WorkspaceSession::with_spawner(
      AllowedRoots::new([&canon_ws])?,
      &canon_ws,
      spawner,
      64 * 1024 * 1024,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

    // force: true purges stale snapshot even when discovered_files == 0.
    let mut fresh = CodeGraph::new();
    let rep = harvest_workspace(
      &session,
      &canon_ws,
      &mut fresh,
      &HarvestOptions {
        force: true,
        snapshot_path: Some(snap_path.clone()),
        ..HarvestOptions::default()
      },
    )?;
    assert_eq!(rep.discovered_files, 0);
    assert_eq!(rep.checkpoints_written, 1);
    assert_eq!(crate::storage::load_snapshot(&snap_path, Some(&ws_id))?.graph.file_count(), 0);
    session.shutdown();
    Ok(())
  }
}
