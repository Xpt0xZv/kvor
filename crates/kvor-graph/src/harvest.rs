//! Two-tier incremental LSP harvester with `TrustPolicy` parity, safe walking, and checkpointing.

use crate::model::{
  CodeGraph, EdgeKind, GraphError, MAX_STRING_BYTES, NodeId, NodeKind, SymbolInput,
  filter_function_local_variables,
};
use crate::storage::{SnapshotError, now_unix_secs, save_snapshot, save_snapshot_reporting_compaction};
use kvor_core::{
  AllowedRoots, CallOptions, IgnoreStack, KvorError, MAX_FILE_BYTES, MAX_WALK_DEPTH,
  SemanticHandleOutcome, ValidatedWorkspacePath, WorkspaceId, WorkspaceSession,
  file_uri_to_path_with_roots, is_pruned_dir_name, is_secret_or_vcs_path, route_path,
  state::is_inside_protected_state_dir, strip_control_and_bidi, strip_windows_verbatim_prefix,
};
use kvor_json::{JsonValue, obj};
use kvor_lsp::{
  LspDocumentSymbol, LspPosition, OneBasedLine, PositionEncoding, SymbolAnchor, TextBuffer,
  norm_uri,
};
use kvor_registry::sha256::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_EDGE_SYMBOLS: usize = 200;
pub const MAX_MAX_EDGE_SYMBOLS: usize = 50_000;
pub const DEFAULT_CHECKPOINT_FILES: usize = 25;
pub const DEFAULT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(5);
const MAX_DISCOVERED_FILES: usize = crate::model::MAX_FILES;
const MAX_ERRORS_RECORDED: usize = 64;
const MAX_URI_CACHE_ENTRIES: usize = 65_536;
const HASH_BUF_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct HarvestOptions {
  pub scope: Vec<PathBuf>,
  pub max_edge_symbols: usize,
  pub full: bool,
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
}

enum WalkStep {
  Enter { dir: PathBuf, depth: usize },
  Leave { checkpoint: usize },
}

/// Walks `ws` honoring `IgnoreStack`, `PRUNED`, `MAX_WALK_DEPTH`, `is_secret_or_vcs_path`,
/// `protected_state_dirs`, `MAX_FILE_BYTES`, symlink skipping, and `route_path`.
#[must_use]
pub(crate) fn discover_workspace_files(ws: &Path, protected: &[PathBuf]) -> Vec<DiscoveredFile> {
  let mut out = Vec::new();
  let mut ignore_stack = IgnoreStack::empty(ws);
  let mut stack = vec![WalkStep::Enter { dir: ws.to_path_buf(), depth: 0 }];
  while let Some(step) = stack.pop() {
    match step {
      WalkStep::Leave { checkpoint } => ignore_stack.truncate(checkpoint),
      WalkStep::Enter { dir, depth } => {
        if depth > MAX_WALK_DEPTH || out.len() >= MAX_DISCOVERED_FILES {
          continue;
        }
        let checkpoint = ignore_stack.push_dir(&dir);
        stack.push(WalkStep::Leave { checkpoint });
        let Ok(rd) = fs::read_dir(&dir) else {
          continue;
        };
        let mut subdirs = Vec::new();
        for entry_res in rd {
          if out.len() >= MAX_DISCOVERED_FILES {
            break;
          }
          let Ok(entry) = entry_res else { continue };
          let Ok(ft) = entry.file_type() else { continue };
          if ft.is_symlink() {
            continue;
          }
          let name = entry.file_name();
          let name_lossy = name.to_string_lossy();
          let clean_path = strip_windows_verbatim_prefix(&entry.path());
          if ft.is_dir() {
            if is_pruned_dir_name(&name_lossy) {
              continue;
            }
            if clean_path.starts_with(ws)
              && !ignore_stack.is_ignored(&clean_path, true)
              && !is_secret_or_vcs_path(&clean_path)
              && !is_inside_protected_state_dir(&clean_path, protected)
            {
              subdirs.push(clean_path);
            }
            continue;
          }
          if !ft.is_file() {
            continue;
          }
          let name_path = Path::new(&name);
          let Some((_spec, _)) = route_path(name_path) else {
            continue;
          };
          if is_secret_or_vcs_path(name_path)
            || is_secret_or_vcs_path(&clean_path)
            || ignore_stack.is_ignored(&clean_path, false)
            || is_inside_protected_state_dir(&clean_path, protected)
          {
            continue;
          }
          let Ok(meta) = entry.metadata() else { continue };
          if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            continue;
          }
          let Some(rel_slash) = path_to_rel_slash(ws, &clean_path) else {
            continue;
          };
          if !crate::model::is_valid_rel_path(&rel_slash) {
            continue;
          }
          out.push(DiscoveredFile {
            rel_slash,
            path: clean_path,
          });
        }
        // Push subdirs in reverse lexical order for deterministic DFS traversal.
        subdirs.sort();
        for sub in subdirs.into_iter().rev() {
          stack.push(WalkStep::Enter { dir: sub, depth: depth + 1 });
        }
      }
    }
  }
  out.sort_by(|a, b| a.rel_slash.cmp(&b.rel_slash));
  out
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

/// Streams a regular non-symlink file through SHA-256 using `buf`, enforcing `MAX_FILE_BYTES`.
pub(crate) fn sha256_file_bounded(path: &Path, buf: &mut [u8]) -> io::Result<[u8; 32]> {
  let link_meta = fs::symlink_metadata(path)?;
  if link_meta.file_type().is_symlink() || !link_meta.is_file() {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
  }
  if link_meta.len() > MAX_FILE_BYTES {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
  }
  let mut file = File::open(path)?;
  let open_meta = file.metadata()?;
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
    let abs = if raw.is_absolute() {
      strip_windows_verbatim_prefix(raw)
    } else {
      ws.join(raw)
    };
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

fn resolve_symbol_lsp_pos(
  buf: &TextBuffer,
  enc: PositionEncoding,
  name: &str,
  start_line: u32,
  start_col: u32,
  end_line: u32,
) -> LspPosition {
  if !name.is_empty()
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

fn remaining_call_opts(ws: &Path, base_wait: Option<u64>, deadline: Option<Instant>) -> CallOptions<'_> {
  let wait_ready_ms = match deadline {
    Some(at) => {
      let rem_ms = u64::try_from(at.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(u64::MAX);
      Some(base_wait.map_or(rem_ms, |cap| rem_ms.min(cap)))
    }
    None => base_wait,
  };
  CallOptions { workspace: Some(ws), wait_ready_ms }
}

/// Runs two-tier incremental harvesting against `session` and updates `graph` in place.
///
/// # Errors
/// Returns [`SnapshotError`] if writing a checkpoint or final snapshot fails, or [`KvorError`]
/// if `ws` fails workspace confinement.
#[allow(clippy::too_many_lines)]
pub fn harvest_workspace(
  session: &WorkspaceSession,
  ws: &Path,
  graph: &mut CodeGraph,
  opts: &HarvestOptions,
) -> Result<HarvestReport, SnapshotError> {
  let ws_id = WorkspaceId::from_canonical_dir(ws);
  let protected = session.protected_state_dirs();
  let allowed = session.allowed_roots();
  let max_edge_symbols = opts.max_edge_symbols.clamp(1, MAX_MAX_EDGE_SYMBOLS);

  let mut report = HarvestReport {
    workspace: ws.to_path_buf(),
    workspace_id: Some(ws_id.clone()),
    ..HarvestReport::default()
  };

  // Tier 1: Discover files, prune deleted, re-index new/modified files via documentSymbol.
  let discovered = discover_workspace_files(ws, &protected);
  report.discovered_files = discovered.len();
  let discovered_set: HashSet<&str> = discovered.iter().map(|d| d.rel_slash.as_str()).collect();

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

  let mut hash_buf = vec![0u8; HASH_BUF_BYTES];
  let mut dirty_handled: HashSet<String> = HashSet::new();
  let mut tier1_attempted = 0usize;
  let mut stop_tier2 = false;
  for df in &discovered {
    let sha = match sha256_file_bounded(&df.path, &mut hash_buf) {
      Ok(s) => s,
      Err(e) => {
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
      break;
    }
    if tier1_attempted > 0 && opts.deadline.is_some_and(|at| Instant::now() >= at) {
      report.capped = true;
      stop_tier2 = true;
      break;
    }
    if opts.max_dirty_files.is_some() {
      dirty_handled.insert(df.rel_slash.clone());
    }
    tier1_attempted += 1;
    let call_opts = remaining_call_opts(ws, opts.wait_ready_ms, opts.deadline);

    match session.acquire_semantic_handle(ws, &df.path, call_opts) {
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
            match graph.add_file(&df.rel_slash, sha, sem.spec.lang, false) {
              Ok(file_id) => {
                let mut sym_limit_hit = false;
                for sym in &filtered {
                  if let Err(err) = graph.add_symbol(file_id, sym) {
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
                  break;
                }
              }
              Err(GraphError::LimitExceeded(_)) => {
                report.capped = true;
                stop_tier2 = true;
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
    let Some(file_id) = graph.file_id_by_path(rel_path) else {
      continue;
    };
    let symbols: Vec<(NodeId, NodeKind, String, u32, u32, u32)> = graph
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
      .collect();

    if symbols.is_empty() {
      graph.set_file_hydrated(file_id, true);
      report.hydrated_files += 1;
      since_checkpoint_files += 1;
    } else {
      let abs_path = ws.join(rel_path);
      let call_opts = remaining_call_opts(ws, opts.wait_ready_ms, opts.deadline);
      let file_complete = match session.acquire_semantic_handle(ws, &abs_path, call_opts) {
        Ok(SemanticHandleOutcome::Ready(sem)) => {
          report.skipped_untrusted.extend(sem.skipped_untrusted.iter().copied());
          hydrate_file_symbols(
            &sem,
            file_id,
            &symbols,
            graph,
            &mut uri_resolver,
            opts,
            max_edge_symbols,
            &mut report,
            &mut stop_tier2,
          )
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
        && (since_checkpoint_files >= opts.checkpoint_files.max(1)
          || last_checkpoint_at.elapsed() >= opts.checkpoint_interval)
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

  report.dirty_files_remaining = graph.files_iter().filter(|m| !m.edges_hydrated).count();
  report.total_files = graph.file_count();
  report.total_nodes = graph.node_count();
  report.total_edges = graph.edge_count();

  if let Some(snap_path) = opts.snapshot_path.as_deref() {
    let skip_empty_untrusted =
      !snap_path.exists() && graph.file_count() == 0 && !report.skipped_untrusted.is_empty();
    let changed = report.added_files > 0
      || report.modified_files > 0
      || report.deleted_files > 0
      || report.hydrated_files > 0
      || graph.has_tombstones()
      || !snap_path.exists();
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

#[allow(clippy::too_many_arguments)]
fn hydrate_file_symbols(
  sem: &kvor_core::SemanticFileHandle,
  file_id: NodeId,
  symbols: &[(NodeId, NodeKind, String, u32, u32, u32)],
  graph: &mut CodeGraph,
  uri_resolver: &mut UriResolver<'_>,
  opts: &HarvestOptions,
  max_edge_symbols: usize,
  report: &mut HarvestReport,
  stop_tier2: &mut bool,
) -> bool {
  let uri = sem.vp.file_uri();
  let enc = sem.caps.position_encoding;
  let mut file_complete = true;

  for (sym_id, kind, name, start_line, start_col, end_line) in symbols {
    if opts.deadline.is_some_and(|at| Instant::now() >= at)
      || (!opts.full && report.hydrated_symbols >= max_edge_symbols)
    {
      report.capped = true;
      *stop_tier2 = true;
      return false;
    }
    let pos = resolve_symbol_lsp_pos(&sem.buffer, enc, name, *start_line, *start_col, *end_line);
    let mut used_call_hierarchy = false;

    if *kind == NodeKind::Function && sem.caps.call_hierarchy_provider {
      match sem.handle.prepare_call_hierarchy(uri, pos) {
        Ok(Some(Some(item))) => match (
          sem.handle.outgoing_calls_for_item(item.clone()),
          sem.handle.incoming_calls_for_item(item),
        ) {
          (Ok(Some(outgoing)), Ok(Some(incoming))) => {
            used_call_hierarchy = true;
            match record_call_hierarchy_edges(*sym_id, file_id, outgoing, incoming, graph, uri_resolver, report) {
              EdgeRecordResult::Ok => {}
              EdgeRecordResult::Err => file_complete = false,
              EdgeRecordResult::LimitHit => {
                report.capped = true;
                *stop_tier2 = true;
                return false;
              }
            }
          }
          (Ok(None), _) | (_, Ok(None)) => {}
          (Err(err), _) | (_, Err(err)) => {
            report.push_error(&format!("{name}: callHierarchy failed ({err})"));
            file_complete = false;
            used_call_hierarchy = true;
          }
        },
        Ok(Some(None) | None) => {}
        Err(err) => {
          report.push_error(&format!("{name}: prepareCallHierarchy failed ({err})"));
          file_complete = false;
          used_call_hierarchy = true;
        }
      }
    }

    if !used_call_hierarchy && sem.caps.references_provider {
      match sem.handle.references(uri, pos) {
        Ok(locs) => {
          match record_reference_edges(*sym_id, file_id, sem, locs, graph, uri_resolver, report) {
            EdgeRecordResult::Ok => {}
            EdgeRecordResult::Err => file_complete = false,
            EdgeRecordResult::LimitHit => {
              report.capped = true;
              *stop_tier2 = true;
              return false;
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

  file_complete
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
    let fu1 = graph.add_file("src/u1.rs", kvor_registry::sha256::sha256_bytes(b_u1), "rust", false)?;
    let fu2 = graph.add_file("src/u2.rs", kvor_registry::sha256::sha256_bytes(b_u2), "rust", false)?;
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
}
