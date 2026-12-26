use kvor_core::{
  CallOptions, CallerLocation, DEFAULT_FIND_SYMBOL_RESULTS, DEFAULT_OUTLINE_SYMBOLS, DiagSeverity,
  FileEditRequest, FindSymbolItem, HunkEdit, InspectSymbolOptions, KvorError, MAX_DIAG_PATHS,
  MAX_FIND_SYMBOL_QUERY_BYTES, MAX_FIND_SYMBOL_RESULTS, MAX_HUNK_EDITS, MAX_MULTI_EDIT_FILES,
  MAX_OUTLINE_SYMBOLS, MAX_SAFE_FIX_PATHS, MAX_WAIT_READY_MS, NormalizedDiagnostic, OutlineSymbol,
  ServerStatus, SessionCache, SymbolLocation, WorkspaceSession, estimate_tokens,
  stack_inactive_hint, trace_base, untrusted_hint,
};
use kvor_graph::{
  CodeGraph, DEFAULT_MAX_EDGE_SYMBOLS, EdgeSummary, FileCouplingEntry, FileHashCache,
  FileStatStamp, HarvestOptions, HotspotEntry, ImpactEntry, NodeSummary, SnapshotError, ego,
  estimated_file_hash_cache_bytes, file_coupling, harvest_workspace_cached, hotspots, impact,
  is_racy_clean, load_snapshot, snapshot_file_stamp, snapshot_path,
  staleness_check_cached_with_deadline,
};
use kvor_json::{JsonValue, obj, to_json_string, write_json};
use kvor_lsp::{OneBasedLine, SymbolResolveError};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_DIAG_PAYLOAD_BYTES: usize = 16_384;
const MAX_GRAPH_SYMBOL_BYTES: usize = 256;
const DEFAULT_GRAPH_HOPS: u8 = 2;
const MAX_GRAPH_HOPS: u64 = 3;
const DEFAULT_GRAPH_LIMIT: usize = 20;
const MAX_GRAPH_LIMIT: u64 = 50;
const MAX_GRAPH_REFRESH_FILES: usize = 10;
const DEFAULT_GRAPH_REFRESH_WAIT_MS: u64 = 1_500;
const MAX_STALE_FILES_SHOWN: usize = 10;
const MAX_GRAPH_CACHE_ENTRIES: usize = 8;
const MIN_GRAPH_CACHE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_GRAPH_CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_GRAPH_CACHE_BYTES: usize = 256 * 1024 * 1024;

type GraphCacheKey = (PathBuf, kvor_core::WorkspaceId, PathBuf);
type CachedGraphHit = (FileStatStamp, Arc<CodeGraph>, usize, Arc<Mutex<FileHashCache>>);

struct CachedGraphEntry {
  snap_stamp: FileStatStamp,
  graph: Arc<CodeGraph>,
  graph_bytes: usize,
  hash_cache: Arc<Mutex<FileHashCache>>,
  est_bytes: usize,
  last_used: u64,
}

#[derive(Default)]
struct GraphCache {
  entries: HashMap<GraphCacheKey, CachedGraphEntry>,
  total_bytes: usize,
  clock: u64,
}

impl GraphCache {
  fn next_clock(&mut self) -> u64 {
    self.clock = self.clock.wrapping_add(1);
    self.clock
  }

  fn get(&mut self, key: &GraphCacheKey) -> Option<CachedGraphHit> {
    let clk = self.next_clock();
    let entry = self.entries.get_mut(key)?;
    entry.last_used = clk;
    Some((
      entry.snap_stamp,
      Arc::clone(&entry.graph),
      entry.graph_bytes,
      Arc::clone(&entry.hash_cache),
    ))
  }

  fn take(&mut self, key: &GraphCacheKey) -> Option<CachedGraphEntry> {
    let rm = self.entries.remove(key)?;
    self.total_bytes = self.total_bytes.saturating_sub(rm.est_bytes);
    Some(rm)
  }

  fn remove(&mut self, key: &GraphCacheKey) {
    if let Some(rm) = self.entries.remove(key) {
      self.total_bytes = self.total_bytes.saturating_sub(rm.est_bytes);
    }
  }

  fn clear(&mut self) {
    self.entries.clear();
    self.total_bytes = 0;
  }

  fn retain_keys(&mut self, mut keep: impl FnMut(&GraphCacheKey) -> bool) {
    let mut bytes = self.total_bytes;
    self.entries.retain(|k, e| {
      let ok = keep(k);
      if !ok {
        bytes = bytes.saturating_sub(e.est_bytes);
      }
      ok
    });
    self.total_bytes = bytes;
  }

  fn evict_lru_one(&mut self) -> bool {
    let Some(lru_key) = self
      .entries
      .iter()
      .min_by_key(|(_, e)| e.last_used)
      .map(|(k, _)| k.clone())
    else {
      return false;
    };
    self.remove(&lru_key);
    true
  }

  #[allow(clippy::too_many_arguments)]
  fn upsert_with_budget(
    &mut self,
    key: GraphCacheKey,
    snap_stamp: FileStatStamp,
    graph: Arc<CodeGraph>,
    graph_bytes: usize,
    hash_cache: Arc<Mutex<FileHashCache>>,
    hc_bytes: usize,
    max_bytes: usize,
  ) -> bool {
    let entry_bytes = graph_bytes.saturating_add(hc_bytes);
    self.remove(&key);
    if entry_bytes > max_bytes {
      while self.total_bytes > max_bytes && self.evict_lru_one() {}
      return false;
    }
    while (self.entries.len() >= MAX_GRAPH_CACHE_ENTRIES
      || self.total_bytes.saturating_add(entry_bytes) > max_bytes)
      && self.evict_lru_one()
    {}
    let last_used = self.next_clock();
    self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
    self.entries.insert(
      key,
      CachedGraphEntry {
        snap_stamp,
        graph,
        graph_bytes,
        hash_cache,
        est_bytes: entry_bytes,
        last_used,
      },
    );
    true
  }

  fn update_entry_bytes(
    &mut self,
    key: &GraphCacheKey,
    hash_cache: &Arc<Mutex<FileHashCache>>,
    new_bytes: usize,
    max_bytes: usize,
  ) {
    let old_bytes = match self.entries.get(key) {
      Some(entry) if Arc::ptr_eq(&entry.hash_cache, hash_cache) => entry.est_bytes,
      _ => return,
    };
    if new_bytes == old_bytes && self.total_bytes <= max_bytes {
      return;
    }
    self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
    if new_bytes > max_bytes {
      self.entries.remove(key);
    } else if let Some(entry) = self.entries.get_mut(key) {
      entry.est_bytes = new_bytes;
      self.total_bytes = self.total_bytes.saturating_add(new_bytes);
    }
    while self.total_bytes > max_bytes && self.evict_lru_one() {}
  }
}

struct SessionGraphCache(Mutex<GraphCache>);

impl SessionCache for SessionGraphCache {
  fn clear(&self) {
    self.0.lock().unwrap_or_else(PoisonError::into_inner).clear();
  }

  fn evict_workspace(&self, ws: &Path) {
    self
      .0
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .retain_keys(|k| k.0 != ws);
  }

  fn evict_outside(&self, allowed: &kvor_core::AllowedRoots) {
    self
      .0
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .retain_keys(|k| allowed.contains(&k.0));
  }

  fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
    self
  }
}

fn max_graph_cache_bytes(session: &WorkspaceSession) -> usize {
  let raw = session.memory_budget_bytes();
  if raw == 0 {
    return DEFAULT_GRAPH_CACHE_BYTES;
  }
  let budget = usize::try_from(raw).unwrap_or(usize::MAX);
  (budget / 4).clamp(MIN_GRAPH_CACHE_BYTES, MAX_GRAPH_CACHE_BYTES)
}

fn session_graph_cache(session: &WorkspaceSession) -> Arc<SessionGraphCache> {
  session.session_cache(|| SessionGraphCache(Mutex::new(GraphCache::default())))
}

fn hash_cache_estimated_bytes(hash_cache: &Arc<Mutex<FileHashCache>>) -> usize {
  let hc = hash_cache.lock().unwrap_or_else(PoisonError::into_inner);
  estimated_file_hash_cache_bytes(&hc)
}

#[derive(Debug)]
pub struct InvalidParams(pub &'static str);

enum CallErr { Params(&'static str), Domain(KvorError) }
impl From<InvalidParams> for CallErr { fn from(v: InvalidParams) -> Self { Self::Params(v.0) } }
impl From<KvorError> for CallErr { fn from(v: KvorError) -> Self { Self::Domain(v) } }

/// # Errors
/// Returns [`InvalidParams`] on malformed `params`, unknown tool name, or invalid argument types.
pub fn dispatch_tool_call(session: &WorkspaceSession, params: Option<&JsonValue>) -> Result<JsonValue, InvalidParams> {
  dispatch_tool_call_with_read_only(session, params, session.is_read_only())
}

/// # Errors
/// Returns [`InvalidParams`] on malformed `params`, unknown tool name, or invalid argument types.
pub fn dispatch_tool_call_with_read_only(session: &WorkspaceSession, params: Option<&JsonValue>, read_only: bool) -> Result<JsonValue, InvalidParams> {
  let Some(p) = params.filter(|v| matches!(v, JsonValue::Object(_))) else { return Err(InvalidParams("missing params")) };
  let Some(name) = p.get("name").and_then(JsonValue::as_str) else { return Err(InvalidParams("missing tool name")) };
  let empty = JsonValue::Object(Vec::new());
  let args = match p.get("arguments") {
    None | Some(JsonValue::Null) => &empty,
    Some(a @ JsonValue::Object(_)) => a,
    Some(_) => return Err(InvalidParams("arguments must be an object")),
  };
  let out = match name {
    "set_workspace" => set_ws(session, args),
    "get_diagnostics" => get_diags(session, args),
    "apply_safe_fixes" => {
      if read_only {
        Err(CallErr::Domain(KvorError::ReadOnly))
      } else {
        safe_fixes(session, args)
      }
    }
    "inspect_symbol" => inspect_sym(session, args),
    "validate_edit" => val_edit(session, args, read_only),
    "file_outline" => file_outline_call(session, args),
    "find_symbol" => find_sym(session, args),
    "explore_graph" => explore_graph(session, args, read_only),
    _ => return Err(InvalidParams("unknown tool")),
  };
  match out {
    Ok(v) => Ok(reply(&v, false)),
    Err(CallErr::Domain(e)) => Ok(reply(&err_json(&e), true)),
    Err(CallErr::Params(m)) => Err(InvalidParams(m)),
  }
}

fn reply(v: &JsonValue, err: bool) -> JsonValue {
  obj([("content", JsonValue::Array(vec![obj([("type", "text".into()), ("text", to_json_string(v).into())])])), ("isError", err.into())])
}
fn keys(a: &JsonValue, ok: &[&str]) -> Result<(), InvalidParams> {
  let JsonValue::Object(es) = a else { return Err(InvalidParams("expected object")) };
  if es.iter().all(|(k, _)| ok.contains(&k.as_str())) { Ok(()) } else { Err(InvalidParams("unexpected argument")) }
}
fn req_s<'a>(a: &'a JsonValue, k: &str) -> Result<&'a str, InvalidParams> { a.get(k).and_then(JsonValue::as_str).ok_or(InvalidParams("missing string")) }
fn opt_s<'a>(a: &'a JsonValue, k: &str) -> Result<Option<&'a str>, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(None), Some(v) => v.as_str().map(Some).ok_or(InvalidParams("expected string")) }
}
fn opt_b(a: &JsonValue, k: &str, d: bool) -> Result<bool, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(d), Some(v) => v.as_bool().ok_or(InvalidParams("expected boolean")) }
}
fn opt_u(a: &JsonValue, k: &str) -> Result<Option<u64>, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(None), Some(v) => v.as_u64().map(Some).ok_or(InvalidParams("expected uint")) }
}
fn call_options(a: &JsonValue) -> Result<(Option<&Path>, Option<u64>), InvalidParams> {
  let ws = opt_s(a, "workspace")?.map(Path::new);
  let wait = match opt_u(a, "wait_ready_ms")? {
    None => None,
    Some(n) if n > MAX_WAIT_READY_MS => return Err(InvalidParams("wait_ready_ms must be 0..=5000")),
    Some(n) => Some(n),
  };
  Ok((ws, wait))
}

fn str_array(items: &[&str]) -> JsonValue { JsonValue::Array(items.iter().map(|&s| JsonValue::from(s)).collect()) }
fn server_status_json(status: &[ServerStatus]) -> JsonValue { JsonValue::Array(status.iter().map(ServerStatus::to_json).collect()) }

/// `skipped_untrusted` plus the single top-level `hint`, only when trust gating skipped a server.
fn untrusted_fields(ws: &Path, skipped: &[&str]) -> Vec<(String, JsonValue)> {
  let Some(hint) = untrusted_hint(skipped, ws) else { return Vec::new() };
  vec![("skipped_untrusted".into(), str_array(skipped)), ("hint".into(), hint.into())]
}

fn push_inactive_fields(
  fields: &mut Vec<(String, JsonValue)>,
  inactive_stacks: &[&str],
  active_stacks: &[&str],
  skipped_untrusted: &[&str],
) {
  if inactive_stacks.is_empty() {
    return;
  }
  fields.push(("inactive_stacks".into(), str_array(inactive_stacks)));
  fields.push(("active_stacks".into(), str_array(active_stacks)));
  if skipped_untrusted.is_empty() {
    fields.push(("hint".into(), stack_inactive_hint(inactive_stacks, active_stacks).into()));
  }
}

fn with_fields(mut value: JsonValue, extra: Vec<(String, JsonValue)>) -> JsonValue {
  if let JsonValue::Object(fields) = &mut value { fields.extend(extra); }
  value
}

fn set_ws(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path"])?;
  let w = s.set_workspace(Path::new(req_s(a, "path")?))?;
  Ok(obj([
    ("workspace", kvor_core::strip_control_and_bidi(&w.workspace.display().to_string()).into()),
    ("detected_languages", JsonValue::Array(w.detected_languages.into_iter().map(JsonValue::from).collect())),
    ("available_tools", JsonValue::Array(w.available_tools.into_iter().map(JsonValue::from).collect())),
    ("tool_scope", w.tool_scope.into()),
    ("detected_stacks", str_array(&w.detected_stacks)),
    ("active_tools", str_array(&w.active_tools)),
    ("missing_active_tools", str_array(&w.missing_active_tools)),
    ("untrusted_active_tools", str_array(&w.untrusted_active_tools)),
    ("inactive_languages", str_array(&w.inactive_languages)),
  ]))
}

fn get_diags(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "paths", "workspace", "min_severity", "max_items", "wait_ready_ms"])?;
  let path = opt_s(a, "path")?;
  let paths = match a.get("paths") {
    None | Some(JsonValue::Null) => None,
    Some(JsonValue::Array(arr)) => {
      if arr.is_empty() || arr.len() > MAX_DIAG_PATHS {
        return Err(InvalidParams("paths must have 1..=64 items").into());
      }
      let mut out = Vec::with_capacity(arr.len());
      for item in arr {
        out.push(PathBuf::from(item.as_str().ok_or(InvalidParams("paths items must be strings"))?));
      }
      Some(out)
    }
    Some(_) => return Err(InvalidParams("paths must be array").into()),
  };
  if path.is_some() && paths.is_some() {
    return Err(InvalidParams("pass either `path` or `paths`, not both").into());
  }
  let (ws_opt, wait_ms) = call_options(a)?;
  let sev = match opt_s(a, "min_severity")? {
    None => None, Some("error") => Some(DiagSeverity::Error), Some("warning") => Some(DiagSeverity::Warning),
    Some("info") => Some(DiagSeverity::Information), Some("hint") => Some(DiagSeverity::Hint),
    Some(_) => return Err(InvalidParams("invalid min_severity").into()),
  };
  let max_n = match opt_u(a, "max_items")? { None => 25, Some(0) => return Err(InvalidParams("max_items >= 1").into()), Some(n) => usize::try_from(n.min(100)).unwrap_or(100) };
  let (rep, is_dir) = s.get_diagnostics_with(paths.as_deref(), path.map(Path::new), CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  trace_base(estimate_diag_array_tokens(&rep.diagnostics));
  let min_s = sev.unwrap_or(if is_dir { DiagSeverity::Error } else { DiagSeverity::Warning });
  let stack_inactive = !is_dir && rep.is_stack_inactive();
  let flt: Vec<_> = rep.diagnostics.into_iter().filter(|d| d.severity <= min_s).map(cap_msg).collect();
  let mut extra = vec![("server_status".to_owned(), server_status_json(&rep.server_status))];
  if rep.skipped_files > 0 { extra.push(("skipped_files".to_owned(), rep.skipped_files.into())); }
  extra.extend(untrusted_fields(Path::new(&rep.workspace), &rep.skipped_untrusted));
  if rep.skipped_inactive_files > 0 {
    extra.push(("skipped_inactive_files".to_owned(), rep.skipped_inactive_files.into()));
    extra.push(("inactive_stacks".to_owned(), str_array(&rep.inactive_stacks)));
    if stack_inactive {
      extra.push(("active_stacks".to_owned(), str_array(&rep.active_stacks)));
      if rep.skipped_untrusted.is_empty() {
        extra.push(("hint".to_owned(), stack_inactive_hint(&rep.inactive_stacks, &rep.active_stacks).into()));
      }
    }
  }
  Ok(budget(rep.checked_files, rep.error_count, rep.warning_count, rep.info_count, rep.hint_count, rep.degraded, &flt, max_n, &extra))
}

fn safe_fixes(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "paths", "workspace", "format", "wait_ready_ms"])?;
  let path_opt = opt_s(a, "path")?;
  let paths_opt = match a.get("paths") {
    None | Some(JsonValue::Null) => None,
    Some(JsonValue::Array(arr)) => {
      if arr.is_empty() || arr.len() > MAX_SAFE_FIX_PATHS {
        return Err(InvalidParams("paths must have 1..=32 items").into());
      }
      let mut out = Vec::with_capacity(arr.len());
      for item in arr {
        out.push(PathBuf::from(item.as_str().ok_or(InvalidParams("paths items must be strings"))?));
      }
      Some(out)
    }
    Some(_) => return Err(InvalidParams("paths must be array").into()),
  };
  if path_opt.is_some() && paths_opt.is_some() {
    return Err(InvalidParams("pass either `path` or `paths`, not both").into());
  }
  let (ws_opt, wait_ms) = call_options(a)?;
  let fmt_flag = opt_b(a, "format", true)?;
  if let Some(paths) = paths_opt {
    let rep = s.apply_safe_fixes_batch_with(&paths, fmt_flag, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
    return Ok(format_batch_safe_fixes(&rep));
  }
  let path_str = path_opt.ok_or(InvalidParams("missing path or paths"))?;
  let fx = s.apply_safe_fixes_with(Path::new(path_str), fmt_flag, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let errs = fx.remaining_diagnostics.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let mut extra = vec![("server_status".to_owned(), server_status_json(&fx.server_status))];
  extra.extend(untrusted_fields(&fx.workspace, &fx.skipped_untrusted));
  if !fx.inactive_stacks.is_empty() {
    extra.push(("inactive_stacks".to_owned(), str_array(&fx.inactive_stacks)));
    extra.push(("active_stacks".to_owned(), str_array(&fx.active_stacks)));
    if fx.skipped_untrusted.is_empty() {
      extra.push(("hint".to_owned(), stack_inactive_hint(&fx.inactive_stacks, &fx.active_stacks).into()));
    }
  }
  Ok(with_fields(
    obj([("path", fx.path.into()), ("changed", fx.changed.into()), ("edits_applied", fx.edits_applied.into()), ("remaining_error_count", errs.into()), ("diagnostics", JsonValue::Array(cap_list(&fx.remaining_diagnostics, 25)))]),
    extra,
  ))
}

fn format_batch_safe_fixes(rep: &kvor_core::BatchSafeFixesReport) -> JsonValue {
  let ws_str = kvor_core::strip_control_and_bidi(&rep.workspace.display().to_string());
  let mut item_vals: Vec<JsonValue> = rep
    .results
    .iter()
    .map(|it| {
      let mut fs = vec![
        ("path".to_owned(), it.path.as_str().into()),
        ("changed".to_owned(), it.changed.into()),
        ("edits_applied".to_owned(), it.edits_applied.into()),
        ("remaining_error_count".to_owned(), it.remaining_error_count.into()),
      ];
      if let Some(ref err) = it.error {
        let mut e = err.clone();
        trunc_s(&mut e, 200);
        fs.push(("error".to_owned(), e.into()));
      }
      JsonValue::Object(fs)
    })
    .collect();
  loop {
    let mut fields = vec![
      ("workspace".to_owned(), ws_str.as_str().into()),
      ("results".to_owned(), JsonValue::Array(item_vals.clone())),
      ("changed_files".to_owned(), rep.changed_files.into()),
      ("total_edits_applied".to_owned(), rep.total_edits_applied.into()),
      ("remaining_error_count".to_owned(), rep.remaining_error_count.into()),
      ("server_status".to_owned(), server_status_json(&rep.server_status)),
    ];
    fields.extend(untrusted_fields(&rep.workspace, &rep.skipped_untrusted));
    if !rep.inactive_stacks.is_empty() {
      fields.push(("inactive_stacks".to_owned(), str_array(&rep.inactive_stacks)));
      fields.push(("active_stacks".to_owned(), str_array(&rep.active_stacks)));
      if rep.skipped_untrusted.is_empty() {
        fields.push(("hint".to_owned(), stack_inactive_hint(&rep.inactive_stacks, &rep.active_stacks).into()));
      }
    }
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES || item_vals.is_empty() {
      return cand;
    }
    item_vals.pop();
  }
}

fn loc_json(l: &SymbolLocation) -> JsonValue {
  let mut fs = vec![
    ("file".to_owned(), l.file.as_str().into()),
    ("line".to_owned(), l.line.into()),
    ("column".to_owned(), l.column.into()),
  ];
  if let Some(ref snip) = l.snippet {
    fs.push(("snippet".to_owned(), snip.as_str().into()));
  }
  JsonValue::Object(fs)
}

fn caller_json(c: &CallerLocation) -> JsonValue {
  let mut fs = vec![
    ("name".to_owned(), c.name.as_str().into()),
    ("kind".to_owned(), c.kind.into()),
    ("file".to_owned(), c.file.as_str().into()),
    ("line".to_owned(), c.line.into()),
    ("col".to_owned(), c.col.into()),
    ("is_test".to_owned(), c.is_test.into()),
  ];
  if let Some(ref snip) = c.snippet {
    fs.push(("snippet".to_owned(), snip.as_str().into()));
  }
  JsonValue::Object(fs)
}

fn inspect_sym(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &[
    "file", "workspace", "line", "symbol", "occurrence", "col", "include_references",
    "max_references", "cursor", "include_callers", "include_implementations",
    "include_type_definition", "include_callees", "include_snippets", "wait_ready_ms",
  ])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let file = req_s(a, "file")?;
  let line = OneBasedLine::new(a.get("line").and_then(JsonValue::as_u32).ok_or(InvalidParams("invalid line"))?).ok_or(InvalidParams("line >= 1"))?;
  let (sym, occ) = (opt_s(a, "symbol")?, usize::try_from(opt_u(a, "occurrence")?.unwrap_or(0)).unwrap_or(usize::MAX));
  let col = match opt_u(a, "col")? { None => None, Some(0) => return Err(InvalidParams("col >= 1").into()), Some(c) => Some(u32::try_from(c).unwrap_or(u32::MAX)) };
  let (inc, cur) = (opt_b(a, "include_references", true)?, opt_s(a, "cursor")?);
  let inc_callers = opt_b(a, "include_callers", false)?;
  let inc_impl = opt_b(a, "include_implementations", false)?;
  let inc_tdef = opt_b(a, "include_type_definition", false)?;
  let with_callees = opt_b(a, "include_callees", false)?;
  let inc_snippets = opt_b(a, "include_snippets", false)?;
  let max_r = match opt_u(a, "max_references")? { None => 15, Some(0) => return Err(InvalidParams("max_references >= 1").into()), Some(n) => usize::try_from(n.min(50)).unwrap_or(50) };
  if cur.is_some_and(|c| !c.is_empty() && c.parse::<usize>().is_err()) { return Err(InvalidParams("invalid cursor").into()); }
  let r = s.inspect_symbol_options(
    Path::new(file),
    line,
    sym,
    occ,
    col,
    InspectSymbolOptions {
      include_references: inc,
      max_references: max_r,
      cursor: cur,
      include_callers: inc_callers,
      include_implementations: inc_impl,
      include_type_definition: inc_tdef,
      include_callees: with_callees,
      include_snippets: inc_snippets,
    },
    CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms },
  )?;
  let mut extra = vec![("server_status".to_owned(), server_status_json(&r.server_status))];
  if inc_callers {
    extra.push(("callers".to_owned(), JsonValue::Array(r.callers.iter().map(caller_json).collect())));
    extra.push(("callers_supported".to_owned(), r.callers_supported.into()));
    extra.push(("callers_truncated".to_owned(), r.callers_truncated.into()));
  }
  if inc_impl {
    extra.push(("implementations".to_owned(), JsonValue::Array(r.implementations.iter().map(loc_json).collect())));
    extra.push(("implementations_supported".to_owned(), r.implementations_supported.into()));
  }
  if inc_tdef {
    extra.push(("type_definitions".to_owned(), JsonValue::Array(r.type_definitions.iter().map(loc_json).collect())));
    extra.push(("type_definition_supported".to_owned(), r.type_definition_supported.into()));
  }
  if with_callees {
    extra.push(("callees".to_owned(), JsonValue::Array(r.callees.iter().map(caller_json).collect())));
    extra.push(("callees_supported".to_owned(), r.callees_supported.into()));
    extra.push(("callees_truncated".to_owned(), r.callees_truncated.into()));
  }
  extra.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if !r.inactive_stacks.is_empty() {
    extra.push(("inactive_stacks".to_owned(), str_array(&r.inactive_stacks)));
    extra.push(("active_stacks".to_owned(), str_array(&r.active_stacks)));
    if r.skipped_untrusted.is_empty() {
      extra.push(("hint".to_owned(), stack_inactive_hint(&r.inactive_stacks, &r.active_stacks).into()));
    }
  }
  Ok(with_fields(obj([
    ("file", r.file.into()), ("matched_line", r.matched_line.into()), ("hover", r.hover.map_or(JsonValue::Null, JsonValue::from)),
    ("definitions", JsonValue::Array(r.definitions.iter().map(loc_json).collect())),
    ("prod_references", JsonValue::Array(r.prod_references.iter().map(loc_json).collect())),
    ("test_references", JsonValue::Array(r.test_references.iter().map(loc_json).collect())),
    ("total_references", r.total_references.into()), ("next_cursor", r.next_cursor.map_or(JsonValue::Null, JsonValue::from)),
  ]), extra))
}

const VALID_SYMBOL_KINDS: &[&str] = &[
  "file", "module", "namespace", "package", "class", "method", "property", "field", "constructor",
  "enum", "interface", "function", "variable", "constant", "string", "number", "boolean", "array",
  "object", "key", "null", "enum_member", "struct", "event", "operator", "type_parameter",
];

fn find_sym(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["query", "workspace", "kind", "max_results", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let query = req_s(a, "query")?;
  if query.trim().is_empty()
    || query.len() > MAX_FIND_SYMBOL_QUERY_BYTES
    || kvor_core::has_control_or_bidi(query)
  {
    return Err(InvalidParams("query must be 1..=128 non-control non-bidi bytes").into());
  }
  let kind = opt_s(a, "kind")?;
  if let Some(k) = kind
    && !VALID_SYMBOL_KINDS.contains(&k)
  {
    return Err(InvalidParams("invalid symbol kind").into());
  }
  let max_results = match opt_u(a, "max_results")? {
    None => DEFAULT_FIND_SYMBOL_RESULTS,
    Some(0) => return Err(InvalidParams("max_results must be 1..=50").into()),
    Some(n) if n > MAX_FIND_SYMBOL_RESULTS as u64 => return Err(InvalidParams("max_results must be 1..=50").into()),
    Some(n) => usize::try_from(n).unwrap_or(MAX_FIND_SYMBOL_RESULTS),
  };
  let rep = s.find_symbol_with(query, kind, max_results, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let sym_json = |sym: &FindSymbolItem| {
    let mut fs = vec![
      ("name".to_owned(), sym.name.as_str().into()),
      ("kind".to_owned(), sym.kind.into()),
      ("file".to_owned(), sym.file.as_str().into()),
      ("line".to_owned(), sym.line.into()),
      ("col".to_owned(), sym.col.into()),
    ];
    if let Some(ref c) = sym.container {
      fs.push(("container".to_owned(), c.as_str().into()));
    }
    JsonValue::Object(fs)
  };
  let mut shown: Vec<JsonValue> = rep.symbols.iter().map(sym_json).collect();
  let mut truncated = rep.truncated;
  loop {
    let mut fields = vec![
      ("query".to_owned(), rep.query.as_str().into()),
      ("symbols".to_owned(), JsonValue::Array(shown.clone())),
      ("total_symbols".to_owned(), rep.total_symbols.into()),
      ("truncated".to_owned(), truncated.into()),
      ("workspace_symbol_supported".to_owned(), rep.workspace_symbol_supported.into()),
      ("server_status".to_owned(), server_status_json(&rep.server_status)),
    ];
    fields.extend(untrusted_fields(&rep.workspace, &rep.skipped_untrusted));
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES || shown.is_empty() {
      return Ok(cand);
    }
    shown.pop();
    truncated = true;
  }
}

fn file_outline_call(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "workspace", "max_symbols", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let file = req_s(a, "file")?;
  let max_symbols = match opt_u(a, "max_symbols")? {
    None => DEFAULT_OUTLINE_SYMBOLS,
    Some(0) => return Err(InvalidParams("max_symbols must be 1..=200").into()),
    Some(n) if n > MAX_OUTLINE_SYMBOLS as u64 => return Err(InvalidParams("max_symbols must be 1..=200").into()),
    Some(n) => usize::try_from(n).unwrap_or(MAX_OUTLINE_SYMBOLS),
  };
  let r = s.file_outline_with(Path::new(file), max_symbols, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let sym_json = |sym: &OutlineSymbol| {
    let mut fs = vec![
      ("name".to_owned(), sym.name.as_str().into()),
      ("kind".to_owned(), sym.kind.into()),
      ("start_line".to_owned(), sym.start_line.into()),
      ("end_line".to_owned(), sym.end_line.into()),
    ];
    if let Some(c) = &sym.container {
      fs.push(("container".to_owned(), c.as_str().into()));
    }
    JsonValue::Object(fs)
  };
  let mut fields = vec![
    ("file".to_owned(), r.file.into()),
    ("symbols".to_owned(), JsonValue::Array(r.symbols.iter().map(sym_json).collect())),
    ("total_symbols".to_owned(), r.total_symbols.into()),
    ("truncated".to_owned(), r.truncated.into()),
    ("outline_supported".to_owned(), r.outline_supported.into()),
    ("server_status".to_owned(), server_status_json(&r.server_status)),
  ];
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if !r.inactive_stacks.is_empty() {
    fields.push(("inactive_stacks".to_owned(), str_array(&r.inactive_stacks)));
    fields.push(("active_stacks".to_owned(), str_array(&r.active_stacks)));
    if r.skipped_untrusted.is_empty() {
      fields.push(("hint".to_owned(), stack_inactive_hint(&r.inactive_stacks, &r.active_stacks).into()));
    }
  }
  Ok(JsonValue::Object(fields))
}

#[derive(Copy, Clone)]
enum ExploreMode {
  Ego,
  Impact,
  Hotspots,
  FileCoupling,
}

impl ExploreMode {
  const fn as_str(self) -> &'static str {
    match self {
      Self::Ego => "ego",
      Self::Impact => "impact",
      Self::Hotspots => "hotspots",
      Self::FileCoupling => "file_coupling",
    }
  }
}

struct GraphRefreshMeta {
  added_files: usize,
  modified_files: usize,
  deleted_files: usize,
  hydrated_files: usize,
  capped: bool,
  skipped_untrusted: Vec<&'static str>,
}

struct GraphHeader<'a> {
  mode: ExploreMode,
  status: &'static str,
  ws: &'a Path,
  stale_file_count: usize,
  refresh: Option<&'a GraphRefreshMeta>,
  symbol: Option<&'a str>,
  hops: u8,
}

enum GraphBody {
  Coupling(Vec<JsonValue>),
  Hotspots(Vec<JsonValue>),
  Ego { seeds: Vec<JsonValue>, nodes: Vec<JsonValue>, edges: Vec<JsonValue> },
  Impact { seeds: Vec<JsonValue>, impacted: Vec<JsonValue>, edges: Vec<JsonValue> },
}

fn clean_cap(raw: &str, max_bytes: usize) -> String {
  let mut out = kvor_core::strip_control_and_bidi(raw);
  trunc_s(&mut out, max_bytes);
  out
}

fn graph_node_json(n: &NodeSummary) -> JsonValue {
  let mut fs = vec![
    ("id".to_owned(), n.id.0.into()),
    ("kind".to_owned(), n.kind.into()),
    ("name".to_owned(), clean_cap(&n.name, 512).into()),
    ("file".to_owned(), clean_cap(&n.file, 512).into()),
    ("start_line".to_owned(), n.start_line.into()),
    ("end_line".to_owned(), n.end_line.into()),
    ("lang".to_owned(), clean_cap(&n.lang, 64).into()),
  ];
  if let Some(ref c) = n.container {
    fs.push(("container".to_owned(), clean_cap(c, 256).into()));
  }
  JsonValue::Object(fs)
}

fn graph_edge_json(e: &EdgeSummary) -> JsonValue {
  obj([
    ("from", e.from.0.into()),
    ("to", e.to.0.into()),
    ("kind", e.kind.into()),
    ("site_count", e.site_count.into()),
    ("site_file", clean_cap(&e.site_file, 512).into()),
  ])
}

fn coupling_entry_json(c: &FileCouplingEntry) -> JsonValue {
  obj([
    ("from_file", clean_cap(&c.from_file, 512).into()),
    ("to_file", clean_cap(&c.to_file, 512).into()),
    ("call_sites", c.call_sites.into()),
    ("ref_sites", c.ref_sites.into()),
    ("total_sites", c.total_sites.into()),
    ("edge_count", c.edge_count.into()),
  ])
}

fn hotspot_entry_json(h: &HotspotEntry) -> JsonValue {
  obj([
    ("node", graph_node_json(&h.node)),
    ("fan_in", h.fan_in.into()),
    ("fan_out", h.fan_out.into()),
    ("total_degree", h.total_degree.into()),
    ("call_in", h.call_in.into()),
    ("ref_in", h.ref_in.into()),
    ("call_out", h.call_out.into()),
    ("ref_out", h.ref_out.into()),
  ])
}

fn impact_entry_json(it: &ImpactEntry) -> JsonValue {
  obj([("hop", u32::from(it.hop).into()), ("node", graph_node_json(&it.node))])
}

fn json_encoded_len(val: &JsonValue, scratch: &mut Vec<u8>) -> usize {
  scratch.clear();
  write_json(scratch, val);
  scratch.len()
}

/// Returns `(kept_count, added_bytes_over_empty_array)` for the longest prefix fitting in `budget`.
fn fit_array_prefix(items: &[JsonValue], budget: usize, scratch: &mut Vec<u8>) -> (usize, usize) {
  let mut extra = 0usize;
  let mut kept = 0usize;
  for item in items {
    let add = json_encoded_len(item, scratch).saturating_add(usize::from(kept > 0));
    if extra.saturating_add(add) > budget {
      break;
    }
    extra = extra.saturating_add(add);
    kept += 1;
  }
  (kept, extra)
}

fn push_graph_fixed_fields(fields: &mut Vec<(String, JsonValue)>, hdr: &GraphHeader<'_>, truncated: bool) {
  fields.push(("mode".to_owned(), hdr.mode.as_str().into()));
  fields.push(("graph_status".to_owned(), hdr.status.into()));
  fields.push(("stale_file_count".to_owned(), hdr.stale_file_count.into()));
  fields.push(("truncated".to_owned(), truncated.into()));
  if matches!(hdr.mode, ExploreMode::Ego | ExploreMode::Impact) {
    if let Some(sym) = hdr.symbol {
      fields.push(("symbol".to_owned(), sym.into()));
    }
    fields.push(("hops".to_owned(), u32::from(hdr.hops).into()));
  }
  if let Some(ref_meta) = hdr.refresh {
    fields.push(("refreshed".to_owned(), true.into()));
    fields.push(("added_files".to_owned(), ref_meta.added_files.into()));
    fields.push(("modified_files".to_owned(), ref_meta.modified_files.into()));
    fields.push(("deleted_files".to_owned(), ref_meta.deleted_files.into()));
    fields.push(("hydrated_files".to_owned(), ref_meta.hydrated_files.into()));
    fields.push(("refresh_capped".to_owned(), ref_meta.capped.into()));
    fields.extend(untrusted_fields(hdr.ws, &ref_meta.skipped_untrusted));
  }
}

fn budget_graph_response(
  hdr: &GraphHeader<'_>,
  mut stale_files: Vec<JsonValue>,
  mut body: GraphBody,
  mut truncated: bool,
) -> JsonValue {
  let mut scratch = Vec::with_capacity(512);
  let mut base_fields = Vec::with_capacity(20);
  push_graph_fixed_fields(&mut base_fields, hdr, truncated);
  base_fields.push(("stale_files".to_owned(), JsonValue::Array(Vec::new())));
  match hdr.mode {
    ExploreMode::FileCoupling => base_fields.push(("coupling".to_owned(), JsonValue::Array(Vec::new()))),
    ExploreMode::Hotspots => base_fields.push(("hotspots".to_owned(), JsonValue::Array(Vec::new()))),
    ExploreMode::Ego => {
      base_fields.push(("seeds".to_owned(), JsonValue::Array(Vec::new())));
      base_fields.push(("nodes".to_owned(), JsonValue::Array(Vec::new())));
      base_fields.push(("edges".to_owned(), JsonValue::Array(Vec::new())));
    }
    ExploreMode::Impact => {
      base_fields.push(("seeds".to_owned(), JsonValue::Array(Vec::new())));
      base_fields.push(("impacted".to_owned(), JsonValue::Array(Vec::new())));
      base_fields.push(("edges".to_owned(), JsonValue::Array(Vec::new())));
    }
  }
  let base_bytes = json_encoded_len(&JsonValue::Object(base_fields), &mut scratch);
  let mut remaining = MAX_DIAG_PAYLOAD_BYTES.saturating_sub(base_bytes);

  let (kept_stale, stale_extra) = fit_array_prefix(&stale_files, remaining, &mut scratch);
  let stale_trimmed = kept_stale < stale_files.len();
  stale_files.truncate(kept_stale);
  remaining = remaining.saturating_sub(stale_extra);

  match &mut body {
    GraphBody::Coupling(rows) | GraphBody::Hotspots(rows) => {
      let budget = if stale_trimmed { 0 } else { remaining };
      let (kept, _) = fit_array_prefix(rows, budget, &mut scratch);
      if kept < rows.len() {
        truncated = true;
      }
      rows.truncate(kept);
    }
    GraphBody::Ego { seeds, nodes, edges } => {
      let (kept_seeds, seeds_extra) = if stale_trimmed { (0, 0) } else { fit_array_prefix(seeds, remaining, &mut scratch) };
      let seeds_trimmed = kept_seeds < seeds.len();
      seeds.truncate(kept_seeds);
      remaining = remaining.saturating_sub(seeds_extra);

      let (kept_nodes, nodes_extra) = if stale_trimmed || seeds_trimmed { (0, 0) } else { fit_array_prefix(nodes, remaining, &mut scratch) };
      let nodes_trimmed = kept_nodes < nodes.len();
      nodes.truncate(kept_nodes);
      remaining = remaining.saturating_sub(nodes_extra);

      let kept_edges = if stale_trimmed || seeds_trimmed || nodes_trimmed { 0 } else { fit_array_prefix(edges, remaining, &mut scratch).0 };
      if seeds_trimmed || nodes_trimmed || kept_edges < edges.len() {
        truncated = true;
      }
      edges.truncate(kept_edges);
    }
    GraphBody::Impact { seeds, impacted, edges } => {
      let (kept_seeds, seeds_extra) = if stale_trimmed { (0, 0) } else { fit_array_prefix(seeds, remaining, &mut scratch) };
      let seeds_trimmed = kept_seeds < seeds.len();
      seeds.truncate(kept_seeds);
      remaining = remaining.saturating_sub(seeds_extra);

      let (kept_imp, imp_extra) = if stale_trimmed || seeds_trimmed { (0, 0) } else { fit_array_prefix(impacted, remaining, &mut scratch) };
      let imp_trimmed = kept_imp < impacted.len();
      impacted.truncate(kept_imp);
      remaining = remaining.saturating_sub(imp_extra);

      let kept_edges = if stale_trimmed || seeds_trimmed || imp_trimmed { 0 } else { fit_array_prefix(edges, remaining, &mut scratch).0 };
      if seeds_trimmed || imp_trimmed || kept_edges < edges.len() {
        truncated = true;
      }
      edges.truncate(kept_edges);
    }
  }

  let mut fields = Vec::with_capacity(20);
  push_graph_fixed_fields(&mut fields, hdr, truncated);
  fields.push(("stale_files".to_owned(), JsonValue::Array(stale_files)));
  match body {
    GraphBody::Coupling(rows) => fields.push(("coupling".to_owned(), JsonValue::Array(rows))),
    GraphBody::Hotspots(rows) => fields.push(("hotspots".to_owned(), JsonValue::Array(rows))),
    GraphBody::Ego { seeds, nodes, edges } => {
      fields.push(("seeds".to_owned(), JsonValue::Array(seeds)));
      fields.push(("nodes".to_owned(), JsonValue::Array(nodes)));
      fields.push(("edges".to_owned(), JsonValue::Array(edges)));
    }
    GraphBody::Impact { seeds, impacted, edges } => {
      fields.push(("seeds".to_owned(), JsonValue::Array(seeds)));
      fields.push(("impacted".to_owned(), JsonValue::Array(impacted)));
      fields.push(("edges".to_owned(), JsonValue::Array(edges)));
    }
  }
  JsonValue::Object(fields)
}

fn explore_graph(s: &WorkspaceSession, a: &JsonValue, read_only: bool) -> Result<JsonValue, CallErr> {
  explore_graph_with_state_dir(s, a, read_only, None)
}

struct ExploreArgs<'a> {
  mode: ExploreMode,
  symbol: Option<&'a str>,
  hops: u8,
  limit: usize,
  refresh: bool,
  ws_opt: Option<&'a Path>,
  wait_ms: Option<u64>,
}

fn parse_explore_graph_args(a: &JsonValue) -> Result<ExploreArgs<'_>, InvalidParams> {
  keys(a, &["mode", "symbol", "hops", "limit", "refresh", "workspace", "wait_ready_ms"])?;
  let mode = match req_s(a, "mode")? {
    "ego" => ExploreMode::Ego,
    "impact" => ExploreMode::Impact,
    "hotspots" => ExploreMode::Hotspots,
    "file_coupling" => ExploreMode::FileCoupling,
    _ => return Err(InvalidParams("mode must be ego, impact, hotspots, or file_coupling")),
  };
  let symbol = opt_s(a, "symbol")?;
  if let Some(sym) = symbol
    && (sym.trim().is_empty()
      || sym.len() > MAX_GRAPH_SYMBOL_BYTES
      || kvor_core::has_control_or_bidi(sym))
  {
    return Err(InvalidParams("symbol must be 1..=256 non-control non-bidi bytes"));
  }
  if matches!(mode, ExploreMode::Ego | ExploreMode::Impact) && symbol.is_none() {
    return Err(InvalidParams("symbol is required for ego and impact modes"));
  }
  let hops = match opt_u(a, "hops")? {
    None => DEFAULT_GRAPH_HOPS,
    Some(n @ 1..=MAX_GRAPH_HOPS) => u8::try_from(n).unwrap_or(DEFAULT_GRAPH_HOPS),
    Some(_) => return Err(InvalidParams("hops must be 1..=3")),
  };
  let limit = match opt_u(a, "limit")? {
    None => DEFAULT_GRAPH_LIMIT,
    Some(n @ 1..=MAX_GRAPH_LIMIT) => usize::try_from(n).unwrap_or(DEFAULT_GRAPH_LIMIT),
    Some(_) => return Err(InvalidParams("limit must be 1..=50")),
  };
  let refresh = opt_b(a, "refresh", false)?;
  let (ws_opt, wait_ms) = call_options(a)?;
  Ok(ExploreArgs { mode, symbol, hops, limit, refresh, ws_opt, wait_ms })
}

fn build_graph_body(graph: &CodeGraph, args: &ExploreArgs<'_>) -> (GraphBody, bool) {
  match args.mode {
    ExploreMode::FileCoupling => {
      let mut rows = file_coupling(graph, args.limit.saturating_add(1));
      let trunc = rows.len() > args.limit;
      rows.truncate(args.limit);
      (GraphBody::Coupling(rows.iter().map(coupling_entry_json).collect()), trunc)
    }
    ExploreMode::Hotspots => {
      let mut rows = hotspots(graph, args.limit.saturating_add(1));
      let trunc = rows.len() > args.limit;
      rows.truncate(args.limit);
      (GraphBody::Hotspots(rows.iter().map(hotspot_entry_json).collect()), trunc)
    }
    ExploreMode::Ego => {
      let res = ego(graph, args.symbol.unwrap_or_default(), args.hops, args.limit);
      (
        GraphBody::Ego {
          seeds: res.seeds.iter().map(graph_node_json).collect(),
          nodes: res.nodes.iter().map(graph_node_json).collect(),
          edges: res.edges.iter().map(graph_edge_json).collect(),
        },
        res.truncated,
      )
    }
    ExploreMode::Impact => {
      let res = impact(graph, args.symbol.unwrap_or_default(), args.hops, args.limit);
      (
        GraphBody::Impact {
          seeds: res.seeds.iter().map(graph_node_json).collect(),
          impacted: res.impacted.iter().map(impact_entry_json).collect(),
          edges: res.edges.iter().map(graph_edge_json).collect(),
        },
        res.truncated,
      )
    }
  }
}

enum GraphLoadOutcome {
  Missing,
  Loaded {
    snap_stamp: Option<FileStatStamp>,
    graph: Arc<CodeGraph>,
    graph_bytes: Option<usize>,
    hash_cache: Arc<Mutex<FileHashCache>>,
    cache_hit: bool,
  },
}

fn load_or_reuse_graph(
  cache: &SessionGraphCache,
  ws: &Path,
  ws_id: &kvor_core::WorkspaceId,
  snap_path: &Path,
  cache_key: &GraphCacheKey,
  refresh: bool,
) -> Result<GraphLoadOutcome, CallErr> {
  let empty_or_missing = || {
    cache.0.lock().unwrap_or_else(PoisonError::into_inner).remove(cache_key);
    if refresh {
      GraphLoadOutcome::Loaded {
        snap_stamp: None,
        graph: Arc::new(CodeGraph::new()),
        graph_bytes: None,
        hash_cache: Arc::new(Mutex::new(FileHashCache::new())),
        cache_hit: false,
      }
    } else {
      GraphLoadOutcome::Missing
    }
  };
  let evict_io_err = |err: SnapshotError| {
    cache.0.lock().unwrap_or_else(PoisonError::into_inner).remove(cache_key);
    CallErr::Domain(KvorError::Io(
      ws.to_path_buf(),
      std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()),
    ))
  };

  // Always run directory/symlink/security checks on every call before consulting the in-memory cache.
  let disk_stamp = match snapshot_file_stamp(snap_path) {
    Ok(st) => st,
    Err(SnapshotError::NotFound) => return Ok(empty_or_missing()),
    Err(err) => return Err(evict_io_err(err)),
  };
  let racy_clean = is_racy_clean(disk_stamp, SystemTime::now());
  // On refresh, take ownership out of the cache so Arc::make_mut mutates in place when uncontended
  // and never leaves partial state in GraphCache if harvesting fails.
  let cached = {
    let mut gc = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
    if refresh {
      gc.take(cache_key).map(|e| (e.snap_stamp, e.graph, e.graph_bytes, e.hash_cache))
    } else {
      gc.get(cache_key)
    }
  };
  let hash_cache = match cached {
    Some((cached_stamp, cached_graph, cached_graph_bytes, cached_hashes))
      if cached_stamp == disk_stamp && racy_clean =>
    {
      return Ok(GraphLoadOutcome::Loaded {
        snap_stamp: Some(disk_stamp),
        graph: cached_graph,
        graph_bytes: Some(cached_graph_bytes),
        hash_cache: cached_hashes,
        cache_hit: true,
      });
    }
    Some((_, _, _, cached_hashes)) => cached_hashes,
    None => Arc::new(Mutex::new(FileHashCache::new())),
  };
  match load_snapshot(snap_path, Some(ws_id)) {
    Ok(loaded) => Ok(GraphLoadOutcome::Loaded {
      snap_stamp: Some(disk_stamp),
      graph: Arc::new(loaded.graph),
      graph_bytes: None,
      hash_cache,
      cache_hit: false,
    }),
    Err(SnapshotError::NotFound) => Ok(empty_or_missing()),
    Err(err) => Err(evict_io_err(err)),
  }
}

#[allow(clippy::too_many_arguments)]
fn refresh_cached_graph(
  s: &WorkspaceSession,
  cache: &SessionGraphCache,
  ws: &Path,
  snap_path: &Path,
  cache_key: GraphCacheKey,
  effective_wait_ms: u64,
  graph_arc: &mut Arc<CodeGraph>,
  hash_cache: &Arc<Mutex<FileHashCache>>,
) -> Result<(GraphRefreshMeta, kvor_graph::StalenessReport), CallErr> {
  // Start refresh deadline after cache checkout / snapshot load.
  let harvest_opts = HarvestOptions {
    max_edge_symbols: DEFAULT_MAX_EDGE_SYMBOLS,
    wait_ready_ms: Some(effective_wait_ms),
    snapshot_path: Some(snap_path.to_path_buf()),
    max_dirty_files: Some(MAX_GRAPH_REFRESH_FILES),
    deadline: Some(Instant::now() + Duration::from_millis(effective_wait_ms)),
    ..HarvestOptions::default()
  };
  let graph_mut = Arc::make_mut(graph_arc);
  let rep = {
    let mut hc = hash_cache.lock().unwrap_or_else(PoisonError::into_inner);
    harvest_workspace_cached(s, ws, graph_mut, &harvest_opts, &mut hc)
  }
  .map_err(|err| {
    CallErr::Domain(KvorError::Io(ws.to_path_buf(), std::io::Error::other(err.to_string())))
  })?;
  graph_mut.shrink_for_read_only();
  let rem_stale = rep.remaining_staleness.unwrap_or_default();
  if let Ok(new_stamp) = snapshot_file_stamp(snap_path)
    && s.allowed_roots().contains(ws)
  {
    let graph_bytes = graph_arc.estimated_heap_bytes();
    let hc_bytes = hash_cache_estimated_bytes(hash_cache);
    let max_bytes = max_graph_cache_bytes(s);
    let mut gc = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
    if s.allowed_roots().contains(ws) {
      gc.upsert_with_budget(
        cache_key,
        new_stamp,
        Arc::clone(graph_arc),
        graph_bytes,
        Arc::clone(hash_cache),
        hc_bytes,
        max_bytes,
      );
    }
  }
  Ok((
    GraphRefreshMeta {
      added_files: rep.added_files,
      modified_files: rep.modified_files,
      deleted_files: rep.deleted_files,
      hydrated_files: rep.hydrated_files,
      capped: rep.capped,
      skipped_untrusted: rep.skipped_untrusted.into_iter().collect(),
    },
    rem_stale,
  ))
}

#[allow(clippy::too_many_arguments)]
fn sync_cache_after_staleness(
  s: &WorkspaceSession,
  cache: &SessionGraphCache,
  ws: &Path,
  cache_key: GraphCacheKey,
  snap_stamp_opt: Option<FileStatStamp>,
  graph_arc: &Arc<CodeGraph>,
  graph_bytes_opt: Option<usize>,
  hash_cache: Arc<Mutex<FileHashCache>>,
  cache_hit: bool,
) {
  let hc_bytes = hash_cache_estimated_bytes(&hash_cache);
  let max_bytes = max_graph_cache_bytes(s);
  if cache_hit {
    let graph_bytes = graph_bytes_opt.unwrap_or_else(|| graph_arc.estimated_heap_bytes());
    cache.0.lock().unwrap_or_else(PoisonError::into_inner).update_entry_bytes(
      &cache_key,
      &hash_cache,
      graph_bytes.saturating_add(hc_bytes),
      max_bytes,
    );
  } else if let Some(stamp) = snap_stamp_opt
    && s.allowed_roots().contains(ws)
  {
    let graph_bytes = graph_arc.estimated_heap_bytes();
    let mut gc = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
    if s.allowed_roots().contains(ws) {
      gc.upsert_with_budget(
        cache_key,
        stamp,
        Arc::clone(graph_arc),
        graph_bytes,
        hash_cache,
        hc_bytes,
        max_bytes,
      );
    }
  }
}

fn explore_graph_with_state_dir(
  s: &WorkspaceSession,
  a: &JsonValue,
  read_only: bool,
  override_kvor_dir: Option<&Path>,
) -> Result<JsonValue, CallErr> {
  let args = parse_explore_graph_args(a)?;
  if read_only && args.refresh {
    return Err(CallErr::Domain(KvorError::ReadOnly));
  }

  let ws = s.resolve_workspace_for_call(args.ws_opt, &[])?;
  let owned_kvor_dir;
  let kvor_dir = if let Some(dir) = override_kvor_dir {
    dir
  } else {
    let Some(resolved) = kvor_core::resolve_kvor_dir() else {
      return Err(CallErr::Domain(KvorError::Io(
        ws,
        std::io::Error::new(
          std::io::ErrorKind::NotFound,
          "kvor state directory is unavailable (KVOR_HOME/HOME/USERPROFILE unset or invalid)",
        ),
      )));
    };
    owned_kvor_dir = resolved.kvor_dir;
    &owned_kvor_dir
  };

  let ws_id = kvor_core::WorkspaceId::from_canonical_dir(&ws);
  let snap_path = snapshot_path(kvor_dir, &ws_id);
  let cache_key: GraphCacheKey = (ws.clone(), ws_id.clone(), snap_path.clone());
  let cache = session_graph_cache(s);
  let protected = s.protected_state_dirs();

  let (snap_stamp_opt, mut graph_arc, graph_bytes_opt, hash_cache, cache_hit) =
    match load_or_reuse_graph(&cache, &ws, &ws_id, &snap_path, &cache_key, args.refresh)? {
      GraphLoadOutcome::Missing => {
        return Ok(obj([
          ("mode", args.mode.as_str().into()),
          ("graph_status", "missing".into()),
          ("cache_missing", true.into()),
          ("hint", "No graph cache found. Run `kvor graph build` or call explore_graph with refresh: true.".into()),
        ]));
      }
      GraphLoadOutcome::Loaded { snap_stamp, graph, graph_bytes, hash_cache, cache_hit } => {
        (snap_stamp, graph, graph_bytes, hash_cache, cache_hit)
      }
    };

  let effective_wait_ms = args.wait_ms.unwrap_or(DEFAULT_GRAPH_REFRESH_WAIT_MS);
  let (refresh_meta, stale) = if args.refresh {
    let (meta, rem) = refresh_cached_graph(s, &cache, &ws, &snap_path, cache_key, effective_wait_ms, &mut graph_arc, &hash_cache)?;
    (Some(meta), rem)
  } else {
    let stale_deadline = Some(Instant::now() + Duration::from_millis(effective_wait_ms));
    let stale = {
      let mut hc = hash_cache.lock().unwrap_or_else(PoisonError::into_inner);
      staleness_check_cached_with_deadline(&graph_arc, &ws, &protected, &mut hc, stale_deadline)
    };
    sync_cache_after_staleness(s, &cache, &ws, cache_key, snap_stamp_opt, &graph_arc, graph_bytes_opt, hash_cache, cache_hit);
    (None, stale)
  };
  let stale_files: Vec<JsonValue> = stale
    .stale_files
    .iter()
    .chain(&stale.added_files)
    .chain(&stale.deleted_files)
    .take(MAX_STALE_FILES_SHOWN)
    .map(|p| clean_cap(p, 256).into())
    .collect();
  let status = if refresh_meta
    .as_ref()
    .is_some_and(|m| !m.skipped_untrusted.is_empty())
    && std::fs::symlink_metadata(&snap_path).is_err()
  {
    "missing"
  } else if stale.stale_file_count == 0 && !stale.truncated {
    "fresh"
  } else {
    "stale"
  };

  let (body, truncated) = build_graph_body(&graph_arc, &args);
  let hdr = GraphHeader {
    mode: args.mode,
    status,
    ws: &ws,
    stale_file_count: stale.stale_file_count,
    refresh: refresh_meta.as_ref(),
    symbol: args.symbol,
    hops: args.hops,
  };
  Ok(budget_graph_response(&hdr, stale_files, body, truncated))
}

fn parse_edits_opt(v: Option<&JsonValue>) -> Result<Option<Vec<HunkEdit>>, InvalidParams> {
  match v {
    None | Some(JsonValue::Null) => Ok(None),
    Some(JsonValue::Array(arr)) => {
      if arr.len() > MAX_HUNK_EDITS {
        return Err(InvalidParams("edits exceeds maxItems (128)"));
      }
      let mut out = Vec::with_capacity(arr.len());
      for it in arr {
        keys(it, &["old_text", "new_text", "occurrence"])?;
        out.push(HunkEdit {
          old_text: req_s(it, "old_text")?.to_owned(),
          new_text: req_s(it, "new_text")?.to_owned(),
          occurrence: opt_u(it, "occurrence")?.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        });
      }
      Ok(Some(out))
    }
    Some(_) => Err(InvalidParams("edits must be array")),
  }
}

fn val_edit(s: &WorkspaceSession, a: &JsonValue, read_only: bool) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "changes", "workspace", "edits", "full_content", "write_if_clean", "cross_file", "apply_safe_fixes", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let wic = opt_b(a, "write_if_clean", false)?;
  let cf = opt_b(a, "cross_file", false)?;
  let apply_fixes = opt_b(a, "apply_safe_fixes", false)?;
  if apply_fixes && !wic {
    return Err(InvalidParams("apply_safe_fixes requires write_if_clean: true").into());
  }
  let present = |k: &str| a.get(k).is_some_and(|v| !v.is_null());

  if present("changes") {
    let mode = if wic { WriteMode::WriteIfClean { apply_safe_fixes: apply_fixes } } else { WriteMode::ValidateOnly };
    return val_edit_multi(s, a, read_only, mode, cf, ws_opt, wait_ms);
  }

  let (file, fc) = (req_s(a, "file")?, opt_s(a, "full_content")?);
  let edits = parse_edits_opt(a.get("edits"))?;
  if read_only && wic {
    return Err(CallErr::Domain(KvorError::ReadOnly));
  }
  let r = s.validate_edit_with_fixes(Path::new(file), edits.as_deref(), fc, wic, cf, apply_fixes, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let unvalidated_untrusted = r.is_unvalidated_untrusted();
  let stack_inactive = r.is_stack_inactive();
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("file".into(), r.file.into()),
    ("clean".into(), r.clean.into()),
    ("committed".into(), r.committed.into()),
  ];
  if r.degraded {
    fields.push(("degraded".into(), true.into()));
  }
  if apply_fixes {
    fields.push(("safe_fixes_applied".into(), r.safe_fixes_applied.into()));
    fields.push(("safe_fix_edits_applied".into(), r.safe_fix_edits_applied.into()));
  }
  if stack_inactive {
    fields.push(("status".into(), "stack_inactive".into()));
  } else if unvalidated_untrusted {
    fields.push(("status".into(), "unvalidated_untrusted".into()));
  }
  if stack_inactive || !r.skipped_untrusted.is_empty() {
    fields.push(("validated_by".into(), str_array(&r.validated_by)));
  }
  fields.extend([
    ("introduced_error_count".into(), r.introduced_error_count.into()),
    ("resolved_count".into(), r.resolved_count.into()),
    ("pre_existing_count".into(), r.pre_existing_count.into()),
    ("introduced_diagnostics".into(), JsonValue::Array(cap_list(&r.introduced_diagnostics, 25))),
    ("server_status".into(), server_status_json(&r.server_status)),
  ]);
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if stack_inactive {
    push_inactive_fields(&mut fields, &r.inactive_stacks, &r.active_stacks, &r.skipped_untrusted);
  }
  Ok(JsonValue::Object(fields))
}

#[derive(Clone, Copy)]
enum WriteMode {
  ValidateOnly,
  WriteIfClean { apply_safe_fixes: bool },
}

fn val_edit_multi(
  s: &WorkspaceSession,
  a: &JsonValue,
  read_only: bool,
  mode: WriteMode,
  cf: bool,
  ws_opt: Option<&Path>,
  wait_ms: Option<u64>,
) -> Result<JsonValue, CallErr> {
  let (wic, apply_fixes) = match mode {
    WriteMode::ValidateOnly => (false, false),
    WriteMode::WriteIfClean { apply_safe_fixes } => (true, apply_safe_fixes),
  };
  let has_single_args = ["file", "edits", "full_content"]
    .iter()
    .any(|k| a.get(k).is_some_and(|v| !v.is_null()));
  if has_single_args {
    return Err(InvalidParams("`changes` is mutually exclusive with `file`, `edits`, and `full_content`").into());
  }
  let Some(arr) = a.get("changes").and_then(JsonValue::as_array) else {
    return Err(InvalidParams("changes must be array").into());
  };
  if arr.is_empty() || arr.len() > MAX_MULTI_EDIT_FILES {
    return Err(InvalidParams("changes must have 1..=8 items").into());
  }
  let mut changes = Vec::with_capacity(arr.len());
  let mut total_hunks = 0usize;
  for it in arr {
    keys(it, &["file", "edits", "full_content"])?;
    let f = req_s(it, "file")?;
    let fc = opt_s(it, "full_content")?.map(str::to_owned);
    let ed = parse_edits_opt(it.get("edits"))?;
    if let Some(ref v) = ed {
      total_hunks = total_hunks.saturating_add(v.len());
      if total_hunks > MAX_HUNK_EDITS {
        return Err(InvalidParams("total edits across changes exceeds 128").into());
      }
    }
    changes.push(FileEditRequest { file: PathBuf::from(f), edits: ed, full_content: fc });
  }
  if read_only && wic {
    return Err(CallErr::Domain(KvorError::ReadOnly));
  }
  let r = s.validate_edits_with_fixes(&changes, wic, cf, apply_fixes, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let unvalidated_untrusted = r.is_unvalidated_untrusted();
  let stack_inactive = r.is_stack_inactive();
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("files".into(), JsonValue::Array(r.files.iter().map(|f| JsonValue::from(f.as_str())).collect())),
    ("clean".into(), r.clean.into()),
    ("committed".into(), r.committed.into()),
  ];
  if r.degraded {
    fields.push(("degraded".into(), true.into()));
  }
  if apply_fixes {
    fields.push(("safe_fixes_applied".into(), r.safe_fixes_applied.into()));
    fields.push(("safe_fix_edits_applied".into(), r.safe_fix_edits_applied.into()));
  }
  if stack_inactive {
    fields.push(("status".into(), "stack_inactive".into()));
  } else if unvalidated_untrusted {
    fields.push(("status".into(), "unvalidated_untrusted".into()));
  }
  fields.push(("validated_by".into(), str_array(&r.validated_by)));
  fields.extend([
    ("introduced_error_count".into(), r.introduced_error_count.into()),
    ("resolved_count".into(), r.resolved_count.into()),
    ("pre_existing_count".into(), r.pre_existing_count.into()),
    ("introduced_diagnostics".into(), JsonValue::Array(cap_list(&r.introduced_diagnostics, 25))),
    ("server_status".into(), server_status_json(&r.server_status)),
  ]);
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if stack_inactive {
    push_inactive_fields(&mut fields, &r.inactive_stacks, &r.active_stacks, &r.skipped_untrusted);
  }
  Ok(JsonValue::Object(fields))
}

fn trunc_s(s: &mut String, max_b: usize) {
  if s.len() <= max_b { return; }
  let mut c = max_b.saturating_sub(3);
  while c > 0 && !s.is_char_boundary(c) { c -= 1; }
  s.truncate(c);
  if max_b >= 3 { s.push_str("..."); }
}

fn cap_msg(mut d: NormalizedDiagnostic) -> NormalizedDiagnostic {
  trunc_s(&mut d.message, 512);
  trunc_s(&mut d.source, 64);
  if let Some(ref mut c) = d.code { trunc_s(c, 128); }
  d
}
fn cap_list(ds: &[NormalizedDiagnostic], n: usize) -> Vec<JsonValue> {
  let mut o: Vec<_> = ds.iter().take(n).cloned().map(cap_msg).map(|d| d.to_json()).collect();
  while !o.is_empty() && to_json_string(&JsonValue::Array(o.clone())).len() > 12_000 { o.pop(); }
  o
}

fn ovf_key(d: &NormalizedDiagnostic) -> (&'static str, String, String) {
  let mut dr = d.file.rsplit_once('/').map_or(".", |(p, _)| p).to_owned();
  trunc_s(&mut dr, 128);
  (d.severity.as_str(), d.code.clone().unwrap_or_else(|| "-".into()), dr)
}

#[allow(clippy::too_many_arguments)]
fn budget(checked: usize, ec: usize, wc: usize, ic: usize, hc: usize, degraded: bool, flt: &[NormalizedDiagnostic], max_n: usize, extra: &[(String, JsonValue)]) -> JsonValue {
  let (mut keep, mut max_grp) = (flt.len().min(max_n), 16usize);
  let mut shown: Vec<JsonValue> = flt[..keep].iter().map(NormalizedDiagnostic::to_json).collect();
  let mut map: BTreeMap<(&'static str, String, String), usize> = BTreeMap::new();
  for d in &flt[keep..] { *map.entry(ovf_key(d)).or_insert(0) += 1; }
  loop {
    let mut gs: Vec<_> = map.iter().map(|(k, &c)| (k, c)).collect();
    gs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let grp = gs.into_iter().take(max_grp).map(|((sv, cd, dr), c)| obj([("severity", (*sv).into()), ("code", cd.as_str().into()), ("directory", dr.as_str().into()), ("count", c.into())])).collect();
    let truncated = flt.len() - keep;
    let counts = obj([
      ("error", ec.into()),
      ("warning", wc.into()),
      ("info", ic.into()),
      ("hint", hc.into()),
      ("truncated", truncated.into()),
    ]);
    let mut fields: Vec<(String, JsonValue)> = vec![
      ("checked_files".into(), checked.into()),
      ("error_count".into(), ec.into()),
      ("warning_count".into(), wc.into()),
      ("counts".into(), counts),
    ];
    if degraded {
      fields.push(("degraded".into(), true.into()));
    }
    fields.extend([
      ("total_matching".into(), flt.len().into()),
      ("truncated_count".into(), truncated.into()),
      ("diagnostics".into(), JsonValue::Array(shown.clone())),
      ("overflow_summary".into(), JsonValue::Array(grp)),
    ]);
    fields.extend(extra.iter().cloned());
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES { return cand; }
    if keep > 0 {
      keep -= 1;
      shown.pop();
      *map.entry(ovf_key(&flt[keep])).or_insert(0) += 1;
    } else if max_grp > 0 {
      max_grp -= 1;
    } else {
      return cand;
    }
  }
}

fn estimate_diag_array_tokens(diags: &[NormalizedDiagnostic]) -> u64 {
  let mut total = if diags.is_empty() { 2 } else { 1_u64.saturating_add(diags.len() as u64) };
  let mut scratch = Vec::with_capacity(256);
  for d in diags {
    scratch.clear();
    write_json(&mut scratch, &d.to_json());
    total = total.saturating_add(estimate_tokens(&scratch));
  }
  total
}

fn err_json(e: &KvorError) -> JsonValue {
  if let KvorError::SymbolNotFound(SymbolResolveError::SymbolNotFoundOnLine { searched_line, symbol, snippet }) = e {
    return obj([("error", "symbol_not_found".into()), ("message", e.to_string().into()), ("searched_line", (*searched_line).into()), ("symbol", symbol.as_str().into()), ("snippet", snippet.as_str().into())]);
  }
  if let KvorError::EditConflictWithHint { message, closest_line, snippet } = e {
    return obj([("error", "edit_conflict".into()), ("message", message.as_str().into()), ("closest_line", (*closest_line).into()), ("snippet", snippet.as_str().into())]);
  }
  if let KvorError::PartialCommit { committed, rolled_back, failed, message } = e {
    let arr = |xs: &[String]| JsonValue::Array(xs.iter().map(|s| JsonValue::from(s.as_str())).collect());
    return obj([
      ("error", "partial_commit".into()),
      ("message", message.as_str().into()),
      ("committed", arr(committed)),
      ("rolled_back", arr(rolled_back)),
      ("failed", arr(failed)),
    ]);
  }
  let c = match e {
    KvorError::Path(_) => "path_error", KvorError::ToolNotInstalled { .. } => "tool_not_installed",
    KvorError::UnsupportedFileType(_) => "unsupported_file_type", KvorError::BinaryOrInvalidUtf8(_) => "binary_or_invalid_utf8",
    KvorError::Busy(_) => "busy", KvorError::EditConflict(_) | KvorError::EditConflictWithHint { .. } => "edit_conflict",
    KvorError::SymbolNotFound(_) => "symbol_not_found", KvorError::Lsp(_) => "lsp_error",
    KvorError::WalkLimitExceeded(_) => "walk_limit_exceeded", KvorError::Io(..) => "io_error",
    KvorError::Untrusted { .. } => "untrusted_workspace",
    KvorError::ReadOnly => "read_only",
    KvorError::PartialCommit { .. } => "partial_commit",
  };
  obj([("error", c.into()), ("message", e.to_string().into())])
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_lsp::ByteSpan;
  use std::fs;

  #[test]
  fn streaming_diag_token_sum_matches_full_json_array() {
    let sample = |file: &str, code: Option<&str>, msg: &str| NormalizedDiagnostic {
      file: file.into(),
      line: 12,
      column: 4,
      end_line: 12,
      end_column: 19,
      byte_span: ByteSpan { start: 10, end: 25 },
      severity: DiagSeverity::Error,
      source: "tvek".into(),
      code: code.map(Into::into),
      message: msg.into(),
    };
    let items = [
      sample("a.json", Some("E001"), "unexpected trailing comma"),
      sample("dir/b.json", None, "unicode 🦀 diagnostic payload"),
      sample("c.json", Some("LONG_CODE_IDENTIFIER"), &"word_token ".repeat(40)),
    ];
    for len in 0..=items.len() {
      let slice = &items[..len];
      let full = to_json_string(&JsonValue::Array(slice.iter().map(NormalizedDiagnostic::to_json).collect()));
      assert_eq!(estimate_diag_array_tokens(slice), estimate_tokens(full.as_bytes()), "len={len}");
    }
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice2_mcp_schemas_dispatch_and_partial_commit_json() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{McpDispatcher, mcp_instructions, tools_list_result_with_read_only};
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
    use kvor_json::{parse_json, rpc_request, rpc_response_ok};
    use kvor_lsp::{LspServerHandle, LspSpawnConfig};
    use std::fs;
    use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Tmp(PathBuf);
    impl Tmp {
      fn new(t: &str) -> io::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!("kv-mtools-{t}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
      }
    }
    impl Drop for Tmp {
      fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
    impl Read for ChR {
      fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
        if self.1.position() >= self.1.get_ref().len() as u64 {
          let Ok(v) = self.0.recv() else { return Ok(0) };
          self.1 = Cursor::new(v);
        }
        self.1.read(o)
      }
    }
    struct ChW(mpsc::SyncSender<Vec<u8>>);
    impl Write for ChW {
      fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        if d.is_empty() { return Ok(0); }
        self.0.send(d.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(d.len())
      }
      fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    // 1. Schemas & instructions contracts
    for ro in [false, true] {
      let instr = mcp_instructions(ro);
      assert!(instr.len() <= 900 && instr.contains("file_outline") && instr.contains("include_callers") && instr.contains("changes") && instr.contains("find_symbol"));
      let list = tools_list_result_with_read_only(ro);
      let tools = list.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
      assert_eq!(tools.len(), if ro { 7 } else { 8 });
      let fo = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("file_outline")).ok_or("file_outline")?;
      assert_eq!(fo.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("max_symbols")).and_then(|m| m.get("maximum")).and_then(JsonValue::as_u64), Some(200));
      let ve = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("validate_edit")).ok_or("validate_edit")?;
      assert!(ve.get("inputSchema").and_then(|s| s.get("required")).is_none());
      assert_eq!(ve.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("changes")).and_then(|c| c.get("maxItems")).and_then(JsonValue::as_u64), Some(8));
      let isym = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("inspect_symbol")).ok_or("inspect_symbol")?;
      assert!(isym.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("include_callers")).is_some());
    }

    // 2. PartialCommit error JSON contract
    let pc_json = err_json(&KvorError::PartialCommit {
      committed: vec!["x.py".into()],
      rolled_back: vec!["a.py".into()],
      failed: vec!["b.py".into()],
      message: "rename failed".into(),
    });
    assert_eq!(pc_json.get("error").and_then(JsonValue::as_str), Some("partial_commit"));
    assert_eq!(pc_json.get("committed").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(pc_json.get("rolled_back").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(pc_json.get("failed").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // 3. End-to-end dispatcher tests
    let spawns = Arc::new(AtomicUsize::new(0));
    let sp_cnt = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      sp_cnt.fetch_add(1, Ordering::SeqCst);
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let wsc = ws.to_path_buf();
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let rng = |l: u32| obj([("start", obj([("line", l.into()), ("character", 0.into())])), ("end", obj([("line", l.into()), ("character", 3.into())]))]);
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"documentSymbolProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
            "textDocument/documentSymbol" => JsonValue::Array(vec![
              obj([("name", "Top".into()), ("kind", 12.into()), ("range", rng(0)), ("selectionRange", rng(0))]),
              obj([("name", "Nested".into()), ("kind", 6.into()), ("location", obj([("uri", kvor_core::path_to_file_uri(&wsc.join("a.py")).unwrap_or_default().into()), ("range", rng(1))])), ("containerName", "Top".into())]),
            ]),
            "textDocument/hover" => obj([("contents", "def Top()".into())]),
            "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([("name", "Top".into()), ("kind", 12.into()), ("uri", kvor_core::path_to_file_uri(&wsc.join("a.py")).unwrap_or_default().into()), ("range", rng(0)), ("selectionRange", rng(0))])]),
            "callHierarchy/incomingCalls" => JsonValue::Array(vec![
              obj([("from", obj([("name", "caller1".into()), ("kind", 12.into()), ("uri", kvor_core::path_to_file_uri(&wsc.join("b.py")).unwrap_or_default().into()), ("range", rng(0)), ("selectionRange", rng(0))])), ("fromRanges", JsonValue::Array(vec![rng(0)]))]),
            ]),
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let tmp = Tmp::new("mcp")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("a.py"), "def Top(): pass\n")?;
    fs::write(ws.join("b.py"), "Top()\n")?;
    fs::write(ws.join("lib.rs"), "pub fn f() {}\n")?;

    let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted()));
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let tp = |rep: &JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
      let r = rep.get("result").ok_or("res")?;
      let txt = r.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("txt")?;
      Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(txt)?))
    };
    let tc = |name: &str, args: JsonValue| rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)]));

    // Invalid params -> -32602
    let h1 = obj([("old_text", "x".into()), ("new_text", "y".into())]);
    for (tool, args) in [
      ("validate_edit", obj([("file", "a.py".into()), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("edits", JsonValue::Array(vec![h1.clone()])), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("full_content", "x=1\n".into()), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("changes", JsonValue::Array(Vec::new()))])),
      ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]); 9]))])),
      ("validate_edit", obj([("changes", JsonValue::Array(vec![
        obj([("file", "a.py".into()), ("edits", JsonValue::Array(vec![h1.clone(); 65]))]),
        obj([("file", "b.py".into()), ("edits", JsonValue::Array(vec![h1; 64]))]),
      ]))])),
      ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 0.into())])),
      ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 201.into())])),
      ("file_outline", obj([("file", "a.py".into()), ("wait_ready_ms", 5001.into())])),
    ] {
      let rep = disp.handle_value(&tc(tool, args)).ok_or("rep")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool}");
    }

    // Read-only rejects multi-file write_if_clean: true before spawning, allows file_outline & dry-run
    let ro_sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?.with_read_only(true));
    let ro_disp = McpDispatcher::new(Arc::clone(&ro_sess));
    let spawns_before = spawns.load(Ordering::SeqCst);
    let (ro_err, ro_body) = tp(&ro_disp.handle_value(&tc("validate_edit", obj([
      ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "def Top(): return 1\n".into())])])),
      ("write_if_clean", true.into()),
    ]))).ok_or("ro")?)?;
    assert!(ro_err && ro_body.get("error").and_then(JsonValue::as_str) == Some("read_only"));
    assert_eq!(spawns.load(Ordering::SeqCst), spawns_before);

    let (fo_err, fo_body) = tp(&ro_disp.handle_value(&tc("file_outline", obj([("file", "a.py".into()), ("max_symbols", 1.into())]))).ok_or("fo")?)?;
    assert!(!fo_err && fo_body.get("outline_supported").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!((fo_body.get("total_symbols").and_then(JsonValue::as_u64), fo_body.get("truncated").and_then(JsonValue::as_bool)), (Some(2), Some(true)));
    assert!(fo_body.get("symbols").and_then(JsonValue::as_array).is_some_and(|a| a.len() == 1 && a[0].get("container").is_none()));
    ro_sess.shutdown();

    // Untrusted file_outline -> outline_supported: false + skipped_untrusted + hint
    let (ut_err, ut_body) = tp(&disp.handle_value(&tc("file_outline", obj([("file", "lib.rs".into())]))).ok_or("ut")?)?;
    assert!(!ut_err && ut_body.get("outline_supported").and_then(JsonValue::as_bool) == Some(false));
    assert!(ut_body.get("skipped_untrusted").is_some() && ut_body.get("hint").is_some());

    // inspect_symbol: default omits callers*, include_callers: true includes callers*
    let (_, is_def) = tp(&disp.handle_value(&tc("inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "Top".into())]))).ok_or("is0")?)?;
    assert!(is_def.get("callers").is_none() && is_def.get("callers_supported").is_none() && is_def.get("callers_truncated").is_none());
    let (_, is_cal) = tp(&disp.handle_value(&tc("inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "Top".into()), ("include_callers", true.into())]))).ok_or("is1")?)?;
    assert_eq!(is_cal.get("callers_supported").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(is_cal.get("callers_truncated").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(is_cal.get("callers").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // Multi-file validate_edit commit over MCP
    let (ve_err, ve_body) = tp(&disp.handle_value(&tc("validate_edit", obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "b.py".into()), ("full_content", "Top()\n# ok\n".into())]),
        obj([("file", "a.py".into()), ("full_content", "def Top(): return 2\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ]))).ok_or("ve")?)?;
    assert!(!ve_err && ve_body.get("clean").and_then(JsonValue::as_bool) == Some(true) && ve_body.get("committed").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!(fs::read_to_string(ws.join("a.py"))?, "def Top(): return 2\n");
    assert_eq!(fs::read_to_string(ws.join("b.py"))?, "Top()\n# ok\n");
    sess.shutdown();
    Ok(())
  }

  #[test]
  fn stack_inactive_mcp_tools_and_set_workspace_additive_fields() -> Result<(), Box<dyn std::error::Error>> {
    use crate::McpDispatcher;
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::rpc_request;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("kv-mcp-si-{}-{nanos}", std::process::id()));
    let ws = tmp.join("rust_ws");
    let ws_go = tmp.join("go_ws");
    fs::create_dir_all(ws.join("src"))?;
    fs::create_dir_all(ws.join("scripts"))?;
    fs::create_dir_all(&ws_go)?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws.join("scripts/gen.py"), "x = 1\n")?;
    fs::write(ws_go.join("go.mod"), "module example.com/g\n")?;
    fs::write(ws_go.join("main.go"), "package main\nfunc main() {}\n")?;

    let spawns = Arc::new(AtomicUsize::new(0));
    let sp_bg = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, _| {
      sp_bg.fetch_add(1, Ordering::SeqCst);
      Err(KvorError::Io(subroot.to_path_buf(), std::io::Error::other(format!("unexpected spawn {}", tool.bin_name()))))
    });
    let sess = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&ws, &ws_go])?, &ws, spawner, 1 << 20)?
        .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
    );
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let unwrap_call = |name: &str, args: JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
      let rep = disp
        .handle_value(&rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)])))
        .ok_or("missing reply")?;
      let r = rep.get("result").ok_or("missing result")?;
      let txt = r
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .ok_or("missing text")?;
      Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), kvor_json::parse_json(txt)?))
    };

    // Single-file stack_inactive across all 5 file tools: isError == false, 0 spawns, 0 disk writes
    let (e_gd, gd) = unwrap_call("get_diagnostics", obj([("path", "scripts/gen.py".into())]))?;
    assert!(!e_gd && gd.get("skipped_inactive_files").and_then(JsonValue::as_u64) == Some(1));
    assert!(gd.get("skipped_files").is_none() && gd.get("hint").is_some());

    let (e_fo, fo) = unwrap_call("file_outline", obj([("file", "scripts/gen.py".into())]))?;
    assert!(!e_fo && fo.get("outline_supported").and_then(JsonValue::as_bool) == Some(false) && fo.get("hint").is_some());

    let (e_is, isym) = unwrap_call("inspect_symbol", obj([("file", "scripts/gen.py".into()), ("line", 1.into())]))?;
    assert!(!e_is && isym.get("inactive_stacks").is_some() && isym.get("hint").is_some());

    let (fix_err, fx) = unwrap_call("apply_safe_fixes", obj([("path", "scripts/gen.py".into())]))?;
    assert!(!fix_err && fx.get("changed").and_then(JsonValue::as_bool) == Some(false) && fx.get("hint").is_some());

    let (e_ve, ve) = unwrap_call("validate_edit", obj([
      ("file", "scripts/gen.py".into()),
      ("full_content", "x = 2\n".into()),
      ("write_if_clean", true.into()),
    ]))?;
    assert!(!e_ve && ve.get("status").and_then(JsonValue::as_str) == Some("stack_inactive"));
    assert_eq!(ve.get("clean").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(ve.get("committed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(ve.get("validated_by").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));

    let (multi_err, mve) = unwrap_call("validate_edit", obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "src/lib.rs".into()), ("full_content", "pub fn f() { let _ = 1; }\n".into())]),
        obj([("file", "scripts/gen.py".into()), ("full_content", "x = 2\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ]))?;
    assert!(!multi_err && mve.get("status").and_then(JsonValue::as_str) == Some("stack_inactive"));
    assert_eq!(mve.get("committed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(fs::read_to_string(ws.join("scripts/gen.py"))?, "x = 1\n");
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn f() {}\n");
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // set_workspace returns additive fields & refreshes profile
    let (e_sw, sw) = unwrap_call("set_workspace", obj([("path", ws_go.display().to_string().into())]))?;
    assert!(!e_sw);
    assert_eq!(sw.get("tool_scope").and_then(JsonValue::as_str), Some("auto"));
    assert_eq!(sw.get("detected_stacks"), Some(&JsonValue::Array(vec!["go".into()])));
    assert_eq!(sw.get("active_tools"), Some(&JsonValue::Array(vec!["gopls".into()])));
    assert!(sw.get("missing_active_tools").is_some());
    assert!(sw.get("untrusted_active_tools").is_some());
    assert!(sw.get("inactive_languages").is_some());
    assert!(sw.get("server_status").is_none());

    sess.shutdown();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
  }

  #[test]
  fn slice3_mcp_find_symbol_edit_conflict_hint_and_validation() -> Result<(), Box<dyn std::error::Error>> {
    use crate::McpDispatcher;
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::rpc_request;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("kv-mcp-s3-{}-{nanos}", std::process::id()));
    fs::create_dir_all(tmp.join("src"))?;
    fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"m3\"\nversion = \"0.1.0\"\n")?;
    fs::write(tmp.join("src/lib.rs"), "pub fn compute_sum(x: u32) -> u32 {\n    x + 1\n}\n")?;

    let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, _| {
      Err(KvorError::Io(subroot.to_path_buf(), std::io::Error::other(format!("unexpected spawn {}", tool.bin_name()))))
    });
    let sess = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&tmp])?, &tmp, spawner, 1 << 20)?
        .with_trust_policy(TrustPolicy::untrusted()),
    );
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let tc = |name: &str, args: JsonValue| rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)]));

    // Invalid params -> -32602
    for (tool, args) in [
      ("find_symbol", obj([("query", "   ".into())])),
      ("find_symbol", obj([("query", "a\n".into())])),
      ("find_symbol", obj([("query", "a\u{202E}".into())])),
      ("find_symbol", obj([("query", "x".repeat(129).into())])),
      ("find_symbol", obj([("query", "x".into()), ("kind", "bogus".into())])),
      ("find_symbol", obj([("query", "x".into()), ("max_results", 0.into())])),
      ("find_symbol", obj([("query", "x".into()), ("max_results", 51.into())])),
      ("validate_edit", obj([("file", "src/lib.rs".into()), ("full_content", "pub fn a() {}\n".into()), ("apply_safe_fixes", true.into())])),
      ("apply_safe_fixes", obj([("path", "src/lib.rs".into()), ("paths", JsonValue::Array(vec!["src/lib.rs".into()]))])),
      ("apply_safe_fixes", obj([("paths", JsonValue::Array(Vec::new()))])),
    ] {
      let rep = disp.handle_value(&tc(tool, args)).ok_or("rep")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool}");
    }

    // EditConflictWithHint JSON format
    let hint_json = err_json(&KvorError::EditConflictWithHint {
      message: "hunk #0 not found".into(),
      closest_line: 1,
      snippet: "   1 | pub fn compute_sum(x: u32) -> u32 {".into(),
    });
    assert_eq!(hint_json.get("error").and_then(JsonValue::as_str), Some("edit_conflict"));
    assert_eq!(hint_json.get("closest_line").and_then(JsonValue::as_u64), Some(1));
    assert!(hint_json.get("snippet").and_then(JsonValue::as_str).is_some_and(|s| s.contains("compute_sum")));

    // Untrusted find_symbol returns skipped_untrusted + hint without spawning
    let fs_rep = disp.handle_value(&tc("find_symbol", obj([("query", "compute".into())]))).ok_or("fs")?;
    let fs_txt = fs_rep.get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("txt")?;
    let fs_body = kvor_json::parse_json(fs_txt)?;
    assert_eq!(fs_body.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
    assert!(fs_body.get("hint").is_some());

    sess.shutdown();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn explore_graph_modes_staleness_budget_readonly_and_refresh() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy, WorkspaceId, path_to_file_uri, strip_windows_verbatim_prefix};
    use kvor_graph::{EdgeKind, NodeKind, SymbolInput, now_unix_secs, save_snapshot};
    use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
    use kvor_json::{parse_json, rpc_response_ok};
    use kvor_lsp::{LspServerHandle, LspSpawnConfig};
    use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    struct Tmp(PathBuf);
    impl Tmp {
      fn new(tag: &str) -> io::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
          "kv-eg-{tag}-{}-{nanos}-{}",
          std::process::id(),
          SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
      }
    }
    impl Drop for Tmp {
      fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
    impl Read for ChR {
      fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
        if self.1.position() >= self.1.get_ref().len() as u64 {
          let Ok(v) = self.0.recv() else { return Ok(0) };
          self.1 = Cursor::new(v);
        }
        self.1.read(o)
      }
    }
    struct ChW(mpsc::SyncSender<Vec<u8>>);
    impl Write for ChW {
      fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        if d.is_empty() { return Ok(0); }
        self.0.send(d.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(d.len())
      }
      fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    let tmp = Tmp::new("main")?;
    let ws_raw = tmp.0.join("ws");
    let kvor_dir = tmp.0.join("kvor");
    fs::create_dir_all(ws_raw.join("src"))?;
    fs::create_dir_all(&kvor_dir)?;
    fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"eg\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws_raw.join("src/a.rs"), "pub fn entry() {}\n")?;
    fs::write(ws_raw.join("src/b.rs"), "pub fn leaf() {}\n")?;
    let ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(&kvor_dir, &ws_id);

    let spawns = Arc::new(AtomicUsize::new(0));
    let sp_cnt = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
      if tool != kvor_core::ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: root.to_owned() });
      }
      sp_cnt.fetch_add(1, Ordering::SeqCst);
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let ws_c = subroot.to_path_buf();
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let rng = obj([("start", obj([("line", 0.into()), ("character", 0.into())])), ("end", obj([("line", 0.into()), ("character", 10.into())]))]);
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true,"callHierarchyProvider":false,"referencesProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/documentSymbol" => {
              let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
              let name = uri.rsplit('/').next().unwrap_or("sym").trim_end_matches(".rs");
              JsonValue::Array(vec![obj([("name", name.into()), ("kind", 12.into()), ("range", rng.clone()), ("selectionRange", rng.clone())])])
            }
            "textDocument/references" => {
              let _ = path_to_file_uri(&ws_c);
              JsonValue::Array(Vec::new())
            }
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root.to_owned(), subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted());

    // 1. Invalid params rejected before touching disk or spawning LSPs
    for bad in [
      obj(Vec::<(&str, JsonValue)>::new()),
      obj([("mode", "bogus".into())]),
      obj([("mode", "ego".into())]),
      obj([("mode", "impact".into())]),
      obj([("mode", "ego".into()), ("symbol", "   ".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\n".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\u{202E}".into())]),
      obj([("mode", "ego".into()), ("symbol", "x".repeat(257).into())]),
      obj([("mode", "hotspots".into()), ("hops", 0.into())]),
      obj([("mode", "hotspots".into()), ("hops", 4.into())]),
      obj([("mode", "hotspots".into()), ("limit", 0.into())]),
      obj([("mode", "hotspots".into()), ("limit", 51.into())]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", 5001.into())]),
      obj([("mode", "hotspots".into()), ("extra", true.into())]),
    ] {
      assert!(explore_graph_with_state_dir(&sess, &bad, false, Some(&kvor_dir)).is_err(), "expected invalid params for {bad:?}");
    }

    // 2. read_only rejects refresh: true with ReadOnly and zero spawns / disk writes
    let ro_err = explore_graph_with_state_dir(&sess, &obj([("mode", "hotspots".into()), ("refresh", true.into())]), true, Some(&kvor_dir));
    assert!(matches!(ro_err, Err(CallErr::Domain(KvorError::ReadOnly))));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert!(!snap.exists());

    // 3. Missing snapshot with refresh: false returns graph_status: "missing" + hint, zero spawns
    let missing = explore_graph_with_state_dir(&sess, &obj([("mode", "hotspots".into())]), false, Some(&kvor_dir))
      .map_err(|_| "missing failed")?;
    assert_eq!(missing.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(missing.get("cache_missing").and_then(JsonValue::as_bool), Some(true));
    assert!(missing.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor graph build")));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // 4. Untrusted refresh: true returns skipped_untrusted + hint, zero spawns, no empty snapshot written
    let ut = explore_graph_with_state_dir(&sess, &obj([("mode", "hotspots".into()), ("refresh", true.into())]), false, Some(&kvor_dir))
      .map_err(|_| "untrusted refresh failed")?;
    assert_eq!(ut.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(ut.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
    assert!(ut.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert!(!snap.exists());

    // 5. Save snapshot + verify all 4 modes, staleness capping (10), and <= 16 KiB payload truncation
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
    let sa = g.add_symbol(fa, &SymbolInput { kind: NodeKind::Function, name: "entry".into(), container: None, start_line: 1, start_col: 1, end_line: 2, end_col: 1, lang: "rust".into() })?;
    let sb = g.add_symbol(fb, &SymbolInput { kind: NodeKind::Function, name: "leaf".into(), container: None, start_line: 1, start_col: 1, end_line: 2, end_col: 1, lang: "rust".into() })?;
    g.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, fa)?;
    for i in 0..50u32 {
      let long_name = format!("sym_{i:02}_{}", "z".repeat(420));
      g.add_symbol(fa, &SymbolInput { kind: NodeKind::Function, name: long_name, container: Some("Mod".into()), start_line: 10 + i, start_col: 1, end_line: 10 + i, end_col: 50, lang: "rust".into() })?;
    }
    save_snapshot(&snap, &ws_id, &mut g, now_unix_secs())?;
    for i in 0..12u32 {
      fs::write(ws.join(format!("src/extra_{i:02}.rs")), "pub fn x() {}\n")?;
    }

    let hs = explore_graph_with_state_dir(&sess, &obj([("mode", "hotspots".into()), ("limit", 50.into())]), false, Some(&kvor_dir))
      .map_err(|_| "hotspots failed")?;
    let hs_bytes = to_json_string(&hs);
    assert!(hs_bytes.len() <= MAX_DIAG_PAYLOAD_BYTES, "hotspots exceeded 16KiB: {}", hs_bytes.len());
    assert_eq!(hs.get("graph_status").and_then(JsonValue::as_str), Some("stale"));
    assert_eq!(hs.get("truncated").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(hs.get("stale_file_count").and_then(JsonValue::as_u64), Some(15));
    assert_eq!(hs.get("stale_files").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(10));

    let cp = explore_graph_with_state_dir(&sess, &obj([("mode", "file_coupling".into())]), false, Some(&kvor_dir))
      .map_err(|_| "coupling failed")?;
    assert_eq!(cp.get("coupling").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    let eg = explore_graph_with_state_dir(&sess, &obj([("mode", "ego".into()), ("symbol", "entry".into()), ("hops", 1.into())]), false, Some(&kvor_dir))
      .map_err(|_| "ego failed")?;
    assert_eq!(eg.get("nodes").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(2));
    assert_eq!(eg.get("edges").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    let im = explore_graph_with_state_dir(&sess, &obj([("mode", "impact".into()), ("symbol", "leaf".into()), ("hops", 2.into())]), false, Some(&kvor_dir))
      .map_err(|_| "impact failed")?;
    assert_eq!(im.get("impacted").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    sess.shutdown();

    // 6. Trusted bounded refresh: true refreshes <= 10 dirty files and persists snapshot
    let t_tmp = Tmp::new("refresh")?;
    let tws_raw = t_tmp.0.join("repo");
    let tkvor = t_tmp.0.join("kvor");
    fs::create_dir_all(tws_raw.join("src"))?;
    fs::write(tws_raw.join("Cargo.toml"), "[package]\nname = \"rf\"\nversion = \"0.1.0\"\n")?;
    for i in 0..12u32 {
      fs::write(tws_raw.join(format!("src/f{i:02}.rs")), format!("pub fn f{i:02}() {{}}\n"))?;
    }
    let tws = strip_windows_verbatim_prefix(&fs::canonicalize(&tws_raw)?);
    let tsess = WorkspaceSession::with_spawner(AllowedRoots::new([&tws])?, &tws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&tws)?);
    let rf = explore_graph_with_state_dir(&tsess, &obj([("mode", "hotspots".into()), ("refresh", true.into()), ("wait_ready_ms", 2000.into())]), false, Some(&tkvor))
      .map_err(|_| "refresh failed")?;
    assert_eq!(rf.get("refreshed").and_then(JsonValue::as_bool), Some(true));
    assert!(rf.get("added_files").and_then(JsonValue::as_u64).is_some_and(|n| (1..=10).contains(&n)));
    assert_eq!(rf.get("added_files"), rf.get("hydrated_files"));
    assert_eq!(rf.get("refresh_capped").and_then(JsonValue::as_bool), Some(true));
    assert!(rf.get("stale_file_count").and_then(JsonValue::as_u64).is_some_and(|n| n >= 3));
    assert!(snapshot_path(&tkvor, &WorkspaceId::from_canonical_dir(&tws)).exists());
    tsess.shutdown();
    Ok(())
  }

  #[test]
  fn session_graph_cache_byte_cap_isolation_root_eviction_and_shutdown_purge() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_core::{AllowedRoots, WorkspaceId, strip_windows_verbatim_prefix};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("kv-gc-iso-{}-{nanos}", std::process::id()));
    let ws1_raw = base.join("ws1");
    let ws2_raw = base.join("ws2");
    fs::create_dir_all(&ws1_raw)?;
    fs::create_dir_all(&ws2_raw)?;
    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
      let ws1 = strip_windows_verbatim_prefix(&fs::canonicalize(&ws1_raw)?);
      let ws2 = strip_windows_verbatim_prefix(&fs::canonicalize(&ws2_raw)?);
      let spawner: Arc<kvor_core::CustomSpawner> = Arc::new(|tool, _, ext| {
        Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() })
      });
      let s1 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, Arc::clone(&spawner), 1 << 20)?
        .with_memory_budget_bytes(128 * 1024 * 1024);
      let s2 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, spawner, 1 << 20)?;
      assert_eq!(max_graph_cache_bytes(&s1), 32 * 1024 * 1024);
      assert_eq!(max_graph_cache_bytes(&s2), DEFAULT_GRAPH_CACHE_BYTES);

      let c1 = session_graph_cache(&s1);
      let c2 = session_graph_cache(&s2);
      assert!(!Arc::ptr_eq(&c1, &c2));

      let stamp = FileStatStamp { mtime: None, len: 1 };
      let k1: GraphCacheKey = (ws1.clone(), WorkspaceId::from_canonical_dir(&ws1), base.join("1.kgraph"));
      let k2: GraphCacheKey = (ws2.clone(), WorkspaceId::from_canonical_dir(&ws2), base.join("2.kgraph"));
      let k3: GraphCacheKey = (ws2.clone(), WorkspaceId::from_canonical_dir(&ws2), base.join("3.kgraph"));
      let empty_g = Arc::new(CodeGraph::new());
      let empty_hc = Arc::new(Mutex::new(FileHashCache::new()));

      // Byte cap evicts LRU and skips entries exceeding max_bytes.
      {
        let mut gc = c1.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(gc.upsert_with_budget(k1.clone(), stamp, Arc::clone(&empty_g), 60, Arc::clone(&empty_hc), 0, 100));
        assert!(gc.upsert_with_budget(k2.clone(), stamp, Arc::clone(&empty_g), 60, Arc::clone(&empty_hc), 0, 100));
        assert_eq!(gc.entries.len(), 1);
        assert_eq!(gc.total_bytes, 60);
        assert!(!gc.entries.contains_key(&k1));
        assert!(gc.entries.contains_key(&k2));
        assert!(!gc.upsert_with_budget(k3.clone(), stamp, Arc::clone(&empty_g), 150, Arc::clone(&empty_hc), 0, 100));
        assert_eq!(gc.total_bytes, 60);
        assert!(gc.upsert_with_budget(k1.clone(), stamp, Arc::clone(&empty_g), 40, Arc::clone(&empty_hc), 0, 100));
        assert_eq!(gc.total_bytes, 100);
        // Post-hit hash_cache growth updates est_bytes/total_bytes and evicts LRU when exceeding max_bytes.
        gc.update_entry_bytes(&k1, &empty_hc, 70, 100);
        assert_eq!(gc.total_bytes, 70);
        assert!(gc.entries.contains_key(&k1));
        assert!(!gc.entries.contains_key(&k2));
        // Growing past max_bytes removes the oversized entry cleanly without resurrecting evicted keys.
        gc.update_entry_bytes(&k1, &empty_hc, 120, 100);
        assert!(gc.entries.is_empty());
        assert_eq!(gc.total_bytes, 0);
        // Re-seed k2/k1 for subsequent assertions.
        assert!(gc.upsert_with_budget(k2.clone(), stamp, Arc::clone(&empty_g), 60, Arc::clone(&empty_hc), 0, 100));
        assert!(gc.upsert_with_budget(k1.clone(), stamp, Arc::clone(&empty_g), 40, Arc::clone(&empty_hc), 0, 100));
        assert_eq!(gc.total_bytes, 100);
      }
      // Session 2 cache remains isolated.
      assert_eq!(c2.0.lock().unwrap_or_else(PoisonError::into_inner).entries.len(), 0);

      // set_workspace evicts previous workspace entry.
      let _ = s1.set_workspace(&ws2)?;
      {
        let gc = c1.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(!gc.entries.contains_key(&k1));
        assert!(gc.entries.contains_key(&k2));
        assert_eq!(gc.total_bytes, 60);
      }

      // Dynamic roots eviction removes entries outside new allowed roots.
      let dyn_s = WorkspaceSession::new(AllowedRoots::new([&ws1, &ws2])?, &ws1)?.with_dynamic_roots(true);
      let dc = session_graph_cache(&dyn_s);
      {
        let mut gc = dc.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(gc.upsert_with_budget(k1.clone(), stamp, Arc::clone(&empty_g), 25, Arc::clone(&empty_hc), 0, 100));
        assert!(gc.upsert_with_budget(k2.clone(), stamp, Arc::clone(&empty_g), 35, Arc::clone(&empty_hc), 0, 100));
      }
      let ws2_uri = kvor_core::path_to_file_uri(&ws2)?;
      assert_eq!(dyn_s.update_roots_from_host(&[ws2_uri]), 1);
      {
        let gc = dc.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(!gc.entries.contains_key(&k1));
        assert!(gc.entries.contains_key(&k2));
        assert_eq!(gc.total_bytes, 35);
      }

      // shutdown purges cache entries and total_bytes even if an Arc clone is still held.
      s1.shutdown();
      {
        let gc = c1.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(gc.entries.is_empty());
        assert_eq!(gc.total_bytes, 0);
      }
      dyn_s.shutdown();
      s2.shutdown();
      Ok(())
    })();
    let _ = fs::remove_dir_all(&base);
    res
  }
}
