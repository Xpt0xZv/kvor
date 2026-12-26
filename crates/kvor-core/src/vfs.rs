use crate::check::{
  CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, ServerState, ServerStatus, Target,
  collect_server_status, collect_targets_lazy, norm_diag, probe_workspace_languages, read_utf8,
  record_server_status, run_group, skipped_bin_names,
};
use crate::diagnostics::{
  classify_diagnostic_delta, classify_diagnostic_delta_multi, merge_and_dedup_diagnostics,
};
use crate::path::{
  AllowedRoots, MAX_FILE_BYTES, MAX_HOST_ROOTS, MAX_RAW_HOST_URIS, PathError,
  ValidatedWorkspacePath, check_rel_escape, file_uri_to_path_with_roots,
  path_starts_with_in_root, path_to_file_uri, prep_candidate_with_protected,
  validate_host_root_uri, validate_raw_path_with_roots,
};
use crate::profile::{ToolActivation, ToolFilter, ToolScope, WorkspaceProfile, scan_workspace_profile};
use crate::resources::{
  DEFAULT_FALLBACK_WEIGHT_RSS_BYTES, EvictionRegime, HostResources, default_max_lsp_procs,
  detect_memory_pressure, is_drvfs_path, read_host_resources, read_proc_pid_vmrss_bytes,
};
use crate::routing::{RouteSpec, SubrootResolution, resolve_subroot_detailed_cached, route_path};
use crate::scanner::{DEFAULT_SCAN_INTERVAL, WorkspaceScanner};
use crate::telemetry::{StatsStore, TelemetryRecorder, WorkspaceId, bind_trace, cur_trace, estimate_tokens_bytes, trace_base, trace_hit, trace_route, trace_ws};
use crate::toolchain::{ToolId, resolve_tool, resolve_tools_batch};
use crate::trust::{TrustPolicy, TrustRoot, default_kvor_dir, has_control_or_bidi, strip_control_and_bidi};
use kvor_lsp::{
  BatchDoc, ByteSpan, COLD_START_GRACE, CircuitBreaker, DocVersion, LspDocumentSymbol, LspError,
  LspIncomingCall, LspLocation, LspOutgoingCall, LspPosition, LspRange, LspServerHandle,
  LspTextEdit, LspWorkspaceSymbol, OneBasedLine, PositionEncoding, RawLspDiagnostic,
  ServerCapabilities, SymbolAnchor, TextBuffer, norm_uri, symbol_kind_name,
};
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

pub const MAX_OVERLAY_BYTES: usize = 64 * 1024 * 1024;
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_FULL_CONTENT_LINES: usize = 120;
pub const MAX_HUNK_EDITS: usize = 128;
pub const DEFAULT_MAX_LSP_PROCS: usize = 4;
pub const MIN_MAX_LSP_PROCS: usize = 1;
pub const MAX_MAX_LSP_PROCS: usize = 32;
pub const MAX_DIAG_PATHS: usize = 64;
pub const MAX_WAIT_READY_MS: u64 = 5_000;
pub const DEFAULT_COLD_WAIT_READY_MS: u64 = 1_500;
pub const MAX_MULTI_EDIT_FILES: usize = 8;
pub const DEFAULT_OUTLINE_SYMBOLS: usize = 100;
pub const MAX_OUTLINE_SYMBOLS: usize = 200;
pub const MAX_CALLERS: usize = 15;
pub const MAX_CALLEES: usize = 15;
pub const MAX_FIND_SYMBOL_RESULTS: usize = 50;
pub const DEFAULT_FIND_SYMBOL_RESULTS: usize = 20;
pub const MAX_FIND_SYMBOL_QUERY_BYTES: usize = 128;
pub const MAX_SNIPPET_BYTES: usize = 160;
pub const MAX_SNIPPET_READ_BYTES: u64 = 1024 * 1024;
pub const MAX_SNIPPET_LINE_BYTES: usize = 4 * 1024;
pub const MAX_COLD_SNIPPET_OPENS: usize = 32;
pub const MAX_EDIT_HINT_BYTES: usize = 240;
const MAX_HINT_SCAN_LINES: usize = 10_000;
const MAX_DRVFS_CACHE: usize = 64;
const MAX_WARM_CHUNK_FILES: usize = 64;
const MAX_WARM_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPLAY_OPEN_FILES: usize = 64;
const MAX_EXTRA_BUFFERS: usize = 128;
const MAX_CACHED_PROFILES: usize = 64;
const MAX_LINE_COL_BUF_CACHE: usize = 16;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }

#[derive(Copy, Clone, Debug, Default)]
pub struct CallOptions<'a> {
  pub workspace: Option<&'a Path>,
  pub wait_ready_ms: Option<u64>,
}

pub(crate) struct SharedWaitDeadline {
  explicit_ms: Option<u64>,
  deadline: Mutex<Option<Instant>>,
}

impl SharedWaitDeadline {
  pub(crate) fn new(wait_ready_ms: Option<u64>) -> Self {
    Self {
      explicit_ms: wait_ready_ms.map(|ms| ms.min(MAX_WAIT_READY_MS)),
      deadline: Mutex::new(None),
    }
  }

  pub(crate) fn wait_for(&self, tool: ToolId, h: &LspServerHandle) -> bool {
    let first_wait = !h.has_completed_initial_wait();
    let wants_default_wait = first_wait && (tool.has_background_indexing() || h.has_active_progress());
    let budget_ms = match self.explicit_ms {
      Some(ms) => ms,
      None if wants_default_wait => DEFAULT_COLD_WAIT_READY_MS,
      None => 0,
    };
    if budget_ms == 0 {
      return h.has_active_progress();
    }
    let cold_grace = if tool.has_background_indexing() && (first_wait || self.explicit_ms.is_some()) {
      COLD_START_GRACE
    } else {
      Duration::ZERO
    };
    let dl = {
      let mut g = lk(&self.deadline);
      let target = Instant::now() + Duration::from_millis(budget_ms);
      *g.get_or_insert(target)
    };
    let rem = dl.saturating_duration_since(Instant::now());
    h.wait_ready(rem, cold_grace)
  }
}

#[derive(Clone, Debug, PartialEq, Eq)] pub struct HunkEdit { pub old_text: String, pub new_text: String, pub occurrence: Option<usize> }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSummary {
  pub workspace: PathBuf,
  pub detected_languages: Vec<String>,
  pub available_tools: Vec<String>,
  pub tool_scope: &'static str,
  pub detected_stacks: Vec<&'static str>,
  pub active_tools: Vec<&'static str>,
  pub missing_active_tools: Vec<&'static str>,
  pub untrusted_active_tools: Vec<&'static str>,
  pub inactive_languages: Vec<&'static str>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolLocation {
  pub file: String,
  pub line: u32,
  pub column: u32,
  pub snippet: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ValidateEditReport {
  pub workspace: PathBuf,
  pub file: String, pub clean: bool, pub committed: bool, pub degraded: bool, pub introduced_error_count: usize,
  pub resolved_count: usize, pub pre_existing_count: usize, pub introduced_diagnostics: Vec<NormalizedDiagnostic>,
  /// Servers whose speculative check ran to completion. Empty means nothing validated the edit.
  pub validated_by: Vec<&'static str>,
  /// Trust-gated servers skipped for this file.
  pub skipped_untrusted: Vec<&'static str>,
  /// Stack/companion labels when the file's stack is inactive in this workspace.
  pub inactive_stacks: Vec<&'static str>,
  /// Active code-stack labels in this workspace.
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
  pub safe_fixes_applied: bool,
  pub safe_fix_edits_applied: usize,
}
impl ValidateEditReport {
  /// `true` when every routed server was trust-gated, so the edit was never validated (and never written).
  #[must_use]
  pub fn is_unvalidated_untrusted(&self) -> bool { self.validated_by.is_empty() && !self.skipped_untrusted.is_empty() }

  /// `true` when the file's stack is inactive in this workspace (zero LSP spawns, zero disk writes).
  #[must_use]
  pub fn is_stack_inactive(&self) -> bool {
    self.validated_by.is_empty() && !self.inactive_stacks.is_empty() && self.skipped_untrusted.is_empty()
  }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEditRequest {
  pub file: PathBuf,
  pub edits: Option<Vec<HunkEdit>>,
  pub full_content: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct MultiValidateEditReport {
  pub workspace: PathBuf,
  pub files: Vec<String>,
  pub clean: bool,
  pub committed: bool,
  pub degraded: bool,
  pub introduced_error_count: usize,
  pub resolved_count: usize,
  pub pre_existing_count: usize,
  pub introduced_diagnostics: Vec<NormalizedDiagnostic>,
  pub validated_by: Vec<&'static str>,
  pub skipped_untrusted: Vec<&'static str>,
  pub inactive_stacks: Vec<&'static str>,
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
  pub safe_fixes_applied: bool,
  pub safe_fix_edits_applied: usize,
}
impl MultiValidateEditReport {
  /// `true` when every routed server was trust-gated, so the edits were never validated (and never written).
  #[must_use]
  pub fn is_unvalidated_untrusted(&self) -> bool { self.validated_by.is_empty() && !self.skipped_untrusted.is_empty() }

  /// `true` when any file in the batch belongs to an inactive stack in this workspace.
  #[must_use]
  pub fn is_stack_inactive(&self) -> bool {
    self.validated_by.is_empty() && !self.inactive_stacks.is_empty()
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineSymbol {
  pub name: String,
  pub kind: &'static str,
  pub start_line: u32,
  pub end_line: u32,
  pub container: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOutlineReport {
  pub workspace: PathBuf,
  pub file: String,
  pub symbols: Vec<OutlineSymbol>,
  pub total_symbols: usize,
  pub truncated: bool,
  pub outline_supported: bool,
  pub skipped_untrusted: Vec<&'static str>,
  pub inactive_stacks: Vec<&'static str>,
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerLocation {
  pub name: String,
  pub kind: &'static str,
  pub file: String,
  pub line: u32,
  pub col: u32,
  pub is_test: bool,
  pub snippet: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindSymbolItem {
  pub name: String,
  pub kind: &'static str,
  pub file: String,
  pub line: u32,
  pub col: u32,
  pub container: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindSymbolReport {
  pub workspace: PathBuf,
  pub query: String,
  pub symbols: Vec<FindSymbolItem>,
  pub total_symbols: usize,
  pub truncated: bool,
  pub workspace_symbol_supported: bool,
  pub skipped_untrusted: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct InspectSymbolOptions<'a> {
  pub include_references: bool,
  pub max_references: usize,
  pub cursor: Option<&'a str>,
  pub include_callers: bool,
  pub include_implementations: bool,
  pub include_type_definition: bool,
  pub include_callees: bool,
  pub include_snippets: bool,
}

impl Default for InspectSymbolOptions<'_> {
  fn default() -> Self {
    Self {
      include_references: true,
      max_references: 15,
      cursor: None,
      include_callers: false,
      include_implementations: false,
      include_type_definition: false,
      include_callees: false,
      include_snippets: false,
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct InspectSymbolReport {
  pub workspace: PathBuf,
  pub file: String, pub matched_line: u32, pub hover: Option<String>, pub definitions: Vec<SymbolLocation>,
  pub prod_references: Vec<SymbolLocation>, pub test_references: Vec<SymbolLocation>, pub total_references: usize, pub next_cursor: Option<String>,
  pub callers: Vec<CallerLocation>,
  pub callers_supported: bool,
  pub callers_truncated: bool,
  pub implementations: Vec<SymbolLocation>,
  pub implementations_supported: bool,
  pub type_definitions: Vec<SymbolLocation>,
  pub type_definition_supported: bool,
  pub callees: Vec<CallerLocation>,
  pub callees_supported: bool,
  pub callees_truncated: bool,
  /// Trust-gated servers skipped for this file.
  pub skipped_untrusted: Vec<&'static str>,
  pub inactive_stacks: Vec<&'static str>,
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

pub struct SemanticFileHandle {
  session: Arc<SessionShared>,
  uri: String,
  pub vp: ValidatedWorkspacePath,
  pub spec: RouteSpec,
  pub tool: ToolId,
  pub handle: Arc<LspServerHandle>,
  pub caps: ServerCapabilities,
  pub doc_version: DocVersion,
  pub buffer: TextBuffer,
  pub skipped_untrusted: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

impl Drop for SemanticFileHandle {
  fn drop(&mut self) {
    let ev = {
      let mut ov = lk(&self.session.overlay);
      ov.unpin(&self.uri, None);
      ov.evict(self.session.overlay_cap)
    };
    self.session.close_evicted(ev);
  }
}

pub enum SemanticHandleOutcome {
  Ready(SemanticFileHandle),
  UntrustedSkipped {
    skipped_untrusted: Vec<&'static str>,
    server_status: Vec<ServerStatus>,
  },
  StackInactive {
    inactive_stacks: Vec<&'static str>,
    active_stacks: Vec<&'static str>,
    server_status: Vec<ServerStatus>,
  },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub(crate) struct FileStamp(pub Option<SystemTime>, pub u64);
pub(crate) fn stat_stamp(p: &Path) -> Result<FileStamp, KvorError> {
  let m = fs::metadata(p).map_err(|e| KvorError::Io(p.to_path_buf(), e))?;
  if !m.is_file() { return Err(PathError::NotARegularFile(p.to_path_buf()).into()); }
  if m.len() > MAX_FILE_BYTES { return Err(PathError::FileTooLarge(p.to_path_buf(), m.len()).into()); }
  Ok(FileStamp(m.modified().ok(), m.len()))
}

pub(crate) type RouteKey = (ToolId, PathBuf);

/// Routes that may run for one file, plus trust-gated, inactive, and missing-binary classifications.
pub(crate) struct RouteSelection {
  pub routes: Vec<RouteKey>,
  pub skipped: BTreeSet<ToolId>,
  pub inactive_tools: Vec<ToolId>,
  pub missing_required: Vec<ToolId>,
  pub missing_optional: Vec<ToolId>,
}
impl RouteSelection {
  pub(crate) fn skipped_bins(&self) -> Vec<&'static str> { skipped_bin_names(&self.skipped) }
}

pub(crate) fn reorder_routes(routes: &[RouteKey], preferred_order: &[ToolId]) -> Vec<RouteKey> {
  let mut ordered = Vec::with_capacity(routes.len());
  for &tool in preferred_order {
    for rk in routes {
      if rk.0 == tool && !ordered.contains(rk) {
        ordered.push(rk.clone());
      }
    }
  }
  ordered
}

pub(crate) enum SingleFileRoutes {
  Runnable { routes: Vec<RouteKey>, skipped_untrusted: Vec<&'static str> },
  UntrustedSkipped { skipped_untrusted: Vec<&'static str> },
  StackInactive { inactive_stacks: Vec<&'static str>, active_stacks: Vec<&'static str> },
}

type EvictedDoc = (Vec<RouteKey>, String);
type SessionGroup = (RouteKey, Vec<(Target, Vec<RouteKey>)>);
type OutcomeSlot = Option<Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError>>;
pub(crate) type FanoutOutcome = (ToolId, Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError>);
pub(crate) type UnpinnedOverlayItem = (String, PathBuf, PathBuf, &'static str, Vec<RouteKey>, FileStamp);
type CallHierPair = (Option<Vec<LspIncomingCall>>, Option<Vec<LspOutgoingCall>>);

struct PreparedMultiBatch<'a> {
  ws: PathBuf,
  items: Vec<MultiPreparedItem<'a>>,
  statuses: BTreeMap<ToolId, ServerState>,
  skipped_tools: BTreeSet<ToolId>,
  inactive_stacks: Vec<&'static str>,
  active_stacks: Vec<&'static str>,
}

struct MultiPreparedItem<'a> {
  vp: ValidatedWorkspacePath,
  lock_key: String,
  exists: bool,
  spec: RouteSpec,
  ext: String,
  routes: Vec<RouteKey>,
  req: &'a FileEditRequest,
}

struct MultiMaterializedItem {
  vp: ValidatedWorkspacePath,
  exists: bool,
  spec: RouteSpec,
  ext: String,
  routes: Vec<RouteKey>,
  orig_stamp: Option<FileStamp>,
  base_buf: Option<TextBuffer>,
  base_ver: DocVersion,
  spec_ver: DocVersion,
  rb_ver: DocVersion,
  spec_buf: TextBuffer,
  updated: bool,
  has_full_content: bool,
}

pub(crate) struct DocEntry { pub uri_key: Arc<str>, pub canonical_path: PathBuf, pub workspace_root: PathBuf, pub lang: &'static str, pub routes: Vec<RouteKey>, pub disk_truth: TextBuffer, pub stamp: FileStamp, pub version: DocVersion, pub pins: u32, pub last_used: u64 }
#[derive(Default)] pub(crate) struct OverlayInner { pub(crate) docs: HashMap<String, DocEntry>, lru_unpinned: BTreeSet<(u64, Arc<str>)>, pub total_bytes: usize, pub unleased_bytes: usize, clock: u64 }
impl OverlayInner {
  pub(crate) fn contains(&self, uri: &str) -> bool { self.docs.contains_key(uri) }
  pub(crate) fn get_truth(&self, uri: &str) -> Option<TextBuffer> { self.docs.get(uri).map(|e| e.disk_truth.clone()) }
  pub(crate) fn peek_fresh(&self, uri: &str, stamp: FileStamp) -> Option<TextBuffer> {
    self.docs.get(uri).filter(|e| e.stamp == stamp).map(|e| e.disk_truth.clone())
  }
  pub(crate) fn next_ver(&self, uri: &str) -> DocVersion { self.docs.get(uri).map_or(DocVersion::INITIAL, |e| e.version.next()) }
  pub(crate) fn touch_hit(&mut self, uri: &str, stamp: FileStamp, routes: &[RouteKey]) -> Option<(DocVersion, TextBuffer)> {
    let e = self.docs.get_mut(uri).filter(|e| e.stamp == stamp)?;
    let old_last = e.last_used;
    self.clock = self.clock.wrapping_add(1);
    e.last_used = self.clock;
    for r in routes { if !e.routes.contains(r) { e.routes.push(r.clone()); } }
    if e.pins == 0 {
      self.lru_unpinned.remove(&(old_last, Arc::clone(&e.uri_key)));
      self.unleased_bytes = self.unleased_bytes.saturating_sub(e.disk_truth.resident_bytes());
    }
    e.pins = e.pins.saturating_add(1);
    Some((e.version, e.disk_truth.clone()))
  }
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn upsert(&mut self, uri: String, canonical_path: PathBuf, workspace_root: PathBuf, lang: &'static str, routes: Vec<RouteKey>, disk_truth: TextBuffer, stamp: FileStamp, version: DocVersion, add_pin: bool) {
    self.clock = self.clock.wrapping_add(1);
    let new_sz = disk_truth.resident_bytes();
    let old_pins = if let Some(old) = self.docs.remove(&uri) {
      let osz = old.disk_truth.resident_bytes();
      self.total_bytes = self.total_bytes.saturating_sub(osz);
      if old.pins == 0 {
        self.lru_unpinned.remove(&(old.last_used, old.uri_key));
        self.unleased_bytes = self.unleased_bytes.saturating_sub(osz);
      }
      old.pins
    } else { 0 };
    let pins = if add_pin { old_pins.saturating_add(1) } else { old_pins };
    let uri_key: Arc<str> = Arc::from(uri.as_str());
    self.total_bytes = self.total_bytes.saturating_add(new_sz);
    if pins == 0 {
      self.lru_unpinned.insert((self.clock, Arc::clone(&uri_key)));
      self.unleased_bytes = self.unleased_bytes.saturating_add(new_sz);
    }
    self.docs.insert(uri, DocEntry { uri_key, canonical_path, workspace_root, lang, routes, disk_truth, stamp, version, pins, last_used: self.clock });
  }
  pub(crate) fn unpin(&mut self, uri: &str, new_ver: Option<DocVersion>) {
    if let Some(e) = self.docs.get_mut(uri) {
      if let Some(v) = new_ver { e.version = v; }
      if e.pins > 0 {
        e.pins -= 1;
        if e.pins == 0 {
          self.lru_unpinned.insert((e.last_used, Arc::clone(&e.uri_key)));
          self.unleased_bytes = self.unleased_bytes.saturating_add(e.disk_truth.resident_bytes());
        }
      }
    }
  }
  pub(crate) fn remove(&mut self, uri: &str) -> Option<DocEntry> {
    let rm = self.docs.remove(uri)?;
    let sz = rm.disk_truth.resident_bytes();
    self.total_bytes = self.total_bytes.saturating_sub(sz);
    if rm.pins == 0 {
      self.lru_unpinned.remove(&(rm.last_used, Arc::clone(&rm.uri_key)));
      self.unleased_bytes = self.unleased_bytes.saturating_sub(sz);
    }
    Some(rm)
  }
  pub(crate) fn remove_unpinned_with_prefix(&mut self, pfx: &str) -> Vec<EvictedDoc> {
    let ks: Vec<String> = self.docs.iter().filter(|(u, e)| e.pins == 0 && norm_uri(u).starts_with(pfx)).map(|(u, _)| u.clone()).collect();
    ks.into_iter().filter_map(|k| self.remove(&k).map(|rm| (rm.routes, k))).collect()
  }
  pub(crate) fn remove_unpinned_outside(&mut self, allowed: &AllowedRoots) -> Vec<EvictedDoc> {
    let ks: Vec<String> = self
      .docs
      .iter()
      .filter(|(_, e)| e.pins == 0 && (!allowed.contains(&e.workspace_root) || !allowed.contains(&e.canonical_path)))
      .map(|(u, _)| u.clone())
      .collect();
    ks.into_iter().filter_map(|k| self.remove(&k).map(|rm| (rm.routes, k))).collect()
  }
  pub(crate) fn evict(&mut self, cap: usize) -> Vec<EvictedDoc> {
    if self.unleased_bytes <= cap { return Vec::new(); }
    // 80% hysteresis avoids evicting on every subsequent unpin during bulk harvesting.
    let target = cap.saturating_mul(4) / 5;
    let mut out = Vec::new();
    while self.unleased_bytes > target {
      let Some((_, uri_key)) = self.lru_unpinned.pop_first() else { break };
      if let Some(rm) = self.docs.remove(uri_key.as_ref()) {
        let sz = rm.disk_truth.resident_bytes();
        self.total_bytes = self.total_bytes.saturating_sub(sz);
        if rm.pins == 0 {
          self.unleased_bytes = self.unleased_bytes.saturating_sub(sz);
        }
        out.push((rm.routes, uri_key.to_string()));
      }
    }
    out
  }
}

pub type CustomSpawner = dyn Fn(ToolId, &Path, &str) -> Result<LspServerHandle, KvorError> + Send + Sync;
type LeaseSlot = Arc<(Mutex<bool>, Condvar)>;

pub(crate) struct PoolEntry { pub handle: Arc<LspServerHandle>, pub workspace_root: PathBuf, pub last_used: Instant }

#[derive(Default)]
pub(crate) struct ProfileCacheState {
  entries: HashMap<PathBuf, (u64, u64, Arc<WorkspaceProfile>)>,
  next_gen: u64,
  invalidated_gen: u64,
  clock: u64,
}

impl ProfileCacheState {
  fn next_generation(&mut self) -> u64 {
    self.next_gen = self.next_gen.wrapping_add(1);
    self.next_gen
  }

  fn get_cached(&mut self, ws: &Path) -> Option<Arc<WorkspaceProfile>> {
    if let Some((_, last_used, prof)) = self.entries.get_mut(ws) {
      self.clock = self.clock.wrapping_add(1);
      *last_used = self.clock;
      return Some(Arc::clone(prof));
    }
    None
  }

  fn insert_if_newer(&mut self, ws: PathBuf, start_gen: u64, computed: Arc<WorkspaceProfile>) -> Arc<WorkspaceProfile> {
    if start_gen <= self.invalidated_gen {
      return computed;
    }
    if let Some((existing_gen, last_used, existing)) = self.entries.get_mut(&ws)
      && *existing_gen >= start_gen
    {
      self.clock = self.clock.wrapping_add(1);
      *last_used = self.clock;
      return Arc::clone(existing);
    }
    if !self.entries.contains_key(&ws) && self.entries.len() >= MAX_CACHED_PROFILES
      && let Some(lru_key) = self
        .entries
        .iter()
        .min_by_key(|(_, (_, lu, _))| *lu)
        .map(|(k, _)| k.clone())
    {
      self.entries.remove(&lru_key);
    }
    self.clock = self.clock.wrapping_add(1);
    self.entries.insert(ws, (start_gen, self.clock, Arc::clone(&computed)));
    computed
  }

  fn update_markerless_tools(&mut self, ws: &Path, expected: &Arc<WorkspaceProfile>, detected: BTreeSet<ToolId>) {
    if let Some((_, last_used, current)) = self.entries.get_mut(ws)
      && Arc::ptr_eq(current, expected)
    {
      let mut next = (**current).clone();
      next.markerless_tools = Some(detected);
      *current = Arc::new(next);
      self.clock = self.clock.wrapping_add(1);
      *last_used = self.clock;
    }
  }

  fn clear_and_invalidate(&mut self) {
    self.entries.clear();
    let g = self.next_generation();
    self.invalidated_gen = g;
  }
}

#[derive(Default)]
pub struct SemanticRouteCache {
  tool_cache: HashMap<ToolId, bool>,
  subroot_cache: HashMap<(PathBuf, ToolId), SubrootResolution>,
}

impl SemanticRouteCache {
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  #[must_use]
  pub fn cached_subroot(&self, file_dir: &Path, tool: ToolId) -> Option<&Path> {
    self.subroot_cache.get(&(file_dir.to_path_buf(), tool)).map(SubrootResolution::path)
  }
}

/// Type-erased, session-scoped cache cleared on shutdown and root/workspace evictions.
pub trait SessionCache: Send + Sync + 'static {
  fn clear(&self);
  fn evict_workspace(&self, ws: &Path);
  fn evict_outside(&self, allowed: &AllowedRoots);
  fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;
}

pub(crate) struct SessionShared {
  pub allowed: Mutex<Arc<AllowedRoots>>, pub active_ws: Mutex<PathBuf>, pub servers: Mutex<HashMap<RouteKey, PoolEntry>>,
  pub breakers: Mutex<HashMap<RouteKey, Arc<Mutex<CircuitBreaker>>>>, pub spawner: Option<Arc<CustomSpawner>>,
  pub leases: Mutex<HashMap<String, LeaseSlot>>, pub overlay: Mutex<OverlayInner>, pub overlay_cap: usize,
  pub max_lsp_procs: AtomicUsize, pub idle_ttl_override: Mutex<Option<Duration>>, pub telemetry: TelemetryRecorder,
  /// Current trust snapshot; replaced (never mutated in place) on reload.
  pub trust: Mutex<Arc<TrustPolicy>>,
  /// `~/.kvor` (or an injected test dir) the store is reloaded from on `set_workspace`; `None` = static policy.
  pub trust_store_dir: Mutex<Option<PathBuf>>,
  /// Active `kvor` state dirs (`KVOR_HOME`, XDG, `KVOR_STATS_DIR`, injected dirs) blocked from MCP access.
  pub protected_state_dirs: Mutex<Arc<[PathBuf]>>,
  pub read_only: AtomicBool,
  pub dynamic_roots: AtomicBool,
  pub tool_filter: Mutex<ToolFilter>,
  pub profiles: Mutex<ProfileCacheState>,
  pub memory_budget_bytes: AtomicU64,
  pub drvfs_cache: Mutex<HashMap<PathBuf, bool>>,
  pub active_ws_drvfs: AtomicBool,
  pub session_cache: Mutex<Option<Arc<dyn SessionCache>>>,
}

pub struct WorkspaceSession { pub(crate) inner: Arc<SessionShared>, scanner: WorkspaceScanner }

pub(crate) struct UriLeaseGuard(LeaseSlot);
impl Drop for UriLeaseGuard {
  fn drop(&mut self) { let mut g = lk(&self.0.0); *g = false; self.0.1.notify_one(); }
}

pub(crate) struct OverlayPinGuard<'a> { sess: &'a WorkspaceSession, uris: Vec<String> }
impl<'a> OverlayPinGuard<'a> {
  pub(crate) fn new(sess: &'a WorkspaceSession, uris: Vec<String>) -> Self { Self { sess, uris } }
  pub(crate) fn push(&mut self, uri: String) { self.uris.push(uri); }
}
impl Drop for OverlayPinGuard<'_> {
  fn drop(&mut self) { if !self.uris.is_empty() { self.sess.unpin_uris(&self.uris); } }
}

#[derive(Clone)]
pub(crate) enum RollbackMode { Unarmed, Restore { truth: TextBuffer, ver: DocVersion }, CloseNew }
pub(crate) struct SpeculativeLease<'a> {
  pub sess: &'a WorkspaceSession, pub uri: String,
  pub handles: Vec<Arc<LspServerHandle>>, pub lang: &'static str, pub rb: RollbackMode, pub pinned: bool, pub committed: bool,
  pub _guard: UriLeaseGuard,
}
impl Drop for SpeculativeLease<'_> {
  fn drop(&mut self) {
    if !self.committed {
      match &self.rb {
        RollbackMode::Restore { truth, ver } => {
          let (rv, text, uri, lang) = (*ver, truth.as_str(), self.uri.as_str(), self.lang);
          fanout_handles(&self.handles, self.sess.max_lsp_procs(), |h| { let _ = h.sync_document(uri, lang, rv, text); h.wait_drained(Duration::from_millis(250)); });
          let was_pinned = self.pinned;
          self.sess.mut_ov(|ov| if was_pinned { ov.unpin(&self.uri, Some(rv)); });
        }
        RollbackMode::CloseNew => {
          let uri = self.uri.as_str();
          fanout_handles(&self.handles, self.sess.max_lsp_procs(), |h| { let _ = h.close_document(uri); h.wait_drained(Duration::from_millis(250)); });
          self.sess.mut_ov(|ov| { ov.remove(&self.uri); });
        }
        RollbackMode::Unarmed => {
          if self.pinned { self.sess.unpin_uris(std::slice::from_ref(&self.uri)); }
        }
      }
    }
  }
}

struct SeqServerRollback<'a> {
  handle: Arc<LspServerHandle>, uri: &'a str, lang: &'static str, rb: RollbackMode,
}
impl Drop for SeqServerRollback<'_> {
  fn drop(&mut self) {
    match &self.rb {
      RollbackMode::Restore { truth, ver } => {
        let _ = self.handle.sync_document(self.uri, self.lang, *ver, truth.as_str());
        self.handle.wait_drained(Duration::from_millis(250));
      }
      RollbackMode::CloseNew => {
        let _ = self.handle.close_document(self.uri);
        self.handle.wait_drained(Duration::from_millis(250));
      }
      RollbackMode::Unarmed => {}
    }
  }
}

pub(crate) struct MultiLeaseEntry {
  pub uri: String,
  pub lang: &'static str,
  pub handles: Vec<Arc<LspServerHandle>>,
  pub rb: RollbackMode,
  pub pinned: bool,
}

pub(crate) struct MultiSpeculativeLease<'a> {
  pub sess: &'a WorkspaceSession,
  pub entries: Vec<MultiLeaseEntry>,
  pub committed: bool,
  pub _guards: Vec<UriLeaseGuard>,
}

impl Drop for MultiSpeculativeLease<'_> {
  fn drop(&mut self) {
    if self.committed {
      return;
    }
    let mut unique_handles: Vec<Arc<LspServerHandle>> = Vec::new();
    for entry in &self.entries {
      for h in &entry.handles {
        if !unique_handles.iter().any(|u| Arc::ptr_eq(u, h)) {
          unique_handles.push(Arc::clone(h));
        }
      }
      match &entry.rb {
        RollbackMode::Restore { truth, ver } => {
          let (rv, text, uri, lang) = (*ver, truth.as_str(), entry.uri.as_str(), entry.lang);
          fanout_handles(&entry.handles, self.sess.max_lsp_procs(), |h| {
            let _ = h.sync_document(uri, lang, rv, text);
          });
          if entry.pinned {
            self.sess.mut_ov(|ov| ov.unpin(&entry.uri, Some(rv)));
          }
        }
        RollbackMode::CloseNew => {
          let uri = entry.uri.as_str();
          fanout_handles(&entry.handles, self.sess.max_lsp_procs(), |h| {
            let _ = h.close_document(uri);
          });
          self.sess.mut_ov(|ov| { ov.remove(&entry.uri); });
        }
        RollbackMode::Unarmed => {
          if entry.pinned {
            self.sess.unpin_uris(std::slice::from_ref(&entry.uri));
          }
        }
      }
    }
    if !unique_handles.is_empty() {
      fanout_handles(&unique_handles, self.sess.max_lsp_procs(), |h| {
        h.wait_drained(Duration::from_millis(250));
      });
    }
  }
}

struct SeqMultiServerRollback<'a> {
  handle: Arc<LspServerHandle>,
  items: Vec<(&'a str, &'static str, RollbackMode)>,
}
impl Drop for SeqMultiServerRollback<'_> {
  fn drop(&mut self) {
    let mut sent = false;
    for (uri, lang, rb) in &self.items {
      match rb {
        RollbackMode::Restore { truth, ver } => {
          let _ = self.handle.sync_document(uri, lang, *ver, truth.as_str());
          sent = true;
        }
        RollbackMode::CloseNew => {
          let _ = self.handle.close_document(uri);
          sent = true;
        }
        RollbackMode::Unarmed => {}
      }
    }
    if sent {
      self.handle.wait_drained(Duration::from_millis(250));
    }
  }
}

struct StagedTmpGuard {
  tmps: Vec<Option<PathBuf>>,
}
impl Drop for StagedTmpGuard {
  fn drop(&mut self) {
    for slot in &mut self.tmps {
      if let Some(p) = slot.take() {
        let _ = fs::remove_file(p);
      }
    }
  }
}

fn fanout_handles(handles: &[Arc<LspServerHandle>], max_procs: usize, op: impl Fn(&LspServerHandle) + Sync) {
  if handles.len() > 1 && max_procs >= handles.len() {
    thread::scope(|s| { let op_r = &op; for h in handles { s.spawn(move || op_r(h)); } });
  } else {
    for h in handles { op(h); }
  }
}

pub(crate) fn sync_or_open(h: &LspServerHandle, uri: &str, lang: &str, ver: DocVersion, text: &str, _updated: bool) -> Result<kvor_lsp::ServerCapabilities, LspError> {
  h.ensure_open(uri, lang, ver, text)
}

pub(crate) fn lease_key_ci(uri: &str, case_insensitive: bool) -> String {
  let norm = norm_uri(uri);
  if case_insensitive { norm.to_ascii_lowercase() } else { norm }
}

impl SessionShared {
  pub(crate) fn allowed_roots(&self) -> Arc<AllowedRoots> { Arc::clone(&lk(&self.allowed)) }
  pub(crate) fn active_workspace(&self) -> PathBuf { lk(&self.active_ws).clone() }

  pub(crate) fn is_drvfs(&self, ws: &Path) -> bool {
    if let Some(&hit) = lk(&self.drvfs_cache).get(ws) {
      return hit;
    }
    let val = is_drvfs_path(ws);
    let mut cache = lk(&self.drvfs_cache);
    if cache.len() >= MAX_DRVFS_CACHE {
      cache.clear();
    }
    cache.insert(ws.to_path_buf(), val);
    val
  }

  pub(crate) fn is_active_ws_drvfs(&self) -> bool {
    self.active_ws_drvfs.load(Ordering::Relaxed)
  }

  fn lease_slot(&self, uri: &str, case_insensitive: bool) -> LeaseSlot {
    let key = lease_key_ci(uri, case_insensitive);
    let mut m = lk(&self.leases);
    if m.len() > 4096 { m.retain(|_, s| Arc::strong_count(s) > 1 || *lk(&s.0)); }
    Arc::clone(m.entry(key).or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new()))))
  }

  pub(crate) fn lock_uri(&self, uri: &str, case_insensitive: bool) -> Result<UriLeaseGuard, KvorError> {
    let slot = self.lease_slot(uri, case_insensitive);
    let mut g = lk(&slot.0);
    if *g {
      g = slot.1.wait_timeout_while(g, LEASE_TIMEOUT, |&mut b| b).unwrap_or_else(PoisonError::into_inner).0;
      if *g { return Err(KvorError::Busy("URI is locked".into())); }
    }
    *g = true; drop(g); Ok(UriLeaseGuard(slot))
  }

  pub(crate) fn try_lock_uri(&self, uri: &str, case_insensitive: bool) -> Option<UriLeaseGuard> {
    let slot = self.lease_slot(uri, case_insensitive);
    let Ok(mut g) = slot.0.try_lock() else { return None };
    if *g { return None; }
    *g = true; drop(g); Some(UriLeaseGuard(slot))
  }

  pub(crate) fn is_uri_pinned(&self, uri: &str) -> bool { lk(&self.overlay).docs.get(uri).is_some_and(|e| e.pins > 0) }
  pub(crate) fn snapshot_unpinned_overlay(&self) -> Vec<UnpinnedOverlayItem> {
    lk(&self.overlay).docs.iter().filter(|(_, e)| e.pins == 0).map(|(u, e)| (u.clone(), e.canonical_path.clone(), e.workspace_root.clone(), e.lang, e.routes.clone(), e.stamp)).collect()
  }
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn refresh_unpinned_overlay(&self, uri: &str, canon_path: &Path, ws_root: &Path, lang: &'static str, routes: &[RouteKey], new_buf: TextBuffer, new_stamp: FileStamp) -> Option<DocVersion> {
    let (ver_opt, ev) = {
      let mut ov = lk(&self.overlay);
      if ov.docs.get(uri).is_some_and(|e| e.pins > 0) { (None, Vec::new()) } else {
        let ver = ov.next_ver(uri);
        ov.upsert(uri.to_owned(), canon_path.to_path_buf(), ws_root.to_path_buf(), lang, routes.to_vec(), new_buf, new_stamp, ver, false);
        (Some(ver), ov.evict(self.overlay_cap))
      }
    };
    self.close_evicted(ev);
    ver_opt
  }
  pub(crate) fn remove_unpinned_overlay(&self, uri: &str) -> bool {
    let mut ov = lk(&self.overlay);
    if ov.docs.get(uri).is_some_and(|e| e.pins == 0) { ov.remove(uri).is_some() } else { false }
  }
  pub(crate) fn active_server_count(&self) -> usize {
    lk(&self.servers).values().filter(|e| !e.handle.is_closed()).count()
  }
  pub(crate) fn peek_warm_server(&self, tool: ToolId, subroot: &Path) -> Option<Arc<LspServerHandle>> {
    lk(&self.servers).get(&(tool, subroot.to_path_buf())).filter(|e| !e.handle.is_closed()).map(|e| Arc::clone(&e.handle))
  }
  fn warm_handles(&self, routes: &[RouteKey]) -> Vec<Arc<LspServerHandle>> {
    let m = lk(&self.servers);
    routes.iter().filter_map(|k| m.get(k).filter(|e| !e.handle.is_closed()).map(|e| Arc::clone(&e.handle))).collect()
  }
  pub(crate) fn sync_open_warm_servers(&self, routes: &[RouteKey], uri: &str, lang: &'static str, ver: DocVersion, text: &str) {
    for h in self.warm_handles(routes) { if h.is_document_open(uri) { let _ = h.sync_document(uri, lang, ver, text); } }
  }
  pub(crate) fn close_on_warm_servers(&self, routes: &[RouteKey], uri: &str) {
    for h in self.warm_handles(routes) { let _ = h.close_document(uri); }
  }
  pub(crate) fn close_evicted(&self, ev: Vec<EvictedDoc>) {
    if ev.is_empty() { return; }
    let pairs: Vec<_> = {
      let m = lk(&self.servers);
      ev.into_iter().flat_map(|(rs, u)| rs.into_iter().filter_map(|k| m.get(&k).filter(|e| !e.handle.is_closed()).map(|e| (Arc::clone(&e.handle), u.clone()))).collect::<Vec<_>>()).collect()
    };
    for (h, u) in pairs { let _ = h.close_document(&u); }
  }
  pub(crate) fn reap_idle_servers(&self, now: Instant) {
    let ttl_ov = *lk(&self.idle_ttl_override);
    let victims: Vec<PoolEntry> = {
      let mut m = lk(&self.servers);
      let ks: Vec<_> = m.iter().filter(|(k, e)| e.handle.is_closed() || (Arc::strong_count(&e.handle) == 1 && now.saturating_duration_since(e.last_used) >= ttl_ov.unwrap_or_else(|| k.0.idle_ttl()))).map(|(k, _)| k.clone()).collect();
      ks.into_iter().filter_map(|k| m.remove(&k)).collect()
    };
    drop(victims);
  }

  pub(crate) fn acquire_lsp(&self, ws: &Path, subroot: &Path, tool: ToolId, ext: &str, active_keys: &[RouteKey], skip_replay: Option<&str>) -> Result<Arc<LspServerHandle>, KvorError> {
    self.acquire_lsp_with_pending(ws, subroot, tool, ext, active_keys, &[], skip_replay)
  }

  pub(crate) fn trust_policy(&self) -> Arc<TrustPolicy> { Arc::clone(&lk(&self.trust)) }

  /// Installs `policy` and shuts down pooled gated servers whose subroot it no longer trusts (revocation).
  pub(crate) fn install_trust_policy(&self, policy: TrustPolicy) {
    let policy = Arc::new(policy);
    *lk(&self.trust) = Arc::clone(&policy);
    let revoked: Vec<PoolEntry> = {
      let mut m = lk(&self.servers);
      let keys: Vec<RouteKey> = m.keys().filter(|(tool, subroot)| !policy.allows(*tool, subroot)).cloned().collect();
      keys.into_iter().filter_map(|k| m.remove(&k)).collect()
    };
    drop(revoked);
  }

  /// Re-reads the store from disk (when disk-backed) keeping the per-process CLI root, then revokes.
  pub(crate) fn reload_trust(&self) {
    let Some(store_dir) = lk(&self.trust_store_dir).clone() else { return };
    let reloaded = self.trust_policy().reloaded(&store_dir);
    self.install_trust_policy(reloaded);
  }

  pub(crate) fn extend_protected_state_dir(&self, dir: &Path) {
    let entries = crate::state::protected_state_dirs(Some(dir), None);
    if entries.is_empty() { return; }
    let mut guard = lk(&self.protected_state_dirs);
    let mut next: Vec<PathBuf> = guard.iter().cloned().collect();
    let mut changed = false;
    for entry in entries {
      if !next.contains(&entry) {
        next.push(entry);
        changed = true;
      }
    }
    if changed {
      *guard = Arc::from(next);
    }
  }

  pub(crate) fn check_not_protected(&self, path: &Path) -> Result<Arc<[PathBuf]>, KvorError> {
    let protected = lk(&self.protected_state_dirs).clone();
    if crate::state::is_inside_protected_state_dir(path, &protected) {
      return Err(KvorError::Path(PathError::DeniedSecretPath(path.to_path_buf())));
    }
    Ok(protected)
  }

  pub(crate) fn workspace_profile(&self, ws: &Path) -> Arc<WorkspaceProfile> {
    let start_gen = {
      let mut cache = lk(&self.profiles);
      if let Some(hit) = cache.get_cached(ws) {
        return hit;
      }
      cache.next_generation()
    };
    let filter = lk(&self.tool_filter).clone();
    let protected = lk(&self.protected_state_dirs).clone();
    let computed = Arc::new(scan_workspace_profile(ws, &filter, &protected));
    lk(&self.profiles).insert_if_newer(ws.to_path_buf(), start_gen, computed)
  }

  pub(crate) fn refresh_workspace_profile(&self, ws: &Path) -> Arc<WorkspaceProfile> {
    let start_gen = lk(&self.profiles).next_generation();
    let filter = lk(&self.tool_filter).clone();
    let protected = lk(&self.protected_state_dirs).clone();
    let computed = Arc::new(scan_workspace_profile(ws, &filter, &protected));
    lk(&self.profiles).insert_if_newer(ws.to_path_buf(), start_gen, computed)
  }

  fn cache_markerless_tools(&self, ws: &Path, expected: &Arc<WorkspaceProfile>, detected: BTreeSet<ToolId>) {
    lk(&self.profiles).update_markerless_tools(ws, expected, detected);
  }

  fn prepare_eviction_snapshot(&self, to_drop: &mut Vec<PoolEntry>) -> (EvictionRegime, HashMap<RouteKey, u64>) {
    let snapshot: Vec<(RouteKey, Option<u32>)> = {
      let mut m = lk(&self.servers);
      let closed: Vec<_> = m.iter().filter(|(_, e)| e.handle.is_closed()).map(|(k, _)| k.clone()).collect();
      for ck in closed { if let Some(rm) = m.remove(&ck) { to_drop.push(rm); } }
      m.iter().map(|(k, e)| (k.clone(), e.handle.child_pid())).collect()
    };
    if snapshot.is_empty() {
      return (EvictionRegime::SlotPressure, HashMap::new());
    }
    let mut rss_map = HashMap::with_capacity(snapshot.len());
    let mut pooled_rss = 0_u64;
    for (rk, pid_opt) in snapshot {
      let rss = pid_opt
        .and_then(read_proc_pid_vmrss_bytes)
        .unwrap_or_else(|| u64::from(rk.0.weight()).saturating_mul(DEFAULT_FALLBACK_WEIGHT_RSS_BYTES));
      pooled_rss = pooled_rss.saturating_add(rss);
      rss_map.insert(rk, rss);
    }
    let explicit_budget = match self.memory_budget_bytes.load(Ordering::Relaxed) {
      0 => None,
      b => Some(b),
    };
    let host_res = if explicit_budget.is_some() { HostResources::default() } else { read_host_resources() };
    let regime = match detect_memory_pressure(&host_res, pooled_rss, explicit_budget) {
      Some((current_bytes, budget_bytes)) => EvictionRegime::MemoryPressure { current_bytes, budget_bytes },
      None => EvictionRegime::SlotPressure,
    };
    (regime, rss_map)
  }

  /// `pending` lists keys of not-yet-started groups in the same call; they are evicted only as a last resort.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn acquire_lsp_with_pending(&self, ws: &Path, subroot: &Path, tool: ToolId, ext: &str, active_keys: &[RouteKey], pending: &[RouteKey], skip_replay: Option<&str>) -> Result<Arc<LspServerHandle>, KvorError> {
    if !self.trust_policy().allows(tool, subroot) { return Err(KvorError::Untrusted { tool: tool.bin_name() }); }
    let key = (tool, subroot.to_path_buf());
    let max_procs = self.max_lsp_procs.load(Ordering::Relaxed).clamp(MIN_MAX_LSP_PROCS, MAX_MAX_LSP_PROCS);
    {
      let mut m = lk(&self.servers);
      if let Some(ex) = m.get_mut(&key).filter(|e| !e.handle.is_closed()) {
        ex.last_used = Instant::now();
        return Ok(Arc::clone(&ex.handle));
      }
    }
    let mut to_drop = Vec::new();
    let (mut regime, mut rss_map) = self.prepare_eviction_snapshot(&mut to_drop);
    {
      let mut m = lk(&self.servers);
      if let Some(ex) = m.get_mut(&key).filter(|e| !e.handle.is_closed()) {
        ex.last_used = Instant::now();
        let h = Arc::clone(&ex.handle);
        drop(m); drop(to_drop); return Ok(h);
      }
      evict_lru_locked(&mut m, max_procs.saturating_sub(1), active_keys, pending, regime, &rss_map, &mut to_drop);
    }
    drop(to_drop);

    let r_uri = path_to_file_uri(subroot)?;
    let spawned = if let Some(sp) = &self.spawner { Arc::new(sp(tool, subroot, &r_uri)?) } else {
      let Some(res) = resolve_tool(tool) else { return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() }) };
      let mut cfg = res.spawn_config(r_uri, subroot.to_path_buf());
      cfg.circuit_breaker = Arc::clone(lk(&self.breakers).entry(key.clone()).or_default());
      Arc::new(LspServerHandle::spawn(cfg)?)
    };

    let mut race_drop = Vec::new();
    let mut attempt = 0u8;
    let (chosen, need_replay) = loop {
      let needs_refresh = {
        let mut m = lk(&self.servers);
        if let Some(w) = m.get_mut(&key).filter(|e| !e.handle.is_closed()) {
          w.last_used = Instant::now();
          break (Arc::clone(&w.handle), false);
        }
        let membership_changed = m.len() != rss_map.len() || m.keys().any(|k| !rss_map.contains_key(k));
        if !membership_changed || attempt >= 3 {
          evict_lru_locked(&mut m, max_procs.saturating_sub(1), active_keys, pending, regime, &rss_map, &mut race_drop);
          m.insert(key.clone(), PoolEntry { handle: Arc::clone(&spawned), workspace_root: ws.to_path_buf(), last_used: Instant::now() });
          break (Arc::clone(&spawned), true);
        }
        true
      };
      if needs_refresh {
        attempt += 1;
        let (next_regime, next_rss) = self.prepare_eviction_snapshot(&mut race_drop);
        regime = next_regime;
        rss_map = next_rss;
      }
    };
    drop(race_drop);
    if !need_replay { drop(spawned); return Ok(chosen); }

    let replay: Vec<_> = {
      let ov = lk(&self.overlay);
      let mut cands: Vec<_> = ov.docs.iter().filter(|(u, e)| skip_replay != Some(u.as_str()) && e.routes.contains(&key)).map(|(u, e)| (e.last_used, u.clone(), e.lang, e.version, e.disk_truth.clone())).collect();
      cands.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
      cands.truncate(MAX_REPLAY_OPEN_FILES);
      cands
    };
    for (_, u, lang, ver, buf) in replay { if chosen.ensure_open(&u, lang, ver, buf.as_str()).is_err() { break; } }
    Ok(chosen)
  }
}

fn entry_rss_bytes(k: &RouteKey, rss_map: &HashMap<RouteKey, u64>) -> u64 {
  rss_map
    .get(k)
    .copied()
    .unwrap_or_else(|| u64::from(k.0.weight()).saturating_mul(DEFAULT_FALLBACK_WEIGHT_RSS_BYTES))
}

/// Two-regime LRU eviction:
/// - `SlotPressure`: evicts lowest-weight idle servers first (`(Reverse(weight), idle)`), preserving warm heavy servers.
/// - `MemoryPressure`: evicts heaviest idle servers first (`(rss * (idle_ms + 1), weight, idle)`) until `sum_rss <= budget * 85 / 100`
///   and `map.len() <= target_max`, or no evictable entries remain.
///
/// Two passes keep a directory call from thrashing: first prefer entries outside `active_keys` that are also not
/// among the call's `pending` (not-yet-started) groups; only when none remain fall back to any unpinned entry
/// outside `active_keys`, so the pool cap still holds whenever an evictable entry exists.
fn evict_lru_locked(
  map: &mut HashMap<RouteKey, PoolEntry>,
  target_max: usize,
  active_keys: &[RouteKey],
  pending: &[RouteKey],
  regime: EvictionRegime,
  rss_map: &HashMap<RouteKey, u64>,
  to_drop: &mut Vec<PoolEntry>,
) {
  let now = Instant::now();
  let (hysteresis_target, mut sum_rss) = match regime {
    EvictionRegime::SlotPressure => (u64::MAX, 0_u64),
    EvictionRegime::MemoryPressure { budget_bytes, .. } => {
      let sum = map.keys().map(|k| entry_rss_bytes(k, rss_map)).fold(0_u64, u64::saturating_add);
      (budget_bytes.saturating_mul(85) / 100, sum)
    }
  };
  let needs_eviction = |m: &HashMap<RouteKey, PoolEntry>, cur_rss: u64| -> bool {
    m.len() > target_max
      || matches!(regime, EvictionRegime::MemoryPressure { .. }) && cur_rss > hysteresis_target
  };
  while needs_eviction(map, sum_rss) {
    let evictable = |k: &RouteKey, e: &PoolEntry| !active_keys.contains(k) && Arc::strong_count(&e.handle) == 1;
    let pick = |skip_pending: bool| -> Option<RouteKey> {
      let cands = map
        .iter()
        .filter(|(k, e)| evictable(k, e) && !(skip_pending && pending.contains(k)));
      match regime {
        EvictionRegime::SlotPressure => cands
          .max_by_key(|(k, e)| (std::cmp::Reverse(k.0.weight()), now.saturating_duration_since(e.last_used)))
          .map(|(k, _)| k.clone()),
        EvictionRegime::MemoryPressure { .. } => cands
          .max_by_key(|(k, e)| {
            let idle = now.saturating_duration_since(e.last_used);
            let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
            let rss = entry_rss_bytes(k, rss_map);
            (u128::from(rss).saturating_mul(u128::from(idle_ms).saturating_add(1)), k.0.weight(), idle)
          })
          .map(|(k, _)| k.clone()),
      }
    };
    let Some(victim) = pick(true).or_else(|| pick(false)) else { break };
    if let Some(rm) = map.remove(&victim) {
      if matches!(regime, EvictionRegime::MemoryPressure { .. }) {
        sum_rss = sum_rss.saturating_sub(entry_rss_bytes(&victim, rss_map));
      }
      to_drop.push(rm);
    }
  }
}

impl WorkspaceSession {
  /// # Errors
  /// Returns [`KvorError`] if `initial_ws` is outside `allowed` or not a directory.
  pub fn new(allowed: AllowedRoots, initial_ws: &Path) -> Result<Self, KvorError> {
    Self::build_inner(allowed, initial_ws, None, MAX_OVERLAY_BYTES)
  }

  /// # Errors
  /// Returns [`KvorError`] if `initial_ws` is invalid.
  pub fn with_spawner(allowed: AllowedRoots, initial_ws: &Path, spawner: Arc<CustomSpawner>, cap: usize) -> Result<Self, KvorError> {
    Self::build_inner(allowed, initial_ws, Some(spawner), cap)
  }

  fn build_inner(allowed: AllowedRoots, initial_ws: &Path, spawner: Option<Arc<CustomSpawner>>, overlay_cap: usize) -> Result<Self, KvorError> {
    let ws = allowed.validate_workspace_dir(initial_ws)?;
    let trust_store_dir = default_kvor_dir();
    let stats_store = StatsStore::from_env().ok();
    let protected = crate::state::protected_state_dirs(
      trust_store_dir.as_deref(),
      stats_store.as_ref().map(StatsStore::dir),
    );
    if crate::state::is_inside_protected_state_dir(&ws, &protected) {
      return Err(KvorError::Path(PathError::DeniedSecretPath(ws)));
    }
    let trust = TrustPolicy::load(trust_store_dir.as_deref(), None);
    let ws_drvfs = is_drvfs_path(&ws);
    let mut drvfs_init = HashMap::new();
    drvfs_init.insert(ws.clone(), ws_drvfs);
    let inner = Arc::new(SessionShared {
      allowed: Mutex::new(Arc::new(allowed)), active_ws: Mutex::new(ws), servers: Mutex::new(HashMap::new()), breakers: Mutex::new(HashMap::new()),
      spawner, leases: Mutex::new(HashMap::new()), overlay: Mutex::new(OverlayInner::default()), overlay_cap,
      max_lsp_procs: AtomicUsize::new(default_max_lsp_procs()), idle_ttl_override: Mutex::new(None),
      telemetry: TelemetryRecorder::new(stats_store),
      trust: Mutex::new(Arc::new(trust)), trust_store_dir: Mutex::new(trust_store_dir),
      protected_state_dirs: Mutex::new(Arc::from(protected)),
      read_only: AtomicBool::new(false),
      dynamic_roots: AtomicBool::new(false),
      tool_filter: Mutex::new(ToolFilter::default()),
      profiles: Mutex::new(ProfileCacheState::default()),
      memory_budget_bytes: AtomicU64::new(0),
      drvfs_cache: Mutex::new(drvfs_init),
      active_ws_drvfs: AtomicBool::new(ws_drvfs),
      session_cache: Mutex::new(None),
    });
    let scanner = WorkspaceScanner::spawn(&inner, DEFAULT_SCAN_INTERVAL);
    Ok(Self { inner, scanner })
  }

  #[must_use]
  pub fn with_memory_budget_bytes(self, budget_bytes: u64) -> Self {
    self.inner.memory_budget_bytes.store(budget_bytes, Ordering::Relaxed);
    self
  }

  #[must_use]
  pub fn memory_budget_bytes(&self) -> u64 {
    self.inner.memory_budget_bytes.load(Ordering::Relaxed)
  }

  pub fn session_cache<T: SessionCache>(&self, init: impl FnOnce() -> T) -> Arc<T> {
    let mut slot = lk(&self.inner.session_cache);
    if let Some(existing) = slot.as_ref()
      && let Ok(typed) = Arc::clone(existing).as_any().downcast::<T>()
    {
      return typed;
    }
    let created = Arc::new(init());
    let erased: Arc<dyn SessionCache> = created.clone();
    *slot = Some(erased);
    created
  }

  pub fn notify_activity(&self) {
    self.scanner.wake();
  }

  #[must_use]
  pub fn with_tool_filter(self, filter: ToolFilter) -> Self {
    *lk(&self.inner.tool_filter) = filter;
    lk(&self.inner.profiles).clear_and_invalidate();
    self
  }

  #[must_use]
  pub fn active_workspace_profile(&self) -> Arc<WorkspaceProfile> {
    let ws = self.active_workspace();
    self.inner.workspace_profile(&ws)
  }

  #[must_use]
  pub fn workspace_profile(&self, ws: &Path) -> Arc<WorkspaceProfile> {
    self.inner.workspace_profile(ws)
  }

  #[must_use]
  pub fn with_stats_store(mut self, store: StatsStore) -> Self {
    self.scanner.shutdown();
    self.inner.extend_protected_state_dir(store.dir());
    if let Some(sh) = Arc::get_mut(&mut self.inner) { sh.telemetry = TelemetryRecorder::new(Some(store)); }
    self.scanner = WorkspaceScanner::spawn(&self.inner, DEFAULT_SCAN_INTERVAL);
    self
  }

  #[must_use] pub fn with_max_lsp_procs(self, max_lsp_procs: usize) -> Self { self.inner.max_lsp_procs.store(max_lsp_procs.clamp(MIN_MAX_LSP_PROCS, MAX_MAX_LSP_PROCS), Ordering::Relaxed); self }
  #[must_use] pub fn with_idle_ttl(self, ttl: Duration) -> Self { *lk(&self.inner.idle_ttl_override) = Some(ttl); self }
  #[must_use] pub fn with_scan_interval(self, interval: Duration) -> Self { self.scanner.restart_with_interval(&self.inner, interval); self }
  #[must_use] pub fn with_read_only(self, read_only: bool) -> Self { self.inner.read_only.store(read_only, Ordering::Relaxed); self }
  #[must_use] pub fn is_read_only(&self) -> bool { self.inner.read_only.load(Ordering::Relaxed) }
  #[must_use] pub fn with_dynamic_roots(self, enabled: bool) -> Self { self.inner.dynamic_roots.store(enabled, Ordering::Relaxed); self }
  #[must_use] pub fn dynamic_roots(&self) -> bool { self.inner.dynamic_roots.load(Ordering::Relaxed) }

  /// Replaces the trust policy with a fixed, in-memory snapshot that is never reloaded from disk.
  #[must_use]
  pub fn with_trust_policy(self, policy: TrustPolicy) -> Self {
    *lk(&self.inner.trust_store_dir) = None;
    self.inner.install_trust_policy(policy);
    self
  }

  /// Loads (and on every `set_workspace` reloads) the trust store from `kvor_dir`, keeping any CLI root.
  #[must_use]
  pub fn with_trust_store_dir(self, kvor_dir: PathBuf) -> Self {
    self.inner.extend_protected_state_dir(&kvor_dir);
    *lk(&self.inner.trust_store_dir) = Some(kvor_dir);
    self.inner.reload_trust();
    self
  }

  /// Adds the per-process `--trust-workspace` root (never persisted).
  #[must_use]
  pub fn with_cli_trust(self, root: TrustRoot) -> Self {
    let current = self.inner.trust_policy();
    self.inner.install_trust_policy(TrustPolicy::new(current.store_roots().to_vec(), Some(root)));
    self
  }

  /// Appends per-process `--trust-root` entries (deduplicated, capped at `MAX_CLI_TRUST_ROOTS`, never persisted).
  #[must_use]
  pub fn with_cli_trust_roots(self, roots: impl IntoIterator<Item = TrustRoot>) -> Self {
    let current = self.inner.trust_policy();
    let next = TrustPolicy::new(current.store_roots().to_vec(), None)
      .with_cli_trust_roots(current.cli_roots().iter().cloned().chain(roots));
    self.inner.install_trust_policy(next);
    self
  }

  #[must_use] pub fn trust_policy(&self) -> Arc<TrustPolicy> { self.inner.trust_policy() }
  pub fn scan_once(&self) { self.scanner.scan_once(&self.inner); }
  #[must_use] pub fn max_lsp_procs(&self) -> usize { self.inner.max_lsp_procs.load(Ordering::Relaxed) }
  #[must_use] pub fn active_server_count(&self) -> usize { self.inner.active_server_count() }
  #[must_use] pub fn allowed_roots(&self) -> Arc<AllowedRoots> { self.inner.allowed_roots() }
  #[must_use] pub fn protected_state_dirs(&self) -> Arc<[PathBuf]> { lk(&self.inner.protected_state_dirs).clone() }

  /// Atomically replaces `AllowedRoots` from validated host-provided MCP `roots/list` URIs.
  ///
  /// Returns the count of accepted unique canonical roots (`0` means no-op and prior roots stay intact).
  /// Never modifies trust entries, never accepts updates when [`Self::dynamic_roots`] is `false`,
  /// and switches `active_workspace` to the first accepted root if the current workspace is outside the new set.
  pub fn update_roots_from_host(&self, uris: &[String]) -> usize {
    if !self.dynamic_roots() {
      return 0;
    }
    let protected = lk(&self.inner.protected_state_dirs).clone();
    let mut valid_roots: Vec<PathBuf> = Vec::new();
    for raw in uris.iter().take(MAX_RAW_HOST_URIS) {
      if valid_roots.len() >= MAX_HOST_ROOTS {
        break;
      }
      if let Ok(canon) = validate_host_root_uri(raw, &protected)
        && !valid_roots.contains(&canon)
      {
        valid_roots.push(canon);
      }
    }
    if valid_roots.is_empty() {
      return 0;
    }
    let Ok(new_allowed) = AllowedRoots::from_canonical_roots(valid_roots.clone()) else {
      return 0;
    };
    let count = valid_roots.len();
    let new_allowed_arc = Arc::new(new_allowed);
    *lk(&self.inner.allowed) = Arc::clone(&new_allowed_arc);
    let switched_to = {
      let mut cur = lk(&self.inner.active_ws);
      if new_allowed_arc.contains(&cur) {
        None
      } else {
        let next = valid_roots[0].clone();
        cur.clone_from(&next);
        Some(next)
      }
    };
    if let Some(ref next) = switched_to {
      trace_ws(next);
      let next_drvfs = self.inner.is_drvfs(next);
      self.inner.active_ws_drvfs.store(next_drvfs, Ordering::Relaxed);
    }
    let removed_servers: Vec<PoolEntry> = {
      let mut s = lk(&self.inner.servers);
      let ks: Vec<_> = s
        .iter()
        .filter(|((_, sr), e)| !new_allowed_arc.contains(&e.workspace_root) || !new_allowed_arc.contains(sr))
        .map(|(k, _)| k.clone())
        .collect();
      ks.into_iter().filter_map(|k| s.remove(&k)).collect()
    };
    let evicted = lk(&self.inner.overlay).remove_unpinned_outside(&new_allowed_arc);
    self.inner.close_evicted(evicted);
    drop(removed_servers);
    lk(&self.inner.profiles).clear_and_invalidate();
    let cache = lk(&self.inner.session_cache).clone();
    if let Some(c) = cache {
      c.evict_outside(&new_allowed_arc);
    }
    self.inner.reload_trust();
    self.notify_activity();
    count
  }

  #[must_use] pub fn active_workspace(&self) -> PathBuf { self.inner.active_workspace() }
  #[must_use] pub fn active_workspace_id(&self) -> WorkspaceId { WorkspaceId::from_canonical_dir(&self.active_workspace()) }
  #[must_use] pub fn unleased_overlay_bytes(&self) -> usize { lk(&self.inner.overlay).unleased_bytes }
  #[must_use] pub fn telemetry(&self) -> &TelemetryRecorder { &self.inner.telemetry }
  pub(crate) fn res_file(&self, ws: &Path, c: &Path) -> Result<ValidatedWorkspacePath, KvorError> {
    let allowed = self.inner.allowed_roots();
    let protected = lk(&self.inner.protected_state_dirs).clone();
    Ok(ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, ws, c, &protected)?)
  }

  fn res_allow_missing(&self, ws: &Path, c: &Path) -> Result<(ValidatedWorkspacePath, bool), KvorError> {
    let allowed = self.inner.allowed_roots();
    let protected = lk(&self.inner.protected_state_dirs).clone();
    Ok(ValidatedWorkspacePath::resolve_allow_missing_with_protected(&allowed, ws, c, &protected)?)
  }

  #[allow(clippy::too_many_arguments)]
  pub(crate) fn resolve_single_file_routes_cached(
    &self,
    ws: &Path,
    canon_file: &Path,
    tools: &[ToolId],
    ext: &str,
    profile: &WorkspaceProfile,
    trust: &TrustPolicy,
    tool_cache: &mut HashMap<ToolId, bool>,
    subroot_cache: &mut HashMap<(PathBuf, ToolId), SubrootResolution>,
    statuses: &mut BTreeMap<ToolId, ServerState>,
  ) -> Result<SingleFileRoutes, KvorError> {
    let selection = self.active_routes_for_tools_cached(ws, canon_file, tools, profile, trust, tool_cache, subroot_cache);
    for &tool in &selection.skipped {
      record_server_status(statuses, tool, ServerState::UntrustedSkipped);
    }
    if !selection.routes.is_empty() {
      let skipped_untrusted = selection.skipped_bins();
      return Ok(SingleFileRoutes::Runnable {
        routes: selection.routes,
        skipped_untrusted,
      });
    }
    if !selection.skipped.is_empty() {
      return Ok(SingleFileRoutes::UntrustedSkipped {
        skipped_untrusted: selection.skipped_bins(),
      });
    }
    if let Some(&tool) = selection.missing_required.first() {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    if let Some(&tool) = selection.missing_optional.first() {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let mut inactive_set = BTreeSet::new();
    for &tool in &selection.inactive_tools {
      record_server_status(statuses, tool, ServerState::StackInactive);
      inactive_set.insert(tool.role().label());
    }
    Ok(SingleFileRoutes::StackInactive {
      inactive_stacks: inactive_set.into_iter().collect(),
      active_stacks: profile.active_stack_labels(),
    })
  }

  pub(crate) fn resolve_single_file_routes(
    &self,
    ws: &Path,
    canon_file: &Path,
    tools: &[ToolId],
    ext: &str,
    profile: &WorkspaceProfile,
    statuses: &mut BTreeMap<ToolId, ServerState>,
  ) -> Result<SingleFileRoutes, KvorError> {
    let (mut tool_cache, mut subroot_cache) = (HashMap::new(), HashMap::new());
    self.resolve_single_file_routes_cached(
      ws, canon_file, tools, ext, profile, &self.inner.trust_policy(),
      &mut tool_cache, &mut subroot_cache, statuses,
    )
  }

  /// Selects runnable routes for one file. Inactive tools and unanchored required-stack files are
  /// classified before trust/binary checks; trust-gated tools on untrusted subroots are dropped
  /// *before* `resolve_tool` and before the custom spawner is consulted.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn active_routes_for_tools_cached(
    &self,
    ws: &Path,
    canon_file: &Path,
    tools: &[ToolId],
    profile: &WorkspaceProfile,
    trust: &TrustPolicy,
    tool_cache: &mut HashMap<ToolId, bool>,
    subroot_cache: &mut HashMap<(PathBuf, ToolId), SubrootResolution>,
  ) -> RouteSelection {
    let mut selection = RouteSelection {
      routes: Vec::with_capacity(tools.len()),
      skipped: BTreeSet::new(),
      inactive_tools: Vec::new(),
      missing_required: Vec::new(),
      missing_optional: Vec::new(),
    };
    let mut trusted_cands: Vec<(ToolId, ToolActivation, PathBuf)> = Vec::with_capacity(tools.len());
    let mut to_resolve: Vec<ToolId> = Vec::new();
    let allowed = self.inner.allowed_roots();
    for &tool in tools {
      let Some(&activation) = profile.active_tools.get(&tool) else {
        selection.inactive_tools.push(tool);
        continue;
      };
      let subroot_res = resolve_subroot_detailed_cached(&allowed, ws, canon_file, tool, subroot_cache);
      if profile.require_subroot_anchor.contains(&tool) && !subroot_res.is_anchored() {
        selection.inactive_tools.push(tool);
        continue;
      }
      let subroot = subroot_res.into_path();
      if !trust.allows(tool, &subroot) {
        selection.skipped.insert(tool);
        continue;
      }
      if self.inner.spawner.is_none() && !tool_cache.contains_key(&tool) && !to_resolve.contains(&tool) {
        to_resolve.push(tool);
      }
      trusted_cands.push((tool, activation, subroot));
    }
    if !to_resolve.is_empty() {
      for (t, res) in resolve_tools_batch(&to_resolve) {
        tool_cache.insert(t, res.is_some());
      }
    }
    for (tool, activation, subroot) in trusted_cands {
      let available = self.inner.spawner.is_some() || tool_cache.get(&tool).copied().unwrap_or(false);
      if available {
        selection.routes.push((tool, subroot));
      } else {
        match activation {
          ToolActivation::OpportunisticIfInstalled => selection.inactive_tools.push(tool),
          ToolActivation::CompanionActive => selection.missing_optional.push(tool),
          ToolActivation::Required => selection.missing_required.push(tool),
        }
      }
    }
    selection
  }

  /// Resolves the canonical call workspace without mutating `active_workspace()`.
  ///
  /// # Errors
  /// Returns [`KvorError::Path`] if `explicit_ws` escapes `AllowedRoots` or is not a directory,
  /// or if any target escapes the resolved workspace or `AllowedRoots`, or targets span multiple workspaces.
  pub fn resolve_call_workspace(&self, explicit_ws: Option<&Path>, targets: &[&Path]) -> Result<PathBuf, KvorError> {
    let allowed = self.inner.allowed_roots();
    let active = self.active_workspace();
    if let Some(raw_ws) = explicit_ws {
      validate_raw_path_with_roots(raw_ws, Some(&allowed))?;
      let candidate = if raw_ws.is_absolute() { raw_ws.to_path_buf() } else { active.join(raw_ws) };
      let protected = self.inner.check_not_protected(&candidate)?;
      let ws = allowed.validate_workspace_dir_with_protected(&candidate, &protected)?;
      for &raw_target in targets {
        validate_raw_path_with_roots(raw_target, Some(&allowed))?;
        if !raw_target.is_absolute() {
          check_rel_escape(raw_target)?;
        } else if !path_starts_with_in_root(raw_target, &ws) {
          return Err(PathError::OutsideWorkspace(raw_target.to_path_buf()).into());
        }
      }
      return Ok(ws);
    }
    if targets.is_empty() {
      return Ok(active);
    }
    let mut resolved: Option<PathBuf> = None;
    for &raw_target in targets {
      validate_raw_path_with_roots(raw_target, Some(&allowed))?;
      let cand_ws = if raw_target.is_absolute() {
        if path_starts_with_in_root(raw_target, &active) {
          active.clone()
        } else if let Some(root) = allowed.longest_matching_root(raw_target) {
          root
        } else {
          return Err(PathError::OutsideAllowedRoots(raw_target.to_path_buf()).into());
        }
      } else {
        check_rel_escape(raw_target)?;
        active.clone()
      };
      if let Some(prev) = &resolved {
        if prev != &cand_ws {
          return Err(PathError::OutsideWorkspace(raw_target.to_path_buf()).into());
        }
      } else {
        resolved = Some(cand_ws);
      }
    }
    Ok(resolved.unwrap_or(active))
  }

  /// Resolves the canonical call workspace without mutating `active_workspace()`.
  ///
  /// # Errors
  /// Returns [`KvorError::Path`] if `explicit_ws` or any target violates confinement invariants.
  pub fn resolve_workspace_for_call(&self, explicit_ws: Option<&Path>, targets: &[&Path]) -> Result<PathBuf, KvorError> {
    let ws = self.resolve_call_workspace(explicit_ws, targets)?;
    trace_ws(&ws);
    Ok(ws)
  }

  /// Acquires an initialized semantic LSP handle with `file` opened and pinned in the VFS overlay.
  ///
  /// Reuses the session's LSP pool, `ToolFilter`, `TrustPolicy`, and confinement checks.
  /// The overlay pin is released deterministically when [`SemanticFileHandle`] is dropped.
  ///
  /// # Errors
  /// Returns [`KvorError`] on confinement failure, unsupported extension, missing tool, or total LSP failure.
  pub fn acquire_semantic_handle(
    &self,
    ws: &Path,
    file: &Path,
    opts: CallOptions<'_>,
  ) -> Result<SemanticHandleOutcome, KvorError> {
    let mut route_cache = SemanticRouteCache::new();
    self.acquire_semantic_handle_cached(ws, file, opts, &mut route_cache)
  }

  /// Same as [`Self::acquire_semantic_handle`], reusing `route_cache` for `$PATH` probes and subroot
  /// resolution across a single harvest (trust checks still execute on every call).
  ///
  /// # Errors
  /// Returns [`KvorError`] on confinement failure, unsupported extension, missing tool, or total LSP failure.
  pub fn acquire_semantic_handle_cached(
    &self,
    ws: &Path,
    file: &Path,
    opts: CallOptions<'_>,
    route_cache: &mut SemanticRouteCache,
  ) -> Result<SemanticHandleOutcome, KvorError> {
    self.notify_activity();
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let vp = self.res_file(ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else {
      return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf()));
    };
    let profile = self.inner.workspace_profile(ws);
    let trust = self.inner.trust_policy();
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes_cached(
      ws,
      vp.canonical(),
      spec.tools,
      &ext,
      &profile,
      &trust,
      &mut route_cache.tool_cache,
      &mut route_cache.subroot_cache,
      &mut statuses,
    )? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        return Ok(SemanticHandleOutcome::UntrustedSkipped {
          skipped_untrusted,
          server_status: collect_server_status(statuses),
        });
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        return Ok(SemanticHandleOutcome::StackInactive {
          inactive_stacks,
          active_stacks,
          server_status: collect_server_status(statuses),
        });
      }
    };
    let (ver, buf, updated) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, None, ws)?;
    let mut pin = OverlayPinGuard { sess: self, uris: vec![vp.file_uri().to_owned()] };
    let cands = reorder_routes(&routes, spec.semantic);
    let mut last_err = None;
    let mut fallback: Option<(ToolId, Arc<LspServerHandle>, ServerCapabilities)> = None;
    for (tool, subroot) in &cands {
      let single = [(*tool, subroot.clone())];
      let Ok(h) = self.inner.acquire_lsp(ws, subroot, *tool, &ext, &single, updated.then_some(vp.file_uri())).map_err(|e| last_err = Some(e)) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      let Ok(caps) = sync_or_open(&h, vp.file_uri(), spec.lang, ver, buf.as_str(), updated).map_err(|e| last_err = Some(e.into())) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      wait.wait_for(*tool, &h);
      let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
      record_server_status(&mut statuses, *tool, st);
      if caps.document_symbol_provider || caps.call_hierarchy_provider || caps.references_provider {
        pin.uris.clear();
        return Ok(SemanticHandleOutcome::Ready(SemanticFileHandle {
          session: Arc::clone(&self.inner),
          uri: vp.file_uri().to_owned(),
          vp,
          spec,
          tool: *tool,
          handle: h,
          caps,
          doc_version: ver,
          buffer: buf,
          skipped_untrusted,
          server_status: collect_server_status(statuses),
        }));
      }
      if fallback.is_none() {
        fallback = Some((*tool, h, caps));
      }
    }
    if let Some((tool, handle, caps)) = fallback {
      pin.uris.clear();
      return Ok(SemanticHandleOutcome::Ready(SemanticFileHandle {
        session: Arc::clone(&self.inner),
        uri: vp.file_uri().to_owned(),
        vp,
        spec,
        tool,
        handle,
        caps,
        doc_version: ver,
        buffer: buf,
        skipped_untrusted,
        server_status: collect_server_status(statuses),
      }));
    }
    Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.semantic[0].bin_name(), extension: ext }))
  }

  pub(crate) fn ensure_overlay_pinned(&self, vp: &ValidatedWorkspacePath, lang: &'static str, routes: &[RouteKey], preloaded: Option<(FileStamp, TextBuffer)>, ws: &Path) -> Result<(DocVersion, TextBuffer, bool), KvorError> {
    let (uri, track) = (vp.file_uri(), preloaded.is_none());
    let stamp = match &preloaded { Some((st, _)) => *st, None => stat_stamp(vp.canonical())? };
    if let Some((ver, buf)) = lk(&self.inner.overlay).touch_hit(uri, stamp, routes) {
      if track { trace_hit(true); }
      return Ok((ver, buf, false));
    }
    let buf = if let Some((_, b)) = preloaded { b } else { let raw = read_utf8(vp.canonical())?; trace_hit(false); TextBuffer::from_string(raw) };
    let (ver, ev) = {
      let mut ov = lk(&self.inner.overlay);
      let ver = ov.next_ver(uri);
      ov.upsert(uri.to_owned(), vp.canonical().to_path_buf(), ws.to_path_buf(), lang, routes.to_vec(), buf.clone(), stamp, ver, true);
      (ver, ov.evict(self.inner.overlay_cap))
    };
    self.inner.close_evicted(ev);
    self.inner.sync_open_warm_servers(routes, uri, lang, ver, buf.as_str());
    Ok((ver, buf, true))
  }

  pub(crate) fn run_across_routes<T: Send>(&self, ws: &Path, routes: &[RouteKey], ext: &str, skip_replay: Option<&str>, op: impl Fn(ToolId, &Path, &Arc<LspServerHandle>) -> Result<T, KvorError> + Sync) -> Vec<(ToolId, Result<T, KvorError>)> {
    if routes.len() > 1 && self.max_lsp_procs() >= routes.len() {
      let (mut acquired, mut errs) = (Vec::with_capacity(routes.len()), Vec::new());
      for (t, sr) in routes {
        match self.inner.acquire_lsp(ws, sr, *t, ext, routes, skip_replay) { Ok(h) => acquired.push((*t, sr.as_path(), h)), Err(e) => errs.push((*t, Err(e))) }
      }
      let mut out: Vec<(ToolId, Result<T, KvorError>)> = thread::scope(|s| {
        let op_ref = &op;
        let hs: Vec<_> = acquired.iter().map(|(t, sr, h)| { let (tc, src) = (*t, *sr); s.spawn(move || (tc, op_ref(tc, src, h))) }).collect();
        hs.into_iter().zip(&acquired).map(|(jh, (t, _, _))| jh.join().unwrap_or((*t, Err(KvorError::Lsp(LspError::Protocol("worker panicked")))))).collect()
      });
      out.extend(errs);
      out
    } else {
      routes.iter().map(|(t, sr)| {
        let single = [(*t, sr.clone())];
        let res = self.inner.acquire_lsp(ws, sr, *t, ext, &single, skip_replay).and_then(|h| op(*t, sr, &h));
        (*t, res)
      }).collect()
    }
  }

  /// # Errors
  /// Returns [`KvorError`] if `candidate` escapes `AllowedRoots` or is not a directory.
  pub fn set_workspace(&self, candidate: &Path) -> Result<WorkspaceSummary, KvorError> {
    self.notify_activity();
    let allowed = self.inner.allowed_roots();
    validate_raw_path_with_roots(candidate, Some(&allowed))?;
    let cur = self.active_workspace();
    let target = if candidate.is_absolute() { candidate.to_path_buf() } else { cur.join(candidate) };
    let protected = self.inner.check_not_protected(&target)?;
    let next = allowed.validate_workspace_dir_with_protected(&target, &protected)?;
    trace_ws(&next);
    let prev = std::mem::replace(&mut *lk(&self.inner.active_ws), next.clone());
    let next_drvfs = self.inner.is_drvfs(&next);
    self.inner.active_ws_drvfs.store(next_drvfs, Ordering::Relaxed);
    if prev != next {
      let old: Vec<_> = {
        let mut s = lk(&self.inner.servers);
        let ks: Vec<_> = s.iter().filter(|((_, sr), e)| e.workspace_root == prev || sr.starts_with(&prev)).map(|(k, _)| k.clone()).collect();
        ks.into_iter().filter_map(|k| s.remove(&k)).collect()
      };
      if let Ok(raw_pfx) = path_to_file_uri(&prev) {
        let mut pfx = norm_uri(&raw_pfx);
        if !pfx.ends_with('/') { pfx.push('/'); }
        let ev = lk(&self.inner.overlay).remove_unpinned_with_prefix(&pfx);
        self.inner.close_evicted(ev);
      }
      drop(old);
      if let Some(c) = lk(&self.inner.session_cache).clone() { c.evict_workspace(&prev); }
    }
    self.inner.reload_trust();
    let protected = lk(&self.inner.protected_state_dirs).clone();
    let profile = self.inner.refresh_workspace_profile(&next);
    let trust = self.inner.trust_policy();
    let (detected_languages, avail, installed_plan_tools) = if profile.markerless_fallback || profile.scope == ToolScope::All {
      let (langs, tools) = probe_workspace_languages(&allowed, &next, &protected);
      let candidates: Vec<ToolId> = ToolId::ALL
        .into_iter()
        .filter(|t| profile.active_tools.contains_key(t))
        .collect();
      let resolved: BTreeSet<ToolId> = if self.inner.spawner.is_some() {
        candidates.iter().copied().collect()
      } else {
        resolve_tools_batch(&candidates)
          .into_iter()
          .filter_map(|(t, r)| r.map(|_| t))
          .collect()
      };
      let av = candidates
        .into_iter()
        .filter(|t| (tools.is_empty() || tools.contains(t)) && resolved.contains(t))
        .map(|t| t.bin_name().to_owned())
        .collect();
      (langs.into_iter().collect(), av, resolved)
    } else {
      let langs = profile.detected_languages_from_profile();
      let candidates: Vec<ToolId> = profile
        .active_tools
        .iter()
        .filter(|(_, a)| a.is_plan_active())
        .map(|(&t, _)| t)
        .collect();
      let resolved: BTreeSet<ToolId> = if self.inner.spawner.is_some() {
        candidates.iter().copied().collect()
      } else {
        resolve_tools_batch(&candidates)
          .into_iter()
          .filter_map(|(t, r)| r.map(|_| t))
          .collect()
      };
      let av = candidates
        .into_iter()
        .filter(|t| resolved.contains(t))
        .map(|t| t.bin_name().to_owned())
        .collect();
      (langs, av, resolved)
    };
    let mut active_tools = Vec::new();
    let mut missing_active_tools = Vec::new();
    let mut untrusted_active_tools = Vec::new();
    for (&tool, &act) in &profile.active_tools {
      if !act.is_plan_active() {
        continue;
      }
      active_tools.push(tool.bin_name());
      if !trust.allows(tool, &next) {
        untrusted_active_tools.push(tool.bin_name());
      } else if !installed_plan_tools.contains(&tool) {
        missing_active_tools.push(tool.bin_name());
      }
    }
    Ok(WorkspaceSummary {
      workspace: next,
      detected_languages,
      available_tools: avail,
      tool_scope: profile.scope.as_str(),
      detected_stacks: profile.detected_stack_labels(),
      active_tools,
      missing_active_tools,
      untrusted_active_tools,
      inactive_languages: profile.inactive_language_labels(),
    })
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, missing tool, binary file, or LSP failure.
  pub fn get_diagnostics(&self, path: Option<&Path>) -> Result<(CheckReport, bool), KvorError> {
    self.get_diagnostics_with(None, path, CallOptions::default())
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, invalid `paths` bounds, missing tool, binary file, or LSP failure.
  #[allow(clippy::too_many_lines)]
  pub fn get_diagnostics_with(&self, paths: Option<&[PathBuf]>, single_path: Option<&Path>, opts: CallOptions<'_>) -> Result<(CheckReport, bool), KvorError> {
    self.notify_activity();
    if paths.is_some() && single_path.is_some() {
      return Err(KvorError::EditConflict("pass either `path` or `paths`, not both".into()));
    }
    if let Some(ps) = paths {
      if ps.is_empty() { return Err(KvorError::EditConflict("`paths` must not be empty".into())); }
      if ps.len() > MAX_DIAG_PATHS { return Err(KvorError::EditConflict(format!("`paths` exceeds {MAX_DIAG_PATHS} items"))); }
    }
    let root = single_path.is_none_or(|p| p.as_os_str().is_empty() || p == Path::new("."));
    let ws = if let Some(ps) = paths {
      let refs: Vec<&Path> = ps.iter().map(PathBuf::as_path).collect();
      self.resolve_call_workspace(opts.workspace, &refs)?
    } else if let Some(p) = single_path.filter(|_| !root) {
      self.resolve_call_workspace(opts.workspace, &[p])?
    } else {
      self.resolve_call_workspace(opts.workspace, &[])?
    };
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();

    let allowed = self.inner.allowed_roots();
    let protected = lk(&self.inner.protected_state_dirs).clone();
    if paths.is_none()
      && let Some(raw) = single_path.filter(|_| !root)
      && !fs::symlink_metadata(prep_candidate_with_protected(&allowed, &ws, raw, &protected)?).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
      let vp = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, &ws, raw, &protected)?;
      let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
      let profile = self.inner.workspace_profile(&ws);
      let (routes, skipped_untrusted) = match self.resolve_single_file_routes(&ws, vp.canonical(), spec.tools, &ext, &profile, &mut statuses)? {
        SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
        SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
          trace_route("-", spec.lang, true);
          return Ok((CheckReport {
            skipped_files: 1, skipped_untrusted, server_status: collect_server_status(statuses),
            ..mk_rep(&ws, 0, false, Vec::new())
          }, false));
        }
        SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
          trace_route("-", spec.lang, true);
          return Ok((CheckReport {
            skipped_inactive_files: 1, inactive_stacks, active_stacks, server_status: collect_server_status(statuses),
            ..mk_rep(&ws, 0, false, Vec::new())
          }, false));
        }
      };
      trace_route(if routes.len() > 1 { "multi" } else { routes[0].0.bin_name() }, spec.lang, true);
      let (ver, buf, updated) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, None, &ws)?;
      let _pin = OverlayPinGuard { sess: self, uris: vec![vp.file_uri().to_owned()] };
      trace_base(estimate_tokens_bytes(buf.as_str().as_bytes()));
      let outcomes = self.run_across_routes(&ws, &routes, &ext, updated.then_some(vp.file_uri()), |tool, _, h| {
        sync_or_open(h, vp.file_uri(), spec.lang, ver, buf.as_str(), updated)?;
        wait.wait_for(tool, h);
        let (caps, rd) = h.diagnostics_for_open(vp.file_uri(), spec.lang, ver, &buf)?;
        let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
        Ok((map_diags_raw(&vp, tool, &buf, caps.position_encoding, rd), st))
      });
      let (merged, degraded) = combine_fanout_outcomes_with_status(outcomes, &mut statuses)?;
      return Ok((CheckReport {
        skipped_untrusted, server_status: collect_server_status(statuses),
        ..mk_rep(&ws, 1, degraded, merged)
      }, false));
    }

    let (targets, unsupported_skipped, use_dir_default_sev, walk_skipped, lazy_profile) = if let Some(ps) = paths {
      let (t, u, hd, sk, lp) = collect_targets_lazy(&allowed, &ws, ps, true, &protected, || {
        self.inner.workspace_profile(&ws)
      })?;
      (t, u, hd, sk, lp)
    } else {
      let raw_vec = single_path.filter(|_| !root).map(|p| vec![p.to_path_buf()]).unwrap_or_default();
      let (t, _, _, sk, lp) = collect_targets_lazy(&allowed, &ws, &raw_vec, false, &protected, || {
        self.inner.workspace_profile(&ws)
      })?;
      (t, 0usize, true, sk, lp)
    };
    let profile = lazy_profile.unwrap_or_else(|| self.inner.workspace_profile(&ws));
    let (mut by_group, mut tset, mut lset) = (BTreeMap::<RouteKey, Vec<(Target, Vec<RouteKey>)>>::new(), BTreeSet::new(), BTreeSet::new());
    let (mut tool_cache, mut subroot_cache, trust) = (HashMap::new(), HashMap::new(), self.inner.trust_policy());
    let (mut skipped_tools, mut skipped_untrusted_files) = (BTreeSet::new(), 0usize);
    let (mut in_targets_inactive, mut skipped_inactive_files, mut inactive_stack_set) = (0usize, walk_skipped.files, walk_skipped.stacks);
    for &it in &walk_skipped.tools {
      record_server_status(&mut statuses, it, ServerState::StackInactive);
    }
    for t in &targets {
      let selection = self.active_routes_for_tools_cached(&ws, t.path.canonical(), t.spec.tools, &profile, &trust, &mut tool_cache, &mut subroot_cache);
      for &tool in &selection.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
      skipped_tools.extend(selection.skipped.iter().copied());
      if selection.routes.is_empty() {
        if !selection.skipped.is_empty() {
          skipped_untrusted_files += 1;
          continue;
        }
        if let Some(&tool) = selection.missing_required.first() {
          return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: t.ext.clone() });
        }
        if !selection.missing_optional.is_empty() {
          in_targets_inactive += 1;
          skipped_inactive_files += 1;
          for &mt in &selection.missing_optional { inactive_stack_set.insert(mt.role().label()); }
          continue;
        }
        if !selection.inactive_tools.is_empty() {
          in_targets_inactive += 1;
          skipped_inactive_files += 1;
          for &it in &selection.inactive_tools {
            inactive_stack_set.insert(it.role().label());
            record_server_status(&mut statuses, it, ServerState::StackInactive);
          }
          continue;
        }
        return Err(KvorError::ToolNotInstalled { tool: t.spec.tools[0].bin_name(), extension: t.ext.clone() });
      }
      let routes = selection.routes;
      lset.insert(t.spec.lang);
      for (tool, sr) in &routes { tset.insert(*tool); by_group.entry((*tool, sr.clone())).or_default().push((t.clone(), routes.clone())); }
    }
    trace_route(match tset.len() { 0 => "-", 1 => tset.iter().next().map_or("-", |x| x.bin_name()), _ => "multi" }, match lset.len() { 0 => "-", 1 => lset.iter().next().copied().unwrap_or("-"), _ => "multi" }, true);
    let checked_files = targets.len() - skipped_untrusted_files - in_targets_inactive;
    let total_skipped_files = unsupported_skipped + skipped_untrusted_files;
    let skipped_untrusted = skipped_bin_names(&skipped_tools);
    let inactive_stacks: Vec<&'static str> = inactive_stack_set.into_iter().collect();
    let active_stacks = profile.active_stack_labels();
    if by_group.is_empty() {
      return Ok((CheckReport {
        skipped_files: total_skipped_files, skipped_untrusted,
        skipped_inactive_files, inactive_stacks, active_stacks,
        server_status: collect_server_status(statuses),
        ..mk_rep(&ws, checked_files, false, Vec::new())
      }, use_dir_default_sev));
    }

    let groups: Vec<SessionGroup> = by_group.into_iter().collect();
    let group_keys: Vec<RouteKey> = groups.iter().map(|(key, _)| key.clone()).collect();
    let worker_count = self.max_lsp_procs().min(groups.len()).max(1);
    let (next_idx, tr) = (AtomicUsize::new(0), cur_trace());
    let slots: Mutex<Vec<OutcomeSlot>> = Mutex::new((0..groups.len()).map(|_| None).collect());
    thread::scope(|s| {
      for _ in 0..worker_count {
        let (ws_ref, tr_ref, gs_ref, keys_ref, idx_ref, sl_ref, wait_ref) = (&ws, &tr, &groups, &group_keys, &next_idx, &slots, &wait);
        s.spawn(move || {
          let _tg = bind_trace(tr_ref.clone());
          loop {
            let idx = idx_ref.fetch_add(1, Ordering::Relaxed);
            if idx >= gs_ref.len() { break; }
            let ((tool, ref sr), ref grp) = gs_ref[idx];
            let pending = &keys_ref[idx_ref.load(Ordering::Relaxed).min(keys_ref.len())..];
            lk(sl_ref)[idx] = Some(self.run_session_group(ws_ref, tool, sr, grp, pending, wait_ref));
          }
        });
      }
    });
    let mut outcomes = slots.into_inner().unwrap_or_else(PoisonError::into_inner);
    let (mut covered, mut failed, mut all, mut degraded) = (HashSet::new(), Vec::new(), Vec::new(), false);
    for (idx, sl) in outcomes.iter_mut().enumerate() {
      let tool = groups[idx].0.0;
      match sl.take().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked")))) {
        Ok((ds, st)) => {
          record_server_status(&mut statuses, tool, st);
          for (t, _) in &groups[idx].1 { covered.insert(t.path.rel_slash().to_owned()); }
          all.extend(ds);
        }
        Err(e) => {
          record_server_status(&mut statuses, tool, ServerState::Degraded);
          failed.push((idx, e));
        }
      }
    }
    for (idx, e) in failed {
      if groups[idx].1.iter().all(|(t, _)| covered.contains(t.path.rel_slash())) { degraded = true; } else { return Err(e); }
    }
    Ok((CheckReport {
      skipped_files: total_skipped_files, skipped_untrusted,
      skipped_inactive_files, inactive_stacks, active_stacks,
      server_status: collect_server_status(statuses),
      ..mk_rep(&ws, checked_files, degraded, merge_and_dedup_diagnostics(all))
    }, use_dir_default_sev))
  }

  fn run_session_group(&self, ws: &Path, tool: ToolId, subroot: &Path, grp: &[(Target, Vec<RouteKey>)], pending: &[RouteKey], wait: &SharedWaitDeadline) -> Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError> {
    let local = [(tool, subroot.to_path_buf())];
    let h = self.inner.acquire_lsp_with_pending(ws, subroot, tool, grp.first().map_or("", |(t, _)| t.ext.as_str()), &local, pending, None)?;
    h.ensure_initialized()?;
    wait.wait_for(tool, &h);
    let (mut warm_tgs, mut cold, mut out) = (Vec::new(), Vec::new(), Vec::new());
    for (t, routes) in grp { if lk(&self.inner.overlay).contains(t.path.file_uri()) { warm_tgs.push((t, routes)); } else { cold.push(t.clone()); } }
    let mut it = warm_tgs.into_iter().peekable();
    while it.peek().is_some() {
      let mut pin_guard = OverlayPinGuard { sess: self, uris: Vec::with_capacity(MAX_WARM_CHUNK_FILES) };
      let (mut w_chunk, mut bytes) = (Vec::with_capacity(MAX_WARM_CHUNK_FILES), 0usize);
      while w_chunk.len() < MAX_WARM_CHUNK_FILES && bytes < MAX_WARM_CHUNK_BYTES {
        let Some((t, routes)) = it.next() else { break };
        let (ver, buf, _) = self.ensure_overlay_pinned(&t.path, t.spec.lang, routes, None, ws)?;
        pin_guard.uris.push(t.path.file_uri().to_owned());
        h.ensure_open(t.path.file_uri(), t.spec.lang, ver, buf.as_str())?;
        bytes = bytes.saturating_add(buf.resident_bytes());
        w_chunk.push((t, ver, buf));
      }
      let batch: Vec<BatchDoc<'_>> = w_chunk.iter().map(|(t, ver, buf)| (t.path.file_uri(), t.spec.lang, *ver, buf)).collect();
      let (caps, rds) = h.diagnostics_for_open_batch(&batch)?;
      for ((t, _, buf), rd) in w_chunk.iter().zip(rds) { out.extend(map_diags_raw(&t.path, tool, buf, caps.position_encoding, rd)); }
    }
    if !cold.is_empty() { out.extend(run_group(&h, tool, &cold)?); }
    let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
    Ok((out, st))
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, unsupported file type, missing tool, or LSP failure.
  pub fn file_outline_with(
    &self,
    file: &Path,
    max_symbols: usize,
    opts: CallOptions<'_>,
  ) -> Result<FileOutlineReport, KvorError> {
    self.notify_activity();
    let cap = max_symbols.clamp(1, MAX_OUTLINE_SYMBOLS);
    let ws = self.resolve_call_workspace(opts.workspace, &[file])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let vp = self.res_file(&ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else {
      return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf()));
    };
    let profile = self.inner.workspace_profile(&ws);
    let empty_outline = |supported: bool, sts: BTreeMap<ToolId, ServerState>, skip: Vec<&'static str>, inactive: Vec<&'static str>, active: Vec<&'static str>| FileOutlineReport {
      workspace: ws.clone(),
      file: strip_control_and_bidi(vp.rel_slash()),
      symbols: Vec::new(),
      total_symbols: 0,
      truncated: false,
      outline_supported: supported,
      skipped_untrusted: skip,
      inactive_stacks: inactive,
      active_stacks: active,
      server_status: collect_server_status(sts),
    };
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes(&ws, vp.canonical(), spec.tools, &ext, &profile, &mut statuses)? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(empty_outline(false, statuses, skipped_untrusted, Vec::new(), Vec::new()));
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        trace_route("-", spec.lang, true);
        return Ok(empty_outline(false, statuses, Vec::new(), inactive_stacks, active_stacks));
      }
    };
    let (ver, buf, updated) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, None, &ws)?;
    let _pin = OverlayPinGuard { sess: self, uris: vec![vp.file_uri().to_owned()] };
    trace_base(estimate_tokens_bytes(buf.as_str().as_bytes()));

    let cands = reorder_routes(&routes, spec.semantic);
    let (mut last_err, mut empty_fb, mut unsupported_fb) = (None, None, None);
    for (idx, (tool, subroot)) in cands.iter().enumerate() {
      let single = [(*tool, subroot.clone())];
      let Ok(h) = self.inner.acquire_lsp(&ws, subroot, *tool, &ext, &single, updated.then_some(vp.file_uri())).map_err(|e| last_err = Some(e)) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      let Ok(caps) = sync_or_open(&h, vp.file_uri(), spec.lang, ver, buf.as_str(), updated).map_err(|e| last_err = Some(e.into())) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      wait.wait_for(*tool, &h);
      let raw_res = match h.document_symbols(vp.file_uri()) {
        Ok(v) => v,
        Err(e) => {
          record_server_status(&mut statuses, *tool, ServerState::Degraded);
          last_err = Some(e.into());
          continue;
        }
      };
      let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
      record_server_status(&mut statuses, *tool, st);
      let Some(raw_syms) = raw_res else {
        unsupported_fb = Some(*tool);
        continue;
      };
      if raw_syms.is_empty() && idx + 1 < cands.len() {
        empty_fb = Some(*tool);
        continue;
      }
      trace_route(tool.bin_name(), spec.lang, true);
      let total_symbols = raw_syms.len();
      let truncated = total_symbols > cap;
      let symbols = map_outline_symbols(&buf, caps.position_encoding, raw_syms.into_iter().take(cap));
      return Ok(FileOutlineReport {
        workspace: ws,
        file: strip_control_and_bidi(vp.rel_slash()),
        symbols,
        total_symbols,
        truncated,
        outline_supported: true,
        skipped_untrusted,
        inactive_stacks: Vec::new(),
        active_stacks: Vec::new(),
        server_status: collect_server_status(statuses),
      });
    }
    if let Some(tool) = empty_fb {
      trace_route(tool.bin_name(), spec.lang, true);
      return Ok(empty_outline(true, statuses, skipped_untrusted, Vec::new(), Vec::new()));
    }
    if let Some(tool) = unsupported_fb {
      trace_route(tool.bin_name(), spec.lang, true);
      return Ok(empty_outline(false, statuses, skipped_untrusted, Vec::new(), Vec::new()));
    }
    Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.semantic[0].bin_name(), extension: ext }))
  }

  /// Searches workspace symbols via active, trusted semantic LSPs (`workspace/symbol`).
  ///
  /// # Errors
  /// Returns [`KvorError`] on invalid `query`, workspace confinement failure, or total LSP failure.
  #[allow(clippy::too_many_lines)]
  pub fn find_symbol_with(
    &self,
    query: &str,
    kind_filter: Option<&str>,
    max_results: usize,
    opts: CallOptions<'_>,
  ) -> Result<FindSymbolReport, KvorError> {
    self.notify_activity();
    let trimmed = query.trim();
    if trimmed.is_empty()
      || query.len() > MAX_FIND_SYMBOL_QUERY_BYTES
      || has_control_or_bidi(query)
    {
      return Err(KvorError::EditConflict("query must be 1..=128 non-control non-bidi bytes".into()));
    }
    let clean_query = strip_control_and_bidi(query);
    let cap = max_results.clamp(1, MAX_FIND_SYMBOL_RESULTS);
    let ws = self.resolve_call_workspace(opts.workspace, &[])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let profile = self.inner.workspace_profile(&ws);
    let trust = self.inner.trust_policy();
    let protected = lk(&self.inner.protected_state_dirs).clone();

    let warm_in_ws: Vec<RouteKey> = {
      let m = lk(&self.inner.servers);
      m.iter()
        .filter(|((t, sr), e)| {
          !e.handle.is_closed()
            && t.supports_workspace_symbols()
            && profile.active_tools.get(t).is_some_and(|a| a.is_plan_active())
            && (e.workspace_root == ws || sr.starts_with(&ws))
            && trust.allows(*t, sr)
        })
        .map(|(k, _)| k.clone())
        .collect()
    };

    let markerless_tools = if profile.markerless_fallback {
      if let Some(ref cached) = profile.markerless_tools {
        Some(cached.clone())
      } else {
        let allowed = self.inner.allowed_roots();
        let detected = probe_workspace_languages(&allowed, &ws, &protected).1;
        self.inner.cache_markerless_tools(&ws, &profile, detected.clone());
        Some(detected)
      }
    } else {
      None
    };

    let mut routes: Vec<RouteKey> = Vec::new();
    let mut seen_tools: HashSet<ToolId> = HashSet::new();
    for rk in warm_in_ws {
      seen_tools.insert(rk.0);
      routes.push(rk);
    }

    let max_procs = self.max_lsp_procs().max(1);
    let cold_budget = max_procs.saturating_sub(routes.len());
    let mut skipped_tools = BTreeSet::new();
    let mut cold_candidates: Vec<ToolId> = Vec::new();
    for tool in ToolId::ALL {
      if !tool.supports_workspace_symbols() || seen_tools.contains(&tool) {
        continue;
      }
      if !profile.active_tools.get(&tool).is_some_and(|a| a.is_plan_active()) {
        continue;
      }
      if let Some(ref detected) = markerless_tools
        && !detected.is_empty()
        && !detected.contains(&tool)
      {
        continue;
      }
      if markerless_tools.as_ref().is_some_and(BTreeSet::is_empty) {
        continue;
      }
      if !trust.allows(tool, &ws) {
        record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped);
        skipped_tools.insert(tool);
        continue;
      }
      if cold_candidates.len() < cold_budget {
        cold_candidates.push(tool);
      }
    }
    if !cold_candidates.is_empty() {
      if self.inner.spawner.is_some() {
        for tool in cold_candidates {
          routes.push((tool, ws.clone()));
        }
      } else {
        for (tool, res) in resolve_tools_batch(&cold_candidates) {
          if res.is_some() {
            routes.push((tool, ws.clone()));
          }
        }
      }
    }

    let skipped_untrusted = skipped_bin_names(&skipped_tools);
    if routes.is_empty() {
      trace_route("-", "-", true);
      return Ok(FindSymbolReport {
        workspace: ws,
        query: clean_query,
        symbols: Vec::new(),
        total_symbols: 0,
        truncated: false,
        workspace_symbol_supported: false,
        skipped_untrusted,
        server_status: collect_server_status(statuses),
      });
    }

    let outcomes = self.run_across_routes(&ws, &routes, "", None, |tool, _, h| {
      let caps = h.ensure_initialized()?;
      wait.wait_for(tool, h);
      let raw = h.workspace_symbols(query)?;
      let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
      Ok((caps.position_encoding, raw, st))
    });

    let mut ok_count = 0usize;
    let mut supported = false;
    let mut first_err: Option<KvorError> = None;
    let mut raw_hits: Vec<(PositionEncoding, LspWorkspaceSymbol)> = Vec::new();
    for (tool, res) in outcomes {
      match res {
        Ok((enc, sym_opt, st)) => {
          ok_count += 1;
          record_server_status(&mut statuses, tool, st);
          if let Some(syms) = sym_opt {
            supported = true;
            for sym in syms {
              raw_hits.push((enc, sym));
            }
          }
        }
        Err(err) => {
          record_server_status(&mut statuses, tool, ServerState::Degraded);
          if first_err.is_none() {
            first_err = Some(err);
          }
        }
      }
    }
    if ok_count == 0 {
      return Err(first_err.unwrap_or(KvorError::Lsp(LspError::Protocol("workspace/symbol failed"))));
    }

    trace_route(if routes.len() > 1 { "multi" } else { routes[0].0.bin_name() }, "-", true);
    let q_lower = trimmed.to_ascii_lowercase();
    let mut uri_cache = HashMap::new();
    let mut overlay_cache: HashMap<String, Option<TextBuffer>> = HashMap::new();
    let mut seen: HashSet<(String, u32, u32, String, &'static str)> = HashSet::new();
    let mut ranked: Vec<(u8, FindSymbolItem)> = Vec::new();

    for (enc, sym) in raw_hits {
      let kind_str = symbol_kind_name(sym.kind);
      if let Some(kf) = kind_filter
        && kind_str != kf
      {
        continue;
      }
      let Some(vp) = self.resolve_uri_cached(&ws, &sym.uri, &mut uri_cache) else {
        continue;
      };
      let name = strip_control_and_bidi(&sym.name);
      if name.is_empty() {
        continue;
      }
      let container = sym.container.map(|c| strip_control_and_bidi(&c)).filter(|c| !c.is_empty());
      let pos = sym.range.start;
      let buf_opt = overlay_cache
        .entry(vp.file_uri().to_owned())
        .or_insert_with(|| lk(&self.inner.overlay).get_truth(vp.file_uri()));
      let (line, col) = buf_opt.as_ref().map_or(
        (pos.line.saturating_add(1), pos.character.saturating_add(1)),
        |b| {
          let (l, c, _) = b.lsp_to_human_line_col(pos, enc);
          (l, c)
        },
      );
      let file = strip_control_and_bidi(vp.rel_slash());
      if !seen.insert((file.clone(), line, col, name.clone(), kind_str)) {
        continue;
      }
      let name_lower = name.to_ascii_lowercase();
      let rank = if name == trimmed {
        0
      } else if name_lower.starts_with(&q_lower) {
        1
      } else if name_lower.contains(&q_lower) {
        2
      } else {
        3
      };
      ranked.push((rank, FindSymbolItem { name, kind: kind_str, file, line, col, container }));
    }

    ranked.sort_by(|(ra, a), (rb, b)| {
      ra.cmp(rb)
        .then_with(|| a.file.cmp(&b.file))
        .then_with(|| a.line.cmp(&b.line))
        .then_with(|| a.col.cmp(&b.col))
        .then_with(|| a.name.cmp(&b.name))
    });
    let total_symbols = ranked.len();
    let truncated = total_symbols > cap;
    let symbols: Vec<FindSymbolItem> = ranked.into_iter().take(cap).map(|(_, it)| it).collect();

    Ok(FindSymbolReport {
      workspace: ws,
      query: clean_query,
      symbols,
      total_symbols,
      truncated,
      workspace_symbol_supported: supported,
      skipped_untrusted,
      server_status: collect_server_status(statuses),
    })
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn inspect_symbol(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inc_refs: bool, max_refs: usize, cursor: Option<&str>) -> Result<InspectSymbolReport, KvorError> {
    self.inspect_symbol_with(file, line, symbol, occ, col_1b, inc_refs, max_refs, cursor, false, CallOptions::default())
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn inspect_symbol_with(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inc_refs: bool, max_refs: usize, cursor: Option<&str>, include_callers: bool, opts: CallOptions<'_>) -> Result<InspectSymbolReport, KvorError> {
    self.inspect_symbol_options(
      file,
      line,
      symbol,
      occ,
      col_1b,
      InspectSymbolOptions {
        include_references: inc_refs,
        max_references: max_refs,
        cursor,
        include_callers,
        ..InspectSymbolOptions::default()
      },
      opts,
    )
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
  pub fn inspect_symbol_options(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inspect_opts: InspectSymbolOptions<'_>, opts: CallOptions<'_>) -> Result<InspectSymbolReport, KvorError> {
    self.notify_activity();
    let off = match inspect_opts.cursor { None | Some("") => 0, Some(s) => s.parse::<usize>().map_err(|_| KvorError::EditConflict("invalid cursor".into()))? };
    let ws = self.resolve_call_workspace(opts.workspace, &[file])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let vp = self.res_file(&ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    let profile = self.inner.workspace_profile(&ws);
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes(&ws, vp.canonical(), spec.tools, &ext, &profile, &mut statuses)? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(InspectSymbolReport {
          workspace: ws, file: strip_control_and_bidi(vp.rel_slash()), matched_line: line.get(), hover: None, definitions: Vec::new(),
          prod_references: Vec::new(), test_references: Vec::new(), total_references: 0, next_cursor: None,
          callers: Vec::new(), callers_supported: false, callers_truncated: false,
          implementations: Vec::new(), implementations_supported: false,
          type_definitions: Vec::new(), type_definition_supported: false,
          callees: Vec::new(), callees_supported: false, callees_truncated: false,
          skipped_untrusted, inactive_stacks: Vec::new(), active_stacks: Vec::new(),
          server_status: collect_server_status(statuses),
        });
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        trace_route("-", spec.lang, true);
        return Ok(InspectSymbolReport {
          workspace: ws, file: strip_control_and_bidi(vp.rel_slash()), matched_line: line.get(), hover: None, definitions: Vec::new(),
          prod_references: Vec::new(), test_references: Vec::new(), total_references: 0, next_cursor: None,
          callers: Vec::new(), callers_supported: false, callers_truncated: false,
          implementations: Vec::new(), implementations_supported: false,
          type_definitions: Vec::new(), type_definition_supported: false,
          callees: Vec::new(), callees_supported: false, callees_truncated: false,
          skipped_untrusted: Vec::new(), inactive_stacks, active_stacks,
          server_status: collect_server_status(statuses),
        });
      }
    };
    let (ver, buf, updated) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, None, &ws)?;
    let _pin = OverlayPinGuard { sess: self, uris: vec![vp.file_uri().to_owned()] };

    let cands = reorder_routes(&routes, spec.semantic);
    let (mut last_err, mut empty_fb) = (None, None);
    for (idx, (tool, subroot)) in cands.iter().enumerate() {
      let single = [(*tool, subroot.clone())];
      let Ok(h) = self.inner.acquire_lsp(&ws, subroot, *tool, &ext, &single, updated.then_some(vp.file_uri())).map_err(|e| last_err = Some(e)) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      let Ok(caps) = sync_or_open(&h, vp.file_uri(), spec.lang, ver, buf.as_str(), updated).map_err(|e| last_err = Some(e.into())) else {
        record_server_status(&mut statuses, *tool, ServerState::Degraded);
        continue;
      };
      wait.wait_for(*tool, &h);
      let anc = match (SymbolAnchor { line, symbol, occurrence: occ, col_hint: col_1b.map(|c| c.saturating_sub(1)) }).resolve(&buf, caps.position_encoding) {
        Ok(a) => a,
        Err(e) => { trace_route(tool.bin_name(), spec.lang, true); return Err(KvorError::SymbolNotFound(e)); }
      };
      let (uri, pos, h_ref) = (vp.file_uri(), anc.lsp_pos, &*h);
      let (hv, df, rf, im, td, ch) = thread::scope(|s| {
        let df_j = s.spawn(move || h_ref.goto_definition(uri, pos));
        let rf_j = inspect_opts.include_references.then(|| s.spawn(move || h_ref.references(uri, pos)));
        let im_j = inspect_opts.include_implementations.then(|| s.spawn(move || h_ref.goto_implementation(uri, pos)));
        let td_j = inspect_opts.include_type_definition.then(|| s.spawn(move || h_ref.goto_type_definition(uri, pos)));
        let ch_j = (inspect_opts.include_callers || inspect_opts.include_callees).then(|| {
          s.spawn(move || -> Result<CallHierPair, LspError> {
            match (inspect_opts.include_callers, inspect_opts.include_callees) {
              (false, false) => Ok((None, None)),
              (true, false) => Ok((h_ref.incoming_calls(uri, pos)?, None)),
              (false, true) => Ok((None, h_ref.outgoing_calls(uri, pos)?)),
              (true, true) => {
                let Some(item_opt) = h_ref.prepare_call_hierarchy(uri, pos)? else {
                  return Ok((None, None));
                };
                let Some(item) = item_opt else {
                  return Ok((Some(Vec::new()), Some(Vec::new())));
                };
                let item_copy = item.clone();
                let ic_i = s.spawn(move || h_ref.incoming_calls_for_item(item_copy));
                let oc_r = h_ref.outgoing_calls_for_item(item);
                let ic_r = ic_i.join().unwrap_or(Err(LspError::Protocol("panic")));
                Ok((ic_r?, oc_r?))
              }
            }
          })
        });
        let hv_r = h_ref.hover(uri, pos);
        (
          hv_r,
          df_j.join().unwrap_or(Err(LspError::Protocol("panic"))),
          rf_j.map_or(Ok(Vec::new()), |j| j.join().unwrap_or(Err(LspError::Protocol("panic")))),
          im_j.map_or(Ok(None), |j| j.join().unwrap_or(Err(LspError::Protocol("panic")))),
          td_j.map_or(Ok(None), |j| j.join().unwrap_or(Err(LspError::Protocol("panic")))),
          ch_j.map_or(Ok((None, None)), |j| j.join().unwrap_or(Err(LspError::Protocol("panic")))),
        )
      });
      let (hover, def_locs, ref_locs, impl_locs, tdef_locs, (incoming_calls, outgoing_calls)) = match (hv, df, rf, im, td, ch) {
        (Ok(hv), Ok(dl), Ok(rl), Ok(im), Ok(td), Ok(ch)) => (hv, dl, rl, im, td, ch),
        (Err(e), _, _, _, _, _)
        | (_, Err(e), _, _, _, _)
        | (_, _, Err(e), _, _, _)
        | (_, _, _, Err(e), _, _)
        | (_, _, _, _, Err(e), _)
        | (_, _, _, _, _, Err(e)) => {
          record_server_status(&mut statuses, *tool, ServerState::Degraded);
          last_err = Some(e.into());
          continue;
        }
      };
      let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
      record_server_status(&mut statuses, *tool, st);
      if hover.is_none()
        && def_locs.is_empty()
        && ref_locs.is_empty()
        && impl_locs.as_ref().is_none_or(Vec::is_empty)
        && tdef_locs.as_ref().is_none_or(Vec::is_empty)
        && incoming_calls.as_ref().is_none_or(Vec::is_empty)
        && outgoing_calls.as_ref().is_none_or(Vec::is_empty)
        && idx + 1 < cands.len()
      {
        empty_fb = Some((
          *tool,
          caps.position_encoding,
          anc.matched_line.get(),
          impl_locs.is_some(),
          tdef_locs.is_some(),
          incoming_calls.is_some(),
          outgoing_calls.is_some(),
        ));
        continue;
      }
      trace_route(tool.bin_name(), spec.lang, true);
      let report = self.build_inspect_report(
        &ws,
        &vp,
        &buf,
        caps.position_encoding,
        anc.matched_line.get(),
        hover,
        &def_locs,
        &ref_locs,
        impl_locs.as_deref(),
        tdef_locs.as_deref(),
        incoming_calls.as_deref(),
        outgoing_calls.as_deref(),
        off,
        inspect_opts.max_references,
        inspect_opts.include_snippets,
      );
      return Ok(InspectSymbolReport {
        skipped_untrusted,
        server_status: collect_server_status(statuses),
        ..report
      });
    }
    if let Some((tool, enc, ml, impl_sup, tdef_sup, callers_sup, callees_sup)) = empty_fb {
      trace_route(tool.bin_name(), spec.lang, true);
      let empty_locs: &[LspLocation] = &[];
      let empty_in: &[LspIncomingCall] = &[];
      let empty_out: &[LspOutgoingCall] = &[];
      let report = self.build_inspect_report(
        &ws,
        &vp,
        &buf,
        enc,
        ml,
        None,
        &[],
        &[],
        impl_sup.then_some(empty_locs),
        tdef_sup.then_some(empty_locs),
        callers_sup.then_some(empty_in),
        callees_sup.then_some(empty_out),
        off,
        inspect_opts.max_references,
        inspect_opts.include_snippets,
      );
      return Ok(InspectSymbolReport {
        skipped_untrusted,
        server_status: collect_server_status(statuses),
        ..report
      });
    }
    Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.semantic[0].bin_name(), extension: ext }))
  }

  #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
  fn build_inspect_report(
    &self,
    ws: &Path,
    vp: &ValidatedWorkspacePath,
    buf: &TextBuffer,
    enc: PositionEncoding,
    matched_line: u32,
    hover: Option<String>,
    def_locs: &[LspLocation],
    ref_locs: &[LspLocation],
    impl_locs: Option<&[LspLocation]>,
    tdef_locs: Option<&[LspLocation]>,
    incoming_calls: Option<&[LspIncomingCall]>,
    outgoing_calls: Option<&[LspOutgoingCall]>,
    off: usize,
    max_refs: usize,
    include_snippets: bool,
  ) -> InspectSymbolReport {
    let (mut uri_cache, mut buf_cache) = (HashMap::new(), LineColBufCache::default());
    buf_cache.insert(vp.file_uri().to_owned(), Some(Arc::new(buf.clone())));

    let def_dedup = self.dedup_raw_locs(ws, def_locs, Some(16), &mut uri_cache);
    let dedup_refs = self.dedup_raw_locs(ws, ref_locs, None, &mut uri_cache);
    let total = dedup_refs.len();
    let end = off.saturating_add(max_refs.clamp(1, 50)).min(total);
    let ref_slice = if off < total { &dedup_refs[off..end] } else { &[] };
    let impl_dedup = impl_locs.map(|ls| self.dedup_raw_locs(ws, ls, Some(16), &mut uri_cache)).unwrap_or_default();
    let tdef_dedup = tdef_locs.map(|ls| self.dedup_raw_locs(ws, ls, Some(16), &mut uri_cache)).unwrap_or_default();

    // Resolve line/col before creating SnippetReader (so buf_cache borrow ends cleanly).
    let def_coords: Vec<(ValidatedWorkspacePath, u32, u32)> = def_dedup
      .iter()
      .map(|(v, p)| {
        let (l, c) = self.resolve_line_col_cached(v, *p, enc, &mut buf_cache);
        (v.clone(), l, c)
      })
      .collect();
    let ref_coords: Vec<(ValidatedWorkspacePath, u32, u32)> = ref_slice
      .iter()
      .map(|(v, p)| {
        let (l, c) = self.resolve_line_col_cached(v, *p, enc, &mut buf_cache);
        (v.clone(), l, c)
      })
      .collect();
    let impl_coords: Vec<(ValidatedWorkspacePath, u32, u32)> = impl_dedup
      .iter()
      .map(|(v, p)| {
        let (l, c) = self.resolve_line_col_cached(v, *p, enc, &mut buf_cache);
        (v.clone(), l, c)
      })
      .collect();
    let tdef_coords: Vec<(ValidatedWorkspacePath, u32, u32)> = tdef_dedup
      .iter()
      .map(|(v, p)| {
        let (l, c) = self.resolve_line_col_cached(v, *p, enc, &mut buf_cache);
        (v.clone(), l, c)
      })
      .collect();

    let callers_supported = incoming_calls.is_some();
    let mut caller_items: Vec<(ValidatedWorkspacePath, String, &'static str, u32, u32)> = Vec::new();
    let mut callers_truncated = false;
    if let Some(raw_calls) = incoming_calls {
      let mut seen_callers: HashSet<(String, u32, u32, String)> = HashSet::new();
      for call in raw_calls {
        let Some(caller_vp) = self.resolve_uri_cached(ws, &call.uri, &mut uri_cache) else { continue };
        let clean_name = strip_control_and_bidi(&call.name);
        if clean_name.is_empty() {
          continue;
        }
        let pos = call.call_site.unwrap_or(call.selection_range).start;
        let (l, c) = self.resolve_line_col_cached(&caller_vp, pos, enc, &mut buf_cache);
        let rel = caller_vp.rel_slash().to_owned();
        if seen_callers.insert((rel, l, c, clean_name.clone())) {
          if caller_items.len() >= MAX_CALLERS {
            callers_truncated = true;
            break;
          }
          caller_items.push((caller_vp, clean_name, symbol_kind_name(call.kind), l, c));
        }
      }
    }

    let out_supported = outgoing_calls.is_some();
    let mut out_items: Vec<(ValidatedWorkspacePath, String, &'static str, u32, u32)> = Vec::new();
    let mut out_truncated = false;
    if let Some(raw_calls) = outgoing_calls {
      let mut seen_out: HashSet<(String, u32, u32, String)> = HashSet::new();
      for call in raw_calls {
        let Some(callee_vp) = self.resolve_uri_cached(ws, &call.uri, &mut uri_cache) else { continue };
        let clean_name = strip_control_and_bidi(&call.name);
        if clean_name.is_empty() {
          continue;
        }
        let pos = call.call_site.unwrap_or(call.selection_range).start;
        let (l, c) = self.resolve_line_col_cached(&callee_vp, pos, enc, &mut buf_cache);
        let rel = callee_vp.rel_slash().to_owned();
        if seen_out.insert((rel, l, c, clean_name.clone())) {
          if out_items.len() >= MAX_CALLEES {
            out_truncated = true;
            break;
          }
          out_items.push((callee_vp, clean_name, symbol_kind_name(call.kind), l, c));
        }
      }
    }

    trace_base(buf_cache.iter_buffers().fold(0_u64, |a, b| a.saturating_add(estimate_tokens_bytes(b.as_str().as_bytes()))));

    let mut snippets = SnippetReader::new(self, &buf_cache);
    if include_snippets {
      let mut reqs: Vec<(&ValidatedWorkspacePath, u32)> = Vec::with_capacity(
        def_coords.len() + ref_coords.len() + impl_coords.len() + tdef_coords.len() + caller_items.len() + out_items.len(),
      );
      for (v, l, _) in def_coords.iter().chain(&ref_coords).chain(&impl_coords).chain(&tdef_coords) {
        reqs.push((v, *l));
      }
      for (v, _, _, l, _) in caller_items.iter().chain(&out_items) {
        reqs.push((v, *l));
      }
      snippets.prefetch(&reqs);
    }
    let materialize = |coords: Vec<(ValidatedWorkspacePath, u32, u32)>, sr: &mut SnippetReader<'_>| -> Vec<SymbolLocation> {
      let (mut seen, mut out) = (BTreeSet::new(), Vec::with_capacity(coords.len()));
      for (v, l, c) in coords {
        let rel = strip_control_and_bidi(v.rel_slash());
        if seen.insert((rel.clone(), l, c)) {
          let snippet = if include_snippets { sr.get(&v, l) } else { None };
          out.push(SymbolLocation { file: rel, line: l, column: c, snippet });
        }
      }
      out
    };
    let materialize_calls = |items: Vec<(ValidatedWorkspacePath, String, &'static str, u32, u32)>, sr: &mut SnippetReader<'_>| -> Vec<CallerLocation> {
      items
        .into_iter()
        .map(|(v, name, kind, line, col)| {
          let rel = strip_control_and_bidi(v.rel_slash());
          let snippet = if include_snippets { sr.get(&v, line) } else { None };
          CallerLocation { name, kind, file: rel.clone(), line, col, is_test: is_test_path(&rel), snippet }
        })
        .collect()
    };

    let definitions = materialize(def_coords, &mut snippets);
    let page = materialize(ref_coords, &mut snippets);
    let implementations = materialize(impl_coords, &mut snippets);
    let type_definitions = materialize(tdef_coords, &mut snippets);
    let in_calls = materialize_calls(caller_items, &mut snippets);
    let out_calls = materialize_calls(out_items, &mut snippets);

    let (mut prod, mut test) = (Vec::new(), Vec::new());
    for l in page { if is_test_path(&l.file) { test.push(l); } else { prod.push(l); } }
    InspectSymbolReport {
      workspace: ws.to_path_buf(), file: strip_control_and_bidi(vp.rel_slash()), matched_line, hover, definitions,
      prod_references: prod, test_references: test, total_references: total,
      next_cursor: (end < total).then(|| end.to_string()),
      callers: in_calls, callers_supported, callers_truncated,
      implementations, implementations_supported: impl_locs.is_some(),
      type_definitions, type_definition_supported: tdef_locs.is_some(),
      callees: out_calls, callees_supported: out_supported, callees_truncated: out_truncated,
      skipped_untrusted: Vec::new(), inactive_stacks: Vec::new(), active_stacks: Vec::new(),
      server_status: Vec::new(),
    }
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflict, read-only mode, or LSP failure.
  pub fn validate_edit(&self, file: &Path, edits: Option<&[HunkEdit]>, full_content: Option<&str>, write_if_clean: bool, cross_file: bool) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_with(file, edits, full_content, write_if_clean, cross_file, CallOptions::default())
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflict, read-only mode, or LSP failure.
  pub fn validate_edit_with(&self, file: &Path, edits: Option<&[HunkEdit]>, full_content: Option<&str>, write_if_clean: bool, cross_file: bool, opts: CallOptions<'_>) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_with_fixes(file, edits, full_content, write_if_clean, cross_file, false, opts)
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflict, read-only mode, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn validate_edit_with_fixes(&self, file: &Path, edits: Option<&[HunkEdit]>, full_content: Option<&str>, write_if_clean: bool, cross_file: bool, apply_safe_fixes: bool, opts: CallOptions<'_>) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_inner_with(file, edits, full_content, write_if_clean, cross_file, apply_safe_fixes, None, opts)
  }

  #[cfg(test)]
  pub(crate) fn validate_edit_inner(&self, file: &Path, edits: Option<&[HunkEdit]>, fc: Option<&str>, write_if_clean: bool, cross_file: bool, hook: Option<&dyn Fn() -> Result<(), KvorError>>) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_inner_with(file, edits, fc, write_if_clean, cross_file, false, hook, CallOptions::default())
  }

  #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
  pub(crate) fn validate_edit_inner_with(&self, file: &Path, edits: Option<&[HunkEdit]>, fc: Option<&str>, write_if_clean: bool, cross_file: bool, apply_safe_fixes: bool, hook: Option<&dyn Fn() -> Result<(), KvorError>>, opts: CallOptions<'_>) -> Result<ValidateEditReport, KvorError> {
    self.notify_activity();
    if apply_safe_fixes && !write_if_clean { return Err(KvorError::EditConflict("apply_safe_fixes requires write_if_clean: true".into())); }
    if write_if_clean && self.is_read_only() { return Err(KvorError::ReadOnly); }
    if edits.is_some_and(|e| !e.is_empty()) == fc.is_some() { return Err(KvorError::EditConflict("pass `edits` or `full_content`".into())); }
    let ws = self.resolve_call_workspace(opts.workspace, &[file])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let (vp, exists) = self.res_allow_missing(&ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    if let Some(s) = fc {
      if s.len() as u64 > MAX_FILE_BYTES { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
      if s.as_bytes().contains(&0) { return Err(KvorError::BinaryOrInvalidUtf8(vp.canonical().to_path_buf())); }
    } else if !exists {
      return Err(KvorError::EditConflict("new file; pass `full_content`".into()));
    }
    let profile = self.inner.workspace_profile(&ws);
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes(&ws, vp.canonical(), spec.tools, &ext, &profile, &mut statuses)? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(ValidateEditReport {
          workspace: ws, file: strip_control_and_bidi(vp.rel_slash()), clean: false, committed: false, degraded: false, introduced_error_count: 0,
          resolved_count: 0, pre_existing_count: 0, introduced_diagnostics: Vec::new(), validated_by: Vec::new(), skipped_untrusted,
          inactive_stacks: Vec::new(), active_stacks: Vec::new(),
          server_status: collect_server_status(statuses),
          safe_fixes_applied: false, safe_fix_edits_applied: 0,
        });
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        trace_route("-", spec.lang, true);
        return Ok(ValidateEditReport {
          workspace: ws, file: strip_control_and_bidi(vp.rel_slash()), clean: false, committed: false, degraded: false, introduced_error_count: 0,
          resolved_count: 0, pre_existing_count: 0, introduced_diagnostics: Vec::new(), validated_by: Vec::new(), skipped_untrusted: Vec::new(),
          inactive_stacks, active_stacks,
          server_status: collect_server_status(statuses),
          safe_fixes_applied: false, safe_fix_edits_applied: 0,
        });
      }
    };
    trace_route(match routes.as_slice() { [only] => only.0.bin_name(), _ => "multi" }, spec.lang, true);
    let ci = cfg!(windows) || self.inner.is_drvfs(&ws);
    let guard = self.inner.lock_uri(vp.file_uri(), ci)?;
    let mut lease = SpeculativeLease {
      sess: self, uri: vp.file_uri().to_owned(),
      handles: Vec::new(), lang: spec.lang, rb: RollbackMode::Unarmed, pinned: false, committed: false, _guard: guard,
    };
    let (patched, preloaded) = if exists {
      let stamp = stat_stamp(vp.canonical())?;
      let dt = if let Some(b) = lk(&self.inner.overlay).peek_fresh(vp.file_uri(), stamp) { trace_hit(true); b }
      else { let r = read_utf8(vp.canonical())?; trace_hit(false); TextBuffer::from_string(r) };
      let p = if let Some(s) = fc {
        if !dt.as_str().is_empty() && dt.as_str().lines().count() > MAX_FULL_CONTENT_LINES {
          return Err(KvorError::EditConflict(format!("file > {MAX_FULL_CONTENT_LINES} lines; pass `edits`")));
        }
        s.to_owned()
      } else {
        apply_hunk_edits(dt.as_str(), edits.unwrap_or(&[]))?
      };
      (p, Some((stamp, dt)))
    } else {
      (fc.unwrap_or("").to_owned(), None)
    };
    let base_tok = preloaded.as_ref().map_or(0, |(_, b)| estimate_tokens_bytes(b.as_str().as_bytes()));

    let (base_opt, bv, sv, armed_rb, updated) = if let Some(pre) = preloaded {
      let (ver, dt, upd) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, Some(pre), &ws)?;
      lease.pinned = true;
      let next_v = ver.next();
      (Some(dt.clone()), ver, next_v, RollbackMode::Restore { truth: dt, ver: next_v.next() }, upd)
    } else {
      (None, DocVersion::INITIAL, DocVersion::INITIAL, RollbackMode::CloseNew, false)
    };

    let (pbuf, extra_buffers) = (TextBuffer::from_string(patched), Mutex::new(HashMap::new()));
    let (skip_replay, can_parallel) = (updated.then_some(vp.file_uri()), self.max_lsp_procs() >= routes.len());
    let mut validated_tools: Vec<ToolId> = Vec::with_capacity(routes.len());

    let (base_diags, spec_diags, degraded) = if can_parallel {
      let (mut acquired, mut spawn_errs) = (Vec::with_capacity(routes.len()), Vec::new());
      for (t, sr) in &routes {
        match self.inner.acquire_lsp(&ws, sr, *t, &ext, &routes, skip_replay) {
          Ok(h) => { lease.handles.push(Arc::clone(&h)); acquired.push((*t, sr.clone(), h)); }
          Err(e) => {
            record_server_status(&mut statuses, *t, ServerState::Degraded);
            spawn_errs.push(e);
          }
        }
      }
      if acquired.is_empty() { return Err(spawn_errs.into_iter().next().unwrap_or(KvorError::Lsp(LspError::Protocol("spawn failed")))); }
      let (mut deg, mut surviving) = (!spawn_errs.is_empty(), Vec::with_capacity(acquired.len()));
      if base_opt.is_some() || cross_file {
        let b_res: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
          let hs: Vec<_> = acquired.iter().map(|(t, sr, h)| {
            let (ws_r, vp_r, bo_r, pb_r, ex_r, wait_ref, tc, src) = (&ws, &vp, &base_opt, &pbuf, &extra_buffers, &wait, *t, sr.as_path());
            s.spawn(move || self.harvest_baseline_for_server(ws_r, vp_r, spec.lang, bv, updated, bo_r.as_ref(), pb_r, tc, src, h, cross_file, ex_r, wait_ref))
          }).collect();
          hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
        });
        let mut first_err = None;
        for (item, r) in acquired.into_iter().zip(b_res) {
          match r {
            Ok(ds) => surviving.push((item, ds)),
            Err(e) => {
              record_server_status(&mut statuses, item.0, ServerState::Degraded);
              deg = true;
              if first_err.is_none() { first_err = Some(e); }
            }
          }
        }
        if surviving.is_empty() { return Err(first_err.unwrap_or(KvorError::Lsp(LspError::Protocol("baseline failed")))); }
      } else {
        surviving = acquired.into_iter().map(|item| (item, Vec::new())).collect();
      }

      lease.rb = armed_rb;
      let need_wait = base_opt.is_none() && !cross_file;
      let s_res: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
        let hs: Vec<_> = surviving.iter().map(|((t, sr, h), _)| {
          let (ws_r, vp_r, pb_r, ex_r, wait_ref, tc, src) = (&ws, &vp, &pbuf, &extra_buffers, &wait, *t, sr.as_path());
          s.spawn(move || {
            if need_wait {
              h.ensure_open(vp_r.file_uri(), spec.lang, sv, pb_r.as_str())?;
              wait_ref.wait_for(tc, h);
            }
            self.harvest_spec_for_server(ws_r, vp_r, spec.lang, sv, pb_r, tc, src, h, cross_file, ex_r)
          })
        }).collect();
        hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
      });
      if let Some(cb) = hook { cb()?; }
      let mut base_raw = Vec::new();
      let mut paired_spec = Vec::with_capacity(s_res.len());
      for (((tool, _, h), b_ds), sr) in surviving.into_iter().zip(s_res) {
        let mapped = match sr {
          Ok(ds) => {
            base_raw.extend(b_ds);
            validated_tools.push(tool);
            let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
            Ok((ds, st))
          }
          Err(e) => Err(e),
        };
        paired_spec.push((tool, mapped));
      }
      let (spec_m, spec_deg) = combine_fanout_outcomes_with_status(paired_spec, &mut statuses)?;
      (merge_and_dedup_diagnostics(base_raw), spec_m, deg || spec_deg)
    } else {
      let (mut base_raw, mut s_out, mut cur_base_ver, mut hook_ran) = (Vec::new(), Vec::with_capacity(routes.len()), bv, false);
      for (t, sr) in &routes {
        let single = [(*t, sr.clone())];
        let mut hook_err: Option<KvorError> = None;
        let step_res = (|| -> Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError> {
          let h = self.inner.acquire_lsp(&ws, sr, *t, &ext, &single, Some(vp.file_uri()))?;
          let mut step_guard = SeqServerRollback { handle: h, uri: &lease.uri, lang: spec.lang, rb: RollbackMode::Unarmed };
          let b_ds = self.harvest_baseline_for_server(&ws, &vp, spec.lang, cur_base_ver, false, base_opt.as_ref(), &pbuf, *t, sr, &step_guard.handle, cross_file, &extra_buffers, &wait)?;
          let step_spec = if base_opt.is_some() { cur_base_ver.next() } else { DocVersion::INITIAL };
          step_guard.rb = match &base_opt {
            Some(dt) => {
              let rv = step_spec.next();
              cur_base_ver = rv;
              if let Some(e) = lk(&self.inner.overlay).docs.get_mut(&lease.uri) { e.version = rv; }
              RollbackMode::Restore { truth: dt.clone(), ver: rv }
            }
            None => RollbackMode::CloseNew,
          };
          if base_opt.is_none() && !cross_file {
            step_guard.handle.ensure_open(&lease.uri, spec.lang, step_spec, pbuf.as_str())?;
            wait.wait_for(*t, &step_guard.handle);
          }
          let s_ds = self.harvest_spec_for_server(&ws, &vp, spec.lang, step_spec, &pbuf, *t, sr, &step_guard.handle, cross_file, &extra_buffers)?;
          if !hook_ran && let Some(cb) = hook {
            hook_ran = true;
            if let Err(he) = cb() { hook_err = Some(he); return Ok((Vec::new(), ServerState::Ready)); }
          }
          base_raw.extend(b_ds);
          let st = if step_guard.handle.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
          Ok((s_ds, st))
        })();
        if let Some(he) = hook_err { return Err(he); }
        if step_res.is_ok() { validated_tools.push(*t); }
        s_out.push((*t, step_res));
      }
      let (spec_m, spec_deg) = combine_fanout_outcomes_with_status(s_out, &mut statuses)?;
      (merge_and_dedup_diagnostics(base_raw), spec_m, spec_deg)
    };

    let extras = extra_buffers.into_inner().unwrap_or_else(PoisonError::into_inner);
    let (intro, resolved_count, pre_existing_count) = classify_diagnostic_delta(vp.rel_slash(), base_opt.as_ref(), &base_diags, &pbuf, &spec_diags, &extras);
    let introduced_error_count = intro.iter().filter(|d| d.severity == DiagSeverity::Error).count();
    validated_tools.sort_unstable();
    validated_tools.dedup();
    let validated_by: Vec<&'static str> = validated_tools.iter().map(|t| t.bin_name()).collect();
    // ADR 0003 §3.5: clean needs >= 1 validator and zero introduced errors. A degraded run (an allowed server
    // failed) is additionally never reported clean, so `committed` keeps requiring `!degraded` as well.
    let (clean, mut committed) = (!validated_by.is_empty() && !degraded && introduced_error_count == 0, false);
    let (mut safe_fixes_applied, mut safe_fix_edits_applied) = (false, 0usize);
    let mut final_buf = pbuf;
    if write_if_clean && clean {
      let mut commit_ver = if can_parallel { sv } else { lk(&self.inner.overlay).next_ver(&lease.uri) };
      if apply_safe_fixes {
        let (fx_buf, last_sent_ver, applied, fx_edits) = self.apply_safe_fixes_inside_single_lease(
          &ws, &vp, &spec, &ext, &routes, &mut lease, base_opt.as_ref(), &base_diags,
          &final_buf, commit_ver, cross_file, &extras,
        );
        final_buf = fx_buf;
        safe_fixes_applied = applied;
        safe_fix_edits_applied = fx_edits;
        if let Some(e) = lk(&self.inner.overlay).docs.get_mut(&lease.uri)
          && e.version.get() < last_sent_ver.get()
        {
          e.version = last_sent_ver;
        }
        commit_ver = if can_parallel {
          last_sent_ver
        } else {
          let next = lk(&self.inner.overlay).next_ver(&lease.uri);
          if next.get() <= last_sent_ver.get() { last_sent_ver.next() } else { next }
        };
        if let RollbackMode::Restore { ver, .. } = &mut lease.rb {
          *ver = commit_ver.next();
        }
      }
      atomic_write_file(vp.canonical(), final_buf.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      if can_parallel {
        for h in &lease.handles { let _ = h.did_save(&lease.uri); }
      } else {
        for (t, sr) in &routes {
          if let Some(w) = self.inner.peek_warm_server(*t, sr) { let _ = w.sync_document(&lease.uri, spec.lang, commit_ver, final_buf.as_str()); let _ = w.did_save(&lease.uri); }
        }
      }
      let was_pinned = lease.pinned;
      lease.pinned = false; lease.committed = true; committed = true;
      self.mut_ov(|ov| {
        ov.upsert(vp.file_uri().to_owned(), vp.canonical().to_path_buf(), ws.clone(), spec.lang, routes, final_buf, st, commit_ver, false);
        if was_pinned { ov.unpin(&lease.uri, None); }
      });
    }
    if fc.is_none() { trace_base(base_tok.saturating_mul(if committed { 2 } else { 1 })); }
    Ok(ValidateEditReport {
      workspace: ws, file: strip_control_and_bidi(vp.rel_slash()), clean, committed, degraded, introduced_error_count,
      resolved_count, pre_existing_count, introduced_diagnostics: intro, validated_by, skipped_untrusted,
      inactive_stacks: Vec::new(), active_stacks: Vec::new(),
      server_status: collect_server_status(statuses),
      safe_fixes_applied, safe_fix_edits_applied,
    })
  }

  #[allow(clippy::too_many_arguments)]
  fn apply_safe_fixes_inside_single_lease(
    &self,
    ws: &Path,
    vp: &ValidatedWorkspacePath,
    spec: &RouteSpec,
    ext: &str,
    routes: &[RouteKey],
    lease: &mut SpeculativeLease<'_>,
    base_opt: Option<&TextBuffer>,
    base_diags: &[NormalizedDiagnostic],
    spec_buf: &TextBuffer,
    spec_ver: DocVersion,
    cross_file: bool,
    extras: &HashMap<String, TextBuffer>,
  ) -> (TextBuffer, DocVersion, bool, usize) {
    let (cand_opt, max_sent_ver) = self.compute_safe_fix_candidate(
      ws, vp, spec, ext, routes, Some(&mut lease.handles), spec_buf, spec_ver,
    );
    let Some((cand_buf, n_ed)) = cand_opt else {
      return (spec_buf.clone(), max_sent_ver, false, 0);
    };
    let verify_ver = max_sent_ver.next();
    let rb_ver = verify_ver.next();
    let recheck_extra = Mutex::new(extras.clone());
    let mut recheck_raw = Vec::new();
    let mut recheck_ok = true;
    for (t, sr) in routes {
      let single = [(*t, sr.clone())];
      let h_res = if let Some(existing) = lease.handles.iter().find(|h| !h.is_closed() && self.inner.peek_warm_server(*t, sr).is_some_and(|w| Arc::ptr_eq(h, &w))) {
        Ok(Arc::clone(existing))
      } else {
        self.inner.acquire_lsp(ws, sr, *t, ext, &single, None).inspect(|h| {
          if !lease.handles.iter().any(|x| Arc::ptr_eq(x, h)) {
            lease.handles.push(Arc::clone(h));
          }
        })
      };
      let Ok(h) = h_res else { recheck_ok = false; break };
      if let Ok(ds) = self.harvest_spec_for_server(ws, vp, spec.lang, verify_ver, &cand_buf, *t, sr, &h, cross_file, &recheck_extra) {
        recheck_raw.extend(ds);
      } else {
        recheck_ok = false;
        break;
      }
    }
    if recheck_ok {
      let recheck_diags = merge_and_dedup_diagnostics(recheck_raw);
      let recheck_extras = recheck_extra.into_inner().unwrap_or_else(PoisonError::into_inner);
      let (re_intro, _, _) = classify_diagnostic_delta(vp.rel_slash(), base_opt, base_diags, &cand_buf, &recheck_diags, &recheck_extras);
      let intro_errs = re_intro.iter().filter(|d| d.severity == DiagSeverity::Error).count();
      if intro_errs == 0 {
        return (cand_buf, verify_ver, true, n_ed);
      }
    }
    for h in &lease.handles {
      let _ = h.sync_document(vp.file_uri(), spec.lang, rb_ver, spec_buf.as_str());
    }
    (spec_buf.clone(), rb_ver, false, 0)
  }

  #[allow(clippy::too_many_arguments)]
  fn compute_safe_fix_candidate(
    &self,
    ws: &Path,
    vp: &ValidatedWorkspacePath,
    spec: &RouteSpec,
    ext: &str,
    routes: &[RouteKey],
    mut lease_handles: Option<&mut Vec<Arc<LspServerHandle>>>,
    start_buf: &TextBuffer,
    start_ver: DocVersion,
  ) -> (Option<(TextBuffer, usize)>, DocVersion) {
    let fixer_cands = reorder_routes(routes, spec.fixer);
    let mut ver_cursor = start_ver;
    for fk in &fixer_cands {
      let single = [fk.clone()];
      let h = if let Some(w) = self.inner.peek_warm_server(fk.0, &fk.1) {
        w
      } else if let Ok(h) = self.inner.acquire_lsp(ws, &fk.1, fk.0, ext, &single, None) {
        h
      } else {
        continue;
      };
      if let Some(handles) = lease_handles.as_deref_mut()
        && !handles.iter().any(|x| Arc::ptr_eq(x, &h))
      {
        handles.push(Arc::clone(&h));
      }
      ver_cursor = ver_cursor.next();
      let Ok(caps) = h.sync_document(vp.file_uri(), spec.lang, ver_cursor, start_buf.as_str()) else {
        continue;
      };
      let enc = caps.position_encoding;
      let mut cur_buf = start_buf.clone();
      let mut n_ed = 0usize;
      let full_rng = LspRange {
        start: LspPosition { line: 0, character: 0 },
        end: cur_buf.byte_offset_to_lsp(cur_buf.as_str().len(), enc),
      };
      if let Ok(ca) = h.code_action_edits(vp.file_uri(), full_rng)
        && !ca.is_empty()
        && let Ok(next) = apply_lsp_text_edits(&cur_buf, enc, &ca)
        && next != cur_buf.as_str()
      {
        n_ed = n_ed.saturating_add(ca.len());
        cur_buf = TextBuffer::from_string(next);
        ver_cursor = ver_cursor.next();
        if h.sync_document(vp.file_uri(), spec.lang, ver_cursor, cur_buf.as_str()).is_err() {
          ver_cursor = ver_cursor.next();
          let _ = h.sync_document(vp.file_uri(), spec.lang, ver_cursor, start_buf.as_str());
          return (None, ver_cursor);
        }
      }
      if let Ok(fm) = h.formatting_edits(vp.file_uri())
        && !fm.is_empty()
        && let Ok(next) = apply_lsp_text_edits(&cur_buf, enc, &fm)
        && next != cur_buf.as_str()
      {
        n_ed = n_ed.saturating_add(fm.len());
        cur_buf = TextBuffer::from_string(next);
        ver_cursor = ver_cursor.next();
        if h.sync_document(vp.file_uri(), spec.lang, ver_cursor, cur_buf.as_str()).is_err() {
          ver_cursor = ver_cursor.next();
          let _ = h.sync_document(vp.file_uri(), spec.lang, ver_cursor, start_buf.as_str());
          return (None, ver_cursor);
        }
      }
      if cur_buf.as_str() != start_buf.as_str() {
        return (Some((cur_buf, n_ed)), ver_cursor);
      }
      return (None, ver_cursor);
    }
    (None, ver_cursor)
  }

  /// Validates `1..=8` files together under deterministic per-URI locks and optionally commits them atomically.
  ///
  /// # Errors
  /// Returns [`KvorError`] on confinement, duplicate paths, invalid bounds, read-only mode, lease contention,
  /// TOCTOU disk changes, [`KvorError::PartialCommit`], or total LSP failure.
  pub fn validate_edits_with(
    &self,
    changes: &[FileEditRequest],
    write_if_clean: bool,
    cross_file: bool,
    opts: CallOptions<'_>,
  ) -> Result<MultiValidateEditReport, KvorError> {
    self.validate_edits_with_fixes(changes, write_if_clean, cross_file, false, opts)
  }

  /// Validates `1..=8` files together under deterministic per-URI locks, optionally applying safe fixes and committing atomically.
  ///
  /// # Errors
  /// Returns [`KvorError`] on confinement, duplicate paths, invalid bounds, read-only mode, lease contention,
  /// TOCTOU disk changes, [`KvorError::PartialCommit`], or total LSP failure.
  pub fn validate_edits_with_fixes(
    &self,
    changes: &[FileEditRequest],
    write_if_clean: bool,
    cross_file: bool,
    apply_safe_fixes: bool,
    opts: CallOptions<'_>,
  ) -> Result<MultiValidateEditReport, KvorError> {
    #[cfg(test)]
    return self.validate_edits_inner_with(changes, write_if_clean, cross_file, apply_safe_fixes, None, None, opts);
    #[cfg(not(test))]
    return self.validate_edits_inner_with(changes, write_if_clean, cross_file, apply_safe_fixes, None, opts);
  }

  #[cfg(test)]
  #[allow(clippy::type_complexity, clippy::too_many_arguments)]
  pub(crate) fn validate_edits_inner_with(
    &self,
    changes: &[FileEditRequest],
    write_if_clean: bool,
    cross_file: bool,
    apply_safe_fixes: bool,
    hook: Option<&dyn Fn() -> Result<(), KvorError>>,
    rename_hook: Option<&dyn Fn(usize, &Path) -> io::Result<()>>,
    opts: CallOptions<'_>,
  ) -> Result<MultiValidateEditReport, KvorError> {
    self.validate_edits_core(changes, write_if_clean, cross_file, apply_safe_fixes, hook, rename_hook, opts)
  }

  #[cfg(not(test))]
  #[allow(clippy::type_complexity, clippy::too_many_arguments)]
  pub(crate) fn validate_edits_inner_with(
    &self,
    changes: &[FileEditRequest],
    write_if_clean: bool,
    cross_file: bool,
    apply_safe_fixes: bool,
    hook: Option<&dyn Fn() -> Result<(), KvorError>>,
    opts: CallOptions<'_>,
  ) -> Result<MultiValidateEditReport, KvorError> {
    self.validate_edits_core(changes, write_if_clean, cross_file, apply_safe_fixes, hook, None, opts)
  }

  #[allow(clippy::too_many_lines, clippy::too_many_arguments, clippy::type_complexity)]
  fn validate_edits_core(
    &self,
    changes: &[FileEditRequest],
    write_if_clean: bool,
    cross_file: bool,
    apply_safe_fixes: bool,
    hook: Option<&dyn Fn() -> Result<(), KvorError>>,
    rename_hook: Option<&dyn Fn(usize, &Path) -> io::Result<()>>,
    opts: CallOptions<'_>,
  ) -> Result<MultiValidateEditReport, KvorError> {
    self.notify_activity();
    if apply_safe_fixes && !write_if_clean {
      return Err(KvorError::EditConflict("apply_safe_fixes requires write_if_clean: true".into()));
    }
    if write_if_clean && self.is_read_only() {
      return Err(KvorError::ReadOnly);
    }
    let PreparedMultiBatch { ws, items: prepared, mut statuses, skipped_tools, inactive_stacks, active_stacks } = self.prepare_multi_edit_items(changes, opts)?;
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let skipped_untrusted = skipped_bin_names(&skipped_tools);

    let mut files: Vec<String> = prepared.iter().map(|it| strip_control_and_bidi(it.vp.rel_slash())).collect();
    files.sort();
    if !inactive_stacks.is_empty() {
      trace_route("-", "multi", true);
      return Ok(MultiValidateEditReport {
        workspace: ws,
        files,
        clean: false,
        committed: false,
        degraded: false,
        introduced_error_count: 0,
        resolved_count: 0,
        pre_existing_count: 0,
        introduced_diagnostics: Vec::new(),
        validated_by: Vec::new(),
        skipped_untrusted,
        inactive_stacks,
        active_stacks,
        server_status: collect_server_status(statuses),
        safe_fixes_applied: false,
        safe_fix_edits_applied: 0,
      });
    }

    let mut route_groups: BTreeMap<RouteKey, Vec<usize>> = BTreeMap::new();
    for (idx, item) in prepared.iter().enumerate() {
      for rk in &item.routes {
        route_groups.entry(rk.clone()).or_default().push(idx);
      }
    }
    let unique_routes: Vec<(RouteKey, Vec<usize>)> = route_groups.into_iter().collect();

    let route_label = match unique_routes.as_slice() {
      [] => "-",
      [(only, _)] => only.0.bin_name(),
      _ => "multi",
    };
    let mut langs = prepared.iter().map(|it| it.spec.lang);
    let first_lang = langs.next().unwrap_or("-");
    let lang_label = if langs.all(|l| l == first_lang) { first_lang } else { "multi" };
    trace_route(route_label, lang_label, true);

    if unique_routes.is_empty() {
      return Ok(MultiValidateEditReport {
        workspace: ws,
        files,
        clean: false,
        committed: false,
        degraded: false,
        introduced_error_count: 0,
        resolved_count: 0,
        pre_existing_count: 0,
        introduced_diagnostics: Vec::new(),
        validated_by: Vec::new(),
        skipped_untrusted,
        inactive_stacks: Vec::new(),
        active_stacks: Vec::new(),
        server_status: collect_server_status(statuses),
        safe_fixes_applied: false,
        safe_fix_edits_applied: 0,
      });
    }

    let ci = cfg!(windows) || self.inner.is_drvfs(&ws);
    let mut guards = Vec::with_capacity(prepared.len());
    for it in &prepared {
      guards.push(self.inner.lock_uri(&it.lock_key, ci)?);
    }
    let mut lease = MultiSpeculativeLease {
      sess: self,
      entries: prepared
        .iter()
        .map(|it| MultiLeaseEntry {
          uri: it.vp.file_uri().to_owned(),
          lang: it.spec.lang,
          handles: Vec::new(),
          rb: RollbackMode::Unarmed,
          pinned: false,
        })
        .collect(),
      committed: false,
      _guards: guards,
    };

    let mut items = self.materialize_multi_items(&ws, &prepared, &mut lease)?;
    let extra_buffers = Mutex::new(HashMap::new());
    let can_parallel = unique_routes.len() <= self.max_lsp_procs();
    let mut validated_tools: Vec<ToolId> = Vec::with_capacity(unique_routes.len());

    let (base_diags, spec_diags, degraded) = if can_parallel {
      self.run_multi_lsp_parallel(
        &ws, &items, &unique_routes, &mut lease, &mut statuses, &mut validated_tools,
        &extra_buffers, &wait, cross_file, hook,
      )?
    } else {
      self.run_multi_lsp_sequential(
        &ws, &items, &unique_routes, &mut statuses, &mut validated_tools,
        &extra_buffers, &wait, cross_file, hook,
      )?
    };

    let extras = extra_buffers.into_inner().unwrap_or_else(PoisonError::into_inner);
    let mut base_targets: HashMap<&str, &TextBuffer> = HashMap::with_capacity(items.len());
    let mut spec_targets: HashMap<&str, &TextBuffer> = HashMap::with_capacity(items.len());
    for it in &items {
      if let Some(ref b) = it.base_buf {
        base_targets.insert(it.vp.rel_slash(), b);
      }
      spec_targets.insert(it.vp.rel_slash(), &it.spec_buf);
    }
    let (intro, resolved_count, pre_existing_count) =
      classify_diagnostic_delta_multi(&base_targets, &spec_targets, &base_diags, &spec_diags, &extras);
    let introduced_error_count = intro.iter().filter(|d| d.severity == DiagSeverity::Error).count();
    validated_tools.sort_unstable();
    validated_tools.dedup();
    let validated_by: Vec<&'static str> = validated_tools.iter().map(|t| t.bin_name()).collect();
    let server_status = collect_server_status(statuses);

    let all_files_validated = items.iter().all(|it| !it.routes.is_empty());
    let clean = all_files_validated && !validated_by.is_empty() && !degraded && introduced_error_count == 0;
    let can_commit = write_if_clean
      && clean
      && !self.is_read_only()
      && server_status.iter().all(|s| matches!(s.state, ServerState::Ready | ServerState::UntrustedSkipped));

    let mut committed = false;
    let (mut safe_fixes_applied, mut safe_fix_edits_applied) = (false, 0usize);
    if can_commit {
      if apply_safe_fixes {
        let (applied, edits_n) = self.apply_safe_fixes_inside_multi_lease(
          &ws, &mut items, &unique_routes, &mut lease, &base_diags, &extras, cross_file, can_parallel, &wait,
        );
        safe_fixes_applied = applied;
        safe_fix_edits_applied = edits_n;
      }
      self.commit_staged_multi_files(&ws, &items, &mut lease, can_parallel, rename_hook)?;
      committed = true;
    }

    let base_tok: u64 = items
      .iter()
      .filter(|it| !it.has_full_content)
      .filter_map(|it| it.base_buf.as_ref())
      .map(|b| estimate_tokens_bytes(b.as_str().as_bytes()))
      .fold(0_u64, u64::saturating_add);
    trace_base(base_tok.saturating_mul(if committed { 2 } else { 1 }));

    Ok(MultiValidateEditReport {
      workspace: ws,
      files,
      clean,
      committed,
      degraded,
      introduced_error_count,
      resolved_count,
      pre_existing_count,
      introduced_diagnostics: intro,
      validated_by,
      skipped_untrusted,
      inactive_stacks: Vec::new(),
      active_stacks: Vec::new(),
      server_status,
      safe_fixes_applied,
      safe_fix_edits_applied,
    })
  }

  #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
  fn apply_safe_fixes_inside_multi_lease(
    &self,
    ws: &Path,
    items: &mut [MultiMaterializedItem],
    unique_routes: &[(RouteKey, Vec<usize>)],
    lease: &mut MultiSpeculativeLease<'_>,
    base_diags: &[NormalizedDiagnostic],
    extras: &HashMap<String, TextBuffer>,
    cross_file: bool,
    can_parallel: bool,
    wait: &SharedWaitDeadline,
  ) -> (bool, usize) {
    let mut cand_bufs: Vec<(Option<TextBuffer>, DocVersion)> = Vec::with_capacity(items.len());
    let mut total_edits = 0usize;
    let mut any_changed = false;
    for (idx, it) in items.iter().enumerate() {
      let ov_ver = lk(&self.inner.overlay).docs.get(it.vp.file_uri()).map(|e| e.version);
      let start_ver = match ov_ver {
        Some(v) if v.get() > it.spec_ver.get() => v,
        _ => it.spec_ver,
      };
      let (cand_opt, max_sent_ver) = self.compute_safe_fix_candidate(
        ws, &it.vp, &it.spec, &it.ext, &it.routes, Some(&mut lease.entries[idx].handles), &it.spec_buf, start_ver,
      );
      if let Some((cbuf, ned)) = cand_opt {
        total_edits = total_edits.saturating_add(ned);
        any_changed = true;
        cand_bufs.push((Some(cbuf), max_sent_ver));
      } else {
        cand_bufs.push((None, max_sent_ver));
      }
    }
    if !any_changed {
      for (idx, it) in items.iter_mut().enumerate() {
        let max_sent = cand_bufs[idx].1;
        if it.spec_ver.get() < max_sent.get() {
          it.spec_ver = max_sent;
          it.rb_ver = max_sent.next();
          if let RollbackMode::Restore { ver, .. } = &mut lease.entries[idx].rb
            && ver.get() <= max_sent.get()
          {
            *ver = max_sent.next();
          }
          if let Some(e) = lk(&self.inner.overlay).docs.get_mut(it.vp.file_uri())
            && e.version.get() < max_sent.get()
          {
            e.version = max_sent;
          }
        }
      }
      return (false, 0);
    }

    let mut verify_items: Vec<MultiMaterializedItem> = items
      .iter()
      .enumerate()
      .map(|(idx, it)| {
        let (cand_opt, max_sent) = &cand_bufs[idx];
        let spec_buf = cand_opt.as_ref().unwrap_or(&it.spec_buf).clone();
        let spec_ver = max_sent.next();
        if let RollbackMode::Restore { ver, .. } = &mut lease.entries[idx].rb {
          *ver = spec_ver.next();
        }
        MultiMaterializedItem {
          vp: it.vp.clone(),
          exists: it.exists,
          spec: it.spec,
          ext: it.ext.clone(),
          routes: it.routes.clone(),
          orig_stamp: it.orig_stamp,
          base_buf: it.base_buf.clone(),
          base_ver: it.base_ver,
          spec_ver,
          rb_ver: spec_ver.next(),
          spec_buf,
          updated: it.updated,
          has_full_content: it.has_full_content,
        }
      })
      .collect();

    let recheck_extra = Mutex::new(extras.clone());
    let mut recheck_raw = Vec::new();
    let mut recheck_ok = true;
    let active_keys: Vec<RouteKey> = unique_routes.iter().map(|(rk, _)| rk.clone()).collect();
    let mut acquired = Vec::with_capacity(unique_routes.len());
    for (rk, grp) in unique_routes {
      let ext = grp.first().map_or("", |&i| verify_items[i].ext.as_str());
      let Ok(h) = self.inner.acquire_lsp(ws, &rk.1, rk.0, ext, &active_keys, None) else {
        recheck_ok = false;
        break;
      };
      for &idx in grp {
        if !lease.entries[idx].handles.iter().any(|x| Arc::ptr_eq(x, &h)) {
          lease.entries[idx].handles.push(Arc::clone(&h));
        }
      }
      acquired.push((rk, grp.as_slice(), h));
    }
    if recheck_ok {
      if can_parallel && acquired.len() > 1 {
        let res_list: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
          let hs: Vec<_> = acquired
            .iter()
            .map(|(rk, grp, h)| {
              let (tool, subroot) = (rk.0, rk.1.as_path());
              let svers: Vec<(usize, DocVersion)> = grp.iter().map(|&i| (i, verify_items[i].spec_ver)).collect();
              let items_ref = &verify_items;
              let ex_ref = &recheck_extra;
              s.spawn(move || {
                self.harvest_multi_spec_for_server(ws, items_ref, &svers, tool, subroot, h, cross_file, false, ex_ref, wait)
              })
            })
            .collect();
          hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
        });
        for r in res_list {
          if let Ok(ds) = r {
            recheck_raw.extend(ds);
          } else {
            recheck_ok = false;
            break;
          }
        }
      } else {
        for (rk, grp, h) in &acquired {
          let svers: Vec<(usize, DocVersion)> = grp.iter().map(|&i| (i, verify_items[i].spec_ver)).collect();
          if let Ok(ds) = self.harvest_multi_spec_for_server(
            ws, &verify_items, &svers, rk.0, &rk.1, h, cross_file, false, &recheck_extra, wait,
          ) {
            recheck_raw.extend(ds);
          } else {
            recheck_ok = false;
            break;
          }
        }
      }
    }

    if recheck_ok {
      let recheck_diags = merge_and_dedup_diagnostics(recheck_raw);
      let recheck_extras = recheck_extra.into_inner().unwrap_or_else(PoisonError::into_inner);
      let mut base_targets = HashMap::with_capacity(verify_items.len());
      let mut spec_targets = HashMap::with_capacity(verify_items.len());
      for it in &verify_items {
        if let Some(ref b) = it.base_buf {
          base_targets.insert(it.vp.rel_slash(), b);
        }
        spec_targets.insert(it.vp.rel_slash(), &it.spec_buf);
      }
      let (re_intro, _, _) = classify_diagnostic_delta_multi(&base_targets, &spec_targets, base_diags, &recheck_diags, &recheck_extras);
      if re_intro.iter().filter(|d| d.severity == DiagSeverity::Error).count() == 0 {
        for (dst, src) in items.iter_mut().zip(verify_items.drain(..)) {
          dst.spec_buf = src.spec_buf;
          dst.spec_ver = src.spec_ver;
          dst.rb_ver = src.rb_ver;
          if let Some(e) = lk(&self.inner.overlay).docs.get_mut(dst.vp.file_uri())
            && e.version.get() < dst.spec_ver.get()
          {
            e.version = dst.spec_ver;
          }
        }
        return (true, total_edits);
      }
    }

    for (idx, it) in items.iter_mut().enumerate() {
      let rb = verify_items[idx].spec_ver.next();
      it.spec_ver = rb;
      it.rb_ver = rb.next();
      if let Some(e) = lk(&self.inner.overlay).docs.get_mut(it.vp.file_uri())
        && e.version.get() < rb.get()
      {
        e.version = rb;
      }
      if let RollbackMode::Restore { ver, .. } = &mut lease.entries[idx].rb {
        *ver = rb.next();
      }
      for h in &lease.entries[idx].handles {
        let _ = h.sync_document(it.vp.file_uri(), it.spec.lang, rb, it.spec_buf.as_str());
      }
    }
    (false, 0)
  }

  fn prepare_multi_edit_items<'a>(
    &self,
    changes: &'a [FileEditRequest],
    opts: CallOptions<'_>,
  ) -> Result<PreparedMultiBatch<'a>, KvorError> {
    if changes.is_empty() || changes.len() > MAX_MULTI_EDIT_FILES {
      return Err(KvorError::EditConflict(format!("`changes` must have 1..={MAX_MULTI_EDIT_FILES} items")));
    }
    let mut total_hunks = 0usize;
    for req in changes {
      let has_edits = req.edits.as_ref().is_some_and(|e| !e.is_empty());
      if (req.edits.is_some() && req.full_content.is_some()) || (!has_edits && req.full_content.is_none()) {
        return Err(KvorError::EditConflict("each change must pass `edits` or `full_content`".into()));
      }
      if let Some(ref ed) = req.edits {
        total_hunks = total_hunks.checked_add(ed.len()).ok_or_else(|| KvorError::EditConflict("edit count overflow".into()))?;
        if total_hunks > MAX_HUNK_EDITS {
          return Err(KvorError::EditConflict(format!("total edits ({total_hunks}) exceeds {MAX_HUNK_EDITS}")));
        }
      }
    }
    let raw_paths: Vec<&Path> = changes.iter().map(|c| c.file.as_path()).collect();
    let ws = self.resolve_call_workspace(opts.workspace, &raw_paths)?;
    trace_ws(&ws);

    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let (mut tool_cache, mut subroot_cache, trust) = (HashMap::new(), HashMap::new(), self.inner.trust_policy());
    let profile = self.inner.workspace_profile(&ws);
    let mut skipped_tools = BTreeSet::new();
    let mut inactive_stack_set = BTreeSet::new();
    let mut seen_uris: HashSet<String> = HashSet::with_capacity(changes.len());
    let mut out = Vec::with_capacity(changes.len());

    let ci = cfg!(windows) || self.inner.is_drvfs(&ws);
    for req in changes {
      let (vp, exists) = self.res_allow_missing(&ws, &req.file)?;
      let lock_key = lease_key_ci(vp.file_uri(), ci);
      if !seen_uris.insert(lock_key.clone()) {
        return Err(KvorError::EditConflict(format!("duplicate path in `changes`: `{}`", vp.rel_slash())));
      }
      let Some((spec, ext)) = route_path(vp.canonical()) else {
        return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf()));
      };
      if let Some(ref s) = req.full_content {
        if s.len() as u64 > MAX_FILE_BYTES {
          return Err(KvorError::EditConflict("exceeds 10 MiB".into()));
        }
        if s.as_bytes().contains(&0) {
          return Err(KvorError::BinaryOrInvalidUtf8(vp.canonical().to_path_buf()));
        }
        if s.lines().count() > MAX_FULL_CONTENT_LINES {
          return Err(KvorError::EditConflict(format!("full_content > {MAX_FULL_CONTENT_LINES} lines; pass `edits`")));
        }
      } else if !exists {
        return Err(KvorError::EditConflict("new file; pass `full_content`".into()));
      }
      let selection = self.active_routes_for_tools_cached(
        &ws,
        vp.canonical(),
        spec.tools,
        &profile,
        &trust,
        &mut tool_cache,
        &mut subroot_cache,
      );
      for &tool in &selection.skipped {
        record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped);
      }
      skipped_tools.extend(selection.skipped.iter().copied());
      if selection.routes.is_empty() && selection.skipped.is_empty() {
        if let Some(&tool) = selection.missing_required.first() {
          return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext });
        }
        if let Some(&tool) = selection.missing_optional.first() {
          return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext });
        }
        for &it in &selection.inactive_tools {
          record_server_status(&mut statuses, it, ServerState::StackInactive);
          inactive_stack_set.insert(it.role().label());
        }
      }
      out.push(MultiPreparedItem {
        vp,
        lock_key,
        exists,
        spec,
        ext,
        routes: selection.routes,
        req,
      });
    }
    out.sort_by(|a, b| a.lock_key.cmp(&b.lock_key));
    Ok(PreparedMultiBatch {
      ws,
      items: out,
      statuses,
      skipped_tools,
      inactive_stacks: inactive_stack_set.into_iter().collect(),
      active_stacks: profile.active_stack_labels(),
    })
  }

  fn materialize_multi_items(
    &self,
    ws: &Path,
    prepared: &[MultiPreparedItem<'_>],
    lease: &mut MultiSpeculativeLease<'_>,
  ) -> Result<Vec<MultiMaterializedItem>, KvorError> {
    let mut out = Vec::with_capacity(prepared.len());
    for (idx, item) in prepared.iter().enumerate() {
      let (patched, preloaded) = if item.exists {
        let stamp = stat_stamp(item.vp.canonical())?;
        let dt = if let Some(b) = lk(&self.inner.overlay).peek_fresh(item.vp.file_uri(), stamp) {
          trace_hit(true);
          b
        } else {
          let r = read_utf8(item.vp.canonical())?;
          trace_hit(false);
          TextBuffer::from_string(r)
        };
        let p = if let Some(ref s) = item.req.full_content {
          if !dt.as_str().is_empty() && dt.as_str().lines().count() > MAX_FULL_CONTENT_LINES {
            return Err(KvorError::EditConflict(format!("file > {MAX_FULL_CONTENT_LINES} lines; pass `edits`")));
          }
          s.clone()
        } else {
          apply_hunk_edits(dt.as_str(), item.req.edits.as_deref().unwrap_or(&[]))?
        };
        (p, Some((stamp, dt)))
      } else {
        (item.req.full_content.clone().unwrap_or_default(), None)
      };

      let (orig_stamp, base_buf, base_ver, spec_ver, rb_ver, updated) = if let Some((st, dt)) = preloaded {
        let (ver, pinned_dt, upd) = if item.routes.is_empty() {
          (DocVersion::INITIAL, dt, false)
        } else {
          let (v, pd, u) = self.ensure_overlay_pinned(&item.vp, item.spec.lang, &item.routes, Some((st, dt)), ws)?;
          lease.entries[idx].pinned = true;
          (v, pd, u)
        };
        let sv = ver.next();
        (Some(st), Some(pinned_dt), ver, sv, sv.next(), upd)
      } else {
        (None, None, DocVersion::INITIAL, DocVersion::INITIAL, DocVersion::INITIAL, false)
      };

      out.push(MultiMaterializedItem {
        vp: item.vp.clone(),
        exists: item.exists,
        spec: item.spec,
        ext: item.ext.clone(),
        routes: item.routes.clone(),
        orig_stamp,
        base_buf,
        base_ver,
        spec_ver,
        rb_ver,
        spec_buf: TextBuffer::from_string(patched),
        updated,
        has_full_content: item.req.full_content.is_some(),
      });
    }
    Ok(out)
  }

  #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
  fn run_multi_lsp_parallel(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    unique_routes: &[(RouteKey, Vec<usize>)],
    lease: &mut MultiSpeculativeLease<'_>,
    statuses: &mut BTreeMap<ToolId, ServerState>,
    validated_tools: &mut Vec<ToolId>,
    extra_buffers: &Mutex<HashMap<String, TextBuffer>>,
    wait: &SharedWaitDeadline,
    cross_file: bool,
    hook: Option<&dyn Fn() -> Result<(), KvorError>>,
  ) -> Result<(Vec<NormalizedDiagnostic>, Vec<NormalizedDiagnostic>, bool), KvorError> {
    let active_keys: Vec<RouteKey> = unique_routes.iter().map(|(rk, _)| rk.clone()).collect();
    let mut acquired = Vec::with_capacity(unique_routes.len());
    let mut failed_groups: Vec<(&[usize], ToolId, KvorError)> = Vec::new();

    for (rk, grp_indices) in unique_routes {
      let ext = grp_indices.first().map_or("", |&i| items[i].ext.as_str());
      match self.inner.acquire_lsp(ws, &rk.1, rk.0, ext, &active_keys, None) {
        Ok(h) => {
          for &idx in grp_indices {
            lease.entries[idx].handles.push(Arc::clone(&h));
          }
          acquired.push((rk, grp_indices.as_slice(), h));
        }
        Err(e) => {
          record_server_status(statuses, rk.0, ServerState::Degraded);
          failed_groups.push((grp_indices.as_slice(), rk.0, e));
        }
      }
    }
    if acquired.is_empty() {
      return Err(failed_groups.into_iter().next().map_or_else(
        || KvorError::Lsp(LspError::Protocol("spawn failed")),
        |(_, _, e)| e,
      ));
    }

    let base_res: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
      let hs: Vec<_> = acquired
        .iter()
        .map(|(rk, grp, h)| {
          let (tool, subroot) = (rk.0, rk.1.as_path());
          let bvers: Vec<DocVersion> = grp.iter().map(|&i| items[i].base_ver).collect();
          s.spawn(move || {
            self.harvest_multi_baseline_for_server(ws, items, grp, &bvers, tool, subroot, h, cross_file, extra_buffers, wait)
          })
        })
        .collect();
      hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
    });

    let mut surviving = Vec::with_capacity(acquired.len());
    for ((rk, grp, h), r) in acquired.into_iter().zip(base_res) {
      match r {
        Ok(ds) => surviving.push((rk, grp, h, ds)),
        Err(e) => {
          record_server_status(statuses, rk.0, ServerState::Degraded);
          failed_groups.push((grp, rk.0, e));
        }
      }
    }
    if surviving.is_empty() {
      return Err(failed_groups.into_iter().next().map_or_else(
        || KvorError::Lsp(LspError::Protocol("baseline failed")),
        |(_, _, e)| e,
      ));
    }

    for (idx, it) in items.iter().enumerate() {
      lease.entries[idx].rb = match &it.base_buf {
        Some(dt) => RollbackMode::Restore { truth: dt.clone(), ver: it.rb_ver },
        None => RollbackMode::CloseNew,
      };
    }

    let spec_res: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
      let hs: Vec<_> = surviving
        .iter()
        .map(|(rk, grp, h, _)| {
          let (tool, subroot) = (rk.0, rk.1.as_path());
          let need_wait = !cross_file && grp.iter().all(|&i| !items[i].exists);
          let svers: Vec<(usize, DocVersion)> = grp.iter().map(|&i| (i, items[i].spec_ver)).collect();
          s.spawn(move || {
            self.harvest_multi_spec_for_server(ws, items, &svers, tool, subroot, h, cross_file, need_wait, extra_buffers, wait)
          })
        })
        .collect();
      hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
    });

    if let Some(cb) = hook {
      cb()?;
    }

    let (mut base_raw, mut spec_raw, mut covered) = (Vec::new(), Vec::new(), vec![false; items.len()]);
    for ((rk, grp, h, b_ds), sr) in surviving.into_iter().zip(spec_res) {
      match sr {
        Ok(s_ds) => {
          base_raw.extend(b_ds);
          spec_raw.extend(s_ds);
          for &idx in grp {
            covered[idx] = true;
          }
          validated_tools.push(rk.0);
          let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
          record_server_status(statuses, rk.0, st);
        }
        Err(e) => {
          record_server_status(statuses, rk.0, ServerState::Degraded);
          failed_groups.push((grp, rk.0, e));
        }
      }
    }

    let mut degraded = false;
    for (grp, _, err) in failed_groups {
      if grp.iter().all(|&idx| covered[idx]) {
        degraded = true;
      } else {
        return Err(err);
      }
    }
    Ok((merge_and_dedup_diagnostics(base_raw), merge_and_dedup_diagnostics(spec_raw), degraded))
  }

  #[allow(clippy::too_many_arguments)]
  fn run_multi_lsp_sequential(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    unique_routes: &[(RouteKey, Vec<usize>)],
    statuses: &mut BTreeMap<ToolId, ServerState>,
    validated_tools: &mut Vec<ToolId>,
    extra_buffers: &Mutex<HashMap<String, TextBuffer>>,
    wait: &SharedWaitDeadline,
    cross_file: bool,
    hook: Option<&dyn Fn() -> Result<(), KvorError>>,
  ) -> Result<(Vec<NormalizedDiagnostic>, Vec<NormalizedDiagnostic>, bool), KvorError> {
    let mut cur_base_ver: Vec<DocVersion> = items.iter().map(|it| it.base_ver).collect();
    let mut base_raw = Vec::new();
    let mut spec_raw = Vec::new();
    let mut covered = vec![false; items.len()];
    let mut failed_groups: Vec<(&[usize], KvorError)> = Vec::new();
    let mut hook_ran = false;

    for (rk, grp) in unique_routes {
      let ext = grp.first().map_or("", |&i| items[i].ext.as_str());
      let single = [rk.clone()];
      let mut hook_err: Option<KvorError> = None;
      let step = (|| -> Result<(Vec<NormalizedDiagnostic>, Vec<NormalizedDiagnostic>, ServerState), KvorError> {
        let h = self.inner.acquire_lsp(ws, &rk.1, rk.0, ext, &single, None)?;
        let mut step_guard = SeqMultiServerRollback { handle: Arc::clone(&h), items: Vec::with_capacity(grp.len()) };
        let grp_bvers: Vec<DocVersion> = grp.iter().map(|&i| cur_base_ver[i]).collect();
        let b_ds = self.harvest_multi_baseline_for_server(
          ws, items, grp, &grp_bvers, rk.0, &rk.1, &step_guard.handle, cross_file, extra_buffers, wait,
        )?;

        let mut svers = Vec::with_capacity(grp.len());
        for &idx in grp {
          let it = &items[idx];
          let step_spec = if let Some(dt) = &it.base_buf {
            let sv = cur_base_ver[idx].next();
            let rv = sv.next();
            cur_base_ver[idx] = rv;
            if let Some(e) = lk(&self.inner.overlay).docs.get_mut(it.vp.file_uri()) {
              e.version = rv;
            }
            step_guard.items.push((it.vp.file_uri(), it.spec.lang, RollbackMode::Restore { truth: dt.clone(), ver: rv }));
            sv
          } else {
            step_guard.items.push((it.vp.file_uri(), it.spec.lang, RollbackMode::CloseNew));
            DocVersion::INITIAL
          };
          svers.push((idx, step_spec));
        }

        let need_wait = !cross_file && grp.iter().all(|&i| !items[i].exists);
        let s_ds = self.harvest_multi_spec_for_server(
          ws, items, &svers, rk.0, &rk.1, &step_guard.handle, cross_file, need_wait, extra_buffers, wait,
        )?;
        if !hook_ran && let Some(cb) = hook {
          hook_ran = true;
          if let Err(he) = cb() {
            hook_err = Some(he);
            return Ok((Vec::new(), Vec::new(), ServerState::Ready));
          }
        }
        let st = if step_guard.handle.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
        Ok((b_ds, s_ds, st))
      })();
      if let Some(he) = hook_err {
        return Err(he);
      }
      match step {
        Ok((b_ds, s_ds, st)) => {
          base_raw.extend(b_ds);
          spec_raw.extend(s_ds);
          for &idx in grp {
            covered[idx] = true;
          }
          validated_tools.push(rk.0);
          record_server_status(statuses, rk.0, st);
        }
        Err(e) => {
          record_server_status(statuses, rk.0, ServerState::Degraded);
          failed_groups.push((grp.as_slice(), e));
        }
      }
    }

    let mut degraded = false;
    for (grp, err) in failed_groups {
      if grp.iter().all(|&idx| covered[idx]) {
        degraded = true;
      } else {
        return Err(err);
      }
    }
    Ok((merge_and_dedup_diagnostics(base_raw), merge_and_dedup_diagnostics(spec_raw), degraded))
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_multi_baseline_for_server(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    grp: &[usize],
    base_vers: &[DocVersion],
    tool: ToolId,
    subroot: &Path,
    h: &LspServerHandle,
    cross_file: bool,
    extras: &Mutex<HashMap<String, TextBuffer>>,
    wait: &SharedWaitDeadline,
  ) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    let mut existing: Vec<(&MultiMaterializedItem, DocVersion, &TextBuffer)> = Vec::new();
    for (&idx, &bv) in grp.iter().zip(base_vers.iter()) {
      let it = &items[idx];
      if let Some(ref dt) = it.base_buf {
        existing.push((it, bv, dt));
      }
    }
    let mut out = Vec::new();
    if !existing.is_empty() {
      for &(it, bv, dt) in &existing {
        sync_or_open(h, it.vp.file_uri(), it.spec.lang, bv, dt.as_str(), it.updated)?;
      }
      wait.wait_for(tool, h);
      let batch: Vec<BatchDoc<'_>> = existing
        .iter()
        .map(|&(it, bv, dt)| (it.vp.file_uri(), it.spec.lang, bv, dt))
        .collect();
      let (caps, rds) = h.diagnostics_for_open_batch(&batch)?;
      for (&(it, _, dt), rd) in existing.iter().zip(rds) {
        out.extend(map_diags_raw(&it.vp, tool, dt, caps.position_encoding, rd));
      }
      if cross_file {
        let targets: Vec<(&ValidatedWorkspacePath, &TextBuffer)> =
          existing.iter().map(|&(it, _, dt)| (&it.vp, dt)).collect();
        out.extend(self.harvest_cross_file_multi(ws, &targets, tool, subroot, h, caps.position_encoding, extras)?);
      }
    } else if cross_file {
      let caps = h.ensure_initialized()?;
      wait.wait_for(tool, h);
      out.extend(self.harvest_cross_file_multi(ws, &[], tool, subroot, h, caps.position_encoding, extras)?);
    }
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_multi_spec_for_server(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    spec_vers: &[(usize, DocVersion)],
    tool: ToolId,
    subroot: &Path,
    h: &LspServerHandle,
    cross_file: bool,
    need_wait: bool,
    extras: &Mutex<HashMap<String, TextBuffer>>,
    wait: &SharedWaitDeadline,
  ) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    let spec_docs: Vec<BatchDoc<'_>> = spec_vers
      .iter()
      .map(|&(idx, sv)| {
        let it = &items[idx];
        (it.vp.file_uri(), it.spec.lang, sv, &it.spec_buf)
      })
      .collect();
    let (caps, rds) = if need_wait {
      for doc in &spec_docs {
        h.ensure_open(doc.0, doc.1, doc.2, doc.3.as_str())?;
      }
      wait.wait_for(tool, h);
      h.diagnostics_for_open_batch(&spec_docs)?
    } else {
      h.check_documents_batch(&spec_docs)?
    };
    let mut out = Vec::new();
    for (&(idx, _), rd) in spec_vers.iter().zip(rds) {
      let it = &items[idx];
      out.extend(map_diags_raw(&it.vp, tool, &it.spec_buf, caps.position_encoding, rd));
    }
    if cross_file {
      let targets: Vec<(&ValidatedWorkspacePath, &TextBuffer)> = spec_vers
        .iter()
        .map(|&(idx, _)| (&items[idx].vp, &items[idx].spec_buf))
        .collect();
      out.extend(self.harvest_cross_file_multi(ws, &targets, tool, subroot, h, caps.position_encoding, extras)?);
    }
    Ok(out)
  }

  #[allow(clippy::type_complexity)]
  fn commit_staged_multi_files(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    lease: &mut MultiSpeculativeLease<'_>,
    can_parallel: bool,
    rename_hook: Option<&dyn Fn(usize, &Path) -> io::Result<()>>,
  ) -> Result<(), KvorError> {
    let mut staged = stage_multi_tmp_files(items)?;
    verify_multi_stamps(items)?;
    rename_multi_staged(items, &mut staged, rename_hook)?;
    drop(staged);
    self.finalize_multi_commit(ws, items, lease, can_parallel)
  }

  fn finalize_multi_commit(
    &self,
    ws: &Path,
    items: &[MultiMaterializedItem],
    lease: &mut MultiSpeculativeLease<'_>,
    can_parallel: bool,
  ) -> Result<(), KvorError> {
    for (idx, it) in items.iter().enumerate() {
      let st = stat_stamp(it.vp.canonical())?;
      let commit_ver = if can_parallel {
        it.spec_ver
      } else {
        let next = lk(&self.inner.overlay).next_ver(it.vp.file_uri());
        if next.get() <= it.spec_ver.get() { it.spec_ver.next() } else { next }
      };
      if can_parallel {
        for h in &lease.entries[idx].handles {
          let _ = h.did_save(it.vp.file_uri());
        }
      } else {
        for (t, sr) in &it.routes {
          if let Some(w) = self.inner.peek_warm_server(*t, sr) {
            let _ = w.sync_document(it.vp.file_uri(), it.spec.lang, commit_ver, it.spec_buf.as_str());
            let _ = w.did_save(it.vp.file_uri());
          }
        }
      }
      let was_pinned = lease.entries[idx].pinned;
      lease.entries[idx].pinned = false;
      self.mut_ov(|ov| {
        ov.upsert(
          it.vp.file_uri().to_owned(),
          it.vp.canonical().to_path_buf(),
          ws.to_path_buf(),
          it.spec.lang,
          it.routes.clone(),
          it.spec_buf.clone(),
          st,
          commit_ver,
          false,
        );
        if was_pinned {
          ov.unpin(it.vp.file_uri(), None);
        }
      });
    }
    lease.committed = true;
    Ok(())
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_baseline_for_server(&self, ws: &Path, vp: &ValidatedWorkspacePath, lang: &str, bv: DocVersion, updated: bool, base_opt: Option<&TextBuffer>, pbuf: &TextBuffer, tool: ToolId, subroot: &Path, h: &LspServerHandle, cross_file: bool, extras: &Mutex<HashMap<String, TextBuffer>>, wait: &SharedWaitDeadline) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    let mut out = Vec::new();
    if let Some(dt) = base_opt {
      sync_or_open(h, vp.file_uri(), lang, bv, dt.as_str(), updated)?;
      wait.wait_for(tool, h);
      let (caps, rd) = h.diagnostics_for_open(vp.file_uri(), lang, bv, dt)?;
      out.extend(map_diags_raw(vp, tool, dt, caps.position_encoding, rd));
      if cross_file { out.extend(self.harvest_cross_file(ws, vp, dt, tool, subroot, h, caps.position_encoding, extras)?); }
    } else if cross_file {
      let caps = h.ensure_initialized()?;
      wait.wait_for(tool, h);
      out.extend(self.harvest_cross_file(ws, vp, pbuf, tool, subroot, h, caps.position_encoding, extras)?);
    }
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_spec_for_server(&self, ws: &Path, vp: &ValidatedWorkspacePath, lang: &str, sv: DocVersion, pbuf: &TextBuffer, tool: ToolId, subroot: &Path, h: &LspServerHandle, cross_file: bool, extras: &Mutex<HashMap<String, TextBuffer>>) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    let (caps, rs) = h.check_document(vp.file_uri(), lang, sv, pbuf)?;
    let mut out = map_diags_raw(vp, tool, pbuf, caps.position_encoding, rs);
    if cross_file { out.extend(self.harvest_cross_file(ws, vp, pbuf, tool, subroot, h, caps.position_encoding, extras)?); }
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_cross_file(&self, ws: &Path, target_vp: &ValidatedWorkspacePath, target_buf: &TextBuffer, tool: ToolId, subroot: &Path, h: &LspServerHandle, enc: PositionEncoding, extra_buffers: &Mutex<HashMap<String, TextBuffer>>) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    self.harvest_cross_file_multi(ws, &[(target_vp, target_buf)], tool, subroot, h, enc, extra_buffers)
  }

  #[allow(clippy::too_many_arguments)]
  fn harvest_cross_file_multi(&self, ws: &Path, targets: &[(&ValidatedWorkspacePath, &TextBuffer)], tool: ToolId, subroot: &Path, h: &LspServerHandle, enc: PositionEncoding, extra_buffers: &Mutex<HashMap<String, TextBuffer>>) -> Result<Vec<NormalizedDiagnostic>, KvorError> {
    let mut out = Vec::new();
    let mut target_map: HashMap<String, (&ValidatedWorkspacePath, &TextBuffer)> = HashMap::with_capacity(targets.len());
    let mut covered: HashSet<String> = HashSet::with_capacity(targets.len());
    for &(vp, buf) in targets {
      let norm = norm_uri(vp.file_uri());
      covered.insert(norm.clone());
      target_map.insert(norm, (vp, buf));
    }
    let allowed = self.inner.allowed_roots();
    if let Some(ws_items) = h.workspace_diagnostics()? {
      let protected = lk(&self.inner.protected_state_dirs).clone();
      for (raw_uri, raw_diags) in ws_items {
        let norm = norm_uri(&raw_uri);
        if let Some(&(tvp, tbuf)) = target_map.get(&norm) {
          if !raw_diags.is_empty() { out.extend(map_diags_raw(tvp, tool, tbuf, enc, raw_diags)); }
          continue;
        }
        covered.insert(norm);
        if raw_diags.is_empty() { continue; }
        let Ok(cp) = file_uri_to_path_with_roots(&raw_uri, Some(&allowed)) else { continue };
        let Ok(ovp) = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, ws, &cp, &protected) else { continue };
        covered.insert(norm_uri(ovp.file_uri()));
        if let Some(obuf) = self.load_extra_buffer(&ovp, extra_buffers) { out.extend(map_diags_raw(&ovp, tool, &obuf, enc, raw_diags)); }
      }
    }
    let rk = (tool, subroot.to_path_buf());
    let warm: Vec<_> = {
      let mut ov = lk(&self.inner.overlay);
      let mut cands: Vec<_> = ov.docs.iter().filter(|(u, e)| !covered.contains(&norm_uri(u)) && e.routes.contains(&rk)).map(|(u, e)| (e.last_used, u.clone())).collect();
      cands.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
      cands.truncate(MAX_WARM_CHUNK_FILES);
      let OverlayInner { ref mut docs, ref mut lru_unpinned, ref mut unleased_bytes, .. } = *ov;
      let mut pinned = Vec::with_capacity(cands.len());
      for (_, uri) in cands {
        if let Some(e) = docs.get_mut(&uri) {
          if e.pins == 0 {
            lru_unpinned.remove(&(e.last_used, Arc::clone(&e.uri_key)));
            *unleased_bytes = unleased_bytes.saturating_sub(e.disk_truth.resident_bytes());
          }
          e.pins = e.pins.saturating_add(1);
          pinned.push((uri, e.canonical_path.clone(), e.lang, e.version, e.disk_truth.clone()));
        }
      }
      pinned
    };
    if !warm.is_empty() {
      let _pg = OverlayPinGuard { sess: self, uris: warm.iter().map(|(u, ..)| u.clone()).collect() };
      let protected = lk(&self.inner.protected_state_dirs).clone();
      let mut valid = Vec::with_capacity(warm.len());
      for (uri, cp, lang, ver, buf) in &warm {
        if let Ok(ovp) = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(&allowed, ws, cp, &protected) {
          valid.push((ovp, uri.as_str(), *lang, *ver, buf));
        }
      }
      if !valid.is_empty() {
        let batch: Vec<BatchDoc<'_>> = valid.iter().map(|(_, u, l, v, b)| (*u, *l, *v, *b)).collect();
        let (caps, rds) = h.diagnostics_for_open_batch(&batch)?;
        for ((ovp, _, _, _, buf), rd) in valid.iter().zip(rds) {
          if !rd.is_empty() {
            {
              let mut m = lk(extra_buffers);
              if m.len() < MAX_EXTRA_BUFFERS { m.entry(ovp.rel_slash().to_owned()).or_insert_with(|| (*buf).clone()); }
            }
            out.extend(map_diags_raw(ovp, tool, buf, caps.position_encoding, rd));
          }
        }
      }
    }
    Ok(out)
  }

  fn load_extra_buffer(&self, vp: &ValidatedWorkspacePath, extra_buffers: &Mutex<HashMap<String, TextBuffer>>) -> Option<TextBuffer> {
    if let Some(ex) = lk(extra_buffers).get(vp.rel_slash()).cloned() { return Some(ex); }
    let loaded = lk(&self.inner.overlay).get_truth(vp.file_uri()).or_else(|| read_utf8(vp.canonical()).ok().map(TextBuffer::from_string))?;
    let mut m = lk(extra_buffers);
    if m.len() < MAX_EXTRA_BUFFERS { m.insert(vp.rel_slash().to_owned(), loaded.clone()); }
    Some(loaded)
  }

  pub fn shutdown(&self) {
    self.scanner.shutdown();
    let cache = lk(&self.inner.session_cache).take();
    if let Some(c) = cache {
      c.clear();
    }
    let v: Vec<_> = lk(&self.inner.servers).drain().map(|(_, e)| e).collect();
    drop(v);
    self.inner.telemetry.shutdown();
  }

  pub(crate) fn unpin_uris(&self, uris: &[String]) {
    self.mut_ov(|ov| { for u in uris { ov.unpin(u, None); } });
  }

  pub(crate) fn mut_ov(&self, f: impl FnOnce(&mut OverlayInner)) {
    let ev = { let mut ov = lk(&self.inner.overlay); f(&mut ov); ov.evict(self.inner.overlay_cap) };
    self.inner.close_evicted(ev);
  }

  fn resolve_uri_cached(&self, ws: &Path, raw_uri: &str, uri_cache: &mut HashMap<String, Option<ValidatedWorkspacePath>>) -> Option<ValidatedWorkspacePath> {
    let allowed = self.inner.allowed_roots();
    uri_cache
      .entry(norm_uri(raw_uri))
      .or_insert_with(|| {
        file_uri_to_path_with_roots(raw_uri, Some(&allowed))
          .ok()
          .and_then(|rp| self.res_file(ws, &rp).ok())
      })
      .clone()
  }

  fn resolve_line_col_cached(&self, vp: &ValidatedWorkspacePath, pos: LspPosition, enc: PositionEncoding, buf_cache: &mut LineColBufCache) -> (u32, u32) {
    const MAX_LINE_COL_LOAD_BYTES: u64 = 256 * 1024;
    if let Some(b_opt) = buf_cache.get_mut_touch(vp.file_uri()) {
      return b_opt.as_deref().map_or((pos.line.saturating_add(1), pos.character.saturating_add(1)), |b| {
        let (l, c, _) = b.lsp_to_human_line_col(pos, enc);
        (l, c)
      });
    }
    let loaded = if let Some(b) = lk(&self.inner.overlay).get_truth(vp.file_uri()) {
      trace_hit(true);
      Some(Arc::new(b))
    } else if fs::symlink_metadata(vp.canonical()).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file() && m.len() <= MAX_LINE_COL_LOAD_BYTES) {
      read_utf8(vp.canonical()).ok().map(|s| Arc::new(TextBuffer::from_string(s))).inspect(|_| trace_hit(false))
    } else {
      None
    };
    let coords = loaded.as_deref().map_or((pos.line.saturating_add(1), pos.character.saturating_add(1)), |b| {
      let (l, c, _) = b.lsp_to_human_line_col(pos, enc);
      (l, c)
    });
    buf_cache.insert(vp.file_uri().to_owned(), loaded);
    coords
  }

  fn dedup_raw_locs(&self, ws: &Path, locs: &[LspLocation], cap: Option<usize>, uri_cache: &mut HashMap<String, Option<ValidatedWorkspacePath>>) -> Vec<(ValidatedWorkspacePath, LspPosition)> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for loc in locs {
      let Some(vp) = self.resolve_uri_cached(ws, &loc.uri, uri_cache) else { continue };
      if seen.insert((vp.rel_slash().to_owned(), loc.range.start.line, loc.range.start.character)) {
        out.push((vp, loc.range.start));
        if cap.is_some_and(|mx| out.len() >= mx) { break; }
      }
    }
    out
  }
}

#[derive(Default)]
struct LineColBufCache {
  entries: HashMap<String, (u64, Option<Arc<TextBuffer>>)>,
  tick: u64,
}

impl LineColBufCache {
  fn get_mut_touch(&mut self, uri: &str) -> Option<&Option<Arc<TextBuffer>>> {
    let next_tick = self.tick.saturating_add(1);
    let entry = self.entries.get_mut(uri)?;
    self.tick = next_tick;
    entry.0 = next_tick;
    Some(&entry.1)
  }

  fn peek(&self, uri: &str) -> Option<&TextBuffer> {
    self.entries.get(uri).and_then(|(_, buf)| buf.as_deref())
  }

  fn insert(&mut self, uri: String, buf: Option<Arc<TextBuffer>>) {
    let next_tick = self.tick.saturating_add(1);
    self.tick = next_tick;
    if let Some(entry) = self.entries.get_mut(&uri) {
      *entry = (next_tick, buf);
      return;
    }
    if self.entries.len() >= MAX_LINE_COL_BUF_CACHE
      && let Some(evict_key) = self
        .entries
        .iter()
        .min_by_key(|(_, (last_used, _))| *last_used)
        .map(|(k, _)| k.clone())
    {
      self.entries.remove(&evict_key);
    }
    self.entries.insert(uri, (next_tick, buf));
  }

  fn iter_buffers(&self) -> impl Iterator<Item = &TextBuffer> {
    self.entries.values().filter_map(|(_, b)| b.as_deref())
  }
}

struct SnippetReader<'a> {
  sess: &'a WorkspaceSession,
  buf_cache: &'a LineColBufCache,
  cold_opens: usize,
  line_cache: HashMap<(String, u32), Option<String>>,
  binary_uris: HashMap<String, bool>,
}

impl<'a> SnippetReader<'a> {
  fn new(sess: &'a WorkspaceSession, buf_cache: &'a LineColBufCache) -> Self {
    Self { sess, buf_cache, cold_opens: 0, line_cache: HashMap::new(), binary_uris: HashMap::new() }
  }

  fn buf_is_binary(&mut self, uri: &str, buf: &TextBuffer) -> bool {
    if let Some(&is_bin) = self.binary_uris.get(uri) {
      return is_bin;
    }
    let is_bin = buf.as_str().as_bytes().contains(&0);
    self.binary_uris.insert(uri.to_owned(), is_bin);
    is_bin
  }

  fn prefetch(&mut self, requests: &[(&ValidatedWorkspacePath, u32)]) {
    let mut cold_groups: BTreeMap<PathBuf, (String, Vec<u32>)> = BTreeMap::new();
    for &(vp, line_1b) in requests {
      if line_1b == 0 {
        continue;
      }
      let key = (vp.file_uri().to_owned(), line_1b);
      if self.line_cache.contains_key(&key) {
        continue;
      }
      if let Some(buf) = self.buf_cache.peek(vp.file_uri()) {
        let snip = if self.buf_is_binary(vp.file_uri(), buf) { None } else { slice_buf_snippet(buf, line_1b) };
        self.line_cache.insert(key, snip);
      } else if let Some(buf) = lk(&self.sess.inner.overlay).get_truth(vp.file_uri()) {
        let snip = if self.buf_is_binary(vp.file_uri(), &buf) { None } else { slice_buf_snippet(&buf, line_1b) };
        self.line_cache.insert(key, snip);
      } else {
        let entry = cold_groups
          .entry(vp.canonical().to_path_buf())
          .or_insert_with(|| (vp.file_uri().to_owned(), Vec::new()));
        entry.1.push(line_1b);
      }
    }
    for (canon, (uri, lines)) in cold_groups {
      let mut found = read_bounded_snippet_lines(&canon, &lines, &mut self.cold_opens);
      for line_1b in lines {
        let val = found.remove(&line_1b).flatten();
        self.line_cache.entry((uri.clone(), line_1b)).or_insert(val);
      }
    }
  }

  fn get(&mut self, vp: &ValidatedWorkspacePath, line_1b: u32) -> Option<String> {
    if line_1b == 0 {
      return None;
    }
    let key = (vp.file_uri().to_owned(), line_1b);
    if let Some(hit) = self.line_cache.get(&key) {
      return hit.clone();
    }
    let val = if let Some(buf) = self.buf_cache.peek(vp.file_uri()) {
      if self.buf_is_binary(vp.file_uri(), buf) { None } else { slice_buf_snippet(buf, line_1b) }
    } else if let Some(buf) = lk(&self.sess.inner.overlay).get_truth(vp.file_uri()) {
      if self.buf_is_binary(vp.file_uri(), &buf) { None } else { slice_buf_snippet(&buf, line_1b) }
    } else {
      read_bounded_snippet_file(vp.canonical(), line_1b, &mut self.cold_opens)
    };
    self.line_cache.insert(key, val.clone());
    val
  }
}

fn slice_buf_snippet(buf: &TextBuffer, line_1b: u32) -> Option<String> {
  let idx = usize::try_from(line_1b.checked_sub(1)?).ok()?;
  let (s, e) = buf.line_bounds(idx)?;
  Some(format_snippet(&buf.as_str()[s..e]))
}

fn format_snippet(raw: &str) -> String {
  let clean = strip_control_and_bidi(raw.trim());
  if clean.len() <= MAX_SNIPPET_BYTES {
    return clean;
  }
  let mut cut = MAX_SNIPPET_BYTES.saturating_sub(3);
  while cut > 0 && !clean.is_char_boundary(cut) {
    cut -= 1;
  }
  let mut out = clean[..cut].to_owned();
  out.push_str("...");
  out
}

fn finalize_snippet_bytes(line_buf: &mut Vec<u8>) -> Option<String> {
  while line_buf.last() == Some(&b'\r') {
    line_buf.pop();
  }
  let text = match std::str::from_utf8(line_buf) {
    Ok(s) => s,
    Err(e) if e.error_len().is_none() && line_buf.len() == MAX_SNIPPET_LINE_BYTES => {
      std::str::from_utf8(&line_buf[..e.valid_up_to()]).ok()?
    }
    Err(_) => return None,
  };
  Some(format_snippet(text))
}

pub(crate) fn read_bounded_snippet_lines(path: &Path, lines_1b: &[u32], cold_opens: &mut usize) -> HashMap<u32, Option<String>> {
  let mut out = HashMap::new();
  if *cold_opens >= MAX_COLD_SNIPPET_OPENS {
    return out;
  }
  let mut targets: Vec<u32> = lines_1b.iter().copied().filter(|&l| l > 0).collect();
  if targets.is_empty() {
    return out;
  }
  targets.sort_unstable();
  targets.dedup();
  let Ok(meta) = fs::symlink_metadata(path) else { return out };
  if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FILE_BYTES {
    return out;
  }
  *cold_opens += 1;
  let Ok(file) = File::open(path) else { return out };
  let mut reader = BufReader::with_capacity(8 * 1024, file);
  let max_line = targets[targets.len() - 1];
  let mut target_idx = 0usize;
  let mut cur_line = 1_u32;
  let mut scanned = 0_u64;
  let mut saw_bytes_on_line = false;
  let mut line_buf: Vec<u8> = Vec::with_capacity(256);

  loop {
    let fresh = reader.buffer().is_empty();
    let buf = match reader.fill_buf() {
      Ok([]) => break,
      Ok(b) => b,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(_) => return out,
    };
    if fresh && buf.contains(&0) {
      out.clear();
      return out;
    }
    let nl_pos = buf.iter().position(|&b| b == b'\n');
    let chunk_len = nl_pos.map_or(buf.len(), |p| p + 1);
    let chunk = &buf[..chunk_len];
    scanned = scanned.saturating_add(chunk_len as u64);
    if scanned > MAX_SNIPPET_READ_BYTES {
      return out;
    }
    let want_line = targets[target_idx];
    if cur_line == want_line {
      saw_bytes_on_line = true;
      let text_part = nl_pos.map_or(chunk, |p| &chunk[..p]);
      let take = text_part.len().min(MAX_SNIPPET_LINE_BYTES.saturating_sub(line_buf.len()));
      line_buf.extend_from_slice(&text_part[..take]);
    }
    reader.consume(chunk_len);
    if nl_pos.is_some() {
      if cur_line == want_line {
        out.insert(want_line, finalize_snippet_bytes(&mut line_buf));
        line_buf.clear();
        saw_bytes_on_line = false;
        target_idx += 1;
        if target_idx >= targets.len() {
          break;
        }
      }
      cur_line = cur_line.saturating_add(1);
      if cur_line > max_line {
        break;
      }
    }
  }
  if target_idx < targets.len() && cur_line == targets[target_idx] && saw_bytes_on_line {
    out.insert(targets[target_idx], finalize_snippet_bytes(&mut line_buf));
  }
  out
}

pub(crate) fn read_bounded_snippet_file(path: &Path, line_1b: u32, cold_opens: &mut usize) -> Option<String> {
  if line_1b == 0 {
    return None;
  }
  read_bounded_snippet_lines(path, &[line_1b], cold_opens).remove(&line_1b).flatten()
}
impl Drop for WorkspaceSession { fn drop(&mut self) { self.shutdown(); } }

pub(crate) fn combine_fanout_outcomes_with_status(
  outcomes: Vec<FanoutOutcome>,
  statuses: &mut BTreeMap<ToolId, ServerState>,
) -> Result<(Vec<NormalizedDiagnostic>, bool), KvorError> {
  let (mut raw, mut ok_count, mut first_err) = (Vec::new(), 0usize, None);
  for (tool, r) in outcomes {
    match r {
      Ok((ds, st)) => {
        record_server_status(statuses, tool, st);
        ok_count += 1;
        raw.extend(ds);
      }
      Err(e) => {
        record_server_status(statuses, tool, ServerState::Degraded);
        if first_err.is_none() { first_err = Some(e); }
      }
    }
  }
  if ok_count == 0 { return Err(first_err.unwrap_or(KvorError::Lsp(LspError::Protocol("all routed LSPs failed")))); }
  Ok((merge_and_dedup_diagnostics(raw), first_err.is_some()))
}

fn mk_rep(ws: &Path, n: usize, degraded: bool, diags: Vec<NormalizedDiagnostic>) -> CheckReport {
  let ec = diags.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let wc = diags.iter().filter(|d| d.severity == DiagSeverity::Warning).count();
  let ic = diags.iter().filter(|d| d.severity == DiagSeverity::Information).count();
  let hc = diags.iter().filter(|d| d.severity == DiagSeverity::Hint).count();
  CheckReport {
    workspace: ws.display().to_string(),
    checked_files: n,
    error_count: ec,
    warning_count: wc,
    info_count: ic,
    hint_count: hc,
    degraded,
    diagnostics: diags,
    skipped_files: 0,
    skipped_untrusted: Vec::new(),
    skipped_inactive_files: 0,
    inactive_stacks: Vec::new(),
    active_stacks: Vec::new(),
    server_status: Vec::new(),
  }
}
pub(crate) fn map_diags_raw(vp: &ValidatedWorkspacePath, t: ToolId, b: &TextBuffer, enc: PositionEncoding, raw: Vec<RawLspDiagnostic>) -> Vec<NormalizedDiagnostic> {
  raw.into_iter().map(|r| norm_diag(vp.rel_slash(), t.bin_name(), b, enc, r)).collect()
}

/// # Errors
/// Returns [`KvorError::EditConflict`] on inverted/overlapping ranges or output > 10 MiB.
pub fn apply_lsp_text_edits(buf: &TextBuffer, enc: PositionEncoding, edits: &[LspTextEdit]) -> Result<String, KvorError> {
  let src = buf.as_str();
  if edits.is_empty() { return Ok(src.to_owned()); }
  let pt = |p: LspPosition| (p.line, p.character);
  let mut sp: Vec<(ByteSpan, usize, &str)> = Vec::with_capacity(edits.len());
  for (i, e) in edits.iter().enumerate() {
    if e.new_text.as_bytes().contains(&0) { return Err(KvorError::EditConflict("NUL byte".into())); }
    if pt(e.range.start) > pt(e.range.end) { return Err(KvorError::EditConflict("inverted range".into())); }
    let (s, end) = (buf.lsp_to_byte_offset(e.range.start, enc), buf.lsp_to_byte_offset(e.range.end, enc));
    if s > end || end > src.len() { return Err(KvorError::EditConflict("out-of-bounds range".into())); }
    sp.push((ByteSpan { start: s, end }, i, e.new_text.as_str()));
  }
  sp.sort_by_key(|(b, idx, _)| (b.start, b.end, *idx));
  for w in sp.windows(2) { if w[0].0.end > w[1].0.start { return Err(KvorError::EditConflict("overlapping edits".into())); } }
  let (mut rem, mut add) = (0usize, 0usize);
  for (b, _, nt) in &sp { rem += b.end - b.start; add = add.checked_add(nt.len()).ok_or_else(|| KvorError::EditConflict("overflow".into()))?; }
  let fl = src.len().saturating_sub(rem).checked_add(add).ok_or_else(|| KvorError::EditConflict("overflow".into()))?;
  if fl as u64 > MAX_FILE_BYTES { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
  let (mut out, mut cur) = (String::with_capacity(fl), 0usize);
  for (b, _, nt) in sp { out.push_str(&src[cur..b.start]); out.push_str(nt); cur = b.end; }
  out.push_str(&src[cur..]); Ok(out)
}

/// # Errors
/// Returns [`KvorError::EditConflict`] or [`KvorError::EditConflictWithHint`] on empty `old_text`,
/// > 128 hunks, missing match, ambiguity, or > 10 MiB.
pub fn apply_hunk_edits(src: &str, edits: &[HunkEdit]) -> Result<String, KvorError> {
  if edits.is_empty() { return Err(KvorError::EditConflict("empty edits".into())); }
  if edits.len() > MAX_HUNK_EDITS { return Err(KvorError::EditConflict(format!("exceeds {MAX_HUNK_EDITS} edits"))); }
  let max_bytes = usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX);
  let mut cur = src.to_owned();
  for (idx, h) in edits.iter().enumerate() {
    if h.old_text.is_empty() { return Err(KvorError::EditConflict(format!("hunk #{idx} empty old_text"))); }
    if h.new_text.as_bytes().contains(&0) { return Err(KvorError::EditConflict("NUL byte".into())); }
    let mut it = cur.match_indices(&h.old_text).map(|(p, _)| p);
    let pos = if let Some(o) = h.occurrence {
      if o > cur.len() { return Err(KvorError::EditConflict(format!("hunk #{idx} occurrence {o} missing"))); }
      let Some(p) = it.nth(o) else {
        return Err(hunk_miss_err(&cur, &h.old_text, format!("hunk #{idx} occurrence {o} missing")));
      };
      p
    } else {
      let Some(first) = it.next() else {
        return Err(hunk_miss_err(&cur, &h.old_text, format!("hunk #{idx} not found")));
      };
      if it.next().is_some() { return Err(KvorError::EditConflict(format!("hunk #{idx} ambiguous"))); }
      first
    };
    let nl = cur.len().saturating_sub(h.old_text.len()).checked_add(h.new_text.len()).ok_or_else(|| KvorError::EditConflict("overflow".into()))?;
    if nl > max_bytes { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
    cur.replace_range(pos..pos + h.old_text.len(), &h.new_text);
  }
  Ok(cur)
}

fn hunk_miss_err(src: &str, old_text: &str, message: String) -> KvorError {
  if let Some((closest_line, snippet)) = closest_match_hint(src, old_text) {
    KvorError::EditConflictWithHint { message, closest_line, snippet }
  } else {
    KvorError::EditConflict(message)
  }
}

fn collapse_ws_lower_into(raw: &str, out: &mut String) {
  out.clear();
  let mut prev_ws = true;
  for ch in raw.chars() {
    if ch.is_whitespace() {
      if !prev_ws {
        out.push(' ');
        prev_ws = true;
      }
    } else {
      for lc in ch.to_lowercase() {
        out.push(lc);
      }
      prev_ws = false;
    }
  }
  if out.ends_with(' ') {
    out.pop();
  }
}

const MAX_HINT_LINE_SCAN_BYTES: usize = 1024;
const MAX_NEEDLE_TOKENS: usize = 16;
const MAX_LINE_TOKENS: usize = 64;

fn slice_utf8_at_most(s: &str, max_bytes: usize) -> &str {
  if s.len() <= max_bytes {
    return s;
  }
  let mut cut = max_bytes;
  while cut > 0 && !s.is_char_boundary(cut) {
    cut -= 1;
  }
  &s[..cut]
}

fn collect_needle_tokens(needle: &str) -> Vec<&str> {
  let mut out = Vec::new();
  for tok in needle.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
    if tok.len() >= 3 && !out.iter().any(|existing: &&str| existing.eq_ignore_ascii_case(tok)) {
      out.push(tok);
      if out.len() >= MAX_NEEDLE_TOKENS {
        break;
      }
    }
  }
  out
}

fn format_hint_window(best_idx: usize, best_window: [Option<&str>; 3]) -> (u32, String) {
  let start = best_idx.saturating_sub(1);
  let mut snippet = String::new();
  for (off, raw_line) in best_window.into_iter().flatten().enumerate() {
    if !snippet.is_empty() {
      snippet.push('\n');
    }
    let ln = start + off + 1;
    let clean = strip_control_and_bidi(slice_utf8_at_most(raw_line, MAX_HINT_LINE_SCAN_BYTES));
    let _ = write!(snippet, "{ln:>4} | {clean}");
  }
  if snippet.len() > MAX_EDIT_HINT_BYTES {
    let mut c = MAX_EDIT_HINT_BYTES.saturating_sub(3);
    while c > 0 && !snippet.is_char_boundary(c) {
      c -= 1;
    }
    snippet.truncate(c);
    snippet.push_str("...");
  }
  (u32::try_from(best_idx + 1).unwrap_or(u32::MAX), snippet)
}

fn closest_match_hint(src: &str, old_text: &str) -> Option<(u32, String)> {
  let needle_raw = old_text.lines().map(str::trim).find(|l| !l.is_empty())?;
  let needle = slice_utf8_at_most(needle_raw, 128);
  if needle.is_empty() {
    return None;
  }
  let mut needle_ws = String::with_capacity(needle.len().min(256));
  collapse_ws_lower_into(needle, &mut needle_ws);
  let needle_tokens = collect_needle_tokens(needle);
  let mut line_ws = String::with_capacity(256);

  let mut best_score = (0_u8, 0_usize);
  let mut best_idx = 0usize;
  let mut prev_line: Option<&str> = None;
  let mut best_window: [Option<&str>; 3] = [None, None, None];
  let mut best_after_needed: u8 = 0;

  for (idx, raw_line) in src.lines().take(MAX_HINT_SCAN_LINES + 1).enumerate() {
    if best_after_needed > 0 {
      let slot = if best_idx == 0 { 3 - usize::from(best_after_needed) } else { 2 };
      best_window[slot] = Some(raw_line);
      best_after_needed -= 1;
    }
    if (best_score.0 == 3 && best_after_needed == 0) || idx >= MAX_HINT_SCAN_LINES {
      break;
    }
    if best_score.0 == 3 {
      prev_line = Some(raw_line);
      continue;
    }
    let trimmed_full = raw_line.trim();
    if trimmed_full.is_empty() {
      prev_line = Some(raw_line);
      continue;
    }
    let bounded = slice_utf8_at_most(trimmed_full, MAX_HINT_LINE_SCAN_BYTES);
    let score = if trimmed_full.len() <= MAX_HINT_LINE_SCAN_BYTES && bounded == needle {
      (3_u8, needle.len())
    } else {
      collapse_ws_lower_into(bounded, &mut line_ws);
      if !needle_ws.is_empty()
        && (line_ws.contains(&needle_ws) || (line_ws.len() >= 4 && needle_ws.contains(&line_ws)))
      {
        (2_u8, needle_ws.len().min(line_ws.len()))
      } else if !needle_tokens.is_empty() {
        let mut matched_mask = 0_u32;
        for tok in bounded
          .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
          .filter(|t| t.len() >= 3)
          .take(MAX_LINE_TOKENS)
        {
          if let Some(pos) = needle_tokens.iter().position(|nt| tok.eq_ignore_ascii_case(nt)) {
            matched_mask |= 1_u32 << pos;
          }
        }
        let shared = matched_mask.count_ones() as usize;
        (u8::from(shared > 0), shared)
      } else {
        (0, 0)
      }
    };
    if score > best_score {
      best_score = score;
      best_idx = idx;
      if idx == 0 {
        best_window = [Some(raw_line), None, None];
        best_after_needed = 2;
      } else {
        best_window = [prev_line, Some(raw_line), None];
        best_after_needed = 1;
      }
    }
    prev_line = Some(raw_line);
  }
  (best_score.0 > 0).then(|| format_hint_window(best_idx, best_window))
}

fn stage_atomic_tmp_file(
  target: &Path,
  label: &str,
  expect_exists: Option<bool>,
) -> Result<(PathBuf, fs::File, Option<fs::Permissions>), KvorError> {
  let parent = target
    .parent()
    .ok_or_else(|| KvorError::Io(target.to_path_buf(), io::Error::other("no parent")))?;
  match fs::symlink_metadata(parent) {
    Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
    Ok(_) => return Err(KvorError::EditConflict(format!("unsafe parent path for `{label}`"))),
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      fs::create_dir_all(parent).map_err(|ce| KvorError::Io(parent.to_path_buf(), ce))?;
    }
    Err(e) => return Err(KvorError::Io(parent.to_path_buf(), e)),
  }
  let orig_perms = match fs::symlink_metadata(target) {
    Ok(m) => {
      if m.file_type().is_symlink() || !m.is_file() {
        return Err(KvorError::EditConflict(format!("unsafe target path for `{label}`")));
      }
      if expect_exists == Some(false) {
        return Err(KvorError::EditConflict(format!("new file `{label}` appeared on disk")));
      }
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        Some(fs::Permissions::from_mode(m.permissions().mode() & 0o777))
      }
      #[cfg(not(unix))]
      {
        Some(m.permissions())
      }
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      if expect_exists == Some(true) {
        return Err(KvorError::EditConflict(format!("target disappeared before write: `{label}`")));
      }
      None
    }
    Err(e) => return Err(KvorError::Io(target.to_path_buf(), e)),
  };
  let tmp = parent.join(format!(".kvor-tmp-{}-{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let file = opts.open(&tmp).map_err(|e| KvorError::Io(target.to_path_buf(), e))?;
  Ok((tmp, file, orig_perms))
}

fn finish_staged_tmp_file(file: &mut fs::File, bytes: &[u8], orig_perms: Option<fs::Permissions>) -> io::Result<()> {
  file.write_all(bytes)?;
  if let Some(perms) = orig_perms
    && let Err(pe) = file.set_permissions(perms)
    && pe.kind() != io::ErrorKind::Unsupported
  {
    return Err(pe);
  }
  file.sync_all()
}

fn verify_atomic_target_before_rename(target: &Path, label: &str) -> Result<(), KvorError> {
  let parent = target
    .parent()
    .ok_or_else(|| KvorError::Io(target.to_path_buf(), io::Error::other("no parent")))?;
  match fs::symlink_metadata(parent) {
    Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
    Ok(_) => return Err(KvorError::EditConflict(format!("unsafe parent path for `{label}`"))),
    Err(e) => return Err(KvorError::EditConflict(format!("parent changed before rename for `{label}`: {}", e.kind()))),
  }
  match fs::symlink_metadata(target) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
    Ok(m) if !m.file_type().is_symlink() && m.is_file() => Ok(()),
    Ok(_) => Err(KvorError::EditConflict(format!("target changed to non-regular/symlink: `{label}`"))),
    Err(e) => Err(KvorError::EditConflict(format!("target changed before rename for `{label}`: {}", e.kind()))),
  }
}

pub(crate) fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), KvorError> {
  let label = target.file_name().and_then(|n| n.to_str()).unwrap_or("target");
  let (tmp, mut file, orig_perms) = stage_atomic_tmp_file(target, label, None)?;
  if let Err(e) = finish_staged_tmp_file(&mut file, bytes, orig_perms) {
    let _ = fs::remove_file(&tmp);
    return Err(KvorError::Io(target.to_path_buf(), e));
  }
  drop(file);
  if let Err(e) = verify_atomic_target_before_rename(target, label) {
    let _ = fs::remove_file(&tmp);
    return Err(e);
  }
  let mut err = None;
  for a in 0..5 {
    match fs::rename(&tmp, target) {
      Ok(()) => return Ok(()),
      Err(e) => {
        err = Some(e);
        if a < 4 { thread::sleep(Duration::from_millis(15)); }
      }
    }
  }
  let _ = fs::remove_file(&tmp);
  Err(KvorError::Io(target.to_path_buf(), err.unwrap_or_else(|| io::Error::other("rename failed"))))
}

fn map_outline_symbols(
  buf: &TextBuffer,
  enc: PositionEncoding,
  syms: impl Iterator<Item = LspDocumentSymbol>,
) -> Vec<OutlineSymbol> {
  syms
    .map(|sym| {
      let (start_line, _, _) = buf.lsp_to_human_line_col(sym.range.start, enc);
      let (end_raw, _, _) = buf.lsp_to_human_line_col(sym.range.end, enc);
      OutlineSymbol {
        name: sym.name,
        kind: symbol_kind_name(sym.kind),
        start_line,
        end_line: end_raw.max(start_line),
        container: sym.container,
      }
    })
    .collect()
}

fn stage_multi_tmp_files(items: &[MultiMaterializedItem]) -> Result<StagedTmpGuard, KvorError> {
  let mut staged = StagedTmpGuard { tmps: Vec::with_capacity(items.len()) };
  for it in items {
    let target = it.vp.canonical();
    let bytes = it.spec_buf.as_str().as_bytes();
    let (tmp, mut file, orig_perms) = stage_atomic_tmp_file(target, it.vp.rel_slash(), Some(it.exists))?;
    staged.tmps.push(Some(tmp));
    if let Err(e) = finish_staged_tmp_file(&mut file, bytes, orig_perms) {
      return Err(KvorError::Io(target.to_path_buf(), e));
    }
  }
  Ok(staged)
}

fn verify_multi_stamps(items: &[MultiMaterializedItem]) -> Result<(), KvorError> {
  for it in items {
    let target = it.vp.canonical();
    let parent = target
      .parent()
      .ok_or_else(|| KvorError::Io(target.to_path_buf(), io::Error::other("no parent")))?;
    match fs::symlink_metadata(parent) {
      Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
      Ok(_) => return Err(KvorError::EditConflict(format!("unsafe parent path for `{}`", it.vp.rel_slash()))),
      Err(e) => return Err(KvorError::EditConflict(format!("parent changed during validation (`{}`): {}", it.vp.rel_slash(), e.kind()))),
    }
    if it.exists {
      match fs::symlink_metadata(target) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
        Ok(_) => return Err(KvorError::EditConflict(format!("target changed to non-regular/symlink: `{}`", it.vp.rel_slash()))),
        Err(e) => return Err(KvorError::EditConflict(format!("target changed during validation (`{}`): {}", it.vp.rel_slash(), e.kind()))),
      }
      if stat_stamp(target)? != it.orig_stamp.unwrap_or(FileStamp(None, 0)) {
        return Err(KvorError::EditConflict(format!("external modification detected on `{}`", it.vp.rel_slash())));
      }
    } else {
      match fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(KvorError::EditConflict(format!("new file `{}` appeared on disk during validation", it.vp.rel_slash()))),
      }
    }
  }
  Ok(())
}

#[allow(clippy::type_complexity)]
fn rename_multi_staged(
  items: &[MultiMaterializedItem],
  staged: &mut StagedTmpGuard,
  rename_hook: Option<&dyn Fn(usize, &Path) -> io::Result<()>>,
) -> Result<(), KvorError> {
  for (idx, it) in items.iter().enumerate() {
    let target = it.vp.canonical();
    let Some(tmp) = staged.tmps[idx].as_ref() else {
      return Err(KvorError::Io(target.to_path_buf(), io::Error::other("missing staged temp file")));
    };
    let mut rename_err = None;
    for attempt in 0..5 {
      let hook_res = rename_hook.map_or(Ok(()), |hook| hook(idx, target));
      match hook_res.and_then(|()| fs::rename(tmp, target)) {
        Ok(()) => {
          staged.tmps[idx] = None;
          rename_err = None;
          break;
        }
        Err(e) => {
          rename_err = Some(e);
          if attempt < 4 {
            thread::sleep(Duration::from_millis(15));
          }
        }
      }
    }
    if rename_err.is_some() {
      for slot in &mut staged.tmps[idx..] {
        if let Some(p) = slot.take() {
          let _ = fs::remove_file(p);
        }
      }
      let mut rolled_back = Vec::new();
      let mut committed_left = Vec::new();
      let mut failed = vec![it.vp.rel_slash().to_owned()];
      for prev_idx in (0..idx).rev() {
        let prev = &items[prev_idx];
        let rel = prev.vp.rel_slash().to_owned();
        let rb_ok = if prev.exists {
          prev
            .base_buf
            .as_ref()
            .is_some_and(|orig| atomic_write_file(prev.vp.canonical(), orig.as_str().as_bytes()).is_ok())
        } else {
          fs::remove_file(prev.vp.canonical()).is_ok()
        };
        if rb_ok {
          rolled_back.push(rel);
        } else {
          committed_left.push(rel.clone());
          failed.push(rel);
        }
      }
      return Err(KvorError::PartialCommit {
        committed: committed_left,
        rolled_back,
        failed,
        message: format!("multi-file commit failed renaming `{}`", it.vp.rel_slash()),
      });
    }
  }
  Ok(())
}

fn is_test_path(rel: &str) -> bool {
  let mut segs = rel.split('/');
  let f = segs.next_back().unwrap_or(rel).to_ascii_lowercase();
  segs.any(|s| matches!(s.to_ascii_lowercase().as_str(), "test" | "tests" | "__tests__" | "benches" | "fixtures" | "testdata"))
    || f.starts_with("test_") || f.split_once('.').map_or(f.as_str(), |(s, _)| s).ends_with("_test") || f.contains(".test.") || f.contains(".spec.")
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
  use kvor_json::{JsonValue, obj, parse_json, rpc_response_err, rpc_response_ok};
  use kvor_lsp::{LspRange, LspSpawnConfig};
  use std::io::{BufReader, BufWriter, Cursor, Read};
  use std::panic::{AssertUnwindSafe, catch_unwind};
  use std::sync::mpsc::{self, Receiver, SyncSender};
  use std::time::UNIX_EPOCH;

  struct Tmp(PathBuf);
  impl Tmp { fn new(t: &str) -> io::Result<Self> { let d = std::env::temp_dir().join(format!("kv-v-{t}-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |x| x.as_nanos()))); fs::create_dir_all(&d)?; Ok(Self(d)) } }
  impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
  struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);
  impl Read for ChR {
    fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
      if self.1.position() >= self.1.get_ref().len() as u64 { let Ok(v) = self.0.recv() else { return Ok(0) }; self.1 = Cursor::new(v); }
      self.1.read(o)
    }
  }
  struct ChW(SyncSender<Vec<u8>>);
  impl Write for ChW { fn write(&mut self, d: &[u8]) -> io::Result<usize> { let _ = self.0.send(d.to_vec()); Ok(d.len()) } fn flush(&mut self) -> io::Result<()> { Ok(()) } }
  type EvLog = Arc<Mutex<Vec<(String, Option<String>)>>>;

  #[test]
  fn appliers_eviction_and_rollback_on_error_and_panic() -> Result<(), Box<dyn std::error::Error>> {
    let (b, p) = (TextBuffer::new("hello world\n"), |l, c| LspPosition { line: l, character: c });
    assert_eq!(apply_lsp_text_edits(&b, PositionEncoding::Utf8, &[LspTextEdit { range: LspRange { start: p(0, 6), end: p(0, 11) }, new_text: "rust".into() }, LspTextEdit { range: LspRange { start: p(0, 0), end: p(0, 5) }, new_text: "hi".into() }])?, "hi rust\n");
    assert!(apply_lsp_text_edits(&b, PositionEncoding::Utf8, &[LspTextEdit { range: LspRange { start: p(0, 0), end: p(0, 6) }, new_text: "a".into() }, LspTextEdit { range: LspRange { start: p(0, 5), end: p(0, 8) }, new_text: "b".into() }]).is_err());
    assert!(apply_hunk_edits("a=1\na=1\n", &[HunkEdit { old_text: "a=1".into(), new_text: "a=2".into(), occurrence: None }]).is_err());
    assert!(apply_hunk_edits("a=1\n", &[HunkEdit { old_text: "a=1".into(), new_text: "a=2".into(), occurrence: Some(usize::MAX) }]).is_err());
    assert!(apply_hunk_edits("a=1\n", &vec![HunkEdit { old_text: "a=1".into(), new_text: "a=1".into(), occurrence: None }; MAX_HUNK_EDITS + 1]).is_err());
    assert_eq!(apply_hunk_edits("a=1\na=1\n", &[HunkEdit { old_text: "a=1".into(), new_text: "a=2".into(), occurrence: Some(1) }])?, "a=1\na=2\n");

    let log: EvLog = Arc::new(Mutex::new(Vec::new()));
    let lg_s = Arc::clone(&log);
    let sp: Arc<CustomSpawner> = Arc::new(move |_, ws, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw, lg) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), Arc::clone(&lg_s));
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let txt = m.get("params").and_then(|x| x.get("textDocument").and_then(|t| t.get("text")).or_else(|| x.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))).and_then(JsonValue::as_str).map(str::to_owned);
          if matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didClose") { lk(&lg).push((meth.clone(), txt)); }
          if let Some(id) = m.get("id").cloned() {
            let r = match meth.as_str() {
              "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
              "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
              "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
              _ => JsonValue::Null,
            };
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, r), &mut wb);
          }
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let t = Tmp::new("rb")?;
    fs::write(t.0.join("a.json"), "{\"v\":1}\n")?;
    fs::write(t.0.join("big.json"), (0..121).map(|i| format!("{{\"i\":{i}}}")).collect::<Vec<_>>().join("\n"))?;
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&t.0])?, &t.0, sp, 24)?;
    assert!(sess.validate_edit(Path::new("big.json"), None, Some("{}\n"), false, false).is_err() && lk(&log).is_empty());
    let eh = [HunkEdit { old_text: "1".into(), new_text: "2".into(), occurrence: None }];
    let _ = sess.validate_edit_inner(Path::new("a.json"), Some(&eh), None, true, false, Some(&|| Err(KvorError::Busy("sim".into()))));
    assert!(catch_unwind(AssertUnwindSafe(|| { let _ = sess.validate_edit_inner(Path::new("a.json"), Some(&eh), None, true, false, Some(&|| panic!("boom"))); })).is_err());
    assert!(catch_unwind(AssertUnwindSafe(|| { let _ = sess.validate_edit_inner(Path::new("new.json"), None, Some("{}\n"), true, false, Some(&|| panic!("boom"))); })).is_err());
    assert!(fs::read_to_string(t.0.join("a.json"))? == "{\"v\":1}\n" && !t.0.join("new.json").exists());
    assert!(sess.validate_edit(Path::new("a.json"), Some(&eh), None, true, false)?.committed);
    fs::write(t.0.join("e1.json"), "{\"pad\":\"12345678\"}\n")?; fs::write(t.0.join("e2.json"), "{\"pad\":\"abcdefgh\"}\n")?;
    let _ = sess.get_diagnostics(Some(Path::new("e1.json")))?; let _ = sess.get_diagnostics(Some(Path::new("e2.json")))?;
    assert!(sess.unleased_overlay_bytes() <= 24);
    sess.shutdown();
    let evs = lk(&log).clone();
    assert!(evs.iter().any(|(m, x)| m == "textDocument/didChange" && x.as_deref() == Some("{\"v\":1}\n")) && evs.iter().filter(|(m, _)| m == "textDocument/didClose").count() >= 3);

    if resolve_tool(ToolId::Tvek).is_some() {
      let lt = Tmp::new("tv")?; fs::write(lt.0.join("u.json"), "{\"a\":1,\"b\":[2,3]}")?;
      let ls = WorkspaceSession::new(AllowedRoots::new([&lt.0])?, &lt.0)?;
      assert!(!ls.validate_edit(Path::new("u.json"), Some(&[HunkEdit { old_text: "[2,3]".into(), new_text: "[2,]".into(), occurrence: None }]), None, true, false)?.committed);
      let fx = ls.apply_safe_fixes(Path::new("u.json"), true)?;
      assert!(fx.changed && fx.edits_applied >= 1 && fs::read_to_string(lt.0.join("u.json"))?.contains("  \"a\": 1"));
      ls.shutdown();
    }
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn multi_lsp_fanout_degradation_weighted_lru_hibernation_and_scanner_deferral() -> Result<(), Box<dyn std::error::Error>> {
    type MultiEvent = (ToolId, String, Option<i64>, String);
    type MultiLog = Arc<Mutex<Vec<MultiEvent>>>;
    let events: MultiLog = Arc::new(Mutex::new(Vec::new()));
    let (ty_timeout, ty_panic) = (Arc::new(Mutex::new(false)), Arc::new(Mutex::new(false)));
    let (ev_s, to_s, pn_s) = (Arc::clone(&events), Arc::clone(&ty_timeout), Arc::clone(&ty_panic));
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw, lg, tf, pf, wsc) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), Arc::clone(&ev_s), Arc::clone(&to_s), Arc::clone(&pn_s), ws.to_path_buf());
      thread::spawn(move || {
        let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if let Some(p) = m.get("params") {
            let td = p.get("textDocument");
            let uri = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
            let ver = td.and_then(|d| d.get("version")).and_then(JsonValue::as_i64);
            if let Some(t) = td.and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str) {
              docs.insert(uri.to_owned(), t.to_owned());
            }
            if matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didSave" | "workspace/didChangeWatchedFiles") {
              lk(&lg).push((tool, meth.clone(), ver, uri.to_owned()));
            }
          }
          let Some(id) = m.get("id").cloned() else { continue };
          let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let txt = docs.get(&uri).cloned().unwrap_or_default();
          if tool == ToolId::Ty && meth == "textDocument/diagnostic" && *lk(&tf) { thread::sleep(Duration::from_millis(120)); }
          let rng = |c: u32, e: u32| obj([("start", obj([("line", 0.into()), ("character", c.into())])), ("end", obj([("line", 0.into()), ("character", e.into())]))]);
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true},"hoverProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => {
              let mut items = Vec::new();
              if txt.contains("BOTH_DUP") && matches!(tool, ToolId::Ruff | ToolId::Ty) { items.push(obj([("range", rng(0, 4)), ("severity", 1.into()), ("code", "F401".into()), ("message", "unused".into())])); }
              if txt.contains("TY_ONLY_ERR") && tool == ToolId::Ty { items.push(obj([("range", rng(0, 4)), ("severity", 1.into()), ("code", "TY01".into()), ("message", "type mismatch".into())])); }
              obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
            }
            "workspace/diagnostic" => {
              let dep_u = path_to_file_uri(&wsc.join("dep.py")).unwrap_or_default();
              let items = if docs.values().any(|v| v.contains("BREAK_DEP")) && tool == ToolId::Ty {
                vec![
                  obj([("kind", "full".into()), ("uri", dep_u.into()), ("items", JsonValue::Array(vec![obj([("range", rng(0, 3)), ("severity", 1.into()), ("code", "TY99".into()), ("message", "broken caller".into())])]))]),
                  obj([("kind", "full".into()), ("uri", "file:///etc/passwd".into()), ("items", JsonValue::Array(Vec::new()))]),
                ]
              } else { Vec::new() };
              obj([("items", JsonValue::Array(items))])
            }
            "textDocument/hover" => if tool == ToolId::Ty && txt.contains("EMPTY_TY") { JsonValue::Null } else { obj([("contents", format!("hover-from-{}", tool.bin_name()).into())]) },
            "textDocument/codeAction" if tool == ToolId::Ruff => match txt.find("FIX_RUFF") {
              Some(pos) => { let c = u32::try_from(pos).unwrap_or(0); JsonValue::Array(vec![obj([("kind", "source.fixAll.ruff".into()), ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(c, c + 8)), ("newText", "FIXED_OK".into())])]))]))]))])]) }
              None => JsonValue::Array(Vec::new()),
            },
            "textDocument/formatting" => JsonValue::Array(Vec::new()),
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          if tool == ToolId::Ty && meth == "textDocument/diagnostic" && *lk(&pf) { thread::sleep(Duration::from_millis(10)); }
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      let mut cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf());
      cfg.rpc_timeout = Duration::from_millis(50);
      Ok(LspServerHandle::from_io(cfg, ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let wait_log = |pred: &dyn Fn(&[MultiEvent]) -> bool| -> bool {
      let dl = Instant::now() + Duration::from_millis(500);
      loop {
        if pred(&lk(&events)) { return true; }
        if Instant::now() >= dl { return false; }
        thread::sleep(Duration::from_millis(2));
      }
    };

    let tmp = Tmp::new("p3")?;
    fs::write(tmp.0.join("app.py"), "x = 'BOTH_DUP'\n")?; fs::write(tmp.0.join("dep.py"), "import app\n")?;
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, Arc::clone(&spawner), 1 << 20)?;
    assert_eq!(sess.get_diagnostics(Some(Path::new("app.py")))?.0.diagnostics[0].source, "ruff+ty");

    fs::write(tmp.0.join("clean.py"), "val = 1\n")?;
    let _ = sess.get_diagnostics(Some(Path::new("clean.py")))?;
    *lk(&ty_timeout) = true;
    let deg = sess.validate_edit(Path::new("clean.py"), Some(&[HunkEdit { old_text: "1".into(), new_text: "2".into(), occurrence: None }]), None, true, false)?;
    *lk(&ty_timeout) = false;
    assert!(deg.degraded && !deg.committed && !deg.clean && fs::read_to_string(tmp.0.join("clean.py"))? == "val = 1\n");

    lk(&events).clear(); *lk(&ty_panic) = true;
    assert!(catch_unwind(AssertUnwindSafe(|| {
      let _ = sess.validate_edit_inner(Path::new("clean.py"), Some(&[HunkEdit { old_text: "1".into(), new_text: "3".into(), occurrence: None }]), None, true, false, Some(&|| panic!("boom")));
    })).is_err());
    *lk(&ty_panic) = false;
    assert!(wait_log(&|lg| lg.iter().any(|(t, m, v, _)| *t == ToolId::Ruff && m == "textDocument/didChange" && v.unwrap_or(0) >= 3) && lg.iter().any(|(t, m, v, _)| *t == ToolId::Ty && m == "textDocument/didChange" && v.unwrap_or(0) >= 3)));

    let cf = sess.validate_edit(Path::new("clean.py"), Some(&[HunkEdit { old_text: "1".into(), new_text: "'BREAK_DEP'".into(), occurrence: None }]), None, false, true)?;
    assert_eq!((cf.introduced_error_count, cf.introduced_diagnostics[0].file.as_str()), (1, "dep.py"));

    fs::write(tmp.0.join("fixme.py"), "x = 'FIX_RUFF TY_ONLY_ERR'\n")?;
    let _ = sess.get_diagnostics(Some(Path::new("fixme.py")))?;
    lk(&events).clear();
    let fx = sess.apply_safe_fixes(Path::new("fixme.py"), true)?;
    assert!(fx.changed && fx.remaining_diagnostics.iter().any(|d| d.source == "ty" && d.code.as_deref() == Some("TY01")));
    assert!(wait_log(&|lg| lg.iter().any(|(t, m, _, _)| *t == ToolId::Ty && m == "textDocument/didChange") && lg.iter().any(|(t, m, _, _)| *t == ToolId::Ty && m == "textDocument/didSave")));

    fs::write(tmp.0.join("sym.py"), "EMPTY_TY = 1\n")?;
    assert_eq!(sess.inspect_symbol(Path::new("sym.py"), OneBasedLine::new(1).ok_or("l1")?, Some("EMPTY_TY"), 0, None, false, 5, None)?.hover.as_deref(), Some("hover-from-ruff"));

    fs::write(tmp.0.join("scan.py"), "v = 10\n")?;
    let scan_uri = sess.res_file(&sess.active_workspace(), Path::new("scan.py"))?.file_uri().to_owned();
    let _ = sess.get_diagnostics(Some(Path::new("scan.py")))?;
    sess.scan_once(); lk(&events).clear();
    let _ = sess.validate_edit_inner(Path::new("scan.py"), Some(&[HunkEdit { old_text: "10".into(), new_text: "20".into(), occurrence: None }]), None, false, false, Some(&|| {
      fs::write(tmp.0.join("scan.py"), "v = 999\n").map_err(|e| KvorError::Io(PathBuf::new(), e))?;
      sess.scan_once();
      assert_eq!(lk(&sess.inner.overlay).get_truth(&scan_uri).as_ref().map(TextBuffer::as_str), Some("v = 10\n"));
      Ok(())
    }))?;
    lk(&events).clear(); sess.scan_once();
    assert_eq!(lk(&sess.inner.overlay).get_truth(&scan_uri).as_ref().map(TextBuffer::as_str), Some("v = 999\n"));
    assert!(wait_log(&|lg| lg.iter().any(|(t, m, _, _)| *t == ToolId::Ruff && m == "workspace/didChangeWatchedFiles") && lg.iter().any(|(t, m, _, _)| *t == ToolId::Ty && m == "workspace/didChangeWatchedFiles")));
    sess.shutdown();

    fs::write(tmp.0.join("lib.rs"), "pub fn f() {}\n")?; fs::write(tmp.0.join("Main.go"), "package main\n")?;
    let pool2 = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, Arc::clone(&spawner), 1 << 20)?.with_max_lsp_procs(2).with_idle_ttl(Duration::from_millis(30))
      .with_trust_policy(TrustPolicy::for_cli_root(&tmp.0)?);
    let no_wait = CallOptions { workspace: None, wait_ready_ms: Some(0) };
    let _ = pool2.get_diagnostics_with(None, Some(Path::new("clean.py")), no_wait)?;
    let rs_rep = pool2.get_diagnostics_with(None, Some(Path::new("lib.rs")), no_wait)?.0;
    assert!(rs_rep.checked_files == 1 && rs_rep.skipped_untrusted.is_empty(), "trusted ws must run rust-analyzer");
    assert!(lk(&pool2.inner.servers).keys().any(|(t, _)| *t == ToolId::RustAnalyzer));
    thread::sleep(Duration::from_millis(10));
    let _ = pool2.get_diagnostics_with(None, Some(Path::new("Main.go")), no_wait)?;
    assert!(lk(&pool2.inner.servers).keys().any(|(t, _)| *t == ToolId::RustAnalyzer), "weight-2 RustAnalyzer must survive slot pressure over weight-1 Python servers");
    assert!(!lk(&pool2.inner.servers).keys().any(|(t, _)| matches!(t, ToolId::Ruff | ToolId::Ty)));

    thread::sleep(Duration::from_millis(35));
    pool2.scan_once();
    assert_eq!(pool2.active_server_count(), 0);
    lk(&events).clear();
    let _ = pool2.get_diagnostics_with(None, Some(Path::new("Main.go")), no_wait)?;
    assert!(wait_log(&|lg| lg.iter().any(|(t, m, _, _)| *t == ToolId::Gopls && m == "textDocument/didOpen")));
    pool2.shutdown();

    let pool1 = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, Arc::clone(&spawner), 1 << 20)?.with_max_lsp_procs(1);
    assert_eq!(pool1.get_diagnostics(Some(Path::new("app.py")))?.0.diagnostics[0].source, "ruff+ty");
    assert_eq!(pool1.active_server_count(), 1);
    assert!(pool1.validate_edit(Path::new("clean.py"), Some(&[HunkEdit { old_text: "1".into(), new_text: "42".into(), occurrence: None }]), None, true, false)?.committed);
    assert!(pool1.active_server_count() <= 1);
    pool1.shutdown();

    for idx in 0..5 {
      let sub = tmp.0.join(format!("svc_{idx}"));
      fs::create_dir_all(&sub)?;
      fs::write(sub.join("go.mod"), format!("module svc_{idx}\n"))?;
      fs::write(sub.join("main.go"), "package main\n")?;
    }
    let multi_sub = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, spawner, 1 << 20)?.with_max_lsp_procs(2);
    let (dir_rep, is_dir) = multi_sub.get_diagnostics(None)?;
    assert!(is_dir && dir_rep.checked_files >= 5 && multi_sub.active_server_count() <= 2);
    multi_sub.shutdown();
    Ok(())
  }

  /// Minimal LSP peer: answers `initialize`, pull diagnostics (empty) and `shutdown`.
  fn quiet_mock_handle(tool: ToolId, subroot: &Path, root_uri: &str) -> Result<LspServerHandle, KvorError> {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let Some(id) = m.get("id").cloned() else { continue };
        let result = match m.get("method").and_then(JsonValue::as_str).unwrap_or("") {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"codeActionProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
          "textDocument/codeAction" => JsonValue::Array(Vec::new()),
          "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, result), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root_uri, subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn trust_gate_blocks_gated_spawns_even_with_custom_spawner_and_revokes_on_reload() -> Result<(), Box<dyn std::error::Error>> {
    let spawn_calls: Arc<Mutex<Vec<ToolId>>> = Arc::new(Mutex::new(Vec::new()));
    let spawn_log = Arc::clone(&spawn_calls);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root_uri| {
      lk(&spawn_log).push(tool);
      quiet_mock_handle(tool, subroot, root_uri)
    });
    let tmp = Tmp::new("trust")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws.join("a.py"), "x = 1\n")?;
    let gated_spawns = |log: &Mutex<Vec<ToolId>>| lk(log).iter().filter(|t| t.executes_repo_code()).count();

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?.with_trust_policy(TrustPolicy::untrusted());
    let (dir_rep, is_dir) = sess.get_diagnostics(None)?;
    assert!(is_dir && !dir_rep.degraded);
    assert_eq!((dir_rep.checked_files, dir_rep.skipped_files), (1, 1));
    assert_eq!(dir_rep.skipped_untrusted, vec!["rust-analyzer"]);
    assert!(lk(&spawn_calls).contains(&ToolId::Ruff) && lk(&spawn_calls).contains(&ToolId::Ty));

    let (file_rep, _) = sess.get_diagnostics(Some(Path::new("lib.rs")))?;
    assert_eq!((file_rep.checked_files, file_rep.skipped_files, file_rep.skipped_untrusted.as_slice()), (0, 1, &["rust-analyzer"][..]));

    let edit = [HunkEdit { old_text: "f()".into(), new_text: "g()".into(), occurrence: None }];
    let ve = sess.validate_edit(Path::new("lib.rs"), Some(&edit), None, true, false)?;
    assert!(!ve.clean && !ve.committed && !ve.degraded && ve.validated_by.is_empty() && ve.is_unvalidated_untrusted());
    assert_eq!(fs::read_to_string(ws.join("lib.rs"))?, "pub fn f() {}\n");

    let fx = sess.apply_safe_fixes(Path::new("lib.rs"), true)?;
    assert!(!fx.changed && fx.skipped_untrusted == vec!["rust-analyzer"]);
    let sym = sess.inspect_symbol(Path::new("lib.rs"), OneBasedLine::new(1).ok_or("l1")?, Some("f"), 0, None, true, 5, None)?;
    assert!(sym.hover.is_none() && sym.skipped_untrusted == vec!["rust-analyzer"]);

    let ws_canon = sess.active_workspace();
    assert!(matches!(sess.inner.acquire_lsp(&ws_canon, &ws_canon, ToolId::RustAnalyzer, "rs", &[], None), Err(KvorError::Untrusted { tool: "rust-analyzer" })));
    assert_eq!(gated_spawns(&spawn_calls), 0, "no gated server may reach the spawner while untrusted");
    sess.shutdown();

    let kvor_dir = tmp.0.join("home").join(".kvor");
    fs::create_dir_all(tmp.0.join("home"))?;
    crate::trust::write_store(&kvor_dir, &[ws_canon.to_str().ok_or("utf8")?.to_owned()])?;
    let trusted = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?.with_trust_store_dir(kvor_dir.clone());
    let (rs_rep, _) = trusted.get_diagnostics(Some(Path::new("lib.rs")))?;
    assert!(rs_rep.checked_files == 1 && rs_rep.skipped_untrusted.is_empty());
    assert_eq!(gated_spawns(&spawn_calls), 1);
    let ok_edit = trusted.validate_edit(Path::new("lib.rs"), Some(&edit), None, false, false)?;
    assert!(ok_edit.clean && ok_edit.validated_by == vec!["rust-analyzer"] && !ok_edit.is_unvalidated_untrusted());

    crate::trust::write_store(&kvor_dir, &[])?;
    let _ = trusted.set_workspace(&ws_canon)?;
    assert!(!lk(&trusted.inner.servers).keys().any(|(t, _)| t.executes_repo_code()), "revoked trust must shut down gated servers");
    assert_eq!(trusted.get_diagnostics(Some(Path::new("lib.rs")))?.0.skipped_files, 1);
    assert_eq!(gated_spawns(&spawn_calls), 1);
    trusted.shutdown();
    Ok(())
  }

  #[test]
  fn eviction_prefers_entries_outside_pending_groups_but_keeps_the_cap() -> Result<(), Box<dyn std::error::Error>> {
    let entry = |tool: ToolId, dir: &str, idle_secs: u64| -> Result<(RouteKey, PoolEntry), KvorError> {
      let subroot = std::env::temp_dir().join(dir);
      let handle = Arc::new(quiet_mock_handle(tool, &subroot, "file:///m")?);
      let last_used = Instant::now().checked_sub(Duration::from_secs(idle_secs)).unwrap_or_else(Instant::now);
      Ok(((tool, subroot.clone()), PoolEntry { handle, workspace_root: subroot, last_used }))
    };
    let (pending_old, idle_new, own) = (entry(ToolId::Ruff, "pending", 50)?, entry(ToolId::Ty, "idle", 5)?, entry(ToolId::Gopls, "own", 1)?);
    let (pending_key, idle_key, own_key) = (pending_old.0.clone(), idle_new.0.clone(), own.0.clone());
    let mut map: HashMap<RouteKey, PoolEntry> = [pending_old, idle_new, own].into_iter().collect();
    let mut dropped = Vec::new();

    evict_lru_locked(&mut map, 2, std::slice::from_ref(&own_key), std::slice::from_ref(&pending_key), EvictionRegime::SlotPressure, &HashMap::new(), &mut dropped);
    assert!(map.contains_key(&pending_key) && map.contains_key(&own_key) && !map.contains_key(&idle_key), "a pending group's warm server must outlive a higher-score idle one");

    evict_lru_locked(&mut map, 1, std::slice::from_ref(&own_key), std::slice::from_ref(&pending_key), EvictionRegime::SlotPressure, &HashMap::new(), &mut dropped);
    assert_eq!(map.len(), 1, "fallback pass must still enforce the pool cap");
    assert!(map.contains_key(&own_key));
    drop(dropped);
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice1_stateless_paths_readiness_and_read_only() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;
    use kvor_json::rpc_request;
    let tmp = Tmp::new("p5")?;
    let ws1 = tmp.0.join("ws1");
    let ws2 = tmp.0.join("ws2");
    let outside = tmp.0.join("outside_secret");
    fs::create_dir_all(ws1.join("src"))?;
    fs::create_dir_all(ws2.join("src"))?;
    fs::create_dir_all(&outside)?;
    fs::write(ws1.join("a.json"), "{\"v\":1}\n")?;
    fs::write(ws1.join("README.md"), "# docs\n")?;
    fs::write(ws1.join(".env"), "K=1\n")?;
    fs::write(ws1.join("src/lib.rs"), "pub fn r1() {}\n")?;
    fs::write(ws2.join("b.json"), "{\"v\":2}\n")?;
    fs::write(ws2.join("src/lib.rs"), "pub fn r2() {}\n")?;
    fs::write(ws2.join("app.py"), "x = 1\n")?;
    fs::write(outside.join("leak.json"), "{}\n")?;

    // Symlink inside ws1 pointing to ws2 (sibling allowed root) must fail closed.
    let sym_to_ws2 = ws1.join("link_ws2");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&sym_to_ws2).arg(&ws2).output().is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&ws2, &sym_to_ws2).is_ok();

    let allowed = AllowedRoots::new([&ws1, &ws2])?;
    let ws1_c = allowed.validate_workspace_dir(&ws1)?;
    let ws2_c = allowed.validate_workspace_dir(&ws2)?;

    // Progress-emitting mock spawner: Ty ends after 80ms, RustAnalyzer never sends end, Tvek has 0ms progress.
    let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if meth == "initialized" && matches!(tool, ToolId::Ty | ToolId::RustAnalyzer) {
            let _ = write_content_length_frame(&mut sw, &rpc_request(88, "window/workDoneProgress/create", obj([("token", "idx".into())])), &mut wb);
            let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "idx".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
            if tool == ToolId::Ty {
              let mut sw2 = ChW(sw.get_ref().0.clone());
              thread::spawn(move || {
                thread::sleep(Duration::from_millis(80));
                let mut b2 = Vec::new();
                let _ = write_content_length_frame(&mut sw2, &rpc_notification("$/progress", obj([("token", "idx".into()), ("value", obj([("kind", "end".into())]))])), &mut b2);
              });
            }
          }
          let Some(id) = m.get("id").cloned() else { continue };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"codeActionProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
            "textDocument/hover" => obj([("contents", "ok".into())]),
            "textDocument/codeAction" => JsonValue::Array(Vec::new()),
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let sess = WorkspaceSession::with_spawner(allowed, &ws1, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws2)?);

    // Item A: concurrent stateless calls on ws1 and ws2 never mutate active_workspace.
    let (s_a, s_b) = (&sess, &sess);
    let (w1, w2) = (&ws1_c, &ws2_c);
    thread::scope(|sc| {
      let t1 = sc.spawn(move || {
        for _ in 0..4 {
          let rep = s_a.get_diagnostics_with(None, Some(Path::new("a.json")), CallOptions { workspace: Some(w1), wait_ready_ms: None })?.0;
          assert_eq!(Path::new(&rep.workspace), w1.as_path());
        }
        Ok::<(), KvorError>(())
      });
      let t2 = sc.spawn(move || {
        for _ in 0..4 {
          let rep = s_b.get_diagnostics_with(None, Some(&w2.join("b.json")), CallOptions::default())?.0;
          assert_eq!(Path::new(&rep.workspace), w2.as_path());
        }
        Ok::<(), KvorError>(())
      });
      t1.join().map_err(|_| "t1")??;
      t2.join().map_err(|_| "t2")??;
      Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(sess.active_workspace(), ws1_c);

    // Explicit workspace rejects target in sibling root; relative workspace escape fails closed.
    assert!(matches!(
      sess.resolve_call_workspace(Some(&ws1_c), &[&ws2_c.join("b.json")]),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));
    assert!(matches!(
      sess.resolve_call_workspace(Some(Path::new("../../outside_secret")), &[]),
      Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))
    ));
    if linked {
      assert!(matches!(
        sess.get_diagnostics_with(None, Some(&ws1_c.join("link_ws2/b.json")), CallOptions::default()),
        Err(KvorError::Path(PathError::OutsideWorkspace(_)))
      ));
      assert!(matches!(
        sess.get_diagnostics_with(None, Some(&sym_to_ws2.join("b.json")), CallOptions { workspace: Some(&ws1), wait_ready_ms: None }),
        Err(KvorError::Path(PathError::OutsideWorkspace(_)))
      ));
      assert!(matches!(
        sess.get_diagnostics_with(None, Some(&sym_to_ws2.join("b.json")), CallOptions::default()),
        Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
      ));
    }

    // Item B: paths[] skips unsupported README.md after confinement, fails on .env, rejects mixed workspaces.
    let (batch_rep, is_dir) = sess.get_diagnostics_with(
      Some(&[PathBuf::from("README.md"), PathBuf::from("a.json"), PathBuf::from("src/lib.rs")]),
      None,
      CallOptions::default(),
    )?;
    assert!(!is_dir && batch_rep.checked_files == 1 && batch_rep.skipped_files == 2);
    assert_eq!(batch_rep.skipped_untrusted, vec!["rust-analyzer"]);
    assert_eq!(batch_rep.server_status, vec![
      ServerStatus { tool: "tvek", state: ServerState::Ready },
      ServerStatus { tool: "rust-analyzer", state: ServerState::UntrustedSkipped },
    ]);
    assert!(matches!(
      sess.get_diagnostics_with(Some(&[PathBuf::from("README.md"), PathBuf::from(".env")]), None, CallOptions::default()),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics_with(Some(&[PathBuf::from("a.json"), ws2_c.join("b.json")]), None, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));

    // Item C: Ty completes indexing within wait_ready_ms=1500 -> Ready; RustAnalyzer never ends -> Indexing at wait_ready_ms=100.
    let (py_rep, _) = sess.get_diagnostics_with(None, Some(&ws2_c.join("app.py")), CallOptions { workspace: None, wait_ready_ms: Some(1500) })?;
    assert_eq!(py_rep.server_status, vec![
      ServerStatus { tool: "ruff", state: ServerState::Ready },
      ServerStatus { tool: "ty", state: ServerState::Ready },
    ]);
    let t_ra = Instant::now();
    let (rs_rep, _) = sess.get_diagnostics_with(None, Some(&ws2_c.join("src/lib.rs")), CallOptions { workspace: None, wait_ready_ms: Some(100) })?;
    assert!(t_ra.elapsed() < Duration::from_millis(600));
    assert_eq!(rs_rep.server_status, vec![ServerStatus { tool: "rust-analyzer", state: ServerState::Indexing }]);

    // Item G: read_only sink guard rejects apply_safe_fixes and validate_edit(write_if_clean: true), allows dry-run.
    let ro_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, spawner, 1 << 20)?.with_read_only(true);
    assert!(matches!(ro_sess.apply_safe_fixes(Path::new("a.json"), true), Err(KvorError::ReadOnly)));
    assert!(matches!(ro_sess.validate_edit(Path::new("a.json"), None, Some("{\"v\":9}\n"), true, false), Err(KvorError::ReadOnly)));
    let dry = ro_sess.validate_edit(Path::new("a.json"), None, Some("{\"v\":9}\n"), false, false)?;
    assert!(dry.clean && !dry.committed && fs::read_to_string(ws1.join("a.json"))? == "{\"v\":1}\n");
    assert_eq!(dry.server_status, vec![ServerStatus { tool: "tvek", state: ServerState::Ready }]);
    ro_sess.shutdown();
    sess.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice2_multifile_validate_edit_atomicity_locks_and_rollback() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::rpc_notification;
    type MultiEv = (ToolId, String, Option<i64>, String);
    let events: Arc<Mutex<Vec<MultiEv>>> = Arc::new(Mutex::new(Vec::new()));
    let ty_indexing = Arc::new(Mutex::new(false));
    let ty_degraded = Arc::new(Mutex::new(false));
    let (ev_s, idx_s, deg_s) = (Arc::clone(&events), Arc::clone(&ty_indexing), Arc::clone(&ty_degraded));

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(128), mpsc::sync_channel(128));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let (lg, idxf, degf, wsc) = (Arc::clone(&ev_s), Arc::clone(&idx_s), Arc::clone(&deg_s), ws.to_path_buf());
      thread::spawn(move || {
        let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if let Some(p) = m.get("params") {
            let td = p.get("textDocument");
            let uri = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
            let ver = td.and_then(|d| d.get("version")).and_then(JsonValue::as_i64);
            if let Some(t) = td.and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str) {
              docs.insert(norm_uri(uri), t.to_owned());
            }
            if matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didClose" | "textDocument/didSave") {
              lk(&lg).push((tool, meth.clone(), ver, norm_uri(uri)));
            }
          }
          if meth == "initialized" && tool == ToolId::Ty && *lk(&idxf) {
            let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "ty-idx".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
          }
          let Some(id) = m.get("id").cloned() else { continue };
          let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
          let norm = norm_uri(uri);
          let txt = docs.get(&norm).cloned().unwrap_or_default();
          let rng = obj([("start", obj([("line", 0.into()), ("character", 0.into())])), ("end", obj([("line", 0.into()), ("character", 3.into())]))]);
          let a_u = norm_uri(&path_to_file_uri(&wsc.join("a.py")).unwrap_or_default());
          let b_u = norm_uri(&path_to_file_uri(&wsc.join("b.py")).unwrap_or_default());
          let sig_mismatch = |u: &str| {
            let a_txt = docs.get(&a_u).cloned().or_else(|| fs::read_to_string(wsc.join("a.py")).ok()).unwrap_or_default();
            let b_txt = docs.get(&b_u).cloned().or_else(|| fs::read_to_string(wsc.join("b.py")).ok()).unwrap_or_default();
            tool == ToolId::Ty && u == b_u && a_txt.contains("def f(x, y):") != b_txt.contains("f(1, 2)")
          };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true}}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => {
              if tool == ToolId::Ty && *lk(&degf) {
                return;
              }
              let mut items = Vec::new();
              if sig_mismatch(&norm) {
                items.push(obj([("range", rng.clone()), ("severity", 1.into()), ("code", "TY_SIG".into()), ("message", "arg count mismatch".into())]));
              }
              if txt.contains("ERR_MARK") {
                items.push(obj([("range", rng), ("severity", 1.into()), ("code", "E_MARK".into()), ("message", "forced err".into())]));
              }
              obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
            }
            "workspace/diagnostic" => {
              let mut ws_items = Vec::new();
              if sig_mismatch(&b_u) {
                ws_items.push(obj([
                  ("kind", "full".into()),
                  ("uri", b_u.clone().into()),
                  ("items", JsonValue::Array(vec![obj([("range", rng), ("severity", 1.into()), ("code", "TY_SIG".into()), ("message", "arg count mismatch".into())])])),
                ]));
              }
              obj([("items", JsonValue::Array(ws_items))])
            }
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let tmp = Tmp::new("p5d")?;
    let (ws1, ws2, outside) = (tmp.0.join("ws1"), tmp.0.join("ws2"), tmp.0.join("outside"));
    fs::create_dir_all(&ws1)?;
    fs::create_dir_all(&ws2)?;
    fs::create_dir_all(&outside)?;
    fs::write(ws1.join("a.py"), "def f(x): return x\n")?;
    fs::write(ws1.join("b.py"), "v = f(1)\n")?;
    fs::write(ws1.join(".env"), "SECRET=1\n")?;
    fs::write(ws1.join("lib.rs"), "pub fn r() {}\n")?;
    fs::write(ws2.join("other.py"), "z = 1\n")?;
    fs::write(outside.join("leak.py"), "q = 1\n")?;

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, Arc::clone(&spawner), 1 << 20)?;

    // 1. Validation/confinement rejections before locks/LSP
    let edit_a = FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(x, y): return x + y\n".into()) };
    let edit_b = FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("v = f(1, 2)\n".into()) };
    assert!(matches!(sess.validate_edits_with(&[], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    assert!(matches!(sess.validate_edits_with(&vec![edit_a.clone(); 9], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    let over_128 = vec![
      FileEditRequest { file: PathBuf::from("a.py"), edits: Some(vec![HunkEdit { old_text: "x".into(), new_text: "x".into(), occurrence: None }; 65]), full_content: None },
      FileEditRequest { file: PathBuf::from("b.py"), edits: Some(vec![HunkEdit { old_text: "f".into(), new_text: "f".into(), occurrence: None }; 64]), full_content: None },
    ];
    assert!(matches!(sess.validate_edits_with(&over_128, false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    let over_120_lines = (0..121).map(|i| format!("v{i} = {i}")).collect::<Vec<_>>().join("\n");
    assert!(matches!(sess.validate_edits_with(&[FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some(over_120_lines) }], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    // Duplicate paths (./a.py vs a.py, and Windows case variants for new files)
    assert!(matches!(sess.validate_edits_with(&[edit_a.clone(), FileEditRequest { file: PathBuf::from("./a.py"), edits: None, full_content: Some("x = 1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    if cfg!(windows) {
      assert!(matches!(sess.validate_edits_with(&[
        FileEditRequest { file: PathBuf::from("DUP_NEW.py"), edits: None, full_content: Some("x = 1\n".into()) },
        FileEditRequest { file: PathBuf::from("dup_new.py"), edits: None, full_content: Some("x = 2\n".into()) },
      ], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
    }
    // Secret & cross-workspace escapes
    assert!(matches!(sess.validate_edits_with(&[edit_a.clone(), FileEditRequest { file: PathBuf::from(".env"), edits: None, full_content: Some("X=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
    assert!(matches!(sess.validate_edits_with(&[edit_a.clone(), FileEditRequest { file: ws2.join("other.py"), edits: None, full_content: Some("z = 2\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
    assert!(matches!(sess.validate_edits_with(&[edit_a.clone(), FileEditRequest { file: outside.join("leak.py"), edits: None, full_content: Some("q = 2\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));

    // 2. Single-file fails cross-signature change, while multi-file validates clean and commits both atomically!
    let single_fail = sess.validate_edit(Path::new("a.py"), None, Some("def f(x, y): return x + y\n"), true, true)?;
    assert!(!single_fail.clean && !single_fail.committed && fs::read_to_string(ws1.join("a.py"))? == "def f(x): return x\n");

    let multi_ok = sess.validate_edits_with(&[edit_b.clone(), edit_a.clone()], true, false, CallOptions::default())?;
    assert!(multi_ok.clean && multi_ok.committed && !multi_ok.degraded && multi_ok.introduced_error_count == 0);
    assert_eq!(multi_ok.files, vec!["a.py", "b.py"]);
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");
    assert_eq!(fs::read_to_string(ws1.join("b.py"))?, "v = f(1, 2)\n");

    // 3. Error in file B refuses commit on BOTH A and B, and rolls back overlays (v+2)
    lk(&events).clear();
    let bad_b = FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("v = f(1, 2) # ERR_MARK\n".into()) };
    let good_a = FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(x, y): return x + y + 1\n".into()) };
    let bad_rep = sess.validate_edits_with(&[good_a.clone(), bad_b], true, false, CallOptions::default())?;
    assert!(!bad_rep.clean && !bad_rep.committed && bad_rep.introduced_error_count >= 1);
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");
    assert_eq!(fs::read_to_string(ws1.join("b.py"))?, "v = f(1, 2)\n");
    assert!(lk(&events).iter().any(|(t, m, _, u)| *t == ToolId::Ty && m == "textDocument/didChange" && u.ends_with("/a.py")));

    // 4. Indexing / Degraded / UntrustedSkipped refuses commit on ALL files
    *lk(&ty_indexing) = true;
    let idx_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, Arc::clone(&spawner), 1 << 20)?;
    let idx_rep = idx_sess.validate_edits_with(&[good_a.clone(), edit_b.clone()], true, false, CallOptions { workspace: None, wait_ready_ms: Some(0) })?;
    assert!(idx_rep.clean && !idx_rep.committed);
    assert!(idx_rep.server_status.iter().any(|s| s.tool == "ty" && s.state == ServerState::Indexing));
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");
    *lk(&ty_indexing) = false;
    idx_sess.shutdown();

    *lk(&ty_degraded) = true;
    let deg_rep = sess.validate_edits_with(&[good_a.clone(), edit_b.clone()], true, false, CallOptions::default())?;
    assert!(deg_rep.degraded && !deg_rep.clean && !deg_rep.committed);
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");
    *lk(&ty_degraded) = false;

    // UntrustedSkipped alongside Ready file blocks commit
    let rs_edit = FileEditRequest { file: PathBuf::from("lib.rs"), edits: None, full_content: Some("pub fn r2() {}\n".into()) };
    let ut_rep = sess.validate_edits_with(&[good_a.clone(), rs_edit], true, false, CallOptions::default())?;
    assert!(!ut_rep.clean && !ut_rep.committed && ut_rep.skipped_untrusted == vec!["rust-analyzer"]);
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");

    // 5. External modification between validation and commit -> EditConflict + no temp leftovers
    let toctou = sess.validate_edits_inner_with(
      &[good_a.clone(), FileEditRequest { file: PathBuf::from("new_c.py"), edits: None, full_content: Some("c = 1\n".into()) }],
      true,
      false,
      false,
      Some(&|| {
        fs::write(ws1.join("a.py"), "def f(x, y): return x + y # ext\n").map_err(|e| KvorError::Io(PathBuf::new(), e))
      }),
      None,
      CallOptions::default(),
    );
    assert!(matches!(toctou, Err(KvorError::EditConflict(_))));
    assert!(!ws1.join("new_c.py").exists());
    assert!(!fs::read_dir(&ws1)?.flatten().any(|e| e.file_name().to_string_lossy().starts_with(".kvor-tmp-")));
    fs::write(ws1.join("a.py"), "def f(x, y): return x + y\n")?;

    // 6. Injected rename failure on file 2 -> rolls back file 1 and returns PartialCommit
    let part = sess.validate_edits_inner_with(
      &[good_a.clone(), FileEditRequest { file: PathBuf::from("new_d.py"), edits: None, full_content: Some("d = 1\n".into()) }],
      true,
      false,
      false,
      None,
      Some(&|idx, _| if idx == 1 { Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected")) } else { Ok(()) }),
      CallOptions::default(),
    );
    match part {
      Err(KvorError::PartialCommit { committed, rolled_back, failed, .. }) => {
        assert_eq!(committed, Vec::<String>::new());
        assert_eq!(rolled_back, vec!["a.py"]);
        assert_eq!(failed, vec!["new_d.py"]);
      }
      other => return Err(format!("expected PartialCommit, got {other:?}").into()),
    }
    assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(x, y): return x + y\n");
    assert!(!ws1.join("new_d.py").exists());
    assert!(!fs::read_dir(&ws1)?.flatten().any(|e| e.file_name().to_string_lossy().starts_with(".kvor-tmp-")));

    // 7. Panic mid-validation rolls back overlays (Restore + CloseNew) and releases URI locks
    lk(&events).clear();
    let pan = catch_unwind(AssertUnwindSafe(|| {
      let _ = sess.validate_edits_inner_with(
        &[good_a.clone(), FileEditRequest { file: PathBuf::from("new_p.py"), edits: None, full_content: Some("p = 1\n".into()) }],
        true,
        false,
        false,
        Some(&|| panic!("boom")),
        None,
        CallOptions::default(),
      );
    }));
    assert!(pan.is_err());
    assert!(!ws1.join("new_p.py").exists());
    assert!(lk(&events).iter().any(|(_, m, _, u)| m == "textDocument/didClose" && u.ends_with("/new_p.py")));
    assert!(sess.validate_edits_with(std::slice::from_ref(&good_a), false, false, CallOptions::default())?.clean);

    // 8. Concurrent inverted-order calls ([a, b] vs [b, a]) complete without deadlock
    thread::scope(|sc| {
      let s_ref = &sess;
      let j1 = sc.spawn(move || {
        for _ in 0..4 {
          let r = s_ref.validate_edits_with(&[
            FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(x, y): return x + y\n".into()) },
            FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("v = f(1, 2)\n".into()) },
          ], false, false, CallOptions::default())?;
          assert!(r.clean);
        }
        Ok::<(), KvorError>(())
      });
      let j2 = sc.spawn(move || {
        for _ in 0..4 {
          let r = s_ref.validate_edits_with(&[
            FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("v = f(1, 2)\n".into()) },
            FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(x, y): return x + y\n".into()) },
          ], false, false, CallOptions::default())?;
          assert!(r.clean);
        }
        Ok::<(), KvorError>(())
      });
      assert!(matches!(j1.join(), Ok(Ok(()))));
      assert!(matches!(j2.join(), Ok(Ok(()))));
    });

    // 9. Pool-cap fallback (max_lsp_procs: 1) & read-only enforcement
    let pool1 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, Arc::clone(&spawner), 1 << 20)?.with_max_lsp_procs(1);
    let p1_rep = pool1.validate_edits_with(&[good_a.clone(), edit_b.clone()], true, false, CallOptions::default())?;
    assert!(p1_rep.clean && p1_rep.committed && pool1.active_server_count() <= 1);
    pool1.shutdown();

    let ro = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, spawner, 1 << 20)?.with_read_only(true);
    assert!(matches!(ro.validate_edits_with(std::slice::from_ref(&good_a), true, false, CallOptions::default()), Err(KvorError::ReadOnly)));
    let ro_dry = ro.validate_edits_with(&[good_a], false, false, CallOptions::default())?;
    assert!(ro_dry.clean && !ro_dry.committed);
    ro.shutdown();
    sess.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice2_file_outline_and_include_callers_confinement() -> Result<(), Box<dyn std::error::Error>> {
    let call_log: Arc<Mutex<Vec<(ToolId, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let clog_s = Arc::clone(&call_log);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let (lg, wsc) = (Arc::clone(&clog_s), ws.to_path_buf());
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if !meth.is_empty() && !matches!(meth.as_str(), "initialize" | "initialized" | "shutdown" | "exit") {
            lk(&lg).push((tool, meth.clone()));
          }
          let Some(id) = m.get("id").cloned() else { continue };
          let rng = |l: u32, el: u32| obj([
            ("start", obj([("line", l.into()), ("character", 0.into())])),
            ("end", obj([("line", el.into()), ("character", 4.into())])),
          ]);
          let res = match meth.as_str() {
            "initialize" => {
              let cap_json = if tool == ToolId::Ty {
                r#"{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"documentSymbolProvider":false,"callHierarchyProvider":true}}"#
              } else {
                r#"{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true,"documentSymbolProvider":true,"callHierarchyProvider":false}}"#
              };
              parse_json(cap_json).unwrap_or(JsonValue::Null)
            }
            "textDocument/documentSymbol" => JsonValue::Array(vec![
              obj([
                ("name", "Svc".into()),
                ("kind", 5.into()),
                ("range", rng(0, 4)),
                ("selectionRange", rng(0, 0)),
                ("children", JsonValue::Array(vec![
                  obj([("name", "run".into()), ("kind", 6.into()), ("range", rng(1, 3)), ("selectionRange", rng(1, 1))]),
                  obj([("name", "stop".into()), ("kind", 6.into()), ("range", rng(3, 4)), ("selectionRange", rng(3, 3))]),
                ])),
              ]),
            ]),
            "textDocument/hover" => obj([("contents", "fn run()".into())]),
            "textDocument/definition" | "textDocument/references" => JsonValue::Array(Vec::new()),
            "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
              ("name", "run".into()),
              ("kind", 6.into()),
              ("uri", path_to_file_uri(&wsc.join("app.py")).unwrap_or_default().into()),
              ("range", rng(1, 3)),
              ("selectionRange", rng(1, 1)),
              ("data", obj([("opaque_id", 42.into())])),
            ])]),
            "callHierarchy/incomingCalls" => {
              assert_eq!(m.get("params").and_then(|p| p.get("item")).and_then(|i| i.get("data")).and_then(|d| d.get("opaque_id")).and_then(JsonValue::as_i64), Some(42));
              let mut calls = vec![
                // Out-of-workspace / stdlib / secret URIs must be stripped!
                obj([("from", obj([("name", "stdlib_fn".into()), ("kind", 12.into()), ("uri", "file:///usr/lib/python/os.py".into()), ("range", rng(0, 1)), ("selectionRange", rng(0, 0))])), ("fromRanges", JsonValue::Array(Vec::new()))]),
                obj([("from", obj([("name", "env_fn".into()), ("kind", 12.into()), ("uri", path_to_file_uri(&wsc.join(".env")).unwrap_or_default().into()), ("range", rng(0, 1)), ("selectionRange", rng(0, 0))])), ("fromRanges", JsonValue::Array(Vec::new()))]),
                obj([("from", obj([("name", "prod_caller".into()), ("kind", 12.into()), ("uri", path_to_file_uri(&wsc.join("app.py")).unwrap_or_default().into()), ("range", rng(0, 4)), ("selectionRange", rng(2, 2))])), ("fromRanges", JsonValue::Array(vec![rng(3, 3)]))]),
              ];
              let test_u = path_to_file_uri(&wsc.join("tests/test_app.py")).unwrap_or_default();
              for k in 0..16_u32 {
                calls.push(obj([
                  ("from", obj([("name", format!("test_caller_{k}").into()), ("kind", 12.into()), ("uri", test_u.as_str().into()), ("range", rng(k, k)), ("selectionRange", rng(k, k))])),
                  ("fromRanges", JsonValue::Array(Vec::new())),
                ]));
              }
              JsonValue::Array(calls)
            }
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let tmp = Tmp::new("p5e")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(ws.join("tests"))?;
    fs::write(ws.join("app.py"), "class Svc:\n  def run(self): pass\n  def stop(self): pass\n  def call(self): self.run()\n")?;
    fs::write(ws.join("tests/test_app.py"), (0..20).map(|i| format!("def test_{i}(): pass")).collect::<Vec<_>>().join("\n"))?;
    fs::write(ws.join(".env"), "SECRET=1\n")?;
    fs::write(ws.join("lib.rs"), "pub fn f() {}\n")?;

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted())
      .with_read_only(true);

    // 1. file_outline: Ty lacks documentSymbolProvider -> falls back to Ruff; truncated at max_symbols=2; works in read-only
    let out = sess.file_outline_with(Path::new("app.py"), 2, CallOptions::default())?;
    assert!(out.outline_supported && out.truncated && out.total_symbols == 3 && out.symbols.len() == 2);
    assert_eq!((out.symbols[0].name.as_str(), out.symbols[0].kind, out.symbols[0].start_line, out.symbols[0].end_line, out.symbols[0].container.as_deref()), ("Svc", "class", 1, 5, None));
    assert_eq!((out.symbols[1].name.as_str(), out.symbols[1].kind, out.symbols[1].container.as_deref()), ("run", "method", Some("Svc")));

    // Untrusted rust-analyzer returns outline_supported: false + skipped_untrusted
    let ut_out = sess.file_outline_with(Path::new("lib.rs"), 100, CallOptions::default())?;
    assert!(!ut_out.outline_supported && ut_out.symbols.is_empty() && ut_out.skipped_untrusted == vec!["rust-analyzer"]);

    // 2. inspect_symbol(include_callers: false) sends ZERO call-hierarchy RPCs
    lk(&call_log).clear();
    let no_callers = sess.inspect_symbol_with(Path::new("app.py"), OneBasedLine::new(2).ok_or("l2")?, Some("run"), 0, None, false, 15, None, false, CallOptions::default())?;
    assert!(!no_callers.callers_supported && no_callers.callers.is_empty() && !no_callers.callers_truncated);
    assert!(!lk(&call_log).iter().any(|(_, m)| m.contains("CallHierarchy") || m.contains("incomingCalls")));

    // 3. inspect_symbol(include_callers: true) confines URIs, uses fromRanges vs selectionRange, tags is_test, caps at 15
    let with_callers = sess.inspect_symbol_with(Path::new("app.py"), OneBasedLine::new(2).ok_or("l2")?, Some("run"), 0, None, false, 15, None, true, CallOptions::default())?;
    assert!(with_callers.callers_supported && with_callers.callers_truncated && with_callers.callers.len() == MAX_CALLERS);
    assert!(!with_callers.callers.iter().any(|c| c.name == "stdlib_fn" || c.name == "env_fn"));
    assert_eq!((with_callers.callers[0].name.as_str(), with_callers.callers[0].line, with_callers.callers[0].is_test), ("prod_caller", 4, false));
    assert_eq!((with_callers.callers[1].name.as_str(), with_callers.callers[1].line, with_callers.callers[1].is_test), ("test_caller_0", 1, true));

    // Json file routed to Tvek (callHierarchyProvider=false) returns callers_supported: false
    fs::write(ws.join("cfg.json"), "{\"k\":1}\n")?;
    let json_sym = sess.inspect_symbol_with(Path::new("cfg.json"), OneBasedLine::new(1).ok_or("l1")?, Some("k"), 0, None, false, 15, None, true, CallOptions::default())?;
    assert!(!json_sym.callers_supported && json_sym.callers.is_empty() && !json_sym.callers_truncated);
    sess.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice3_partial_trust_web_and_toml_fanout() -> Result<(), Box<dyn std::error::Error>> {
    let spawn_log: Arc<Mutex<Vec<ToolId>>> = Arc::new(Mutex::new(Vec::new()));
    let ts_crash: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let (log_tx, crash_tx) = (Arc::clone(&spawn_log), Arc::clone(&ts_crash));
    let mock: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      lk(&log_tx).push(tool);
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw, crash_flag) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), Arc::clone(&crash_tx));
      thread::spawn(move || {
        let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if let Some(p) = m.get("params")
            && let Some(u) = p.get("textDocument").and_then(|d| d.get("uri")).and_then(JsonValue::as_str)
            && let Some(t) = p.get("textDocument").and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
          {
            docs.insert(norm_uri(u), t.to_owned());
          }
          let Some(id) = m.get("id").cloned() else { continue };
          if meth == "shutdown" {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          if meth == "textDocument/diagnostic" && tool == ToolId::TypeScriptLanguageServer && crash_flag.load(Ordering::Relaxed) {
            let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "ts crashed"), &mut wb);
            continue;
          }
          let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
          let txt = docs.get(&norm_uri(u)).cloned().unwrap_or_default();
          let rng = || obj([("start", obj([("line", 0.into()), ("character", 0.into())])), ("end", obj([("line", 0.into()), ("character", 3.into())]))]);
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"codeActionProvider":true,"documentFormattingProvider":true,"documentSymbolProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => {
              let mut items = Vec::new();
              if txt.contains("BIOME_ERR") && tool == ToolId::Biome {
                items.push(obj([("range", rng()), ("severity", 1.into()), ("code", "lint/err".into()), ("message", "biome err".into())]));
              }
              if txt.contains("TS_ERR") && tool == ToolId::TypeScriptLanguageServer {
                items.push(obj([("range", rng()), ("severity", 1.into()), ("code", "TS2322".into()), ("message", "ts err".into())]));
              }
              obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
            }
            "textDocument/hover" => obj([("contents", format!("hover:{}", tool.bin_name()).into())]),
            "textDocument/codeAction" | "textDocument/formatting" => JsonValue::Array(Vec::new()),
            "textDocument/documentSymbol" => JsonValue::Array(vec![obj([("name", "sym".into()), ("kind", 12.into()), ("range", rng()), ("selectionRange", rng())])]),
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let tmp = Tmp::new("p5s3")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("a.ts"), "export const x = 1; // BIOME_ERR\n")?;
    fs::write(ws.join("b.tsx"), "export const B = () => <div/>;\n")?;
    fs::write(ws.join("c.js"), "export const j = 1;\n")?;
    fs::write(ws.join("s.css"), "body { color: red; }\n")?;
    fs::write(ws.join("k.toml"), "[package]\nname = \"demo\"\n")?;
    fs::write(ws.join("App.svelte"), "<script>let a = 1;</script>\n")?;
    fs::write(ws.join("Page.astro"), "---\nconst p = 1;\n---\n")?;

    // 1. Untrusted workspace: partial-trust fan-out runs Biome & Taplo while reporting TS/Svelte/Astro untrusted_skipped
    let ut = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&mock), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted());

    let (ts_rep, _) = ut.get_diagnostics(Some(Path::new("a.ts")))?;
    assert_eq!((ts_rep.checked_files, ts_rep.skipped_files, ts_rep.error_count), (1, 0, 1));
    assert_eq!(ts_rep.skipped_untrusted, vec!["typescript-language-server"]);
    assert_eq!(
      ts_rep.server_status,
      vec![
        ServerStatus { tool: "biome", state: ServerState::Ready },
        ServerStatus { tool: "typescript-language-server", state: ServerState::UntrustedSkipped },
      ]
    );

    let (dir_rep, is_dir) = ut.get_diagnostics(None)?;
    assert!(is_dir && !dir_rep.degraded);
    assert_eq!((dir_rep.checked_files, dir_rep.skipped_files), (5, 2));
    assert_eq!(dir_rep.skipped_untrusted, vec!["typescript-language-server", "svelteserver", "astro-ls"]);

    // Single-file & multi-file validate_edit on untrusted JS/TS commits cleanly using Biome and reports TS untrusted_skipped
    let ve = ut.validate_edit(Path::new("b.tsx"), Some(&[HunkEdit { old_text: "<div/>".into(), new_text: "<span/>".into(), occurrence: None }]), None, true, false)?;
    assert!(ve.clean && ve.committed && !ve.is_unvalidated_untrusted());
    assert_eq!(ve.validated_by, vec!["biome"]);
    assert_eq!(ve.skipped_untrusted, vec!["typescript-language-server"]);
    assert_eq!(
      ve.server_status,
      vec![
        ServerStatus { tool: "biome", state: ServerState::Ready },
        ServerStatus { tool: "typescript-language-server", state: ServerState::UntrustedSkipped },
      ]
    );

    let mve = ut.validate_edits_with(&[
      FileEditRequest { file: PathBuf::from("c.js"), edits: None, full_content: Some("export const j = 2;\n".into()) },
      FileEditRequest { file: PathBuf::from("k.toml"), edits: None, full_content: Some("[package]\nname = \"ok\"\n".into()) },
    ], true, false, CallOptions::default())?;
    assert!(mve.clean && mve.committed && mve.validated_by == vec!["biome", "taplo"]);
    assert_eq!(mve.skipped_untrusted, vec!["typescript-language-server"]);

    let fx = ut.apply_safe_fixes(Path::new("b.tsx"), true)?;
    assert_eq!(fx.skipped_untrusted, vec!["typescript-language-server"]);
    assert!(fx.server_status.iter().any(|s| s.tool == "biome" && s.state == ServerState::Ready));

    let sym = ut.inspect_symbol(Path::new("b.tsx"), OneBasedLine::new(1).ok_or("l1")?, Some("B"), 0, None, false, 5, None)?;
    assert_eq!(sym.hover.as_deref(), Some("hover:biome"));
    assert_eq!(sym.skipped_untrusted, vec!["typescript-language-server"]);

    let out = ut.file_outline_with(Path::new("b.tsx"), 10, CallOptions::default())?;
    assert!(out.outline_supported && out.skipped_untrusted == vec!["typescript-language-server"]);

    assert!(!lk(&spawn_log).iter().any(|t| t.executes_repo_code()), "no trust-gated server may spawn in untrusted ws");
    ut.shutdown();

    // 2. Trusted workspace: both Biome and TS run; TS failure degrades gracefully while Biome succeeds
    let tr = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&mock), 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
    fs::write(ws.join("both.ts"), "export const z: number = 'TS_ERR'; // BIOME_ERR\n")?;
    let (both_rep, _) = tr.get_diagnostics(Some(Path::new("both.ts")))?;
    assert!(!both_rep.degraded && both_rep.error_count == 2 && both_rep.skipped_untrusted.is_empty());

    ts_crash.store(true, Ordering::Relaxed);
    let (deg_rep, _) = tr.get_diagnostics(Some(Path::new("c.js")))?;
    assert!(deg_rep.degraded);
    assert_eq!(
      deg_rep.server_status,
      vec![
        ServerStatus { tool: "biome", state: ServerState::Ready },
        ServerStatus { tool: "typescript-language-server", state: ServerState::Degraded },
      ]
    );
    tr.shutdown();
    Ok(())
  }

  #[cfg(windows)]
  #[test]
  fn windows_short_path_sibling_root_junction_never_hijacks_target_root() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("p5-w83-sym")?;
    let base = tmp.0.join("long multi root base");
    let ws1 = base.join("long workspace alpha");
    let ws2 = base.join("long workspace beta");
    fs::create_dir_all(&ws1)?;
    fs::create_dir_all(&ws2)?;
    fs::write(ws1.join("a.json"), "{\"v\":1}\n")?;
    fs::write(ws2.join("b.json"), "{\"v\":2}\n")?;
    let link_ws2 = ws1.join("link_ws2");
    let linked = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&link_ws2)
      .arg(&ws2)
      .output()
      .is_ok_and(|o| o.status.success());
    if !linked {
      return Ok(());
    }
    let short_out = std::process::Command::new("cmd")
      .args(["/C", "for %I in (.) do @echo %~sI"])
      .current_dir(&ws1)
      .output()?;
    let short_ws1 = PathBuf::from(String::from_utf8(short_out.stdout)?.trim());
    let ws1_c = AllowedRoots::new([&ws1])?.validate_workspace_dir(&ws1)?;
    let did_spawn = Arc::new(AtomicBool::new(false));
    let did_spawn_bg = Arc::clone(&did_spawn);
    let spawner: Arc<CustomSpawner> = Arc::new(move |_, subroot, _| {
      did_spawn_bg.store(true, Ordering::Relaxed);
      Err(KvorError::Io(subroot.to_path_buf(), io::Error::other("must not spawn")))
    });
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, spawner, 1 << 20)?;
    assert!(matches!(
      sess.get_diagnostics_with(None, Some(&ws1_c.join("link_ws2/b.json")), CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics_with(None, Some(&short_ws1.join("link_ws2/b.json")), CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
    ));
    assert!(!did_spawn.load(Ordering::Relaxed));
    sess.shutdown();
    let _ = fs::remove_dir(&link_ws2);
    Ok(())
  }

  #[test]
  fn atomic_write_file_hardens_symlinks_and_unix_modes() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("atomic-hard")?;
    let target = tmp.0.join("script.sh");
    atomic_write_file(&target, b"echo 1\n")?;
    assert_eq!(fs::read(&target)?, b"echo 1\n");

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      // New file stays 0o600
      assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o600);

      // Existing 0o755 executable bit is preserved
      fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
      atomic_write_file(&target, b"echo 2\n")?;
      assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o7777, 0o755);

      // SUID/SGID/sticky bits (0o4755 / 0o2755) are masked off to 0o755
      fs::set_permissions(&target, fs::Permissions::from_mode(0o4755))?;
      let mode_before = fs::metadata(&target)?.permissions().mode() & 0o7777;
      atomic_write_file(&target, b"echo 3\n")?;
      let mode_after = fs::metadata(&target)?.permissions().mode() & 0o7777;
      assert_eq!(mode_after, 0o755, "special bits must be stripped (before={mode_before:o}, after={mode_after:o})");

      fs::set_permissions(&target, fs::Permissions::from_mode(0o2755))?;
      atomic_write_file(&target, b"echo 4\n")?;
      assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o7777, 0o755);

      // Symlink target is rejected without modifying link destination
      let secret = tmp.0.join("secret.txt");
      fs::write(&secret, b"KEEP")?;
      let sym_target = tmp.0.join("sym_target");
      std::os::unix::fs::symlink(&secret, &sym_target)?;
      assert!(matches!(atomic_write_file(&sym_target, b"OVERWRITE"), Err(KvorError::EditConflict(_))));
      assert_eq!(fs::read(&secret)?, b"KEEP");

      // Symlink parent is rejected without writing inside destination dir
      let outside_dir = tmp.0.join("outside_dir");
      fs::create_dir_all(&outside_dir)?;
      let sym_parent = tmp.0.join("sym_parent");
      std::os::unix::fs::symlink(&outside_dir, &sym_parent)?;
      assert!(matches!(atomic_write_file(&sym_parent.join("new.txt"), b"NOPE"), Err(KvorError::EditConflict(_))));
      assert!(!outside_dir.join("new.txt").exists());
    }

    // Cross-platform: directory at target is rejected
    let dir_target = tmp.0.join("is_dir");
    fs::create_dir_all(&dir_target)?;
    assert!(matches!(atomic_write_file(&dir_target, b"x"), Err(KvorError::EditConflict(_))));

    #[cfg(windows)]
    {
      let outside_dir = tmp.0.join("outside_dir");
      fs::create_dir_all(&outside_dir)?;
      let junc_parent = tmp.0.join("junc_parent");
      let linked = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc_parent)
        .arg(&outside_dir)
        .output()
        .is_ok_and(|o| o.status.success());
      if linked {
        assert!(matches!(atomic_write_file(&junc_parent.join("new.txt"), b"NOPE"), Err(KvorError::EditConflict(_))));
        assert!(!outside_dir.join("new.txt").exists());
        let _ = fs::remove_dir(&junc_parent);
      }
    }

    Ok(())
  }

  #[test]
  fn relocated_kvor_state_dir_is_blocked_from_mcp_ops() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("reloc-state")?;
    let ws = tmp.0.join("ws");
    let state_dir = ws.join("state");
    fs::create_dir_all(&state_dir)?;
    fs::write(ws.join("ok.json"), "{\"ok\": true}\n")?;
    fs::write(state_dir.join("other.json"), "{\"secret\": true}\n")?;
    fs::write(state_dir.join("trusted-workspaces.json"), "{\"version\":1,\"roots\":[]}\n")?;
    let sibling = ws.join("state2");
    fs::create_dir_all(&sibling)?;
    fs::write(sibling.join("ok.json"), "{\"ok\": true}\n")?;

    let allowed = AllowedRoots::new([&ws])?;
    let sess = WorkspaceSession::new(allowed, &ws)?.with_trust_store_dir(state_dir.clone());

    assert!(matches!(
      sess.validate_edit(Path::new("state/trusted-workspaces.json"), None, Some("{}\n"), true, false),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.validate_edit(Path::new("state/other.json"), None, Some("{}\n"), true, false),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.validate_edit(Path::new("state/new.json"), None, Some("{}\n"), true, false),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics(Some(Path::new("state/other.json"))),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics(Some(Path::new("state"))),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.set_workspace(&state_dir),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.set_workspace(&state_dir.join("missing")),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.set_workspace(&state_dir.join("trusted-workspaces.json")),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    assert!(matches!(
      sess.resolve_call_workspace(Some(&state_dir), &[]),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
    // Component-wise match: sibling prefix `state2/ok.json` is NOT blocked.
    assert!(sess.res_file(&sess.active_workspace(), Path::new("state2/ok.json")).is_ok());
    sess.shutdown();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn stack_inactive_single_multi_polyglot_and_set_workspace_refresh() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_json::{parse_json, rpc_response_ok};
    use kvor_lsp::LspSpawnConfig;
    use std::io::{BufReader, BufWriter, Cursor, Read, Write};
    use std::sync::mpsc;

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

    let spawns: Arc<Mutex<Vec<(ToolId, PathBuf)>>> = Arc::new(Mutex::new(Vec::new()));
    let spawns_bg = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
      lk(&spawns_bg).push((tool, subroot.to_path_buf()));
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let sr_owned = subroot.to_path_buf();
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = kvor_json::framing::read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(kvor_json::JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(kvor_json::JsonValue::Null),
            "textDocument/diagnostic" => kvor_json::obj([("kind", "full".into()), ("items", kvor_json::JsonValue::Array(Vec::new()))]),
            "shutdown" => {
              let _ = kvor_json::framing::write_content_length_frame(&mut sw, &rpc_response_ok(id, kvor_json::JsonValue::Null), &mut wb);
              break;
            }
            _ => kvor_json::JsonValue::Null,
          };
          let _ = kvor_json::framing::write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(
        LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, sr_owned),
        ChR(rx2, Cursor::new(Vec::new())),
        ChW(tx1),
      )?)
    });

    let tmp = Tmp::new("scope-vfs")?;
    let ws_rust = tmp.0.join("ws_rust");
    let ws_go = tmp.0.join("ws_go");
    fs::create_dir_all(ws_rust.join("src"))?;
    fs::create_dir_all(ws_rust.join("scripts"))?;
    fs::create_dir_all(ws_rust.join("ml"))?;
    fs::write(ws_rust.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws_rust.join("src/lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws_rust.join("scripts/gen.py"), "x = 1\n")?;
    fs::write(ws_rust.join("docs.svg"), "<svg/>\n")?;
    fs::write(ws_rust.join("ml/pyproject.toml"), "[project]\nname = \"ml\"\n")?;
    fs::write(ws_rust.join("ml/train.py"), "y = 2\n")?;

    fs::create_dir_all(&ws_go)?;
    fs::write(ws_go.join("go.mod"), "module example.com/g\n")?;
    fs::write(ws_go.join("main.go"), "package main\nfunc main() {}\n")?;

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws_rust, &ws_go])?, &ws_rust, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws_rust)?);

    // 1. Stray unanchored Python script & SVG in polyglot Rust+ml/Python repo -> stack_inactive with 0 spawns, 0 writes.
    let before_gen = fs::read_to_string(ws_rust.join("scripts/gen.py"))?;
    let before_lib = fs::read_to_string(ws_rust.join("src/lib.rs"))?;

    let (gd, _) = sess.get_diagnostics(Some(Path::new("scripts/gen.py")))?;
    assert!(gd.is_stack_inactive() && gd.inactive_stacks == vec!["python"]);

    let fo = sess.file_outline_with(Path::new("scripts/gen.py"), 10, CallOptions::default())?;
    assert!(!fo.outline_supported && fo.inactive_stacks == vec!["python"]);

    let isym = sess.inspect_symbol(Path::new("scripts/gen.py"), OneBasedLine::new(1).ok_or("l1")?, Some("x"), 0, None, false, 5, None)?;
    assert!(isym.hover.is_none() && isym.inactive_stacks == vec!["python"]);

    let fx = sess.apply_safe_fixes(Path::new("scripts/gen.py"), true)?;
    assert!(!fx.changed && fx.inactive_stacks == vec!["python"]);

    let ve = sess.validate_edit(Path::new("scripts/gen.py"), None, Some("x = 2\n"), true, false)?;
    assert!(ve.is_stack_inactive() && !ve.committed && !ve.clean && ve.inactive_stacks == vec!["python"]);

    // Mixed changes[] containing [src/lib.rs, scripts/gen.py] aborts BEFORE spawns or disk writes.
    let mve = sess.validate_edits_with(&[
      FileEditRequest { file: PathBuf::from("src/lib.rs"), edits: None, full_content: Some("pub fn f() { let _ = 1; }\n".into()) },
      FileEditRequest { file: PathBuf::from("scripts/gen.py"), edits: None, full_content: Some("x = 9\n".into()) },
    ], true, false, CallOptions::default())?;
    assert!(mve.is_stack_inactive() && !mve.committed && !mve.clean && mve.inactive_stacks == vec!["python"]);
    assert_eq!(fs::read_to_string(ws_rust.join("scripts/gen.py"))?, before_gen);
    assert_eq!(fs::read_to_string(ws_rust.join("src/lib.rs"))?, before_lib);
    assert!(lk(&spawns).is_empty(), "inactive checks must never spawn: {:?}", *lk(&spawns));

    // 2. Anchored ml/train.py routes to Ruff + Ty anchored at ml/.
    let (ml_diag, _) = sess.get_diagnostics(Some(Path::new("ml/train.py")))?;
    assert_eq!(ml_diag.checked_files, 1);
    let ml_canon = AllowedRoots::new([&ws_rust])?.validate_workspace_dir(&ws_rust.join("ml"))?;
    let log = lk(&spawns).clone();
    assert!(log.contains(&(ToolId::Ruff, ml_canon.clone())) && log.contains(&(ToolId::Ty, ml_canon)));

    // 3. set_workspace refreshes cached WorkspaceProfile and WorkspaceSummary fields.
    let sum_go = sess.set_workspace(&ws_go)?;
    assert_eq!(sum_go.tool_scope, "auto");
    assert_eq!(sum_go.detected_stacks, vec!["go"]);
    assert_eq!(sum_go.active_tools, vec!["gopls"]);
    assert_eq!(sum_go.detected_languages, vec!["go"]);
    assert!(sum_go.inactive_languages.contains(&"rust"));
    assert_eq!(sess.active_workspace_profile().detected_stack_labels(), vec!["go"]);

    sess.shutdown();
    Ok(())
  }

  #[test]
  fn two_regime_lru_slot_vs_memory_pressure_and_active_guard() -> Result<(), Box<dyn std::error::Error>> {
    let entry = |tool: ToolId, dir: &str, idle_secs: u64| -> Result<(RouteKey, PoolEntry), KvorError> {
      let subroot = std::env::temp_dir().join(dir);
      let handle = Arc::new(quiet_mock_handle(tool, &subroot, "file:///m")?);
      let last_used = Instant::now().checked_sub(Duration::from_secs(idle_secs)).unwrap_or_else(Instant::now);
      Ok(((tool, subroot.clone()), PoolEntry { handle, workspace_root: subroot, last_used }))
    };

    // Regime A: SlotPressure evicts weight-1 (tvek, idle 5s) before weight-2 (rust-analyzer, idle 60s)
    let (ra, tv, go) = (
      entry(ToolId::RustAnalyzer, "ra-slot", 60)?,
      entry(ToolId::Tvek, "tv-slot", 5)?,
      entry(ToolId::Gopls, "go-slot", 1)?,
    );
    let (ra_key, tv_key, go_key) = (ra.0.clone(), tv.0.clone(), go.0.clone());
    let mut map: HashMap<RouteKey, PoolEntry> = [ra, tv, go].into_iter().collect();
    let mut dropped = Vec::new();
    evict_lru_locked(&mut map, 2, std::slice::from_ref(&go_key), &[], EvictionRegime::SlotPressure, &HashMap::new(), &mut dropped);
    assert!(map.contains_key(&ra_key) && map.contains_key(&go_key) && !map.contains_key(&tv_key));

    // Regime B: MemoryPressure evicts heavy RSS * idle server first until sum_rss <= budget * 85 / 100
    let (ra2, tv2, go2) = (
      entry(ToolId::RustAnalyzer, "ra-mem", 10)?,
      entry(ToolId::Tvek, "tv-mem", 60)?,
      entry(ToolId::Gopls, "go-mem", 1)?,
    );
    let (ra2_k, tv2_k, go2_k) = (ra2.0.clone(), tv2.0.clone(), go2.0.clone());
    let mut mem_map: HashMap<RouteKey, PoolEntry> = [ra2, tv2, go2].into_iter().collect();
    let mib = 1024_u64 * 1024;
    let rss_map: HashMap<RouteKey, u64> = [
      (ra2_k.clone(), 800 * mib),
      (tv2_k.clone(), 50 * mib),
      (go2_k.clone(), 400 * mib),
    ].into_iter().collect();
    let go2_pinned = Arc::clone(&mem_map.get(&go2_k).ok_or("go2")?.handle);
    let mut mem_dropped = Vec::new();
    // budget = 1000 MiB -> hysteresis target = 850 MiB; total = 1250 MiB -> evicts ra2 (800 MiB) leaving 450 MiB <= 850 MiB;
    // strong_count > 1 protects go2 even if budget were smaller.
    evict_lru_locked(
      &mut mem_map,
      10,
      &[],
      &[],
      EvictionRegime::MemoryPressure { current_bytes: 1250 * mib, budget_bytes: 1000 * mib },
      &rss_map,
      &mut mem_dropped,
    );
    assert!(!mem_map.contains_key(&ra2_k), "heavy RSS server must evict first under memory pressure");
    assert!(mem_map.contains_key(&tv2_k) && mem_map.contains_key(&go2_k));
    drop(go2_pinned);
    drop(mem_dropped);
    drop(dropped);
    Ok(())
  }

  #[test]
  fn edit_conflict_closest_match_hint_and_bounded_snippet_reader() -> Result<(), Box<dyn std::error::Error>> {
    let src = "fn alpha() {}\nfn compute_total(items: &[u32]) -> u32 {\n    items.iter().sum()\n}\nfn omega() {}\n";
    let miss = apply_hunk_edits(src, &[HunkEdit {
      old_text: "fn compute_total(items: &[u64]) -> u64 {\n    items.iter().sum()\n}".into(),
      new_text: "fn noop() {}".into(),
      occurrence: None,
    }]);
    match miss {
      Err(KvorError::EditConflictWithHint { closest_line, snippet, .. }) => {
        assert_eq!(closest_line, 2);
        assert!(snippet.contains("compute_total") && snippet.len() <= MAX_EDIT_HINT_BYTES);
      }
      other => return Err(format!("expected EditConflictWithHint, got {other:?}").into()),
    }

    // Bounded single-pass closest_match_hint on huge single-line minified text (caps line scan <= 1024B)
    let mut huge_line = String::from("fn compute_total(items: &[u32]) ");
    for _ in 0..50_000 {
      huge_line.push_str("ident_tok ");
    }
    let hint_huge = closest_match_hint(&huge_line, "fn compute_total(items: &[u64])").ok_or("huge line hint")?;
    assert_eq!(hint_huge.0, 1);
    assert!(hint_huge.1.len() <= MAX_EDIT_HINT_BYTES);

    // apply_lsp_text_edits rejects NUL bytes
    let tb = TextBuffer::from_string("fn a() {}\n".into());
    assert!(matches!(
      apply_lsp_text_edits(
        &tb,
        PositionEncoding::Utf8,
        &[LspTextEdit {
          range: LspRange { start: LspPosition { line: 0, character: 0 }, end: LspPosition { line: 0, character: 0 } },
          new_text: "bad\0".into(),
        }],
      ),
      Err(KvorError::EditConflict(_))
    ));

    // Bounded cold snippet reader on a 9 MiB file (target at line 500) + symlink rejection + UTF-8 cap
    let tmp = Tmp::new("snip")?;
    let big = tmp.0.join("huge.rs");
    let mut content = String::with_capacity(9 * 1024 * 1024);
    for idx in 1..=550 {
      if idx == 500 {
        let _ = writeln!(content, "    pub fn target_line_{}() {{}}", "x".repeat(200));
      } else {
        content.push_str("// filler line\n");
      }
    }
    while content.len() < 9 * 1024 * 1024 {
      content.push_str("// tail padding\n");
    }
    fs::write(&big, &content)?;
    let mut opens = 0usize;
    let snip = read_bounded_snippet_file(&big, 500, &mut opens).ok_or("expected snippet at line 500")?;
    assert_eq!(opens, 1);
    assert!(snip.starts_with("pub fn target_line_") && snip.len() <= MAX_SNIPPET_BYTES && snip.ends_with("..."));

    // Control & bidi chars stripped + multi-byte UTF-8 boundary safe
    let dirty = tmp.0.join("dirty.rs");
    fs::write(&dirty, format!("  let s = \"\x1b[31m\u{202E}{}\";\n", "🦀".repeat(60)))?;
    let cleaned = read_bounded_snippet_file(&dirty, 1, &mut opens).ok_or("expected cleaned snippet")?;
    assert!(cleaned.len() <= MAX_SNIPPET_BYTES && !cleaned.contains('\x1b') && !cleaned.contains('\u{202E}'));

    // NUL byte rejected
    let bin = tmp.0.join("bin.rs");
    fs::write(&bin, b"fn ok() {}\n\0binary\n")?;
    assert!(read_bounded_snippet_file(&bin, 1, &mut opens).is_none());

    // Symlink rejected by cold snippet reader
    let sym = tmp.0.join("sym.rs");
    #[cfg(windows)] let sym_ok = std::os::windows::fs::symlink_file(&dirty, &sym).is_ok();
    #[cfg(unix)] let sym_ok = std::os::unix::fs::symlink(&dirty, &sym).is_ok();
    if sym_ok {
      assert!(read_bounded_snippet_file(&sym, 1, &mut opens).is_none());
    }
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn find_symbol_inspect_extensions_and_validate_edit_with_safe_fixes() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("slice3")?;
    let ws = tmp.0.join("ws");
    let outside = tmp.0.join("outside.rs");
    fs::create_dir_all(ws.join("src"))?;
    fs::create_dir_all(ws.join(".git"))?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"s3\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn Compute() { helper(); }\npub fn helper() {}\n")?;
    fs::write(ws.join("src/other.rs"), "pub fn ComputePrefix() {}\npub fn my_Compute_fn() {}\n")?;
    fs::write(ws.join(".env"), "SECRET=1\n")?;
    fs::write(ws.join(".git/config"), "[core]\n")?;
    fs::write(&outside, "pub fn SecretOutside() {}\n")?;

    let spawns: Arc<Mutex<Vec<ToolId>>> = Arc::new(Mutex::new(Vec::new()));
    let prep_calls = Arc::new(AtomicUsize::new(0));
    let fix_introduces_err = Arc::new(AtomicBool::new(false));
    let (sp_log, prep_cnt, fix_err_flag) = (Arc::clone(&spawns), Arc::clone(&prep_calls), Arc::clone(&fix_introduces_err));

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
      lk(&sp_log).push(tool);
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let (wsc, pc, fe) = (subroot.to_path_buf(), Arc::clone(&prep_cnt), Arc::clone(&fix_err_flag));
      let out_f = outside.clone();
      thread::spawn(move || {
        let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
        let rng = |l: u32| obj([("start", obj([("line", l.into()), ("character", 0.into())])), ("end", obj([("line", l.into()), ("character", 3.into())]))]);
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          if let Some(p) = m.get("params")
            && let Some(td) = p.get("textDocument")
            && let Some(u) = td.get("uri").and_then(JsonValue::as_str)
            && let Some(t) = td.get("text").or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
          {
            docs.insert(u.to_owned(), t.to_owned());
          }
          let Some(id) = m.get("id").cloned() else { continue };
          let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let txt = docs.get(&uri).cloned().unwrap_or_default();
          let lib_u = path_to_file_uri(&wsc.join("src/lib.rs")).unwrap_or_default();
          let other_u = path_to_file_uri(&wsc.join("src/other.rs")).unwrap_or_default();
          let env_u = path_to_file_uri(&wsc.join(".env")).unwrap_or_default();
          let git_u = path_to_file_uri(&wsc.join(".git/config")).unwrap_or_default();
          let out_u = path_to_file_uri(&out_f).unwrap_or_default();

          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"workspaceSymbolProvider":true,"hoverProvider":true,"definitionProvider":true,"implementationProvider":true,"typeDefinitionProvider":true,"referencesProvider":true,"callHierarchyProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#).unwrap_or(JsonValue::Null),
            "workspace/symbol" => JsonValue::Array(vec![
              obj([("name", "my_Compute_fn".into()), ("kind", 12.into()), ("location", obj([("uri", other_u.clone().into()), ("range", rng(1))]))]),
              obj([("name", "ComputePrefix".into()), ("kind", 12.into()), ("location", obj([("uri", other_u.clone().into()), ("range", rng(0))]))]),
              obj([("name", "Compute".into()), ("kind", 12.into()), ("location", obj([("uri", lib_u.clone().into()), ("range", rng(0))]))]),
              obj([("name", "ComputeSecret".into()), ("kind", 12.into()), ("location", obj([("uri", env_u.into()), ("range", rng(0))]))]),
              obj([("name", "ComputeGit".into()), ("kind", 12.into()), ("location", obj([("uri", git_u.into()), ("range", rng(0))]))]),
              obj([("name", "ComputeOutside".into()), ("kind", 12.into()), ("location", obj([("uri", out_u.into()), ("range", rng(0))]))]),
            ]),
            "textDocument/hover" => obj([("contents", "fn Compute()".into())]),
            "textDocument/definition" => JsonValue::Array(vec![obj([("uri", lib_u.clone().into()), ("range", rng(0))])]),
            "textDocument/implementation" => JsonValue::Array(vec![obj([("uri", other_u.clone().into()), ("range", rng(0))])]),
            "textDocument/typeDefinition" => JsonValue::Array(vec![obj([("uri", other_u.clone().into()), ("range", rng(1))])]),
            "textDocument/references" | "textDocument/formatting" => JsonValue::Array(Vec::new()),
            "textDocument/prepareCallHierarchy" => {
              pc.fetch_add(1, Ordering::SeqCst);
              JsonValue::Array(vec![obj([("name", "Compute".into()), ("kind", 12.into()), ("uri", lib_u.clone().into()), ("range", rng(0)), ("selectionRange", rng(0))])])
            }
            "callHierarchy/incomingCalls" => JsonValue::Array(vec![
              obj([("from", obj([("name", "caller_ok".into()), ("kind", 12.into()), ("uri", other_u.clone().into()), ("range", rng(0)), ("selectionRange", rng(0))])), ("fromRanges", JsonValue::Array(vec![rng(0)]))]),
            ]),
            "callHierarchy/outgoingCalls" => JsonValue::Array(vec![
              obj([("to", obj([("name", "helper".into()), ("kind", 12.into()), ("uri", lib_u.into()), ("range", rng(1)), ("selectionRange", rng(1))])), ("fromRanges", JsonValue::Array(vec![rng(0)]))]),
              obj([("to", obj([("name", "leak".into()), ("kind", 12.into()), ("uri", out_u.into()), ("range", rng(0)), ("selectionRange", rng(0))])), ("fromRanges", JsonValue::Array(vec![rng(0)]))]),
            ]),
            "textDocument/codeAction" => match txt.find("NEEDS_FIX") {
              Some(_) => {
                let replacement = if fe.load(Ordering::SeqCst) { "BROKEN_BY_FIX" } else { "FIXED_CLEAN" };
                JsonValue::Array(vec![obj([("kind", "source.fixAll".into()), ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0)), ("newText", format!("pub fn ok() {{ /* {replacement} */ }}\n").into())])]))]))]))])])
              }
              None => JsonValue::Array(Vec::new()),
            },
            "textDocument/diagnostic" => {
              let mut items = Vec::new();
              if txt.contains("BROKEN_BY_FIX") {
                items.push(obj([("range", rng(0)), ("severity", 1.into()), ("code", "E999".into()), ("message", "fix broke code".into())]));
              }
              obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
            }
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    // Untrusted workspace: find_symbol never spawns RustAnalyzer and reports skipped_untrusted
    let untrusted = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted());
    let fs_ut = untrusted.find_symbol_with("Compute", None, 20, CallOptions::default())?;
    assert!(fs_ut.symbols.is_empty() && fs_ut.skipped_untrusted == vec!["rust-analyzer"] && lk(&spawns).is_empty());
    untrusted.shutdown();

    // Trusted workspace: find_symbol filters secret/outside URIs & ranks exact > prefix > substring
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
    let fs_rep = sess.find_symbol_with("Compute", Some("function"), 20, CallOptions::default())?;
    assert!(fs_rep.workspace_symbol_supported);
    let names: Vec<&str> = fs_rep.symbols.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["Compute", "ComputePrefix", "my_Compute_fn"]);

    // inspect_symbol with implementations, type_definition, callees, callers, snippets -> prepareCallHierarchy called ONCE!
    let irep = sess.inspect_symbol_options(
      Path::new("src/lib.rs"),
      OneBasedLine::new(1).ok_or("l1")?,
      Some("Compute"),
      0,
      None,
      InspectSymbolOptions {
        include_references: false,
        max_references: 10,
        cursor: None,
        include_callers: true,
        include_implementations: true,
        include_type_definition: true,
        include_callees: true,
        include_snippets: true,
      },
      CallOptions::default(),
    )?;
    assert_eq!(prep_calls.load(Ordering::SeqCst), 1, "shared prepareCallHierarchy must execute once");
    assert!(irep.implementations_supported && irep.implementations.len() == 1);
    assert!(irep.type_definition_supported && irep.type_definitions.len() == 1);
    assert!(irep.callees_supported && irep.callees.len() == 1 && irep.callees[0].name == "helper");
    assert!(irep.definitions[0].snippet.as_deref().is_some_and(|s| s.contains("Compute")));
    assert!(irep.callees[0].snippet.as_deref().is_some_and(|s| s.contains("helper")));

    // validate_edit(apply_safe_fixes: true) clean commit + fallback when safe fix introduces error
    let ve_clean = sess.validate_edit_with_fixes(
      Path::new("src/lib.rs"),
      None,
      Some("NEEDS_FIX\n"),
      true,
      false,
      true,
      CallOptions::default(),
    )?;
    assert!(ve_clean.clean && ve_clean.committed && ve_clean.safe_fixes_applied && ve_clean.safe_fix_edits_applied == 1);
    assert!(fs::read_to_string(ws.join("src/lib.rs"))?.contains("FIXED_CLEAN"));

    fix_introduces_err.store(true, Ordering::SeqCst);
    let ve_fallback = sess.validate_edit_with_fixes(
      Path::new("src/lib.rs"),
      None,
      Some("NEEDS_FIX\n"),
      true,
      false,
      true,
      CallOptions::default(),
    )?;
    assert!(ve_fallback.clean && ve_fallback.committed && !ve_fallback.safe_fixes_applied);
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "NEEDS_FIX\n");

    // Batch apply_safe_fixes rejects path escape before any file mutation
    assert!(sess.apply_safe_fixes_batch_with(&[PathBuf::from("src/lib.rs"), PathBuf::from("../outside.rs")], true, CallOptions::default()).is_err());

    sess.shutdown();
    Ok(())
  }

  #[test]
  fn cold_snippet_multi_line_scan_uses_single_open() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new("cold-multi")?;
    let big_file = tmp.0.join("big.rs");
    let mut body = String::with_capacity(300 * 1024);
    for i in 1..=6000 {
      let _ = writeln!(body, "pub fn f_{i:04}() {{ let x = {i}; }} // padding_padding_padding_padding");
    }
    fs::write(&big_file, &body)?;
    assert!(fs::metadata(&big_file)?.len() > 256 * 1024);

    let mut opens = 0usize;
    let res = read_bounded_snippet_lines(&big_file, &[1, 500, 10, 500, 0, 2000], &mut opens);
    assert_eq!(opens, 1, "expected exactly 1 cold file open for multiple lines");
    assert!(res.get(&1).and_then(Option::as_deref).is_some_and(|s| s.contains("f_0001")));
    assert!(res.get(&10).and_then(Option::as_deref).is_some_and(|s| s.contains("f_0010")));
    assert!(res.get(&500).and_then(Option::as_deref).is_some_and(|s| s.contains("f_0500")));
    assert!(res.get(&2000).and_then(Option::as_deref).is_some_and(|s| s.contains("f_2000")));
    assert!(!res.contains_key(&0));
    Ok(())
  }

  #[test]
  fn profile_cache_lru_eviction_and_stale_gen_guard() {
    let mut cache = ProfileCacheState::default();
    let mk = |name: &str| Arc::new(WorkspaceProfile::from_filter_only(PathBuf::from(name), &ToolFilter::strict()));

    for i in 0..MAX_CACHED_PROFILES {
      let g = cache.next_generation();
      cache.insert_if_newer(PathBuf::from(format!("/ws/{i}")), g, mk(&format!("/ws/{i}")));
    }
    assert_eq!(cache.entries.len(), MAX_CACHED_PROFILES);
    // Touch /ws/0 so /ws/1 becomes oldest LRU.
    assert!(cache.get_cached(Path::new("/ws/0")).is_some());
    let g_new = cache.next_generation();
    cache.insert_if_newer(PathBuf::from("/ws/new"), g_new, mk("/ws/new"));
    assert_eq!(cache.entries.len(), MAX_CACHED_PROFILES);
    assert!(cache.entries.contains_key(Path::new("/ws/0")), "MRU entry must remain");
    assert!(!cache.entries.contains_key(Path::new("/ws/1")), "oldest LRU entry must be evicted");
    assert!(cache.entries.contains_key(Path::new("/ws/new")));

    // Stale slower scan cannot overwrite newer refresh result.
    let slow_gen = cache.next_generation();
    let refresh_gen = cache.next_generation();
    let fresh = Arc::new(WorkspaceProfile::from_filter_only(PathBuf::from("/ws/0"), &ToolFilter::all()));
    let stale = mk("/ws/0");
    let _ = cache.insert_if_newer(PathBuf::from("/ws/0"), refresh_gen, Arc::clone(&fresh));
    let kept = cache.insert_if_newer(PathBuf::from("/ws/0"), slow_gen, stale);
    assert!(Arc::ptr_eq(&kept, &fresh), "stale scan must not overwrite newer refresh");
  }

  #[test]
  fn closest_match_hint_breaks_early_on_exact_match() {
    let src = "line 1\nexact_needle_here\nline 3\nline 4\nline 5\n";
    let hint = closest_match_hint(src, "exact_needle_here");
    assert!(hint.is_some_and(|(ln, s)| ln == 2 && s.contains("exact_needle_here") && s.contains("line 3")));
  }

  #[test]
  fn line_col_buf_cache_evicts_lru_so_newer_files_stay_hot() {
    let mut cache = LineColBufCache::default();
    for i in 0..MAX_LINE_COL_BUF_CACHE {
      cache.insert(format!("file:///f{i}.rs"), Some(Arc::new(TextBuffer::from_string(format!("line {i}\n")))));
    }
    assert_eq!(cache.entries.len(), MAX_LINE_COL_BUF_CACHE);
    // Touch f0 so f1 becomes the least recently used entry.
    assert!(cache.get_mut_touch("file:///f0.rs").is_some());
    // Inserting #17 must evict f1 while keeping f0 and #17 hot.
    cache.insert("file:///f16.rs".to_owned(), Some(Arc::new(TextBuffer::from_string("line 16\n".to_owned()))));
    assert_eq!(cache.entries.len(), MAX_LINE_COL_BUF_CACHE);
    assert!(cache.peek("file:///f0.rs").is_some(), "MRU entry must remain");
    assert!(cache.peek("file:///f1.rs").is_none(), "LRU entry must be evicted");
    assert!(cache.peek("file:///f16.rs").is_some(), "newly inserted file #17 must stay hot");
  }

  #[test]
  fn update_roots_from_host_enforces_flag_cap_switch_and_never_grants_trust() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("kv-dyn-roots-{}-{nonce}", std::process::id()));
    let initial = base.join("initial");
    let next_a = base.join("next_a");
    fs::create_dir_all(&initial)?;
    fs::create_dir_all(&next_a)?;
    fs::write(next_a.join("Cargo.toml"), "[package]\nname = \"a\"\nversion = \"0.1.0\"\n")?;
    let next_a_c = crate::path::strip_windows_verbatim_prefix(&fs::canonicalize(&next_a)?);
    let next_a_uri = path_to_file_uri(&next_a_c)?;

    // Disabled by default: fail-closed no-op.
    let sess_static = WorkspaceSession::new(AllowedRoots::new([&initial])?, &initial)?;
    assert!(!sess_static.dynamic_roots());
    assert_eq!(sess_static.update_roots_from_host(std::slice::from_ref(&next_a_uri)), 0);
    assert!(!sess_static.allowed_roots().contains(&next_a_c));
    sess_static.shutdown();

    // Enabled: invalid batch is a no-op; valid batch swaps roots, switches active_workspace, never grants trust.
    let sess = WorkspaceSession::new(AllowedRoots::new([&initial])?, &initial)?
      .with_dynamic_roots(true)
      .with_trust_policy(TrustPolicy::untrusted());
    let initial_c = sess.active_workspace();
    assert_eq!(sess.update_roots_from_host(&["http://evil/x".to_owned(), "file://host/share".to_owned()]), 0);
    assert!(sess.allowed_roots().contains(&initial_c));

    // Seed profile cache before switching.
    assert!(sess.active_workspace_profile().markerless_fallback);

    let mut many_uris = vec![next_a_uri];
    for idx in 0..40 {
      let d = base.join(format!("r_{idx:02}"));
      fs::create_dir_all(&d)?;
      many_uris.push(path_to_file_uri(&crate::path::strip_windows_verbatim_prefix(&fs::canonicalize(&d)?))?);
    }
    let accepted = sess.update_roots_from_host(&many_uris);
    assert_eq!(accepted, MAX_HOST_ROOTS);
    assert_eq!(sess.active_workspace(), next_a_c);
    assert!(!sess.allowed_roots().contains(&initial_c));
    assert!(sess.allowed_roots().contains(&next_a_c));
    assert!(!sess.trust_policy().is_trusted(&next_a_c));
    assert!(!sess.active_workspace_profile().markerless_fallback);
    sess.shutdown();
    let _ = fs::remove_dir_all(&base);
    Ok(())
  }
}
