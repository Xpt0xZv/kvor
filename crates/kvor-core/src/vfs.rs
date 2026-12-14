use crate::check::{
  CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, ServerState, ServerStatus, Target,
  collect_server_status, collect_targets, collect_targets_lenient_ext, norm_diag,
  probe_workspace_languages, read_utf8, record_server_status, run_group, skipped_bin_names,
};
use crate::diagnostics::{classify_diagnostic_delta, merge_and_dedup_diagnostics};
use crate::path::{
  AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, check_rel_escape,
  file_uri_to_path_with_roots, lex_starts_with, path_to_file_uri, prep_candidate,
  validate_raw_path_with_roots,
};
use crate::routing::{resolve_subroot_cached, route_path};
use crate::scanner::{DEFAULT_SCAN_INTERVAL, WorkspaceScanner};
use crate::telemetry::{StatsStore, TelemetryRecorder, WorkspaceId, bind_trace, cur_trace, estimate_tokens_bytes, trace_base, trace_hit, trace_route, trace_ws};
use crate::toolchain::{ToolId, resolve_tool};
use crate::trust::{TrustPolicy, TrustRoot, default_kvor_dir};
use kvor_lsp::{BatchDoc, ByteSpan, COLD_START_GRACE, CircuitBreaker, DocVersion, LspError, LspLocation, LspPosition, LspServerHandle, LspTextEdit, OneBasedLine, PositionEncoding, RawLspDiagnostic, SymbolAnchor, TextBuffer, norm_uri};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

pub const MAX_OVERLAY_BYTES: usize = 64 * 1024 * 1024;
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_FULL_CONTENT_LINES: usize = 120;
pub const MAX_HUNK_EDITS: usize = 128;
pub const DEFAULT_MAX_LSP_PROCS: usize = 4;
pub const MIN_MAX_LSP_PROCS: usize = 1;
pub const MAX_MAX_LSP_PROCS: usize = 32;
pub const MAX_DIAG_PATHS: usize = 64;
pub const MAX_WAIT_READY_MS: u64 = 5_000;
pub const DEFAULT_COLD_WAIT_READY_MS: u64 = 1_500;
const MAX_WARM_CHUNK_FILES: usize = 64;
const MAX_WARM_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPLAY_OPEN_FILES: usize = 64;
const MAX_EXTRA_BUFFERS: usize = 128;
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
      return h.wait_ready(Duration::ZERO, Duration::ZERO);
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
#[derive(Clone, Debug, PartialEq, Eq)] pub struct WorkspaceSummary { pub workspace: PathBuf, pub detected_languages: Vec<String>, pub available_tools: Vec<String> }
#[derive(Clone, Debug, PartialEq, Eq)] pub struct SymbolLocation { pub file: String, pub line: u32, pub column: u32 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateEditReport {
  pub workspace: PathBuf,
  pub file: String, pub clean: bool, pub committed: bool, pub degraded: bool, pub introduced_error_count: usize,
  pub resolved_count: usize, pub pre_existing_count: usize, pub introduced_diagnostics: Vec<NormalizedDiagnostic>,
  /// Servers whose speculative check ran to completion. Empty means nothing validated the edit.
  pub validated_by: Vec<&'static str>,
  /// Trust-gated servers skipped for this file.
  pub skipped_untrusted: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}
impl ValidateEditReport {
  /// `true` when every routed server was trust-gated, so the edit was never validated (and never written).
  #[must_use]
  pub fn is_unvalidated_untrusted(&self) -> bool { self.validated_by.is_empty() && !self.skipped_untrusted.is_empty() }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSymbolReport {
  pub workspace: PathBuf,
  pub file: String, pub matched_line: u32, pub hover: Option<String>, pub definitions: Vec<SymbolLocation>,
  pub prod_references: Vec<SymbolLocation>, pub test_references: Vec<SymbolLocation>, pub total_references: usize, pub next_cursor: Option<String>,
  /// Trust-gated servers skipped for this file.
  pub skipped_untrusted: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub(crate) struct FileStamp(pub Option<SystemTime>, pub u64);
pub(crate) fn stat_stamp(p: &Path) -> Result<FileStamp, KvorError> {
  let m = fs::metadata(p).map_err(|e| KvorError::Io(p.to_path_buf(), e))?;
  if !m.is_file() { return Err(PathError::NotARegularFile(p.to_path_buf()).into()); }
  if m.len() > MAX_FILE_BYTES { return Err(PathError::FileTooLarge(p.to_path_buf(), m.len()).into()); }
  Ok(FileStamp(m.modified().ok(), m.len()))
}

pub(crate) type RouteKey = (ToolId, PathBuf);

/// Routes that may run for one file, plus trust-gated tools that were filtered out before resolution/spawn.
pub(crate) struct RouteSelection { pub routes: Vec<RouteKey>, pub skipped: BTreeSet<ToolId> }
impl RouteSelection {
  pub(crate) fn skipped_bins(&self) -> Vec<&'static str> { skipped_bin_names(&self.skipped) }
}
type EvictedDoc = (Vec<RouteKey>, String);
type SessionGroup = (RouteKey, Vec<(Target, Vec<RouteKey>)>);
type OutcomeSlot = Option<Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError>>;
pub(crate) type FanoutOutcome = (ToolId, Result<(Vec<NormalizedDiagnostic>, ServerState), KvorError>);
pub(crate) type UnpinnedOverlayItem = (String, PathBuf, PathBuf, &'static str, Vec<RouteKey>, FileStamp);

pub(crate) struct DocEntry { pub canonical_path: PathBuf, pub workspace_root: PathBuf, pub lang: &'static str, pub routes: Vec<RouteKey>, pub disk_truth: TextBuffer, pub stamp: FileStamp, pub version: DocVersion, pub pins: u32, pub last_used: u64 }
#[derive(Default)] pub(crate) struct OverlayInner { pub(crate) docs: HashMap<String, DocEntry>, pub total_bytes: usize, pub unleased_bytes: usize, clock: u64 }
impl OverlayInner {
  pub(crate) fn contains(&self, uri: &str) -> bool { self.docs.contains_key(uri) }
  pub(crate) fn get_truth(&self, uri: &str) -> Option<TextBuffer> { self.docs.get(uri).map(|e| e.disk_truth.clone()) }
  pub(crate) fn peek_fresh(&self, uri: &str, stamp: FileStamp) -> Option<TextBuffer> {
    self.docs.get(uri).filter(|e| e.stamp == stamp).map(|e| e.disk_truth.clone())
  }
  pub(crate) fn next_ver(&self, uri: &str) -> DocVersion { self.docs.get(uri).map_or(DocVersion::INITIAL, |e| e.version.next()) }
  pub(crate) fn touch_hit(&mut self, uri: &str, stamp: FileStamp, routes: &[RouteKey]) -> Option<(DocVersion, TextBuffer)> {
    let e = self.docs.get_mut(uri).filter(|e| e.stamp == stamp)?;
    self.clock = self.clock.wrapping_add(1);
    e.last_used = self.clock;
    for r in routes { if !e.routes.contains(r) { e.routes.push(r.clone()); } }
    if e.pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_sub(e.disk_truth.resident_bytes()); }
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
      if old.pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_sub(osz); }
      old.pins
    } else { 0 };
    let pins = if add_pin { old_pins.saturating_add(1) } else { old_pins };
    self.total_bytes = self.total_bytes.saturating_add(new_sz);
    if pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_add(new_sz); }
    self.docs.insert(uri, DocEntry { canonical_path, workspace_root, lang, routes, disk_truth, stamp, version, pins, last_used: self.clock });
  }
  pub(crate) fn unpin(&mut self, uri: &str, new_ver: Option<DocVersion>) {
    if let Some(e) = self.docs.get_mut(uri) {
      if let Some(v) = new_ver { e.version = v; }
      if e.pins > 0 {
        e.pins -= 1;
        if e.pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_add(e.disk_truth.resident_bytes()); }
      }
    }
  }
  pub(crate) fn remove(&mut self, uri: &str) -> Option<DocEntry> {
    let rm = self.docs.remove(uri)?;
    let sz = rm.disk_truth.resident_bytes();
    self.total_bytes = self.total_bytes.saturating_sub(sz);
    if rm.pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_sub(sz); }
    Some(rm)
  }
  pub(crate) fn remove_unpinned_with_prefix(&mut self, pfx: &str) -> Vec<EvictedDoc> {
    let ks: Vec<String> = self.docs.iter().filter(|(u, e)| e.pins == 0 && norm_uri(u).starts_with(pfx)).map(|(u, _)| u.clone()).collect();
    ks.into_iter().filter_map(|k| self.remove(&k).map(|rm| (rm.routes, k))).collect()
  }
  pub(crate) fn evict(&mut self, cap: usize) -> Vec<EvictedDoc> {
    if self.unleased_bytes <= cap { return Vec::new(); }
    let mut cands: Vec<(u64, String)> = self.docs.iter().filter(|(_, e)| e.pins == 0).map(|(u, e)| (e.last_used, u.clone())).collect();
    cands.sort_unstable_by_key(|(lu, _)| *lu);
    let mut out = Vec::new();
    for (_, k) in cands {
      if self.unleased_bytes <= cap { break; }
      if let Some(rm) = self.remove(&k) { out.push((rm.routes, k)); }
    }
    out
  }
}

pub type CustomSpawner = dyn Fn(ToolId, &Path, &str) -> Result<LspServerHandle, KvorError> + Send + Sync;
type LeaseSlot = Arc<(Mutex<bool>, Condvar)>;

pub(crate) struct PoolEntry { pub handle: Arc<LspServerHandle>, pub workspace_root: PathBuf, pub last_used: Instant }

pub(crate) struct SessionShared {
  pub allowed: AllowedRoots, pub active_ws: Mutex<PathBuf>, pub servers: Mutex<HashMap<RouteKey, PoolEntry>>,
  pub breakers: Mutex<HashMap<RouteKey, Arc<Mutex<CircuitBreaker>>>>, pub spawner: Option<Arc<CustomSpawner>>,
  pub leases: Mutex<HashMap<String, LeaseSlot>>, pub overlay: Mutex<OverlayInner>, pub overlay_cap: usize,
  pub max_lsp_procs: AtomicUsize, pub idle_ttl_override: Mutex<Option<Duration>>, pub telemetry: TelemetryRecorder,
  /// Current trust snapshot; replaced (never mutated in place) on reload.
  pub trust: Mutex<Arc<TrustPolicy>>,
  /// `~/.kvor` (or an injected test dir) the store is reloaded from on `set_workspace`; `None` = static policy.
  pub trust_store_dir: Mutex<Option<PathBuf>>,
  pub read_only: AtomicBool,
}

pub struct WorkspaceSession { pub(crate) inner: Arc<SessionShared>, scanner: WorkspaceScanner }

pub(crate) struct UriLeaseGuard(LeaseSlot);
impl Drop for UriLeaseGuard {
  fn drop(&mut self) { let mut g = lk(&self.0.0); *g = false; self.0.1.notify_one(); }
}

struct OverlayPinGuard<'a> { sess: &'a WorkspaceSession, uris: Vec<String> }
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

impl SessionShared {
  pub(crate) fn active_workspace(&self) -> PathBuf { lk(&self.active_ws).clone() }

  fn lease_slot(&self, uri: &str) -> LeaseSlot {
    let mut m = lk(&self.leases);
    if m.len() > 4096 { m.retain(|_, s| Arc::strong_count(s) > 1 || *lk(&s.0)); }
    Arc::clone(m.entry(uri.to_owned()).or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new()))))
  }

  pub(crate) fn lock_uri(&self, uri: &str) -> Result<UriLeaseGuard, KvorError> {
    let slot = self.lease_slot(uri);
    let mut g = lk(&slot.0);
    if *g {
      g = slot.1.wait_timeout_while(g, LEASE_TIMEOUT, |&mut b| b).unwrap_or_else(PoisonError::into_inner).0;
      if *g { return Err(KvorError::Busy("URI is locked".into())); }
    }
    *g = true; drop(g); Ok(UriLeaseGuard(slot))
  }

  pub(crate) fn try_lock_uri(&self, uri: &str) -> Option<UriLeaseGuard> {
    let slot = self.lease_slot(uri);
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

  /// `pending` lists keys of not-yet-started groups in the same call; they are evicted only as a last resort.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn acquire_lsp_with_pending(&self, ws: &Path, subroot: &Path, tool: ToolId, ext: &str, active_keys: &[RouteKey], pending: &[RouteKey], skip_replay: Option<&str>) -> Result<Arc<LspServerHandle>, KvorError> {
    if !self.trust_policy().allows(tool, subroot) { return Err(KvorError::Untrusted { tool: tool.bin_name() }); }
    let key = (tool, subroot.to_path_buf());
    let max_procs = self.max_lsp_procs.load(Ordering::Relaxed).clamp(MIN_MAX_LSP_PROCS, MAX_MAX_LSP_PROCS);
    let mut to_drop = Vec::new();
    {
      let mut m = lk(&self.servers);
      let closed: Vec<_> = m.iter().filter(|(_, e)| e.handle.is_closed()).map(|(k, _)| k.clone()).collect();
      for ck in closed { if let Some(rm) = m.remove(&ck) { to_drop.push(rm); } }
      if let Some(ex) = m.get_mut(&key) {
        ex.last_used = Instant::now();
        let h = Arc::clone(&ex.handle);
        drop(m); drop(to_drop); return Ok(h);
      }
      evict_lru_locked(&mut m, max_procs.saturating_sub(1), active_keys, pending, &mut to_drop);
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
    let (chosen, need_replay) = {
      let mut m = lk(&self.servers);
      if let Some(w) = m.get_mut(&key).filter(|e| !e.handle.is_closed()) { w.last_used = Instant::now(); (Arc::clone(&w.handle), false) } else {
        evict_lru_locked(&mut m, max_procs.saturating_sub(1), active_keys, pending, &mut race_drop);
        m.insert(key.clone(), PoolEntry { handle: Arc::clone(&spawned), workspace_root: ws.to_path_buf(), last_used: Instant::now() });
        (Arc::clone(&spawned), true)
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

/// Evicts until `map.len() <= target_max`, maximising `(idle_ms + 1) * weight` among unpinned entries.
///
/// Two passes keep a directory call from thrashing: first prefer entries outside `active_keys` that are also not
/// among the call's `pending` (not-yet-started) groups; only when none remain fall back to any unpinned entry
/// outside `active_keys`, so the pool cap still holds whenever an evictable entry exists.
fn evict_lru_locked(map: &mut HashMap<RouteKey, PoolEntry>, target_max: usize, active_keys: &[RouteKey], pending: &[RouteKey], to_drop: &mut Vec<PoolEntry>) {
  let now = Instant::now();
  let eviction_score = |k: &RouteKey, e: &PoolEntry| {
    let idle = now.saturating_duration_since(e.last_used);
    (idle.as_millis().saturating_add(1).saturating_mul(u128::from(k.0.weight())), idle, k.0.weight())
  };
  while map.len() > target_max {
    let evictable = |k: &RouteKey, e: &PoolEntry| !active_keys.contains(k) && Arc::strong_count(&e.handle) == 1;
    let pick = |skip_pending: bool| {
      map.iter()
        .filter(|(k, e)| evictable(k, e) && !(skip_pending && pending.contains(k)))
        .max_by_key(|(k, e)| eviction_score(k, e))
        .map(|(k, _)| k.clone())
    };
    let Some(victim) = pick(true).or_else(|| pick(false)) else { break };
    if let Some(rm) = map.remove(&victim) { to_drop.push(rm); }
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
    let trust = TrustPolicy::load(trust_store_dir.as_deref(), None);
    let inner = Arc::new(SessionShared {
      allowed, active_ws: Mutex::new(ws), servers: Mutex::new(HashMap::new()), breakers: Mutex::new(HashMap::new()),
      spawner, leases: Mutex::new(HashMap::new()), overlay: Mutex::new(OverlayInner::default()), overlay_cap,
      max_lsp_procs: AtomicUsize::new(DEFAULT_MAX_LSP_PROCS), idle_ttl_override: Mutex::new(None),
      telemetry: TelemetryRecorder::new(StatsStore::from_env().ok()),
      trust: Mutex::new(Arc::new(trust)), trust_store_dir: Mutex::new(trust_store_dir),
      read_only: AtomicBool::new(false),
    });
    let scanner = WorkspaceScanner::spawn(&inner, DEFAULT_SCAN_INTERVAL);
    Ok(Self { inner, scanner })
  }

  #[must_use]
  pub fn with_stats_store(mut self, store: StatsStore) -> Self {
    self.scanner.shutdown();
    if let Some(sh) = Arc::get_mut(&mut self.inner) { sh.telemetry = TelemetryRecorder::new(Some(store)); }
    self.scanner = WorkspaceScanner::spawn(&self.inner, DEFAULT_SCAN_INTERVAL);
    self
  }

  #[must_use] pub fn with_max_lsp_procs(self, max_lsp_procs: usize) -> Self { self.inner.max_lsp_procs.store(max_lsp_procs.clamp(MIN_MAX_LSP_PROCS, MAX_MAX_LSP_PROCS), Ordering::Relaxed); self }
  #[must_use] pub fn with_idle_ttl(self, ttl: Duration) -> Self { *lk(&self.inner.idle_ttl_override) = Some(ttl); self }
  #[must_use] pub fn with_scan_interval(self, interval: Duration) -> Self { self.scanner.restart_with_interval(&self.inner, interval); self }
  #[must_use] pub fn with_read_only(self, read_only: bool) -> Self { self.inner.read_only.store(read_only, Ordering::Relaxed); self }
  #[must_use] pub fn is_read_only(&self) -> bool { self.inner.read_only.load(Ordering::Relaxed) }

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

  #[must_use] pub fn trust_policy(&self) -> Arc<TrustPolicy> { self.inner.trust_policy() }
  pub fn scan_once(&self) { self.scanner.scan_once(&self.inner); }
  #[must_use] pub fn max_lsp_procs(&self) -> usize { self.inner.max_lsp_procs.load(Ordering::Relaxed) }
  #[must_use] pub fn active_server_count(&self) -> usize { self.inner.active_server_count() }
  #[must_use] pub fn allowed_roots(&self) -> &AllowedRoots { &self.inner.allowed }
  #[must_use] pub fn active_workspace(&self) -> PathBuf { self.inner.active_workspace() }
  #[must_use] pub fn active_workspace_id(&self) -> WorkspaceId { WorkspaceId::from_canonical_dir(&self.active_workspace()) }
  #[must_use] pub fn unleased_overlay_bytes(&self) -> usize { lk(&self.inner.overlay).unleased_bytes }
  #[must_use] pub fn telemetry(&self) -> &TelemetryRecorder { &self.inner.telemetry }
  pub(crate) fn res_file(&self, ws: &Path, c: &Path) -> Result<ValidatedWorkspacePath, KvorError> { Ok(ValidatedWorkspacePath::resolve_under_canonical_workspace(&self.inner.allowed, ws, c)?) }

  pub(crate) fn active_routes_for_tools(&self, ws: &Path, canon_file: &Path, tools: &[ToolId], ext: &str) -> Result<RouteSelection, KvorError> {
    let (mut tool_cache, mut subroot_cache) = (HashMap::new(), HashMap::new());
    self.active_routes_for_tools_cached(ws, canon_file, tools, ext, &self.inner.trust_policy(), &mut tool_cache, &mut subroot_cache)
  }

  /// Selects runnable routes for one file. Trust-gated tools on untrusted subroots are dropped *before*
  /// `resolve_tool` and before the custom spawner is consulted, and reported in `skipped`. Raises
  /// `ToolNotInstalled` only when nothing was routed and nothing was trust-skipped.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn active_routes_for_tools_cached(
    &self,
    ws: &Path,
    canon_file: &Path,
    tools: &[ToolId],
    ext: &str,
    trust: &TrustPolicy,
    tool_cache: &mut HashMap<ToolId, bool>,
    subroot_cache: &mut HashMap<(PathBuf, ToolId), PathBuf>,
  ) -> Result<RouteSelection, KvorError> {
    let mut selection = RouteSelection { routes: Vec::with_capacity(tools.len()), skipped: BTreeSet::new() };
    for &tool in tools {
      let trusted_subroot = if tool.executes_repo_code() {
        let subroot = resolve_subroot_cached(&self.inner.allowed, ws, canon_file, tool, subroot_cache);
        if !trust.is_trusted(&subroot) { selection.skipped.insert(tool); continue; }
        Some(subroot)
      } else { None };
      let available = self.inner.spawner.is_some() || *tool_cache.entry(tool).or_insert_with(|| resolve_tool(tool).is_some());
      if available {
        let subroot = trusted_subroot.unwrap_or_else(|| resolve_subroot_cached(&self.inner.allowed, ws, canon_file, tool, subroot_cache));
        selection.routes.push((tool, subroot));
      }
    }
    if selection.routes.is_empty() && selection.skipped.is_empty() {
      Err(KvorError::ToolNotInstalled { tool: tools.first().map_or("lsp", |t| t.bin_name()), extension: ext.to_owned() })
    } else {
      Ok(selection)
    }
  }

  /// Resolves the canonical call workspace without mutating `active_workspace()`.
  ///
  /// # Errors
  /// Returns [`KvorError::Path`] if `explicit_ws` escapes `AllowedRoots` or is not a directory,
  /// or if any target escapes the resolved workspace or `AllowedRoots`, or targets span multiple workspaces.
  pub fn resolve_call_workspace(&self, explicit_ws: Option<&Path>, targets: &[&Path]) -> Result<PathBuf, KvorError> {
    let active = self.active_workspace();
    if let Some(raw_ws) = explicit_ws {
      validate_raw_path_with_roots(raw_ws, Some(&self.inner.allowed))?;
      let candidate = if raw_ws.is_absolute() { raw_ws.to_path_buf() } else { active.join(raw_ws) };
      let ws = self.inner.allowed.validate_workspace_dir(&candidate)?;
      for &raw_target in targets {
        validate_raw_path_with_roots(raw_target, Some(&self.inner.allowed))?;
        if !raw_target.is_absolute() {
          check_rel_escape(raw_target)?;
        } else if !lex_starts_with(raw_target, &ws) {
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
      validate_raw_path_with_roots(raw_target, Some(&self.inner.allowed))?;
      let cand_ws = if raw_target.is_absolute() {
        if lex_starts_with(raw_target, &active) {
          active.clone()
        } else if let Some(root) = self.inner.allowed.longest_matching_root(raw_target) {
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
    validate_raw_path_with_roots(candidate, Some(&self.inner.allowed))?;
    let cur = self.active_workspace();
    let target = if candidate.is_absolute() { candidate.to_path_buf() } else { cur.join(candidate) };
    let next = self.inner.allowed.validate_workspace_dir(&target)?;
    trace_ws(&next);
    let prev = std::mem::replace(&mut *lk(&self.inner.active_ws), next.clone());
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
    }
    self.inner.reload_trust();
    let (langs, tools) = probe_workspace_languages(&self.inner.allowed, &next);
    let avail = ToolId::ALL.into_iter().filter(|&t| (tools.is_empty() || tools.contains(&t)) && resolve_tool(t).is_some()).map(|t| t.bin_name().to_owned()).collect();
    Ok(WorkspaceSummary { workspace: next, detected_languages: langs.into_iter().collect(), available_tools: avail })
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

    if paths.is_none()
      && let Some(raw) = single_path.filter(|_| !root)
      && !fs::symlink_metadata(prep_candidate(&self.inner.allowed, &ws, raw)?).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
      let vp = self.res_file(&ws, raw)?;
      let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
      let selection = self.active_routes_for_tools(&ws, vp.canonical(), spec.tools, &ext)?;
      for &tool in &selection.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
      let skipped_untrusted = selection.skipped_bins();
      let routes = selection.routes;
      if routes.is_empty() {
        trace_route("-", spec.lang, true);
        return Ok((CheckReport {
          skipped_files: 1, skipped_untrusted, server_status: collect_server_status(statuses),
          ..mk_rep(&ws, 0, false, Vec::new())
        }, false));
      }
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

    let (targets, unsupported_skipped, use_dir_default_sev) = if let Some(ps) = paths {
      collect_targets_lenient_ext(&self.inner.allowed, &ws, ps)?
    } else {
      let raw_vec = single_path.filter(|_| !root).map(|p| vec![p.to_path_buf()]).unwrap_or_default();
      (collect_targets(&self.inner.allowed, &ws, &raw_vec)?, 0usize, true)
    };
    let (mut by_group, mut tset, mut lset) = (BTreeMap::<RouteKey, Vec<(Target, Vec<RouteKey>)>>::new(), BTreeSet::new(), BTreeSet::new());
    let (mut tool_cache, mut subroot_cache, trust) = (HashMap::new(), HashMap::new(), self.inner.trust_policy());
    let (mut skipped_tools, mut skipped_untrusted_files) = (BTreeSet::new(), 0usize);
    for t in &targets {
      let selection = self.active_routes_for_tools_cached(&ws, t.path.canonical(), t.spec.tools, &t.ext, &trust, &mut tool_cache, &mut subroot_cache)?;
      for &tool in &selection.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
      skipped_tools.extend(selection.skipped.iter().copied());
      if selection.routes.is_empty() { skipped_untrusted_files += 1; continue; }
      let routes = selection.routes;
      lset.insert(t.spec.lang);
      for (tool, sr) in &routes { tset.insert(*tool); by_group.entry((*tool, sr.clone())).or_default().push((t.clone(), routes.clone())); }
    }
    trace_route(match tset.len() { 0 => "-", 1 => tset.iter().next().map_or("-", |x| x.bin_name()), _ => "multi" }, match lset.len() { 0 => "-", 1 => lset.iter().next().copied().unwrap_or("-"), _ => "multi" }, true);
    let checked_files = targets.len() - skipped_untrusted_files;
    let total_skipped_files = unsupported_skipped + skipped_untrusted_files;
    let skipped_untrusted = skipped_bin_names(&skipped_tools);
    if by_group.is_empty() {
      return Ok((CheckReport {
        skipped_files: total_skipped_files, skipped_untrusted, server_status: collect_server_status(statuses),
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
      skipped_files: total_skipped_files, skipped_untrusted, server_status: collect_server_status(statuses),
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
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn inspect_symbol(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inc_refs: bool, max_refs: usize, cursor: Option<&str>) -> Result<InspectSymbolReport, KvorError> {
    self.inspect_symbol_with(file, line, symbol, occ, col_1b, inc_refs, max_refs, cursor, CallOptions::default())
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn inspect_symbol_with(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inc_refs: bool, max_refs: usize, cursor: Option<&str>, opts: CallOptions<'_>) -> Result<InspectSymbolReport, KvorError> {
    let off = match cursor { None | Some("") => 0, Some(s) => s.parse::<usize>().map_err(|_| KvorError::EditConflict("invalid cursor".into()))? };
    let ws = self.resolve_call_workspace(opts.workspace, &[file])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let vp = self.res_file(&ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    let selection = self.active_routes_for_tools(&ws, vp.canonical(), spec.tools, &ext)?;
    for &tool in &selection.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
    let skipped_untrusted = selection.skipped_bins();
    let routes = selection.routes;
    if routes.is_empty() {
      trace_route("-", spec.lang, true);
      return Ok(InspectSymbolReport {
        workspace: ws, file: vp.rel_slash().to_owned(), matched_line: line.get(), hover: None, definitions: Vec::new(),
        prod_references: Vec::new(), test_references: Vec::new(), total_references: 0, next_cursor: None, skipped_untrusted,
        server_status: collect_server_status(statuses),
      });
    }
    let (ver, buf, updated) = self.ensure_overlay_pinned(&vp, spec.lang, &routes, None, &ws)?;
    let _pin = OverlayPinGuard { sess: self, uris: vec![vp.file_uri().to_owned()] };

    let sem_sel = self.active_routes_for_tools(&ws, vp.canonical(), spec.semantic, &ext)?;
    for &tool in &sem_sel.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
    let cands = sem_sel.routes;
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
      let (uri, pos) = (vp.file_uri(), anc.lsp_pos);
      let (hv, df, rf) = thread::scope(|s| {
        let (a, b, c) = (s.spawn(|| h.hover(uri, pos)), s.spawn(|| h.goto_definition(uri, pos)), s.spawn(|| if inc_refs { h.references(uri, pos) } else { Ok(Vec::new()) }));
        (a.join().unwrap_or(Err(LspError::Protocol("panic"))), b.join().unwrap_or(Err(LspError::Protocol("panic"))), c.join().unwrap_or(Err(LspError::Protocol("panic"))))
      });
      let (hover, def_locs, ref_locs) = match (hv, df, rf) {
        (Ok(hv), Ok(dl), Ok(rl)) => (hv, dl, rl),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
          record_server_status(&mut statuses, *tool, ServerState::Degraded);
          last_err = Some(e.into());
          continue;
        }
      };
      let st = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
      record_server_status(&mut statuses, *tool, st);
      if hover.is_none() && def_locs.is_empty() && ref_locs.is_empty() && idx + 1 < cands.len() {
        empty_fb = Some((*tool, caps.position_encoding, anc.matched_line.get()));
        continue;
      }
      trace_route(tool.bin_name(), spec.lang, true);
      let report = self.build_inspect_report(&ws, &vp, &buf, caps.position_encoding, anc.matched_line.get(), hover, &def_locs, &ref_locs, off, max_refs);
      return Ok(InspectSymbolReport {
        skipped_untrusted,
        server_status: collect_server_status(statuses),
        ..report
      });
    }
    if let Some((tool, enc, ml)) = empty_fb {
      trace_route(tool.bin_name(), spec.lang, true);
      let report = self.build_inspect_report(&ws, &vp, &buf, enc, ml, None, &[], &[], off, max_refs);
      return Ok(InspectSymbolReport {
        skipped_untrusted,
        server_status: collect_server_status(statuses),
        ..report
      });
    }
    Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.semantic[0].bin_name(), extension: ext }))
  }

  #[allow(clippy::too_many_arguments)]
  fn build_inspect_report(&self, ws: &Path, vp: &ValidatedWorkspacePath, buf: &TextBuffer, enc: PositionEncoding, matched_line: u32, hover: Option<String>, def_locs: &[LspLocation], ref_locs: &[LspLocation], off: usize, max_refs: usize) -> InspectSymbolReport {
    let (mut uri_cache, mut buf_cache) = (HashMap::new(), HashMap::new());
    buf_cache.insert(vp.file_uri().to_owned(), Some(buf.clone()));
    let definitions = self.materialize_locs(&self.dedup_raw_locs(ws, def_locs, Some(16), &mut uri_cache), enc, &mut buf_cache);
    let dedup_refs = self.dedup_raw_locs(ws, ref_locs, None, &mut uri_cache);
    let total = dedup_refs.len();
    let end = off.saturating_add(max_refs.clamp(1, 50)).min(total);
    let page = self.materialize_locs(if off < total { &dedup_refs[off..end] } else { &[] }, enc, &mut buf_cache);
    trace_base(buf_cache.values().flatten().fold(0_u64, |a, b| a.saturating_add(estimate_tokens_bytes(b.as_str().as_bytes()))));
    let (mut prod, mut test) = (Vec::new(), Vec::new());
    for l in page { if is_test_path(&l.file) { test.push(l); } else { prod.push(l); } }
    InspectSymbolReport {
      workspace: ws.to_path_buf(), file: vp.rel_slash().to_owned(), matched_line, hover, definitions,
      prod_references: prod, test_references: test, total_references: total,
      next_cursor: (end < total).then(|| end.to_string()), skipped_untrusted: Vec::new(),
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
    self.validate_edit_inner_with(file, edits, full_content, write_if_clean, cross_file, None, opts)
  }

  #[cfg(test)]
  pub(crate) fn validate_edit_inner(&self, file: &Path, edits: Option<&[HunkEdit]>, fc: Option<&str>, write_if_clean: bool, cross_file: bool, hook: Option<&dyn Fn() -> Result<(), KvorError>>) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_inner_with(file, edits, fc, write_if_clean, cross_file, hook, CallOptions::default())
  }

  #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
  pub(crate) fn validate_edit_inner_with(&self, file: &Path, edits: Option<&[HunkEdit]>, fc: Option<&str>, write_if_clean: bool, cross_file: bool, hook: Option<&dyn Fn() -> Result<(), KvorError>>, opts: CallOptions<'_>) -> Result<ValidateEditReport, KvorError> {
    if write_if_clean && self.is_read_only() { return Err(KvorError::ReadOnly); }
    if edits.is_some_and(|e| !e.is_empty()) == fc.is_some() { return Err(KvorError::EditConflict("pass `edits` or `full_content`".into())); }
    let ws = self.resolve_call_workspace(opts.workspace, &[file])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let (vp, exists) = ValidatedWorkspacePath::resolve_allow_missing(&self.inner.allowed, &ws, file)?;
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    let selection = self.active_routes_for_tools(&ws, vp.canonical(), spec.tools, &ext)?;
    for &tool in &selection.skipped { record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped); }
    let skipped_untrusted = selection.skipped_bins();
    let routes = selection.routes;
    trace_route(match routes.as_slice() { [] => "-", [only] => only.0.bin_name(), _ => "multi" }, spec.lang, true);
    if let Some(s) = fc {
      if s.len() as u64 > MAX_FILE_BYTES { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
      if s.as_bytes().contains(&0) { return Err(KvorError::BinaryOrInvalidUtf8(vp.canonical().to_path_buf())); }
    } else if !exists {
      return Err(KvorError::EditConflict("new file; pass `full_content`".into()));
    }
    if routes.is_empty() {
      return Ok(ValidateEditReport {
        workspace: ws, file: vp.rel_slash().to_owned(), clean: false, committed: false, degraded: false, introduced_error_count: 0,
        resolved_count: 0, pre_existing_count: 0, introduced_diagnostics: Vec::new(), validated_by: Vec::new(), skipped_untrusted,
        server_status: collect_server_status(statuses),
      });
    }
    let guard = self.inner.lock_uri(vp.file_uri())?;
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
    if write_if_clean && clean {
      atomic_write_file(vp.canonical(), pbuf.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      let commit_ver = if can_parallel { sv } else { lk(&self.inner.overlay).next_ver(&lease.uri) };
      if can_parallel {
        for h in &lease.handles { let _ = h.did_save(&lease.uri); }
      } else {
        for (t, sr) in &routes {
          if let Some(w) = self.inner.peek_warm_server(*t, sr) { let _ = w.sync_document(&lease.uri, spec.lang, commit_ver, pbuf.as_str()); let _ = w.did_save(&lease.uri); }
        }
      }
      let was_pinned = lease.pinned;
      lease.pinned = false; lease.committed = true; committed = true;
      self.mut_ov(|ov| {
        ov.upsert(vp.file_uri().to_owned(), vp.canonical().to_path_buf(), ws.clone(), spec.lang, routes, pbuf, st, commit_ver, false);
        if was_pinned { ov.unpin(&lease.uri, None); }
      });
    }
    if fc.is_none() { trace_base(base_tok.saturating_mul(if committed { 2 } else { 1 })); }
    Ok(ValidateEditReport {
      workspace: ws, file: vp.rel_slash().to_owned(), clean, committed, degraded, introduced_error_count,
      resolved_count, pre_existing_count, introduced_diagnostics: intro, validated_by, skipped_untrusted,
      server_status: collect_server_status(statuses),
    })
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
    let (mut out, target_norm) = (Vec::new(), norm_uri(target_vp.file_uri()));
    let mut covered: HashSet<String> = HashSet::from([target_norm.clone()]);
    if let Some(ws_items) = h.workspace_diagnostics()? {
      for (raw_uri, raw_diags) in ws_items {
        let norm = norm_uri(&raw_uri);
        if norm == target_norm {
          if !raw_diags.is_empty() { out.extend(map_diags_raw(target_vp, tool, target_buf, enc, raw_diags)); }
          continue;
        }
        covered.insert(norm);
        if raw_diags.is_empty() { continue; }
        let Ok(cp) = file_uri_to_path_with_roots(&raw_uri, Some(&self.inner.allowed)) else { continue };
        let Ok(ovp) = ValidatedWorkspacePath::resolve_under_canonical_workspace(&self.inner.allowed, ws, &cp) else { continue };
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
      let OverlayInner { ref mut docs, ref mut unleased_bytes, .. } = *ov;
      let mut pinned = Vec::with_capacity(cands.len());
      for (_, uri) in cands {
        if let Some(e) = docs.get_mut(&uri) {
          if e.pins == 0 { *unleased_bytes = unleased_bytes.saturating_sub(e.disk_truth.resident_bytes()); }
          e.pins = e.pins.saturating_add(1);
          pinned.push((uri, e.canonical_path.clone(), e.lang, e.version, e.disk_truth.clone()));
        }
      }
      pinned
    };
    if !warm.is_empty() {
      let _pg = OverlayPinGuard { sess: self, uris: warm.iter().map(|(u, ..)| u.clone()).collect() };
      let mut valid = Vec::with_capacity(warm.len());
      for (uri, cp, lang, ver, buf) in &warm {
        if let Ok(ovp) = ValidatedWorkspacePath::resolve_under_canonical_workspace(&self.inner.allowed, ws, cp) {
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

  fn dedup_raw_locs(&self, ws: &Path, locs: &[LspLocation], cap: Option<usize>, uri_cache: &mut HashMap<String, Option<ValidatedWorkspacePath>>) -> Vec<(ValidatedWorkspacePath, LspPosition)> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for loc in locs {
      let vp_opt = uri_cache.entry(norm_uri(&loc.uri)).or_insert_with(|| {
        file_uri_to_path_with_roots(&loc.uri, Some(&self.inner.allowed)).ok().and_then(|rp| self.res_file(ws, &rp).ok())
      });
      let Some(vp) = vp_opt.as_ref() else { continue };
      if seen.insert((vp.rel_slash().to_owned(), loc.range.start.line, loc.range.start.character)) {
        out.push((vp.clone(), loc.range.start));
        if cap.is_some_and(|mx| out.len() >= mx) { break; }
      }
    }
    out
  }

  fn materialize_locs(&self, items: &[(ValidatedWorkspacePath, LspPosition)], enc: PositionEncoding, buf_cache: &mut HashMap<String, Option<TextBuffer>>) -> Vec<SymbolLocation> {
    let (mut seen, mut out) = (BTreeSet::new(), Vec::with_capacity(items.len()));
    for (vp, start) in items {
      let b_opt = buf_cache.entry(vp.file_uri().to_owned()).or_insert_with(|| {
        if let Some(b) = lk(&self.inner.overlay).get_truth(vp.file_uri()) { trace_hit(true); Some(b) }
        else { read_utf8(vp.canonical()).ok().map(TextBuffer::from_string).inspect(|_| trace_hit(false)) }
      });
      let (l, c) = b_opt.as_ref().map_or((start.line.saturating_add(1), start.character.saturating_add(1)), |b| {
        let (l, c, _) = b.lsp_to_human_line_col(*start, enc);
        (l, c)
      });
      if seen.insert((vp.rel_slash().to_owned(), l, c)) {
        out.push(SymbolLocation { file: vp.rel_slash().to_owned(), line: l, column: c });
      }
    }
    out
  }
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
/// Returns [`KvorError::EditConflict`] on empty `old_text`, > 128 hunks, missing match, ambiguity, or > 10 MiB.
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
      it.nth(o).ok_or_else(|| KvorError::EditConflict(format!("hunk #{idx} occurrence {o} missing")))?
    } else {
      let first = it.next().ok_or_else(|| KvorError::EditConflict(format!("hunk #{idx} not found")))?;
      if it.next().is_some() { return Err(KvorError::EditConflict(format!("hunk #{idx} ambiguous"))); }
      first
    };
    let nl = cur.len().saturating_sub(h.old_text.len()).checked_add(h.new_text.len()).ok_or_else(|| KvorError::EditConflict("overflow".into()))?;
    if nl > max_bytes { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
    cur.replace_range(pos..pos + h.old_text.len(), &h.new_text);
  }
  Ok(cur)
}

pub(crate) fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), KvorError> {
  let parent = target.parent().ok_or_else(|| KvorError::Io(target.to_path_buf(), io::Error::other("no parent")))?;
  if !parent.exists() { fs::create_dir_all(parent).map_err(|e| KvorError::Io(parent.to_path_buf(), e))?; }
  let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());
  let tmp = parent.join(format!(".kvor-tmp-{}-{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let wr = opts.open(&tmp).and_then(|mut f| {
    f.write_all(bytes)?;
    if let Some(p) = existing_perms { let _ = f.set_permissions(p); }
    f.sync_all()
  });
  if let Err(e) = wr {
    let _ = fs::remove_file(&tmp); return Err(KvorError::Io(target.to_path_buf(), e));
  }
  let mut err = None;
  for a in 0..5 { match fs::rename(&tmp, target) { Ok(()) => return Ok(()), Err(e) => { err = Some(e); if a < 4 { thread::sleep(Duration::from_millis(15)); } } } }
  let _ = fs::remove_file(&tmp);
  Err(KvorError::Io(target.to_path_buf(), err.unwrap_or_else(|| io::Error::other("rename failed"))))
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
  use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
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
    assert!(!lk(&pool2.inner.servers).keys().any(|(t, _)| *t == ToolId::RustAnalyzer));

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

    evict_lru_locked(&mut map, 2, std::slice::from_ref(&own_key), std::slice::from_ref(&pending_key), &mut dropped);
    assert!(map.contains_key(&pending_key) && map.contains_key(&own_key) && !map.contains_key(&idle_key), "a pending group's warm server must outlive a higher-score idle one");

    evict_lru_locked(&mut map, 1, std::slice::from_ref(&own_key), std::slice::from_ref(&pending_key), &mut dropped);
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
        sess.get_diagnostics_with(None, Some(&sym_to_ws2.join("b.json")), CallOptions::default()),
        Err(KvorError::Path(PathError::OutsideWorkspace(_)))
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
}
