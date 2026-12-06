use crate::check::{CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, Target, collect_targets, norm_diag, probe_workspace_languages, read_utf8, route_extension, run_group};
use crate::path::{AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, file_uri_to_path_with_roots, path_to_file_uri, prep_candidate, validate_raw_path_with_roots};
use crate::telemetry::{StatsStore, TelemetryRecorder, WorkspaceId, bind_trace, cur_trace, estimate_tokens_bytes, trace_base, trace_hit, trace_route, trace_ws};
use crate::toolchain::{ToolId, resolve_tool};
use kvor_lsp::{BatchDoc, ByteSpan, CircuitBreaker, DocVersion, LspError, LspLocation, LspPosition, LspServerHandle, LspSpawnConfig, LspTextEdit, OneBasedLine, PositionEncoding, RawLspDiagnostic, SymbolAnchor, TextBuffer, norm_uri};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};

pub const MAX_OVERLAY_BYTES: usize = 64 * 1024 * 1024;
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_FULL_CONTENT_LINES: usize = 120;
pub const MAX_HUNK_EDITS: usize = 128;
const MAX_WARM_CHUNK_FILES: usize = 64;
const MAX_WARM_CHUNK_BYTES: usize = 16 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }

#[derive(Clone, Debug, PartialEq, Eq)] pub struct HunkEdit { pub old_text: String, pub new_text: String, pub occurrence: Option<usize> }
#[derive(Clone, Debug, PartialEq, Eq)] pub struct WorkspaceSummary { pub workspace: PathBuf, pub detected_languages: Vec<String>, pub available_tools: Vec<String> }
#[derive(Clone, Debug, PartialEq, Eq)] pub struct SymbolLocation { pub file: String, pub line: u32, pub column: u32 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateEditReport {
  pub file: String, pub clean: bool, pub committed: bool, pub introduced_error_count: usize,
  pub resolved_count: usize, pub pre_existing_count: usize, pub introduced_diagnostics: Vec<NormalizedDiagnostic>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSymbolReport {
  pub file: String, pub matched_line: u32, pub hover: Option<String>, pub definitions: Vec<SymbolLocation>,
  pub prod_references: Vec<SymbolLocation>, pub test_references: Vec<SymbolLocation>, pub total_references: usize, pub next_cursor: Option<String>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub(crate) struct FileStamp(Option<SystemTime>, u64);
pub(crate) fn stat_stamp(p: &Path) -> Result<FileStamp, KvorError> {
  let m = fs::metadata(p).map_err(|e| KvorError::Io(p.to_path_buf(), e))?;
  if !m.is_file() { return Err(PathError::NotARegularFile(p.to_path_buf()).into()); }
  if m.len() > MAX_FILE_BYTES { return Err(PathError::FileTooLarge(p.to_path_buf(), m.len()).into()); }
  Ok(FileStamp(m.modified().ok(), m.len()))
}

pub(crate) struct DocEntry { pub tool: ToolId, pub disk_truth: TextBuffer, pub stamp: FileStamp, pub version: DocVersion, pub pins: u32, pub last_used: u64 }
#[derive(Default)] pub(crate) struct OverlayInner { docs: HashMap<String, DocEntry>, pub total_bytes: usize, pub unleased_bytes: usize, clock: u64 }
impl OverlayInner {
  pub(crate) fn contains(&self, uri: &str) -> bool { self.docs.contains_key(uri) }
  pub(crate) fn get_truth(&self, uri: &str) -> Option<TextBuffer> { self.docs.get(uri).map(|e| e.disk_truth.clone()) }
  pub(crate) fn peek_fresh(&self, uri: &str, stamp: FileStamp) -> Option<TextBuffer> {
    self.docs.get(uri).filter(|e| e.stamp == stamp).map(|e| e.disk_truth.clone())
  }
  pub(crate) fn next_ver(&self, uri: &str) -> DocVersion { self.docs.get(uri).map_or(DocVersion::INITIAL, |e| e.version.next()) }
  pub(crate) fn touch_hit(&mut self, uri: &str, stamp: FileStamp) -> Option<(DocVersion, TextBuffer)> {
    let e = self.docs.get_mut(uri).filter(|e| e.stamp == stamp)?;
    self.clock = self.clock.wrapping_add(1);
    e.last_used = self.clock;
    if e.pins == 0 { self.unleased_bytes = self.unleased_bytes.saturating_sub(e.disk_truth.resident_bytes()); }
    e.pins = e.pins.saturating_add(1);
    Some((e.version, e.disk_truth.clone()))
  }
  pub(crate) fn upsert(&mut self, uri: String, tool: ToolId, disk_truth: TextBuffer, stamp: FileStamp, version: DocVersion, add_pin: bool) {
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
    self.docs.insert(uri, DocEntry { tool, disk_truth, stamp, version, pins, last_used: self.clock });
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
  pub(crate) fn remove_unpinned_with_prefix(&mut self, pfx: &str) {
    let ks: Vec<String> = self.docs.iter().filter(|(u, e)| e.pins == 0 && norm_uri(u).starts_with(pfx)).map(|(u, _)| u.clone()).collect();
    for k in ks { let _ = self.remove(&k); }
  }
  fn evict(&mut self, cap: usize) -> Vec<(ToolId, String)> {
    if self.unleased_bytes <= cap { return Vec::new(); }
    let mut cands: Vec<(u64, String)> = self.docs.iter().filter(|(_, e)| e.pins == 0).map(|(u, e)| (e.last_used, u.clone())).collect();
    cands.sort_unstable_by_key(|(lu, _)| *lu);
    let mut out = Vec::new();
    for (_, k) in cands {
      if self.unleased_bytes <= cap { break; }
      if let Some(rm) = self.remove(&k) { out.push((rm.tool, k)); }
    }
    out
  }
}

pub type CustomSpawner = dyn Fn(ToolId, &Path, &str) -> Result<LspServerHandle, KvorError> + Send + Sync;
type LeaseSlot = Arc<(Mutex<bool>, Condvar)>;

pub struct WorkspaceSession {
  allowed: AllowedRoots, active_ws: Mutex<PathBuf>, servers: Mutex<HashMap<(PathBuf, ToolId), Arc<LspServerHandle>>>,
  breakers: Mutex<HashMap<ToolId, Arc<Mutex<CircuitBreaker>>>>, spawner: Option<Arc<CustomSpawner>>,
  leases: Mutex<HashMap<String, LeaseSlot>>, overlay: Mutex<OverlayInner>, overlay_cap: usize,
  telemetry: TelemetryRecorder,
}

pub(crate) struct UriLeaseGuard(LeaseSlot);
impl Drop for UriLeaseGuard {
  fn drop(&mut self) { let mut g = lk(&self.0.0); *g = false; self.0.1.notify_one(); }
}

struct OverlayPinGuard<'a> { sess: &'a WorkspaceSession, ws: &'a Path, uris: Vec<String> }
impl Drop for OverlayPinGuard<'_> {
  fn drop(&mut self) { if !self.uris.is_empty() { self.sess.unpin_uris(self.ws, &self.uris); } }
}

pub(crate) enum RollbackMode { Unarmed, Restore { truth: TextBuffer, ver: DocVersion }, CloseNew }
pub(crate) struct SpeculativeLease<'a> {
  pub sess: &'a WorkspaceSession, pub ws: PathBuf, pub uri: String,
  pub h: Option<Arc<LspServerHandle>>, pub lang: &'static str, pub rb: RollbackMode, pub pinned: bool, pub committed: bool,
  pub _guard: UriLeaseGuard,
}
impl Drop for SpeculativeLease<'_> {
  fn drop(&mut self) {
    if !self.committed {
      match &self.rb {
        RollbackMode::Restore { truth, ver } => {
          let rv = *ver;
          if let Some(h) = &self.h {
            let _ = h.sync_document(&self.uri, self.lang, rv, truth.as_str());
            h.wait_drained(Duration::from_millis(250));
          }
          let was_pinned = self.pinned;
          self.sess.mut_ov(&self.ws, |ov| if was_pinned { ov.unpin(&self.uri, Some(rv)); });
        }
        RollbackMode::CloseNew => {
          if let Some(h) = &self.h {
            let _ = h.close_document(&self.uri);
            h.wait_drained(Duration::from_millis(250));
          }
          self.sess.mut_ov(&self.ws, |ov| { ov.remove(&self.uri); });
        }
        RollbackMode::Unarmed => {
          if self.pinned { self.sess.unpin_uris(&self.ws, std::slice::from_ref(&self.uri)); }
        }
      }
    }
  }
}

impl WorkspaceSession {
  /// # Errors
  /// Returns [`KvorError`] if `initial_ws` is outside `allowed` or not a directory.
  pub fn new(allowed: AllowedRoots, initial_ws: &Path) -> Result<Self, KvorError> {
    let ws = allowed.validate_workspace_dir(initial_ws)?;
    Ok(Self { allowed, active_ws: Mutex::new(ws), servers: Mutex::new(HashMap::new()), breakers: Mutex::new(HashMap::new()), spawner: None, leases: Mutex::new(HashMap::new()), overlay: Mutex::new(OverlayInner::default()), overlay_cap: MAX_OVERLAY_BYTES, telemetry: TelemetryRecorder::new(StatsStore::from_env().ok()) })
  }

  /// # Errors
  /// Returns [`KvorError`] if `initial_ws` is invalid.
  pub fn with_spawner(allowed: AllowedRoots, initial_ws: &Path, spawner: Arc<CustomSpawner>, cap: usize) -> Result<Self, KvorError> {
    let mut s = Self::new(allowed, initial_ws)?; s.spawner = Some(spawner); s.overlay_cap = cap; Ok(s)
  }

  #[must_use] pub fn with_stats_store(mut self, store: StatsStore) -> Self { self.telemetry = TelemetryRecorder::new(Some(store)); self }
  #[must_use] pub fn allowed_roots(&self) -> &AllowedRoots { &self.allowed }
  #[must_use] pub fn active_workspace(&self) -> PathBuf { lk(&self.active_ws).clone() }
  #[must_use] pub fn active_workspace_id(&self) -> WorkspaceId { WorkspaceId::from_canonical_dir(&self.active_workspace()) }
  #[must_use] pub fn unleased_overlay_bytes(&self) -> usize { lk(&self.overlay).unleased_bytes }
  #[must_use] pub fn telemetry(&self) -> &TelemetryRecorder { &self.telemetry }
  pub(crate) fn res_file(&self, ws: &Path, c: &Path) -> Result<ValidatedWorkspacePath, KvorError> { Ok(ValidatedWorkspacePath::resolve_under_canonical_workspace(&self.allowed, ws, c)?) }

  /// # Errors
  /// Returns [`KvorError`] if `candidate` escapes `AllowedRoots` or is not a directory.
  pub fn set_workspace(&self, candidate: &Path) -> Result<WorkspaceSummary, KvorError> {
    validate_raw_path_with_roots(candidate, Some(&self.allowed))?;
    let cur = self.active_workspace();
    let target = if candidate.is_absolute() { candidate.to_path_buf() } else { cur.join(candidate) };
    let next = self.allowed.validate_workspace_dir(&target)?;
    trace_ws(&next);
    let prev = std::mem::replace(&mut *lk(&self.active_ws), next.clone());
    if prev != next {
      let old: Vec<_> = { let mut s = lk(&self.servers); let ks: Vec<_> = s.keys().filter(|(w, _)| *w == prev).cloned().collect(); ks.into_iter().filter_map(|k| s.remove(&k)).collect() };
      if let Ok(raw_pfx) = path_to_file_uri(&prev) {
        let mut pfx = norm_uri(&raw_pfx);
        if !pfx.ends_with('/') { pfx.push('/'); }
        self.mut_ov(&prev, |ov| ov.remove_unpinned_with_prefix(&pfx));
      }
      drop(old);
    }
    let (langs, tools) = probe_workspace_languages(&self.allowed, &next);
    let avail = ToolId::ALL.into_iter().filter(|&t| (tools.is_empty() || tools.contains(&t)) && resolve_tool(t).is_some()).map(|t| t.bin_name().to_owned()).collect();
    Ok(WorkspaceSummary { workspace: next, detected_languages: langs.into_iter().collect(), available_tools: avail })
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, missing tool, binary file, or LSP failure.
  pub fn get_diagnostics(&self, path: Option<&Path>) -> Result<(CheckReport, bool), KvorError> {
    let ws = self.active_workspace();
    let root = path.is_none_or(|p| p.as_os_str().is_empty() || p == Path::new("."));
    if let Some(raw) = path.filter(|_| !root) {
      if !fs::symlink_metadata(prep_candidate(&self.allowed, &ws, raw)?).is_ok_and(|m| m.is_dir()) {
        let vp = self.res_file(&ws, raw)?;
        let (tool, lang, ver, buf, h) = self.ensure_fresh(&ws, &vp)?;
        trace_base(estimate_tokens_bytes(buf.as_str().as_bytes()));
        let _pin = OverlayPinGuard { sess: self, ws: &ws, uris: vec![vp.file_uri().to_owned()] };
        let (caps, rd) = h.diagnostics_for_open(vp.file_uri(), lang, ver, &buf)?;
        return Ok((mk_rep(&ws, 1, map_diags(&vp, tool, &buf, caps.position_encoding, rd)), false));
      }
    }
    let targets = collect_targets(&self.allowed, &ws, &path.filter(|_| !root).map(|p| vec![p.to_path_buf()]).unwrap_or_default())?;
    let (mut by_tool, mut lset) = (BTreeMap::<ToolId, Vec<Target>>::new(), BTreeSet::<&'static str>::new());
    for t in &targets { by_tool.entry(t.tool).or_default().push(t.clone()); lset.insert(t.lang); }
    trace_route(match by_tool.len() { 0 => "-", 1 => by_tool.keys().next().map_or("-", |x| x.bin_name()), _ => "multi" }, match lset.len() { 0 => "-", 1 => lset.iter().next().copied().unwrap_or("-"), _ => "multi" }, true);
    let tr = cur_trace();
    let results: Vec<Result<Vec<NormalizedDiagnostic>, KvorError>> = thread::scope(|s| {
      let (ws_ref, tr_ref) = (&ws, &tr);
      let hs: Vec<_> = by_tool.into_iter().map(|(tool, grp)| s.spawn(move || -> Result<Vec<NormalizedDiagnostic>, KvorError> {
        let _tg = bind_trace(tr_ref.clone());
        let h = self.lsp(ws_ref, tool, grp.first().map_or("", |t| t.ext.as_str()))?;
        let (mut warm_tgs, mut cold, mut out) = (Vec::new(), Vec::new(), Vec::new());
        for t in &grp {
          if lk(&self.overlay).contains(t.path.file_uri()) { warm_tgs.push(t); } else { cold.push(t.clone()); }
        }
        let mut it = warm_tgs.into_iter().peekable();
        while it.peek().is_some() {
          let mut pin_guard = OverlayPinGuard { sess: self, ws: ws_ref, uris: Vec::with_capacity(MAX_WARM_CHUNK_FILES) };
          let (mut w_chunk, mut bytes) = (Vec::with_capacity(MAX_WARM_CHUNK_FILES), 0usize);
          while w_chunk.len() < MAX_WARM_CHUNK_FILES && bytes < MAX_WARM_CHUNK_BYTES {
            let Some(t) = it.next() else { break };
            let (_, _, ver, buf, _) = self.ensure_fresh(ws_ref, &t.path)?;
            pin_guard.uris.push(t.path.file_uri().to_owned());
            bytes = bytes.saturating_add(buf.resident_bytes());
            w_chunk.push((t, ver, buf));
          }
          let batch: Vec<BatchDoc<'_>> = w_chunk.iter().map(|(t, ver, buf)| (t.path.file_uri(), t.lang, *ver, buf)).collect();
          let (caps, rds) = h.diagnostics_for_open_batch(&batch)?;
          for ((t, _, buf), rd) in w_chunk.iter().zip(rds) {
            out.extend(map_diags(&t.path, tool, buf, caps.position_encoding, rd));
          }
        }
        if !cold.is_empty() { out.extend(run_group(&h, tool, &cold)?); }
        Ok(out)
      })).collect();
      hs.into_iter().map(|jh| jh.join().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked"))))).collect()
    });
    let mut all = Vec::new();
    for r in results { all.extend(r?); }
    Ok((mk_rep(&ws, targets.len(), dedup(all)), true))
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, symbol anchor miss, invalid cursor, or LSP failure.
  #[allow(clippy::too_many_arguments)]
  pub fn inspect_symbol(&self, file: &Path, line: OneBasedLine, symbol: Option<&str>, occ: usize, col_1b: Option<u32>, inc_refs: bool, max_refs: usize, cursor: Option<&str>) -> Result<InspectSymbolReport, KvorError> {
    let off = match cursor { None | Some("") => 0, Some(s) => s.parse::<usize>().map_err(|_| KvorError::EditConflict("invalid cursor".into()))? };
    let ws = self.active_workspace();
    let vp = self.res_file(&ws, file)?;
    let (_, _, _, buf, h) = self.ensure_fresh(&ws, &vp)?;
    let _pin = OverlayPinGuard { sess: self, ws: &ws, uris: vec![vp.file_uri().to_owned()] };
    let enc = h.ensure_initialized()?.position_encoding;
    let anc = SymbolAnchor { line, symbol, occurrence: occ, col_hint: col_1b.map(|c| c.saturating_sub(1)) }.resolve(&buf, enc)?;
    let (uri, pos) = (vp.file_uri(), anc.lsp_pos);
    let (hv, df, rf) = thread::scope(|s| {
      let (a, b, c) = (s.spawn(|| h.hover(uri, pos)), s.spawn(|| h.goto_definition(uri, pos)), s.spawn(|| if inc_refs { h.references(uri, pos) } else { Ok(Vec::new()) }));
      (a.join().unwrap_or(Err(LspError::Protocol("panic"))), b.join().unwrap_or(Err(LspError::Protocol("panic"))), c.join().unwrap_or(Err(LspError::Protocol("panic"))))
    });
    let (hover, def_locs, ref_locs) = (hv?, df?, rf?);
    let (mut uri_cache, mut buf_cache) = (HashMap::new(), HashMap::new());
    buf_cache.insert(vp.file_uri().to_owned(), Some(buf.clone()));
    let definitions = self.materialize_locs(&self.dedup_raw_locs(&ws, &def_locs, Some(16), &mut uri_cache), enc, &mut buf_cache);
    let dedup_refs = self.dedup_raw_locs(&ws, &ref_locs, None, &mut uri_cache);
    let total = dedup_refs.len();
    let end = off.saturating_add(max_refs.clamp(1, 50)).min(total);
    let page = self.materialize_locs(if off < total { &dedup_refs[off..end] } else { &[] }, enc, &mut buf_cache);
    trace_base(buf_cache.values().flatten().fold(0_u64, |a, b| a.saturating_add(estimate_tokens_bytes(b.as_str().as_bytes()))));
    let (mut prod, mut test) = (Vec::new(), Vec::new());
    for l in page { if is_test_path(&l.file) { test.push(l); } else { prod.push(l); } }
    Ok(InspectSymbolReport { file: vp.rel_slash().to_owned(), matched_line: anc.matched_line.get(), hover, definitions, prod_references: prod, test_references: test, total_references: total, next_cursor: (end < total).then(|| end.to_string()) })
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflict, or LSP failure.
  pub fn validate_edit(&self, file: &Path, edits: Option<&[HunkEdit]>, full_content: Option<&str>, write_if_clean: bool, cross_file: bool) -> Result<ValidateEditReport, KvorError> {
    self.validate_edit_inner(file, edits, full_content, write_if_clean, cross_file, None)
  }

  pub(crate) fn validate_edit_inner(&self, file: &Path, edits: Option<&[HunkEdit]>, fc: Option<&str>, write_if_clean: bool, _cf: bool, hook: Option<&dyn Fn() -> Result<(), KvorError>>) -> Result<ValidateEditReport, KvorError> {
    if edits.is_some_and(|e| !e.is_empty()) == fc.is_some() { return Err(KvorError::EditConflict("pass `edits` or `full_content`".into())); }
    let ws = self.active_workspace();
    let (vp, exists) = ValidatedWorkspacePath::resolve_allow_missing(&self.allowed, &ws, file)?;
    let Some((tool, lang, ext)) = route_extension(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    trace_route(tool.bin_name(), lang, false);
    if let Some(s) = fc {
      if s.len() as u64 > MAX_FILE_BYTES { return Err(KvorError::EditConflict("exceeds 10 MiB".into())); }
      if s.as_bytes().contains(&0) { return Err(KvorError::BinaryOrInvalidUtf8(vp.canonical().to_path_buf())); }
    } else if !exists {
      return Err(KvorError::EditConflict("new file; pass `full_content`".into()));
    }
    let guard = self.lock_uri(vp.file_uri())?;
    let mut lease = SpeculativeLease {
      sess: self, ws: ws.clone(), uri: vp.file_uri().to_owned(),
      h: None, lang, rb: RollbackMode::Unarmed, pinned: false, committed: false, _guard: guard,
    };
    let (patched, preloaded) = if exists {
      let stamp = stat_stamp(vp.canonical())?;
      let dt = if let Some(b) = lk(&self.overlay).peek_fresh(vp.file_uri(), stamp) { trace_hit(true); b }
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

    let (base_opt, base_d, sv, armed_rb, h) = if let Some(pre) = preloaded {
      let (_, _, bv, dt, h) = self.ensure_fresh_opt(&ws, &vp, Some(pre))?;
      lease.pinned = true;
      lease.h = Some(Arc::clone(&h));
      let (caps, raw) = h.diagnostics_for_open(vp.file_uri(), lang, bv, &dt)?;
      let n = bv.next();
      (Some(dt.clone()), map_diags(&vp, tool, &dt, caps.position_encoding, raw), n, RollbackMode::Restore { truth: dt, ver: n.next() }, h)
    } else {
      let h = self.lsp(&ws, tool, &ext)?;
      lease.h = Some(Arc::clone(&h));
      (None, Vec::new(), DocVersion::INITIAL, RollbackMode::CloseNew, h)
    };

    let pbuf = TextBuffer::from_string(patched);
    lease.rb = armed_rb;
    let (caps, rs) = h.check_document(&lease.uri, lang, sv, &pbuf)?;
    if let Some(cb) = hook { cb()?; }
    let (intro, resolved_count, pre_existing_count) = delta(base_opt.as_ref(), &base_d, &pbuf, &map_diags(&vp, tool, &pbuf, caps.position_encoding, rs));
    let introduced_error_count = intro.iter().filter(|d| d.severity == DiagSeverity::Error).count();
    let (clean, mut committed) = (introduced_error_count == 0, false);
    if write_if_clean && clean {
      atomic_write_file(vp.canonical(), pbuf.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      let _ = h.did_save(&lease.uri);
      let was_pinned = lease.pinned;
      lease.pinned = false;
      lease.committed = true;
      committed = true;
      self.mut_ov(&ws, |ov| {
        ov.upsert(vp.file_uri().to_owned(), tool, pbuf, st, sv, false);
        if was_pinned { ov.unpin(&lease.uri, None); }
      });
    }
    if fc.is_none() { trace_base(base_tok.saturating_mul(if committed { 2 } else { 1 })); }
    Ok(ValidateEditReport { file: vp.rel_slash().to_owned(), clean, committed, introduced_error_count, resolved_count, pre_existing_count, introduced_diagnostics: intro })
  }

  pub fn shutdown(&self) { let v: Vec<_> = lk(&self.servers).drain().map(|(_, h)| h).collect(); drop(v); self.telemetry.shutdown(); }

  pub(crate) fn lock_uri(&self, uri: &str) -> Result<UriLeaseGuard, KvorError> {
    let slot = { let mut m = lk(&self.leases); if m.len() > 4096 { m.retain(|_, s| Arc::strong_count(s) > 1 || *lk(&s.0)); } Arc::clone(m.entry(uri.to_owned()).or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))) };
    let mut g = lk(&slot.0);
    if *g {
      g = slot.1.wait_timeout_while(g, LEASE_TIMEOUT, |&mut b| b).unwrap_or_else(PoisonError::into_inner).0;
      if *g { return Err(KvorError::Busy("URI is locked".into())); }
    }
    *g = true; drop(g); Ok(UriLeaseGuard(slot))
  }

  pub(crate) fn lsp(&self, ws: &Path, tool: ToolId, ext: &str) -> Result<Arc<LspServerHandle>, KvorError> {
    let key = (ws.to_path_buf(), tool);
    if let Some(ex) = lk(&self.servers).get(&key).cloned() { if !ex.is_closed() { return Ok(ex); } lk(&self.servers).remove(&key); }
    let r_uri = path_to_file_uri(ws)?;
    let h = if let Some(sp) = &self.spawner { Arc::new(sp(tool, ws, &r_uri)?) } else {
      let Some(res) = resolve_tool(tool) else { return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() }) };
      let mut cfg = LspSpawnConfig::new(tool.bin_name(), res.executable, tool.default_lsp_args().iter().map(|&a| a.to_owned()).collect(), r_uri, ws.to_path_buf());
      cfg.circuit_breaker = Arc::clone(lk(&self.breakers).entry(tool).or_default());
      Arc::new(LspServerHandle::spawn(cfg)?)
    };
    let mut m = lk(&self.servers);
    if let Some(w) = m.get(&key).filter(|x| !x.is_closed()).cloned() { drop(m); drop(h); return Ok(w); }
    m.insert(key, Arc::clone(&h)); Ok(h)
  }

  pub(crate) fn ensure_fresh(&self, ws: &Path, vp: &ValidatedWorkspacePath) -> Result<(ToolId, &'static str, DocVersion, TextBuffer, Arc<LspServerHandle>), KvorError> {
    self.ensure_fresh_opt(ws, vp, None)
  }

  pub(crate) fn ensure_fresh_opt(&self, ws: &Path, vp: &ValidatedWorkspacePath, preloaded: Option<(FileStamp, TextBuffer)>) -> Result<(ToolId, &'static str, DocVersion, TextBuffer, Arc<LspServerHandle>), KvorError> {
    let Some((tool, lang, ext)) = route_extension(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    trace_route(tool.bin_name(), lang, false);
    let h = self.lsp(ws, tool, &ext)?;
    let (uri, track) = (vp.file_uri(), preloaded.is_none());
    let stamp = match &preloaded { Some((st, _)) => *st, None => stat_stamp(vp.canonical())? };
    let hit = lk(&self.overlay).touch_hit(uri, stamp);
    if let Some((ver, buf)) = hit {
      if track { trace_hit(true); }
      if let Err(e) = h.ensure_open(uri, lang, ver, buf.as_str()) {
        self.unpin_uris(ws, &[uri.to_owned()]);
        return Err(e.into());
      }
      return Ok((tool, lang, ver, buf, h));
    }
    let buf = if let Some((_, b)) = preloaded { b } else {
      let raw = read_utf8(vp.canonical())?; trace_hit(false); TextBuffer::from_string(raw)
    };
    let ver = lk(&self.overlay).next_ver(uri);
    h.sync_document(uri, lang, ver, buf.as_str())?;
    let ev = {
      let mut ov = lk(&self.overlay);
      ov.upsert(uri.to_owned(), tool, buf.clone(), stamp, ver, true);
      ov.evict(self.overlay_cap)
    };
    self.close_ev(ws, ev);
    Ok((tool, lang, ver, buf, h))
  }

  pub(crate) fn unpin_uris(&self, ws: &Path, uris: &[String]) {
    self.mut_ov(ws, |ov| { for u in uris { ov.unpin(u, None); } });
  }

  pub(crate) fn mut_ov(&self, ws: &Path, f: impl FnOnce(&mut OverlayInner)) {
    let ev = { let mut ov = lk(&self.overlay); f(&mut ov); ov.evict(self.overlay_cap) };
    self.close_ev(ws, ev);
  }
  fn close_ev(&self, ws: &Path, ev: Vec<(ToolId, String)>) {
    for (t, u) in ev { if let Some(h) = lk(&self.servers).get(&(ws.to_path_buf(), t)).cloned() { let _ = h.close_document(&u); } }
  }

  fn dedup_raw_locs(&self, ws: &Path, locs: &[LspLocation], cap: Option<usize>, uri_cache: &mut HashMap<String, Option<ValidatedWorkspacePath>>) -> Vec<(ValidatedWorkspacePath, LspPosition)> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for loc in locs {
      let vp_opt = uri_cache.entry(norm_uri(&loc.uri)).or_insert_with(|| {
        file_uri_to_path_with_roots(&loc.uri, Some(&self.allowed)).ok().and_then(|rp| self.res_file(ws, &rp).ok())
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
        if let Some(b) = lk(&self.overlay).get_truth(vp.file_uri()) { trace_hit(true); Some(b) }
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

fn mk_rep(ws: &Path, n: usize, diags: Vec<NormalizedDiagnostic>) -> CheckReport {
  let ec = diags.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let wc = diags.iter().filter(|d| d.severity == DiagSeverity::Warning).count();
  CheckReport { workspace: ws.display().to_string(), checked_files: n, error_count: ec, warning_count: wc, diagnostics: diags }
}
pub(crate) fn map_diags(vp: &ValidatedWorkspacePath, t: ToolId, b: &TextBuffer, enc: PositionEncoding, raw: Vec<RawLspDiagnostic>) -> Vec<NormalizedDiagnostic> {
  dedup(raw.into_iter().map(|r| norm_diag(vp.rel_slash(), t.bin_name(), b, enc, r)))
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

type DiagFp = (DiagSeverity, String, Option<String>, String, u64);
fn fp_of(buf: &TextBuffer, d: &NormalizedDiagnostic) -> DiagFp {
  let ln = d.line.checked_sub(1).and_then(|l| buf.line_bounds(l as usize)).map_or("", |(s, e)| buf.as_str()[s..e].trim());
  let mut h = 0xcbf2_9ce4_8422_2325_u64;
  for &x in ln.as_bytes() { h = (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3); }
  (d.severity, d.source.clone(), d.code.clone(), d.message.clone(), h)
}

fn delta(bb: Option<&TextBuffer>, base: &[NormalizedDiagnostic], sb: &TextBuffer, spec: &[NormalizedDiagnostic]) -> (Vec<NormalizedDiagnostic>, usize, usize) {
  let mut bag: HashMap<DiagFp, usize> = HashMap::new();
  if let Some(b) = bb { for d in base { *bag.entry(fp_of(b, d)).or_insert(0) += 1; } }
  let (mut intro, mut pre) = (Vec::new(), 0usize);
  for d in spec {
    if let Some(c) = bag.get_mut(&fp_of(sb, d)).filter(|c| **c > 0) { *c -= 1; pre += 1; } else { intro.push(d.clone()); }
  }
  (intro, bag.values().sum(), pre)
}

pub(crate) fn dedup(it: impl IntoIterator<Item = NormalizedDiagnostic>) -> Vec<NormalizedDiagnostic> {
  let (mut seen, mut out) = (HashSet::new(), Vec::new());
  for n in it { if seen.insert((n.file.clone(), n.byte_span, n.severity, n.code.clone(), n.source.clone(), n.message.clone())) { out.push(n); } }
  out.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.column.cmp(&b.column)).then(a.severity.cmp(&b.severity)));
  out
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
  use kvor_lsp::LspRange;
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
}
