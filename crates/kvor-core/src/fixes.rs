use crate::check::{KvorError, NormalizedDiagnostic, ServerState, ServerStatus, collect_server_status, record_server_status};
use crate::diagnostics::merge_and_dedup_diagnostics;
use crate::path::ValidatedWorkspacePath;
use crate::profile::WorkspaceProfile;
use crate::routing::{SubrootResolution, route_path};
use crate::telemetry::{estimate_tokens_bytes, trace_base, trace_route, trace_ws};
use crate::toolchain::ToolId;
use crate::trust::{TrustPolicy, strip_control_and_bidi};
use crate::vfs::{
  CallOptions, OverlayPinGuard, RollbackMode, RouteKey, SharedWaitDeadline, SingleFileRoutes,
  SpeculativeLease, WorkspaceSession, apply_lsp_text_edits, atomic_write_file,
  combine_fanout_outcomes_with_status, lease_key_ci, lk, map_diags_raw, reorder_routes, stat_stamp,
  sync_or_open,
};
use kvor_lsp::{BatchDoc, DocVersion, LspError, LspPosition, LspRange, TextBuffer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_SAFE_FIX_PATHS: usize = 32;
const MAX_BATCH_DIAG_CHUNK_FILES: usize = 64;
const MAX_BATCH_DIAG_CHUNK_BYTES: usize = 16 * 1024 * 1024;

struct StagedFix {
  vp: ValidatedWorkspacePath,
  rel: String,
  lang: &'static str,
  ext: String,
  routes: Vec<RouteKey>,
  ver: DocVersion,
  buf: TextBuffer,
  changed: bool,
  edits_applied: usize,
  skipped_untrusted: Vec<&'static str>,
  statuses: BTreeMap<ToolId, ServerState>,
}

enum StageFixOutcome {
  Early(SafeFixReport),
  Staged(StagedFix),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSafeFixesItem {
  pub path: String,
  pub changed: bool,
  pub edits_applied: usize,
  pub remaining_error_count: usize,
  pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSafeFixesReport {
  pub workspace: PathBuf,
  pub results: Vec<BatchSafeFixesItem>,
  pub changed_files: usize,
  pub total_edits_applied: usize,
  pub remaining_error_count: usize,
  pub skipped_untrusted: Vec<&'static str>,
  pub inactive_stacks: Vec<&'static str>,
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeFixReport {
  pub workspace: PathBuf,
  pub path: String,
  pub changed: bool,
  pub edits_applied: usize,
  pub remaining_diagnostics: Vec<NormalizedDiagnostic>,
  /// Trust-gated servers skipped for this file.
  pub skipped_untrusted: Vec<&'static str>,
  pub inactive_stacks: Vec<&'static str>,
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}

impl WorkspaceSession {
  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflicts, read-only mode, I/O, or LSP failure.
  pub fn apply_safe_fixes(&self, candidate: &Path, format: bool) -> Result<SafeFixReport, KvorError> {
    self.apply_safe_fixes_with(candidate, format, CallOptions::default())
  }

  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflicts, read-only mode, I/O, or LSP failure.
  pub fn apply_safe_fixes_with(&self, candidate: &Path, format: bool, opts: CallOptions<'_>) -> Result<SafeFixReport, KvorError> {
    self.notify_activity();
    if self.is_read_only() { return Err(KvorError::ReadOnly); }
    let ws = self.resolve_call_workspace(opts.workspace, &[candidate])?;
    trace_ws(&ws);
    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let vp = self.res_file(&ws, candidate)?;
    let profile = self.inner.workspace_profile(&ws);
    let trust = self.inner.trust_policy();
    let (mut tool_cache, mut subroot_cache) = (HashMap::new(), HashMap::new());
    self.apply_safe_fixes_one(&ws, &vp, format, &profile, &wait, &trust, &mut tool_cache, &mut subroot_cache)
  }

  #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
  fn apply_safe_fixes_one(
    &self,
    ws: &Path,
    vp: &ValidatedWorkspacePath,
    format: bool,
    profile: &WorkspaceProfile,
    wait: &SharedWaitDeadline,
    trust: &TrustPolicy,
    tool_cache: &mut HashMap<ToolId, bool>,
    subroot_cache: &mut HashMap<(PathBuf, ToolId), SubrootResolution>,
  ) -> Result<SafeFixReport, KvorError> {
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    let rel = strip_control_and_bidi(vp.rel_slash());
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes_cached(
      ws, vp.canonical(), spec.tools, &ext, profile, trust, tool_cache, subroot_cache, &mut statuses,
    )? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(SafeFixReport {
          workspace: ws.to_path_buf(),
          path: rel,
          changed: false,
          edits_applied: 0,
          remaining_diagnostics: Vec::new(),
          skipped_untrusted,
          inactive_stacks: Vec::new(),
          active_stacks: Vec::new(),
          server_status: collect_server_status(statuses),
        });
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        trace_route("-", spec.lang, true);
        return Ok(SafeFixReport {
          workspace: ws.to_path_buf(),
          path: rel,
          changed: false,
          edits_applied: 0,
          remaining_diagnostics: Vec::new(),
          skipped_untrusted: Vec::new(),
          inactive_stacks,
          active_stacks,
          server_status: collect_server_status(statuses),
        });
      }
    };
    let ci = cfg!(windows) || self.inner.is_drvfs(ws);
    let guard = self.inner.lock_uri(vp.file_uri(), ci)?;
    let mut lease = SpeculativeLease {
      sess: self, uri: vp.file_uri().to_owned(),
      handles: Vec::new(), lang: spec.lang, rb: RollbackMode::Unarmed, pinned: false, committed: false, _guard: guard,
    };
    let (mut ver, dt, updated) = self.ensure_overlay_pinned(vp, spec.lang, &routes, None, ws)?;
    lease.pinned = true;

    let fixer_cands = reorder_routes(&routes, spec.fixer);
    let skip_replay = updated.then_some(vp.file_uri());
    let (mut chosen, mut last_err) = (None, None);
    for fk in &fixer_cands {
      let single = [fk.clone()];
      let attempt = (|| -> Result<_, KvorError> {
        let h = self.inner.acquire_lsp(ws, &fk.1, fk.0, &ext, &single, skip_replay)?;
        let caps = sync_or_open(&h, &lease.uri, spec.lang, ver, dt.as_str(), updated)?;
        wait.wait_for(fk.0, &h);
        let full_rng = LspRange { start: LspPosition { line: 0, character: 0 }, end: dt.byte_offset_to_lsp(dt.as_str().len(), caps.position_encoding) };
        let ca = h.code_action_edits(&lease.uri, full_rng)?;
        Ok((fk.clone(), h, caps.position_encoding, ca))
      })();
      match attempt {
        Ok(ok) => {
          let st = if ok.1.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
          record_server_status(&mut statuses, fk.0, st);
          chosen = Some(ok);
          break;
        }
        Err(err) if matches!(&err, KvorError::Lsp(LspError::Protocol(_))) => return Err(err),
        Err(err) => {
          record_server_status(&mut statuses, fk.0, ServerState::Degraded);
          last_err = Some(err);
        }
      }
    }
    let Some((fixer_key, fixer_h, enc, ca)) = chosen else {
      return Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.fixer[0].bin_name(), extension: ext }));
    };

    trace_route(if routes.len() > 1 { "multi" } else { fixer_key.0.bin_name() }, spec.lang, true);
    lease.handles.push(Arc::clone(&fixer_h));

    let (mut cur, mut n_ed) = (dt.clone(), 0usize);
    if !ca.is_empty() {
      let next = apply_lsp_text_edits(&cur, enc, &ca)?;
      if next != cur.as_str() {
        n_ed += ca.len(); cur = TextBuffer::from_string(next); ver = ver.next();
        lease.rb = RollbackMode::Restore { truth: dt.clone(), ver: ver.next() };
        fixer_h.sync_document(&lease.uri, spec.lang, ver, cur.as_str())?;
      }
    }
    if format {
      let fm = fixer_h.formatting_edits(&lease.uri)?;
      if !fm.is_empty() {
        let next = apply_lsp_text_edits(&cur, enc, &fm)?;
        if next != cur.as_str() {
          n_ed += fm.len(); cur = TextBuffer::from_string(next); ver = ver.next();
          lease.rb = RollbackMode::Restore { truth: dt.clone(), ver: ver.next() };
        }
      }
    }

    let changed = cur.as_str() != dt.as_str();
    let remaining_diagnostics = if changed {
      trace_base(estimate_tokens_bytes(cur.as_str().as_bytes()));
      atomic_write_file(vp.canonical(), cur.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      let was_pinned = lease.pinned;
      lease.pinned = false; lease.committed = true;
      self.mut_ov(|ov| {
        ov.upsert(vp.file_uri().to_owned(), vp.canonical().to_path_buf(), ws.to_path_buf(), spec.lang, routes.clone(), cur.clone(), st, ver, false);
        if was_pinned { ov.unpin(&lease.uri, None); }
      });
      lease.handles.clear(); drop(fixer_h);
      let outcomes = self.run_across_routes(ws, &routes, &ext, Some(vp.file_uri()), |tool, _, h| {
        h.ensure_open(&lease.uri, spec.lang, ver, cur.as_str())?;
        let _ = h.did_save(&lease.uri);
        wait.wait_for(tool, h);
        let (dc, raw) = h.diagnostics_for_open(&lease.uri, spec.lang, ver, &cur)?;
        let state = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
        Ok((map_diags_raw(vp, tool, &cur, dc.position_encoding, raw), state))
      });
      combine_fanout_outcomes_with_status(outcomes, &mut statuses)?.0
    } else {
      if !matches!(lease.rb, RollbackMode::Unarmed) {
        ver = ver.next();
        let _ = fixer_h.sync_document(&lease.uri, spec.lang, ver, dt.as_str());
        fixer_h.wait_drained(Duration::from_millis(250));
        lease.rb = RollbackMode::Unarmed;
      }
      lease.handles.clear(); drop(fixer_h);
      let outcomes = self.run_across_routes(ws, &routes, &ext, skip_replay, |tool, _, h| {
        h.ensure_open(&lease.uri, spec.lang, ver, cur.as_str())?;
        wait.wait_for(tool, h);
        let (dc, raw) = h.diagnostics_for_open(&lease.uri, spec.lang, ver, &cur)?;
        let state = if h.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
        Ok((map_diags_raw(vp, tool, &cur, dc.position_encoding, raw), state))
      });
      if lease.pinned { lease.pinned = false; let fv = ver; self.mut_ov(|ov| ov.unpin(&lease.uri, Some(fv))); }
      lease.committed = true;
      combine_fanout_outcomes_with_status(outcomes, &mut statuses)?.0
    };

    Ok(SafeFixReport {
      workspace: ws.to_path_buf(),
      path: rel,
      changed,
      edits_applied: n_ed,
      remaining_diagnostics,
      skipped_untrusted,
      inactive_stacks: Vec::new(),
      active_stacks: Vec::new(),
      server_status: collect_server_status(statuses),
    })
  }

  #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
  fn stage_safe_fixes_one(
    &self,
    ws: &Path,
    vp: &ValidatedWorkspacePath,
    format: bool,
    profile: &WorkspaceProfile,
    wait: &SharedWaitDeadline,
    trust: &TrustPolicy,
    tool_cache: &mut HashMap<ToolId, bool>,
    subroot_cache: &mut HashMap<(PathBuf, ToolId), SubrootResolution>,
  ) -> Result<StageFixOutcome, KvorError> {
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let Some((spec, ext)) = route_path(vp.canonical()) else { return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf())) };
    let rel = strip_control_and_bidi(vp.rel_slash());
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes_cached(
      ws, vp.canonical(), spec.tools, &ext, profile, trust, tool_cache, subroot_cache, &mut statuses,
    )? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(StageFixOutcome::Early(SafeFixReport {
          workspace: ws.to_path_buf(),
          path: rel,
          changed: false,
          edits_applied: 0,
          remaining_diagnostics: Vec::new(),
          skipped_untrusted,
          inactive_stacks: Vec::new(),
          active_stacks: Vec::new(),
          server_status: collect_server_status(statuses),
        }));
      }
      SingleFileRoutes::StackInactive { inactive_stacks, active_stacks } => {
        trace_route("-", spec.lang, true);
        return Ok(StageFixOutcome::Early(SafeFixReport {
          workspace: ws.to_path_buf(),
          path: rel,
          changed: false,
          edits_applied: 0,
          remaining_diagnostics: Vec::new(),
          skipped_untrusted: Vec::new(),
          inactive_stacks,
          active_stacks,
          server_status: collect_server_status(statuses),
        }));
      }
    };
    let ci = cfg!(windows) || self.inner.is_drvfs(ws);
    let guard = self.inner.lock_uri(vp.file_uri(), ci)?;
    let mut lease = SpeculativeLease {
      sess: self, uri: vp.file_uri().to_owned(),
      handles: Vec::new(), lang: spec.lang, rb: RollbackMode::Unarmed, pinned: false, committed: false, _guard: guard,
    };
    let (mut ver, dt, updated) = self.ensure_overlay_pinned(vp, spec.lang, &routes, None, ws)?;
    lease.pinned = true;

    let fixer_cands = reorder_routes(&routes, spec.fixer);
    let skip_replay = updated.then_some(vp.file_uri());
    let (mut chosen, mut last_err) = (None, None);
    for fk in &fixer_cands {
      let single = [fk.clone()];
      let attempt = (|| -> Result<_, KvorError> {
        let h = self.inner.acquire_lsp(ws, &fk.1, fk.0, &ext, &single, skip_replay)?;
        let caps = sync_or_open(&h, &lease.uri, spec.lang, ver, dt.as_str(), updated)?;
        wait.wait_for(fk.0, &h);
        let full_rng = LspRange { start: LspPosition { line: 0, character: 0 }, end: dt.byte_offset_to_lsp(dt.as_str().len(), caps.position_encoding) };
        let ca = h.code_action_edits(&lease.uri, full_rng)?;
        Ok((fk.clone(), h, caps.position_encoding, ca))
      })();
      match attempt {
        Ok(ok) => {
          let st = if ok.1.has_active_progress() { ServerState::Indexing } else { ServerState::Ready };
          record_server_status(&mut statuses, ok.0.0, st);
          chosen = Some(ok);
          break;
        }
        Err(err) if matches!(&err, KvorError::Lsp(LspError::Protocol(_))) => return Err(err),
        Err(err) => {
          record_server_status(&mut statuses, fk.0, ServerState::Degraded);
          last_err = Some(err);
        }
      }
    }
    let Some((fixer_key, fixer_h, enc, ca)) = chosen else {
      return Err(last_err.unwrap_or_else(|| KvorError::ToolNotInstalled { tool: spec.fixer[0].bin_name(), extension: ext }));
    };

    trace_route(if routes.len() > 1 { "multi" } else { fixer_key.0.bin_name() }, spec.lang, true);
    lease.handles.push(Arc::clone(&fixer_h));

    let (mut cur, mut n_ed) = (dt.clone(), 0usize);
    if !ca.is_empty() {
      let next = apply_lsp_text_edits(&cur, enc, &ca)?;
      if next != cur.as_str() {
        n_ed += ca.len(); cur = TextBuffer::from_string(next); ver = ver.next();
        lease.rb = RollbackMode::Restore { truth: dt.clone(), ver: ver.next() };
        fixer_h.sync_document(&lease.uri, spec.lang, ver, cur.as_str())?;
      }
    }
    if format {
      let fm = fixer_h.formatting_edits(&lease.uri)?;
      if !fm.is_empty() {
        let next = apply_lsp_text_edits(&cur, enc, &fm)?;
        if next != cur.as_str() {
          n_ed += fm.len(); cur = TextBuffer::from_string(next); ver = ver.next();
          lease.rb = RollbackMode::Restore { truth: dt.clone(), ver: ver.next() };
        }
      }
    }

    let changed = cur.as_str() != dt.as_str();
    if changed {
      trace_base(estimate_tokens_bytes(cur.as_str().as_bytes()));
      atomic_write_file(vp.canonical(), cur.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      // Keep the existing overlay pin (transferred to caller's OverlayPinGuard) across batch diagnostics.
      self.mut_ov(|ov| {
        ov.upsert(vp.file_uri().to_owned(), vp.canonical().to_path_buf(), ws.to_path_buf(), spec.lang, routes.clone(), cur.clone(), st, ver, false);
      });
    } else if !matches!(lease.rb, RollbackMode::Unarmed) {
      ver = ver.next();
      let _ = fixer_h.sync_document(&lease.uri, spec.lang, ver, dt.as_str());
      fixer_h.wait_drained(Duration::from_millis(250));
      lease.rb = RollbackMode::Unarmed;
      let fv = ver;
      self.mut_ov(|ov| {
        if let Some(e) = ov.docs.get_mut(&lease.uri) { e.version = fv; }
      });
    }
    lease.pinned = false;
    lease.committed = true;
    Ok(StageFixOutcome::Staged(StagedFix {
      vp: vp.clone(),
      rel,
      lang: spec.lang,
      ext,
      routes,
      ver,
      buf: cur,
      changed,
      edits_applied: n_ed,
      skipped_untrusted,
      statuses,
    }))
  }

  /// Validates all `paths` upfront (`1..=32`, deduplicated by canonical path), applies safe fixes per file atomically,
  /// and batches post-fix diagnostics per route via `diagnostics_for_open_batch`.
  ///
  /// # Errors
  /// Returns [`KvorError`] on read-only mode, invalid `paths` bounds, confinement violation, or unsupported file type.
  #[allow(clippy::too_many_lines)]
  pub fn apply_safe_fixes_batch_with(
    &self,
    paths: &[PathBuf],
    format: bool,
    opts: CallOptions<'_>,
  ) -> Result<BatchSafeFixesReport, KvorError> {
    self.notify_activity();
    if self.is_read_only() {
      return Err(KvorError::ReadOnly);
    }
    if paths.is_empty() || paths.len() > MAX_SAFE_FIX_PATHS {
      return Err(KvorError::EditConflict(format!("`paths` must have 1..={MAX_SAFE_FIX_PATHS} items")));
    }
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let ws = self.resolve_call_workspace(opts.workspace, &refs)?;
    trace_ws(&ws);

    let ci = cfg!(windows) || self.inner.is_drvfs(&ws);
    let mut seen_keys = HashSet::with_capacity(paths.len());
    let mut targets: Vec<ValidatedWorkspacePath> = Vec::with_capacity(paths.len());
    for raw in paths {
      let vp = self.res_file(&ws, raw)?;
      if route_path(vp.canonical()).is_none() {
        return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf()));
      }
      if seen_keys.insert(lease_key_ci(vp.file_uri(), ci)) {
        targets.push(vp);
      }
    }

    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let profile = self.inner.workspace_profile(&ws);
    let trust = self.inner.trust_policy();
    let (mut tool_cache, mut subroot_cache) = (HashMap::new(), HashMap::new());
    let mut slots: Vec<Option<BatchSafeFixesItem>> = vec![None; targets.len()];
    let mut staged: Vec<(usize, StagedFix)> = Vec::new();
    let mut batch_pins = OverlayPinGuard::new(self, Vec::with_capacity(targets.len()));
    let mut changed_files = 0usize;
    let mut total_edits_applied = 0usize;
    let mut remaining_error_count = 0usize;
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let mut skipped_untrusted_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut inactive_stacks_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut active_stacks_set: BTreeSet<&'static str> = BTreeSet::new();

    for (t_idx, vp) in targets.iter().enumerate() {
      let rel = strip_control_and_bidi(vp.rel_slash());
      match self.stage_safe_fixes_one(&ws, vp, format, &profile, &wait, &trust, &mut tool_cache, &mut subroot_cache) {
        Ok(StageFixOutcome::Early(rep)) => {
          for s in rep.server_status {
            if let Some(tid) = ToolId::parse_bin_name(s.tool) {
              record_server_status(&mut statuses, tid, s.state);
            }
          }
          skipped_untrusted_set.extend(rep.skipped_untrusted);
          inactive_stacks_set.extend(rep.inactive_stacks);
          active_stacks_set.extend(rep.active_stacks);
          slots[t_idx] = Some(BatchSafeFixesItem {
            path: rep.path,
            changed: false,
            edits_applied: 0,
            remaining_error_count: 0,
            error: None,
          });
        }
        Ok(StageFixOutcome::Staged(sf)) => {
          batch_pins.push(sf.vp.file_uri().to_owned());
          staged.push((t_idx, sf));
        }
        Err(err) => {
          let msg = strip_control_and_bidi(&err.to_string());
          slots[t_idx] = Some(BatchSafeFixesItem {
            path: rel,
            changed: false,
            edits_applied: 0,
            remaining_error_count: 0,
            error: Some(msg),
          });
        }
      }
    }

    if !staged.is_empty() {
      let mut by_route: BTreeMap<RouteKey, Vec<usize>> = BTreeMap::new();
      for (s_idx, (_, sf)) in staged.iter().enumerate() {
        for rk in &sf.routes {
          by_route.entry(rk.clone()).or_default().push(s_idx);
        }
      }
      let active_keys: Vec<RouteKey> = by_route.keys().cloned().collect();
      let mut diags_by_staged: Vec<Vec<NormalizedDiagnostic>> = vec![Vec::new(); staged.len()];
      let mut ok_routes: Vec<usize> = vec![0; staged.len()];
      let mut first_err: Vec<Option<KvorError>> = (0..staged.len()).map(|_| None).collect();

      for (rk, idxs) in by_route {
        let ext = idxs.first().map_or("", |&i| staged[i].1.ext.as_str());
        let handle = match self.inner.acquire_lsp(&ws, &rk.1, rk.0, ext, &active_keys, None) {
          Ok(h) => h,
          Err(err) => {
            record_server_status(&mut statuses, rk.0, ServerState::Degraded);
            let msg = err.to_string();
            for &s_idx in &idxs {
              if first_err[s_idx].is_none() {
                first_err[s_idx] = Some(KvorError::EditConflict(msg.clone()));
              }
            }
            continue;
          }
        };
        let mut route_ok = true;
        let mut it = idxs.into_iter().peekable();
        while it.peek().is_some() {
          let mut chunk: Vec<usize> = Vec::with_capacity(MAX_BATCH_DIAG_CHUNK_FILES);
          let mut bytes = 0usize;
          while chunk.len() < MAX_BATCH_DIAG_CHUNK_FILES && bytes < MAX_BATCH_DIAG_CHUNK_BYTES {
            let Some(s_idx) = it.next() else { break };
            bytes = bytes.saturating_add(staged[s_idx].1.buf.resident_bytes());
            chunk.push(s_idx);
          }
          // Hold per-URI leases in deduplicated canonical sorted order across snapshot + ensure_open + pull
          // so a concurrent edit cannot bump overlay.version between our check and didChange,
          // and case-aliased URIs on DrvFs/Windows cannot self-deadlock lock_uri.
          let lock_idxs = dedup_sorted_lock_idxs(&chunk, |i| staged[i].1.vp.file_uri(), ci);
          let mut guards = Vec::with_capacity(lock_idxs.len());
          let mut lock_err = None;
          for s_idx in lock_idxs {
            match self.inner.lock_uri(staged[s_idx].1.vp.file_uri(), ci) {
              Ok(g) => guards.push(g),
              Err(e) => {
                lock_err = Some(e);
                break;
              }
            }
          }
          if let Some(err) = lock_err {
            route_ok = false;
            let msg = err.to_string();
            for s_idx in chunk {
              if first_err[s_idx].is_none() {
                first_err[s_idx] = Some(KvorError::EditConflict(msg.clone()));
              }
            }
            continue;
          }
          let snapshots: Vec<(DocVersion, Option<TextBuffer>)> = {
            let ov = lk(&self.inner.overlay);
            chunk
              .iter()
              .map(|&s_idx| {
                let sf = &staged[s_idx].1;
                if let Some(e) = ov.docs.get(sf.vp.file_uri())
                  && e.version.get() > sf.ver.get()
                {
                  (e.version, Some(e.disk_truth.clone()))
                } else {
                  (sf.ver, None)
                }
              })
              .collect()
          };
          let open_res = (|| -> Result<_, KvorError> {
            for (&s_idx, (doc_ver, override_buf)) in chunk.iter().zip(&snapshots) {
              let sf = &staged[s_idx].1;
              let doc_buf = override_buf.as_ref().unwrap_or(&sf.buf);
              handle.ensure_open(sf.vp.file_uri(), sf.lang, *doc_ver, doc_buf.as_str())?;
              if sf.changed && override_buf.is_none() {
                let _ = handle.did_save(sf.vp.file_uri());
              }
            }
            wait.wait_for(rk.0, &handle);
            let batch: Vec<BatchDoc<'_>> = chunk
              .iter()
              .zip(&snapshots)
              .map(|(&s_idx, (doc_ver, override_buf))| {
                let sf = &staged[s_idx].1;
                let doc_buf = override_buf.as_ref().unwrap_or(&sf.buf);
                (sf.vp.file_uri(), sf.lang, *doc_ver, doc_buf)
              })
              .collect();
            Ok(handle.diagnostics_for_open_batch(&batch)?)
          })();
          drop(guards);
          match open_res {
            Ok((caps, rds)) => {
              for ((&s_idx, (_, override_buf)), rd) in chunk.iter().zip(&snapshots).zip(rds) {
                let sf = &staged[s_idx].1;
                let doc_buf = override_buf.as_ref().unwrap_or(&sf.buf);
                diags_by_staged[s_idx].extend(map_diags_raw(&sf.vp, rk.0, doc_buf, caps.position_encoding, rd));
                ok_routes[s_idx] += 1;
              }
            }
            Err(err) => {
              route_ok = false;
              let msg = err.to_string();
              for s_idx in chunk {
                if first_err[s_idx].is_none() {
                  first_err[s_idx] = Some(KvorError::EditConflict(msg.clone()));
                }
              }
            }
          }
        }
        let st = if !route_ok {
          ServerState::Degraded
        } else if handle.has_active_progress() {
          ServerState::Indexing
        } else {
          ServerState::Ready
        };
        record_server_status(&mut statuses, rk.0, st);
      }

      drop(batch_pins);
      for ((s_idx, (t_idx, sf)), raw_diags) in staged.into_iter().enumerate().zip(diags_by_staged) {
        for (tool, state) in sf.statuses {
          record_server_status(&mut statuses, tool, state);
        }
        skipped_untrusted_set.extend(sf.skipped_untrusted);
        if ok_routes[s_idx] == 0 {
          let err_msg = first_err[s_idx]
            .as_ref()
            .map_or_else(|| "post-fix diagnostics failed".to_owned(), |e| strip_control_and_bidi(&e.to_string()));
          slots[t_idx] = Some(BatchSafeFixesItem {
            path: sf.rel,
            changed: sf.changed,
            edits_applied: sf.edits_applied,
            remaining_error_count: 0,
            error: Some(err_msg),
          });
          if sf.changed {
            changed_files += 1;
          }
          total_edits_applied = total_edits_applied.saturating_add(sf.edits_applied);
          continue;
        }
        let merged = merge_and_dedup_diagnostics(raw_diags);
        let file_errs = merged
          .iter()
          .filter(|d| d.severity == crate::check::DiagSeverity::Error)
          .count();
        if sf.changed {
          changed_files += 1;
        }
        total_edits_applied = total_edits_applied.saturating_add(sf.edits_applied);
        remaining_error_count = remaining_error_count.saturating_add(file_errs);
        slots[t_idx] = Some(BatchSafeFixesItem {
          path: sf.rel,
          changed: sf.changed,
          edits_applied: sf.edits_applied,
          remaining_error_count: file_errs,
          error: None,
        });
      }
    }

    let results = slots.into_iter().flatten().collect();
    Ok(BatchSafeFixesReport {
      workspace: ws,
      results,
      changed_files,
      total_edits_applied,
      remaining_error_count,
      skipped_untrusted: skipped_untrusted_set.into_iter().collect(),
      inactive_stacks: inactive_stacks_set.into_iter().collect(),
      active_stacks: active_stacks_set.into_iter().collect(),
      server_status: collect_server_status(statuses),
    })
  }
}

fn dedup_sorted_lock_idxs<'a>(
  chunk: &[usize],
  mut uri_of: impl FnMut(usize) -> &'a str,
  ci: bool,
) -> Vec<usize> {
  let mut keyed: Vec<(String, usize)> = chunk
    .iter()
    .map(|&idx| (lease_key_ci(uri_of(idx), ci), idx))
    .collect();
  keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
  keyed.dedup_by(|a, b| a.0 == b.0);
  keyed.into_iter().map(|(_, idx)| idx).collect()
}

#[cfg(test)]
mod tests {
  use super::dedup_sorted_lock_idxs;

  #[test]
  fn dedup_sorted_lock_idxs_prevents_case_aliased_duplicate_locks_when_ci() {
    let uris = [
      "file:///mnt/c/ws/Foo.rs",
      "file:///mnt/c/ws/bar.rs",
      "file:///mnt/c/ws/foo.rs",
    ];
    let insensitive = dedup_sorted_lock_idxs(&[0, 1, 2], |i| uris[i], true);
    assert_eq!(insensitive, vec![1, 0]);

    let sensitive = dedup_sorted_lock_idxs(&[0, 1, 2], |i| uris[i], false);
    assert_eq!(sensitive, vec![0, 1, 2]);
  }
}
