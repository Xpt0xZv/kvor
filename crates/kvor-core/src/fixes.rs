use crate::check::{KvorError, NormalizedDiagnostic, ServerState, ServerStatus, collect_server_status, record_server_status};
use crate::path::ValidatedWorkspacePath;
use crate::profile::WorkspaceProfile;
use crate::routing::{SubrootResolution, route_path};
use crate::telemetry::{estimate_tokens_bytes, trace_base, trace_route, trace_ws};
use crate::toolchain::ToolId;
use crate::trust::{TrustPolicy, strip_control_and_bidi};
use crate::vfs::{
  CallOptions, RollbackMode, SharedWaitDeadline, SingleFileRoutes, SpeculativeLease, WorkspaceSession,
  apply_lsp_text_edits, atomic_write_file, combine_fanout_outcomes_with_status, map_diags_raw,
  reorder_routes, stat_stamp, sync_or_open,
};
use kvor_lsp::{LspError, LspPosition, LspRange, TextBuffer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_SAFE_FIX_PATHS: usize = 32;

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
    let (routes, skipped_untrusted) = match self.resolve_single_file_routes_cached(
      ws, vp.canonical(), spec.tools, &ext, profile, trust, tool_cache, subroot_cache, &mut statuses,
    )? {
      SingleFileRoutes::Runnable { routes, skipped_untrusted } => (routes, skipped_untrusted),
      SingleFileRoutes::UntrustedSkipped { skipped_untrusted } => {
        trace_route("-", spec.lang, true);
        return Ok(SafeFixReport {
          workspace: ws.to_path_buf(),
          path: vp.rel_slash().to_owned(),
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
          path: vp.rel_slash().to_owned(),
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
    let guard = self.inner.lock_uri(vp.file_uri())?;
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
      path: vp.rel_slash().to_owned(),
      changed,
      edits_applied: n_ed,
      remaining_diagnostics,
      skipped_untrusted,
      inactive_stacks: Vec::new(),
      active_stacks: Vec::new(),
      server_status: collect_server_status(statuses),
    })
  }

  /// Validates all `paths` upfront (`1..=32`, deduplicated by canonical path) and applies safe fixes per file atomically.
  ///
  /// # Errors
  /// Returns [`KvorError`] on read-only mode, invalid `paths` bounds, confinement violation, or unsupported file type.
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

    let mut seen_canon = HashSet::with_capacity(paths.len());
    let mut targets: Vec<ValidatedWorkspacePath> = Vec::with_capacity(paths.len());
    for raw in paths {
      let vp = self.res_file(&ws, raw)?;
      if route_path(vp.canonical()).is_none() {
        return Err(KvorError::UnsupportedFileType(vp.canonical().to_path_buf()));
      }
      if seen_canon.insert(vp.canonical().to_path_buf()) {
        targets.push(vp);
      }
    }

    let wait = SharedWaitDeadline::new(opts.wait_ready_ms);
    let profile = self.inner.workspace_profile(&ws);
    let trust = self.inner.trust_policy();
    let (mut tool_cache, mut subroot_cache) = (HashMap::new(), HashMap::new());
    let mut results = Vec::with_capacity(targets.len());
    let mut changed_files = 0usize;
    let mut total_edits_applied = 0usize;
    let mut remaining_error_count = 0usize;
    let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
    let mut skipped_untrusted_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut inactive_stacks_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut active_stacks_set: BTreeSet<&'static str> = BTreeSet::new();

    for vp in &targets {
      let rel = vp.rel_slash().to_owned();
      match self.apply_safe_fixes_one(&ws, vp, format, &profile, &wait, &trust, &mut tool_cache, &mut subroot_cache) {
        Ok(rep) => {
          let file_errs = rep
            .remaining_diagnostics
            .iter()
            .filter(|d| d.severity == crate::check::DiagSeverity::Error)
            .count();
          if rep.changed {
            changed_files += 1;
          }
          total_edits_applied = total_edits_applied.saturating_add(rep.edits_applied);
          remaining_error_count = remaining_error_count.saturating_add(file_errs);
          for s in rep.server_status {
            if let Some(tid) = ToolId::parse_bin_name(s.tool) {
              record_server_status(&mut statuses, tid, s.state);
            }
          }
          skipped_untrusted_set.extend(rep.skipped_untrusted);
          inactive_stacks_set.extend(rep.inactive_stacks);
          active_stacks_set.extend(rep.active_stacks);
          results.push(BatchSafeFixesItem {
            path: rep.path,
            changed: rep.changed,
            edits_applied: rep.edits_applied,
            remaining_error_count: file_errs,
            error: None,
          });
        }
        Err(err) => {
          let msg = strip_control_and_bidi(&err.to_string());
          results.push(BatchSafeFixesItem {
            path: rel,
            changed: false,
            edits_applied: 0,
            remaining_error_count: 0,
            error: Some(msg),
          });
        }
      }
    }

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
