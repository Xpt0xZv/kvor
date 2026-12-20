use crate::diagnostics::merge_and_dedup_diagnostics;
use crate::path::{
  AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, check_rel_escape,
  is_secret_or_vcs_path, path_to_file_uri, strip_windows_verbatim_prefix, validate_raw_path_with_roots,
};
use crate::profile::{ToolActivation, ToolFilter, WorkspaceProfile, scan_workspace_profile};
use crate::resources::{DEFAULT_FALLBACK_WEIGHT_RSS_BYTES, read_proc_pid_vmrss_bytes};
use crate::routing::{
  ROUTABLE_LANG_COUNT, RouteSpec, SubrootResolution, resolve_subroot_detailed_cached, route_path,
};
use crate::scanner::{IgnoreStack, MAX_WALK_DEPTH, is_pruned_dir_name};
use crate::telemetry::trace_hit;
use crate::toolchain::{ResolvedTool, ToolId, resolve_tools_batch};
use crate::trust::TrustPolicy;
use crate::vfs::DEFAULT_MAX_LSP_PROCS;
use kvor_json::{JsonValue, obj};
use kvor_lsp::{
  BatchDoc, ByteSpan, DocVersion, LspError, LspServerHandle, PositionEncoding,
  RawLspDiagnostic, SymbolResolveError, TextBuffer,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

const MAX_CHUNK_FILES: usize = 64;
const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum KvorError {
  Path(PathError),
  ToolNotInstalled { tool: &'static str, extension: String },
  UnsupportedFileType(PathBuf),
  BinaryOrInvalidUtf8(PathBuf),
  Busy(String),
  EditConflict(String),
  EditConflictWithHint { message: String, closest_line: u32, snippet: String },
  SymbolNotFound(SymbolResolveError),
  Lsp(LspError),
  WalkLimitExceeded(usize),
  Io(PathBuf, std::io::Error),
  /// A server that executes repository code was asked to spawn in an untrusted subroot (sink guard).
  Untrusted { tool: &'static str },
  /// Server is running with `--read-only`; mutating operations are rejected.
  ReadOnly,
  /// Multi-file commit partially succeeded before an atomic rename failed.
  PartialCommit {
    committed: Vec<String>,
    rolled_back: Vec<String>,
    failed: Vec<String>,
    message: String,
  },
}
impl fmt::Display for KvorError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::ToolNotInstalled { tool, extension } => write!(f, "required tool `{tool}` is not installed for `.{extension}`"),
      Self::Path(e) => write!(f, "{e}"),
      Self::UnsupportedFileType(_) => f.write_str("unsupported file extension"),
      Self::BinaryOrInvalidUtf8(_) => f.write_str("binary or non-UTF-8 file rejected"),
      Self::Busy(m) | Self::EditConflict(m) | Self::EditConflictWithHint { message: m, .. } => f.write_str(m),
      Self::SymbolNotFound(e) => write!(f, "{e}"),
      Self::Lsp(e) => write!(f, "{e}"),
      Self::WalkLimitExceeded(n) => write!(f, "directory walk limit ({n}) exceeded"),
      Self::Io(_, e) => write!(f, "filesystem I/O error: {}", e.kind()),
      Self::Untrusted { tool } => write!(f, "`{tool}` executes repository code and the workspace is not trusted"),
      Self::ReadOnly => f.write_str("server is in read-only mode; mutating operations are disabled"),
      Self::PartialCommit { message, .. } => f.write_str(message),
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerState {
  StackInactive,
  Ready,
  Indexing,
  UntrustedSkipped,
  Degraded,
}
impl ServerState {
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::StackInactive => "stack_inactive",
      Self::Ready => "ready",
      Self::Indexing => "indexing",
      Self::UntrustedSkipped => "untrusted_skipped",
      Self::Degraded => "degraded",
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerStatus {
  pub tool: &'static str,
  pub state: ServerState,
}
impl ServerStatus {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    obj([("tool", self.tool.into()), ("state", self.state.as_str().into())])
  }
}

pub(crate) fn record_server_status(map: &mut BTreeMap<ToolId, ServerState>, tool: ToolId, state: ServerState) {
  map.entry(tool).and_modify(|cur| *cur = (*cur).max(state)).or_insert(state);
}

pub(crate) fn collect_server_status(map: BTreeMap<ToolId, ServerState>) -> Vec<ServerStatus> {
  map.into_iter().map(|(tool, state)| ServerStatus { tool: tool.bin_name(), state }).collect()
}

#[derive(Clone, Debug)]
pub struct CheckReport {
  pub workspace: String, pub checked_files: usize, pub error_count: usize, pub warning_count: usize,
  pub info_count: usize, pub hint_count: usize, pub degraded: bool,
  pub diagnostics: Vec<NormalizedDiagnostic>,
  /// Files left with zero runnable servers because every routed server was trust-gated (or skipped unsupported in `paths[]`).
  pub skipped_files: usize,
  /// Binary names of trust-gated servers skipped for this report, in canonical `ToolId` order.
  pub skipped_untrusted: Vec<&'static str>,
  /// Files skipped because their stack/companion is inactive in this workspace (strictly separate from `skipped_files`).
  pub skipped_inactive_files: usize,
  /// Stack/companion labels for files skipped as inactive.
  pub inactive_stacks: Vec<&'static str>,
  /// Active code-stack labels for this workspace.
  pub active_stacks: Vec<&'static str>,
  pub server_status: Vec<ServerStatus>,
}
impl CheckReport {
  #[must_use]
  pub fn to_json(&self) -> JsonValue {
    let mut fields: Vec<(String, JsonValue)> = vec![
      ("workspace".into(), self.workspace.as_str().into()), ("checked_files".into(), self.checked_files.into()),
      ("error_count".into(), self.error_count.into()), ("warning_count".into(), self.warning_count.into()),
    ];
    if self.degraded { fields.push(("degraded".into(), true.into())); }
    fields.extend(self.untrusted_json_fields());
    fields.extend(self.inactive_json_fields());
    fields.push(("diagnostics".into(), JsonValue::Array(self.diagnostics.iter().map(NormalizedDiagnostic::to_json).collect())));
    JsonValue::Object(fields)
  }

  /// `skipped_files` / `skipped_untrusted` fields, present only when trust gating skipped something.
  #[must_use]
  pub fn untrusted_json_fields(&self) -> Vec<(String, JsonValue)> {
    if self.skipped_untrusted.is_empty() && self.skipped_files == 0 { return Vec::new(); }
    vec![
      ("skipped_files".into(), self.skipped_files.into()),
      ("skipped_untrusted".into(), JsonValue::Array(self.skipped_untrusted.iter().map(|&b| JsonValue::from(b)).collect())),
    ]
  }

  /// `skipped_inactive_files` / `inactive_stacks` fields, omitted when `skipped_inactive_files == 0`.
  #[must_use]
  pub fn inactive_json_fields(&self) -> Vec<(String, JsonValue)> {
    if self.skipped_inactive_files == 0 { return Vec::new(); }
    let mut out = vec![
      ("skipped_inactive_files".into(), self.skipped_inactive_files.into()),
      ("inactive_stacks".into(), JsonValue::Array(self.inactive_stacks.iter().map(|&s| JsonValue::from(s)).collect())),
    ];
    if self.is_stack_inactive() {
      out.push(("active_stacks".into(), JsonValue::Array(self.active_stacks.iter().map(|&s| JsonValue::from(s)).collect())));
    }
    out
  }

  #[must_use]
  pub fn is_stack_inactive(&self) -> bool {
    self.checked_files == 0 && self.skipped_files == 0 && self.skipped_inactive_files > 0
  }
}

pub(crate) fn skipped_bin_names(skipped: &BTreeSet<ToolId>) -> Vec<&'static str> { skipped.iter().map(|t| t.bin_name()).collect() }

#[derive(Clone, Debug)] pub(crate) struct Target { pub path: ValidatedWorkspacePath, pub spec: RouteSpec, pub ext: String }

#[must_use]
pub fn route_extension(p: &Path) -> Option<(ToolId, &'static str, String)> {
  let (spec, ext) = route_path(p)?;
  Some((spec.tools[0], spec.lang, ext))
}

type GroupOutcomeSlot = Option<Result<(Vec<NormalizedDiagnostic>, bool), KvorError>>;

/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or LSP failures.
pub fn run_check(ws_dir: &Path, raw_targets: &[PathBuf]) -> Result<CheckReport, KvorError> {
  run_check_with_limit(ws_dir, raw_targets, DEFAULT_MAX_LSP_PROCS)
}

/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or total LSP failure.
pub fn run_check_with_limit(ws_dir: &Path, raw_targets: &[PathBuf], max_lsp_procs: usize) -> Result<CheckReport, KvorError> {
  run_check_with_trust(ws_dir, raw_targets, max_lsp_procs, &TrustPolicy::load_default(None))
}

/// Runs a one-shot check. Servers in [`ToolId::executes_repo_code`] only spawn in subroots `trust` allows; files
/// left with zero runnable servers count toward `skipped_files` instead of raising `ToolNotInstalled`.
///
/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or total LSP failure.
pub fn run_check_with_trust(ws_dir: &Path, raw_targets: &[PathBuf], max_lsp_procs: usize, trust: &TrustPolicy) -> Result<CheckReport, KvorError> {
  run_check_with_filter(ws_dir, raw_targets, max_lsp_procs, trust, &ToolFilter::default())
}

/// Runs a one-shot check with an explicit [`ToolFilter`] (`--tool-scope`, `--lang`, `--tools`, `--exclude-tools`).
///
/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or total LSP failure.
pub fn run_check_with_filter(
  ws_dir: &Path,
  raw_targets: &[PathBuf],
  max_lsp_procs: usize,
  trust: &TrustPolicy,
  filter: &ToolFilter,
) -> Result<CheckReport, KvorError> {
  run_check_with_options(ws_dir, raw_targets, max_lsp_procs, None, trust, filter)
}

#[derive(Default)]
pub(crate) struct InactiveSkipAcc {
  pub files: usize,
  pub stacks: BTreeSet<&'static str>,
  pub tools: BTreeSet<ToolId>,
}

#[derive(Default)]
struct CheckActiveState {
  generation: u64,
  slots: Vec<(u64, ToolId, Option<u32>)>,
}

struct CheckBudgetGate {
  budget_bytes: Option<u64>,
  next_id: AtomicU64,
  active: Mutex<CheckActiveState>,
  cv: Condvar,
}

struct CheckActiveGuard<'a> {
  gate: &'a CheckBudgetGate,
  id: u64,
}

impl CheckActiveGuard<'_> {
  fn set_pid(&self, pid: Option<u32>) {
    let mut st = self.gate.active.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(entry) = st.slots.iter_mut().find(|x| x.0 == self.id) {
      let was_none = entry.2.is_none();
      entry.2 = pid;
      st.generation = st.generation.wrapping_add(1);
      if was_none && pid.is_some() {
        self.gate.cv.notify_all();
      }
    }
  }
}

impl Drop for CheckActiveGuard<'_> {
  fn drop(&mut self) {
    let mut st = self.gate.active.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pos) = st.slots.iter().position(|x| x.0 == self.id) {
      st.slots.swap_remove(pos);
      st.generation = st.generation.wrapping_add(1);
    }
    self.gate.cv.notify_all();
  }
}

impl CheckBudgetGate {
  fn new(budget_bytes: Option<u64>) -> Self {
    Self {
      budget_bytes: budget_bytes.filter(|&b| b > 0),
      next_id: AtomicU64::new(1),
      active: Mutex::new(CheckActiveState::default()),
      cv: Condvar::new(),
    }
  }

  fn acquire_slot(&self, tool: ToolId) -> CheckActiveGuard<'_> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let Some(budget) = self.budget_bytes else {
      let mut st = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      st.slots.push((id, tool, None));
      st.generation = st.generation.wrapping_add(1);
      return CheckActiveGuard { gate: self, id };
    };
    let incoming = u64::from(tool.weight()).saturating_mul(DEFAULT_FALLBACK_WEIGHT_RSS_BYTES);
    loop {
      let (snap_gen, snap_slots) = {
        let mut st = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if st.slots.is_empty() {
          st.slots.push((id, tool, None));
          st.generation = st.generation.wrapping_add(1);
          return CheckActiveGuard { gate: self, id };
        }
        let snap: Vec<(ToolId, Option<u32>)> = st.slots.iter().map(|&(_, t, pid)| (t, pid)).collect();
        (st.generation, snap)
      };

      let used_rss = snap_slots.iter().fold(0_u64, |acc, &(t, pid)| {
        let rss = pid
          .and_then(read_proc_pid_vmrss_bytes)
          .unwrap_or_else(|| u64::from(t.weight()).saturating_mul(DEFAULT_FALLBACK_WEIGHT_RSS_BYTES));
        acc.saturating_add(rss)
      });

      let mut st = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      if st.generation != snap_gen {
        continue;
      }
      if st.slots.is_empty() || used_rss.saturating_add(incoming) <= budget {
        st.slots.push((id, tool, None));
        st.generation = st.generation.wrapping_add(1);
        return CheckActiveGuard { gate: self, id };
      }
      let _ = self.cv.wait_timeout(st, std::time::Duration::from_millis(50));
    }
  }
}

type TrustedRouteCand = (ToolId, ToolActivation, PathBuf);
type PlannedTarget<'a> = (&'a Target, Vec<TrustedRouteCand>, bool, Vec<ToolId>);
type LazyCollectResult<P> = (Vec<Target>, usize, bool, InactiveSkipAcc, Option<P>);

/// Runs a one-shot check with explicit [`ToolFilter`] and optional runtime `memory_budget_bytes` RSS gating.
///
/// # Errors
/// Returns [`KvorError`] on confinement violations, `ToolNotInstalled`, binary files, or total LSP failure.
#[allow(clippy::too_many_lines)]
pub fn run_check_with_options(
  ws_dir: &Path,
  raw_targets: &[PathBuf],
  max_lsp_procs: usize,
  memory_budget_bytes: Option<u64>,
  trust: &TrustPolicy,
  filter: &ToolFilter,
) -> Result<CheckReport, KvorError> {
  let allowed = AllowedRoots::new([ws_dir])?;
  for raw in raw_targets {
    validate_raw_path_with_roots(raw, Some(&allowed))?;
    if !raw.is_absolute() {
      check_rel_escape(raw)?;
    }
  }
  let protected = crate::state::protected_state_dirs(None, None);
  let ws = allowed.validate_workspace_dir_with_protected(ws_dir, &protected)?;
  validate_raw_targets_pre_scan(&allowed, &ws, raw_targets, &protected)?;
  let (targets, _, has_dir, walk_skipped, lazy_profile) = collect_targets_lazy(
    &allowed,
    &ws,
    raw_targets,
    false,
    &protected,
    || scan_workspace_profile(&ws, filter, &protected),
  )?;
  let is_single_file = raw_targets.len() == 1 && !has_dir && targets.len() == 1;
  let mut statuses: BTreeMap<ToolId, ServerState> = BTreeMap::new();
  let mut skipped_inactive_files = walk_skipped.files;
  let mut inactive_stack_set: BTreeSet<&'static str> = walk_skipped.stacks;
  for &it in &walk_skipped.tools {
    record_server_status(&mut statuses, it, ServerState::StackInactive);
  }
  if targets.is_empty() {
    let active_stacks = lazy_profile.as_ref().map_or_else(Vec::new, WorkspaceProfile::active_stack_labels);
    return Ok(CheckReport {
      workspace: ws.display().to_string(), checked_files: 0, error_count: 0, warning_count: 0,
      info_count: 0, hint_count: 0, degraded: false,
      diagnostics: Vec::new(), skipped_files: 0, skipped_untrusted: Vec::new(),
      skipped_inactive_files,
      inactive_stacks: inactive_stack_set.into_iter().collect(),
      active_stacks,
      server_status: collect_server_status(statuses),
    });
  }
  let profile = lazy_profile.unwrap_or_else(|| scan_workspace_profile(&ws, filter, &protected));
  let active_stacks = profile.active_stack_labels();
  let empty_report = |skipped_files: usize, skipped: &BTreeSet<ToolId>, skipped_inactive: usize, inactive: Vec<&'static str>, status: Vec<ServerStatus>| CheckReport {
    workspace: ws.display().to_string(), checked_files: 0, error_count: 0, warning_count: 0,
    info_count: 0, hint_count: 0, degraded: false,
    diagnostics: Vec::new(), skipped_files, skipped_untrusted: skipped_bin_names(skipped),
    skipped_inactive_files: skipped_inactive, inactive_stacks: inactive, active_stacks: active_stacks.clone(),
    server_status: status,
  };

  let mut subroot_cache: HashMap<(PathBuf, ToolId), SubrootResolution> = HashMap::new();
  let mut skipped_tools = BTreeSet::new();
  let mut to_resolve: BTreeSet<ToolId> = BTreeSet::new();
  let mut planned: Vec<PlannedTarget<'_>> = Vec::with_capacity(targets.len());
  // Pass 1: route, subroot anchor, and trust-gate BEFORE calling resolve_tools_batch.
  for t in &targets {
    let mut trusted_cands = Vec::with_capacity(t.spec.tools.len());
    let mut skipped_any = false;
    let mut inactive_tools = Vec::new();
    for &tool in t.spec.tools {
      let Some(&activation) = profile.active_tools.get(&tool) else {
        inactive_tools.push(tool);
        continue;
      };
      let subroot_res = resolve_subroot_detailed_cached(&allowed, &ws, t.path.canonical(), tool, &mut subroot_cache);
      if profile.require_subroot_anchor.contains(&tool) && !subroot_res.is_anchored() {
        inactive_tools.push(tool);
        continue;
      }
      let subroot = subroot_res.into_path();
      if !trust.allows(tool, &subroot) {
        skipped_tools.insert(tool);
        record_server_status(&mut statuses, tool, ServerState::UntrustedSkipped);
        skipped_any = true;
        continue;
      }
      to_resolve.insert(tool);
      trusted_cands.push((tool, activation, subroot));
    }
    planned.push((t, trusted_cands, skipped_any, inactive_tools));
  }

  let resolve_list: Vec<ToolId> = to_resolve.into_iter().collect();
  let resolved_cache: HashMap<ToolId, Option<ResolvedTool>> = resolve_tools_batch(&resolve_list).into_iter().collect();

  let mut by_group: BTreeMap<(ToolId, PathBuf), Vec<Target>> = BTreeMap::new();
  let mut skipped_files = 0usize;
  let mut in_targets_inactive = 0usize;
  for (t, trusted_cands, skipped_any, mut inactive_tools) in planned {
    let mut resolved_any = false;
    let mut missing_required: Vec<ToolId> = Vec::new();
    let mut missing_optional: Vec<ToolId> = Vec::new();
    for (tool, activation, subroot) in trusted_cands {
      let available = resolved_cache.get(&tool).is_some_and(Option::is_some);
      if available {
        resolved_any = true;
        by_group.entry((tool, subroot)).or_default().push(t.clone());
      } else {
        match activation {
          ToolActivation::OpportunisticIfInstalled => inactive_tools.push(tool),
          ToolActivation::CompanionActive => missing_optional.push(tool),
          ToolActivation::Required => missing_required.push(tool),
        }
      }
    }
    if !resolved_any {
      if skipped_any { skipped_files += 1; continue; }
      if let Some(&tool) = missing_required.first() {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: t.ext.clone() });
      }
      if let Some(&tool) = missing_optional.first() {
        if is_single_file {
          return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: t.ext.clone() });
        }
        in_targets_inactive += 1;
        skipped_inactive_files += 1;
        for &mt in &missing_optional { inactive_stack_set.insert(mt.role().label()); }
        continue;
      }
      if !inactive_tools.is_empty() {
        in_targets_inactive += 1;
        skipped_inactive_files += 1;
        for &it in &inactive_tools {
          inactive_stack_set.insert(it.role().label());
          record_server_status(&mut statuses, it, ServerState::StackInactive);
        }
        continue;
      }
      return Err(KvorError::ToolNotInstalled { tool: t.spec.tools[0].bin_name(), extension: t.ext.clone() });
    }
  }
  let inactive_stacks: Vec<&'static str> = inactive_stack_set.into_iter().collect();
  if by_group.is_empty() {
    return Ok(empty_report(skipped_files, &skipped_tools, skipped_inactive_files, inactive_stacks, collect_server_status(statuses)));
  }

  let mut work_items = Vec::with_capacity(by_group.len());
  for ((tool, subroot), grp) in by_group {
    if !trust.allows(tool, &subroot) { continue; }
    if let Some(Some(resolved)) = resolved_cache.get(&tool).cloned() {
      work_items.push((resolved.spawn_config(path_to_file_uri(&subroot)?, subroot), tool, grp));
    }
  }

  let worker_count = max_lsp_procs.clamp(1, 32).min(work_items.len().max(1));
  let budget_gate = CheckBudgetGate::new(memory_budget_bytes);
  let next_idx = AtomicUsize::new(0);
  let slots: Mutex<Vec<GroupOutcomeSlot>> = Mutex::new((0..work_items.len()).map(|_| None).collect());
  thread::scope(|scope| {
    for _ in 0..worker_count {
      let (gate_ref, next_ref, work_ref, slots_ref) = (&budget_gate, &next_idx, &work_items, &slots);
      scope.spawn(move || loop {
        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
        if idx >= work_ref.len() { break; }
        let (ref spawn_cfg, tool, ref grp) = work_ref[idx];
        let guard = gate_ref.acquire_slot(tool);
        let outcome = (|| -> Result<(Vec<NormalizedDiagnostic>, bool), KvorError> {
          let mut h = LspServerHandle::spawn(spawn_cfg.clone())?;
          guard.set_pid(h.child_pid());
          let res = run_group(&h, tool, grp);
          let indexing = h.has_active_progress();
          h.shutdown();
          res.map(|ds| (ds, indexing))
        })();
        slots_ref.lock().unwrap_or_else(PoisonError::into_inner)[idx] = Some(outcome);
      });
    }
  });

  let mut outcomes = slots.into_inner().unwrap_or_else(PoisonError::into_inner);
  let (mut succeeded_files, mut failed_groups, mut raw_diags, mut degraded) = (HashSet::new(), Vec::new(), Vec::new(), false);
  for (idx, slot) in outcomes.iter_mut().enumerate() {
    let tool = work_items[idx].1;
    match slot.take().unwrap_or(Err(KvorError::Lsp(LspError::Protocol("worker panicked")))) {
      Ok((ds, indexing)) => {
        record_server_status(&mut statuses, tool, if indexing { ServerState::Indexing } else { ServerState::Ready });
        for t in &work_items[idx].2 { succeeded_files.insert(t.path.rel_slash().to_owned()); }
        raw_diags.extend(ds);
      }
      Err(err) => {
        record_server_status(&mut statuses, tool, ServerState::Degraded);
        failed_groups.push((idx, err));
      }
    }
  }
  for (idx, err) in failed_groups {
    if work_items[idx].2.iter().all(|t| succeeded_files.contains(t.path.rel_slash())) { degraded = true; } else { return Err(err); }
  }

  let diags = merge_and_dedup_diagnostics(raw_diags);
  let error_count = diags.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let warning_count = diags.iter().filter(|d| d.severity == DiagSeverity::Warning).count();
  let info_count = diags.iter().filter(|d| d.severity == DiagSeverity::Information).count();
  let hint_count = diags.iter().filter(|d| d.severity == DiagSeverity::Hint).count();
  Ok(CheckReport {
    workspace: ws.display().to_string(),
    checked_files: targets.len() - skipped_files - in_targets_inactive,
    error_count, warning_count,
    info_count, hint_count, degraded, diagnostics: diags, skipped_files,
    skipped_untrusted: skipped_bin_names(&skipped_tools),
    skipped_inactive_files,
    inactive_stacks,
    active_stacks,
    server_status: collect_server_status(statuses),
  })
}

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
    let batch: Vec<BatchDoc<'_>> = chunk.iter().map(|(t, b)| (t.path.file_uri(), t.spec.lang, DocVersion::INITIAL, b)).collect();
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

fn validate_raw_targets_pre_scan(
  allowed: &AllowedRoots,
  ws: &Path,
  raw_targets: &[PathBuf],
  protected: &[PathBuf],
) -> Result<(), KvorError> {
  for raw in raw_targets {
    validate_raw_path_with_roots(raw, Some(allowed))?;
    if !raw.is_absolute() {
      check_rel_escape(raw)?;
    }
    let joined = if raw.is_absolute() { raw.clone() } else { ws.join(raw) };
    validate_raw_path_with_roots(&joined, Some(allowed))?;
    if is_secret_or_vcs_path(&joined) || crate::state::is_inside_protected_state_dir(&joined, protected) {
      return Err(PathError::DeniedSecretPath(joined).into());
    }
  }
  Ok(())
}

pub(crate) fn collect_targets_lazy<P: std::borrow::Borrow<WorkspaceProfile>>(
  allowed: &AllowedRoots,
  ws: &Path,
  raw_targets: &[PathBuf],
  skip_unsupported: bool,
  protected: &[PathBuf],
  mut make_profile: impl FnMut() -> P,
) -> Result<LazyCollectResult<P>, KvorError> {
  validate_raw_targets_pre_scan(allowed, ws, raw_targets, protected)?;
  let inputs = if raw_targets.is_empty() { vec![ws.to_path_buf()] } else { raw_targets.to_vec() };
  let (mut seen, mut out, mut visited, mut unsupported_skipped, mut has_dir) = (HashSet::new(), Vec::new(), 0usize, 0usize, false);
  let mut skipped_inactive = InactiveSkipAcc::default();
  let mut cached_profile: Option<P> = None;
  for raw in &inputs {
    let joined = if raw.is_absolute() { raw.clone() } else { ws.join(raw) };
    if fs::symlink_metadata(&joined).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
      let dc = allowed.validate_workspace_dir(&joined)?;
      if !dc.starts_with(ws) { return Err(KvorError::Path(PathError::OutsideWorkspace(dc))); }
      if crate::state::is_inside_protected_state_dir(&dc, protected) {
        return Err(PathError::DeniedSecretPath(dc).into());
      }
      has_dir = true;
      let profile = cached_profile.get_or_insert_with(&mut make_profile);
      walk_dir(allowed, ws, &dc, protected, Some((*profile).borrow()), &mut skipped_inactive, &mut visited, &mut seen, &mut out)?;
    } else {
      let v = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(allowed, ws, raw, protected)?;
      if let Some((spec, ext)) = route_path(v.canonical()) {
        if seen.insert(v.canonical().to_path_buf()) { out.push(Target { path: v, spec, ext }); }
      } else if skip_unsupported {
        if seen.insert(v.canonical().to_path_buf()) { unsupported_skipped += 1; }
      } else {
        return Err(KvorError::UnsupportedFileType(v.canonical().to_path_buf()));
      }
    }
  }
  out.sort_by(|a, b| a.path.rel_slash().cmp(b.path.rel_slash()));
  Ok((out, unsupported_skipped, has_dir, skipped_inactive, cached_profile))
}

enum WalkStep { Enter { dir: PathBuf, depth: usize }, Leave { checkpoint: usize } }

#[allow(clippy::too_many_arguments)]
fn walk_routed<S>(
  allowed: &AllowedRoots,
  ws: &Path,
  start: &Path,
  strict_io: bool,
  protected: &[PathBuf],
  state: &mut S,
  want_spec: impl Fn(&S, &RouteSpec) -> bool,
  mut should_resolve: impl FnMut(&mut S, &RouteSpec) -> bool,
  mut on_file: impl FnMut(&mut S, ValidatedWorkspacePath, RouteSpec, String) -> Result<bool, KvorError>,
) -> Result<(), KvorError> {
  let mut ignore_stack = IgnoreStack::for_ancestors(ws, start);
  let start_depth = start.strip_prefix(ws).map_or(0, |rel| rel.components().count());
  if start != ws && ignore_stack.is_ignored(start, true) { return Ok(()); }
  if crate::state::is_inside_protected_state_dir(start, protected) { return Ok(()); }
  let (mut stack, mut visited) = (vec![WalkStep::Enter { dir: start.to_path_buf(), depth: start_depth }], 0usize);
  while let Some(step) = stack.pop() {
    match step {
      WalkStep::Leave { checkpoint } => ignore_stack.truncate(checkpoint),
      WalkStep::Enter { dir, depth } => {
        if depth > MAX_WALK_DEPTH { continue; }
        let checkpoint = ignore_stack.push_dir(&dir);
        stack.push(WalkStep::Leave { checkpoint });
        let rd = match fs::read_dir(&dir) {
          Ok(r) => r,
          Err(e) if strict_io => return Err(KvorError::Io(dir.clone(), e)),
          Err(_) => continue,
        };
        for er in rd {
          visited += 1;
          if visited > 50_000 { return if strict_io { Err(KvorError::WalkLimitExceeded(50_000)) } else { Ok(()) }; }
          let entry = match er {
            Ok(e) => e,
            Err(e) if strict_io => return Err(KvorError::Io(dir.clone(), e)),
            Err(_) => continue,
          };
          let Ok(ft) = entry.file_type() else { continue };
          if ft.is_symlink() { continue; }
          let nm = entry.file_name();
          if ft.is_dir() {
            if is_pruned_dir_name(&nm.to_string_lossy()) { continue; }
            let sub = strip_windows_verbatim_prefix(&entry.path());
            if sub.starts_with(ws) && !ignore_stack.is_ignored(&sub, true) && !crate::state::is_inside_protected_state_dir(&sub, protected) {
              stack.push(WalkStep::Enter { dir: sub, depth: depth + 1 });
            }
            continue;
          }
          if !ft.is_file() { continue; }
          let nm_path = Path::new(&nm);
          let Some((spec, ext)) = route_path(nm_path) else { continue };
          if !want_spec(state, &spec) || is_secret_or_vcs_path(nm_path) { continue; }
          let path = strip_windows_verbatim_prefix(&entry.path());
          if is_secret_or_vcs_path(&path) || ignore_stack.is_ignored(&path, false) || crate::state::is_inside_protected_state_dir(&path, protected) { continue; }
          if !should_resolve(state, &spec) { continue; }
          let Ok(v) = ValidatedWorkspacePath::resolve_under_canonical_workspace_with_protected(allowed, ws, &path, protected) else { continue };
          if !on_file(state, v, spec, ext)? { return Ok(()); }
        }
      }
    }
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
  allowed: &AllowedRoots,
  ws: &Path,
  start: &Path,
  protected: &[PathBuf],
  profile: Option<&WorkspaceProfile>,
  skipped_inactive: &mut InactiveSkipAcc,
  _visited: &mut usize,
  seen: &mut HashSet<PathBuf>,
  out: &mut Vec<Target>,
) -> Result<(), KvorError> {
  let mut acc = (seen, out, skipped_inactive);
  walk_routed(
    allowed,
    ws,
    start,
    true,
    protected,
    &mut acc,
    |_, _| true,
    |(_, _, skip_acc), spec| {
      if let Some(prof) = profile
        && !spec.tools.iter().any(|t| prof.active_tools.contains_key(t))
      {
        skip_acc.files += 1;
        for &t in spec.tools {
          skip_acc.stacks.insert(t.role().label());
          skip_acc.tools.insert(t);
        }
        return false;
      }
      true
    },
    |(seen_set, targets, _), v, spec, ext| {
      if seen_set.insert(v.canonical().to_path_buf()) {
        if targets.len() >= 10_000 { return Err(KvorError::WalkLimitExceeded(10_000)); }
        targets.push(Target { path: v, spec, ext });
      }
      Ok(true)
    },
  )
}

pub(crate) fn probe_workspace_languages(allowed: &AllowedRoots, ws: &Path, protected: &[PathBuf]) -> (BTreeSet<String>, BTreeSet<ToolId>) {
  let mut acc = (BTreeSet::<String>::new(), BTreeSet::<ToolId>::new());
  let _ = walk_routed(
    allowed,
    ws,
    ws,
    false,
    protected,
    &mut acc,
    |(langs, tools), spec| !langs.contains(spec.lang) || spec.tools.iter().any(|t| !tools.contains(t)),
    |_, _| true,
    |(langs, tools), _, spec, _| {
      langs.insert(spec.lang.to_owned());
      for &tool in spec.tools { tools.insert(tool); }
      Ok(!(langs.len() >= ROUTABLE_LANG_COUNT && tools.len() >= ToolId::ALL.len()))
    },
  );
  acc
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::toolchain::resolve_tool;
  #[test]
  fn ext_routing() {
    assert_eq!(route_extension(Path::new("a.json")), Some((ToolId::Tvek, "json", "json".into())));
    assert_eq!(route_extension(Path::new("a.JSONC")), Some((ToolId::Tvek, "jsonc", "jsonc".into())));
    assert_eq!(route_extension(Path::new("a.svg")), Some((ToolId::Svol, "xml", "svg".into())));
    assert_eq!(route_extension(Path::new("a.py")), Some((ToolId::Ruff, "python", "py".into())));
    assert_eq!(route_extension(Path::new("a.rs")), Some((ToolId::RustAnalyzer, "rust", "rs".into())));
    assert_eq!(route_extension(Path::new("a.ts")), Some((ToolId::Biome, "typescript", "ts".into())));
    assert_eq!(route_extension(Path::new("a.tsx")), Some((ToolId::Biome, "typescriptreact", "tsx".into())));
    assert_eq!(route_extension(Path::new("a.js")), Some((ToolId::Biome, "javascript", "js".into())));
    assert_eq!(route_extension(Path::new("a.jsx")), Some((ToolId::Biome, "javascriptreact", "jsx".into())));
    assert_eq!(route_extension(Path::new("a.css")), Some((ToolId::Biome, "css", "css".into())));
    assert_eq!(route_extension(Path::new("a.toml")), Some((ToolId::Taplo, "toml", "toml".into())));
    assert_eq!(route_extension(Path::new("a.svelte")), Some((ToolId::SvelteServer, "svelte", "svelte".into())));
    assert_eq!(route_extension(Path::new("a.astro")), Some((ToolId::AstroLs, "astro", "astro".into())));
    assert!(route_extension(Path::new("a.unknown")).is_none());
  }

  #[test]
  fn check_untrusted_reports_node_lsps_in_skipped_untrusted() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let ws = std::env::temp_dir().join(format!("kv-chk-ut-{}-{}", std::process::id(), nonce));
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("App.svelte"), "<script>let x = 1;</script>\n")?;
    fs::write(ws.join("Page.astro"), "---\nconst x = 1;\n---\n")?;
    let rep = run_check_with_trust(&ws, &[], DEFAULT_MAX_LSP_PROCS, &TrustPolicy::untrusted())?;
    assert_eq!((rep.checked_files, rep.skipped_files), (0, 2));
    assert_eq!(rep.skipped_untrusted, vec!["svelteserver", "astro-ls"]);
    assert_eq!(
      rep.server_status,
      vec![
        ServerStatus { tool: "svelteserver", state: ServerState::UntrustedSkipped },
        ServerStatus { tool: "astro-ls", state: ServerState::UntrustedSkipped },
      ]
    );
    let _ = fs::remove_dir_all(&ws);
    Ok(())
  }

  #[test]
  fn repo_scoped_check_skips_stray_files_cleanly_and_keeps_untrusted_separate() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let ws = std::env::temp_dir().join(format!("kv-chk-scope-{}-{}", std::process::id(), nonce));
    fs::create_dir_all(ws.join("src"))?;
    fs::create_dir_all(ws.join("docs"))?;
    fs::create_dir_all(ws.join("scripts"))?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws.join("docs/logo.svg"), "<svg/>\n")?;
    fs::write(ws.join("scripts/gen.py"), "x = 1\n")?;
    fs::write(ws.join("docs/snippet.js"), "export const a = 1;\n")?;

    // Directory check in untrusted Rust repo skips src/lib.rs (trust) and 3 stray files (inactive),
    // and never fails with ToolNotInstalled even if taplo/svol/ruff/biome are absent.
    let rep = run_check_with_filter(&ws, &[], DEFAULT_MAX_LSP_PROCS, &TrustPolicy::untrusted(), &ToolFilter::default())?;
    let has_taplo = resolve_tool(ToolId::Taplo).is_some();
    assert_eq!(rep.checked_files, usize::from(has_taplo));
    assert_eq!(rep.skipped_files, 1);
    assert_eq!(rep.skipped_untrusted, vec!["rust-analyzer"]);
    assert_eq!(rep.skipped_inactive_files, if has_taplo { 3 } else { 4 });
    for expected in ["js_ts", "python", "xml"] {
      assert!(rep.inactive_stacks.contains(&expected), "missing {expected} in {:?}", rep.inactive_stacks);
    }
    if !has_taplo {
      assert!(rep.inactive_stacks.contains(&"toml"));
    }

    // Single-file check on stray script returns clean stack_inactive without touching skipped_files.
    let single = run_check_with_filter(
      &ws,
      &[PathBuf::from("scripts/gen.py")],
      DEFAULT_MAX_LSP_PROCS,
      &TrustPolicy::untrusted(),
      &ToolFilter::default(),
    )?;
    assert!(single.is_stack_inactive());
    assert_eq!((single.checked_files, single.skipped_files, single.skipped_inactive_files), (0, 0, 1));
    assert_eq!(single.inactive_stacks, vec!["python"]);
    assert_eq!(single.active_stacks, vec!["rust"]);
    assert_eq!(
      single.server_status,
      vec![
        ServerStatus { tool: "ruff", state: ServerState::StackInactive },
        ServerStatus { tool: "ty", state: ServerState::StackInactive },
      ]
    );

    // Single-file check on Cargo.toml when taplo is absent raises ToolNotInstalled, while dir check does not.
    if resolve_tool(ToolId::Taplo).is_none() {
      let err = run_check_with_filter(
        &ws,
        &[PathBuf::from("Cargo.toml")],
        DEFAULT_MAX_LSP_PROCS,
        &TrustPolicy::untrusted(),
        &ToolFilter::default(),
      );
      assert!(matches!(err, Err(KvorError::ToolNotInstalled { tool: "taplo", .. })));
    }
    let _ = fs::remove_dir_all(&ws);
    Ok(())
  }

  #[test]
  fn check_budget_gate_tracks_generation_and_wakes_on_release() {
    let gate = CheckBudgetGate::new(Some(1));
    let g1 = gate.acquire_slot(ToolId::Ruff);
    let gen_after_insert = gate.active.lock().unwrap_or_else(PoisonError::into_inner).generation;
    assert_eq!(gen_after_insert, 1);

    g1.set_pid(Some(std::process::id()));
    let gen_after_pid = gate.active.lock().unwrap_or_else(PoisonError::into_inner).generation;
    assert_eq!(gen_after_pid, 2);

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
      scope.spawn(|| {
        let _g2 = gate.acquire_slot(ToolId::Ruff);
        let _ = done_tx.send(());
      });
      assert!(done_rx.recv_timeout(std::time::Duration::from_millis(40)).is_err());
      drop(g1);
      assert!(done_rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok());
    });
    let gen_final = gate.active.lock().unwrap_or_else(PoisonError::into_inner).generation;
    assert_eq!(gen_final, 5);
  }
}
