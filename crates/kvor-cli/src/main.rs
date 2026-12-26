#![forbid(unsafe_code)]
//! `kvor` zero-dependency CLI (`init`, `doctor`, `check`, `mcp`, `install`, `update`, `list`, `remove`, `stats`, `trust`).

use kvor_core::{
  AllowedRoots, CheckReport, DoctorToolReport, KvorError, MAX_CLI_TRUST_ROOTS, MAX_MAX_LSP_PROCS,
  MIN_MAX_LSP_PROCS, PathError, StatsReport, StatsStore, ToolFilter, ToolHealth, ToolId, ToolScope,
  TrustPolicy, TrustRoot, TrustRootContext, WorkspaceId, WorkspaceProfile, WorkspaceSession,
  add_trusted_root, compute_default_max_lsp_procs, default_kvor_dir, default_max_lsp_procs,
  has_reserved_device_name, is_safe_cli_rel_probe, is_secret_or_vcs_path, load_store,
  logical_cores, parse_lang_csv, parse_tools_csv, remove_trusted_root, resolve_tools_batch,
  run_check_with_options, run_doctor, run_doctor_for_profile, scan_workspace_profile,
  untrusted_hint,
};
use kvor_graph::{
  CodeGraph, DEFAULT_GRAPH_WAIT_READY_MS, DEFAULT_MAX_EDGE_SYMBOLS, DEFAULT_MAX_EXPORT_NODES,
  ExportFormat, ExportMode, ExportOptions, HarvestOptions, MAX_EXPORT_NODES,
  MAX_GRAPH_WAIT_READY_MS, MAX_MAX_EDGE_SYMBOLS, SnapshotError, export_graph, harvest_workspace,
  load_snapshot, snapshot_path,
};
use kvor_json::{JsonValue, obj, parse_json_bytes, to_json_string, write_json};
use kvor_mcp::{McpConfig, run_stdio_server_with_config};
use kvor_registry::{
  BatchInstallReport, Fetcher, InstallResult, LocalDirFetcher, ManagedTool, OsCurlFetcher,
  OsToolProbe, OsToolsReport, RegistryError, RemoveResult, SkippedArtifact, TargetTriple,
  ToolEntry, default_kvor_dir as registry_kvor_dir, install_all, install_all_for_target,
  install_tool, install_tool_for_target, list_tools, probe_os_tools, remove_tool, update_all,
  update_tool,
};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INIT_CONFIG_BYTES: u64 = 1024 * 1024;
static INIT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const USAGE: &str = "USAGE:\n    kvor init [--workspace <dir>] [--client <claude|antigravity|vscode|cursor>] [--write] [--no-install] [--no-trust] [--json]\n    kvor doctor [--workspace <dir>] [--tool-scope <auto|strict|all>] [--lang <csv>] [--tools <csv>] [--exclude-tools <csv>] [--json]\n    kvor check <path...> [--workspace <dir>] [--tool-scope <auto|strict|all>] [--lang <csv>] [--tools <csv>] [--exclude-tools <csv>] [--max-lsp-procs <1..32>] [--memory-budget-mb <64..=1048576>] [--trust-workspace] [--trust-root <dir>...] [--json]\n    kvor graph build [--workspace <dir>] [--scope <path>...] [--max-edge-symbols <1..=50000>] [--wait-ready-secs <1..=600>] [--full] [--force] [--tool-scope <auto|strict|all>] [--lang <csv>] [--tools <csv>] [--exclude-tools <csv>] [--max-lsp-procs <1..32>] [--memory-budget-mb <64..=1048576>] [--trust-workspace] [--trust-root <dir>...] [--json]\n    kvor graph export [--workspace <dir>] [--format <mermaid|dot|json>] [--mode <coupling|hotspots|ego|impact>] [--symbol <name>] [--hops <1..=3>] [--max-nodes <1..=2000>] [--out <file>]\n    kvor mcp [--workspace <dir>] [--allowed-root <dir>...] [--tool-scope <auto|strict|all>] [--lang <csv>] [--tools <csv>] [--exclude-tools <csv>] [--max-lsp-procs <1..32>] [--memory-budget-mb <64..=1048576>] [--trust-workspace] [--trust-root <dir>...] [--read-only]\n    kvor install <tool | --all | --for-workspace [dir] | --lang <csv>> [--target <triple>] [--from-dir <dir>] [--force] [--dry-run] [--json]\n    kvor update [<tool>] [--json]\n    kvor list [--json]\n    kvor remove <tool> [--json]\n    kvor stats [--json] [--workspace <dir>] [--reset]\n    kvor trust <dir> | --list | --remove <dir>\n    kvor --version | --help";
/// `kvor check` exit code when every file was skipped because its servers are trust-gated.
const EXIT_ALL_SKIPPED_UNTRUSTED: u8 = 3;
const MAX_RAW_TRUST_ROOT_ARGS: usize = 256;

#[derive(Debug, PartialEq, Eq)]
enum TrustCmd { Grant(PathBuf), List, Remove(PathBuf) }

#[derive(Clone, Debug, PartialEq, Eq)]
enum InstallTarget {
  All,
  One(ManagedTool),
  ForWorkspace(Option<PathBuf>),
  Langs(BTreeSet<kvor_core::LangSpec>),
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum InitClient {
  #[default]
  Claude,
  Antigravity,
  Vscode,
  Cursor,
}

impl InitClient {
  fn parse(raw: &str) -> Result<Self, String> {
    match raw {
      "claude" => Ok(Self::Claude),
      "antigravity" => Ok(Self::Antigravity),
      "vscode" => Ok(Self::Vscode),
      "cursor" => Ok(Self::Cursor),
      _ => Err(format!("unknown --client `{raw}` (expected: claude, antigravity, vscode, cursor)")),
    }
  }

  const fn as_str(self) -> &'static str {
    match self {
      Self::Claude => "claude",
      Self::Antigravity => "antigravity",
      Self::Vscode => "vscode",
      Self::Cursor => "cursor",
    }
  }

  const fn config_path_hint(self) -> Option<&'static str> {
    match self {
      Self::Claude => Some(".mcp.json"),
      Self::Antigravity => None,
      Self::Vscode => Some(".vscode/mcp.json"),
      Self::Cursor => Some(".cursor/mcp.json"),
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum InitTrustStatus {
  AlreadyTrusted,
  Granted,
  Declined,
  UntrustedRequiresTty,
  NotRequired,
  Skipped,
}

impl InitTrustStatus {
  const fn as_str(self) -> &'static str {
    match self {
      Self::AlreadyTrusted => "already_trusted",
      Self::Granted => "granted",
      Self::Declined => "declined",
      Self::UntrustedRequiresTty => "untrusted_requires_tty",
      Self::NotRequired => "not_required",
      Self::Skipped => "skipped",
    }
  }
}

enum TrustGrantResult {
  Granted,
  AlreadyTrusted,
  Declined,
  Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstallOpts {
  target_triple: Option<TargetTriple>,
  from_dir: Option<PathBuf>,
  force: bool,
  dry_run: bool,
  json: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
  Help,
  Version,
  Init {
    workspace: Option<PathBuf>,
    client: InitClient,
    write: bool,
    no_install: bool,
    no_trust: bool,
    json: bool,
  },
  Doctor { json: bool, workspace: Option<PathBuf>, filter: ToolFilter },
  Check {
    paths: Vec<PathBuf>,
    workspace: Option<PathBuf>,
    max_procs: Option<usize>,
    memory_budget_mb: Option<u64>,
    json: bool,
    trust_workspace: bool,
    trust_roots: Vec<PathBuf>,
    filter: ToolFilter,
  },
  GraphBuild {
    workspace: Option<PathBuf>,
    scope: Vec<PathBuf>,
    max_edge_symbols: usize,
    wait_ready_secs: u64,
    full: bool,
    force: bool,
    max_procs: Option<usize>,
    memory_budget_mb: Option<u64>,
    json: bool,
    trust_workspace: bool,
    trust_roots: Vec<PathBuf>,
    filter: ToolFilter,
  },
  GraphExport {
    workspace: Option<PathBuf>,
    format: ExportFormat,
    mode: ExportMode,
    symbol: Option<String>,
    hops: u8,
    max_nodes: usize,
    out: Option<PathBuf>,
  },
  Mcp {
    workspace: Option<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    max_procs: Option<usize>,
    memory_budget_mb: Option<u64>,
    trust_workspace: bool,
    read_only: bool,
    trust_roots: Vec<PathBuf>,
    filter: ToolFilter,
  },
  Install(InstallTarget, InstallOpts),
  Update(Option<ManagedTool>, bool),
  List(bool),
  Remove(ManagedTool, bool),
  Stats(bool, Option<PathBuf>, bool),
  Trust(TrustCmd),
}

fn main() -> ExitCode {
  let args: Vec<OsString> = std::env::args_os().skip(1).collect();
  let cmd = match parse_cli(&args) {
    Ok(c) => c,
    Err(m) => { eprintln!("error: {}\n\n{USAGE}", clean_term(&m)); return ExitCode::from(2); }
  };
  match cmd {
    Cmd::Help => { print_help(); ExitCode::SUCCESS }
    Cmd::Version => { print_version(); ExitCode::SUCCESS }
    Cmd::Init { workspace, client, write, no_install, no_trust, json } => {
      run_init(workspace.as_deref(), client, InitFlags { write, no_install, no_trust, json })
    }
    Cmd::Doctor { json, workspace, filter } => run_doctor_cmd(json, workspace.as_deref(), &filter),
    Cmd::Check { paths, workspace: ws_opt, max_procs, memory_budget_mb, json, trust_workspace, trust_roots, filter } => {
      let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
      let ws = ws_opt.unwrap_or_else(|| cwd.clone());
      let effective_max_procs = resolve_effective_max_procs(max_procs, memory_budget_mb);
      let targets: Vec<PathBuf> = paths.into_iter().map(|p| {
        if is_safe_cli_rel_probe(&p) {
          if fs::symlink_metadata(ws.join(&p)).is_ok() { return p; }
          let from_cwd = cwd.join(&p);
          if cwd != ws && fs::symlink_metadata(&from_cwd).is_ok()
            && let (Ok(wc), Ok(fc)) = (fs::canonicalize(&ws), fs::canonicalize(&from_cwd))
            && fc.starts_with(&wc)
          {
            return from_cwd;
          }
        }
        p
      }).collect();
      let cli_trust = match resolve_cli_trust_roots(trust_workspace.then_some(ws.as_path()), &trust_roots, None) {
        Ok(roots) => roots,
        Err(msg) => { eprintln!("error: {}", clean_term(&msg)); return ExitCode::from(2); }
      };
      let memory_budget_bytes = memory_budget_mb.map(|mb| mb.saturating_mul(1024 * 1024));
      match run_check_with_options(&ws, &targets, effective_max_procs, memory_budget_bytes, &TrustPolicy::load_default_with_cli_roots(cli_trust), &filter) {
        Ok(rep) => {
          let hint = untrusted_hint(&rep.skipped_untrusted, Path::new(&rep.workspace));
          if json {
            let mut out = rep.to_json();
            if let (JsonValue::Object(fields), Some(h)) = (&mut out, &hint) { fields.push(("hint".into(), h.as_str().into())); }
            if write_json_out(&out).is_err() { return ExitCode::from(2); }
          } else {
            print_check(&rep);
            if let Some(h) = &hint { eprintln!("hint: {}", clean_term(h)); }
          }
          if rep.error_count > 0 { ExitCode::from(1) }
          else if rep.checked_files == 0 && rep.skipped_files > 0 { ExitCode::from(EXIT_ALL_SKIPPED_UNTRUSTED) }
          else { ExitCode::SUCCESS }
        }
        Err(e) => {
          if json {
            let c = match e { KvorError::ToolNotInstalled { .. } => "tool_not_installed", KvorError::Path(_) => "path_error", _ => "check_error" };
            let _ = write_json_out(&obj([("status", "error".into()), ("code", c.into()), ("message", clean_term(&e.to_string()).into())]));
          } else { eprintln!("error: {}", clean_term(&e.to_string())); }
          ExitCode::from(2)
        }
      }
    }
    Cmd::GraphBuild {
      workspace,
      scope,
      max_edge_symbols,
      wait_ready_secs,
      full,
      force,
      max_procs,
      memory_budget_mb,
      json,
      trust_workspace,
      trust_roots,
      filter,
    } => run_graph_build(GraphBuildArgs {
      workspace,
      scope,
      max_edge_symbols,
      wait_ready_secs,
      full,
      force,
      max_procs,
      memory_budget_mb,
      json,
      trust_workspace,
      trust_roots,
      filter,
    }),
    Cmd::GraphExport { workspace, format, mode, symbol, hops, max_nodes, out } => {
      run_graph_export(workspace.as_deref(), format, mode, symbol.as_deref(), hops, max_nodes, out.as_deref())
    }
    Cmd::Mcp { workspace: ws_opt, allowed_roots: roots, max_procs, memory_budget_mb, trust_workspace, read_only, trust_roots, filter } => {
      run_mcp(ws_opt, &roots, max_procs, memory_budget_mb, trust_workspace, read_only, &trust_roots, filter)
    }
    Cmd::Install(target, opts) => run_install(&target, &opts),
    Cmd::Update(tool, json) => run_update(tool, json),
    Cmd::List(json) => run_list(json),
    Cmd::Remove(tool, json) => run_remove(tool, json),
    Cmd::Stats(json, ws, reset) => run_stats(json, ws.as_deref(), reset),
    Cmd::Trust(trust_cmd) => run_trust(trust_cmd),
  }
}

#[allow(clippy::too_many_arguments)]
fn run_mcp(
  ws_opt: Option<PathBuf>,
  roots: &[PathBuf],
  max_procs: Option<usize>,
  memory_budget_mb: Option<u64>,
  trust_workspace: bool,
  read_only: bool,
  trust_roots: &[PathBuf],
  filter: ToolFilter,
) -> ExitCode {
  let dynamic_roots = ws_opt.is_none() && roots.is_empty();
  let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
  let ws = ws_opt.unwrap_or(cwd);
  let allowed = if roots.is_empty() { AllowedRoots::new([&ws]) } else { AllowedRoots::new(roots) };
  let allowed = match allowed {
    Ok(a) => a,
    Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
  };
  let effective_max_procs = resolve_effective_max_procs(max_procs, memory_budget_mb);
  let session = match WorkspaceSession::new(allowed, &ws) {
    Ok(s) => {
      let s = s
        .with_max_lsp_procs(effective_max_procs)
        .with_read_only(read_only)
        .with_dynamic_roots(dynamic_roots)
        .with_tool_filter(filter);
      if let Some(mb) = memory_budget_mb {
        s.with_memory_budget_bytes(mb.saturating_mul(1024 * 1024))
      } else {
        s
      }
    }
    Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
  };
  let active_ws = session.active_workspace();
  let allowed_snap = session.allowed_roots();
  let cli_roots = match resolve_cli_trust_roots(trust_workspace.then_some(active_ws.as_path()), trust_roots, Some(&allowed_snap)) {
    Ok(r) => r,
    Err(msg) => { eprintln!("error: {}", clean_term(&msg)); return ExitCode::from(2); }
  };
  let session = if cli_roots.is_empty() { session } else { session.with_cli_trust_roots(cli_roots) };
  let session = Arc::new(session);
  let stdin = BufReader::with_capacity(64 * 1024, io::stdin().lock());
  if let Err(e) = run_stdio_server_with_config(stdin, io::stdout().lock(), session, McpConfig { read_only, dynamic_roots }) {
    eprintln!("error: {}", clean_term(&e.to_string()));
    return ExitCode::from(2);
  }
  ExitCode::SUCCESS
}

fn registry_error_code(err: &RegistryError) -> &'static str {
  match err {
    RegistryError::HomeUnavailable => "home_unavailable",
    RegistryError::UnsupportedTarget => "unsupported_target",
    RegistryError::UnsupportedTargetLibc { .. } => "unsupported_target_libc",
    RegistryError::NotInstalled(_) => "not_installed",
    RegistryError::InvalidUrl(_) => "invalid_url",
    RegistryError::Store(_) => "store_error",
    RegistryError::Fetch(_) => "fetch_error",
    RegistryError::DigestMismatch { .. } => "digest_mismatch",
    RegistryError::ArchiveAudit(_) => "archive_audit_error",
    RegistryError::UnsafePath(_) => "unsafe_path",
    RegistryError::Io(_) => "io_error",
  }
}

fn report_registry_error(err: &RegistryError, json: bool) -> ExitCode {
  let msg = clean_term(&err.to_string());
  if json {
    let _ = write_json_out(&obj([
      ("status", "error".into()),
      ("code", registry_error_code(err).into()),
      ("message", msg.into()),
    ]));
  } else {
    eprintln!("error: {msg}");
  }
  ExitCode::from(2)
}

fn install_result_to_json(r: &InstallResult) -> JsonValue {
  obj([
    ("tool", r.tool.bin_name().into()),
    ("outcome", r.outcome.as_str().into()),
    ("version", r.version.into()),
    ("target", r.target.into()),
    ("executable", clean_term(&r.executable.display().to_string()).into()),
    ("archive_sha256", r.archive_sha256.into()),
    ("bin_sha256", r.bin_sha256.as_str().into()),
  ])
}

fn skipped_artifact_to_json(s: &SkippedArtifact) -> JsonValue {
  obj([
    ("tool", s.tool.bin_name().into()),
    ("target", s.target.into()),
    ("reason", s.reason.into()),
  ])
}

#[allow(clippy::print_stdout)]
fn print_skipped_human(skipped: &[SkippedArtifact]) {
  for s in skipped {
    println!(
      "[skipped   ] {:<6} {:<26} ({})",
      s.tool.bin_name(),
      clean_term(s.target),
      clean_term(s.reason),
    );
  }
}

#[allow(clippy::print_stdout)]
fn emit_install_results(results: &[InstallResult], json: bool, empty_msg: &str) -> ExitCode {
  if json {
    let items = results.iter().map(install_result_to_json).collect();
    if write_json_out(&obj([("status", "ok".into()), ("results", JsonValue::Array(items))])).is_err() {
      return ExitCode::from(2);
    }
    return ExitCode::SUCCESS;
  }
  if results.is_empty() {
    println!("{empty_msg}");
    return ExitCode::SUCCESS;
  }
  for r in results {
    println!(
      "[{:<10}] {:<6} {:<8} -> {}",
      r.outcome.as_str(),
      r.tool.bin_name(),
      clean_term(r.version),
      clean_term(&r.executable.display().to_string()),
    );
  }
  ExitCode::SUCCESS
}

#[allow(clippy::print_stdout)]
fn emit_batch_install_report(report: &BatchInstallReport, json: bool, empty_msg: &str) -> ExitCode {
  if json {
    let items = report.results.iter().map(install_result_to_json).collect();
    let skipped = report.skipped.iter().map(skipped_artifact_to_json).collect();
    if write_json_out(&obj([
      ("status", "ok".into()),
      ("results", JsonValue::Array(items)),
      ("skipped", JsonValue::Array(skipped)),
    ]))
    .is_err()
    {
      return ExitCode::from(2);
    }
    return ExitCode::SUCCESS;
  }
  if report.results.is_empty() && report.skipped.is_empty() {
    println!("{empty_msg}");
    return ExitCode::SUCCESS;
  }
  for r in &report.results {
    println!(
      "[{:<10}] {:<6} {:<8} -> {}",
      r.outcome.as_str(),
      r.tool.bin_name(),
      clean_term(r.version),
      clean_term(&r.executable.display().to_string()),
    );
  }
  print_skipped_human(&report.skipped);
  ExitCode::SUCCESS
}

fn install_planned_tools(
  kvor_dir: &Path,
  tools: &[ManagedTool],
  target_triple: Option<TargetTriple>,
  force: bool,
  fetcher: &dyn Fetcher,
) -> Result<BatchInstallReport, RegistryError> {
  let mut results = Vec::with_capacity(tools.len());
  let mut skipped = Vec::new();
  let mut first_unsupported: Option<RegistryError> = None;
  for &tool in tools {
    let res = match target_triple {
      Some(triple) => install_tool_for_target(kvor_dir, tool, triple, force, fetcher),
      None => install_tool(kvor_dir, tool, force, fetcher),
    };
    match res {
      Ok(r) => results.push(r),
      Err(err @ RegistryError::UnsupportedTargetLibc { target, .. }) => {
        skipped.push(SkippedArtifact {
          tool,
          target,
          reason: "unsupported_target_libc",
        });
        if first_unsupported.is_none() {
          first_unsupported = Some(err);
        }
      }
      Err(err) => return Err(err),
    }
  }
  if results.is_empty()
    && let Some(err) = first_unsupported
  {
    return Err(err);
  }
  Ok(BatchInstallReport { results, skipped })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExternalToolPlan {
  tool: ToolId,
  installed: bool,
  install_hint: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstallPlan {
  workspace: Option<PathBuf>,
  detected_stacks: Option<Vec<&'static str>>,
  planned_managed: Vec<ManagedTool>,
  external_tools: Vec<ExternalToolPlan>,
}

fn tool_id_to_managed(tool: ToolId) -> Option<ManagedTool> {
  match tool {
    ToolId::Tvek => Some(ManagedTool::Tvek),
    ToolId::Svol => Some(ManagedTool::Svol),
    ToolId::Ruff => Some(ManagedTool::Ruff),
    ToolId::Ty => Some(ManagedTool::Ty),
    ToolId::Biome => Some(ManagedTool::Biome),
    ToolId::Taplo => Some(ManagedTool::Taplo),
    ToolId::RustAnalyzer
    | ToolId::Gopls
    | ToolId::TypeScriptLanguageServer
    | ToolId::SvelteServer
    | ToolId::AstroLs => None,
  }
}

fn validate_cli_workspace_dir(raw: &Path) -> Result<(PathBuf, Vec<PathBuf>), KvorError> {
  let allowed = AllowedRoots::new([raw])?;
  let ws = allowed.validate_workspace_dir(raw)?;
  let protected = kvor_core::state::protected_state_dirs(None, None);
  if kvor_core::state::is_inside_protected_state_dir(&ws, &protected) {
    return Err(KvorError::Path(PathError::DeniedSecretPath(ws)));
  }
  Ok((ws, protected))
}

fn plan_from_profile(profile: &WorkspaceProfile, include_ws: bool) -> InstallPlan {
  let mut planned_managed = Vec::new();
  let mut ext_candidates = Vec::new();
  for (&tool, &act) in &profile.active_tools {
    if !act.is_plan_active() {
      continue;
    }
    if let Some(m) = tool_id_to_managed(tool) {
      planned_managed.push(m);
    } else {
      ext_candidates.push(tool);
    }
  }
  let resolved: std::collections::BTreeMap<ToolId, bool> = resolve_tools_batch(&ext_candidates)
    .into_iter()
    .map(|(t, r)| (t, r.is_some()))
    .collect();
  let external_tools = ext_candidates
    .into_iter()
    .map(|tool| ExternalToolPlan {
      tool,
      installed: resolved.get(&tool).copied().unwrap_or(false),
      install_hint: tool.external_install_hint().unwrap_or(""),
    })
    .collect();
  InstallPlan {
    workspace: include_ws.then(|| profile.workspace.clone()),
    detected_stacks: include_ws.then(|| profile.detected_stack_labels()),
    planned_managed,
    external_tools,
  }
}

fn build_install_plan(target: &InstallTarget) -> Result<InstallPlan, KvorError> {
  match target {
    InstallTarget::All => Ok(InstallPlan {
      workspace: None,
      detected_stacks: None,
      planned_managed: ManagedTool::ALL.to_vec(),
      external_tools: Vec::new(),
    }),
    InstallTarget::One(tool) => Ok(InstallPlan {
      workspace: None,
      detected_stacks: None,
      planned_managed: vec![*tool],
      external_tools: Vec::new(),
    }),
    InstallTarget::ForWorkspace(dir_opt) => {
      let raw_dir = dir_opt.as_deref().unwrap_or_else(|| Path::new("."));
      let (ws, protected) = validate_cli_workspace_dir(raw_dir)?;
      let profile = scan_workspace_profile(&ws, &ToolFilter::strict(), &protected);
      Ok(plan_from_profile(&profile, true))
    }
    InstallTarget::Langs(langs) => {
      let profile = WorkspaceProfile::from_filter_only(PathBuf::new(), &ToolFilter::for_langs(langs.iter().copied()));
      Ok(plan_from_profile(&profile, false))
    }
  }
}

fn emit_install_plan_output(
  plan: &InstallPlan,
  results: &[InstallResult],
  skipped: &[SkippedArtifact],
  dry_run: bool,
  json: bool,
) -> ExitCode {
  if json {
    let mut fields: Vec<(String, JsonValue)> = vec![
      ("status".into(), "ok".into()),
      ("dry_run".into(), dry_run.into()),
    ];
    if let Some(ref ws) = plan.workspace {
      fields.push(("workspace".into(), clean_term(&ws.display().to_string()).into()));
    }
    if let Some(ref stacks) = plan.detected_stacks {
      fields.push(("detected_stacks".into(), JsonValue::Array(stacks.iter().map(|&s| JsonValue::from(s)).collect())));
    }
    fields.push((
      "planned_managed".into(),
      JsonValue::Array(plan.planned_managed.iter().map(|m| JsonValue::from(m.bin_name())).collect()),
    ));
    fields.push((
      "external_tools".into(),
      JsonValue::Array(
        plan
          .external_tools
          .iter()
          .map(|ext| {
            obj([
              ("tool", ext.tool.bin_name().into()),
              ("installed", ext.installed.into()),
              ("install_hint", ext.install_hint.into()),
            ])
          })
          .collect(),
      ),
    ));
    fields.push(("results".into(), JsonValue::Array(results.iter().map(install_result_to_json).collect())));
    fields.push(("skipped".into(), JsonValue::Array(skipped.iter().map(skipped_artifact_to_json).collect())));
    if write_json_out(&JsonValue::Object(fields)).is_err() {
      return ExitCode::from(2);
    }
    return ExitCode::SUCCESS;
  }
  print_install_plan_human(plan, results, skipped, dry_run);
  ExitCode::SUCCESS
}

#[allow(clippy::print_stdout)]
fn print_install_plan_human(
  plan: &InstallPlan,
  results: &[InstallResult],
  skipped: &[SkippedArtifact],
  dry_run: bool,
) {
  if let Some(ref ws) = plan.workspace {
    let stacks = plan.detected_stacks.as_deref().unwrap_or(&[]);
    let stack_lbl = if stacks.is_empty() { "none".to_owned() } else { stacks.join(", ") };
    println!("workspace: {} (detected stacks: {stack_lbl})", clean_term(&ws.display().to_string()));
  }
  if dry_run {
    if plan.planned_managed.is_empty() {
      println!("planned managed tools: none");
    } else {
      let names: Vec<&str> = plan.planned_managed.iter().map(|m| m.bin_name()).collect();
      println!("planned managed tools (dry-run): {}", names.join(", "));
    }
  } else if results.is_empty() && skipped.is_empty() {
    println!("nothing installed");
  } else {
    for r in results {
      println!(
        "[{:<10}] {:<6} {:<8} -> {}",
        r.outcome.as_str(),
        r.tool.bin_name(),
        clean_term(r.version),
        clean_term(&r.executable.display().to_string()),
      );
    }
    print_skipped_human(skipped);
  }
  for ext in &plan.external_tools {
    let st = if ext.installed { "installed" } else { "missing" };
    println!("external [{st}]: {} ({})", ext.tool.bin_name(), ext.install_hint);
  }
}

fn run_install(target: &InstallTarget, opts: &InstallOpts) -> ExitCode {
  let local_fetcher = match opts.from_dir.as_deref() {
    Some(dir) => match LocalDirFetcher::new(dir) {
      Ok(f) => Some(f),
      Err(err) => return report_registry_error(&err, opts.json),
    },
    None => None,
  };
  let fetcher: &dyn Fetcher = match local_fetcher {
    Some(ref local) => local,
    None => &OsCurlFetcher,
  };
  if !opts.dry_run && matches!(target, InstallTarget::All | InstallTarget::One(_)) {
    let Some(kvor_dir) = registry_kvor_dir() else {
      return report_registry_error(&RegistryError::HomeUnavailable, opts.json);
    };
    return match (target, opts.target_triple) {
      (InstallTarget::All, Some(triple)) => match install_all_for_target(&kvor_dir, triple, opts.force, fetcher) {
        Ok(report) => emit_batch_install_report(&report, opts.json, "nothing installed"),
        Err(err) => report_registry_error(&err, opts.json),
      },
      (InstallTarget::All, None) => match install_all(&kvor_dir, opts.force, fetcher) {
        Ok(report) => emit_batch_install_report(&report, opts.json, "nothing installed"),
        Err(err) => report_registry_error(&err, opts.json),
      },
      (InstallTarget::One(tool), Some(triple)) => {
        match install_tool_for_target(&kvor_dir, *tool, triple, opts.force, fetcher) {
          Ok(r) => emit_install_results(&[r], opts.json, "nothing installed"),
          Err(err) => report_registry_error(&err, opts.json),
        }
      }
      (InstallTarget::One(tool), None) => match install_tool(&kvor_dir, *tool, opts.force, fetcher) {
        Ok(r) => emit_install_results(&[r], opts.json, "nothing installed"),
        Err(err) => report_registry_error(&err, opts.json),
      },
      (InstallTarget::ForWorkspace(_) | InstallTarget::Langs(_), _) => ExitCode::SUCCESS,
    };
  }

  let plan = match build_install_plan(target) {
    Ok(p) => p,
    Err(err) => return emit_path_error(&err.to_string(), opts.json),
  };
  if opts.dry_run || plan.planned_managed.is_empty() {
    return emit_install_plan_output(&plan, &[], &[], opts.dry_run, opts.json);
  }
  let Some(kvor_dir) = registry_kvor_dir() else {
    return report_registry_error(&RegistryError::HomeUnavailable, opts.json);
  };
  let report = match install_planned_tools(&kvor_dir, &plan.planned_managed, opts.target_triple, opts.force, fetcher) {
    Ok(rep) => rep,
    Err(err) => return report_registry_error(&err, opts.json),
  };
  emit_install_plan_output(&plan, &report.results, &report.skipped, false, opts.json)
}

fn project_mcp_server_entry(client: InitClient) -> JsonValue {
  let args = JsonValue::Array(vec!["mcp".into()]);
  match client {
    InitClient::Vscode => obj([("type", "stdio".into()), ("command", "kvor".into()), ("args", args)]),
    InitClient::Claude | InitClient::Antigravity | InitClient::Cursor => {
      obj([("command", "kvor".into()), ("args", args)])
    }
  }
}

fn project_mcp_config_snippet(client: InitClient) -> JsonValue {
  let key = match client {
    InitClient::Vscode => "servers",
    InitClient::Claude | InitClient::Antigravity | InitClient::Cursor => "mcpServers",
  };
  obj([(key, obj([("kvor", project_mcp_server_entry(client))]))])
}

fn mcp_config_snippet(client: InitClient, ws: &Path) -> JsonValue {
  let ws_str = clean_term(&ws.display().to_string());
  let args = JsonValue::Array(vec!["mcp".into(), "--workspace".into(), ws_str.into()]);
  match client {
    InitClient::Claude | InitClient::Antigravity | InitClient::Cursor => obj([(
      "mcpServers",
      obj([("kvor", obj([("command", "kvor".into()), ("args", args)]))]),
    )]),
    InitClient::Vscode => obj([(
      "servers",
      obj([(
        "kvor",
        obj([("type", "stdio".into()), ("command", "kvor".into()), ("args", args)]),
      )]),
    )]),
  }
}

fn format_json_pretty(out: &mut String, val: &JsonValue, indent: usize) {
  let push_scalar = |dst: &mut String, v: &JsonValue| {
    let mut b = Vec::with_capacity(64);
    write_json(&mut b, v);
    if let Ok(s) = std::str::from_utf8(&b) {
      dst.push_str(s);
    }
  };
  match val {
    JsonValue::Null | JsonValue::Bool(_) | JsonValue::Num(_) | JsonValue::Str(_) => {
      push_scalar(out, val);
    }
    JsonValue::Array(items) if items.is_empty() => out.push_str("[]"),
    JsonValue::Array(items) => {
      out.push('[');
      for (i, item) in items.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('\n');
        for _ in 0..(indent + 2) { out.push(' '); }
        format_json_pretty(out, item, indent + 2);
      }
      out.push('\n');
      for _ in 0..indent { out.push(' '); }
      out.push(']');
    }
    JsonValue::Object(entries) if entries.is_empty() => out.push_str("{}"),
    JsonValue::Object(entries) => {
      out.push('{');
      for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('\n');
        for _ in 0..(indent + 2) { out.push(' '); }
        let mut kb = Vec::with_capacity(k.len() + 2);
        write_json(&mut kb, &JsonValue::Str(k.clone()));
        if let Ok(ks) = std::str::from_utf8(&kb) {
          out.push_str(ks);
        }
        out.push_str(": ");
        format_json_pretty(out, v, indent + 2);
      }
      out.push('\n');
      for _ in 0..indent { out.push(' '); }
      out.push('}');
    }
  }
}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
  for attempt in 0..=5u8 {
    match fs::rename(src, dst) {
      Ok(()) => return Ok(()),
      Err(e) if cfg!(windows) && attempt < 5 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
        std::thread::sleep(std::time::Duration::from_millis(15));
      }
      Err(e) => return Err(e),
    }
  }
  unreachable!("loop returns on final attempt")
}

fn merge_project_mcp_json(
  existing_bytes: Option<&[u8]>,
  root_key: &str,
  kvor_entry: JsonValue,
) -> Result<String, String> {
  let mut top_entries: Vec<(String, JsonValue)> = match existing_bytes {
    None => Vec::new(),
    Some(bytes) => match parse_json_bytes(bytes) {
      Ok(JsonValue::Object(entries)) => entries,
      Ok(_) => return Err("existing MCP config root must be a JSON object".into()),
      Err(e) => return Err(format!("existing MCP config is malformed JSON ({e})")),
    },
  };
  let root_key_matches: Vec<usize> = top_entries
    .iter()
    .enumerate()
    .filter_map(|(i, (k, _))| (k == root_key).then_some(i))
    .collect();
  if root_key_matches.len() > 1 {
    return Err(format!("existing MCP config has duplicate `{root_key}` keys"));
  }
  if let Some(&idx) = root_key_matches.first() {
    let JsonValue::Object(ref mut servers) = top_entries[idx].1 else {
      return Err(format!("existing `{root_key}` in MCP config must be a JSON object"));
    };
    let kvor_matches: Vec<usize> = servers
      .iter()
      .enumerate()
      .filter_map(|(i, (k, _))| (k == "kvor").then_some(i))
      .collect();
    if kvor_matches.len() > 1 {
      return Err(format!("existing `{root_key}` in MCP config has duplicate `kvor` keys"));
    }
    if let Some(&ki) = kvor_matches.first() {
      servers[ki].1 = kvor_entry;
    } else {
      servers.push(("kvor".to_owned(), kvor_entry));
    }
  } else {
    top_entries.push((root_key.to_owned(), obj([("kvor", kvor_entry)])));
  }
  let mut rendered = String::with_capacity(128);
  format_json_pretty(&mut rendered, &JsonValue::Object(top_entries), 0);
  rendered.push('\n');
  Ok(rendered)
}

fn read_existing_config_bounded(target: &Path) -> Result<Option<Vec<u8>>, String> {
  let link_meta = match fs::symlink_metadata(target) {
    Ok(m) => m,
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("failed inspecting existing MCP config: {}", e.kind())),
  };
  if link_meta.file_type().is_symlink() {
    return Err("refusing to modify symlinked MCP config file".into());
  }
  if !link_meta.is_file() {
    return Err("existing MCP config path is not a regular file".into());
  }
  if link_meta.len() > MAX_INIT_CONFIG_BYTES {
    return Err(format!("existing MCP config exceeds {MAX_INIT_CONFIG_BYTES} bytes"));
  }
  let file = fs::File::open(target).map_err(|e| format!("failed opening existing MCP config: {}", e.kind()))?;
  let open_meta = file.metadata().map_err(|e| format!("failed stating existing MCP config: {}", e.kind()))?;
  if open_meta.file_type().is_symlink() || !open_meta.is_file() {
    return Err("existing MCP config is not a regular file".into());
  }
  if open_meta.len() > MAX_INIT_CONFIG_BYTES {
    return Err(format!("existing MCP config exceeds {MAX_INIT_CONFIG_BYTES} bytes"));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
      return Err("existing MCP config changed while opening".into());
    }
  }
  let mut bytes = Vec::with_capacity(usize::try_from(open_meta.len()).unwrap_or(0));
  file
    .take(MAX_INIT_CONFIG_BYTES + 1)
    .read_to_end(&mut bytes)
    .map_err(|e| format!("failed reading existing MCP config: {}", e.kind()))?;
  if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_INIT_CONFIG_BYTES {
    return Err(format!("existing MCP config exceeds {MAX_INIT_CONFIG_BYTES} bytes"));
  }
  Ok(Some(bytes))
}

fn write_project_mcp_config(ws: &Path, client: InitClient) -> Result<Option<PathBuf>, String> {
  let (subdir_opt, filename, root_key) = match client {
    InitClient::Antigravity => return Ok(None),
    InitClient::Vscode => (Some(".vscode"), "mcp.json", "servers"),
    InitClient::Cursor => (Some(".cursor"), "mcp.json", "mcpServers"),
    InitClient::Claude => (None, ".mcp.json", "mcpServers"),
  };
  let parent = match subdir_opt {
    Some(sub) => ws.join(sub),
    None => ws.to_path_buf(),
  };
  let mut created_parent = false;
  match fs::symlink_metadata(&parent) {
    Ok(m) => {
      if m.file_type().is_symlink() {
        return Err("refusing to write through symlinked config parent directory".into());
      }
      if !m.is_dir() {
        return Err("config parent path is not a directory".into());
      }
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound && subdir_opt.is_some() => {
      fs::create_dir(&parent).map_err(|ce| format!("failed creating config directory: {}", ce.kind()))?;
      created_parent = true;
    }
    Err(e) => return Err(format!("failed inspecting config parent directory: {}", e.kind())),
  }
  let cleanup_empty_parent = |created: bool| {
    if created {
      let _ = fs::remove_dir(&parent);
    }
  };
  let parent_canon = match fs::canonicalize(&parent) {
    Ok(c) => kvor_core::strip_windows_verbatim_prefix(&c),
    Err(e) => {
      cleanup_empty_parent(created_parent);
      return Err(format!("failed canonicalizing config directory: {}", e.kind()));
    }
  };
  let expected_parent = match subdir_opt {
    Some(sub) => ws.join(sub),
    None => ws.to_path_buf(),
  };
  if !parent_canon.starts_with(ws) || parent_canon != expected_parent {
    cleanup_empty_parent(created_parent);
    return Err("config parent directory escaped workspace".into());
  }
  let target = parent_canon.join(filename);
  let existing = match read_existing_config_bounded(&target) {
    Ok(b) => b,
    Err(e) => {
      cleanup_empty_parent(created_parent);
      return Err(e);
    }
  };
  let rendered = match merge_project_mcp_json(existing.as_deref(), root_key, project_mcp_server_entry(client)) {
    Ok(r) => r,
    Err(e) => {
      cleanup_empty_parent(created_parent);
      return Err(e);
    }
  };
  let seq = INIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp_path = parent_canon.join(format!(".kvor-init-{}-{seq}.tmp", std::process::id()));
  let mut tmp_file = match fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path) {
    Ok(f) => f,
    Err(e) => {
      cleanup_empty_parent(created_parent);
      return Err(format!("failed staging temp MCP config: {}", e.kind()));
    }
  };
  let write_res = (|| -> Result<(), String> {
    tmp_file
      .write_all(rendered.as_bytes())
      .map_err(|e| format!("failed writing temp MCP config: {}", e.kind()))?;
    tmp_file
      .sync_all()
      .map_err(|e| format!("failed syncing temp MCP config: {}", e.kind()))?;
    drop(tmp_file);
    match fs::symlink_metadata(&target) {
      Ok(m) if m.file_type().is_symlink() => return Err("target MCP config became a symlink".into()),
      Ok(m) if !m.is_file() => return Err("target MCP config is not a regular file".into()),
      Ok(_) => {}
      Err(e) if e.kind() == io::ErrorKind::NotFound => {}
      Err(e) => return Err(format!("failed re-checking target MCP config: {}", e.kind())),
    }
    rename_with_retry(&tmp_path, &target)
      .map_err(|e| format!("failed replacing MCP config: {}", e.kind()))
  })();
  if let Err(e) = write_res {
    let _ = fs::remove_file(&tmp_path);
    cleanup_empty_parent(created_parent);
    return Err(e);
  }
  Ok(Some(target))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum TrustCheck {
  Skipped,
  NotRequired,
  AlreadyTrusted,
  NeedsApproval { json: bool, is_tty: bool },
}

/// Pure trust-step decision helper. Never returns a prompt-eligible state in `--json` or non-TTY mode.
const fn resolve_init_trust_status(check: TrustCheck) -> Option<InitTrustStatus> {
  match check {
    TrustCheck::Skipped => Some(InitTrustStatus::Skipped),
    TrustCheck::NotRequired => Some(InitTrustStatus::NotRequired),
    TrustCheck::AlreadyTrusted => Some(InitTrustStatus::AlreadyTrusted),
    TrustCheck::NeedsApproval { json, is_tty } => {
      if json || !is_tty { Some(InitTrustStatus::UntrustedRequiresTty) } else { None }
    }
  }
}

struct InitReport<'a> {
  ws: &'a Path,
  plan: &'a InstallPlan,
  installed: &'a [InstallResult],
  skipped: &'a [SkippedArtifact],
  no_install: bool,
  trust_status: InitTrustStatus,
  trust_hint: Option<&'a str>,
  client: InitClient,
  config_written: bool,
  config_path: Option<&'a Path>,
  mcp_config: &'a JsonValue,
}

fn init_report_to_json(rep: &InitReport<'_>) -> JsonValue {
  let stacks = rep.plan.detected_stacks.as_deref().unwrap_or(&[]);
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("status".into(), "ok".into()),
    ("workspace".into(), clean_term(&rep.ws.display().to_string()).into()),
    ("detected_stacks".into(), JsonValue::Array(stacks.iter().map(|&s| JsonValue::from(s)).collect())),
    ("planned_managed".into(), JsonValue::Array(rep.plan.planned_managed.iter().map(|m| JsonValue::from(m.bin_name())).collect())),
    ("installed".into(), JsonValue::Array(rep.installed.iter().map(install_result_to_json).collect())),
    ("skipped".into(), JsonValue::Array(rep.skipped.iter().map(skipped_artifact_to_json).collect())),
    (
      "external_tools".into(),
      JsonValue::Array(
        rep
          .plan
          .external_tools
          .iter()
          .map(|ext| {
            obj([
              ("tool", ext.tool.bin_name().into()),
              ("installed", ext.installed.into()),
              ("install_hint", ext.install_hint.into()),
            ])
          })
          .collect(),
      ),
    ),
    ("trust_status".into(), rep.trust_status.as_str().into()),
  ];
  if let Some(hint) = rep.trust_hint {
    fields.push(("trust_hint".into(), hint.into()));
  }
  fields.push(("client".into(), rep.client.as_str().into()));
  if let Some(path_hint) = rep.client.config_path_hint() {
    fields.push(("config_path_hint".into(), path_hint.into()));
  }
  fields.push(("config_written".into(), rep.config_written.into()));
  fields.push((
    "config_path".into(),
    rep.config_path.map_or(JsonValue::Null, |p| clean_term(&p.display().to_string()).into()),
  ));
  fields.push(("mcp_config".into(), rep.mcp_config.clone()));
  JsonValue::Object(fields)
}

#[allow(clippy::print_stdout)]
fn print_init_human(rep: &InitReport<'_>) {
  let stacks = rep.plan.detected_stacks.as_deref().unwrap_or(&[]);
  let stack_lbl = if stacks.is_empty() { "none".to_owned() } else { stacks.join(", ") };
  println!("workspace: {} (detected stacks: {stack_lbl})", clean_term(&rep.ws.display().to_string()));
  if rep.no_install {
    if rep.plan.planned_managed.is_empty() {
      println!("managed tools: none needed");
    } else {
      let names: Vec<&str> = rep.plan.planned_managed.iter().map(|m| m.bin_name()).collect();
      println!("managed tools (skipped --no-install): {}", names.join(", "));
    }
  } else if rep.installed.is_empty() && rep.skipped.is_empty() {
    println!("managed tools: none needed");
  } else {
    for r in rep.installed {
      println!(
        "[{:<10}] {:<6} {:<8} -> {}",
        r.outcome.as_str(),
        r.tool.bin_name(),
        clean_term(r.version),
        clean_term(&r.executable.display().to_string()),
      );
    }
    print_skipped_human(rep.skipped);
  }
  for ext in &rep.plan.external_tools {
    let st = if ext.installed { "installed" } else { "missing" };
    println!("external [{st}]: {} ({})", ext.tool.bin_name(), ext.install_hint);
  }
  println!("trust: {}", rep.trust_status.as_str());
  if let Some(hint) = rep.trust_hint {
    println!("hint: {hint}");
  }
  if rep.client == InitClient::Antigravity {
    println!("Antigravity setup (kvor init never writes ~/.gemini/config/config.json):");
    println!("  Install the plugin bundle from packaging/plugin/ into your Antigravity plugins directory,");
    println!("  or add the following MCP server entry manually:");
    println!("{}", to_json_string(rep.mcp_config));
  } else if rep.config_written {
    if let Some(path) = rep.config_path {
      println!("wrote MCP config: {}", clean_term(&path.display().to_string()));
    }
    println!("{}", to_json_string(rep.mcp_config));
  } else {
    let target_lbl = rep.client.config_path_hint().map_or_else(
      || format!("{} MCP config", rep.client.as_str()),
      |p| format!("{} ({p})", rep.client.as_str()),
    );
    println!("MCP config snippet for {target_lbl} (pass --write to materialize project-local config):");
    println!("{}", to_json_string(rep.mcp_config));
  }
}

fn emit_path_error(msg: &str, json: bool) -> ExitCode {
  let clean = clean_term(msg);
  if json {
    let _ = write_json_out(&obj([
      ("status", "error".into()),
      ("code", "path_error".into()),
      ("message", clean.into()),
    ]));
  } else {
    eprintln!("error: {clean}");
  }
  ExitCode::from(2)
}

#[derive(Copy, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct InitFlags {
  write: bool,
  no_install: bool,
  no_trust: bool,
  json: bool,
}

fn run_init(workspace: Option<&Path>, client: InitClient, flags: InitFlags) -> ExitCode {
  let InitFlags { write, no_install, no_trust, json } = flags;
  let cwd_buf;
  let raw_ws = if let Some(ws) = workspace {
    ws
  } else if let Ok(cwd) = std::env::current_dir() {
    cwd_buf = cwd;
    &cwd_buf
  } else {
    return emit_path_error("CWD failed", json);
  };
  let (ws, protected) = match validate_cli_workspace_dir(raw_ws) {
    Ok(v) => v,
    Err(err) => return emit_path_error(&err.to_string(), json),
  };
  let profile = scan_workspace_profile(&ws, &ToolFilter::strict(), &protected);
  let plan = plan_from_profile(&profile, true);
  let (installed, skipped) = if !no_install && !plan.planned_managed.is_empty() {
    let Some(kvor_dir) = registry_kvor_dir() else {
      return report_registry_error(&RegistryError::HomeUnavailable, json);
    };
    let fetcher = OsCurlFetcher;
    match install_planned_tools(&kvor_dir, &plan.planned_managed, None, false, &fetcher) {
      Ok(rep) => (rep.results, rep.skipped),
      Err(err) => return report_registry_error(&err, json),
    }
  } else {
    (Vec::new(), Vec::new())
  };
  let trust_required = profile
    .active_tools
    .iter()
    .any(|(&tool, &act)| act.is_plan_active() && tool.executes_repo_code());
  let trust_check = if no_trust {
    TrustCheck::Skipped
  } else if !trust_required {
    TrustCheck::NotRequired
  } else if TrustPolicy::load_default(None).is_trusted(&ws) {
    TrustCheck::AlreadyTrusted
  } else {
    TrustCheck::NeedsApproval {
      json,
      is_tty: io::stdin().is_terminal() && io::stderr().is_terminal(),
    }
  };
  let trust_status = if let Some(status) = resolve_init_trust_status(trust_check) {
    status
  } else {
    let Some(kvor_dir) = default_kvor_dir() else {
      eprintln!("error: KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path");
      return ExitCode::from(2);
    };
    match grant_trust_interactive(&kvor_dir, &ws) {
      TrustGrantResult::Granted => InitTrustStatus::Granted,
      TrustGrantResult::AlreadyTrusted => InitTrustStatus::AlreadyTrusted,
      TrustGrantResult::Declined => InitTrustStatus::Declined,
      TrustGrantResult::Failed => return ExitCode::from(2),
    }
  };
  let trust_hint = (trust_status == InitTrustStatus::UntrustedRequiresTty)
    .then(|| format!("kvor trust \"{}\"", clean_term(&ws.display().to_string())));
  let written_path = if write {
    match write_project_mcp_config(&ws, client) {
      Ok(p) => p,
      Err(msg) => return emit_path_error(&msg, json),
    }
  } else {
    None
  };
  let mcp_config = if write && client != InitClient::Antigravity {
    project_mcp_config_snippet(client)
  } else {
    mcp_config_snippet(client, &ws)
  };
  let rep = InitReport {
    ws: &ws,
    plan: &plan,
    installed: &installed,
    skipped: &skipped,
    no_install,
    trust_status,
    trust_hint: trust_hint.as_deref(),
    client,
    config_written: written_path.is_some(),
    config_path: written_path.as_deref(),
    mcp_config: &mcp_config,
  };
  if json {
    if write_json_out(&init_report_to_json(&rep)).is_err() {
      return ExitCode::from(2);
    }
  } else {
    print_init_human(&rep);
  }
  ExitCode::SUCCESS
}

fn os_tool_probe_to_json(p: &OsToolProbe) -> JsonValue {
  obj([
    ("name", p.name.into()),
    ("available", p.available.into()),
    ("path", p.path.as_ref().map_or(JsonValue::Null, |path| clean_term(&path.display().to_string()).into())),
    ("error", p.error.as_deref().map_or(JsonValue::Null, JsonValue::from)),
  ])
}

fn os_tools_to_json(report: &OsToolsReport) -> JsonValue {
  let mut fields = vec![
    ("curl".into(), os_tool_probe_to_json(&report.curl)),
    ("tar".into(), os_tool_probe_to_json(&report.tar)),
  ];
  if let Some(ref gzip) = report.gzip {
    fields.push(("gzip".into(), os_tool_probe_to_json(gzip)));
  }
  JsonValue::Object(fields)
}

fn kvor_home_json(dir: Option<&Path>) -> JsonValue {
  dir.map_or(JsonValue::Null, |p| clean_term(&p.display().to_string()).into())
}

fn run_doctor_cmd(json: bool, workspace: Option<&Path>, filter: &ToolFilter) -> ExitCode {
  let kvor_home = registry_kvor_dir();
  let os_tools = probe_os_tools();
  let Some(raw_ws) = workspace else {
    let reps = run_doctor();
    if json {
      if write_json_out(&obj([
        ("kvor_version", VERSION.into()),
        ("kvor_home", kvor_home_json(kvor_home.as_deref())),
        ("system_tools", os_tools_to_json(&os_tools)),
        ("tools", JsonValue::Array(reps.iter().map(DoctorToolReport::to_json).collect())),
      ])).is_err() {
        return ExitCode::from(2);
      }
    } else {
      print_doctor(&reps, kvor_home.as_deref(), &os_tools);
    }
    return ExitCode::SUCCESS;
  };
  let (ws, protected) = match validate_cli_workspace_dir(raw_ws) {
    Ok(v) => v,
    Err(err) => {
      let msg = clean_term(&err.to_string());
      if json {
        let _ = write_json_out(&obj([("status", "error".into()), ("code", "path_error".into()), ("message", msg.into())]));
      } else {
        eprintln!("error: {msg}");
      }
      return ExitCode::from(2);
    }
  };
  let profile = scan_workspace_profile(&ws, filter, &protected);
  let reps = run_doctor_for_profile(&profile);
  if json {
    let stacks: Vec<JsonValue> = profile.detected_stack_labels().into_iter().map(JsonValue::from).collect();
    if write_json_out(&obj([
      ("kvor_version", VERSION.into()),
      ("kvor_home", kvor_home_json(kvor_home.as_deref())),
      ("system_tools", os_tools_to_json(&os_tools)),
      ("workspace", clean_term(&ws.display().to_string()).into()),
      ("detected_stacks", JsonValue::Array(stacks)),
      ("tool_scope", profile.scope.as_str().into()),
      ("tools", JsonValue::Array(reps.iter().map(DoctorToolReport::to_json).collect())),
    ])).is_err() {
      return ExitCode::from(2);
    }
  } else {
    print_doctor_for_workspace(&ws, &profile, &reps, kvor_home.as_deref(), &os_tools);
  }
  ExitCode::SUCCESS
}

fn run_update(tool: Option<ManagedTool>, json: bool) -> ExitCode {
  let Some(kvor_dir) = registry_kvor_dir() else {
    return report_registry_error(&RegistryError::HomeUnavailable, json);
  };
  let fetcher = OsCurlFetcher;
  let res = match tool {
    Some(t) => update_tool(&kvor_dir, t, &fetcher).map(|r| vec![r]),
    None => update_all(&kvor_dir, &fetcher),
  };
  match res {
    Ok(results) => emit_install_results(&results, json, "no managed tools installed"),
    Err(err) => report_registry_error(&err, json),
  }
}

fn tool_entry_to_json(e: &ToolEntry) -> JsonValue {
  obj([
    ("tool", e.tool.bin_name().into()),
    ("status", e.status.as_str().into()),
    ("pinned_version", e.pinned_version.into()),
    ("installed_version", e.installed_version.as_deref().map_or(JsonValue::Null, JsonValue::from)),
    ("target", e.target.as_deref().map_or(JsonValue::Null, JsonValue::from)),
    ("executable", e.executable.as_ref().map_or(JsonValue::Null, |p| clean_term(&p.display().to_string()).into())),
    ("bin_sha256", e.bin_sha256.as_deref().map_or(JsonValue::Null, JsonValue::from)),
  ])
}

#[allow(clippy::print_stdout)]
fn run_list(json: bool) -> ExitCode {
  let Some(kvor_dir) = registry_kvor_dir() else {
    return report_registry_error(&RegistryError::HomeUnavailable, json);
  };
  match list_tools(&kvor_dir) {
    Ok(entries) => {
      if json {
        let items = entries.iter().map(tool_entry_to_json).collect();
        if write_json_out(&obj([("status", "ok".into()), ("tools", JsonValue::Array(items))])).is_err() {
          return ExitCode::from(2);
        }
      } else {
        println!("kvor {VERSION} managed tools:");
        for e in &entries {
          let ver = e.installed_version.as_deref().unwrap_or("-");
          let exe = e.executable.as_ref().map_or_else(String::new, |p| clean_term(&p.display().to_string()));
          println!("  [{:<9}] {:<6} installed={:<8} pinned={:<8} {}", e.status.as_str(), e.tool.bin_name(), clean_term(ver), e.pinned_version, exe);
        }
      }
      ExitCode::SUCCESS
    }
    Err(err) => report_registry_error(&err, json),
  }
}

fn remove_result_to_json(r: RemoveResult) -> JsonValue {
  obj([
    ("status", "ok".into()),
    ("tool", r.tool.bin_name().into()),
    ("removed_binary", r.removed_binary.into()),
    ("removed_receipt", r.removed_receipt.into()),
  ])
}

#[allow(clippy::print_stdout)]
fn run_remove(tool: ManagedTool, json: bool) -> ExitCode {
  let Some(kvor_dir) = registry_kvor_dir() else {
    return report_registry_error(&RegistryError::HomeUnavailable, json);
  };
  match remove_tool(&kvor_dir, tool) {
    Ok(res) => {
      if json {
        if write_json_out(&remove_result_to_json(res)).is_err() {
          return ExitCode::from(2);
        }
      } else if res.removed_binary || res.removed_receipt {
        println!("removed {}", res.tool.bin_name());
      } else {
        println!("not installed: {}", res.tool.bin_name());
      }
      ExitCode::SUCCESS
    }
    Err(err) => report_registry_error(&err, json),
  }
}

#[allow(clippy::print_stdout)]
fn run_trust(cmd: TrustCmd) -> ExitCode {
  let Some(kvor_dir) = default_kvor_dir() else { eprintln!("error: KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path"); return ExitCode::from(2); };
  match cmd {
    TrustCmd::List => match load_store(&kvor_dir) {
      Ok(entries) => { for entry in entries { println!("{}", clean_term(&entry)); } ExitCode::SUCCESS }
      Err(e) => { eprintln!("error: {e}"); ExitCode::from(2) }
    },
    TrustCmd::Remove(dir) => match remove_trusted_root(&kvor_dir, &dir) {
      Ok(Some(entry)) => { println!("removed: {}", clean_term(&entry)); ExitCode::SUCCESS }
      Ok(None) => { eprintln!("not in trust store: {}", clean_term(&dir.display().to_string())); ExitCode::SUCCESS }
      Err(e) => { eprintln!("error: {e}"); ExitCode::from(2) }
    },
    TrustCmd::Grant(dir) => grant_trust(&kvor_dir, &dir),
  }
}

/// Human-only grant: requires a TTY on stdin and stderr and an interactive `y`. There is deliberately no `--yes`.
fn grant_trust(kvor_dir: &Path, dir: &Path) -> ExitCode {
  match grant_trust_interactive(kvor_dir, dir) {
    TrustGrantResult::Granted | TrustGrantResult::AlreadyTrusted => ExitCode::SUCCESS,
    TrustGrantResult::Declined => ExitCode::from(1),
    TrustGrantResult::Failed => ExitCode::from(2),
  }
}

#[allow(clippy::print_stdout)]
fn grant_trust_interactive(kvor_dir: &Path, dir: &Path) -> TrustGrantResult {
  if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
    eprintln!("error: `kvor trust <dir>` must be confirmed interactively (stdin and stderr must be a terminal)");
    return TrustGrantResult::Failed;
  }
  let root = match TrustRoot::from_dir(dir) {
    Ok(r) => r,
    Err(e) => { eprintln!("error: cannot trust {}: {e}", clean_term(&dir.display().to_string())); return TrustGrantResult::Failed; }
  };
  if let Err(e) = load_store(kvor_dir) { eprintln!("error: {e}"); return TrustGrantResult::Failed; }
  eprintln!("Workspace: {}", clean_term(&root.as_path().display().to_string()));
  eprintln!("Trust-gated LSPs (rust-analyzer, typescript-language-server, svelteserver, astro-ls) will run here and may execute repository build scripts, proc-macros, or plugins.");
  eprint!("Trust this workspace? [y/N] ");
  let mut answer = String::new();
  if io::stdin().lock().take(64).read_line(&mut answer).is_err() || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
    eprintln!("not trusted; nothing changed");
    return TrustGrantResult::Declined;
  }
  match add_trusted_root(kvor_dir, &root) {
    Ok(true) => { println!("trusted: {}", clean_term(&root.as_path().display().to_string())); TrustGrantResult::Granted }
    Ok(false) => { println!("already trusted: {}", clean_term(&root.as_path().display().to_string())); TrustGrantResult::AlreadyTrusted }
    Err(e) => { eprintln!("error: {e}"); TrustGrantResult::Failed }
  }
}

#[allow(clippy::print_stdout)]
fn run_stats(json: bool, ws: Option<&Path>, reset: bool) -> ExitCode {
  let se = |e: io::Error| ("stats_error", e.to_string());
  let r: Result<(), (&str, String)> = (|| {
    let st = StatsStore::from_env().map_err(se)?;
    if reset {
      st.reset().map_err(se)?;
      return if json { write_json_out(&obj([("status", "ok".into()), ("reset", true.into())])).map_err(se) } else { println!("kvor {VERSION} reset."); Ok(()) };
    }
    let rep = st.query(ws.map(WorkspaceId::resolve_dir).transpose().map_err(|e| ("path_error", e.to_string()))?.as_ref()).map_err(se)?;
    if json { write_json_out(&rep.to_json()).map_err(se) } else { print!("{}", fmt_stats(&rep)); Ok(()) }
  })();
  match r {
    Ok(()) => ExitCode::SUCCESS,
    Err((c, m)) => {
      let m = clean_term(&m);
      if json { let _ = write_json_out(&obj([("status", "error".into()), ("code", c.into()), ("message", m.into())])); } else { eprintln!("error: {m}"); }
      ExitCode::from(2)
    }
  }
}

fn resolve_cli_trust_roots(
  trust_workspace_dir: Option<&Path>,
  raw_trust_roots: &[PathBuf],
  allowed: Option<&AllowedRoots>,
) -> Result<Vec<TrustRoot>, String> {
  if trust_workspace_dir.is_none() && raw_trust_roots.is_empty() {
    return Ok(Vec::new());
  }
  let ctx = TrustRootContext::current();
  let mut out = Vec::new();
  if let Some(ws_dir) = trust_workspace_dir {
    out.push(ctx.resolve(ws_dir).map_err(|e| format!("--trust-workspace: {e}"))?);
  }
  for raw in raw_trust_roots {
    let root = ctx.resolve(raw).map_err(|e| format!("--trust-root: {e}"))?;
    if let Some(al) = allowed
      && !al.contains(root.as_path())
    {
      return Err("--trust-root is outside --allowed-root".into());
    }
    if !out.contains(&root) {
      if out.len() >= MAX_CLI_TRUST_ROOTS {
        return Err(format!("too many trusted roots (max {MAX_CLI_TRUST_ROOTS})"));
      }
      out.push(root);
    }
  }
  Ok(out)
}

fn parse_target_triple(raw: &str) -> Result<TargetTriple, String> {
  TargetTriple::parse(raw).ok_or_else(|| format!("unknown --target `{raw}`"))
}

fn push_trust_root(trust_roots: &mut Vec<PathBuf>, raw: &std::ffi::OsStr) -> Result<(), String> {
  if raw.is_empty() { return Err("empty --trust-root=".into()); }
  if trust_roots.len() >= MAX_RAW_TRUST_ROOT_ARGS { return Err("too many --trust-root flags".into()); }
  trust_roots.push(PathBuf::from(raw));
  Ok(())
}

fn resolve_effective_max_procs(explicit: Option<usize>, memory_budget_mb: Option<u64>) -> usize {
  if let Some(n) = explicit {
    return n.clamp(MIN_MAX_LSP_PROCS, MAX_MAX_LSP_PROCS);
  }
  if let Some(mb) = memory_budget_mb {
    return compute_default_max_lsp_procs(logical_cores(), Some(mb.saturating_mul(1024 * 1024)));
  }
  default_max_lsp_procs()
}

fn parse_max_lsp_procs(raw: &str) -> Result<usize, String> {
  let val = raw.parse::<usize>().map_err(|_| format!("invalid --max-lsp-procs `{raw}`"))?;
  (MIN_MAX_LSP_PROCS..=MAX_MAX_LSP_PROCS).contains(&val).then_some(val).ok_or_else(|| format!("--max-lsp-procs `{val}` out of range"))
}

fn parse_memory_budget_mb(raw: &str) -> Result<u64, String> {
  let val = raw.parse::<u64>().map_err(|_| format!("invalid --memory-budget-mb `{raw}`"))?;
  (64..=1_048_576).contains(&val).then_some(val).ok_or_else(|| format!("--memory-budget-mb `{val}` out of range (expected 64..=1048576)"))
}

#[derive(Default)]
struct FilterAcc {
  scope_seen: bool,
  filter: ToolFilter,
}

impl FilterAcc {
  fn has_any(&self) -> bool {
    self.scope_seen
      || !self.filter.langs.is_empty()
      || !self.filter.include_tools.is_empty()
      || !self.filter.exclude_tools.is_empty()
  }

  fn try_consume(&mut self, args: &[OsString], i: &mut usize) -> Result<bool, String> {
    let s = args[*i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "--tool-scope" => {
        if self.scope_seen { return Err("duplicate `--tool-scope` flag".into()); }
        let raw = args.get(*i + 1).ok_or("missing --tool-scope value")?.to_str().ok_or("invalid UTF-8")?;
        self.filter.scope = ToolScope::parse(raw)?;
        self.scope_seen = true;
        *i += 2;
        Ok(true)
      }
      "--lang" => {
        let raw = args.get(*i + 1).ok_or("missing --lang value")?.to_str().ok_or("invalid UTF-8")?;
        self.filter.langs.extend(parse_lang_csv(raw)?);
        *i += 2;
        Ok(true)
      }
      "--tools" => {
        let raw = args.get(*i + 1).ok_or("missing --tools value")?.to_str().ok_or("invalid UTF-8")?;
        self.filter.include_tools.extend(parse_tools_csv(raw, "--tools")?);
        *i += 2;
        Ok(true)
      }
      "--exclude-tools" => {
        let raw = args.get(*i + 1).ok_or("missing --exclude-tools value")?.to_str().ok_or("invalid UTF-8")?;
        self.filter.exclude_tools.extend(parse_tools_csv(raw, "--exclude-tools")?);
        *i += 2;
        Ok(true)
      }
      _ if s.starts_with("--tool-scope=") => {
        if self.scope_seen { return Err("duplicate `--tool-scope` flag".into()); }
        let raw = &s["--tool-scope=".len()..];
        if raw.is_empty() { return Err("empty --tool-scope=".into()); }
        self.filter.scope = ToolScope::parse(raw)?;
        self.scope_seen = true;
        *i += 1;
        Ok(true)
      }
      _ if s.starts_with("--lang=") => {
        let raw = &s["--lang=".len()..];
        if raw.is_empty() { return Err("empty --lang=".into()); }
        self.filter.langs.extend(parse_lang_csv(raw)?);
        *i += 1;
        Ok(true)
      }
      _ if s.starts_with("--tools=") => {
        let raw = &s["--tools=".len()..];
        if raw.is_empty() { return Err("empty --tools=".into()); }
        self.filter.include_tools.extend(parse_tools_csv(raw, "--tools")?);
        *i += 1;
        Ok(true)
      }
      _ if s.starts_with("--exclude-tools=") => {
        let raw = &s["--exclude-tools=".len()..];
        if raw.is_empty() { return Err("empty --exclude-tools=".into()); }
        self.filter.exclude_tools.extend(parse_tools_csv(raw, "--exclude-tools")?);
        *i += 1;
        Ok(true)
      }
      _ => Ok(false),
    }
  }

  fn finish(self) -> Result<ToolFilter, String> {
    self.filter.validate()?;
    Ok(self.filter)
  }
}

fn parse_init(args: &[OsString]) -> Result<Cmd, String> {
  let (mut ws, mut client, mut write, mut no_install, mut no_trust, mut json, mut i) =
    (None, None, false, false, false, false, 0);
  while i < args.len() {
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--write" => { write = true; i += 1; }
      "--no-install" => { no_install = true; i += 1; }
      "--no-trust" => { no_trust = true; i += 1; }
      "--json" => { json = true; i += 1; }
      "--workspace" => {
        if ws.is_some() { return Err("duplicate `--workspace` flag".into()); }
        ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?));
        i += 2;
      }
      _ if s.starts_with("--workspace=") => {
        if ws.is_some() { return Err("duplicate `--workspace` flag".into()); }
        let d = &s["--workspace=".len()..];
        if d.is_empty() { return Err("empty --workspace=".into()); }
        ws = Some(PathBuf::from(d));
        i += 1;
      }
      "--client" => {
        if client.is_some() { return Err("duplicate `--client` flag".into()); }
        let raw = args.get(i + 1).ok_or("missing --client value")?.to_str().ok_or("invalid UTF-8")?;
        client = Some(InitClient::parse(raw)?);
        i += 2;
      }
      _ if s.starts_with("--client=") => {
        if client.is_some() { return Err("duplicate `--client` flag".into()); }
        let raw = &s["--client=".len()..];
        if raw.is_empty() { return Err("empty --client=".into()); }
        client = Some(InitClient::parse(raw)?);
        i += 1;
      }
      x => return Err(format!("unknown argument `{x}`")),
    }
  }
  Ok(Cmd::Init {
    workspace: ws,
    client: client.unwrap_or_default(),
    write,
    no_install,
    no_trust,
    json,
  })
}

fn parse_doctor(args: &[OsString]) -> Result<Cmd, String> {
  let (mut json, mut ws, mut filter_acc, mut i) = (false, None, FilterAcc::default(), 0);
  while i < args.len() {
    if filter_acc.try_consume(args, &mut i)? { continue; }
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "--json" => { json = true; i += 1; }
      "-h" | "--help" => return Ok(Cmd::Help),
      "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
      _ if s.starts_with("--workspace=") => {
        let d = &s["--workspace=".len()..];
        if d.is_empty() { return Err("empty --workspace=".into()); }
        ws = Some(PathBuf::from(d));
        i += 1;
      }
      x => return Err(format!("unknown flag `{x}`")),
    }
  }
  if ws.is_none() && filter_acc.has_any() {
    return Err("`--tool-scope`, `--lang`, `--tools`, and `--exclude-tools` require `--workspace`".into());
  }
  Ok(Cmd::Doctor { json, workspace: ws, filter: filter_acc.finish()? })
}

fn parse_check(args: &[OsString]) -> Result<Cmd, String> {
  let (mut paths, mut ws, mut max_procs, mut memory_budget_mb, mut json, mut raw_only, mut i) = (Vec::new(), None, None, None, false, false, 0);
  let (mut trust_workspace, mut trust_roots, mut filter_acc) = (false, Vec::new(), FilterAcc::default());
  while i < args.len() {
    if !raw_only && args[i].to_str().is_some() {
      if filter_acc.try_consume(args, &mut i)? { continue; }
      if let Some(s) = args[i].to_str() {
        match s {
          "--" => { raw_only = true; i += 1; continue; }
          "-h" | "--help" => return Ok(Cmd::Help),
          "--json" => { json = true; i += 1; continue; }
          "--trust-workspace" => { trust_workspace = true; i += 1; continue; }
          "--trust-root" => { push_trust_root(&mut trust_roots, args.get(i + 1).ok_or("missing --trust-root dir")?)?; i += 2; continue; }
          "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; continue; }
          "--max-lsp-procs" => { max_procs = Some(parse_max_lsp_procs(args.get(i + 1).ok_or("missing --max-lsp-procs")?.to_str().ok_or("invalid UTF-8")?)?); i += 2; continue; }
          "--memory-budget-mb" => { memory_budget_mb = Some(parse_memory_budget_mb(args.get(i + 1).ok_or("missing --memory-budget-mb")?.to_str().ok_or("invalid UTF-8")?)?); i += 2; continue; }
          _ if s.starts_with("--trust-root=") => { push_trust_root(&mut trust_roots, std::ffi::OsStr::new(&s["--trust-root=".len()..]))?; i += 1; continue; }
          _ if s.starts_with("--workspace=") => {
            let d = &s["--workspace=".len()..];
            if d.is_empty() { return Err("empty --workspace=".into()); }
            ws = Some(PathBuf::from(d)); i += 1; continue;
          }
          _ if s.starts_with("--max-lsp-procs=") => { max_procs = Some(parse_max_lsp_procs(&s["--max-lsp-procs=".len()..])?); i += 1; continue; }
          _ if s.starts_with("--memory-budget-mb=") => { memory_budget_mb = Some(parse_memory_budget_mb(&s["--memory-budget-mb=".len()..])?); i += 1; continue; }
          _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
          _ => {}
        }
      }
    }
    paths.push(PathBuf::from(&args[i])); i += 1;
  }
  let filter = filter_acc.finish()?;
  if paths.is_empty() {
    Err("`kvor check` requires <path...>".into())
  } else {
    Ok(Cmd::Check { paths, workspace: ws, max_procs, memory_budget_mb, json, trust_workspace, trust_roots, filter })
  }
}

fn parse_max_edge_symbols(raw: &str) -> Result<usize, String> {
  let val = raw.parse::<usize>().map_err(|_| format!("invalid --max-edge-symbols `{raw}`"))?;
  (1..=MAX_MAX_EDGE_SYMBOLS)
    .contains(&val)
    .then_some(val)
    .ok_or_else(|| format!("--max-edge-symbols `{val}` out of range (expected 1..={MAX_MAX_EDGE_SYMBOLS})"))
}

fn parse_wait_ready_secs(raw: &str) -> Result<u64, String> {
  let val = raw.parse::<u64>().map_err(|_| format!("invalid --wait-ready-secs `{raw}`"))?;
  (1..=MAX_GRAPH_BUILD_WAIT_READY_SECS)
    .contains(&val)
    .then_some(val)
    .ok_or_else(|| format!("--wait-ready-secs `{val}` out of range (expected 1..={MAX_GRAPH_BUILD_WAIT_READY_SECS})"))
}

fn parse_graph_hops(raw: &str) -> Result<u8, String> {
  let val = raw.parse::<u8>().map_err(|_| format!("invalid --hops `{raw}`"))?;
  (1..=3)
    .contains(&val)
    .then_some(val)
    .ok_or_else(|| format!("--hops `{val}` out of range (expected 1..=3)"))
}

fn parse_graph_max_nodes(raw: &str) -> Result<usize, String> {
  let val = raw.parse::<usize>().map_err(|_| format!("invalid --max-nodes `{raw}`"))?;
  (1..=MAX_EXPORT_NODES)
    .contains(&val)
    .then_some(val)
    .ok_or_else(|| format!("--max-nodes `{val}` out of range (expected 1..={MAX_EXPORT_NODES})"))
}

fn parse_graph(args: &[OsString]) -> Result<Cmd, String> {
  let sub = args.first().ok_or("`kvor graph` requires `build` or `export`")?.to_str().ok_or("invalid UTF-8")?;
  match sub {
    "-h" | "--help" => Ok(Cmd::Help),
    "build" => parse_graph_build(&args[1..]),
    "export" => parse_graph_export(&args[1..]),
    x => Err(format!("unknown `kvor graph` subcommand `{x}` (expected: build, export)")),
  }
}

fn parse_graph_build(args: &[OsString]) -> Result<Cmd, String> {
  let (mut ws, mut scope, mut max_edge_symbols, mut wait_ready_secs, mut full, mut force, mut json) =
    (None, Vec::new(), DEFAULT_MAX_EDGE_SYMBOLS, DEFAULT_GRAPH_BUILD_WAIT_READY_SECS, false, false, false);
  let (mut max_procs, mut memory_budget_mb, mut trust_workspace, mut trust_roots, mut filter_acc, mut i) =
    (None, None, false, Vec::new(), FilterAcc::default(), 0);
  while i < args.len() {
    if filter_acc.try_consume(args, &mut i)? {
      continue;
    }
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--full" => { full = true; i += 1; }
      "--force" => { force = true; i += 1; }
      "--json" => { json = true; i += 1; }
      "--trust-workspace" => { trust_workspace = true; i += 1; }
      "--trust-root" => { push_trust_root(&mut trust_roots, args.get(i + 1).ok_or("missing --trust-root dir")?)?; i += 2; }
      "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
      "--scope" => {
        let raw = args.get(i + 1).ok_or("missing --scope path")?;
        if raw.is_empty() { return Err("empty --scope value".into()); }
        scope.push(PathBuf::from(raw));
        i += 2;
      }
      "--max-edge-symbols" => {
        max_edge_symbols = parse_max_edge_symbols(args.get(i + 1).ok_or("missing --max-edge-symbols")?.to_str().ok_or("invalid UTF-8")?)?;
        i += 2;
      }
      "--wait-ready-secs" => {
        wait_ready_secs = parse_wait_ready_secs(args.get(i + 1).ok_or("missing --wait-ready-secs")?.to_str().ok_or("invalid UTF-8")?)?;
        i += 2;
      }
      "--max-lsp-procs" => {
        max_procs = Some(parse_max_lsp_procs(args.get(i + 1).ok_or("missing --max-lsp-procs")?.to_str().ok_or("invalid UTF-8")?)?);
        i += 2;
      }
      "--memory-budget-mb" => {
        memory_budget_mb = Some(parse_memory_budget_mb(args.get(i + 1).ok_or("missing --memory-budget-mb")?.to_str().ok_or("invalid UTF-8")?)?);
        i += 2;
      }
      _ if s.starts_with("--trust-root=") => { push_trust_root(&mut trust_roots, std::ffi::OsStr::new(&s["--trust-root=".len()..]))?; i += 1; }
      _ if s.starts_with("--workspace=") => {
        let d = &s["--workspace=".len()..];
        if d.is_empty() { return Err("empty --workspace=".into()); }
        ws = Some(PathBuf::from(d));
        i += 1;
      }
      _ if s.starts_with("--scope=") => {
        let p = &s["--scope=".len()..];
        if p.is_empty() { return Err("empty --scope=".into()); }
        scope.push(PathBuf::from(p));
        i += 1;
      }
      _ if s.starts_with("--max-edge-symbols=") => { max_edge_symbols = parse_max_edge_symbols(&s["--max-edge-symbols=".len()..])?; i += 1; }
      _ if s.starts_with("--wait-ready-secs=") => { wait_ready_secs = parse_wait_ready_secs(&s["--wait-ready-secs=".len()..])?; i += 1; }
      _ if s.starts_with("--max-lsp-procs=") => { max_procs = Some(parse_max_lsp_procs(&s["--max-lsp-procs=".len()..])?); i += 1; }
      _ if s.starts_with("--memory-budget-mb=") => { memory_budget_mb = Some(parse_memory_budget_mb(&s["--memory-budget-mb=".len()..])?); i += 1; }
      _ => return Err(format!("unknown argument `{s}`")),
    }
  }
  Ok(Cmd::GraphBuild {
    workspace: ws,
    scope,
    max_edge_symbols,
    wait_ready_secs,
    full,
    force,
    max_procs,
    memory_budget_mb,
    json,
    trust_workspace,
    trust_roots,
    filter: filter_acc.finish()?,
  })
}

fn parse_graph_export(args: &[OsString]) -> Result<Cmd, String> {
  let (mut ws, mut format, mut mode, mut symbol, mut hops, mut max_nodes, mut out, mut i) = (
    None,
    ExportFormat::Mermaid,
    ExportMode::Coupling,
    None,
    2u8,
    DEFAULT_MAX_EXPORT_NODES,
    None,
    0,
  );
  while i < args.len() {
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
      "--format" => {
        let raw = args.get(i + 1).ok_or("missing --format value")?.to_str().ok_or("invalid UTF-8")?;
        format = ExportFormat::parse(raw).ok_or_else(|| format!("unknown --format `{raw}` (expected: mermaid, dot, json)"))?;
        i += 2;
      }
      "--mode" => {
        let raw = args.get(i + 1).ok_or("missing --mode value")?.to_str().ok_or("invalid UTF-8")?;
        mode = ExportMode::parse(raw).ok_or_else(|| format!("unknown --mode `{raw}` (expected: coupling, hotspots, ego, impact)"))?;
        i += 2;
      }
      "--symbol" => {
        let raw = args.get(i + 1).ok_or("missing --symbol value")?.to_str().ok_or("invalid UTF-8")?;
        if raw.trim().is_empty() { return Err("empty --symbol value".into()); }
        symbol = Some(raw.to_owned());
        i += 2;
      }
      "--hops" => {
        hops = parse_graph_hops(args.get(i + 1).ok_or("missing --hops value")?.to_str().ok_or("invalid UTF-8")?)?;
        i += 2;
      }
      "--max-nodes" => {
        max_nodes = parse_graph_max_nodes(args.get(i + 1).ok_or("missing --max-nodes value")?.to_str().ok_or("invalid UTF-8")?)?;
        i += 2;
      }
      "--out" => {
        let raw = args.get(i + 1).ok_or("missing --out path")?;
        if raw.is_empty() { return Err("empty --out value".into()); }
        out = Some(PathBuf::from(raw));
        i += 2;
      }
      _ if s.starts_with("--workspace=") => {
        let d = &s["--workspace=".len()..];
        if d.is_empty() { return Err("empty --workspace=".into()); }
        ws = Some(PathBuf::from(d));
        i += 1;
      }
      _ if s.starts_with("--format=") => {
        let raw = &s["--format=".len()..];
        format = ExportFormat::parse(raw).ok_or_else(|| format!("unknown --format `{raw}` (expected: mermaid, dot, json)"))?;
        i += 1;
      }
      _ if s.starts_with("--mode=") => {
        let raw = &s["--mode=".len()..];
        mode = ExportMode::parse(raw).ok_or_else(|| format!("unknown --mode `{raw}` (expected: coupling, hotspots, ego, impact)"))?;
        i += 1;
      }
      _ if s.starts_with("--symbol=") => {
        let raw = &s["--symbol=".len()..];
        if raw.trim().is_empty() { return Err("empty --symbol=".into()); }
        symbol = Some(raw.to_owned());
        i += 1;
      }
      _ if s.starts_with("--hops=") => { hops = parse_graph_hops(&s["--hops=".len()..])?; i += 1; }
      _ if s.starts_with("--max-nodes=") => { max_nodes = parse_graph_max_nodes(&s["--max-nodes=".len()..])?; i += 1; }
      _ if s.starts_with("--out=") => {
        let p = &s["--out=".len()..];
        if p.is_empty() { return Err("empty --out=".into()); }
        out = Some(PathBuf::from(p));
        i += 1;
      }
      _ => return Err(format!("unknown argument `{s}`")),
    }
  }
  if matches!(mode, ExportMode::Ego | ExportMode::Impact) && symbol.is_none() {
    return Err(format!("`kvor graph export --mode {}` requires `--symbol <name>`", mode.as_str()));
  }
  Ok(Cmd::GraphExport { workspace: ws, format, mode, symbol, hops, max_nodes, out })
}

const DEFAULT_GRAPH_BUILD_WAIT_READY_SECS: u64 = DEFAULT_GRAPH_WAIT_READY_MS / 1000;
const MAX_GRAPH_BUILD_WAIT_READY_SECS: u64 = MAX_GRAPH_WAIT_READY_MS / 1000;

#[allow(clippy::struct_excessive_bools)]
struct GraphBuildArgs {
  workspace: Option<PathBuf>,
  scope: Vec<PathBuf>,
  max_edge_symbols: usize,
  wait_ready_secs: u64,
  full: bool,
  force: bool,
  max_procs: Option<usize>,
  memory_budget_mb: Option<u64>,
  json: bool,
  trust_workspace: bool,
  trust_roots: Vec<PathBuf>,
  filter: ToolFilter,
}

fn emit_graph_error(code: &str, msg: &str, json: bool) -> ExitCode {
  let clean = clean_term(msg);
  if json {
    let _ = write_json_out(&obj([
      ("status", "error".into()),
      ("code", code.into()),
      ("message", clean.into()),
    ]));
  } else {
    eprintln!("error: {clean}");
  }
  ExitCode::from(2)
}

#[allow(clippy::print_stdout)]
fn emit_graph_build_report(
  rep: &kvor_graph::HarvestReport,
  ws: &Path,
  snap_path: &Path,
  json: bool,
) -> ExitCode {
  let skipped_vec: Vec<&'static str> = rep.skipped_untrusted.iter().copied().collect();
  let hint = untrusted_hint(&skipped_vec, ws);
  if json {
    let mut fields = vec![
      ("status".into(), "ok".into()),
      ("snapshot".into(), clean_term(&snap_path.display().to_string()).into()),
    ];
    if let JsonValue::Object(rep_fields) = rep.to_json() {
      fields.extend(rep_fields);
    }
    if let Some(ref h) = hint {
      fields.push(("hint".into(), h.as_str().into()));
    }
    if write_json_out(&JsonValue::Object(fields)).is_err() {
      return ExitCode::from(2);
    }
  } else {
    println!(
      "graph built for {}: {} files ({} added, {} modified, {} deleted, {} unchanged), {} nodes, {} edges ({} hydrated, {} dirty remaining)",
      clean_term(&ws.display().to_string()),
      rep.total_files,
      rep.added_files,
      rep.modified_files,
      rep.deleted_files,
      rep.unchanged_files,
      rep.total_nodes,
      rep.total_edges,
      rep.hydrated_files,
      rep.dirty_files_remaining,
    );
    println!("snapshot: {}", clean_term(&snap_path.display().to_string()));
    if !skipped_vec.is_empty() {
      println!("skipped untrusted LSP(s): {}", skipped_vec.join(", "));
    }
    if let Some(ref h) = hint {
      eprintln!("hint: {}", clean_term(h));
    }
    if rep.capped {
      eprintln!("note: stopped at symbol/graph cap; re-run with `--full` or higher `--max-edge-symbols` to finish");
    }
    for err in rep.errors.iter().take(5) {
      eprintln!("warning: {}", clean_term(err));
    }
    if rep.errors.len() > 5 {
      eprintln!("warning: ... and {} more", rep.errors.len() - 5);
    }
  }
  if rep.discovered_files > 0
    && rep.added_files == 0
    && rep.modified_files == 0
    && rep.unchanged_files == 0
    && !rep.skipped_untrusted.is_empty()
  {
    ExitCode::from(EXIT_ALL_SKIPPED_UNTRUSTED)
  } else {
    ExitCode::SUCCESS
  }
}

fn run_graph_build(args: GraphBuildArgs) -> ExitCode {
  let Ok(cwd) = std::env::current_dir() else {
    return emit_graph_error("io_error", "CWD failed", args.json);
  };
  let raw_ws = args.workspace.unwrap_or(cwd);
  let (ws, _protected) = match validate_cli_workspace_dir(&raw_ws) {
    Ok(v) => v,
    Err(e) => return emit_graph_error("path_error", &e.to_string(), args.json),
  };
  let Some(resolved_state) = kvor_core::state::resolve_kvor_dir() else {
    return emit_graph_error(
      "home_unavailable",
      "KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path",
      args.json,
    );
  };
  let ws_id = WorkspaceId::from_canonical_dir(&ws);
  let snap_path = snapshot_path(&resolved_state.kvor_dir, &ws_id);
  let mut graph = if args.force {
    CodeGraph::new()
  } else {
    match load_snapshot(&snap_path, Some(&ws_id)) {
      Ok(loaded) => loaded.graph,
      Err(SnapshotError::NotFound) => CodeGraph::new(),
      Err(err) => return emit_graph_error("snapshot_error", &err.to_string(), args.json),
    }
  };
  let allowed = match AllowedRoots::new([&ws]) {
    Ok(a) => a,
    Err(e) => return emit_graph_error("path_error", &e.to_string(), args.json),
  };
  let effective_max_procs = resolve_effective_max_procs(args.max_procs, args.memory_budget_mb);
  let session = match WorkspaceSession::new(allowed, &ws) {
    Ok(s) => {
      let s = s.with_max_lsp_procs(effective_max_procs).with_tool_filter(args.filter);
      if let Some(mb) = args.memory_budget_mb {
        s.with_memory_budget_bytes(mb.saturating_mul(1024 * 1024))
      } else {
        s
      }
    }
    Err(e) => return emit_graph_error("session_error", &e.to_string(), args.json),
  };
  let allowed_snap = session.allowed_roots();
  let cli_roots = match resolve_cli_trust_roots(
    args.trust_workspace.then_some(ws.as_path()),
    &args.trust_roots,
    Some(&allowed_snap),
  ) {
    Ok(r) => r,
    Err(msg) => {
      session.shutdown();
      return emit_graph_error("trust_error", &msg, args.json);
    }
  };
  let session = if cli_roots.is_empty() { session } else { session.with_cli_trust_roots(cli_roots) };
  let harvest_opts = HarvestOptions {
    scope: args.scope,
    max_edge_symbols: args.max_edge_symbols,
    full: args.full,
    force: args.force,
    wait_ready_ms: Some(args.wait_ready_secs.saturating_mul(1000)),
    snapshot_path: Some(snap_path.clone()),
    emit_progress: args.full && !args.json,
    ..HarvestOptions::default()
  };
  let res = harvest_workspace(&session, &ws, &mut graph, &harvest_opts);
  session.shutdown();

  match res {
    Ok(rep) => emit_graph_build_report(&rep, &ws, &snap_path, args.json),
    Err(err) => emit_graph_error("snapshot_error", &err.to_string(), args.json),
  }
}

fn is_windows_drive_relative(path: &Path) -> bool {
  let mut comps = path.components();
  if matches!(comps.next(), Some(std::path::Component::Prefix(_)))
    && !matches!(comps.next(), Some(std::path::Component::RootDir))
  {
    return true;
  }
  let raw = path.as_os_str().to_string_lossy();
  let b = raw.as_bytes();
  b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && !matches!(b.get(2), Some(b'\\' | b'/'))
}

fn write_export_file_atomic(target: &Path, bytes: &[u8], protected: &[PathBuf]) -> Result<(), String> {
  let raw_str = target.as_os_str().to_string_lossy();
  if raw_str.is_empty() || raw_str.contains('\0') || raw_str.ends_with(['/', '\\']) {
    return Err("invalid --out path".into());
  }
  if is_windows_drive_relative(target) {
    return Err("Windows drive-relative paths rejected for --out".into());
  }
  if has_reserved_device_name(target) {
    return Err("reserved device name or ADS rejected for --out".into());
  }
  let stripped_target = kvor_core::strip_windows_verbatim_prefix(target);
  if kvor_core::is_unc_or_leading_double_slash(&stripped_target) {
    return Err("UNC or leading double-slash paths rejected for --out".into());
  }
  let Some(std::path::Component::Normal(file_name)) = target.components().next_back() else {
    return Err("--out must name a regular file, not `.` or `..` or root".into());
  };
  let abs = if target.is_absolute() {
    target.to_path_buf()
  } else {
    std::env::current_dir().map_err(|e| format!("CWD failed: {}", e.kind()))?.join(target)
  };
  if is_secret_or_vcs_path(&abs) || kvor_core::state::is_inside_protected_state_dir(&abs, protected) {
    return Err("refusing to write --out to secret, VCS, or kvor state path".into());
  }
  let parent = abs.parent().ok_or("invalid --out parent directory")?;
  let parent_meta = fs::symlink_metadata(parent).map_err(|e| format!("--out parent error: {}", e.kind()))?;
  if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
    return Err("--out parent directory must be a non-symlink directory".into());
  }
  let canon_parent = kvor_core::strip_windows_verbatim_prefix(
    &fs::canonicalize(parent).map_err(|e| format!("--out parent canonicalize failed: {}", e.kind()))?,
  );
  if kvor_core::is_unc_or_leading_double_slash(&canon_parent) {
    return Err("UNC or leading double-slash paths rejected for --out".into());
  }
  let canon_parent_meta = fs::symlink_metadata(&canon_parent)
    .map_err(|e| format!("--out canonical parent error: {}", e.kind()))?;
  if canon_parent_meta.file_type().is_symlink() || !canon_parent_meta.is_dir() {
    return Err("--out canonical parent directory must be a non-symlink directory".into());
  }
  let canon_target = canon_parent.join(file_name);
  if has_reserved_device_name(&canon_target) {
    return Err("reserved device name or ADS rejected for --out".into());
  }
  if is_secret_or_vcs_path(&canon_parent)
    || is_secret_or_vcs_path(&canon_target)
    || kvor_core::state::is_inside_protected_state_dir(&canon_parent, protected)
    || kvor_core::state::is_inside_protected_state_dir(&canon_target, protected)
  {
    return Err("refusing to write --out to secret, VCS, or kvor state path".into());
  }
  match fs::symlink_metadata(&canon_target) {
    Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
      return Err("--out target must not be a symlink or non-regular file".into());
    }
    Ok(_) => {}
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => return Err(format!("--out stat failed: {}", e.kind())),
  }
  let seq = INIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp = canon_parent.join(format!(".kvor-export-{}-{seq}.tmp", std::process::id()));
  let mut opts = fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let mut file = opts.open(&tmp).map_err(|e| format!("--out temp create failed: {}", e.kind()))?;
  if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
    let _ = fs::remove_file(&tmp);
    return Err(format!("--out write failed: {}", e.kind()));
  }
  drop(file);
  match fs::symlink_metadata(&canon_target) {
    Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
      let _ = fs::remove_file(&tmp);
      return Err("--out target changed to symlink or non-regular file".into());
    }
    Ok(_) => {}
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => {
      let _ = fs::remove_file(&tmp);
      return Err(format!("--out stat failed before rename: {}", e.kind()));
    }
  }
  if let Err(e) = rename_with_retry(&tmp, &canon_target) {
    let _ = fs::remove_file(&tmp);
    return Err(format!("--out rename failed: {}", e.kind()));
  }
  Ok(())
}

fn run_graph_export(
  ws_opt: Option<&Path>,
  format: ExportFormat,
  mode: ExportMode,
  symbol: Option<&str>,
  hops: u8,
  max_nodes: usize,
  out_opt: Option<&Path>,
) -> ExitCode {
  let Ok(cwd) = std::env::current_dir() else {
    eprintln!("error: CWD failed");
    return ExitCode::from(2);
  };
  let raw_ws = ws_opt.unwrap_or(&cwd);
  let (ws, protected) = match validate_cli_workspace_dir(raw_ws) {
    Ok(v) => v,
    Err(e) => {
      eprintln!("error: {}", clean_term(&e.to_string()));
      return ExitCode::from(2);
    }
  };
  let Some(resolved_state) = kvor_core::state::resolve_kvor_dir() else {
    eprintln!("error: KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path");
    return ExitCode::from(2);
  };
  let ws_id = WorkspaceId::from_canonical_dir(&ws);
  let snap_path = snapshot_path(&resolved_state.kvor_dir, &ws_id);
  let loaded = match load_snapshot(&snap_path, Some(&ws_id)) {
    Ok(s) => s,
    Err(SnapshotError::NotFound) => {
      eprintln!("error: no graph snapshot found at {}; run `kvor graph build` first", clean_term(&snap_path.display().to_string()));
      return ExitCode::from(2);
    }
    Err(err) => {
      eprintln!("error: {}", clean_term(&err.to_string()));
      return ExitCode::from(2);
    }
  };
  let rendered = match export_graph(
    &loaded.graph,
    &ExportOptions { format, mode, symbol, hops, max_nodes },
  ) {
    Ok(s) => s,
    Err(err) => {
      eprintln!("error: {}", clean_term(&err.to_string()));
      return ExitCode::from(2);
    }
  };
  if let Some(out_path) = out_opt {
    if let Err(msg) = write_export_file_atomic(out_path, rendered.as_bytes(), &protected) {
      eprintln!("error: {}", clean_term(&msg));
      return ExitCode::from(2);
    }
    return ExitCode::SUCCESS;
  }
  let mut stdout = io::stdout().lock();
  if let Err(e) = stdout.write_all(rendered.as_bytes()).and_then(|()| stdout.flush()) {
    eprintln!("error: stdout write failed: {}", e.kind());
    return ExitCode::from(2);
  }
  ExitCode::SUCCESS
}

fn parse_mcp(args: &[OsString]) -> Result<Cmd, String> {
  let (mut ws, mut roots, mut max_procs, mut memory_budget_mb, mut trust_workspace, mut read_only, mut i) = (None, Vec::new(), None, None, false, false, 0);
  let (mut trust_roots, mut filter_acc) = (Vec::new(), FilterAcc::default());
  while i < args.len() {
    if filter_acc.try_consume(args, &mut i)? { continue; }
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--trust-workspace" => { trust_workspace = true; i += 1; }
      "--trust-root" => { push_trust_root(&mut trust_roots, args.get(i + 1).ok_or("missing --trust-root dir")?)?; i += 2; }
      "--read-only" => { read_only = true; i += 1; }
      "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
      "--allowed-root" | "--allowed-roots" => { roots.push(PathBuf::from(args.get(i + 1).ok_or("missing --allowed-root dir")?)); i += 2; }
      "--max-lsp-procs" => { max_procs = Some(parse_max_lsp_procs(args.get(i + 1).ok_or("missing --max-lsp-procs")?.to_str().ok_or("invalid UTF-8")?)?); i += 2; }
      "--memory-budget-mb" => { memory_budget_mb = Some(parse_memory_budget_mb(args.get(i + 1).ok_or("missing --memory-budget-mb")?.to_str().ok_or("invalid UTF-8")?)?); i += 2; }
      _ if s.starts_with("--trust-root=") => { push_trust_root(&mut trust_roots, std::ffi::OsStr::new(&s["--trust-root=".len()..]))?; i += 1; }
      _ if s.starts_with("--workspace=") => {
        let d = &s["--workspace=".len()..];
        if d.is_empty() { return Err("empty --workspace=".into()); }
        ws = Some(PathBuf::from(d)); i += 1;
      }
      _ if s.starts_with("--allowed-root=") || s.starts_with("--allowed-roots=") => {
        let (_, d) = s.split_once('=').unwrap_or(("", ""));
        if d.is_empty() { return Err("empty --allowed-root=".into()); }
        roots.push(PathBuf::from(d)); i += 1;
      }
      _ if s.starts_with("--max-lsp-procs=") => { max_procs = Some(parse_max_lsp_procs(&s["--max-lsp-procs=".len()..])?); i += 1; }
      _ if s.starts_with("--memory-budget-mb=") => { memory_budget_mb = Some(parse_memory_budget_mb(&s["--memory-budget-mb=".len()..])?); i += 1; }
      _ => return Err(format!("unknown argument `{s}`")),
    }
  }
  Ok(Cmd::Mcp {
    workspace: ws,
    allowed_roots: roots,
    max_procs,
    memory_budget_mb,
    trust_workspace,
    read_only,
    trust_roots,
    filter: filter_acc.finish()?,
  })
}

fn parse_cli(args: &[OsString]) -> Result<Cmd, String> {
  let subcmd = args.first().ok_or("missing subcommand")?.to_str().ok_or("invalid UTF-8")?;
  match subcmd {
    "-h" | "--help" | "help" => Ok(Cmd::Help),
    "-V" | "-v" | "--version" | "version" => Ok(Cmd::Version),
    "init" => parse_init(&args[1..]),
    "doctor" => parse_doctor(&args[1..]),
    "check" => parse_check(&args[1..]),
    "graph" => parse_graph(&args[1..]),
    "mcp" => parse_mcp(&args[1..]),
    "install" => parse_install(&args[1..]),
    "update" => parse_update(&args[1..]),
    "list" => parse_list(&args[1..]),
    "remove" => parse_remove(&args[1..]),
    "stats" => {
      let (mut json_out, mut ws_dir, mut reset_flag, mut args_iter) = (false, None, false, args[1..].iter());
      while let Some(arg) = args_iter.next() {
        match arg.to_str().ok_or("invalid UTF-8")? {
          "-h" | "--help" => return Ok(Cmd::Help),
          "--json" => json_out = true,
          "--reset" => reset_flag = true,
          "--workspace" => ws_dir = Some(args_iter.next().ok_or("missing dir")?.into()),
          flag if flag.starts_with("--workspace=") && flag.len() > 12 => ws_dir = Some(flag[12..].into()),
          flag => return Err(format!("unknown `{flag}`")),
        }
      }
      if reset_flag && ws_dir.is_some() { Err("bad flags".into()) } else { Ok(Cmd::Stats(json_out, ws_dir, reset_flag)) }
    }
    "trust" => parse_trust(&args[1..]),
    x => Err(format!("unknown subcommand `{x}`")),
  }
}

fn parse_managed_tool(raw: &str) -> Result<ManagedTool, String> {
  ManagedTool::parse(raw).ok_or_else(|| format!("unknown managed tool `{raw}` (expected: tvek, svol, ruff, ty, biome, taplo)"))
}

fn parse_install(args: &[OsString]) -> Result<Cmd, String> {
  let (mut target, mut target_triple, mut from_dir, mut force, mut dry_run, mut json, mut i) =
    (None, None, None, false, false, false, 0);
  while i < args.len() {
    let s = args[i].to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--force" => { force = true; i += 1; }
      "--dry-run" => { dry_run = true; i += 1; }
      "--json" => { json = true; i += 1; }
      "--from-dir" => {
        if from_dir.is_some() { return Err("duplicate `--from-dir` flag".into()); }
        let raw = args.get(i + 1).ok_or("missing --from-dir path")?;
        if raw.is_empty() { return Err("empty --from-dir value".into()); }
        from_dir = Some(PathBuf::from(raw));
        i += 2;
      }
      _ if s.starts_with("--from-dir=") => {
        if from_dir.is_some() { return Err("duplicate `--from-dir` flag".into()); }
        let raw = &s["--from-dir=".len()..];
        if raw.is_empty() { return Err("empty --from-dir=".into()); }
        from_dir = Some(PathBuf::from(raw));
        i += 1;
      }
      "--all" => {
        if target.is_some() { return Err("cannot combine `--all` with another target".into()); }
        target = Some(InstallTarget::All);
        i += 1;
      }
      "--for-workspace" => {
        if target.is_some() { return Err("cannot combine `--for-workspace` with another target".into()); }
        if let Some(next) = args.get(i + 1)
          && next.to_str().is_some_and(|ns| !ns.starts_with('-'))
        {
          target = Some(InstallTarget::ForWorkspace(Some(PathBuf::from(next))));
          i += 2;
        } else {
          target = Some(InstallTarget::ForWorkspace(None));
          i += 1;
        }
      }
      _ if s.starts_with("--for-workspace=") => {
        if target.is_some() { return Err("cannot combine `--for-workspace` with another target".into()); }
        let raw = &s["--for-workspace=".len()..];
        if raw.is_empty() { return Err("empty --for-workspace=".into()); }
        target = Some(InstallTarget::ForWorkspace(Some(PathBuf::from(raw))));
        i += 1;
      }
      "--lang" => {
        if target.is_some() { return Err("cannot combine `--lang` with another target".into()); }
        let raw = args.get(i + 1).ok_or("missing --lang value")?.to_str().ok_or("invalid UTF-8")?;
        target = Some(InstallTarget::Langs(parse_lang_csv(raw)?));
        i += 2;
      }
      _ if s.starts_with("--lang=") => {
        if target.is_some() { return Err("cannot combine `--lang` with another target".into()); }
        let raw = &s["--lang=".len()..];
        if raw.is_empty() { return Err("empty --lang=".into()); }
        target = Some(InstallTarget::Langs(parse_lang_csv(raw)?));
        i += 1;
      }
      "--target" => {
        if target_triple.is_some() { return Err("duplicate `--target` flag".into()); }
        let raw = args.get(i + 1).ok_or("missing --target triple")?.to_str().ok_or("invalid UTF-8")?;
        target_triple = Some(parse_target_triple(raw)?);
        i += 2;
      }
      _ if s.starts_with("--target=") => {
        if target_triple.is_some() { return Err("duplicate `--target` flag".into()); }
        let raw = &s["--target=".len()..];
        if raw.is_empty() { return Err("empty --target=".into()); }
        target_triple = Some(parse_target_triple(raw)?);
        i += 1;
      }
      _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
      _ => {
        if target.is_some() { return Err(format!("unexpected argument `{s}`")); }
        target = Some(InstallTarget::One(parse_managed_tool(s)?));
        i += 1;
      }
    }
  }
  target
    .map(|t| Cmd::Install(t, InstallOpts { target_triple, from_dir, force, dry_run, json }))
    .ok_or_else(|| "`kvor install` requires <tool>, --all, --for-workspace, or --lang".into())
}

fn parse_update(args: &[OsString]) -> Result<Cmd, String> {
  let (mut tool, mut json) = (None, false);
  for a in args {
    let s = a.to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--json" => json = true,
      _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
      _ => {
        if tool.is_some() { return Err(format!("unexpected argument `{s}`")); }
        tool = Some(parse_managed_tool(s)?);
      }
    }
  }
  Ok(Cmd::Update(tool, json))
}

fn parse_list(args: &[OsString]) -> Result<Cmd, String> {
  let mut json = false;
  for a in args {
    let s = a.to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--json" => json = true,
      _ => return Err(format!("unknown argument `{s}`")),
    }
  }
  Ok(Cmd::List(json))
}

fn parse_remove(args: &[OsString]) -> Result<Cmd, String> {
  let (mut tool, mut json) = (None, false);
  for a in args {
    let s = a.to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--json" => json = true,
      _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
      _ => {
        if tool.is_some() { return Err(format!("unexpected argument `{s}`")); }
        tool = Some(parse_managed_tool(s)?);
      }
    }
  }
  tool.map(|t| Cmd::Remove(t, json)).ok_or_else(|| "`kvor remove` requires <tool>".into())
}

fn parse_trust(args: &[OsString]) -> Result<Cmd, String> {
  let first = args.first().ok_or("`kvor trust` requires <dir>, --list or --remove <dir>")?;
  match (first.to_str(), args.len()) {
    (Some("-h" | "--help"), _) => Ok(Cmd::Help),
    (Some("--list"), 1) => Ok(Cmd::Trust(TrustCmd::List)),
    (Some("--remove"), 2) => Ok(Cmd::Trust(TrustCmd::Remove(PathBuf::from(&args[1])))),
    (Some(flag), _) if flag.starts_with('-') => Err(format!("invalid `kvor trust` usage near `{flag}`")),
    (_, 1) => Ok(Cmd::Trust(TrustCmd::Grant(PathBuf::from(first)))),
    _ => Err("`kvor trust` takes exactly one <dir>".into()),
  }
}

fn clean_term(s: &str) -> String {
  s.chars().filter(|&c| !matches!(c, '\x00'..='\x1F' | '\x7F' | '\u{0080}'..='\u{009F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')).collect()
}

fn write_json_out(v: &JsonValue) -> io::Result<()> {
  let mut o = io::stdout().lock();
  o.write_all(to_json_string(v).as_bytes())?; o.write_all(b"\n")?; o.flush()
}

#[allow(clippy::print_stdout)] fn print_version() { println!("kvor {VERSION}"); }
#[allow(clippy::print_stdout)] fn print_help() { println!("{USAGE}"); }

fn fmt_stats(rep: &StatsReport) -> String {
  let (tot, (hit_pct, avg_us, red_pct)) = (rep.totals.0, rep.totals.rates());
  let scope = rep.workspace_filter.as_ref().map_or_else(
    || format!("workspaces: {}", rep.workspaces.len()),
    |ws| clean_term(&format!("{}#{}", ws.leaf, ws.hash.get(..8).unwrap_or(&ws.hash))),
  );
  let mut out = format!(
    "kvor {VERSION} telemetry ({scope})\nCalls: {} (errors: {}) | VFS Hit: {hit_pct:.1}% ({}/{}) | Latency: avg {avg_us}us max {}us | Wire: {}/{} B\nTokens: {} used | {} saved | Net Reduction: {red_pct:.1}%\n",
    tot[0], tot[1], tot[2], tot[3], tot[5], tot[6], tot[7], tot[8], tot[9]
  );
  if tot[0] == 0 {
    out.push_str("(no recorded MCP tool calls)\n");
    return out;
  }
  out.push_str("\nBy MCP Tool / Child LSP:\n  BUCKET                 CALLS   ERR   HIT%  AVG_US     USED    SAVED   RED%\n");
  let write_row = |buf: &mut String, label: &str, row: &kvor_core::CounterRow| {
    let (hp, av, rp) = row.rates();
    let _ = writeln!(buf, "  {label:<20} {:>7} {:>5} {hp:>5.1}% {av:>7} {:>8} {:>8} {rp:>5.1}%", row.0[0], row.0[1], row.0[8], row.0[9]);
  };
  for (tool, row) in &rep.by_mcp_tool {
    write_row(&mut out, &clean_term(tool), row);
  }
  for ((lsp, lang), row) in &rep.by_lsp_language {
    write_row(&mut out, &format!("{}/{}", clean_term(lsp), clean_term(lang)), row);
  }
  out
}

#[allow(clippy::print_stdout)]
fn print_doctor_tool(r: &DoctorToolReport, indent: &str) {
  match r.status {
    ToolHealth::Ok => {
      let head = if r.lsp_args.len() > r.tool.default_lsp_args().len() {
        r.executable.as_ref().map_or_else(|| r.tool.bin_name().to_owned(), |p| clean_term(&p.display().to_string()))
      } else {
        r.tool.bin_name().to_owned()
      };
      let args_lbl = if r.lsp_args.is_empty() { head } else { format!("{head} {}", clean_term(&r.lsp_args.join(" "))) };
      println!("{indent}[ok]      {:<26} {:<14} ({}) [{} -> {}] {}", r.tool.bin_name(), clean_term(r.version.as_deref().unwrap_or("?")), r.languages, r.source.map_or("?", |s| s.as_str()), args_lbl, clean_term(&r.executable.as_ref().map_or_else(String::new, |p| p.display().to_string())));
    }
    ToolHealth::ExecFailed => {
      let err_msg = clean_term(r.exec_error.as_deref().unwrap_or("exec failed"));
      println!("{indent}[broken]  {:<26} {:<14} ({}) [{} -> {}] {}", r.tool.bin_name(), "exec_failed", r.languages, r.source.map_or("?", |s| s.as_str()), clean_term(&r.executable.as_ref().map_or_else(String::new, |p| p.display().to_string())), err_msg);
    }
    ToolHealth::Missing => {
      println!("{indent}[missing] {:<26} not installed  ({})", r.tool.bin_name(), r.languages);
    }
  }
}

#[allow(clippy::print_stdout)]
fn print_os_tool_probe(p: &OsToolProbe) {
  if p.available {
    let path_str = p.path.as_ref().map_or_else(String::new, |path| clean_term(&path.display().to_string()));
    println!("  [ok]      {:<26} {path_str}", p.name);
  } else {
    let err_msg = clean_term(p.error.as_deref().unwrap_or("not found"));
    println!("  [missing] {:<26} {err_msg}", p.name);
  }
}

#[allow(clippy::print_stdout)]
fn print_doctor_env(kvor_home: Option<&Path>, os_tools: &OsToolsReport) {
  let home_lbl = kvor_home.map_or_else(
    || "unavailable".to_owned(),
    |p| clean_term(&p.display().to_string()),
  );
  println!("kvor_home: {home_lbl}");
  println!("System tools:");
  print_os_tool_probe(&os_tools.curl);
  print_os_tool_probe(&os_tools.tar);
  if let Some(ref gzip) = os_tools.gzip {
    print_os_tool_probe(gzip);
  }
}

#[allow(clippy::print_stdout)]
fn print_doctor(reps: &[DoctorToolReport], kvor_home: Option<&Path>, os_tools: &OsToolsReport) {
  println!("kvor {VERSION} toolchain:");
  print_doctor_env(kvor_home, os_tools);
  println!("Language servers:");
  for r in reps {
    print_doctor_tool(r, "  ");
  }
}

#[allow(clippy::print_stdout)]
fn print_doctor_for_workspace(
  ws: &Path,
  profile: &WorkspaceProfile,
  reps: &[DoctorToolReport],
  kvor_home: Option<&Path>,
  os_tools: &OsToolsReport,
) {
  let stacks = profile.detected_stack_labels();
  let stack_lbl = if stacks.is_empty() { "none".to_owned() } else { stacks.join(", ") };
  println!(
    "kvor {VERSION} toolchain (workspace: {}, stacks: {stack_lbl}, scope: {}):",
    clean_term(&ws.display().to_string()),
    profile.scope.as_str()
  );
  print_doctor_env(kvor_home, os_tools);
  println!("  Active for this workspace:");
  let mut any_active = false;
  for r in reps.iter().filter(|r| r.workspace_active == Some(true)) {
    any_active = true;
    print_doctor_tool(r, "    ");
  }
  if !any_active {
    println!("    (none)");
  }
  println!("  Inactive for this workspace:");
  for r in reps.iter().filter(|r| r.workspace_active != Some(true)) {
    print_doctor_tool(r, "    ");
  }
}

#[allow(clippy::print_stdout)]
fn print_check(rep: &CheckReport) {
  for d in &rep.diagnostics { println!("{}:{}:{}: {}: {} ({})", clean_term(&d.file), d.line, d.column, d.severity.as_str(), clean_term(&d.message), clean_term(&d.source)); }
  println!("checked {} file(s): {} error(s), {} warning(s)", rep.checked_files, rep.error_count, rep.warning_count);
  if !rep.skipped_untrusted.is_empty() {
    println!("skipped {} file(s); untrusted workspace for: {}", rep.skipped_files, rep.skipped_untrusted.join(", "));
  }
  if rep.skipped_inactive_files > 0 {
    println!("skipped {} file(s) from inactive stack(s): {}", rep.skipped_inactive_files, rep.inactive_stacks.join(", "));
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_core::{PathError, ToolId, resolve_tool, run_check};
  use std::time::{SystemTime, UNIX_EPOCH};

  struct Tmp(PathBuf);
  impl Tmp {
    fn new() -> io::Result<Self> {
      let n = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let d = std::env::temp_dir().join(format!("kvor-t-{}-{n}", std::process::id()));
      fs::create_dir_all(&d)?; Ok(Self(d))
    }
  }
  impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn cli_and_live_tvek_smoke() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
      parse_cli(&["doctor".into(), "--json".into()])?,
      Cmd::Doctor { json: true, workspace: None, filter: ToolFilter::default() }
    );
    assert_eq!(
      parse_cli(&["check".into(), "a.py".into(), "--max-lsp-procs=1".into(), "--memory-budget-mb=512".into()])?,
      Cmd::Check {
        paths: vec!["a.py".into()],
        workspace: None,
        max_procs: Some(1),
        memory_budget_mb: Some(512),
        json: false,
        trust_workspace: false,
        trust_roots: Vec::new(),
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["mcp".into(), "--max-lsp-procs".into(), "32".into(), "--memory-budget-mb".into(), "2048".into()])?,
      Cmd::Mcp {
        workspace: None,
        allowed_roots: Vec::new(),
        max_procs: Some(32),
        memory_budget_mb: Some(2048),
        trust_workspace: false,
        read_only: false,
        trust_roots: Vec::new(),
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["check".into(), "a.py".into(), "--trust-workspace".into()])?,
      Cmd::Check {
        paths: vec!["a.py".into()],
        workspace: None,
        max_procs: None,
        memory_budget_mb: None,
        json: false,
        trust_workspace: true,
        trust_roots: Vec::new(),
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["check".into(), "a.py".into(), "--trust-root".into(), "r1".into(), "--trust-root=r2".into()])?,
      Cmd::Check {
        paths: vec!["a.py".into()],
        workspace: None,
        max_procs: None,
        memory_budget_mb: None,
        json: false,
        trust_workspace: false,
        trust_roots: vec!["r1".into(), "r2".into()],
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["mcp".into(), "--trust-workspace".into()])?,
      Cmd::Mcp {
        workspace: None,
        allowed_roots: Vec::new(),
        max_procs: None,
        memory_budget_mb: None,
        trust_workspace: true,
        read_only: false,
        trust_roots: Vec::new(),
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["mcp".into(), "--trust-root".into(), "r1".into(), "--trust-root=r2".into()])?,
      Cmd::Mcp {
        workspace: None,
        allowed_roots: Vec::new(),
        max_procs: None,
        memory_budget_mb: None,
        trust_workspace: false,
        read_only: false,
        trust_roots: vec!["r1".into(), "r2".into()],
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(
      parse_cli(&["mcp".into(), "--read-only".into()])?,
      Cmd::Mcp {
        workspace: None,
        allowed_roots: Vec::new(),
        max_procs: None,
        memory_budget_mb: None,
        trust_workspace: false,
        read_only: true,
        trust_roots: Vec::new(),
        filter: ToolFilter::default(),
      }
    );
    assert_eq!(resolve_effective_max_procs(None, Some(1024)), 2);
    assert_eq!(resolve_effective_max_procs(Some(12), Some(1024)), 12);
    assert!(resolve_effective_max_procs(None, None) >= MIN_MAX_LSP_PROCS);
    for bad_mb in ["0", "63", "1048577", "-1", "abc", ""] {
      assert!(parse_cli(&["check".into(), "a.py".into(), format!("--memory-budget-mb={bad_mb}").into()]).is_err());
      assert!(parse_cli(&["mcp".into(), "--memory-budget-mb".into(), bad_mb.into()]).is_err());
    }
    assert_eq!(parse_cli(&["trust".into(), "repo".into()])?, Cmd::Trust(TrustCmd::Grant("repo".into())));
    assert_eq!(parse_cli(&["trust".into(), "--list".into()])?, Cmd::Trust(TrustCmd::List));
    assert_eq!(parse_cli(&["trust".into(), "--remove".into(), "repo".into()])?, Cmd::Trust(TrustCmd::Remove("repo".into())));
    for bad in [
      &["trust"][..],
      &["trust", "--yes", "repo"],
      &["trust", "repo", "--yes"],
      &["trust", "a", "b"],
      &["trust", "--remove"],
      &["trust", "--list", "x"],
      &["check", "a.py", "--trust-root"],
      &["check", "a.py", "--trust-root="],
      &["mcp", "--trust-root"],
      &["mcp", "--trust-root="],
      &["check", "a.py", "--tool-scope", "auto", "--tool-scope", "all"],
      &["check", "a.py", "--tool-scope=bogus"],
      &["check", "a.py", "--lang=cobol"],
      &["check", "a.py", "--tools=ruff", "--exclude-tools=ruff"],
      &["doctor", "--tool-scope=all"],
    ] {
      assert!(parse_cli(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err(), "accepted {bad:?}");
    }
    let inst_opts = |target_triple, from_dir, force, dry_run, json| InstallOpts {
      target_triple,
      from_dir,
      force,
      dry_run,
      json,
    };
    assert_eq!(parse_cli(&["install".into(), "ruff".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Ruff), inst_opts(None, None, false, false, false)));
    assert_eq!(parse_cli(&["install".into(), "ruff".into(), "--from-dir".into(), "mirror".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Ruff), inst_opts(None, Some("mirror".into()), false, false, false)));
    assert_eq!(parse_cli(&["install".into(), "--all".into(), "--from-dir=mirror".into(), "--json".into()])?, Cmd::Install(InstallTarget::All, inst_opts(None, Some("mirror".into()), false, false, true)));
    assert_eq!(parse_cli(&["install".into(), "ruff".into(), "--target".into(), "x86_64-unknown-linux-gnu".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Ruff), inst_opts(Some(TargetTriple::X86_64UnknownLinuxGnu), None, false, false, false)));
    assert_eq!(parse_cli(&["install".into(), "ruff".into(), "--target=x86_64-unknown-linux-musl".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Ruff), inst_opts(Some(TargetTriple::X86_64UnknownLinuxMusl), None, false, false, false)));
    assert_eq!(parse_cli(&["install".into(), "biome".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Biome), inst_opts(None, None, false, false, false)));
    assert_eq!(parse_cli(&["update".into(), "taplo".into()])?, Cmd::Update(Some(ManagedTool::Taplo), false));
    assert_eq!(parse_cli(&["install".into(), "--all".into(), "--force".into(), "--json".into()])?, Cmd::Install(InstallTarget::All, inst_opts(None, None, true, false, true)));
    assert_eq!(parse_cli(&["install".into(), "--for-workspace".into(), "--dry-run".into(), "--json".into()])?, Cmd::Install(InstallTarget::ForWorkspace(None), inst_opts(None, None, false, true, true)));
    assert_eq!(parse_cli(&["install".into(), "--for-workspace".into(), "repo".into(), "--dry-run".into()])?, Cmd::Install(InstallTarget::ForWorkspace(Some("repo".into())), inst_opts(None, None, false, true, false)));
    assert_eq!(parse_cli(&["update".into()])?, Cmd::Update(None, false));
    assert_eq!(parse_cli(&["update".into(), "ty".into(), "--json".into()])?, Cmd::Update(Some(ManagedTool::Ty), true));
    assert_eq!(parse_cli(&["list".into(), "--json".into()])?, Cmd::List(true));
    assert_eq!(parse_cli(&["remove".into(), "svol".into(), "--json".into()])?, Cmd::Remove(ManagedTool::Svol, true));
    assert!(USAGE.contains("kvor install") && USAGE.contains("--from-dir") && USAGE.contains("kvor update") && USAGE.contains("kvor list") && USAGE.contains("kvor remove"));
    for bad in [
      &["install"][..],
      &["install", "rust-analyzer"],
      &["install", "--all", "ruff"],
      &["install", "ruff", "ty"],
      &["install", "--unknown"],
      &["install", "ruff", "--from-dir"],
      &["install", "ruff", "--from-dir="],
      &["install", "ruff", "--from-dir=a", "--from-dir=b"],
      &["install", "ruff", "--target"],
      &["install", "ruff", "--target="],
      &["install", "ruff", "--target=evil-triple"],
      &["install", "ruff", "--target=x86_64-unknown-linux-gnu", "--target=x86_64-unknown-linux-musl"],
      &["update", "gopls"],
      &["update", "ruff", "ty"],
      &["list", "ruff"],
      &["remove"],
      &["remove", "--all"],
      &["remove", "ruff", "ty"],
    ] {
      assert!(parse_cli(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err(), "accepted {bad:?}");
    }
    for bad in ["0", "33", "-1", "abc", ""] {
      assert!(parse_cli(&["check".into(), "a.py".into(), format!("--max-lsp-procs={bad}").into()]).is_err());
      assert!(parse_cli(&["mcp".into(), "--max-lsp-procs".into(), bad.into()]).is_err());
    }
    assert!(parse_cli(&["stats".into(), "--json".into(), "--workspace=d".into()])? == Cmd::Stats(true, Some("d".into()), false) && parse_cli(&["stats".into(), "--reset".into()]).is_ok() && parse_cli(&["stats".into(), "--reset".into(), "--workspace=d".into()]).is_err());
    assert_eq!(clean_term("a\x1b[31mb\u{202E}c"), "a[31mbc");
    assert_eq!(registry_error_code(&RegistryError::NotInstalled(ManagedTool::Ruff)), "not_installed");
    assert_eq!(registry_error_code(&RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Ruff, target: "x86_64-unknown-linux-musl" }), "unsupported_target_libc");
    assert_eq!(registry_error_code(&RegistryError::DigestMismatch { expected: "a".into(), actual: "b".into() }), "digest_mismatch");
    let t = Tmp::new()?;
    let reg_kvor = t.0.join("reg_home").join(".kvor");
    fs::create_dir_all(reg_kvor.parent().ok_or("no parent")?)?;
    assert_eq!(list_tools(&reg_kvor)?.len(), ManagedTool::ALL.len());
    assert!(!remove_tool(&reg_kvor, ManagedTool::Tvek)?.removed_binary);
    let st = StatsStore::new(t.0.join("st"))?;
    assert!(fmt_stats(&st.query(None)?).contains("Calls: 0"));
    assert!(fmt_stats(&st.query(Some(&WorkspaceId { leaf: "w".into(), hash: "abc".into() }))?).contains("w#abc"));
    let (ok_f, bad_f, env_f, xml_f) = (t.0.join("ok.json"), t.0.join("bad.json"), t.0.join(".env"), t.0.join("a.xml"));
    fs::write(&ok_f, "{\"ok\": true}\n")?; fs::write(&bad_f, "{\"bad\": }\n")?; fs::write(&env_f, "K=1\n")?;
    assert_eq!(run_doctor().len(), ToolId::ALL.len());
    assert!(matches!(run_check(&t.0, &[env_f]), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
    #[cfg(windows)]
    {
      let long_ws = t.0.join("windows long workspace folder");
      fs::create_dir_all(&long_ws)?;
      fs::write(long_ws.join(".env"), "K=1\n")?;
      let short_out = std::process::Command::new("cmd")
        .args(["/C", "for %I in (.) do @echo %~sI"])
        .current_dir(&long_ws)
        .output()?;
      let short_ws = PathBuf::from(String::from_utf8(short_out.stdout)?.trim());
      assert!(matches!(
        run_check(&short_ws, &[short_ws.join(".env")]),
        Err(KvorError::Path(PathError::DeniedSecretPath(_)))
      ));
    }
    assert!(matches!(run_check(&t.0, &[PathBuf::from(r"\\192.0.2.9\share\x.json")]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));
    let sub_ws = t.0.join("nested");
    fs::create_dir_all(&sub_ws)?;
    assert!(matches!(run_check(&sub_ws, std::slice::from_ref(&ok_f)), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
    if resolve_tool(ToolId::Tvek).is_some() {
      assert_eq!(run_check(&t.0, &[ok_f])?.error_count, 0);
      assert!(run_check(&t.0, &[bad_f])?.error_count >= 1);
      assert_eq!(run_check(&t.0, &[PathBuf::from(".")])?.checked_files, 2);
    }
    fs::write(&xml_f, "<r/>\n")?;
    if resolve_tool(ToolId::Svol).is_none() {
      assert!(matches!(run_check(&t.0, &[xml_f]), Err(KvorError::ToolNotInstalled { tool: "svol", .. })));
    }
    Ok(())
  }

  #[test]
  fn core_and_registry_state_dir_resolvers_are_in_exact_parity() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::HashMap;
    let t = Tmp::new()?;
    let home = t.0.join("home");
    let xdg_state = t.0.join("xdg_state");
    let xdg_data = t.0.join("xdg_data");
    let custom = t.0.join("custom");
    let file_kh = t.0.join("file_kh");
    let ssh_kh = t.0.join(".ssh").join("kvor");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&xdg_state)?;
    fs::create_dir_all(&xdg_data)?;
    fs::write(&file_kh, b"not a dir")?;

    let fs_root = t.0.ancestors().last().ok_or("root")?.to_str().ok_or("utf8")?;
    let h_s = home.to_str().ok_or("utf8")?;
    let state_str = xdg_state.to_str().ok_or("utf8")?;
    let data_str = xdg_data.to_str().ok_or("utf8")?;
    let cu_s = custom.to_str().ok_or("utf8")?;
    let fk_s = file_kh.to_str().ok_or("utf8")?;
    let sh_s = ssh_kh.to_str().ok_or("utf8")?;
    let dotdot = t.0.join("a").join("..").join("b");
    let dd_s = dotdot.to_str().ok_or("utf8")?;

    let cases: [Vec<(&str, &str)>; 14] = [
      vec![],
      vec![("KVOR_HOME", cu_s), ("HOME", h_s), ("XDG_STATE_HOME", state_str)],
      vec![("KVOR_HOME", ""), ("HOME", h_s)],
      vec![("KVOR_HOME", "relative/kvor"), ("HOME", h_s), ("XDG_STATE_HOME", state_str)],
      vec![("KVOR_HOME", fs_root), ("HOME", h_s)],
      vec![("KVOR_HOME", sh_s), ("HOME", h_s)],
      vec![("KVOR_HOME", dd_s), ("HOME", h_s)],
      vec![("KVOR_HOME", fk_s), ("HOME", h_s)],
      vec![("HOME", h_s), ("XDG_STATE_HOME", state_str), ("XDG_DATA_HOME", data_str)],
      vec![("HOME", fs_root), ("XDG_STATE_HOME", state_str), ("XDG_DATA_HOME", data_str)],
      vec![("HOME", fs_root), ("XDG_DATA_HOME", data_str)],
      vec![("HOME", h_s), ("USERPROFILE", state_str)],
      vec![("HOME", "relative_home"), ("XDG_STATE_HOME", "relative_xdg")],
      vec![("KVOR_HOME", r"\\?\pipe\evil"), ("HOME", h_s)],
    ];

    let check_all = |cases: &[Vec<(&str, &str)>]| {
      for vars in cases {
        let map: HashMap<&str, OsString> = vars.iter().map(|(k, v)| (*k, OsString::from(v))).collect();
        for is_windows in [false, true] {
          let core = kvor_core::state::resolve_kvor_dir_with_platform(|k| map.get(k).cloned(), is_windows)
            .map(|r| (r.kvor_dir, r.existing_ancestor));
          let reg = kvor_registry::resolve_kvor_dir_with_platform(|k| map.get(k).cloned(), is_windows)
            .map(|r| (r.kvor_dir, r.existing_ancestor));
          assert_eq!(core, reg, "parity mismatch for is_windows={is_windows}, vars={vars:?}");
        }
      }
    };
    check_all(&cases);
    // Also verify parity once ~/.kvor exists (existing ~/.kvor beats XDG).
    fs::create_dir_all(home.join(".kvor"))?;
    check_all(&cases);
    Ok(())
  }

  #[test]
  fn cli_trust_roots_enforce_allowed_roots_cap_and_reject_roots() -> Result<(), Box<dyn std::error::Error>> {
    let t = Tmp::new()?;
    let a = t.0.join("a");
    let b = t.0.join("b");
    let outside = t.0.join("outside");
    fs::create_dir_all(&a)?;
    fs::create_dir_all(&b)?;
    fs::create_dir_all(&outside)?;
    let allowed = AllowedRoots::new([&a, &b])?;

    // Valid multiple roots + deduplication
    let resolved = resolve_cli_trust_roots(Some(&a), &[b.clone(), b.clone()], Some(&allowed))?;
    assert_eq!(resolved.len(), 2);

    // Outside --allowed-root rejected
    assert!(resolve_cli_trust_roots(Some(&a), std::slice::from_ref(&outside), Some(&allowed)).is_err());

    // Filesystem root rejected
    let fs_root = t.0.ancestors().last().ok_or("root")?;
    assert!(resolve_cli_trust_roots(None, &[fs_root.to_path_buf()], None).is_err());

    // > MAX_CLI_TRUST_ROOTS rejected
    let mut many = Vec::with_capacity(MAX_CLI_TRUST_ROOTS + 1);
    for idx in 0..=MAX_CLI_TRUST_ROOTS {
      let d = t.0.join(format!("r{idx}"));
      fs::create_dir_all(&d)?;
      many.push(d);
    }
    assert!(resolve_cli_trust_roots(None, &many, None).is_err());
    Ok(())
  }

  #[test]
  fn proc_status_parser_parity_between_core_and_registry() {
    for sample in [
      "Uid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n",
      "Uid: 0 10001 10001 10001\nGid: 0 0 0 0\n",
      "Uid:\t1000\nGid:\t2000\t2001\n",
      "",
    ] {
      assert_eq!(
        kvor_core::parse_proc_status_ids(sample),
        kvor_registry::parse_proc_status_ids(sample),
      );
    }
  }

  #[test]
  fn secret_dirs_and_filenames_parity_between_core_and_registry() {
    assert_eq!(kvor_core::path::SECRET_DIRS, kvor_registry::store::SECRET_DIRS);
    for name in [
      ".env",
      ".env.local",
      ".env.example",
      ".env.sample",
      ".env.template",
      ".npmrc",
      ".pypirc",
      ".netrc",
      "credentials.json",
      "application_default_credentials.json",
      "settings-security.xml",
      "auth.json",
      ".tfvars",
      ".tfvars.json",
      "prod.tfvars.json",
      "trusted-workspaces.json",
      "installed.json",
      "id_rsa",
      "id_ed25519.pub",
      "id_ecdsa",
      "client_secret_foo.json",
      "terraform.tfstate",
      "terraform.tfstate.backup",
      "server.pem",
      "priv.key",
      "cert.pfx",
      "cert.p12",
      "prod.env ",
      "main.rs",
      "config.json",
      ".kvorignore",
    ] {
      assert_eq!(
        kvor_core::path::is_secret_filename(name),
        kvor_registry::store::is_secret_filename(name),
        "secret filename parity mismatch for {name:?}"
      );
    }
  }

  #[test]
  fn workspace_scoped_install_plan_and_doctor_for_profile() -> Result<(), Box<dyn std::error::Error>> {
    use kvor_core::LangSpec;
    let t = Tmp::new()?;
    let rust_ws = t.0.join("rust_ws");
    let empty_ws = t.0.join("empty_ws");
    fs::create_dir_all(&rust_ws)?;
    fs::create_dir_all(&empty_ws)?;
    fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;

    // --for-workspace on Rust repo plans taplo + reports rust-analyzer external
    let rust_plan = build_install_plan(&InstallTarget::ForWorkspace(Some(rust_ws.clone())))?;
    assert_eq!(rust_plan.detected_stacks.as_deref(), Some(&["rust"][..]));
    assert_eq!(rust_plan.planned_managed, vec![ManagedTool::Taplo]);
    assert_eq!(rust_plan.external_tools.len(), 1);
    assert_eq!(rust_plan.external_tools[0].tool, ToolId::RustAnalyzer);
    assert_ne!(rust_plan.external_tools[0].install_hint, "");

    // --for-workspace on empty dir uses Strict -> 0 managed, 0 external
    let empty_plan = build_install_plan(&InstallTarget::ForWorkspace(Some(empty_ws)))?;
    assert_eq!(empty_plan.detected_stacks.as_deref(), Some(&[][..]));
    assert_eq!(empty_plan.planned_managed, [] as [ManagedTool; 0]);
    assert_eq!(empty_plan.external_tools, [] as [ExternalToolPlan; 0]);

    // --lang python plans ruff + ty
    let py_plan = build_install_plan(&InstallTarget::Langs(
      [LangSpec::Stack(kvor_core::StackId::Python)].into_iter().collect(),
    ))?;
    assert_eq!(py_plan.planned_managed, vec![ManagedTool::Ruff, ManagedTool::Ty]);
    assert_eq!(py_plan.external_tools, [] as [ExternalToolPlan; 0]);

    // doctor --workspace on Rust repo sets workspace_active=true only on rust-analyzer & taplo
    let (ws_canon, protected) = validate_cli_workspace_dir(&rust_ws)?;
    let prof = scan_workspace_profile(&ws_canon, &ToolFilter::default(), &protected);
    let doc_reps = run_doctor_for_profile(&prof);
    let active_names: Vec<&str> = doc_reps
      .iter()
      .filter(|r| r.workspace_active == Some(true))
      .map(|r| r.tool.bin_name())
      .collect();
    assert_eq!(active_names, vec!["rust-analyzer", "taplo"]);

    // Relocated protected state dir rejected by validate_cli_workspace_dir
    let protected_dirs = kvor_core::state::protected_state_dirs(None, None);
    if let Some(pdir) = protected_dirs.first()
      && pdir.exists()
    {
      assert!(validate_cli_workspace_dir(pdir).is_err());
    }
    Ok(())
  }

  #[test]
  fn init_cli_parsing_and_invalid_flags() -> Result<(), Box<dyn std::error::Error>> {
    assert!(USAGE.contains("kvor init") && USAGE.contains("--write"));
    assert_eq!(
      parse_cli(&["init".into()])?,
      Cmd::Init { workspace: None, client: InitClient::Claude, write: false, no_install: false, no_trust: false, json: false }
    );
    assert_eq!(
      parse_cli(&[
        "init".into(),
        "--workspace".into(),
        "repo".into(),
        "--client".into(),
        "vscode".into(),
        "--write".into(),
        "--no-install".into(),
        "--no-trust".into(),
        "--json".into(),
      ])?,
      Cmd::Init {
        workspace: Some("repo".into()),
        client: InitClient::Vscode,
        write: true,
        no_install: true,
        no_trust: true,
        json: true,
      }
    );
    for (raw, expected) in [
      ("claude", InitClient::Claude),
      ("antigravity", InitClient::Antigravity),
      ("vscode", InitClient::Vscode),
      ("cursor", InitClient::Cursor),
    ] {
      assert_eq!(
        parse_cli(&["init".into(), "--workspace=myrepo".into(), format!("--client={raw}").into()])?,
        Cmd::Init {
          workspace: Some("myrepo".into()),
          client: expected,
          write: false,
          no_install: false,
          no_trust: false,
          json: false,
        }
      );
    }
    for bad in [
      &["init", "--client"][..],
      &["init", "--client="],
      &["init", "--client=emacs"],
      &["init", "--client=claude", "--client=cursor"],
      &["init", "--workspace"],
      &["init", "--workspace="],
      &["init", "--workspace=a", "--workspace=b"],
      &["init", "--trust-workspace"],
      &["init", "--yes"],
      &["init", "extra"],
    ] {
      assert!(parse_cli(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err(), "accepted {bad:?}");
    }
    Ok(())
  }

  #[test]
  fn init_trust_state_machine_and_mcp_snippets() {
    // Trust state machine never bypasses interactive TTY gate in --json or non-TTY mode.
    assert_eq!(resolve_init_trust_status(TrustCheck::Skipped), Some(InitTrustStatus::Skipped));
    assert_eq!(resolve_init_trust_status(TrustCheck::NotRequired), Some(InitTrustStatus::NotRequired));
    assert_eq!(resolve_init_trust_status(TrustCheck::AlreadyTrusted), Some(InitTrustStatus::AlreadyTrusted));
    assert_eq!(
      resolve_init_trust_status(TrustCheck::NeedsApproval { json: true, is_tty: true }),
      Some(InitTrustStatus::UntrustedRequiresTty)
    );
    assert_eq!(
      resolve_init_trust_status(TrustCheck::NeedsApproval { json: false, is_tty: false }),
      Some(InitTrustStatus::UntrustedRequiresTty)
    );
    assert_eq!(resolve_init_trust_status(TrustCheck::NeedsApproval { json: false, is_tty: true }), None);

    // MCP snippets match client schema and never emit --trust-workspace.
    let ws = Path::new("/tmp/my-repo");
    for client in [InitClient::Claude, InitClient::Antigravity, InitClient::Cursor] {
      let snip = mcp_config_snippet(client, ws);
      let rendered = to_json_string(&snip);
      assert_eq!(
        rendered,
        r#"{"mcpServers":{"kvor":{"command":"kvor","args":["mcp","--workspace","/tmp/my-repo"]}}}"#
      );
      assert!(!rendered.contains("--trust-workspace"));
    }
    let vscode_cfg = mcp_config_snippet(InitClient::Vscode, ws);
    let vscode_snip = to_json_string(&vscode_cfg);
    assert_eq!(
      vscode_snip,
      r#"{"servers":{"kvor":{"type":"stdio","command":"kvor","args":["mcp","--workspace","/tmp/my-repo"]}}}"#
    );
    assert!(!vscode_snip.contains("--trust-workspace"));

    // JSON report preserves untrusted_requires_tty status and hint.
    let plan = InstallPlan {
      workspace: Some(ws.to_path_buf()),
      detected_stacks: Some(vec!["rust"]),
      planned_managed: vec![ManagedTool::Taplo],
      external_tools: vec![ExternalToolPlan {
        tool: ToolId::RustAnalyzer,
        installed: false,
        install_hint: "rustup component add rust-analyzer",
      }],
    };
    let rep = InitReport {
      ws,
      plan: &plan,
      installed: &[],
      skipped: &[],
      no_install: true,
      trust_status: InitTrustStatus::UntrustedRequiresTty,
      trust_hint: Some(r#"kvor trust "/tmp/my-repo""#),
      client: InitClient::Vscode,
      config_written: false,
      config_path: None,
      mcp_config: &vscode_cfg,
    };
    let report = init_report_to_json(&rep);
    assert_eq!(report.get("trust_status").and_then(JsonValue::as_str), Some("untrusted_requires_tty"));
    assert_eq!(report.get("config_path_hint").and_then(JsonValue::as_str), Some(".vscode/mcp.json"));
    assert_eq!(report.get("config_written").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(report.get("config_path"), Some(&JsonValue::Null));
    assert!(report.get("trust_hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));
    assert!(report.get("mcp_config").and_then(|m| m.get("servers")).is_some());
  }

  #[test]
  fn init_write_atomic_merge_and_safety_guards() -> Result<(), Box<dyn std::error::Error>> {
    let t = Tmp::new()?;
    let (ws, _) = validate_cli_workspace_dir(&t.0)?;

    // Antigravity never writes any file.
    assert_eq!(write_project_mcp_config(&ws, InitClient::Antigravity)?, None);

    // VS Code writes .vscode/mcp.json with type: "stdio" and portable args: ["mcp"].
    let vscode_path = write_project_mcp_config(&ws, InitClient::Vscode)?.ok_or("missing vscode path")?;
    assert_eq!(vscode_path, ws.join(".vscode").join("mcp.json"));
    let parsed_vscode = parse_json_bytes(&fs::read(&vscode_path)?)?;
    assert_eq!(
      parsed_vscode.get("servers").and_then(|s| s.get("kvor")).and_then(|k| k.get("type")).and_then(JsonValue::as_str),
      Some("stdio")
    );
    assert_eq!(
      parsed_vscode.get("servers").and_then(|s| s.get("kvor")).and_then(|k| k.get("args")).and_then(JsonValue::as_array),
      Some(&[JsonValue::from("mcp")][..])
    );

    // Preserves unrelated top-level keys and sibling servers; updates existing kvor entry.
    fs::write(
      &vscode_path,
      r#"{"inputs":[],"servers":{"other":{"type":"stdio","command":"other"},"kvor":{"type":"stdio","command":"old","args":["mcp","--workspace","/old"]}}}"#,
    )?;
    let _ = write_project_mcp_config(&ws, InitClient::Vscode)?;
    let merged = parse_json_bytes(&fs::read(&vscode_path)?)?;
    assert!(merged.get("inputs").is_some());
    assert!(merged.get("servers").and_then(|s| s.get("other")).is_some());
    assert_eq!(
      merged.get("servers").and_then(|s| s.get("kvor")).and_then(|k| k.get("command")).and_then(JsonValue::as_str),
      Some("kvor")
    );

    // Cursor & Claude write under mcpServers.
    let cursor_path = write_project_mcp_config(&ws, InitClient::Cursor)?.ok_or("missing cursor path")?;
    assert_eq!(cursor_path, ws.join(".cursor").join("mcp.json"));
    assert!(parse_json_bytes(&fs::read(&cursor_path)?)?.get("mcpServers").and_then(|s| s.get("kvor")).is_some());
    let claude_path = write_project_mcp_config(&ws, InitClient::Claude)?.ok_or("missing claude path")?;
    assert_eq!(claude_path, ws.join(".mcp.json"));
    assert!(parse_json_bytes(&fs::read(&claude_path)?)?.get("mcpServers").and_then(|s| s.get("kvor")).is_some());

    // Malformed JSON and non-object servers fail closed without mutating disk.
    for bad in ["{bad", "[]", r#"{"mcpServers":[]}"#, r#"{"mcpServers":{"kvor":{},"kvor":{}}}"#] {
      fs::write(&claude_path, bad)?;
      assert!(write_project_mcp_config(&ws, InitClient::Claude).is_err(), "accepted {bad}");
      assert_eq!(fs::read_to_string(&claude_path)?, bad);
    }

    // Oversized file (> 1 MiB) fails closed.
    fs::write(&claude_path, vec![b' '; usize::try_from(MAX_INIT_CONFIG_BYTES + 1)?])?;
    assert!(write_project_mcp_config(&ws, InitClient::Claude).is_err());

    // Non-directory parent fails closed.
    let blocked_ws = t.0.join("blocked_ws");
    fs::create_dir_all(&blocked_ws)?;
    let (blocked_canon, _) = validate_cli_workspace_dir(&blocked_ws)?;
    fs::write(blocked_canon.join(".vscode"), b"file")?;
    assert!(write_project_mcp_config(&blocked_canon, InitClient::Vscode).is_err());

    // Symlink parent and target file rejected on Unix.
    #[cfg(unix)]
    {
      let ext = t.0.join("ext");
      fs::create_dir_all(&ext)?;
      let sym_ws = t.0.join("sym_ws");
      fs::create_dir_all(&sym_ws)?;
      let (sym_canon, _) = validate_cli_workspace_dir(&sym_ws)?;
      std::os::unix::fs::symlink(&ext, sym_canon.join(".vscode"))?;
      assert!(write_project_mcp_config(&sym_canon, InitClient::Vscode).is_err());
      let ext_file = ext.join("real.json");
      fs::write(&ext_file, "{}")?;
      std::os::unix::fs::symlink(&ext_file, sym_canon.join(".mcp.json"))?;
      assert!(write_project_mcp_config(&sym_canon, InitClient::Claude).is_err());
    }
    Ok(())
  }

  #[test]
  fn doctor_os_tools_and_kvor_home_json_shape() {
    let report = probe_os_tools();
    let json = os_tools_to_json(&report);
    assert_eq!(json.get("curl").and_then(|c| c.get("name")).and_then(JsonValue::as_str), Some("curl"));
    assert_eq!(json.get("tar").and_then(|t| t.get("name")).and_then(JsonValue::as_str), Some("tar"));
    #[cfg(unix)]
    assert!(json.get("gzip").is_some());
    #[cfg(not(unix))]
    assert!(json.get("gzip").is_none());
    assert_eq!(kvor_home_json(None), JsonValue::Null);
    assert_eq!(kvor_home_json(Some(Path::new("/tmp/kvor\x1b[31m"))), JsonValue::from("/tmp/kvor[31m"));
  }

  #[test]
  fn install_planned_tools_skips_partial_musl_and_fails_when_all_skipped() -> Result<(), Box<dyn std::error::Error>> {
    struct NoopFetcher;
    impl Fetcher for NoopFetcher {
      fn fetch(&self, _url: &str, _dest: &Path) -> Result<(), RegistryError> {
        Err(RegistryError::Fetch("network disabled in unit test".into()))
      }
    }
    let t = Tmp::new()?;
    let kvor = t.0.join("kvor_musl");
    let bin_dir = kvor.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let ruff_spec = kvor_registry::lookup_artifact_for_target(ManagedTool::Ruff, TargetTriple::Aarch64UnknownLinuxMusl)?;
    let payload = b"stub-ruff-musl";
    fs::write(bin_dir.join(ManagedTool::Ruff.exe_name()), payload)?;
    let mut store = kvor_registry::ReceiptStore::default();
    store.tools.insert(
      ManagedTool::Ruff,
      kvor_registry::InstalledRecord {
        version: ruff_spec.version.into(),
        target: ruff_spec.target.into(),
        archive_sha256: ruff_spec.sha256.into(),
        bin_sha256: kvor_registry::to_hex(&kvor_registry::sha256_bytes(payload)),
        installed_at: 1,
      },
    );
    kvor_registry::save_receipts(&kvor, &store)?;

    let report = install_planned_tools(
      &kvor,
      &[ManagedTool::Tvek, ManagedTool::Ruff, ManagedTool::Taplo],
      Some(TargetTriple::Aarch64UnknownLinuxMusl),
      false,
      &NoopFetcher,
    )?;
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].tool, ManagedTool::Ruff);
    assert_eq!(
      report.skipped,
      vec![
        SkippedArtifact {
          tool: ManagedTool::Tvek,
          target: "aarch64-unknown-linux-musl",
          reason: "unsupported_target_libc",
        },
        SkippedArtifact {
          tool: ManagedTool::Taplo,
          target: "aarch64-unknown-linux-musl",
          reason: "unsupported_target_libc",
        },
      ]
    );

    let all_skipped = install_planned_tools(
      &kvor,
      &[ManagedTool::Taplo],
      Some(TargetTriple::X86_64UnknownLinuxMusl),
      false,
      &NoopFetcher,
    );
    assert!(matches!(
      all_skipped,
      Err(RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Taplo, target: "x86_64-unknown-linux-musl" })
    ));
    Ok(())
  }

  #[test]
  fn graph_cli_parsing_and_zero_lsp_export_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    assert!(USAGE.contains("kvor graph build"));
    assert!(USAGE.contains("kvor graph export"));

    let args = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };
    let build = parse_cli(&args(&[
      "graph", "build", "--workspace", "repo", "--scope", "src", "--scope=lib",
      "--max-edge-symbols", "500", "--wait-ready-secs", "240", "--full",
      "--tool-scope", "strict", "--trust-workspace", "--json",
    ]))?;
    assert!(matches!(
      build,
      Cmd::GraphBuild { max_edge_symbols: 500, wait_ready_secs: 240, full: true, force: false, json: true, trust_workspace: true, .. }
    ));

    let forced = parse_cli(&args(&["graph", "build", "--force", "--wait-ready-secs=600"]))?;
    assert!(matches!(
      forced,
      Cmd::GraphBuild { wait_ready_secs: 600, force: true, full: false, json: false, .. }
    ));
    let defaulted = parse_cli(&args(&["graph", "build"]))?;
    assert!(matches!(
      defaulted,
      Cmd::GraphBuild { wait_ready_secs: DEFAULT_GRAPH_BUILD_WAIT_READY_SECS, .. }
    ));

    let export = parse_cli(&args(&[
      "graph", "export", "--format", "dot", "--mode", "impact",
      "--symbol", "alpha", "--hops", "3", "--max-nodes", "42", "--out", "out.dot",
    ]))?;
    assert!(matches!(
      export,
      Cmd::GraphExport {
        format: ExportFormat::Dot,
        mode: ExportMode::Impact,
        hops: 3,
        max_nodes: 42,
        ..
      }
    ));

    assert!(parse_cli(&args(&["graph", "export", "--mode", "ego"])).is_err());
    assert!(parse_cli(&args(&["graph", "export", "--hops", "4"])).is_err());
    assert!(parse_cli(&args(&["graph", "export", "--max-nodes", "2001"])).is_err());
    assert!(parse_cli(&args(&["graph", "build", "--max-edge-symbols", "0"])).is_err());
    assert!(parse_cli(&args(&["graph", "build", "--max-edge-symbols", "50001"])).is_err());
    assert!(parse_cli(&args(&["graph", "build", "--wait-ready-secs", "0"])).is_err());
    assert!(parse_cli(&args(&["graph", "build", "--wait-ready-secs", "601"])).is_err());
    assert!(parse_cli(&args(&["graph", "build", "--wait-ready-secs=abc"])).is_err());
    assert!(USAGE.contains("--wait-ready-secs <1..=600>"));
    assert!(parse_cli(&args(&["graph", "unknown"])).is_err());

    let tmp = Tmp::new()?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws)?;
    let out_file = tmp.0.join("export.mmd");
    let mut g = CodeGraph::new();
    let f = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let _ = g.add_symbol(
      f,
      &kvor_graph::SymbolInput {
        kind: kvor_graph::NodeKind::Function,
        name: "alpha".to_owned(),
        container: None,
        start_line: 1,
        start_col: 1,
        end_line: 2,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    let rendered = export_graph(
      &g,
      &ExportOptions {
        format: ExportFormat::Mermaid,
        mode: ExportMode::Hotspots,
        ..ExportOptions::default()
      },
    )?;
    write_export_file_atomic(&out_file, rendered.as_bytes(), &[])?;
    assert!(fs::read_to_string(&out_file)?.contains("flowchart LR"));
    assert!(write_export_file_atomic(&ws.join(".env"), b"x", &[]).is_err());
    assert!(write_export_file_atomic(&ws.join("."), b"x", &[]).is_err());
    assert!(write_export_file_atomic(&ws.join(".."), b"x", &[]).is_err());
    assert!(write_export_file_atomic(Path::new("C:out.mmd"), b"x", &[]).is_err());
    assert!(write_export_file_atomic(Path::new("d:sub/out.mmd"), b"x", &[]).is_err());
    assert!(write_export_file_atomic(Path::new("C:"), b"x", &[]).is_err());
    assert!(!is_windows_drive_relative(Path::new(r"C:\tmp\out.mmd")));
    assert!(!is_windows_drive_relative(Path::new("C:/tmp/out.mmd")));
    assert!(!is_windows_drive_relative(Path::new("out.mmd")));
    assert!(is_windows_drive_relative(Path::new("C:out.mmd")));
    Ok(())
  }

  #[test]
  fn graph_export_rejects_symlink_ancestors_into_secret_or_state_dirs() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = Tmp::new()?;
    let git_hooks = tmp.0.join(".git").join("hooks");
    let docs_dir = tmp.0.join("docs");
    let state_dir = tmp.0.join("kvor_state");
    fs::create_dir_all(&git_hooks)?;
    fs::create_dir_all(&docs_dir)?;
    fs::create_dir_all(&state_dir)?;
    let canon_state = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&state_dir)?);
    let link_git = docs_dir.join("link_git");
    #[cfg(windows)]
    let made_git = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&link_git)
      .arg(tmp.0.join(".git"))
      .output()
      .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made_git = std::os::unix::fs::symlink(tmp.0.join(".git"), &link_git).is_ok();
    if made_git {
      assert!(write_export_file_atomic(&link_git.join("hooks").join("post-checkout"), b"x", &[]).is_err());
      assert!(write_export_file_atomic(&link_git.join(".").join("config"), b"x", &[]).is_err());
      assert!(!git_hooks.join("post-checkout").exists());
    }
    let link_state = docs_dir.join("link_state");
    #[cfg(windows)]
    let made_state = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&link_state)
      .arg(&state_dir)
      .output()
      .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made_state = std::os::unix::fs::symlink(&state_dir, &link_state).is_ok();
    if made_state {
      assert!(write_export_file_atomic(&link_state.join("out.mmd"), b"x", &[canon_state]).is_err());
      assert!(!state_dir.join("out.mmd").exists());
    }
    Ok(())
  }
}
