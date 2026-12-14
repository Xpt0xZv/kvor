#![forbid(unsafe_code)]
//! `kvor` zero-dependency CLI (`doctor`, `check`, `mcp`, `install`, `update`, `list`, `remove`, `stats`, `trust`).

use kvor_core::{AllowedRoots, CheckReport, DEFAULT_MAX_LSP_PROCS, DoctorToolReport, KvorError, MAX_MAX_LSP_PROCS, MIN_MAX_LSP_PROCS, StatsReport, StatsStore, TrustPolicy, TrustRoot, WorkspaceId, WorkspaceSession, add_trusted_root, default_kvor_dir, is_safe_cli_rel_probe, load_store, remove_trusted_root, run_check_with_trust, run_doctor, untrusted_hint};
use kvor_json::{JsonValue, obj, to_json_string};
use kvor_mcp::{McpConfig, run_stdio_server_with_config};
use kvor_registry::{InstallResult, ManagedTool, OsCurlFetcher, RegistryError, RemoveResult, ToolEntry, default_kvor_dir as registry_kvor_dir, install_all, install_tool, list_tools, remove_tool, update_all, update_tool};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "USAGE:\n    kvor doctor [--json]\n    kvor check <path...> [--workspace <dir>] [--max-lsp-procs <1..32>] [--trust-workspace] [--json]\n    kvor mcp [--workspace <dir>] [--allowed-root <dir>...] [--max-lsp-procs <1..32>] [--trust-workspace] [--read-only]\n    kvor install <tool | --all> [--force] [--json]\n    kvor update [<tool>] [--json]\n    kvor list [--json]\n    kvor remove <tool> [--json]\n    kvor stats [--json] [--workspace <dir>] [--reset]\n    kvor trust <dir> | --list | --remove <dir>\n    kvor --version | --help";
/// `kvor check` exit code when every file was skipped because its servers are trust-gated.
const EXIT_ALL_SKIPPED_UNTRUSTED: u8 = 3;

#[derive(Debug, PartialEq, Eq)]
enum TrustCmd { Grant(PathBuf), List, Remove(PathBuf) }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum InstallTarget { All, One(ManagedTool) }

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
  Help,
  Version,
  Doctor(bool),
  Check(Vec<PathBuf>, Option<PathBuf>, usize, bool, bool),
  Mcp(Option<PathBuf>, Vec<PathBuf>, usize, bool, bool),
  Install(InstallTarget, bool, bool),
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
    Cmd::Doctor(json) => {
      let reps = run_doctor();
      if json {
        if write_json_out(&obj([("kvor_version", VERSION.into()), ("tools", JsonValue::Array(reps.iter().map(DoctorToolReport::to_json).collect()))])).is_err() { return ExitCode::from(2); }
      } else { print_doctor(&reps); }
      ExitCode::SUCCESS
    }
    Cmd::Check(paths, ws_opt, max_procs, json, trust_workspace) => {
      let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
      let ws = ws_opt.unwrap_or_else(|| cwd.clone());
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
      let cli_trust = match trust_workspace.then(|| TrustRoot::from_dir(&ws)).transpose() {
        Ok(root) => root,
        Err(e) => { eprintln!("error: --trust-workspace: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
      };
      match run_check_with_trust(&ws, &targets, max_procs, &TrustPolicy::load_default(cli_trust)) {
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
            let _ = write_json_out(&obj([("status", "error".into()), ("code", c.into()), ("message", e.to_string().into())]));
          } else { eprintln!("error: {}", clean_term(&e.to_string())); }
          ExitCode::from(2)
        }
      }
    }
    Cmd::Mcp(ws_opt, roots, max_procs, trust_workspace, read_only) => {
      let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
      let ws = ws_opt.unwrap_or(cwd);
      let allowed = if roots.is_empty() { AllowedRoots::new([&ws]) } else { AllowedRoots::new(&roots) };
      let allowed = match allowed {
        Ok(a) => a,
        Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
      };
      let session = match WorkspaceSession::new(allowed, &ws) {
        Ok(s) => s.with_max_lsp_procs(max_procs).with_read_only(read_only),
        Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
      };
      let session = if trust_workspace {
        match TrustRoot::from_dir(&session.active_workspace()) {
          Ok(root) => session.with_cli_trust(root),
          Err(e) => { eprintln!("error: --trust-workspace: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
        }
      } else { session };
      let session = Arc::new(session);
      let stdin = BufReader::with_capacity(64 * 1024, io::stdin().lock());
      if let Err(e) = run_stdio_server_with_config(stdin, io::stdout().lock(), session, McpConfig { read_only }) {
        eprintln!("error: {}", clean_term(&e.to_string()));
        return ExitCode::from(2);
      }
      ExitCode::SUCCESS
    }
    Cmd::Install(target, force, json) => run_install(target, force, json),
    Cmd::Update(tool, json) => run_update(tool, json),
    Cmd::List(json) => run_list(json),
    Cmd::Remove(tool, json) => run_remove(tool, json),
    Cmd::Stats(json, ws, reset) => run_stats(json, ws.as_deref(), reset),
    Cmd::Trust(trust_cmd) => run_trust(trust_cmd),
  }
}

fn registry_error_code(err: &RegistryError) -> &'static str {
  match err {
    RegistryError::HomeUnavailable => "home_unavailable",
    RegistryError::UnsupportedTarget => "unsupported_target",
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

fn run_install(target: InstallTarget, force: bool, json: bool) -> ExitCode {
  let Some(kvor_dir) = registry_kvor_dir() else {
    return report_registry_error(&RegistryError::HomeUnavailable, json);
  };
  let fetcher = OsCurlFetcher;
  let res = match target {
    InstallTarget::All => install_all(&kvor_dir, force, &fetcher),
    InstallTarget::One(tool) => install_tool(&kvor_dir, tool, force, &fetcher).map(|r| vec![r]),
  };
  match res {
    Ok(results) => emit_install_results(&results, json, "nothing installed"),
    Err(err) => report_registry_error(&err, json),
  }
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
  let Some(kvor_dir) = default_kvor_dir() else { eprintln!("error: HOME/USERPROFILE is unset or not an absolute path"); return ExitCode::from(2); };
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
#[allow(clippy::print_stdout)]
fn grant_trust(kvor_dir: &Path, dir: &Path) -> ExitCode {
  if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
    eprintln!("error: `kvor trust <dir>` must be confirmed interactively (stdin and stderr must be a terminal)");
    return ExitCode::from(2);
  }
  let root = match TrustRoot::from_dir(dir) {
    Ok(r) => r,
    Err(e) => { eprintln!("error: cannot trust {}: {e}", clean_term(&dir.display().to_string())); return ExitCode::from(2); }
  };
  if let Err(e) = load_store(kvor_dir) { eprintln!("error: {e}"); return ExitCode::from(2); }
  eprintln!("Workspace: {}", clean_term(&root.as_path().display().to_string()));
  eprintln!("Trust-gated LSPs (rust-analyzer, typescript-language-server, svelteserver, astro-ls) will run here and may execute repository build scripts, proc-macros, or plugins.");
  eprint!("Trust this workspace? [y/N] ");
  let mut answer = String::new();
  if io::stdin().lock().take(64).read_line(&mut answer).is_err() || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
    eprintln!("not trusted; nothing changed");
    return ExitCode::from(1);
  }
  match add_trusted_root(kvor_dir, &root) {
    Ok(true) => { println!("trusted: {}", clean_term(&root.as_path().display().to_string())); ExitCode::SUCCESS }
    Ok(false) => { println!("already trusted: {}", clean_term(&root.as_path().display().to_string())); ExitCode::SUCCESS }
    Err(e) => { eprintln!("error: {e}"); ExitCode::from(2) }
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

fn parse_max_lsp_procs(raw: &str) -> Result<usize, String> {
  let val = raw.parse::<usize>().map_err(|_| format!("invalid --max-lsp-procs `{raw}`"))?;
  (MIN_MAX_LSP_PROCS..=MAX_MAX_LSP_PROCS).contains(&val).then_some(val).ok_or_else(|| format!("--max-lsp-procs `{val}` out of range"))
}

fn parse_cli(args: &[OsString]) -> Result<Cmd, String> {
  let subcmd = args.first().ok_or("missing subcommand")?.to_str().ok_or("invalid UTF-8")?;
  match subcmd {
    "-h" | "--help" | "help" => Ok(Cmd::Help),
    "-V" | "-v" | "--version" | "version" => Ok(Cmd::Version),
    "doctor" => {
      let mut json = false;
      for a in &args[1..] {
        match a.to_str().unwrap_or("") { "--json" => json = true, "-h" | "--help" => return Ok(Cmd::Help), x => return Err(format!("unknown flag `{x}`")) }
      }
      Ok(Cmd::Doctor(json))
    }
    "check" => {
      let (mut paths, mut ws, mut max_procs, mut json, mut raw_only, mut i) = (Vec::new(), None, DEFAULT_MAX_LSP_PROCS, false, false, 1);
      let mut trust_workspace = false;
      while i < args.len() {
        if !raw_only && let Some(s) = args[i].to_str() {
          match s {
            "--" => { raw_only = true; i += 1; continue; }
            "-h" | "--help" => return Ok(Cmd::Help),
            "--json" => { json = true; i += 1; continue; }
            "--trust-workspace" => { trust_workspace = true; i += 1; continue; }
            "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; continue; }
            "--max-lsp-procs" => { max_procs = parse_max_lsp_procs(args.get(i + 1).ok_or("missing --max-lsp-procs")?.to_str().ok_or("invalid UTF-8")?)?; i += 2; continue; }
            _ if s.starts_with("--workspace=") => {
              let d = &s["--workspace=".len()..];
              if d.is_empty() { return Err("empty --workspace=".into()); }
              ws = Some(PathBuf::from(d)); i += 1; continue;
            }
            _ if s.starts_with("--max-lsp-procs=") => { max_procs = parse_max_lsp_procs(&s["--max-lsp-procs=".len()..])?; i += 1; continue; }
            _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
            _ => {}
          }
        }
        paths.push(PathBuf::from(&args[i])); i += 1;
      }
      if paths.is_empty() { Err("`kvor check` requires <path...>".into()) } else { Ok(Cmd::Check(paths, ws, max_procs, json, trust_workspace)) }
    }
    "mcp" => {
      let (mut ws, mut roots, mut max_procs, mut trust_workspace, mut read_only, mut i) = (None, Vec::new(), DEFAULT_MAX_LSP_PROCS, false, false, 1);
      while i < args.len() {
        let s = args[i].to_str().ok_or("invalid UTF-8")?;
        match s {
          "-h" | "--help" => return Ok(Cmd::Help),
          "--trust-workspace" => { trust_workspace = true; i += 1; }
          "--read-only" => { read_only = true; i += 1; }
          "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
          "--allowed-root" | "--allowed-roots" => { roots.push(PathBuf::from(args.get(i + 1).ok_or("missing --allowed-root dir")?)); i += 2; }
          "--max-lsp-procs" => { max_procs = parse_max_lsp_procs(args.get(i + 1).ok_or("missing --max-lsp-procs")?.to_str().ok_or("invalid UTF-8")?)?; i += 2; }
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
          _ if s.starts_with("--max-lsp-procs=") => { max_procs = parse_max_lsp_procs(&s["--max-lsp-procs=".len()..])?; i += 1; }
          _ => return Err(format!("unknown argument `{s}`")),
        }
      }
      Ok(Cmd::Mcp(ws, roots, max_procs, trust_workspace, read_only))
    }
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
  let (mut target, mut force, mut json) = (None, false, false);
  for a in args {
    let s = a.to_str().ok_or("invalid UTF-8")?;
    match s {
      "-h" | "--help" => return Ok(Cmd::Help),
      "--force" => force = true,
      "--json" => json = true,
      "--all" => {
        if target.is_some() { return Err("cannot combine `--all` with another target".into()); }
        target = Some(InstallTarget::All);
      }
      _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
      _ => {
        if target.is_some() { return Err(format!("unexpected argument `{s}`")); }
        target = Some(InstallTarget::One(parse_managed_tool(s)?));
      }
    }
  }
  target.map(|t| Cmd::Install(t, force, json)).ok_or_else(|| "`kvor install` requires <tool> or --all".into())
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
fn print_doctor(reps: &[DoctorToolReport]) {
  println!("kvor {VERSION} toolchain:");
  for r in reps {
    if r.installed {
      let args_lbl = if r.lsp_args.is_empty() { r.tool.bin_name().to_owned() } else { format!("{} {}", r.tool.bin_name(), r.lsp_args.join(" ")) };
      println!("  [ok]      {:<26} {:<14} ({}) [{} -> {}] {}", r.tool.bin_name(), clean_term(r.version.as_deref().unwrap_or("?")), r.languages, r.source.map_or("?", |s| s.as_str()), args_lbl, clean_term(&r.executable.as_ref().map_or_else(String::new, |p| p.display().to_string())));
    } else {
      println!("  [missing] {:<26} not installed  ({})", r.tool.bin_name(), r.languages);
    }
  }
}

#[allow(clippy::print_stdout)]
fn print_check(rep: &CheckReport) {
  for d in &rep.diagnostics { println!("{}:{}:{}: {}: {} ({})", clean_term(&d.file), d.line, d.column, d.severity.as_str(), clean_term(&d.message), clean_term(&d.source)); }
  println!("checked {} file(s): {} error(s), {} warning(s)", rep.checked_files, rep.error_count, rep.warning_count);
  if !rep.skipped_untrusted.is_empty() {
    println!("skipped {} file(s); untrusted workspace for: {}", rep.skipped_files, rep.skipped_untrusted.join(", "));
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
  fn cli_and_live_tvek_smoke() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(parse_cli(&["doctor".into(), "--json".into()])?, Cmd::Doctor(true));
    assert_eq!(parse_cli(&["check".into(), "a.py".into(), "--max-lsp-procs=1".into()])?, Cmd::Check(vec!["a.py".into()], None, 1, false, false));
    assert_eq!(parse_cli(&["mcp".into(), "--max-lsp-procs".into(), "32".into()])?, Cmd::Mcp(None, Vec::new(), 32, false, false));
    assert_eq!(parse_cli(&["check".into(), "a.py".into(), "--trust-workspace".into()])?, Cmd::Check(vec!["a.py".into()], None, DEFAULT_MAX_LSP_PROCS, false, true));
    assert_eq!(parse_cli(&["mcp".into(), "--trust-workspace".into()])?, Cmd::Mcp(None, Vec::new(), DEFAULT_MAX_LSP_PROCS, true, false));
    assert_eq!(parse_cli(&["mcp".into(), "--read-only".into()])?, Cmd::Mcp(None, Vec::new(), DEFAULT_MAX_LSP_PROCS, false, true));
    assert_eq!(parse_cli(&["trust".into(), "repo".into()])?, Cmd::Trust(TrustCmd::Grant("repo".into())));
    assert_eq!(parse_cli(&["trust".into(), "--list".into()])?, Cmd::Trust(TrustCmd::List));
    assert_eq!(parse_cli(&["trust".into(), "--remove".into(), "repo".into()])?, Cmd::Trust(TrustCmd::Remove("repo".into())));
    for bad in [&["trust"][..], &["trust", "--yes", "repo"], &["trust", "repo", "--yes"], &["trust", "a", "b"], &["trust", "--remove"], &["trust", "--list", "x"]] {
      assert!(parse_cli(&bad.iter().map(OsString::from).collect::<Vec<_>>()).is_err(), "accepted {bad:?}");
    }
    assert_eq!(parse_cli(&["install".into(), "ruff".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Ruff), false, false));
    assert_eq!(parse_cli(&["install".into(), "biome".into()])?, Cmd::Install(InstallTarget::One(ManagedTool::Biome), false, false));
    assert_eq!(parse_cli(&["update".into(), "taplo".into()])?, Cmd::Update(Some(ManagedTool::Taplo), false));
    assert_eq!(parse_cli(&["install".into(), "--all".into(), "--force".into(), "--json".into()])?, Cmd::Install(InstallTarget::All, true, true));
    assert_eq!(parse_cli(&["update".into()])?, Cmd::Update(None, false));
    assert_eq!(parse_cli(&["update".into(), "ty".into(), "--json".into()])?, Cmd::Update(Some(ManagedTool::Ty), true));
    assert_eq!(parse_cli(&["list".into(), "--json".into()])?, Cmd::List(true));
    assert_eq!(parse_cli(&["remove".into(), "svol".into(), "--json".into()])?, Cmd::Remove(ManagedTool::Svol, true));
    assert!(USAGE.contains("kvor install") && USAGE.contains("kvor update") && USAGE.contains("kvor list") && USAGE.contains("kvor remove"));
    for bad in [
      &["install"][..],
      &["install", "rust-analyzer"],
      &["install", "--all", "ruff"],
      &["install", "ruff", "ty"],
      &["install", "--unknown"],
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
}
