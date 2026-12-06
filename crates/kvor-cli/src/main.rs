#![forbid(unsafe_code)]
//! `kvor` zero-dependency CLI (`doctor`, `check`, `mcp`).

use kvor_core::{AllowedRoots, CheckReport, DoctorToolReport, KvorError, StatsReport, StatsStore, WorkspaceId, WorkspaceSession, is_safe_cli_rel_probe, run_check, run_doctor};
use kvor_json::{JsonValue, obj, to_json_string};
use kvor_mcp::run_stdio_server;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "USAGE:\n    kvor doctor [--json]\n    kvor check <path...> [--workspace <dir>] [--json]\n    kvor mcp [--workspace <dir>] [--allowed-root <dir>...]\n    kvor stats [--json] [--workspace <dir>] [--reset]\n    kvor --version | --help";

#[derive(Debug, PartialEq, Eq)]
enum Cmd { Help, Version, Doctor(bool), Check(Vec<PathBuf>, Option<PathBuf>, bool), Mcp(Option<PathBuf>, Vec<PathBuf>), Stats(bool, Option<PathBuf>, bool) }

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
    Cmd::Check(paths, ws_opt, json) => {
      let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
      let ws = ws_opt.unwrap_or_else(|| cwd.clone());
      let targets: Vec<PathBuf> = paths.into_iter().map(|p| {
        if is_safe_cli_rel_probe(&p) {
          if fs::symlink_metadata(ws.join(&p)).is_ok() { return p; }
          let from_cwd = cwd.join(&p);
          if cwd != ws && fs::symlink_metadata(&from_cwd).is_ok() {
            if let (Ok(wc), Ok(fc)) = (fs::canonicalize(&ws), fs::canonicalize(&from_cwd)) {
              if fc.starts_with(&wc) { return from_cwd; }
            }
          }
        }
        p
      }).collect();
      match run_check(&ws, &targets) {
        Ok(rep) => {
          if json { if write_json_out(&rep.to_json()).is_err() { return ExitCode::from(2); } } else { print_check(&rep); }
          if rep.error_count > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS }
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
    Cmd::Mcp(ws_opt, roots) => {
      let Ok(cwd) = std::env::current_dir() else { eprintln!("error: CWD failed"); return ExitCode::from(2); };
      let ws = ws_opt.unwrap_or(cwd);
      let allowed = if roots.is_empty() { AllowedRoots::new([&ws]) } else { AllowedRoots::new(&roots) };
      let allowed = match allowed {
        Ok(a) => a,
        Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
      };
      let session = match WorkspaceSession::new(allowed, &ws) {
        Ok(s) => Arc::new(s),
        Err(e) => { eprintln!("error: {}", clean_term(&e.to_string())); return ExitCode::from(2); }
      };
      let stdin = BufReader::with_capacity(64 * 1024, io::stdin().lock());
      if let Err(e) = run_stdio_server(stdin, io::stdout().lock(), session) {
        eprintln!("error: {}", clean_term(&e.to_string()));
        return ExitCode::from(2);
      }
      ExitCode::SUCCESS
    }
    Cmd::Stats(json, ws, reset) => run_stats(json, ws.as_deref(), reset),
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
      let (mut paths, mut ws, mut json, mut raw_only, mut i) = (Vec::new(), None, false, false, 1);
      while i < args.len() {
        if !raw_only {
          if let Some(s) = args[i].to_str() {
            match s {
              "--" => { raw_only = true; i += 1; continue; }
              "-h" | "--help" => return Ok(Cmd::Help),
              "--json" => { json = true; i += 1; continue; }
              "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; continue; }
              _ if s.starts_with("--workspace=") => {
                let d = &s["--workspace=".len()..];
                if d.is_empty() { return Err("empty --workspace=".into()); }
                ws = Some(PathBuf::from(d)); i += 1; continue;
              }
              _ if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
              _ => {}
            }
          }
        }
        paths.push(PathBuf::from(&args[i])); i += 1;
      }
      if paths.is_empty() { Err("`kvor check` requires <path...>".into()) } else { Ok(Cmd::Check(paths, ws, json)) }
    }
    "mcp" => {
      let (mut ws, mut roots, mut i) = (None, Vec::new(), 1);
      while i < args.len() {
        let s = args[i].to_str().ok_or("invalid UTF-8")?;
        match s {
          "-h" | "--help" => return Ok(Cmd::Help),
          "--workspace" => { ws = Some(PathBuf::from(args.get(i + 1).ok_or("missing --workspace dir")?)); i += 2; }
          "--allowed-root" | "--allowed-roots" => { roots.push(PathBuf::from(args.get(i + 1).ok_or("missing --allowed-root dir")?)); i += 2; }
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
          _ => return Err(format!("unknown argument `{s}`")),
        }
      }
      Ok(Cmd::Mcp(ws, roots))
    }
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
    x => Err(format!("unknown subcommand `{x}`")),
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
      println!("  [ok]      {:<6} {:<14} ({}) [{} -> {} server] {}", r.tool.bin_name(), clean_term(r.version.as_deref().unwrap_or("?")), r.languages, r.source.map_or("?", |s| s.as_str()), r.tool.bin_name(), clean_term(&r.executable.as_ref().map_or_else(String::new, |p| p.display().to_string())));
    } else {
      println!("  [missing] {:<6} not installed  ({})", r.tool.bin_name(), r.languages);
    }
  }
}

#[allow(clippy::print_stdout)]
fn print_check(rep: &CheckReport) {
  for d in &rep.diagnostics { println!("{}:{}:{}: {}: {} ({})", clean_term(&d.file), d.line, d.column, d.severity.as_str(), clean_term(&d.message), clean_term(&d.source)); }
  println!("checked {} file(s): {} error(s), {} warning(s)", rep.checked_files, rep.error_count, rep.warning_count);
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_core::{PathError, ToolId, resolve_tool};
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
    assert!(parse_cli(&["stats".into(), "--json".into(), "--workspace=d".into()])? == Cmd::Stats(true, Some("d".into()), false) && parse_cli(&["stats".into(), "--reset".into()]).is_ok() && parse_cli(&["stats".into(), "--reset".into(), "--workspace=d".into()]).is_err());
    assert_eq!(clean_term("a\x1b[31mb\u{202E}c"), "a[31mbc");
    let t = Tmp::new()?;
    let st = StatsStore::new(t.0.join("st"))?;
    assert!(fmt_stats(&st.query(None)?).contains("Calls: 0"));
    assert!(fmt_stats(&st.query(Some(&WorkspaceId { leaf: "w".into(), hash: "abc".into() }))?).contains("w#abc"));
    let (ok_f, bad_f, env_f, xml_f) = (t.0.join("ok.json"), t.0.join("bad.json"), t.0.join(".env"), t.0.join("a.xml"));
    fs::write(&ok_f, "{\"ok\": true}\n")?; fs::write(&bad_f, "{\"bad\": }\n")?; fs::write(&env_f, "K=1\n")?;
    assert_eq!(run_doctor().len(), 4);
    assert!(matches!(run_check(&t.0, &[env_f]), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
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
