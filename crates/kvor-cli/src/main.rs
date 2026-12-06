#![forbid(unsafe_code)]
//! `kvor` zero-dependency CLI (`doctor`, `check`, `mcp`).

use kvor_core::{AllowedRoots, CheckReport, DoctorToolReport, KvorError, WorkspaceSession, is_safe_cli_rel_probe, run_check, run_doctor};
use kvor_json::{JsonValue, obj, to_json_string};
use kvor_mcp::run_stdio_server;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "USAGE:\n    kvor doctor [--json]\n    kvor check <path...> [--workspace <dir>] [--json]\n    kvor mcp [--workspace <dir>] [--allowed-root <dir>...]\n    kvor --version | --help";

#[derive(Debug, PartialEq, Eq)]
enum Cmd { Help, Version, Doctor(bool), Check(Vec<PathBuf>, Option<PathBuf>, bool), Mcp(Option<PathBuf>, Vec<PathBuf>) }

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
  }
}

fn parse_cli(args: &[OsString]) -> Result<Cmd, String> {
  let f = args.first().ok_or("missing subcommand")?.to_str().ok_or("invalid UTF-8")?;
  match f {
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
    assert_eq!(clean_term("a\x1b[31mb\u{202E}c"), "a[31mbc");
    let t = Tmp::new()?;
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
