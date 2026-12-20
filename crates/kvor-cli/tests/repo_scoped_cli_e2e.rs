#![forbid(unsafe_code)]
//! End-to-end Slice 2 CLI QA: repo-scoped `kvor check`, `install --for-workspace` / `--lang`,
//! `doctor --workspace`, flag validation, and relocated `KVOR_HOME` confinement.

use kvor_json::{JsonValue, parse_json_bytes};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s2-cli-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(path.join("home"))?;
    Ok(Self(path))
  }

  fn home(&self) -> PathBuf {
    self.0.join("home")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

const MOCK_LSP_SRC: &str = r##"
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

fn rd(r: &mut impl BufRead) -> Option<String> {
  let mut n = 0usize;
  loop {
    let mut l = String::new();
    if r.read_line(&mut l).ok()? == 0 { return None; }
    if l.trim().is_empty() { break; }
    if let Some(v) = l.trim().strip_prefix("Content-Length:") { n = v.trim().parse().ok()?; }
  }
  let mut b = vec![0u8; n];
  r.read_exact(&mut b).ok()?;
  String::from_utf8(b).ok()
}

fn wr(w: &mut impl Write, s: &str) {
  let _ = write!(w, "Content-Length: {}\r\n\r\n{s}", s.len());
  let _ = w.flush();
}

fn ok(w: &mut impl Write, req: &str, result: &str) {
  let id: u64 = req
    .find("\"id\":")
    .and_then(|p| req[p + 5..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok())
    .unwrap_or(1);
  wr(w, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}"));
}

fn main() {
  let bin = std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned())).unwrap_or_default();
  if std::env::args().nth(1).as_deref() == Some("--version") {
    println!("{bin} 0.0.1-mock");
    return;
  }
  if let Some(dir) = std::env::var_os("KVOR_QA_S2_LOG_DIR").map(PathBuf::from) {
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(dir.join("spawns.log")) {
      let _ = writeln!(f, "{bin}");
    }
  }
  let mut si = BufReader::new(io::stdin());
  let mut so = io::stdout();
  let init_req = rd(&mut si).unwrap_or_default();
  ok(&mut so, &init_req, r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#);
  while let Some(msg) = rd(&mut si) {
    if msg.contains("\"textDocument/diagnostic\"") {
      ok(&mut so, &msg, r#"{"kind":"full","items":[]}"#);
    } else if msg.contains("\"shutdown\"") {
      ok(&mut so, &msg, "null");
      break;
    }
  }
}
"##;

fn compile_mock(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("mock_lsp.rs");
  let exe = dir.join(if cfg!(windows) { "mock_lsp.exe" } else { "mock_lsp" });
  fs::write(&src, MOCK_LSP_SRC)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(exe)
}

fn install_mock_tool(mock_exe: &Path, bin_dir: &Path, name: &str) -> TestResult {
  fs::create_dir_all(bin_dir)?;
  let dst = bin_dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() });
  fs::copy(mock_exe, &dst)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
  }
  Ok(())
}

fn str_array(val: &JsonValue, key: &str) -> Vec<String> {
  val
    .get(key)
    .and_then(JsonValue::as_array)
    .map(|a| a.iter().filter_map(JsonValue::as_str).map(str::to_owned).collect())
    .unwrap_or_default()
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_repo_scoped_check_rust_and_go_with_absent_unrelated_tools() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("check")?;
  let mock_exe = compile_mock(&tmp.0)?;
  let home = tmp.home();

  // 1. Rust repo with stray .py, .svg, .js; ONLY rust-analyzer exists on PATH.
  let rust_bin = tmp.0.join("rust_path");
  install_mock_tool(&mock_exe, &rust_bin, "rust-analyzer")?;
  let rust_ws = tmp.0.join("rust_repo");
  fs::create_dir_all(rust_ws.join("src"))?;
  fs::create_dir_all(rust_ws.join("scripts"))?;
  fs::create_dir_all(rust_ws.join("docs"))?;
  fs::create_dir_all(rust_ws.join("web"))?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;
  fs::write(rust_ws.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n")?;
  fs::write(rust_ws.join("scripts/bench.py"), "x = 1\n")?;
  fs::write(rust_ws.join("docs/logo.svg"), "<svg/>\n")?;
  fs::write(rust_ws.join("web/app.js"), "export const a = 1;\n")?;
  let log_dir = tmp.0.join("rust_logs");

  // Untrusted `kvor check . --json` exits 3 (all active code files trust-skipped; stray files in skipped_inactive_files).
  let ut = Command::new(bin)
    .current_dir(&rust_ws)
    .env("PATH", &rust_bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("KVOR_QA_S2_LOG_DIR", &log_dir)
    .args(["check", ".", "--json"])
    .output()?;
  assert_eq!(ut.status.code(), Some(3), "stdout={} stderr={}", String::from_utf8_lossy(&ut.stdout), String::from_utf8_lossy(&ut.stderr));
  let ut_j = parse_json_bytes(&ut.stdout)?;
  assert_eq!(ut_j.get("checked_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(ut_j.get("skipped_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(str_array(&ut_j, "skipped_untrusted"), vec!["rust-analyzer"]);
  assert_eq!(ut_j.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(4));
  assert!(!log_dir.join("spawns.log").exists());

  // Trusted `kvor check . --trust-workspace --json` exits 0 even though taplo/ruff/ty/svol/biome are absent!
  let tr = Command::new(bin)
    .current_dir(&rust_ws)
    .env("PATH", &rust_bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("KVOR_QA_S2_LOG_DIR", &log_dir)
    .args(["check", ".", "--trust-workspace", "--json"])
    .output()?;
  assert_eq!(tr.status.code(), Some(0), "stdout={} stderr={}", String::from_utf8_lossy(&tr.stdout), String::from_utf8_lossy(&tr.stderr));
  let tr_j = parse_json_bytes(&tr.stdout)?;
  assert_eq!(tr_j.get("checked_files").and_then(JsonValue::as_u64), Some(1));
  assert!(tr_j.get("skipped_files").is_none());
  assert_eq!(tr_j.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(4));
  assert_eq!(fs::read_to_string(log_dir.join("spawns.log"))?.trim(), "rust-analyzer");

  // Single-file check on stray scripts/bench.py returns exit 0 with stack_inactive & 0 spawns.
  let _ = fs::remove_file(log_dir.join("spawns.log"));
  let py_one = Command::new(bin)
    .current_dir(&rust_ws)
    .env("PATH", &rust_bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("KVOR_QA_S2_LOG_DIR", &log_dir)
    .args(["check", "scripts/bench.py", "--json"])
    .output()?;
  assert_eq!(py_one.status.code(), Some(0));
  let py_j = parse_json_bytes(&py_one.stdout)?;
  assert_eq!(py_j.get("checked_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(py_j.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(str_array(&py_j, "inactive_stacks"), vec!["python"]);
  assert_eq!(str_array(&py_j, "active_stacks"), vec!["rust"]);
  assert!(!log_dir.join("spawns.log").exists());

  // Single-file check on active companion Cargo.toml when taplo is missing fails cleanly (exit 2, tool_not_installed).
  let toml_one = Command::new(bin)
    .current_dir(&rust_ws)
    .env("PATH", &rust_bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .args(["check", "Cargo.toml", "--json"])
    .output()?;
  assert_eq!(toml_one.status.code(), Some(2));
  let toml_j = parse_json_bytes(&toml_one.stdout)?;
  assert_eq!(toml_j.get("code").and_then(JsonValue::as_str), Some("tool_not_installed"));

  // 2. Pure Go repo + stray .py / .svg with ONLY gopls on PATH.
  let go_bin = tmp.0.join("go_path");
  install_mock_tool(&mock_exe, &go_bin, "gopls")?;
  let go_ws = tmp.0.join("go_repo");
  fs::create_dir_all(go_ws.join("scripts"))?;
  fs::write(go_ws.join("go.mod"), "module example.com/g\n\ngo 1.24\n")?;
  fs::write(go_ws.join("main.go"), "package main\nfunc main() {}\n")?;
  fs::write(go_ws.join("scripts/x.py"), "x = 1\n")?;
  fs::write(go_ws.join("logo.svg"), "<svg/>\n")?;
  let go_log = tmp.0.join("go_logs");

  let go_out = Command::new(bin)
    .current_dir(&go_ws)
    .env("PATH", &go_bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("KVOR_QA_S2_LOG_DIR", &go_log)
    .args(["check", ".", "--json"])
    .output()?;
  assert_eq!(go_out.status.code(), Some(0));
  let go_j = parse_json_bytes(&go_out.stdout)?;
  assert_eq!(go_j.get("checked_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(go_j.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(fs::read_to_string(go_log.join("spawns.log"))?.trim(), "gopls");

  // 3. Markerless dir under --tool-scope strict suppresses standalone .py cleanly even with empty PATH.
  let ml_ws = tmp.0.join("markerless");
  fs::create_dir_all(&ml_ws)?;
  fs::write(ml_ws.join("a.py"), "x = 1\n")?;
  let strict_out = Command::new(bin)
    .current_dir(&ml_ws)
    .env("PATH", "")
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .args(["check", ".", "--tool-scope", "strict", "--json"])
    .output()?;
  assert_eq!(strict_out.status.code(), Some(0));
  let strict_j = parse_json_bytes(&strict_out.stdout)?;
  assert_eq!(strict_j.get("checked_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(strict_j.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(1));
  Ok(())
}

#[test]
fn cli_flag_validation_rejects_invalid_and_conflicting_args() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("cli-flags")?;
  let home = tmp.home();

  let too_many = "rust,".repeat(33);
  let too_long = "a".repeat(513);
  for bad_args in [
    vec!["check", "a.py", "--tool-scope", "bogus"],
    vec!["check", "a.py", "--tool-scope", "auto", "--tool-scope", "all"],
    vec!["check", "a.py", "--lang", "cobol"],
    vec!["check", "a.py", "--lang", "rust,"],
    vec!["check", "a.py", "--lang", &too_many],
    vec!["check", "a.py", "--lang", &too_long],
    vec!["check", "a.py", "--tools", "Ruff"],
    vec!["check", "a.py", "--exclude-tools", "bogus"],
    vec!["check", "a.py", "--tools", "ruff", "--exclude-tools", "ruff"],
    vec!["doctor", "--tool-scope=all"],
    vec!["doctor", "--lang", "rust"],
    vec!["install", "--for-workspace", "x", "--all"],
    vec!["install", "--lang", "rust", "--all"],
  ] {
    let out = Command::new(bin)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .args(&bad_args)
      .output()?;
    assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
  }
  Ok(())
}

#[test]
fn cli_install_dry_run_and_doctor_workspace() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("cli-plan")?;
  let home = tmp.home();
  let rust_ws = tmp.0.join("rust_ws");
  let empty_ws = tmp.0.join("empty_ws");
  fs::create_dir_all(&rust_ws)?;
  fs::create_dir_all(&empty_ws)?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;

  // 1. `kvor install --for-workspace <empty> --dry-run --json`: 0 network, 0 filesystem writes (~/.kvor not created).
  let empty_inst = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .args(["install", "--for-workspace"])
    .arg(&empty_ws)
    .args(["--dry-run", "--json"])
    .output()?;
  assert_eq!(empty_inst.status.code(), Some(0));
  let ej = parse_json_bytes(&empty_inst.stdout)?;
  assert_eq!(ej.get("dry_run").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(str_array(&ej, "detected_stacks"), Vec::<String>::new());
  assert_eq!(str_array(&ej, "planned_managed"), Vec::<String>::new());
  assert_eq!(ej.get("external_tools").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));
  assert!(!home.join(".kvor").exists(), "--dry-run must not create ~/.kvor");

  // 3. `kvor install --for-workspace <rust> --dry-run --json`: plans only taplo + external rust-analyzer.
  let rust_inst = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .args(["install", "--for-workspace"])
    .arg(&rust_ws)
    .args(["--dry-run", "--json"])
    .output()?;
  assert_eq!(rust_inst.status.code(), Some(0));
  let rj = parse_json_bytes(&rust_inst.stdout)?;
  assert_eq!(rj.get("dry_run").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(str_array(&rj, "detected_stacks"), vec!["rust"]);
  assert_eq!(str_array(&rj, "planned_managed"), vec!["taplo"]);
  let ext_arr = rj.get("external_tools").and_then(JsonValue::as_array).ok_or("external_tools")?;
  assert_eq!(ext_arr.len(), 1);
  assert_eq!(ext_arr[0].get("tool").and_then(JsonValue::as_str), Some("rust-analyzer"));
  assert_eq!(ext_arr[0].get("installed").and_then(JsonValue::as_bool), Some(false));
  assert!(!home.join(".kvor").exists(), "--dry-run must not create ~/.kvor");

  // 4. `kvor install --lang go --dry-run --json` & `--lang python --dry-run --json`
  let go_inst = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["install", "--lang", "go", "--dry-run", "--json"])
    .output()?;
  assert_eq!(go_inst.status.code(), Some(0));
  let gj = parse_json_bytes(&go_inst.stdout)?;
  assert_eq!(str_array(&gj, "planned_managed"), Vec::<String>::new());
  let go_ext = gj.get("external_tools").and_then(JsonValue::as_array).ok_or("go external")?;
  assert_eq!(go_ext.len(), 1);
  assert_eq!(go_ext[0].get("tool").and_then(JsonValue::as_str), Some("gopls"));

  let py_inst = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .args(["install", "--lang", "python", "--dry-run", "--json"])
    .output()?;
  assert_eq!(py_inst.status.code(), Some(0));
  let pj = parse_json_bytes(&py_inst.stdout)?;
  assert_eq!(str_array(&pj, "planned_managed"), vec!["ruff", "ty"]);
  Ok(())
}

#[test]
fn cli_doctor_workspace_and_relocated_kvor_home() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("cli-doc")?;
  let home = tmp.home();
  let rust_ws = tmp.0.join("rust_ws");
  let relocated_kvor = tmp.0.join("relocated_kvor");
  fs::create_dir_all(&rust_ws)?;
  fs::create_dir_all(&relocated_kvor)?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;

  // 1. `kvor doctor --workspace <rust> --json` vs plain `kvor doctor --json`
  let doc_ws = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["doctor", "--workspace"])
    .arg(&rust_ws)
    .arg("--json")
    .output()?;
  assert_eq!(doc_ws.status.code(), Some(0));
  let dwj = parse_json_bytes(&doc_ws.stdout)?;
  assert_eq!(str_array(&dwj, "detected_stacks"), vec!["rust"]);
  assert_eq!(dwj.get("tool_scope").and_then(JsonValue::as_str), Some("auto"));
  let doc_tools = dwj.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
  let active_set: BTreeSet<String> = doc_tools
    .iter()
    .filter(|t| t.get("workspace_active").and_then(JsonValue::as_bool) == Some(true))
    .filter_map(|t| t.get("tool").and_then(JsonValue::as_str).map(str::to_owned))
    .collect();
  assert_eq!(active_set, ["rust-analyzer".to_owned(), "taplo".to_owned()].into_iter().collect());

  let doc_plain = Command::new(bin)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["doctor", "--json"])
    .output()?;
  assert_eq!(doc_plain.status.code(), Some(0));
  let dpj = parse_json_bytes(&doc_plain.stdout)?;
  for t in dpj.get("tools").and_then(JsonValue::as_array).ok_or("plain tools")? {
    assert!(t.get("workspace_active").is_none(), "plain doctor --json must omit workspace_active");
  }

  // 6. Relocated KVOR_HOME rejected by `doctor --workspace` and `install --for-workspace`.
  for cmd_args in [
    vec!["doctor", "--workspace"],
    vec!["install", "--for-workspace"],
  ] {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", &home)
      .env("USERPROFILE", &home)
      .env("KVOR_HOME", &relocated_kvor)
      .args(&cmd_args)
      .arg(&relocated_kvor);
    if cmd_args[0] == "install" {
      cmd.arg("--dry-run");
    }
    cmd.arg("--json");
    let out = cmd.output()?;
    assert_eq!(out.status.code(), Some(2), "relocated KVOR_HOME must be rejected for {cmd_args:?}");
  }
  Ok(())
}
