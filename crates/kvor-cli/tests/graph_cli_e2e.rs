#![forbid(unsafe_code)]

use kvor_core::{WorkspaceId, strip_windows_verbatim_prefix};
use kvor_graph::snapshot_path;
use kvor_json::{JsonValue, parse_json_bytes};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-graph-cli-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(path.join("home"))?;
    fs::create_dir_all(path.join("kvor"))?;
    Ok(Self(path))
  }

  fn home(&self) -> PathBuf {
    self.0.join("home")
  }

  fn kvor_home(&self) -> PathBuf {
    self.0.join("kvor")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

const MOCK_RA_SRC: &str = r#"
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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

fn wr(w: &Arc<Mutex<io::Stdout>>, s: &str) {
  let mut guard = w.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
  let _ = write!(guard, "Content-Length: {}\r\n\r\n{s}", s.len());
  let _ = guard.flush();
}

fn append_log(path: &Option<PathBuf>, line: &str) {
  if let Some(p) = path {
    if let Some(parent) = p.parent() { let _ = fs::create_dir_all(parent); }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
      let _ = writeln!(f, "{line}");
    }
  }
}

fn extract_id(req: &str) -> u64 {
  req.find("\"id\":")
    .and_then(|p| req[p + 5..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok())
    .unwrap_or(1)
}

fn extract_str<'a>(json: &'a str, key: &str) -> &'a str {
  let needle = format!("\"{key}\":\"");
  let Some(pos) = json.find(&needle) else { return ""; };
  let rest = &json[pos + needle.len()..];
  rest.split('"').next().unwrap_or("")
}

fn main() {
  if std::env::args().skip(1).next().as_deref() == Some("--version") {
    println!("rust-analyzer 0.0.1-mock");
    return;
  }
  let log_file = std::env::var_os("KVOR_QA_GRAPH_LOG").map(PathBuf::from);
  let early_ch_log = std::env::var_os("KVOR_QA_CH_BEFORE_READY_LOG").map(PathBuf::from);
  let bg_mode = std::env::var("KVOR_QA_BG_MODE").unwrap_or_default();
  let uri_a = std::env::var("KVOR_QA_URI_A").unwrap_or_default();
  let uri_b = std::env::var("KVOR_QA_URI_B").unwrap_or_default();
  let mut si = BufReader::new(io::stdin());
  let so = Arc::new(Mutex::new(io::stdout()));
  let mut did_log_init = false;
  let mut started_bg = false;
  let bg_ready = Arc::new(AtomicBool::new(bg_mode.is_empty()));

  while let Some(req) = rd(&mut si) {
    let method = extract_str(&req, "method");
    let id = extract_id(&req);
    if !did_log_init && method == "initialize" {
      did_log_init = true;
      append_log(&log_file, "SPAWNED");
      wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"capabilities\":{{\"positionEncoding\":\"utf-8\",\"documentSymbolProvider\":true,\"callHierarchyProvider\":true,\"referencesProvider\":true}}}}}}"));
    } else if method == "initialized" {
      if !bg_mode.is_empty() && !started_bg {
        started_bg = true;
        wr(&so, "{\"jsonrpc\":\"2.0\",\"method\":\"$/progress\",\"params\":{\"token\":\"ra-idx\",\"value\":{\"kind\":\"begin\",\"title\":\"Indexing\"}}}");
        if let Some(ms_str) = bg_mode.strip_prefix("delay_ms:") {
          if let Ok(ms) = ms_str.parse::<u64>() {
            let so_bg = Arc::clone(&so);
            let ready_bg = Arc::clone(&bg_ready);
            thread::spawn(move || {
              thread::sleep(Duration::from_millis(ms));
              ready_bg.store(true, Ordering::SeqCst);
              wr(&so_bg, "{\"jsonrpc\":\"2.0\",\"method\":\"$/progress\",\"params\":{\"token\":\"ra-idx\",\"value\":{\"kind\":\"end\"}}}");
            });
          }
        }
      }
    } else if method == "textDocument/documentSymbol" {
      let doc = extract_str(&req, "uri");
      let name = if doc.ends_with("/a.rs") { "caller" } else { "target" };
      let end_line = if doc.ends_with("/a.rs") { 2 } else { 0 };
      wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"name\":\"{name}\",\"kind\":12,\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":{end_line},\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":0,\"character\":7}},\"end\":{{\"line\":0,\"character\":13}}}}}}]}}"));
    } else if method == "textDocument/prepareCallHierarchy" {
      if !bg_ready.load(Ordering::SeqCst) {
        append_log(&early_ch_log, "EARLY_CH");
      }
      let doc = extract_str(&req, "uri");
      let (name, uri) = if doc.ends_with("/a.rs") { ("caller", uri_a.as_str()) } else { ("target", uri_b.as_str()) };
      wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"name\":\"{name}\",\"kind\":12,\"uri\":\"{uri}\",\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":2,\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":0,\"character\":7}},\"end\":{{\"line\":0,\"character\":13}}}}}}]}}"));
    } else if method == "callHierarchy/outgoingCalls" {
      let name = extract_str(&req, "name");
      if name == "caller" {
        wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"to\":{{\"name\":\"target\",\"kind\":12,\"uri\":\"{uri_b}\",\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":0,\"character\":18}}}},\"selectionRange\":{{\"start\":{{\"line\":0,\"character\":7}},\"end\":{{\"line\":0,\"character\":13}}}}}},\"fromRanges\":[{{\"start\":{{\"line\":1,\"character\":2}},\"end\":{{\"line\":1,\"character\":8}}}}]}}]}}"));
      } else {
        wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[]}}"));
      }
    } else if method == "callHierarchy/incomingCalls" {
      let name = extract_str(&req, "name");
      if name == "target" {
        wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"from\":{{\"name\":\"caller\",\"kind\":12,\"uri\":\"{uri_a}\",\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":2,\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":0,\"character\":7}},\"end\":{{\"line\":0,\"character\":13}}}}}},\"fromRanges\":[{{\"start\":{{\"line\":1,\"character\":2}},\"end\":{{\"line\":1,\"character\":8}}}}]}}]}}"));
      } else {
        wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[]}}"));
      }
    } else if method == "shutdown" {
      wr(&so, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}"));
      break;
    }
  }
}
"#;

fn compile_mock_ra(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  fs::create_dir_all(bin_dir)?;
  let src = bin_dir.join("mock_ra.rs");
  let exe = bin_dir.join(if cfg!(windows) { "rust-analyzer.exe" } else { "rust-analyzer" });
  fs::write(&src, MOCK_RA_SRC)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(exe)
}

#[test]
fn graph_cli_arg_validation_and_missing_snapshot_errors() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("args")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  let missing_ws = tmp.0.join("does-not-exist");

  let cases: Vec<Vec<String>> = vec![
    vec!["graph".into()],
    vec!["graph".into(), "bogus".into()],
    vec!["graph".into(), "build".into(), "--unknown-flag".into()],
    vec!["graph".into(), "build".into(), "--max-edge-symbols".into(), "0".into()],
    vec!["graph".into(), "build".into(), "--max-edge-symbols".into(), "50001".into()],
    vec!["graph".into(), "build".into(), "--max-edge-symbols=abc".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs".into(), "0".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs".into(), "601".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs=-1".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs=abc".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs=".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs".into()],
    vec!["graph".into(), "build".into(), "--wait-ready-secs".into(), "18446744073709551616".into()],
    vec!["graph".into(), "build".into(), "--scope".into(), String::new()],
    vec!["graph".into(), "build".into(), "--scope=".into()],
    vec!["graph".into(), "build".into(), "--workspace".into(), missing_ws.to_string_lossy().into_owned()],
    vec!["graph".into(), "export".into(), "--mode".into(), "ego".into()],
    vec!["graph".into(), "export".into(), "--mode".into(), "impact".into(), "--symbol".into(), "   ".into()],
    vec!["graph".into(), "export".into(), "--hops".into(), "0".into()],
    vec!["graph".into(), "export".into(), "--hops".into(), "4".into()],
    vec!["graph".into(), "export".into(), "--hops=-1".into()],
    vec!["graph".into(), "export".into(), "--max-nodes".into(), "0".into()],
    vec!["graph".into(), "export".into(), "--max-nodes".into(), "2001".into()],
    vec!["graph".into(), "export".into(), "--format".into(), "xml".into()],
    vec!["graph".into(), "export".into(), "--mode".into(), "nope".into()],
    vec!["graph".into(), "export".into(), "--out".into(), String::new()],
    // Valid args, but snapshot does not exist yet -> exit 2
    vec!["graph".into(), "export".into(), "--workspace".into(), ws.to_string_lossy().into_owned()],
  ];

  for args in cases {
    let out = Command::new(bin)
      .env("KVOR_HOME", tmp.kvor_home())
      .env("HOME", tmp.home())
      .env("USERPROFILE", tmp.home())
      .env("PATH", "")
      .args(&args)
      .output()?;
    assert_eq!(
      out.status.code(),
      Some(2),
      "expected exit 2 for {args:?}, got {:?} stdout={} stderr={}",
      out.status.code(),
      String::from_utf8_lossy(&out.stdout),
      String::from_utf8_lossy(&out.stderr)
    );
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn graph_cli_live_mock_build_export_untrusted_cap_full_and_corrupt_snapshot() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("e2e")?;
  let bin_dir = tmp.0.join("bins");
  let log_file = tmp.0.join("logs/ra.log");
  let ws_raw = tmp.0.join("repo");
  let out_dir = tmp.0.join("exports");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::create_dir_all(&out_dir)?;
  compile_mock_ra(&bin_dir)?;

  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"e2e\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;
  fs::write(ws_raw.join(".env"), "TOKEN=secret\n")?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let kvor_home = tmp.kvor_home();
  let home = tmp.home();
  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_home, &ws_id);

  // 1. Untrusted build exits 3, reports skipped_untrusted + hint, and never spawns rust-analyzer.
  let untrusted = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_GRAPH_LOG", &log_file)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .arg("--json")
    .output()?;
  assert_eq!(
    untrusted.status.code(),
    Some(3),
    "stdout={} stderr={}",
    String::from_utf8_lossy(&untrusted.stdout),
    String::from_utf8_lossy(&untrusted.stderr)
  );
  let ut_j = parse_json_bytes(&untrusted.stdout)?;
  assert_eq!(ut_j.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
  assert!(ut_j.get("hint").and_then(JsonValue::as_str).is_some_and(|h| !h.is_empty()));
  assert!(!log_file.exists(), "untrusted build spawned rust-analyzer");

  // 2. Trusted bounded build (--max-edge-symbols 1) caps hydration.
  let capped = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_GRAPH_LOG", &log_file)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--max-edge-symbols", "1", "--json"])
    .output()?;
  assert_eq!(capped.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&capped.stderr));
  let cap_j = parse_json_bytes(&capped.stdout)?;
  assert_eq!(cap_j.get("status").and_then(JsonValue::as_str), Some("ok"));
  assert_eq!(cap_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(cap_j.get("hydrated_symbols").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(cap_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(cap_j.get("capped").and_then(JsonValue::as_bool), Some(true));
  assert!(snap_path.exists());

  // 3. Trusted --full --json finishes hydration with clean JSON stdout (no progress pollution).
  let full = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_GRAPH_LOG", &log_file)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--full", "--json"])
    .output()?;
  assert_eq!(full.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&full.stderr));
  let full_j = parse_json_bytes(&full.stdout)?;
  assert_eq!(full_j.get("unchanged_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(full_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(full_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(full_j.get("capped").and_then(JsonValue::as_bool), Some(false));

  // 4. Zero-LSP exports (PATH="") across mermaid, dot, json, and --out atomic file write.
  let mmd = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "mermaid", "--mode", "coupling"])
    .output()?;
  assert_eq!(mmd.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&mmd.stderr));
  let mmd_s = String::from_utf8(mmd.stdout)?;
  assert!(mmd_s.starts_with("flowchart LR\n"));
  assert!(mmd_s.contains("src/a.rs") && mmd_s.contains("src/b.rs"));

  let dot = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "dot", "--mode", "hotspots"])
    .output()?;
  assert_eq!(dot.status.code(), Some(0));
  let dot_s = String::from_utf8(dot.stdout)?;
  assert!(dot_s.starts_with("digraph kvor_graph {"));
  assert!(dot_s.contains("caller") && dot_s.contains("target"));

  let ego_json = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "json", "--mode", "ego", "--symbol", "caller", "--hops", "2"])
    .output()?;
  assert_eq!(ego_json.status.code(), Some(0));
  let ej = parse_json_bytes(&ego_json.stdout)?;
  assert_eq!(ej.get("mode").and_then(JsonValue::as_str), Some("ego"));
  assert_eq!(ej.get("node_count").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(ej.get("edge_count").and_then(JsonValue::as_u64), Some(1));

  let out_file = out_dir.join("impact.json");
  let imp_out = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "json", "--mode", "impact", "--symbol", "target", "--hops", "1", "--out"])
    .arg(&out_file)
    .output()?;
  assert_eq!(imp_out.status.code(), Some(0));
  assert_eq!(imp_out.stdout, [] as [u8; 0]);
  let imp_j = parse_json_bytes(&fs::read(&out_file)?)?;
  assert_eq!(imp_j.get("mode").and_then(JsonValue::as_str), Some("impact"));
  assert_eq!(imp_j.get("node_count").and_then(JsonValue::as_u64), Some(2));

  // --out refuses secret (.env), protected KVOR_HOME, and UNC / leading-double-slash paths.
  for bad_out in [
    ws_raw.join(".env"),
    kvor_home.join("evil.json"),
    PathBuf::from(r"\\server\share\out.json"),
    PathBuf::from("//server/share/out.json"),
    PathBuf::from(r"\\?\UNC\server\share\out.json"),
  ] {
    let denied = Command::new(bin)
      .env("KVOR_HOME", &kvor_home)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .env("PATH", "")
      .args(["graph", "export", "--workspace"])
      .arg(&ws_raw)
      .args(["--format", "json", "--mode", "coupling", "--out"])
      .arg(&bad_out)
      .output()?;
    assert_eq!(denied.status.code(), Some(2), "expected --out refusal for {}", bad_out.display());
  }

  // 5. Corrupt snapshot fails closed on both build and export (exit 2).
  let mut bytes = fs::read(&snap_path)?;
  bytes[12] ^= 0xFF;
  fs::write(&snap_path, bytes)?;
  let bad_build = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--json"])
    .output()?;
  assert_eq!(bad_build.status.code(), Some(2));
  let bb_j = parse_json_bytes(&bad_build.stdout)?;
  assert_eq!(bb_j.get("code").and_then(JsonValue::as_str), Some("snapshot_error"));

  let bad_export = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .output()?;
  assert_eq!(bad_export.status.code(), Some(2));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn graph_cli_force_rebuild_recovers_corrupt_snapshot_and_preserves_untrusted() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("force")?;
  let bin_dir = tmp.0.join("bins");
  let log_file = tmp.0.join("logs/ra.log");
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  compile_mock_ra(&bin_dir)?;

  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"force\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let kvor_home = tmp.kvor_home();
  let home = tmp.home();
  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_home, &ws_id);

  // 0. `--help` advertises `--force`.
  let help = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .arg("--help")
    .output()?;
  assert_eq!(help.status.code(), Some(0));
  assert!(String::from_utf8_lossy(&help.stdout).contains("[--force]"));

  // 1. Initial full build populates snapshot.
  let init_build = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_GRAPH_LOG", &log_file)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--full", "--json"])
    .output()?;
  assert_eq!(init_build.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&init_build.stderr));
  let init_j = parse_json_bytes(&init_build.stdout)?;
  assert_eq!(init_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(init_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));

  // 2. Incremental no-op build skips unchanged files.
  let noop_build = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--json"])
    .output()?;
  assert_eq!(noop_build.status.code(), Some(0));
  let noop_j = parse_json_bytes(&noop_build.stdout)?;
  assert_eq!(noop_j.get("unchanged_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(noop_j.get("added_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(noop_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(0));

  // 3. `--force` before `--workspace` discards cached snapshot and re-hydrates all files.
  let forced_build = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--force", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--json"])
    .output()?;
  assert_eq!(forced_build.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&forced_build.stderr));
  let forced_j = parse_json_bytes(&forced_build.stdout)?;
  assert_eq!(forced_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(forced_j.get("unchanged_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(forced_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(forced_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(0));

  // 4. Untrusted `--force` exits 3, never spawns LSP, and preserves existing valid snapshot.
  let _ = fs::remove_file(&log_file);
  let untrusted_forced = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_GRAPH_LOG", &log_file)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--force", "--json"])
    .output()?;
  assert_eq!(untrusted_forced.status.code(), Some(3));
  assert!(!log_file.exists(), "untrusted --force spawned rust-analyzer");
  let preserved_export = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "json", "--mode", "ego", "--symbol", "caller", "--hops", "2"])
    .output()?;
  assert_eq!(preserved_export.status.code(), Some(0));
  let pe_j = parse_json_bytes(&preserved_export.stdout)?;
  assert_eq!(pe_j.get("edge_count").and_then(JsonValue::as_u64), Some(1));

  // 5. Corrupt snapshot on disk: `--force` bypasses load_snapshot and rebuilds cleanly.
  let mut bytes = fs::read(&snap_path)?;
  bytes[12] ^= 0xFF;
  fs::write(&snap_path, bytes)?;
  let recover = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--force", "--json"])
    .output()?;
  assert_eq!(recover.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&recover.stderr));
  let rec_j = parse_json_bytes(&recover.stdout)?;
  assert_eq!(rec_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(rec_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
  let after_recover = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "json", "--mode", "ego", "--symbol", "caller", "--hops", "2"])
    .output()?;
  assert_eq!(after_recover.status.code(), Some(0));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn graph_cli_wait_ready_secs_boundaries_and_live_handoff() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("wait-ready")?;
  let bin_dir = tmp.0.join("bins");
  let early_log = tmp.0.join("logs/early_ch.log");
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  compile_mock_ra(&bin_dir)?;

  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"wr\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;

  let uri_a = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let kvor_home = tmp.kvor_home();
  let home = tmp.home();

  // 0. `--help` advertises `--wait-ready-secs <1..=600>`.
  let help = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .arg("--help")
    .output()?;
  assert_eq!(help.status.code(), Some(0));
  assert!(String::from_utf8_lossy(&help.stdout).contains("--wait-ready-secs <1..=600>"));

  // 1. `--wait-ready-secs 1` fails closed on hung background indexing without hanging 120s.
  let t0 = Instant::now();
  let hung = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_BG_MODE", "hang")
    .env("KVOR_QA_CH_BEFORE_READY_LOG", &early_log)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--wait-ready-secs", "1", "--json"])
    .output()?;
  let elapsed_hung = t0.elapsed();
  assert!(
    elapsed_hung < Duration::from_secs(6),
    "--wait-ready-secs 1 took too long ({elapsed_hung:?}); may have inherited 120s default"
  );
  assert_eq!(hung.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&hung.stderr));
  let hung_j = parse_json_bytes(&hung.stdout)?;
  assert_eq!(hung_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(hung_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(hung_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(2));
  assert!(
    hung_j
      .get("errors")
      .and_then(JsonValue::as_array)
      .is_some_and(|errs| errs.iter().any(|e| e.as_str().is_some_and(|s| s.contains("indexing")))),
    "expected indexing error in {hung_j:?}"
  );
  assert!(!early_log.exists(), "prepareCallHierarchy ran while server was still indexing");

  // 2. Omitted `--wait-ready-secs` uses 120s CLI default (> 1500ms MCP cold wait), allowing
  //    a 1700ms indexing server to finish Tier 2 cleanly after Tier 1 completes.
  let ready_default = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_BG_MODE", "delay_ms:1700")
    .env("KVOR_QA_CH_BEFORE_READY_LOG", &early_log)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--json"])
    .output()?;
  assert_eq!(
    ready_default.status.code(),
    Some(0),
    "stderr={}",
    String::from_utf8_lossy(&ready_default.stderr)
  );
  let rd_j = parse_json_bytes(&ready_default.stdout)?;
  assert_eq!(rd_j.get("unchanged_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(rd_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(rd_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(0));
  assert!(!early_log.exists(), "Tier 2 queried prepareCallHierarchy before $/progress end");

  // 3. `--wait-ready-secs=3 --force` rebuilds from scratch and hydrates 1700ms server.
  let forced_wait = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_BG_MODE", "delay_ms:1700")
    .env("KVOR_QA_CH_BEFORE_READY_LOG", &early_log)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--force", "--wait-ready-secs=3", "--json"])
    .output()?;
  assert_eq!(forced_wait.status.code(), Some(0));
  let fw_j = parse_json_bytes(&forced_wait.stdout)?;
  assert_eq!(fw_j.get("added_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(fw_j.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(fw_j.get("dirty_files_remaining").and_then(JsonValue::as_u64), Some(0));
  assert!(!early_log.exists(), "Tier 2 queried prepareCallHierarchy before $/progress end");
  Ok(())
}

#[test]
fn graph_cli_force_purge_when_all_files_deleted_and_out_path_guards() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("adv14-purge")?;
  let bin_dir = tmp.0.join("bins");
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  compile_mock_ra(&bin_dir)?;

  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"purge\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = kvor_core::path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let kvor_home = tmp.kvor_home();
  let home = tmp.home();
  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_home, &ws_id);

  // 1. Build initial snapshot with 2 files.
  let init = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .env("KVOR_QA_URI_A", &uri_a)
    .env("KVOR_QA_URI_B", &uri_b)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--full", "--json"])
    .output()?;
  assert_eq!(init.status.code(), Some(0));
  assert_eq!(kvor_graph::load_snapshot(&snap_path, Some(&ws_id))?.graph.file_count(), 2);

  // 2. Reject Windows drive-relative, device, ADS, and verbatim UNC `--out` targets.
  for bad_out in [
    "C:out.json",
    "d:sub/out.json",
    "C:",
    r"\\?\C:out.json",
    r"\\.\pipe\kvor_qa_test",
    "CON.json",
    "nul.json",
    "out.json:stream",
  ] {
    let denied = Command::new(bin)
      .env("KVOR_HOME", &kvor_home)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .env("PATH", "")
      .args(["graph", "export", "--workspace"])
      .arg(&ws_raw)
      .args(["--format", "json", "--mode", "hotspots", "--out", bad_out])
      .output()?;
    assert_eq!(
      denied.status.code(),
      Some(2),
      "expected --out refusal for {bad_out:?}, got {:?} stderr={}",
      denied.status.code(),
      String::from_utf8_lossy(&denied.stderr)
    );
  }

  // 3. Delete all source files and run `--force`; snapshot must be purged to 0 files.
  fs::remove_file(&fa)?;
  fs::remove_file(&fb)?;
  let purged = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .args(["graph", "build", "--workspace"])
    .arg(&ws_raw)
    .args(["--trust-workspace", "--force", "--json"])
    .output()?;
  assert_eq!(purged.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&purged.stderr));
  let pj = parse_json_bytes(&purged.stdout)?;
  assert_eq!(pj.get("total_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(kvor_graph::load_snapshot(&snap_path, Some(&ws_id))?.graph.file_count(), 0);

  let exp = Command::new(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", "")
    .args(["graph", "export", "--workspace"])
    .arg(&ws_raw)
    .args(["--format", "json", "--mode", "hotspots"])
    .output()?;
  assert_eq!(exp.status.code(), Some(0));
  let ej = parse_json_bytes(&exp.stdout)?;
  assert_eq!(ej.get("node_count").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(ej.get("edge_count").and_then(JsonValue::as_u64), Some(0));
  Ok(())
}
