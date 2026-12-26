#![forbid(unsafe_code)]

use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_request, to_json_string};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-slice3-cli-{tag}-{}-{nanos}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn kvor_bin() -> &'static str {
  env!("CARGO_BIN_EXE_kvor")
}

#[test]
fn cli_memory_budget_mb_validation_and_help_surface() -> TestResult {
  let tmp = Tmp::new("mb-bounds")?;
  let kvor_home = tmp.0.join("kvor_home");
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&kvor_home)?;
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.json"), "{}\n")?;

  let help = Command::new(kvor_bin()).arg("--help").env("KVOR_HOME", &kvor_home).output()?;
  assert!(help.status.success());
  let help_s = String::from_utf8_lossy(&help.stdout);
  assert!(help_s.contains("--memory-budget-mb"));

  for sub in ["mcp", "check"] {
    for bad_flag in [
      vec!["--memory-budget-mb", "0"],
      vec!["--memory-budget-mb", "63"],
      vec!["--memory-budget-mb", "1048577"],
      vec!["--memory-budget-mb", "-1"],
      vec!["--memory-budget-mb", "abc"],
      vec!["--memory-budget-mb=0"],
      vec!["--memory-budget-mb=1048577"],
      vec!["--memory-budget-mb="],
      vec!["--memory-budget-mb"],
    ] {
      let mut cmd = Command::new(kvor_bin());
      cmd.arg(sub);
      if sub == "check" {
        cmd.arg("a.json");
      }
      cmd.args(["--workspace"]).arg(&ws).args(&bad_flag).env("KVOR_HOME", &kvor_home);
      let out = cmd.output()?;
      assert_eq!(out.status.code(), Some(2), "{sub} {bad_flag:?} must exit 2, got {:?}", out.status);
    }
  }

  // Valid boundary values (64 and 1048576) accepted cleanly on `mcp` (immediate EOF -> exit 0)
  for valid in ["64", "1048576"] {
    let mut ch = Command::new(kvor_bin())
      .args(["mcp", "--workspace"])
      .arg(&ws)
      .args(["--memory-budget-mb", valid])
      .env("KVOR_HOME", &kvor_home)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()?;
    drop(ch.stdin.take());
    let out = ch.wait_with_output()?;
    assert!(out.status.success(), "--memory-budget-mb {valid} failed: {}", String::from_utf8_lossy(&out.stderr));
  }
  Ok(())
}

#[test]
fn cli_mcp_slice3_stdio_e2e_readonly_find_symbol_and_budget() -> TestResult {
  let tmp = Tmp::new("e2e")?;
  let kvor_home = tmp.0.join("kvor_home");
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&kvor_home)?;
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"cli3\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn untouched() {}\n")?;

  let mut ch = Command::new(kvor_bin())
    .args(["mcp", "--workspace"])
    .arg(&ws)
    .args(["--memory-budget-mb=256", "--max-lsp-procs=2", "--read-only"])
    .env("KVOR_HOME", &kvor_home)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  {
    let mut stdin = ch.stdin.take().ok_or("missing stdin")?;
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      rpc_request(
        3,
        "tools/call",
        obj([("name", "find_symbol".into()), ("arguments", obj([("query", "untouched".into())]))]),
      ),
      rpc_request(
        4,
        "tools/call",
        obj([
          ("name", "validate_edit".into()),
          ("arguments", obj([
            ("file", "src/lib.rs".into()),
            ("full_content", "pub fn mutated() {}\n".into()),
            ("write_if_clean", true.into()),
            ("apply_safe_fixes", true.into()),
          ])),
        ]),
      ),
    ] {
      stdin.write_all(to_json_string(&req).as_bytes())?;
      stdin.write_all(b"\n")?;
    }
    stdin.flush()?;
  }

  let out = ch.wait_with_output()?;
  assert!(out.status.success(), "mcp failed: {}", String::from_utf8_lossy(&out.stderr));
  let lines: Vec<&[u8]> = out.stdout.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
  assert_eq!(lines.len(), 4);

  let init = parse_json_bytes(lines[0])?;
  let instr = init.get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).ok_or("missing instructions")?;
  assert!(instr.len() <= 900 && instr.contains("find_symbol"));

  let list = parse_json_bytes(lines[1])?;
  let tools = list.get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).ok_or("missing tools")?;
  let names: Vec<&str> = tools.iter().filter_map(|t| t.get("name").and_then(JsonValue::as_str)).collect();
  assert!(!names.contains(&"apply_safe_fixes") && names.contains(&"find_symbol") && names.contains(&"explore_graph") && names.len() == 7);

  let fs_rep = parse_json_bytes(lines[2])?;
  let fs_txt = fs_rep.get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("fs text")?;
  let fs_body = parse_json_bytes(fs_txt.as_bytes())?;
  assert!(fs_body.get("hint").and_then(JsonValue::as_str).is_some());
  assert_eq!(
    fs_body.get("skipped_untrusted").and_then(JsonValue::as_array).map(|a| a.iter().filter_map(JsonValue::as_str).collect::<Vec<_>>()),
    Some(vec!["rust-analyzer"])
  );

  let ve_rep = parse_json_bytes(lines[3])?;
  let ve_err = ve_rep.get("result").and_then(|r| r.get("isError")).and_then(JsonValue::as_bool);
  assert_eq!(ve_err, Some(true));
  assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn untouched() {}\n");
  Ok(())
}
