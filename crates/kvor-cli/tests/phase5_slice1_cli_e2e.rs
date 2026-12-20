#![forbid(unsafe_code)]

use kvor_core::{ToolId, resolve_tool};
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_request, to_json_string};
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp {
  fn new(t: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!("kv-p5cli-{t}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&p)?;
    Ok(Self(p))
  }
}
impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn tc(id: u64, name: &str, args: JsonValue) -> JsonValue {
  rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]))
}

fn tp(resp: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let res = resp.get("result").ok_or("no result")?;
  let txt = res
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("no text")?;
  Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json_bytes(txt.as_bytes())?))
}

#[test]
fn cli_mcp_read_only_and_flag_validation_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let help = Command::new(bin).arg("--help").output()?;
  assert!(help.status.success());
  assert!(String::from_utf8(help.stdout)?.contains("--read-only"));

  let root = Tmp::new("ro")?;
  let (ws_a, ws_b, stats_dir) = (root.0.join("ws_a"), root.0.join("ws_b"), root.0.join("stats"));
  fs::create_dir_all(&ws_a)?;
  fs::create_dir_all(&ws_b)?;
  fs::create_dir_all(&stats_dir)?;
  fs::write(ws_a.join("a.json"), "{\"x\":1}")?;
  fs::write(ws_a.join(".env"), "K=1\n")?;
  fs::write(ws_b.join("b.json"), "{\"y\":2}")?;

  let bad_check = Command::new(bin).current_dir(&ws_a).args(["check", "--read-only", "a.json"]).output()?;
  assert_eq!(bad_check.status.code(), Some(2));
  let bad_mcp = Command::new(bin).current_dir(&ws_a).args(["mcp", "--read-only=true"]).output()?;
  assert_eq!(bad_mcp.status.code(), Some(2));

  let mut mcp = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--read-only", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_b)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  if let Some(mut si) = mcp.stdin.take() {
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      tc(3, "apply_safe_fixes", obj([("path", "a.json".into())])),
      tc(4, "apply_safe_fixes", obj([("path", "b.json".into()), ("workspace", ws_b.display().to_string().into())])),
      tc(5, "validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":9}\n".into()), ("write_if_clean", true.into())])),
      tc(6, "get_diagnostics", obj([("paths", JsonValue::Array(vec![".env".into()]))])),
      tc(7, "get_diagnostics", obj([("path", "a.json".into()), ("paths", JsonValue::Array(vec!["a.json".into()]))])),
      tc(8, "get_diagnostics", obj([("path", "a.json".into()), ("wait_ready_ms", 5001.into())])),
    ] {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }

  let out = mcp.wait_with_output()?;
  assert!(out.status.success() && out.stderr.is_empty());
  let replies: Vec<JsonValue> = String::from_utf8(out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
  assert_eq!(replies.len(), 8);

  let instr = replies[0].get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).ok_or("instr")?;
  assert!(instr.len() <= 900 && instr.contains("Read-only mode"));
  assert_eq!(replies[1].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(6));

  for idx in [2_usize, 3, 4] {
    let (is_err, body) = tp(&replies[idx])?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("read_only"), "idx={idx} body={body:?}");
  }
  let (e_env, p_env) = tp(&replies[5])?;
  assert!(e_env && p_env.get("error").and_then(JsonValue::as_str) == Some("path_error"));
  assert_eq!(replies[6].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  assert_eq!(replies[7].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  assert_eq!(fs::read_to_string(ws_a.join("a.json"))?, "{\"x\":1}");
  assert_eq!(fs::read_to_string(ws_b.join("b.json"))?, "{\"y\":2}");
  Ok(())
}

#[test]
fn cli_mcp_stateless_multi_root_and_live_tvek_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let root = Tmp::new("rw")?;
  let (ws_a, ws_b, stats_dir) = (root.0.join("ws_a"), root.0.join("ws_b"), root.0.join("stats"));
  fs::create_dir_all(&ws_a)?;
  fs::create_dir_all(&ws_b)?;
  fs::create_dir_all(&stats_dir)?;
  fs::write(ws_a.join("a.json"), "{\"x\":1}\n")?;
  fs::write(ws_b.join("bad.json"), "{\"broken\": }\n")?;
  fs::write(ws_b.join("README.md"), "# doc\n")?;

  let mut mcp = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_b)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  let has_tvek = resolve_tool(ToolId::Tvek).is_some();
  if let Some(mut si) = mcp.stdin.take() {
    let mut reqs = vec![
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      tc(3, "get_diagnostics", obj([("path", ws_b.join("bad.json").display().to_string().into()), ("workspace", ws_a.display().to_string().into())])),
      tc(4, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["a.json".into(), ws_b.join("bad.json").display().to_string().into()]))])),
    ];
    if has_tvek {
      reqs.push(tc(5, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["README.md".into(), "bad.json".into()])), ("workspace", ws_b.display().to_string().into())])));
      reqs.push(tc(6, "validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":42}\n".into()), ("write_if_clean", true.into())])));
    }
    for req in reqs {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }

  let out = mcp.wait_with_output()?;
  assert!(out.status.success() && out.stderr.is_empty());
  let replies: Vec<JsonValue> = String::from_utf8(out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
  let instr = replies[0].get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).ok_or("instr")?;
  assert!(instr.len() <= 900 && !instr.contains("Read-only mode"));
  assert_eq!(replies[1].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(7));

  for idx in [2_usize, 3] {
    let (is_err, body) = tp(&replies[idx])?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("path_error"));
  }
  if has_tvek {
    let (e5, p5) = tp(&replies[4])?;
    assert!(!e5 && p5.get("checked_files").and_then(JsonValue::as_u64) == Some(1) && p5.get("skipped_files").and_then(JsonValue::as_u64) == Some(1));
    assert!(p5.get("counts").and_then(|c| c.get("error")).and_then(JsonValue::as_u64).unwrap_or(0) >= 1);
    assert_eq!(p5.get("server_status"), Some(&JsonValue::Array(vec![obj([("tool", "tvek".into()), ("state", "ready".into())])])));
    let (e6, p6) = tp(&replies[5])?;
    assert!(!e6 && p6.get("clean").and_then(JsonValue::as_bool) == Some(true) && p6.get("committed").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!(fs::read_to_string(ws_a.join("a.json"))?, "{\"x\":42}\n");
  }
  Ok(())
}
