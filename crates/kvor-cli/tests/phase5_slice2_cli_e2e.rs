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
    let p = std::env::temp_dir().join(format!("kv-p5s2cli-{t}-{}-{nanos}", std::process::id()));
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
#[allow(clippy::too_many_lines)]
fn cli_mcp_slice2_multifile_outline_callers_and_readonly_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let root = Tmp::new("e2e")?;
  let (ws_a, ws_b, stats_dir) = (root.0.join("ws_a"), root.0.join("ws_b"), root.0.join("stats"));
  fs::create_dir_all(&ws_a)?;
  fs::create_dir_all(&ws_b)?;
  fs::create_dir_all(&stats_dir)?;
  fs::write(ws_a.join("a.json"), "{\"x\": 1}\n")?;
  fs::write(ws_a.join("b.json"), "{\"y\": 2}\n")?;
  fs::write(ws_a.join(".env"), "SECRET=1\n")?;
  fs::write(ws_b.join("c.json"), "{\"z\": 3}\n")?;

  // 1. --read-only allows file_outline & multi-file dry-run, rejects multi-file write_if_clean: true
  let mut ro = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--read-only", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_a)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  let has_tvek = resolve_tool(ToolId::Tvek).is_some();
  if let Some(mut si) = ro.stdin.take() {
    let mut reqs = vec![
      rpc_request(1, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      tc(2, "validate_edit", obj([
        ("changes", JsonValue::Array(vec![
          obj([("file", "a.json".into()), ("full_content", "{\"x\": 10}\n".into())]),
          obj([("file", "b.json".into()), ("full_content", "{\"y\": 20}\n".into())]),
        ])),
        ("write_if_clean", true.into()),
      ])),
      tc(3, "validate_edit", obj([
        ("changes", JsonValue::Array(vec![obj([("file", "a.json".into()), ("full_content", "{\"x\": 10}\n".into())])])),
        ("file", "a.json".into()),
      ])),
    ];
    if has_tvek {
      reqs.push(tc(4, "file_outline", obj([("file", "a.json".into())])));
      reqs.push(tc(5, "validate_edit", obj([
        ("changes", JsonValue::Array(vec![
          obj([("file", "a.json".into()), ("full_content", "{\"x\": 10}\n".into())]),
          obj([("file", "b.json".into()), ("full_content", "{\"y\": 20}\n".into())]),
        ])),
        ("write_if_clean", false.into()),
      ])));
    }
    for req in reqs {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }

  let ro_out = ro.wait_with_output()?;
  assert!(ro_out.status.success() && ro_out.stderr.is_empty());
  let ro_reps: Vec<JsonValue> = String::from_utf8(ro_out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
  let tools = ro_reps[0].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).ok_or("tools")?;
  assert_eq!(tools.len(), 5);
  assert!(tools.iter().any(|t| t.get("name").and_then(JsonValue::as_str) == Some("file_outline")));
  assert_eq!(tp(&ro_reps[1])?.1.get("error").and_then(JsonValue::as_str), Some("read_only"));
  assert_eq!(ro_reps[2].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  if has_tvek {
    let (e4, p4) = tp(&ro_reps[3])?;
    assert!(!e4 && p4.get("server_status").is_some());
    let (e5, p5) = tp(&ro_reps[4])?;
    assert!(!e5 && p5.get("clean").and_then(JsonValue::as_bool) == Some(true) && p5.get("committed").and_then(JsonValue::as_bool) == Some(false));
  }
  assert_eq!(fs::read_to_string(ws_a.join("a.json"))?, "{\"x\": 1}\n");
  assert_eq!(fs::read_to_string(ws_a.join("b.json"))?, "{\"y\": 2}\n");

  // 2. Normal RW mode with live tvek: error in b.json aborts a.json, clean commit updates both, include_callers=true
  if has_tvek {
    let mut rw_proc = Command::new(bin)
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

    if let Some(mut si) = rw_proc.stdin.take() {
      for req in [
        tc(1, "validate_edit", obj([
          ("changes", JsonValue::Array(vec![
            obj([("file", "a.json".into()), ("full_content", "{\"x\": 11}\n".into())]),
            obj([("file", "b.json".into()), ("full_content", "{\"broken\": }\n".into())]),
          ])),
          ("write_if_clean", true.into()),
        ])),
        tc(2, "validate_edit", obj([
          ("changes", JsonValue::Array(vec![
            obj([("file", "a.json".into()), ("full_content", "{\"x\": 11}\n".into())]),
            obj([("file", "b.json".into()), ("full_content", "{\"y\": 22}\n".into())]),
          ])),
          ("write_if_clean", true.into()),
        ])),
        tc(3, "validate_edit", obj([
          ("changes", JsonValue::Array(vec![
            obj([("file", "a.json".into()), ("full_content", "{\"x\": 99}\n".into())]),
            obj([("file", ws_b.join("c.json").display().to_string().into()), ("full_content", "{\"z\": 99}\n".into())]),
          ])),
          ("write_if_clean", true.into()),
        ])),
        tc(4, "inspect_symbol", obj([("file", "a.json".into()), ("line", 1.into()), ("symbol", "x".into()), ("include_callers", true.into())])),
      ] {
        si.write_all(to_json_string(&req).as_bytes())?;
        si.write_all(b"\n")?;
      }
      si.flush()?;
    }

    let rw_output = rw_proc.wait_with_output()?;
    assert!(rw_output.status.success() && rw_output.stderr.is_empty());
    let rw_replies: Vec<JsonValue> = String::from_utf8(rw_output.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
    let (e1, p1) = tp(&rw_replies[0])?;
    assert!(!e1 && p1.get("clean").and_then(JsonValue::as_bool) == Some(false) && p1.get("committed").and_then(JsonValue::as_bool) == Some(false));
    let (e2, p2) = tp(&rw_replies[1])?;
    assert!(!e2 && p2.get("clean").and_then(JsonValue::as_bool) == Some(true) && p2.get("committed").and_then(JsonValue::as_bool) == Some(true));
    let (e3, p3) = tp(&rw_replies[2])?;
    assert!(e3 && p3.get("error").and_then(JsonValue::as_str) == Some("path_error"));
    let (e4, p4) = tp(&rw_replies[3])?;
    assert!(!e4 && p4.get("callers_supported").and_then(JsonValue::as_bool) == Some(false));
    assert_eq!(fs::read_to_string(ws_a.join("a.json"))?, "{\"x\": 11}\n");
    assert_eq!(fs::read_to_string(ws_a.join("b.json"))?, "{\"y\": 22}\n");
    assert_eq!(fs::read_to_string(ws_b.join("c.json"))?, "{\"z\": 3}\n");
  }
  Ok(())
}
