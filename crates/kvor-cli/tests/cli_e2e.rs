#![forbid(unsafe_code)]
use kvor_core::{ToolId, resolve_tool};
use kvor_json::{JsonValue, parse_json_bytes};
use std::{fs, path::PathBuf, process::Command, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

struct Tmp(PathBuf);
impl Tmp {
  fn new() -> std::io::Result<Self> {
    let p = std::env::temp_dir().join(format!("kv-e2e-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())));
    fs::create_dir_all(&p)?; Ok(Self(p))
  }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn cli_doctor_check_batch_tvek_and_cwd_decoy_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let doc = Command::new(bin).args(["doctor", "--json"]).output()?;
  assert_eq!((doc.status.code(), parse_json_bytes(&doc.stdout)?.get("tools").and_then(JsonValue::as_array).map(<[JsonValue]>::len)), (Some(0), Some(4)));
  let root = Tmp::new()?;
  let ws = root.0.join("ws"); fs::create_dir_all(&ws)?;
  fs::write(ws.join("ok.json"), "{\"valid\":[1,2]}\n")?; fs::write(ws.join("bad.json"), "{\"broken\": }\n")?; fs::write(root.0.join("out_secret_host.json"), "{}\n")?;
  let esc = Command::new(bin).current_dir(&ws).args(["check", "../out_secret_host.json", "--json"]).output()?;
  let esc_j = parse_json_bytes(&esc.stdout)?;
  assert_eq!((esc.status.code(), esc_j.get("code").and_then(JsonValue::as_str)), (Some(2), Some("path_error")));
  assert!(!esc_j.get("message").and_then(JsonValue::as_str).unwrap_or("").contains("out_secret_host"));

  if resolve_tool(ToolId::Tvek).is_some() {
    let c0 = Command::new(bin).current_dir(&ws).args(["check", "ok.json", "--json"]).output()?;
    assert_eq!((c0.status.code(), parse_json_bytes(&c0.stdout)?.get("error_count").and_then(JsonValue::as_u64)), (Some(0), Some(0)));
    let c1 = Command::new(bin).current_dir(&ws).args(["check", "bad.json", "--json"]).output()?;
    assert!(c1.status.code() == Some(1) && parse_json_bytes(&c1.stdout)?.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);

    let bws = root.0.join("batch"); fs::create_dir_all(&bws)?;
    for i in 0..24 { fs::write(bws.join(format!("f{i:02}.json")), format!("{{\"idx\":{i}}}\n"))?; }
    fs::write(bws.join("f24.json"), "{\"broken\": }\n")?;
    let t0 = Instant::now();
    let cb = Command::new(bin).current_dir(&bws).args(["check", ".", "--json"]).output()?;
    let elapsed = t0.elapsed();
    let jb = parse_json_bytes(&cb.stdout)?;
    assert_eq!((cb.status.code(), jb.get("checked_files").and_then(JsonValue::as_u64)), (Some(1), Some(25)));
    assert!(jb.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);
    assert!(elapsed < Duration::from_millis(2500), "25-file batch took {elapsed:?}");
    // Relative CLI target must resolve against --workspace first even when CWD has a decoy
    fs::write(root.0.join("ok.json"), "{\"cwd_decoy_broken\": }\n")?;
    let c_ws = Command::new(bin).current_dir(&root.0).arg("check").arg("ok.json").arg("--workspace").arg(&ws).arg("--json").output()?;
    assert_eq!((c_ws.status.code(), parse_json_bytes(&c_ws.stdout)?.get("error_count").and_then(JsonValue::as_u64)), (Some(0), Some(0)));

    // Live `kvor mcp` stdio round-trip (all tools, notifications, errors, formatting & stdout purity)
    fs::write(ws.join("fmt.json"), "{\"alpha\":1,\"beta\":[2,3]}")?;
    let mut mcp = Command::new(bin)
      .args(["mcp", "--workspace"]).arg(&ws).arg("--allowed-root").arg(&root.0)
      .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
    let tc = |id: u64, n: &str, a: JsonValue| kvor_json::to_json_string(&kvor_json::rpc_request(id, "tools/call", kvor_json::obj([("name", n.into()), ("arguments", a)])));
    let ve = |n: &str, w: bool| kvor_json::obj([("file", "fmt.json".into()), ("edits", JsonValue::Array(vec![kvor_json::obj([("old_text", "[2,3]".into()), ("new_text", n.into())])])), ("write_if_clean", w.into())]);
    if let Some(mut si) = mcp.stdin.take() {
      use std::io::Write as _;
      for f in [
        String::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#),
        String::from(r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#),
        String::from(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#),
        String::from("{malformed"),
        String::from(r#"{"jsonrpc":"2.0","id":2,"method":"unknown/method","params":null}"#),
        String::from(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#),
        tc(4, "set_workspace", kvor_json::obj([("path", bws.display().to_string().into())])),
        tc(5, "get_diagnostics", kvor_json::obj([("path", "f24.json".into())])),
        tc(6, "set_workspace", kvor_json::obj([("path", ws.display().to_string().into())])),
        tc(7, "validate_edit", ve("[2,]", true)),
        tc(8, "validate_edit", ve("[2,3,4]", false)),
        tc(9, "validate_edit", ve("[2,3,4]", true)),
        tc(10, "apply_safe_fixes", kvor_json::obj([("path", "fmt.json".into()), ("format", true.into())])),
      ] { si.write_all(f.as_bytes())?; si.write_all(b"\n")?; }
      si.flush()?;
    }
    let mcp_out = mcp.wait_with_output()?;
    assert!(mcp_out.status.success() && mcp_out.stderr.is_empty());
    let replies: Vec<JsonValue> = String::from_utf8(mcp_out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
    for l in &replies { assert_eq!(l.get("jsonrpc").and_then(JsonValue::as_str), Some("2.0")); }
    assert_eq!((replies.len(), replies[1].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), replies[2].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64)), (11, Some(-32700), Some(-32601)));
    let tp = |r: &JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
      let res = r.get("result").ok_or("no res")?;
      let t = res.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("no txt")?;
      Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json_bytes(t.as_bytes())?))
    };
    assert!(!tp(&replies[4])?.0 && tp(&replies[5])?.1.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1 && !tp(&replies[6])?.0);
    assert!(tp(&replies[7])?.1.get("committed").and_then(JsonValue::as_bool) == Some(false) && tp(&replies[8])?.1.get("committed").and_then(JsonValue::as_bool) == Some(false));
    assert!(tp(&replies[9])?.1.get("committed").and_then(JsonValue::as_bool) == Some(true) && tp(&replies[10])?.1.get("changed").and_then(JsonValue::as_bool) == Some(true));
    let fmt_disk = fs::read_to_string(ws.join("fmt.json"))?;
    assert!(fmt_disk.contains("  \"alpha\": 1") && fmt_disk.contains("\"beta\": [2, 3, 4]"));
  }

  let home = root.0.join("h"); fs::create_dir_all(&home)?;
  fs::write(ws.join("tvek.cmd"), "@exit /b 99\r\n")?; fs::copy(bin, ws.join(if cfg!(windows) { "tvek.exe" } else { "tvek" }))?;
  let p = Command::new(bin).current_dir(&ws).env("PATH", ".").env("USERPROFILE", &home).env("HOME", &home).args(["check", "ok.json", "--json"]).output()?;
  assert_eq!((p.status.code(), parse_json_bytes(&p.stdout)?.get("code").and_then(JsonValue::as_str)), (Some(2), Some("tool_not_installed")));
  Ok(())
}
