#![forbid(unsafe_code)]
use kvor_core::{TRUST_STORE_FILE_NAME, ToolId, TrustRoot, add_trusted_root, load_store, resolve_tool};
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_request, to_json_string};
use std::{
  fs,
  io::Write as _,
  path::PathBuf,
  process::{Command, Stdio},
  sync::atomic::{AtomicU64, Ordering},
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);
impl Tmp {
  fn new() -> std::io::Result<Self> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!("kv-e2e-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&p)?; Ok(Self(p))
  }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn cli_doctor_check_batch_tvek_and_cwd_decoy_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let doc = Command::new(bin).args(["doctor", "--json"]).output()?;
  assert_eq!((doc.status.code(), parse_json_bytes(&doc.stdout)?.get("tools").and_then(JsonValue::as_array).map(<[JsonValue]>::len)), (Some(0), Some(ToolId::ALL.len())));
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
    assert!(
      mcp_out.status.success() && mcp_out.stderr.is_empty(),
      "status={:?}, stderr={}",
      mcp_out.status,
      String::from_utf8_lossy(&mcp_out.stderr)
    );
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

#[test]
#[allow(clippy::too_many_lines)]
fn cli_trust_subcommand_piped_refusal_check_exit_3_and_trust_workspace_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let root = Tmp::new()?;
  let (home, stats_dir, bin_dir) = (root.0.join("home"), root.0.join("stats"), root.0.join("bin"));
  let (ws_a, ws_b) = (root.0.join("ws_a"), root.0.join("ws_b"));
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&bin_dir)?;
  for ws in [&ws_a, &ws_b] {
    fs::create_dir_all(ws.join("src"))?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"qa\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
  }
  fs::copy(bin, bin_dir.join(if cfg!(windows) { "rust-analyzer.exe" } else { "rust-analyzer" }))?;

  let kvor_dir = home.join(".kvor");
  let store_file = kvor_dir.join(TRUST_STORE_FILE_NAME);

  // 1. `kvor trust <dir>` with piped stdin (`y\n`) must be refused with exit 2 and never create a store.
  let mut piped = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .arg("trust")
    .arg(&ws_a)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut stdin) = piped.stdin.take() {
    stdin.write_all(b"y\n")?;
    stdin.flush()?;
  }
  let piped_out = piped.wait_with_output()?;
  assert_eq!(piped_out.status.code(), Some(2), "piped `kvor trust` must exit 2: {}", String::from_utf8_lossy(&piped_out.stderr));
  assert!(String::from_utf8_lossy(&piped_out.stderr).contains("terminal"), "stderr={}", String::from_utf8_lossy(&piped_out.stderr));
  assert!(!store_file.exists(), "piped `kvor trust` must never write store");

  // 2. `--yes` is rejected with exit 2.
  let yes_out = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["trust", "--yes"])
    .arg(&ws_a)
    .output()?;
  assert_eq!(yes_out.status.code(), Some(2));
  assert!(!store_file.exists());

  // 3. `kvor trust --list` on missing store succeeds cleanly with empty output.
  let list_empty = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["trust", "--list"])
    .output()?;
  assert_eq!(list_empty.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&list_empty.stderr));
  assert_eq!(list_empty.stdout, b"");

  // 4. Untrusted `kvor check` on Rust-only workspace skips rust-analyzer BEFORE PATH/spawn and exits 3.
  let chk_untrusted = Command::new(bin)
    .current_dir(&ws_a)
    .env("PATH", &bin_dir)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["check", "src/lib.rs", "--json"])
    .output()?;
  assert_eq!(chk_untrusted.status.code(), Some(3), "stderr={}", String::from_utf8_lossy(&chk_untrusted.stderr));
  let chk_json = parse_json_bytes(&chk_untrusted.stdout)?;
  assert_eq!(chk_json.get("checked_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(chk_json.get("skipped_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(
    chk_json.get("skipped_untrusted").and_then(JsonValue::as_array).map(|a| a.iter().filter_map(JsonValue::as_str).collect::<Vec<_>>()),
    Some(vec!["rust-analyzer"])
  );
  assert!(chk_json.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));

  // 5. `--trust-workspace` unblocks reaching the decoy rust-analyzer (exits 2 check_error, not 3), without persisting trust.
  let chk_trusted = Command::new(bin)
    .current_dir(&ws_a)
    .env("PATH", &bin_dir)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["check", "src/lib.rs", "--trust-workspace", "--json"])
    .output()?;
  assert_eq!(chk_trusted.status.code(), Some(2), "trusted check should attempt spawn and fail handshake: {}", String::from_utf8_lossy(&chk_trusted.stdout));
  assert_eq!(parse_json_bytes(&chk_trusted.stdout)?.get("code").and_then(JsonValue::as_str), Some("check_error"));
  assert!(!store_file.exists(), "`--trust-workspace` must never persist trust");

  // 6. `kvor mcp --trust-workspace` trusts only ws_a, keeps ws_b untrusted after set_workspace, and never writes store.
  let mut mcp = Command::new(bin)
    .env("PATH", &bin_dir)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&root.0)
    .arg("--trust-workspace")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut si) = mcp.stdin.take() {
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/call", obj([("name", "set_workspace".into()), ("arguments", obj([("path", ws_b.display().to_string().into())]))])),
      rpc_request(3, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "src/lib.rs".into())]))])),
    ] {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }
  let mcp_out = mcp.wait_with_output()?;
  assert!(
    mcp_out.status.success() && mcp_out.stderr.is_empty(),
    "status={:?}, stderr={}",
    mcp_out.status,
    String::from_utf8_lossy(&mcp_out.stderr)
  );
  let replies: Vec<JsonValue> = String::from_utf8(mcp_out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
  let ws_b_txt = replies[2].get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("missing text")?;
  let ws_b_json = parse_json_bytes(ws_b_txt.as_bytes())?;
  assert_eq!(ws_b_json.get("skipped_files").and_then(JsonValue::as_u64), Some(1));
  assert!(ws_b_json.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));
  assert!(!store_file.exists());

  // 7. Corrupt store causes `kvor trust --list`/`--remove` to refuse (exit 2) and `kvor check` to fail closed (exit 3).
  fs::create_dir_all(&kvor_dir)?;
  fs::write(&store_file, b"{corrupt")?;
  let bad_list = Command::new(bin).env("USERPROFILE", &home).env("HOME", &home).args(["trust", "--list"]).output()?;
  assert_eq!(bad_list.status.code(), Some(2));
  let bad_rm = Command::new(bin).env("USERPROFILE", &home).env("HOME", &home).args(["trust", "--remove"]).arg(&ws_a).output()?;
  assert_eq!(bad_rm.status.code(), Some(2));
  let chk_corrupt = Command::new(bin)
    .current_dir(&ws_a)
    .env("PATH", &bin_dir)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["check", "src/lib.rs", "--json"])
    .output()?;
  assert_eq!(chk_corrupt.status.code(), Some(3));
  fs::remove_file(&store_file)?;

  // 8. `--list` and `--remove` work on a valid store.
  let root_a = TrustRoot::from_dir(&ws_a)?;
  assert!(add_trusted_root(&kvor_dir, &root_a)?);
  let list_ok = Command::new(bin).env("USERPROFILE", &home).env("HOME", &home).args(["trust", "--list"]).output()?;
  assert_eq!(list_ok.status.code(), Some(0));
  assert_eq!(String::from_utf8(list_ok.stdout)?.trim(), root_a.as_path().display().to_string());
  let rm_ok = Command::new(bin).env("USERPROFILE", &home).env("HOME", &home).args(["trust", "--remove"]).arg(&ws_a).output()?;
  assert_eq!(rm_ok.status.code(), Some(0));
  assert_eq!(load_store(&kvor_dir)?, Vec::<String>::new());
  Ok(())
}

#[test]
fn cli_mcp_read_only_flag_and_stateless_multi_root_e2e() -> Result<(), Box<dyn std::error::Error>> {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let root = Tmp::new()?;
  let (ws_a, ws_b, stats_dir) = (root.0.join("ws_a"), root.0.join("ws_b"), root.0.join("stats"));
  fs::create_dir_all(&ws_a)?;
  fs::create_dir_all(&ws_b)?;
  fs::write(ws_a.join("a.json"), "{\"x\":1}")?;
  fs::write(ws_b.join("b.json"), "{\"y\":2}\n")?;
  fs::write(ws_b.join("README.md"), "# readme\n")?;

  let mut mcp = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&ws_b)
    .arg("--read-only")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  if let Some(mut si) = mcp.stdin.take() {
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      rpc_request(3, "tools/call", obj([("name", "apply_safe_fixes".into()), ("arguments", obj([("path", "a.json".into())]))])),
      rpc_request(4, "tools/call", obj([("name", "validate_edit".into()), ("arguments", obj([("file", "a.json".into()), ("full_content", "{\"x\":2}\n".into()), ("write_if_clean", true.into())]))])),
    ] {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    if resolve_tool(ToolId::Tvek).is_some() {
      let req_dry = rpc_request(5, "tools/call", obj([("name", "validate_edit".into()), ("arguments", obj([("file", "a.json".into()), ("full_content", "{\"x\":2}\n".into()), ("write_if_clean", false.into())]))]));
      let req_diff = rpc_request(6, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("paths", JsonValue::Array(vec!["README.md".into(), "b.json".into()])), ("workspace", ws_b.display().to_string().into())]))]));
      for req in [req_dry, req_diff] {
        si.write_all(to_json_string(&req).as_bytes())?;
        si.write_all(b"\n")?;
      }
    }
    si.flush()?;
  }
  let out = mcp.wait_with_output()?;
  assert!(
    out.status.success() && out.stderr.is_empty(),
    "status={:?}, stderr={}",
    out.status,
    String::from_utf8_lossy(&out.stderr)
  );
  let replies: Vec<JsonValue> = String::from_utf8(out.stdout)?.lines().map(|l| parse_json_bytes(l.as_bytes())).collect::<Result<_, _>>()?;
  let instr = replies[0].get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).ok_or("instructions")?;
  assert!(instr.contains("Read-only mode"));
  let tools = replies[1].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).ok_or("tools")?;
  assert_eq!(tools.len(), 6);

  let parse_tc = |r: &JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
    let res = r.get("result").ok_or("res")?;
    let t = res.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("txt")?;
    Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json_bytes(t.as_bytes())?))
  };
  let (e3, p3) = parse_tc(&replies[2])?;
  assert!(e3 && p3.get("error").and_then(JsonValue::as_str) == Some("read_only"));
  let (e4, p4) = parse_tc(&replies[3])?;
  assert!(e4 && p4.get("error").and_then(JsonValue::as_str) == Some("read_only"));
  assert_eq!(fs::read_to_string(ws_a.join("a.json"))?, "{\"x\":1}");

  if resolve_tool(ToolId::Tvek).is_some() {
    let (e5, p5) = parse_tc(&replies[4])?;
    assert!(!e5 && p5.get("clean").and_then(JsonValue::as_bool) == Some(true) && p5.get("committed").and_then(JsonValue::as_bool) == Some(false));
    let (e6, p6) = parse_tc(&replies[5])?;
    assert!(!e6 && p6.get("checked_files").and_then(JsonValue::as_u64) == Some(1) && p6.get("skipped_files").and_then(JsonValue::as_u64) == Some(1));
    assert!(p6.get("counts").is_some() && p6.get("server_status").is_some());
  }
  Ok(())
}
