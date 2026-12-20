#![forbid(unsafe_code)]

use kvor_core::{AllowedRoots, StatsStore, ToolId, WorkspaceSession, resolve_tool};
use kvor_json::{
  JsonValue, obj, parse_json, parse_json_bytes, rpc_request, to_json_string,
};
use kvor_mcp::{McpDispatcher, WireStyle, run_stdio_server, write_mcp_frame};
use std::fs;
use std::io::{self, BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static E2E_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);

impl TempDir {
  fn new(tag: &str) -> io::Result<Self> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-cli-tel-{tag}-{}-{}",
      std::process::id(),
      E2E_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn make_dir_link(target_dir: &Path, link_path: &Path) -> bool {
  #[cfg(windows)]
  {
    Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(link_path)
      .arg(target_dir)
      .output()
      .is_ok_and(|out| out.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target_dir, link_path).is_ok()
  }
}

fn tool_call_req(id: u64, name: &str, args: JsonValue) -> JsonValue {
  rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]))
}

fn assert_exact_keys(val: &JsonValue, allowed: &[&str], ctx: &str) {
  let JsonValue::Object(fields) = val else {
    panic!("{ctx}: expected JSON object, got {val:?}");
  };
  for (key, _) in fields {
    assert!(
      allowed.contains(&key.as_str()),
      "{ctx}: unexpected telemetry/wire key `{key}` in {}",
      to_json_string(val)
    );
  }
}

fn unwrap_tool_reply(
  rpc_msg: &JsonValue,
  expected_inner_keys: &[&str],
) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  assert_exact_keys(rpc_msg, &["jsonrpc", "id", "result"], "rpc envelope");
  let result = rpc_msg.get("result").ok_or("missing result")?;
  assert_exact_keys(result, &["content", "isError"], "mcp tool result");
  let is_err = result.get("isError").and_then(JsonValue::as_bool).ok_or("missing isError")?;
  let content = result.get("content").and_then(JsonValue::as_array).ok_or("missing content")?;
  assert_eq!(content.len(), 1);
  assert_exact_keys(&content[0], &["type", "text"], "mcp content item");
  assert_eq!(content[0].get("type").and_then(JsonValue::as_str), Some("text"));
  let inner_raw = content[0].get("text").and_then(JsonValue::as_str).ok_or("missing text")?;
  let inner = parse_json(inner_raw)?;
  if !is_err && !expected_inner_keys.is_empty() {
    assert_exact_keys(&inner, expected_inner_keys, "tool payload");
  }
  Ok((is_err, inner))
}

fn assert_disk_privacy(stats_dir: &Path, forbidden: &[&str]) -> TestResult {
  for entry in fs::read_dir(stats_dir)? {
    let path = entry?.path();
    if path.is_file() {
      let raw = fs::read(&path)?;
      let text = String::from_utf8_lossy(&raw);
      for secret in forbidden {
        assert!(!text.contains(secret), "leaked `{secret}` in {}", path.display());
      }
    }
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_dispatcher_and_stdio_zero_wire_tax_and_token_accounting() -> TestResult {
  let tmp = TempDir::new("disp")?;
  let parent = tmp.0.join("SECRET_PARENT_HOST_DIR");
  let ws_a = parent.join("project_alpha");
  let ws_b = parent.join("project_beta");
  let outside = tmp.0.join("OUTSIDE_DENIED_DIR");
  fs::create_dir_all(&ws_a)?;
  fs::create_dir_all(&ws_b)?;
  fs::create_dir_all(&outside)?;

  let pad = "token_word_seq ".repeat(140);
  let sym_json = format!("{{\"SECRET_SYM_TARGET\": 42, \"pad\": \"{pad}\"}}\n");
  let edit_json = format!("{{\"counter_val\": 10, \"pad\": \"{pad}\"}}\n");
  let unformatted_json = format!("{{\"compact_key\":1,\"arr\":[2,3],\"pad\":\"{pad}\"}}");
  fs::write(ws_a.join("SECRET_SYM_CFG.json"), &sym_json)?;
  fs::write(ws_a.join("SECRET_EDIT_CFG.json"), &edit_json)?;
  fs::write(ws_a.join("SECRET_FIX_CFG.json"), &unformatted_json)?;

  let all_stats_dir = tmp.0.join("all_stats");
  let all_store = StatsStore::new(all_stats_dir.clone())?;
  let allowed = AllowedRoots::new([&ws_a, &ws_b])?;
  let session = Arc::new(
    WorkspaceSession::new(allowed.clone(), &ws_a)?.with_stats_store(all_store.clone()),
  );
  let dispatcher = McpDispatcher::new(Arc::clone(&session));

  // Verify initialize, ping, tools/list have zero extra fields and record 0 telemetry calls
  let init_rep = dispatcher
    .handle_value(&rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])))
    .ok_or("init reply")?;
  assert_exact_keys(&init_rep, &["jsonrpc", "id", "result"], "init");
  assert_exact_keys(
    init_rep.get("result").ok_or("init res")?,
    &["protocolVersion", "capabilities", "serverInfo", "instructions"],
    "init.result",
  );
  let ping_rep = dispatcher.handle_value(&rpc_request(2, "ping", obj(Vec::<(&str, JsonValue)>::new()))).ok_or("ping")?;
  assert_exact_keys(ping_rep.get("result").ok_or("ping res")?, &[], "ping.result");

  let list_reply = dispatcher.handle_value(&rpc_request(3, "tools/list", obj(Vec::<(&str, JsonValue)>::new()))).ok_or("list")?;
  let list_body = list_reply.get("result").ok_or("list res")?;
  assert_exact_keys(list_body, &["tools"], "tools/list");
  let tools = list_body.get("tools").and_then(JsonValue::as_array).ok_or("tools arr")?;
  assert_eq!(tools.len(), 7);
  for tool_def in tools {
    assert_exact_keys(tool_def, &["name", "description", "inputSchema"], "tool schema");
  }
  assert_eq!(all_store.query(None)?.totals.0[0], 0, "handshakes must not count as tool calls");

  // Empty and >64 batch arrays must return -32600 without recording tool calls
  let empty_batch = dispatcher.handle_value(&JsonValue::Array(Vec::new())).ok_or("empty batch")?;
  assert_eq!(empty_batch.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32600));
  let huge_batch = dispatcher
    .handle_value(&JsonValue::Array(vec![rpc_request(1, "ping", JsonValue::Null); 65]))
    .ok_or("huge batch")?;
  assert_eq!(huge_batch.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32600));
  assert_eq!(all_store.query(None)?.totals.0[0], 0);

  // set_workspace ok + confinement error
  let sw_ok = dispatcher
    .handle_value(&tool_call_req(4, "set_workspace", obj([("path", ws_b.display().to_string().into())])))
    .ok_or("sw ok")?;
  let (sw_err_flag, _) = unwrap_tool_reply(
    &sw_ok,
    &[
      "workspace",
      "detected_languages",
      "available_tools",
      "tool_scope",
      "detected_stacks",
      "active_tools",
      "missing_active_tools",
      "untrusted_active_tools",
      "inactive_languages",
    ],
  )?;
  assert!(!sw_err_flag);

  let sw_bad = dispatcher
    .handle_value(&tool_call_req(5, "set_workspace", obj([("path", outside.display().to_string().into())])))
    .ok_or("sw bad")?;
  let (sw_bad_flag, _) = unwrap_tool_reply(&sw_bad, &[])?;
  assert!(sw_bad_flag);

  let _ = dispatcher
    .handle_value(&tool_call_req(6, "set_workspace", obj([("path", ws_a.display().to_string().into())])))
    .ok_or("sw back")?;

  // Unknown tool -> JSON-RPC -32602 error, closed `invalid_call` bucket, errors == 1, tokens_saved == 0
  let unk_rep = dispatcher
    .handle_value(&tool_call_req(7, "SECRET_CUSTOM_TOOL", obj(Vec::<(&str, JsonValue)>::new())))
    .ok_or("unk")?;
  assert_exact_keys(&unk_rep, &["jsonrpc", "id", "error"], "invalid_call");

  if resolve_tool(ToolId::Tvek).is_some() {
    // Isolated exact checks via McpDispatcher for hunk vs full_content validate_edit, inspect_symbol, apply_safe_fixes, get_diagnostics
    let run_isolated = |label: &str, req: &JsonValue, expected_keys: &[&str]| -> Result<(bool, kvor_core::CounterRow), Box<dyn std::error::Error>> {
      let iso_store = StatsStore::new(tmp.0.join(format!("iso_{label}")))?;
      let iso_sess = Arc::new(WorkspaceSession::new(allowed.clone(), &ws_a)?.with_stats_store(iso_store.clone()));
      let iso_disp = McpDispatcher::new(Arc::clone(&iso_sess));
      let rep = iso_disp.handle_value(req).ok_or("no reply")?;
      let (is_err, _) = unwrap_tool_reply(&rep, expected_keys)?;
      // Also drive through main stdio batch stream below; shut down isolated session so counters flush
      iso_sess.shutdown();
      Ok((is_err, iso_store.query(None)?.totals))
    };

    // 1. inspect_symbol ok vs error
    let (ins_err, ins_row) = run_isolated(
      "ins_ok",
      &tool_call_req(10, "inspect_symbol", obj([("file", "SECRET_SYM_CFG.json".into()), ("line", 1.into()), ("symbol", "SECRET_SYM_TARGET".into())])),
      &["file", "matched_line", "hover", "definitions", "prod_references", "test_references", "total_references", "next_cursor", "server_status"],
    )?;
    assert!(!ins_err && ins_row.0[8] > 0 && ins_row.0[9] > 0);

    let (ins_miss_err, ins_miss_row) = run_isolated(
      "ins_err",
      &tool_call_req(11, "inspect_symbol", obj([("file", "SECRET_SYM_CFG.json".into()), ("line", 1.into()), ("symbol", "MISSING_KEY".into())])),
      &[],
    )?;
    assert!(ins_miss_err && ins_miss_row.0[1] == 1 && ins_miss_row.0[9] == 0);

    // 2. validate_edit: full_content (tokens_saved == 0) vs hunk uncommitted (tokens_saved > 0) vs hunk committed (2x) vs error
    let ve_keys = &[
      "file",
      "clean",
      "committed",
      "introduced_error_count",
      "resolved_count",
      "pre_existing_count",
      "introduced_diagnostics",
      "server_status",
    ];
    let (fc_err, fc_row) = run_isolated(
      "ve_fc",
      &tool_call_req(
        12,
        "validate_edit",
        obj([("file", "SECRET_EDIT_CFG.json".into()), ("full_content", edit_json.as_str().into()), ("write_if_clean", false.into())]),
      ),
      ve_keys,
    )?;
    assert!(!fc_err && fc_row.0[8] > 0 && fc_row.0[9] == 0, "full_content must record tokens_saved == 0");

    let hunk_arg = JsonValue::Array(vec![obj([("old_text", "10".into()), ("new_text", "20".into())])]);
    let (uncomm_err, uncomm_row) = run_isolated(
      "ve_hunk_uncomm",
      &tool_call_req(
        13,
        "validate_edit",
        obj([("file", "SECRET_EDIT_CFG.json".into()), ("edits", hunk_arg.clone()), ("write_if_clean", false.into())]),
      ),
      ve_keys,
    )?;
    assert!(!uncomm_err && uncomm_row.0[8] > 0 && uncomm_row.0[9] > 0);

    let (commit_err, commit_row) = run_isolated(
      "ve_hunk_comm",
      &tool_call_req(
        14,
        "validate_edit",
        obj([("file", "SECRET_EDIT_CFG.json".into()), ("edits", hunk_arg), ("write_if_clean", true.into())]),
      ),
      ve_keys,
    )?;
    assert!(!commit_err && commit_row.0[9] > uncomm_row.0[9]);

    let (ve_bad_err, ve_bad_row) = run_isolated(
      "ve_err",
      &tool_call_req(
        15,
        "validate_edit",
        obj([("file", "SECRET_EDIT_CFG.json".into()), ("edits", JsonValue::Array(vec![obj([("old_text", "NO_SUCH_TEXT".into()), ("new_text", "1".into())])]))]),
      ),
      &[],
    )?;
    assert!(ve_bad_err && ve_bad_row.0[1] == 1 && ve_bad_row.0[9] == 0);

    // 3. Drive run_stdio_server over NDJSON + Content-Length across all tools into `all_store`
    let stdio_sess = Arc::new(WorkspaceSession::new(allowed, &ws_a)?.with_stats_store(all_store.clone()));
    let mut wire_in = Vec::new();
    for req in [
      tool_call_req(20, "get_diagnostics", obj([("path", "SECRET_SYM_CFG.json".into())])),
      tool_call_req(21, "get_diagnostics", obj([("path", "SECRET_SYM_CFG.json".into())])),
      tool_call_req(22, "inspect_symbol", obj([("file", "SECRET_SYM_CFG.json".into()), ("line", 1.into()), ("symbol", "SECRET_SYM_TARGET".into())])),
      tool_call_req(23, "apply_safe_fixes", obj([("path", "SECRET_FIX_CFG.json".into()), ("format", true.into())])),
      tool_call_req(24, "apply_safe_fixes", obj([("path", "SECRET_FIX_CFG.json".into()), ("format", true.into())])),
    ] {
      wire_in.extend_from_slice(to_json_string(&req).as_bytes());
      wire_in.push(b'\n');
    }
    let mut scratch = Vec::new();
    write_mcp_frame(
      &mut wire_in,
      &tool_call_req(
        25,
        "validate_edit",
        obj([
          ("file", "SECRET_EDIT_CFG.json".into()),
          ("edits", JsonValue::Array(vec![obj([("old_text", "20".into()), ("new_text", "30".into())])])),
          ("write_if_clean", true.into()),
        ]),
      ),
      WireStyle::ContentLength,
      &mut scratch,
    )?;

    let mut wire_out = Vec::new();
    run_stdio_server(BufReader::new(Cursor::new(wire_in)), &mut wire_out, stdio_sess)?;
    let wire_str = String::from_utf8(wire_out)?;
    let cl_idx = wire_str.find("Content-Length:").ok_or("missing Content-Length reply")?;
    for line in wire_str[..cl_idx].lines() {
      let msg = parse_json(line)?;
      let _ = unwrap_tool_reply(&msg, &[])?;
    }
    let (_, cl_body) = wire_str[cl_idx..].split_once("\r\n\r\n").ok_or("missing CL body")?;
    let _ = unwrap_tool_reply(&parse_json(cl_body)?, &[])?;
  }

  drop(dispatcher);
  session.shutdown();

  // Inspect live shards before query() compaction AND history.json after query() compaction
  let secrets = [
    "SECRET_PARENT_HOST_DIR",
    "OUTSIDE_DENIED_DIR",
    "SECRET_SYM_CFG",
    "SECRET_EDIT_CFG",
    "SECRET_FIX_CFG",
    "SECRET_SYM_TARGET",
    "SECRET_CUSTOM_TOOL",
    "token_word_seq",
  ];
  assert_disk_privacy(&all_stats_dir, &secrets)?;

  let merged = all_store.query(None)?;
  assert!(merged.totals.0[0] >= 4 && merged.totals.0[8] > 0);
  assert_eq!(merged.by_mcp_tool["set_workspace"].0[9], 0);
  assert_eq!(merged.by_mcp_tool["set_workspace"].0[1], 1);
  assert_eq!(merged.by_mcp_tool["invalid_call"].0[1], 1);
  assert_eq!(merged.by_mcp_tool["invalid_call"].0[9], 0);
  if resolve_tool(ToolId::Tvek).is_some() {
    assert!(merged.totals.0[2] >= 1, "expected VFS cache hits >= 1");
    assert!(merged.totals.0[9] > 0, "expected positive tokens_saved");
  }
  assert_disk_privacy(&all_stats_dir, &secrets)?;
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_subprocess_mcp_to_stats_normalization_reset_and_symlink_fail_modes() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = TempDir::new("subproc")?;
  let stats_dir = tmp.0.join("isolated_stats");
  let ancestor = tmp.0.join("SECRET_ANCESTOR_77");
  let ws_alpha = ancestor.join("ws_alpha");
  let ws_beta = ancestor.join("ws_beta");
  fs::create_dir_all(&ws_alpha)?;
  fs::create_dir_all(&ws_beta)?;

  let pad = "cli_pad_tok ".repeat(120);
  fs::write(ws_alpha.join("CONFIDENTIAL_FILE.json"), format!("{{\"CONFIDENTIAL_KEY\":1,\"pad\":\"{pad}\"}}"))?;
  fs::write(ws_beta.join("BETA_FILE.json"), "{\"beta_ok\": true}\n")?;

  // 1. Spawn `kvor mcp` subprocess with KVOR_STATS_DIR isolated from real ~/.kvor/stats
  let mut mcp_child = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["mcp", "--workspace"])
    .arg(&ws_alpha)
    .arg("--allowed-root")
    .arg(&ancestor)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

  let has_tvek = resolve_tool(ToolId::Tvek).is_some();
  if let Some(mut stdin) = mcp_child.stdin.take() {
    let mut frames = vec![
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      tool_call_req(3, "set_workspace", obj([("path", ws_beta.display().to_string().into())])),
      tool_call_req(4, "set_workspace", obj([("path", "../outside_escape".into())])),
      tool_call_req(5, "set_workspace", obj([("path", ws_alpha.display().to_string().into())])),
      tool_call_req(6, "nonexistent_tool", obj(Vec::<(&str, JsonValue)>::new())),
    ];
    if has_tvek {
      frames.extend([
        tool_call_req(7, "get_diagnostics", obj([("path", "CONFIDENTIAL_FILE.json".into())])),
        tool_call_req(8, "get_diagnostics", obj([("path", "CONFIDENTIAL_FILE.json".into())])),
        tool_call_req(
          9,
          "inspect_symbol",
          obj([("file", "CONFIDENTIAL_FILE.json".into()), ("line", 1.into()), ("symbol", "CONFIDENTIAL_KEY".into())]),
        ),
        tool_call_req(
          10,
          "validate_edit",
          obj([
            ("file", "CONFIDENTIAL_FILE.json".into()),
            ("edits", JsonValue::Array(vec![obj([("old_text", ":1,".into()), ("new_text", ":2,".into())])])),
            ("write_if_clean", true.into()),
          ]),
        ),
        tool_call_req(11, "apply_safe_fixes", obj([("path", "CONFIDENTIAL_FILE.json".into()), ("format", true.into())])),
      ]);
    }
    for frame in frames {
      stdin.write_all(to_json_string(&frame).as_bytes())?;
      stdin.write_all(b"\n")?;
    }
    stdin.flush()?;
  }

  let mcp_out = mcp_child.wait_with_output()?;
  assert!(mcp_out.status.success() && mcp_out.stderr.is_empty());
  for line in String::from_utf8(mcp_out.stdout)?.lines() {
    let parsed = parse_json(line)?;
    assert_exact_keys(&parsed, &["jsonrpc", "id", "result", "error"], "subprocess wire");
  }

  // Verify raw stats_dir privacy right after `kvor mcp` exits
  assert_disk_privacy(
    &stats_dir,
    &["SECRET_ANCESTOR_77", "CONFIDENTIAL_FILE", "CONFIDENTIAL_KEY", "BETA_FILE", "outside_escape"],
  )?;

  // 2. Run `kvor stats` (human summary)
  let human_out = Command::new(bin).env("KVOR_STATS_DIR", &stats_dir).arg("stats").output()?;
  assert!(human_out.status.success());
  let human_str = String::from_utf8(human_out.stdout)?;
  assert!(human_str.contains("Calls:") && human_str.contains("Tokens:") && human_str.contains("By MCP Tool"));
  assert!(!human_str.contains("SECRET_ANCESTOR_77") && !human_str.contains("CONFIDENTIAL_FILE"));

  // 3. Run `kvor stats --json`
  let json_out = Command::new(bin).env("KVOR_STATS_DIR", &stats_dir).args(["stats", "--json"]).output()?;
  assert!(json_out.status.success());
  let all_json = parse_json_bytes(&json_out.stdout)?;
  assert_eq!(all_json.get("schema_version").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(all_json.get("workspace_count").and_then(JsonValue::as_u64), Some(2));
  let all_calls = all_json.get("totals").and_then(|t| t.get("calls")).and_then(JsonValue::as_u64).unwrap_or(0);
  let all_used = all_json.get("totals").and_then(|t| t.get("tokens_used")).and_then(JsonValue::as_u64).unwrap_or(0);
  assert!(all_calls >= 4 && all_used > 0);
  if has_tvek {
    let all_saved = all_json.get("totals").and_then(|t| t.get("tokens_saved")).and_then(JsonValue::as_u64).unwrap_or(0);
    assert!(all_saved > 0);
  }

  // 4. Run `kvor stats --workspace <variant> --json` across normal, trailing-slash, and slash-variant paths!
  let base_str = ws_alpha.display().to_string();
  let win_variant = (cfg!(windows) && base_str.as_bytes().get(1) == Some(&b':')).then(|| {
    let mut toggled = base_str.replace('\\', "/");
    let drive = toggled.as_bytes()[0];
    let flipped = if drive.is_ascii_uppercase() { drive.to_ascii_lowercase() } else { drive.to_ascii_uppercase() };
    toggled.replace_range(0..1, &char::from(flipped).to_string());
    format!("{toggled}///")
  });
  let ws_variants: Vec<String> = [
    base_str.clone(),
    format!("{base_str}{}", std::path::MAIN_SEPARATOR),
    format!("{}/", base_str.replace('\\', "/")),
    format!("{}/.", base_str.replace('\\', "/")),
  ]
  .into_iter()
  .chain(win_variant)
  .collect();

  let mut expected_filter_and_calls: Option<(JsonValue, u64)> = None;
  for variant in &ws_variants {
    let ws_out = Command::new(bin)
      .env("KVOR_STATS_DIR", &stats_dir)
      .args(["stats", "--json"])
      .arg(format!("--workspace={variant}"))
      .output()?;
    assert!(ws_out.status.success(), "variant `{variant}` failed: {}", String::from_utf8_lossy(&ws_out.stderr));
    let ws_json = parse_json_bytes(&ws_out.stdout)?;
    let filter_obj = ws_json.get("workspace_filter").cloned().ok_or("missing workspace_filter")?;
    assert!(!filter_obj.is_null());
    let ws_calls = ws_json.get("totals").and_then(|t| t.get("calls")).and_then(JsonValue::as_u64).ok_or("calls")?;
    assert!(ws_calls > 0 && ws_calls < all_calls, "workspace filter must exclude ws_beta calls");
    if let Some((ref exp_filter, exp_calls)) = expected_filter_and_calls {
      assert_eq!(&filter_obj, exp_filter, "hash/leaf mismatch for `{variant}`");
      assert_eq!(ws_calls, exp_calls, "call count mismatch for `{variant}`");
    } else {
      expected_filter_and_calls = Some((filter_obj, ws_calls));
    }
  }

  // 5. Mutual exclusion (`--reset --workspace`) and invalid workspace path
  let bad_flags = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["stats", "--reset", "--json", "--workspace"])
    .arg(&ws_alpha)
    .output()?;
  assert_eq!(bad_flags.status.code(), Some(2));

  let missing_ws = tmp.0.join("MISSING_SECRET_WS_PROBE");
  let bad_ws = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["stats", "--json", "--workspace"])
    .arg(&missing_ws)
    .output()?;
  assert_eq!(bad_ws.status.code(), Some(2));
  let bad_ws_json = parse_json_bytes(&bad_ws.stdout)?;
  assert_eq!(bad_ws_json.get("code").and_then(JsonValue::as_str), Some("path_error"));
  assert!(!to_json_string(&bad_ws_json).contains("MISSING_SECRET_WS_PROBE"));

  // 6. Run `kvor stats --reset --json` and verify complete zeroing
  let reset_out = Command::new(bin).env("KVOR_STATS_DIR", &stats_dir).args(["stats", "--reset", "--json"]).output()?;
  assert!(reset_out.status.success());
  let reset_json = parse_json_bytes(&reset_out.stdout)?;
  assert_eq!(reset_json.get("reset").and_then(JsonValue::as_bool), Some(true));

  let after_json_out = Command::new(bin).env("KVOR_STATS_DIR", &stats_dir).args(["stats", "--json"]).output()?;
  assert!(after_json_out.status.success());
  let after_json = parse_json_bytes(&after_json_out.stdout)?;
  assert_eq!(after_json.get("totals").and_then(|t| t.get("calls")).and_then(JsonValue::as_u64), Some(0));
  assert_eq!(after_json.get("workspace_count").and_then(JsonValue::as_u64), Some(0));

  let after_human = Command::new(bin).env("KVOR_STATS_DIR", &stats_dir).arg("stats").output()?;
  assert!(String::from_utf8(after_human.stdout)?.contains("(no recorded MCP tool calls)"));

  // 7. Symlinked KVOR_STATS_DIR: `kvor mcp` MUST fail open; `kvor stats` MUST fail closed!
  let real_target = tmp.0.join("sym_target");
  fs::create_dir_all(&real_target)?;
  let sym_stats = tmp.0.join("sym_stats_link");
  if make_dir_link(&real_target, &sym_stats) {
    let mut mcp_sym = Command::new(bin)
      .env("KVOR_STATS_DIR", &sym_stats)
      .args(["mcp", "--workspace"])
      .arg(&ws_alpha)
      .arg("--allowed-root")
      .arg(&ancestor)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()?;
    if let Some(mut stdin) = mcp_sym.stdin.take() {
      let req = tool_call_req(1, "set_workspace", obj([("path", ws_beta.display().to_string().into())]));
      stdin.write_all(to_json_string(&req).as_bytes())?;
      stdin.write_all(b"\n")?;
      stdin.flush()?;
    }
    let mcp_sym_out = mcp_sym.wait_with_output()?;
    assert!(mcp_sym_out.status.success(), "MCP must fail open on symlinked KVOR_STATS_DIR");
    let mcp_sym_reply = parse_json_bytes(mcp_sym_out.stdout.trim_ascii())?;
    let (sym_tool_err, _) = unwrap_tool_reply(
      &mcp_sym_reply,
      &[
        "workspace",
        "detected_languages",
        "available_tools",
        "tool_scope",
        "detected_stacks",
        "active_tools",
        "missing_active_tools",
        "untrusted_active_tools",
        "inactive_languages",
      ],
    )?;
    assert!(!sym_tool_err);
    assert_eq!(fs::read_dir(&real_target)?.count(), 0, "must write 0 files through symlinked stats_dir");

    let cli_sym_q = Command::new(bin).env("KVOR_STATS_DIR", &sym_stats).args(["stats", "--json"]).output()?;
    assert_eq!(cli_sym_q.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&cli_sym_q.stdout)?.get("code").and_then(JsonValue::as_str), Some("stats_error"));

    let cli_sym_r = Command::new(bin).env("KVOR_STATS_DIR", &sym_stats).args(["stats", "--reset", "--json"]).output()?;
    assert_eq!(cli_sym_r.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&cli_sym_r.stdout)?.get("code").and_then(JsonValue::as_str), Some("stats_error"));
  }

  Ok(())
}
