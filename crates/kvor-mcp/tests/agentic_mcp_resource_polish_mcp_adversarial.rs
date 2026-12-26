#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, MAX_EDIT_HINT_BYTES, MAX_FIND_SYMBOL_QUERY_BYTES,
  MAX_SAFE_FIX_PATHS, MAX_SNIPPET_BYTES, StatsStore, ToolId, TrustPolicy, WorkspaceSession,
  path_to_file_uri,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_request, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, norm_uri};
use kvor_mcp::stdio::{MAX_MCP_INSTRUCTIONS_BYTES, mcp_instructions_for_session};
use kvor_mcp::{
  MAX_DIAG_PAYLOAD_BYTES, McpConfig, McpDispatcher, mcp_instructions, run_stdio_server_with_config,
  tools_list_result, tools_list_result_with_read_only,
};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-slice3-mcp-{tag}-{}-{nanos}-{seq}", std::process::id()));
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

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(v) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(v);
    }
    self.1.read(out)
  }
}

struct ChW(SyncSender<Vec<u8>>);

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
      return Ok(0);
    }
    self.0.send(data.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rng(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

fn call_tool(disp: &McpDispatcher, id: u64, name: &str, args: JsonValue) -> Result<JsonValue, Box<dyn std::error::Error>> {
  let req = rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]));
  disp.handle_value(&req).ok_or_else(|| "missing response".into())
}

fn unwrap_tool_text(resp: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let res = resp.get("result").ok_or_else(|| format!("expected result, got {resp:?}"))?;
  let is_err = res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false);
  let txt = res
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("missing text content")?;
  Ok((is_err, parse_json(txt)?))
}

#[test]
fn schema_7_tools_budget_find_symbol_and_readonly_hiding() -> TestResult {
  let rw = tools_list_result();
  let rw_bytes = to_json_string(&rw);
  assert!(rw_bytes.len() < 4608, "tools/list must fit < 4.5 KiB, got {} B", rw_bytes.len());
  let rw_arr = rw.get("tools").and_then(JsonValue::as_array).ok_or("tools array")?;
  let rw_names: Vec<&str> = rw_arr.iter().filter_map(|t| t.get("name").and_then(JsonValue::as_str)).collect();
  assert_eq!(
    rw_names,
    vec![
      "set_workspace",
      "get_diagnostics",
      "apply_safe_fixes",
      "inspect_symbol",
      "validate_edit",
      "file_outline",
      "find_symbol",
      "explore_graph",
    ]
  );

  let ro = tools_list_result_with_read_only(true);
  let readonly_arr = ro.get("tools").and_then(JsonValue::as_array).ok_or("ro tools array")?;
  let readonly_names: Vec<&str> = readonly_arr.iter().filter_map(|t| t.get("name").and_then(JsonValue::as_str)).collect();
  assert_eq!(
    readonly_names,
    vec![
      "set_workspace",
      "get_diagnostics",
      "inspect_symbol",
      "validate_edit",
      "file_outline",
      "find_symbol",
      "explore_graph",
    ]
  );

  for ro_flag in [false, true] {
    let ins = mcp_instructions(ro_flag);
    assert!(ins.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(ins.contains("find_symbol"));
    assert!(ins.contains("apply_safe_fixes"));
  }

  // Session instructions remain bounded <= 900 B and mention find_symbol
  let tmp = Tmp::new("schema")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"sc\"\n")?;
  let sess = WorkspaceSession::new(AllowedRoots::new([&ws])?, &ws)?.with_trust_policy(TrustPolicy::untrusted());
  let sins = mcp_instructions_for_session(&sess, true);
  assert!(sins.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
  assert!(sins.contains("find_symbol"));
  sess.shutdown();
  Ok(())
}

#[allow(clippy::too_many_lines)]
fn slice3_mock_spawner(
  spawn_log: Arc<Mutex<Vec<ToolId>>>,
  outside: PathBuf,
  many_symbols: Arc<AtomicBool>,
  fix_err: Arc<AtomicBool>,
) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root| {
    lk(&spawn_log).push(tool);
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (wsc, out_p, many, fe) = (subroot.to_path_buf(), outside.clone(), Arc::clone(&many_symbols), Arc::clone(&fix_err));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      let lib_u = path_to_file_uri(&wsc.join("src/lib.rs")).unwrap_or_default();
      let other_u = path_to_file_uri(&wsc.join("src/other.rs")).unwrap_or_default();
      let env_u = path_to_file_uri(&wsc.join(".env")).unwrap_or_default();
      let out_u = path_to_file_uri(&out_p).unwrap_or_default();

      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params")
          && let Some(td) = p.get("textDocument")
          && let Some(u) = td.get("uri").and_then(JsonValue::as_str)
          && let Some(t) = td
            .get("text")
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = docs.get(&norm_uri(&uri)).cloned().unwrap_or_default();

        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"workspaceSymbolProvider":true,"hoverProvider":true,"definitionProvider":true,"implementationProvider":true,"typeDefinitionProvider":true,"referencesProvider":true,"callHierarchyProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "workspace/symbol" => {
            if many.load(Ordering::SeqCst) {
              let mut arr = Vec::with_capacity(55);
              for i in 0..55 {
                let sym_name = format!("Sym_{i:02}_{}", "Z".repeat(220));
                arr.push(obj([
                  ("name", sym_name.into()),
                  ("kind", 12.into()),
                  ("containerName", "big_mod".into()),
                  ("location", obj([("uri", lib_u.clone().into()), ("range", rng(0, 0, 0, 3))])),
                ]));
              }
              JsonValue::Array(arr)
            } else {
              JsonValue::Array(vec![
                obj([("name", "Alpha".into()), ("kind", 12.into()), ("location", obj([("uri", lib_u.clone().into()), ("range", rng(0, 7, 0, 12))]))]),
                obj([("name", "AlphaStruct".into()), ("kind", 23.into()), ("location", obj([("uri", other_u.clone().into()), ("range", rng(0, 11, 0, 22))]))]),
                obj([("name", "AlphaSecret".into()), ("kind", 12.into()), ("location", obj([("uri", env_u.clone().into()), ("range", rng(0, 0, 0, 3))]))]),
                obj([("name", "AlphaOutside".into()), ("kind", 12.into()), ("location", obj([("uri", out_u.clone().into()), ("range", rng(0, 0, 0, 3))]))]),
              ])
            }
          }
          "textDocument/hover" => obj([("contents", "fn Alpha()".into())]),
          "textDocument/definition" => JsonValue::Array(vec![obj([("uri", lib_u.clone().into()), ("range", rng(0, 7, 0, 12))])]),
          "textDocument/implementation" => JsonValue::Array(vec![obj([("uri", other_u.clone().into()), ("range", rng(0, 0, 0, 5))])]),
          "textDocument/typeDefinition" => JsonValue::Array(vec![obj([("uri", other_u.clone().into()), ("range", rng(1, 0, 1, 5))])]),
          "textDocument/references" | "callHierarchy/incomingCalls" => JsonValue::Array(Vec::new()),
          "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
            ("name", "Alpha".into()),
            ("kind", 12.into()),
            ("uri", lib_u.clone().into()),
            ("range", rng(0, 0, 0, 12)),
            ("selectionRange", rng(0, 7, 0, 12)),
          ])]),
          "callHierarchy/outgoingCalls" => JsonValue::Array(vec![obj([
            ("to", obj([
              ("name", "callee_fn".into()),
              ("kind", 12.into()),
              ("uri", other_u.clone().into()),
              ("range", rng(1, 0, 1, 9)),
              ("selectionRange", rng(1, 0, 1, 9)),
            ])),
            ("fromRanges", JsonValue::Array(vec![rng(0, 17, 0, 26)])),
          ])]),
          "textDocument/codeAction" => {
            if txt.contains("NEEDS_FIX") {
              let repl = if fe.load(Ordering::SeqCst) { "BROKEN_FIX\n" } else { "pub fn ca_fixed() {}\n" };
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", repl.into())])]))]))])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/formatting" => {
            if txt.contains("ca_fixed") {
              JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "pub fn formatted_ok() {}\n".into())])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("BROKEN_FIX") || txt.contains("SYNTAX_ERR") {
              items.push(obj([("range", rng(0, 0, 0, 3)), ("severity", 1.into()), ("code", "E001".into()), ("message", "error".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "shutdown" => {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_adversarial_find_symbol_inspect_conflict_batch_fixes_and_readonly() -> TestResult {
  let tmp = Tmp::new("adv")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside.rs");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"mcp3\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn Alpha() { callee_fn(); }\n")?;
  fs::write(ws.join("src/other.rs"), format!("pub struct AlphaStruct {{}}\npub fn callee_fn() {{ let s = \"\x1b[31m\u{202E}{}\"; }}\n", "🦀".repeat(60)))?;
  fs::write(ws.join(".env"), "SECRET=1\n")?;
  fs::write(&outside, "pub fn AlphaOutside() {}\n")?;

  let spawns = Arc::new(Mutex::new(Vec::new()));
  let many = Arc::new(AtomicBool::new(false));
  let fix_err = Arc::new(AtomicBool::new(false));
  let spawner = slice3_mock_spawner(Arc::clone(&spawns), outside, Arc::clone(&many), Arc::clone(&fix_err));

  // 1. Untrusted read-only MCP dispatcher:
  //    - find_symbol spawns 0 servers & returns skipped_untrusted + hint
  //    - apply_safe_fixes (single & batch) rejected with error: "read_only"
  //    - validate_edit(write_if_clean: true, apply_safe_fixes: true) rejected with error: "read_only" and 0 disk writes
  //    - validate_edit(write_if_clean: false, apply_safe_fixes: true) rejected with -32602 InvalidParams
  {
    let ro_sess = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
        .with_trust_policy(TrustPolicy::untrusted())
        .with_read_only(true),
    );
    let ro_disp = McpDispatcher::new(Arc::clone(&ro_sess)).with_read_only(true);

    let fs_ut = call_tool(&ro_disp, 1, "find_symbol", obj([("query", "Alpha".into())]))?;
    let (is_err, body) = unwrap_tool_text(&fs_ut)?;
    assert!(!is_err);
    assert!(lk(&spawns).is_empty(), "untrusted find_symbol must never spawn: {:?}", *lk(&spawns));
    assert!(body.get("hint").and_then(JsonValue::as_str).is_some());
    assert_eq!(
      body.get("skipped_untrusted").and_then(JsonValue::as_array).map(|a| a.iter().filter_map(JsonValue::as_str).collect::<Vec<_>>()),
      Some(vec!["rust-analyzer"])
    );

    let ro_fx = call_tool(&ro_disp, 2, "apply_safe_fixes", obj([("paths", JsonValue::Array(vec!["src/lib.rs".into()]))]))?;
    let (is_err, body) = unwrap_tool_text(&ro_fx)?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("read_only"));

    let ro_ve = call_tool(
      &ro_disp,
      3,
      "validate_edit",
      obj([("file", "src/lib.rs".into()), ("full_content", "NEEDS_FIX\n".into()), ("write_if_clean", true.into()), ("apply_safe_fixes", true.into())]),
    )?;
    let (is_err, body) = unwrap_tool_text(&ro_ve)?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("read_only"));
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn Alpha() { callee_fn(); }\n");

    let bad_combo = call_tool(
      &ro_disp,
      4,
      "validate_edit",
      obj([("file", "src/lib.rs".into()), ("full_content", "x\n".into()), ("write_if_clean", false.into()), ("apply_safe_fixes", true.into())]),
    )?;
    assert_eq!(bad_combo.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
    ro_sess.shutdown();
  }

  // Verify telemetry records `find_symbol` under its own MCP bucket (not `invalid_call`)
  let stats_dir = tmp.0.join("stats");
  let store = StatsStore::new(stats_dir)?;
  let stats_sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted())
      .with_stats_store(store.clone()),
  );
  let stats_disp = McpDispatcher::new(Arc::clone(&stats_sess));
  let _ = call_tool(&stats_disp, 99, "find_symbol", obj([("query", "Alpha".into())]))?;
  stats_sess.shutdown();
  let rep = store.query(None)?;
  assert_eq!(rep.by_mcp_tool.get("find_symbol").map(|r| r.0[0]), Some(1));

  // 2. Trusted read-write MCP dispatcher
  let sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
  );
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // find_symbol InvalidParams checks
  for bad_args in [
    obj([("query", "".into())]),
    obj([("query", "   ".into())]),
    obj([("query", "x".repeat(MAX_FIND_SYMBOL_QUERY_BYTES + 1).into())]),
    obj([("query", "a\0b".into())]),
    obj([("query", "a\nb".into())]),
    obj([("query", "Alpha\u{202E}".into())]),
    obj([("query", "\u{200F}Alpha".into())]),
    obj([("query", "Alpha".into()), ("kind", "bogus_kind".into())]),
    obj([("query", "Alpha".into()), ("max_results", 0.into())]),
    obj([("query", "Alpha".into()), ("max_results", 51.into())]),
    obj([("query", "Alpha".into()), ("max_results", (-1_i64).into())]),
    obj([("query", "Alpha".into()), ("extra", 1.into())]),
  ] {
    let r = call_tool(&disp, 10, "find_symbol", bad_args)?;
    assert_eq!(r.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "expected -32602, got {r:?}");
  }

  // All 26 SymbolKind enum values accepted
  for kind in [
    "file", "module", "namespace", "package", "class", "method", "property", "field", "constructor",
    "enum", "interface", "function", "variable", "constant", "string", "number", "boolean", "array",
    "object", "key", "null", "enum_member", "struct", "event", "operator", "type_parameter",
  ] {
    let r = call_tool(&disp, 11, "find_symbol", obj([("query", "Alpha".into()), ("kind", kind.into())]))?;
    let (is_err, _) = unwrap_tool_text(&r)?;
    assert!(!is_err, "kind {kind} should be accepted");
  }

  // Payload cap <= 16 KiB on 55 large symbols
  many.store(true, Ordering::SeqCst);
  let cap_res = call_tool(&disp, 12, "find_symbol", obj([("query", "Sym".into()), ("max_results", 50.into())]))?;
  let (is_err, cap_body) = unwrap_tool_text(&cap_res)?;
  assert!(!is_err);
  assert!(to_json_string(&cap_body).len() <= MAX_DIAG_PAYLOAD_BYTES);
  assert_eq!(cap_body.get("truncated").and_then(JsonValue::as_bool), Some(true));
  many.store(false, Ordering::SeqCst);

  // inspect_symbol opt-in flags + snippet bounds + sanitization
  let ins_res = call_tool(
    &disp,
    13,
    "inspect_symbol",
    obj([
      ("file", "src/lib.rs".into()),
      ("line", 1.into()),
      ("symbol", "Alpha".into()),
      ("include_references", false.into()),
      ("include_implementations", true.into()),
      ("include_type_definition", true.into()),
      ("include_callees", true.into()),
      ("include_snippets", true.into()),
    ]),
  )?;
  let (is_err, ins_body) = unwrap_tool_text(&ins_res)?;
  assert!(!is_err);
  assert_eq!(ins_body.get("implementations_supported").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ins_body.get("type_definition_supported").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ins_body.get("callees_supported").and_then(JsonValue::as_bool), Some(true));
  let callee_snip = ins_body
    .get("callees")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("snippet"))
    .and_then(JsonValue::as_str)
    .ok_or("missing callee snippet")?;
  assert!(callee_snip.len() <= MAX_SNIPPET_BYTES && !callee_snip.contains('\x1b') && !callee_snip.contains('\u{202E}'));

  // EditConflict closest-match hint over MCP
  let miss_res = call_tool(
    &disp,
    14,
    "validate_edit",
    obj([
      ("file", "src/lib.rs".into()),
      ("edits", JsonValue::Array(vec![obj([("old_text", "pub fn Alpha() { wrong_body(); }".into()), ("new_text", "noop".into())])])),
    ]),
  )?;
  let (is_err, miss_body) = unwrap_tool_text(&miss_res)?;
  assert!(is_err);
  assert_eq!(miss_body.get("error").and_then(JsonValue::as_str), Some("edit_conflict"));
  assert_eq!(miss_body.get("closest_line").and_then(JsonValue::as_u64), Some(1));
  let hint_snip = miss_body.get("snippet").and_then(JsonValue::as_str).ok_or("missing snippet")?;
  assert!(hint_snip.len() <= MAX_EDIT_HINT_BYTES && hint_snip.contains("Alpha"));

  // apply_safe_fixes invalid param combos
  let too_many: Vec<JsonValue> = (0..=MAX_SAFE_FIX_PATHS).map(|_| JsonValue::from("src/lib.rs")).collect();
  for bad_fx in [
    obj(Vec::<(&str, JsonValue)>::new()),
    obj([("path", "src/lib.rs".into()), ("paths", JsonValue::Array(vec!["src/lib.rs".into()]))]),
    obj([("paths", JsonValue::Array(Vec::new()))]),
    obj([("paths", JsonValue::Array(too_many))]),
  ] {
    let r = call_tool(&disp, 15, "apply_safe_fixes", bad_fx)?;
    assert_eq!(r.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  }

  // validate_edit(write_if_clean: true, apply_safe_fixes: true) single & multi-file over stdio server (NDJSON)
  let mut wire_in = Vec::new();
  let req1 = rpc_request(
    20_u64,
    "tools/call",
    obj([
      ("name", "validate_edit".into()),
      ("arguments", obj([
        ("file", "src/lib.rs".into()),
        ("full_content", "NEEDS_FIX\n".into()),
        ("write_if_clean", true.into()),
        ("apply_safe_fixes", true.into()),
      ])),
    ]),
  );
  let req2 = rpc_request(
    21_u64,
    "tools/call",
    obj([
      ("name", "apply_safe_fixes".into()),
      ("arguments", obj([("paths", JsonValue::Array(vec!["src/lib.rs".into(), "src/other.rs".into()]))])),
    ]),
  );
  wire_in.extend_from_slice(to_json_string(&req1).as_bytes());
  wire_in.push(b'\n');
  wire_in.extend_from_slice(to_json_string(&req2).as_bytes());
  wire_in.push(b'\n');

  let mut wire_out = Vec::new();
  run_stdio_server_with_config(io::Cursor::new(wire_in), &mut wire_out, Arc::clone(&sess), McpConfig::default())?;
  let lines: Vec<&str> = std::str::from_utf8(&wire_out)?.lines().collect();
  assert_eq!(lines.len(), 2);

  let (_, ve_body) = unwrap_tool_text(&parse_json(lines[0])?)?;
  assert_eq!(ve_body.get("committed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ve_body.get("safe_fixes_applied").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ve_body.get("safe_fix_edits_applied").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn formatted_ok() {}\n");

  let (_, batch_body) = unwrap_tool_text(&parse_json(lines[1])?)?;
  assert_eq!(batch_body.get("changed_files").and_then(JsonValue::as_u64), Some(0));
  assert!(batch_body.get("results").and_then(JsonValue::as_array).is_some_and(|a| a.len() == 2));
  assert!(to_json_string(&batch_body).len() <= MAX_DIAG_PAYLOAD_BYTES);

  // Backward-compatible single-path apply_safe_fixes & multi-file validate_edit(changes, apply_safe_fixes: true)
  fs::write(ws.join("src/other.rs"), "NEEDS_FIX\n")?;
  let single_fx = call_tool(&disp, 22, "apply_safe_fixes", obj([("path", "src/other.rs".into())]))?;
  let (is_err, single_body) = unwrap_tool_text(&single_fx)?;
  assert!(!is_err);
  assert_eq!(single_body.get("path").and_then(JsonValue::as_str), Some("src/other.rs"));
  assert_eq!(single_body.get("changed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(single_body.get("edits_applied").and_then(JsonValue::as_u64), Some(2));
  assert!(single_body.get("diagnostics").is_some());

  let multi_ve = call_tool(
    &disp,
    23,
    "validate_edit",
    obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "src/lib.rs".into()), ("full_content", "NEEDS_FIX\n".into())]),
        obj([("file", "src/other.rs".into()), ("full_content", "NEEDS_FIX\n".into())]),
      ])),
      ("write_if_clean", true.into()),
      ("apply_safe_fixes", true.into()),
    ]),
  )?;
  let (is_err, multi_body) = unwrap_tool_text(&multi_ve)?;
  assert!(!is_err);
  assert_eq!(multi_body.get("committed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(multi_body.get("safe_fixes_applied").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(multi_body.get("safe_fix_edits_applied").and_then(JsonValue::as_u64), Some(4));

  Ok(())
}
