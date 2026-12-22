#![forbid(unsafe_code)]

use kvor_core::{AllowedRoots, CustomSpawner, ToolId, TrustPolicy, WorkspaceSession};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_mcp::{
  MAX_DIAG_PAYLOAD_BYTES, McpConfig, McpDispatcher, mcp_instructions,
  run_stdio_server_with_config, tools_list_result_with_read_only,
};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp {
  fn new(t: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!("kv-p5m-{t}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&p)?;
    Ok(Self(p))
  }
}
impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);
impl Read for ChR {
  fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(v) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(v);
    }
    self.1.read(o)
  }
}
struct ChW(SyncSender<Vec<u8>>);
impl Write for ChW {
  fn write(&mut self, d: &[u8]) -> io::Result<usize> {
    if d.is_empty() {
      return Ok(0);
    }
    self.0.send(d.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
    Ok(d.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn rg(l: u32, s: u32, e: u32) -> JsonValue {
  obj([
    ("start", obj([("line", l.into()), ("character", s.into())])),
    ("end", obj([("line", l.into()), ("character", e.into())])),
  ])
}

fn build_diag_items(txt: &str) -> Vec<JsonValue> {
  let mut items = Vec::new();
  if txt.contains("SEV_MIX") {
    for (sev, cnt) in [(1_u32, 2_u32), (2, 3), (3, 4), (4, 5)] {
      for idx in 0..cnt {
        items.push(obj([
          ("range", rg(0, idx, idx + 1)),
          ("severity", sev.into()),
          ("code", format!("C{sev}_{idx}").into()),
          ("message", format!("m-{sev}-{idx}").into()),
        ]));
      }
    }
  }
  if txt.contains("HUGE_ALL_SEV") {
    for k in 0..80_u32 {
      let sev = (k % 4) + 1;
      items.push(obj([
        ("range", rg(0, 0, 2)),
        ("severity", sev.into()),
        ("code", format!("H{k:03}").into()),
        ("message", format!("msg-{k}-{}", "x".repeat(360)).into()),
      ]));
    }
  }
  if txt.contains("SUB_WARN") {
    items.push(obj([("range", rg(0, 0, 1)), ("severity", 2.into()), ("code", "W1".into()), ("message", "sub warn".into())]));
    items.push(obj([("range", rg(0, 0, 1)), ("severity", 1.into()), ("code", "E1".into()), ("message", "sub err".into())]));
  }
  items
}

fn mock_spawner(spawns: Option<Arc<AtomicUsize>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, ws, root| {
    if let Some(c) = &spawns {
      c.fetch_add(1, Ordering::SeqCst);
    }
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw, wsc) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), ws.to_path_buf());
    thread::spawn(move || {
      let (mut wb, mut rb, mut texts) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params") {
          let u = p.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str);
          let t = p.get("textDocument").and_then(|t| t.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str);
          if let (Some(u), Some(t)) = (u, t) {
            texts.insert(u.to_owned(), t.to_owned());
          }
        }
        if meth == "initialized" && tool == ToolId::Ty {
          let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "ty-idx".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
          let _ = sw.flush();
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = texts.get(&u).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            if tool == ToolId::Ty && txt.contains("CRASH_TY") {
              return;
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(build_diag_items(&txt)))])
          }
          "textDocument/hover" => obj([("contents", format!("ws={}", wsc.display()).into())]),
          "textDocument/codeAction" | "textDocument/formatting" | "textDocument/definition" | "textDocument/references" => JsonValue::Array(Vec::new()),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  })
}

fn tp(resp: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let r = resp.get("result").ok_or("no result")?;
  let t = r.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("no text")?;
  Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(t)?))
}

fn tc(id: u64, name: &str, args: JsonValue) -> JsonValue {
  rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]))
}

#[test]
fn mcp_instructions_and_tools_list_schema_contracts() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("schema")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(&ws)?;

  for ro in [false, true] {
    let instr = mcp_instructions(ro);
    assert!(!instr.is_empty() && instr.len() <= 900, "len={}", instr.len());
    for kw in ["inspect_symbol", "validate_edit", "get_diagnostics", "paths", "workspace", "server_status", "wait_ready_ms", "untrusted_skipped", "hint"] {
      assert!(instr.contains(kw), "missing keyword {kw}");
    }
    assert_eq!(instr.contains("Read-only mode"), ro);

    let list = tools_list_result_with_read_only(ro);
    let tools = list.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
    assert_eq!(tools.len(), if ro { 6 } else { 7 });
    assert_eq!(tools.iter().any(|t| t.get("name").and_then(JsonValue::as_str) == Some("apply_safe_fixes")), !ro);
    for t in tools {
      let name = t.get("name").and_then(JsonValue::as_str).ok_or("name")?;
      let props = t.get("inputSchema").and_then(|s| s.get("properties")).ok_or("props")?;
      if name == "set_workspace" {
        assert!(props.get("workspace").is_none() && props.get("wait_ready_ms").is_none());
      } else {
        assert!(props.get("workspace").is_some(), "{name} missing workspace");
        let wrm = props.get("wait_ready_ms").ok_or("wait_ready_ms")?;
        assert_eq!((wrm.get("minimum").and_then(JsonValue::as_u64), wrm.get("maximum").and_then(JsonValue::as_u64)), (Some(0), Some(5000)));
      }
      if name == "get_diagnostics" {
        let paths = props.get("paths").ok_or("paths")?;
        assert_eq!((paths.get("minItems").and_then(JsonValue::as_u64), paths.get("maxItems").and_then(JsonValue::as_u64)), (Some(1), Some(64)));
      }
    }
  }

  // Session with read_only=true propagates to McpDispatcher::new(sess) even without with_read_only on dispatcher
  let sess_ro = Arc::new(WorkspaceSession::new(AllowedRoots::new([&ws])?, &ws)?.with_read_only(true));
  let disp_ro = McpDispatcher::new(sess_ro);
  assert!(disp_ro.is_read_only());
  let init_rep = disp_ro.handle_value(&rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())]))).ok_or("init")?;
  assert!(init_rep.get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).is_some_and(|s| s.contains("Read-only mode")));
  let list_rep = disp_ro.handle_value(&rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new()))).ok_or("list")?;
  assert_eq!(list_rep.get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(6));
  Ok(())
}

#[test]
fn mcp_read_only_rejects_mutations_and_allows_dry_run() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("ro")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.json"), "{\"x\":1}\n")?;
  let spawns = Arc::new(AtomicUsize::new(0));
  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_spawner(Some(Arc::clone(&spawns))), 1 << 20)?.with_read_only(true));

  let mut inp = String::new();
  for req in [
    tc(1, "apply_safe_fixes", obj([("path", "a.json".into())])),
    tc(2, "validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":2}\n".into()), ("write_if_clean", true.into())])),
    tc(3, "validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":2}\n".into())])),
    tc(4, "validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":2}\n".into()), ("write_if_clean", false.into())])),
    tc(5, "get_diagnostics", obj([("path", "a.json".into())])),
    tc(6, "inspect_symbol", obj([("file", "a.json".into()), ("line", 1.into()), ("symbol", "x".into())])),
  ] {
    inp.push_str(&to_json_string(&req));
    inp.push('\n');
  }
  let mut out = Vec::new();
  run_stdio_server_with_config(BufReader::new(Cursor::new(inp)), &mut out, sess, McpConfig { read_only: true, dynamic_roots: false })?;
  let reps: Vec<JsonValue> = String::from_utf8(out)?.lines().map(parse_json).collect::<Result<_, _>>()?;
  assert_eq!(reps.len(), 6);
  for idx in [0_usize, 1] {
    let (is_err, body) = tp(&reps[idx])?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("read_only"));
  }
  for idx in [2_usize, 3, 4, 5] {
    let (is_err, body) = tp(&reps[idx])?;
    assert!(!is_err && body.get("server_status").is_some(), "idx={idx} body={body:?}");
  }
  assert_eq!(spawns.load(Ordering::SeqCst), 1);
  assert_eq!(fs::read_to_string(ws.join("a.json"))?, "{\"x\":1}\n");
  Ok(())
}

#[test]
fn mcp_param_validation_boundaries_and_server_status_presence() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("params")?;
  let (ws1, ws2) = (root.0.join("ws1"), root.0.join("ws2"));
  fs::create_dir_all(&ws1)?;
  fs::create_dir_all(&ws2)?;
  fs::write(ws1.join("a.json"), "{\"x\":1}\n")?;
  fs::write(ws1.join(".env"), "K=1\n")?;
  fs::write(ws2.join("b.json"), "{\"y\":2}\n")?;

  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, mock_spawner(None), 1 << 20)?);
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // Invalid wait_ready_ms across all 4 LSP tools -> -32602
  let bad_waits: Vec<JsonValue> = vec![
    5001_u64.into(),
    (-1_i64).into(),
    u64::MAX.into(),
    "100".into(),
    true.into(),
    parse_json("1.5")?,
  ];
  for bw in &bad_waits {
    for (tool, extra) in [
      ("get_diagnostics", obj([("path", "a.json".into()), ("wait_ready_ms", bw.clone())])),
      ("apply_safe_fixes", obj([("path", "a.json".into()), ("wait_ready_ms", bw.clone())])),
      ("inspect_symbol", obj([("file", "a.json".into()), ("line", 1.into()), ("wait_ready_ms", bw.clone())])),
      ("validate_edit", obj([("file", "a.json".into()), ("full_content", "{}\n".into()), ("wait_ready_ms", bw.clone())])),
    ] {
      let rep = disp.handle_value(&tc(1, tool, extra)).ok_or("rep")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool} accepted {bw:?}");
    }
  }

  // Invalid paths combos -> -32602
  for bad_args in [
    obj([("path", "".into()), ("paths", JsonValue::Array(vec!["a.json".into()]))]),
    obj([("paths", JsonValue::Array(Vec::new()))]),
    obj([("paths", JsonValue::Array(vec!["a.json".into(); 65]))]),
    obj([("paths", "a.json".into())]),
    obj([("paths", JsonValue::Array(vec![123.into()]))]),
  ] {
    let rep = disp.handle_value(&tc(2, "get_diagnostics", bad_args)).ok_or("rep")?;
    assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  }

  // paths len == 64 accepted, wait_ready_ms == 0 and 5000 accepted
  let ok64 = disp.handle_value(&tc(3, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["a.json".into(); 64])), ("wait_ready_ms", 5000.into())]))).ok_or("rep")?;
  assert!(!tp(&ok64)?.0);

  // Confinement errors inside paths[] -> isError=true, error=path_error
  for bad_p in [vec![".env"], vec!["missing.md"], vec!["a.json", &ws2.join("b.json").display().to_string()]] {
    let arr = JsonValue::Array(bad_p.into_iter().map(JsonValue::from).collect());
    let (is_err, body) = tp(&disp.handle_value(&tc(4, "get_diagnostics", obj([("paths", arr)]))).ok_or("rep")?)?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("path_error"), "body={body:?}");
  }

  // server_status present on all 4 LSP tools, absent on set_workspace
  let sw = tp(&disp.handle_value(&tc(5, "set_workspace", obj([("path", ".".into())]))).ok_or("sw")?)?.1;
  assert!(sw.get("server_status").is_none());
  for (tool, args) in [
    ("get_diagnostics", obj([("path", "a.json".into()), ("wait_ready_ms", 0.into())])),
    ("apply_safe_fixes", obj([("path", "a.json".into()), ("format", false.into())])),
    ("inspect_symbol", obj([("file", "a.json".into()), ("line", 1.into()), ("symbol", "x".into())])),
    ("validate_edit", obj([("file", "a.json".into()), ("full_content", "{\"x\":9}\n".into()), ("write_if_clean", false.into())])),
  ] {
    let (is_err, body) = tp(&disp.handle_value(&tc(6, tool, args)).ok_or("tool")?)?;
    assert!(!is_err && body.get("server_status").and_then(JsonValue::as_array).is_some_and(|a| !a.is_empty()), "{tool}: {body:?}");
  }
  sess.shutdown();
  Ok(())
}

#[test]
fn mcp_counts_default_severity_and_truncation_parity() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("counts")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(ws.join("sub"))?;
  fs::write(ws.join("sev.json"), "{\"k\":\"SEV_MIX\"}\n")?;
  fs::write(ws.join("sub/w.json"), "{\"k\":\"SUB_WARN\"}\n")?;
  fs::write(ws.join("huge.json"), "{\"k\":\"HUGE_ALL_SEV\"}\n")?;

  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_spawner(None), 1 << 20)?);
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // Files-only paths[] defaults min_severity to warning (2 err + 3 warn = 5 matching; counts preserves info=4, hint=5)
  let (_, p_file) = tp(&disp.handle_value(&tc(1, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["sev.json".into()]))]))).ok_or("r1")?)?;
  assert_eq!(p_file.get("total_matching").and_then(JsonValue::as_u64), Some(5));
  let c1 = p_file.get("counts").ok_or("counts")?;
  assert_eq!(
    (
      c1.get("error").and_then(JsonValue::as_u64),
      c1.get("warning").and_then(JsonValue::as_u64),
      c1.get("info").and_then(JsonValue::as_u64),
      c1.get("hint").and_then(JsonValue::as_u64),
      c1.get("truncated").and_then(JsonValue::as_u64),
    ),
    (Some(2), Some(3), Some(4), Some(5), Some(0))
  );

  // Directory in paths[] defaults min_severity to error (1 err from sub/w.json, 2 from sev.json)
  let (_, p_dir) = tp(&disp.handle_value(&tc(2, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["sev.json".into(), "sub".into()]))]))).ok_or("r2")?)?;
  assert_eq!(p_dir.get("total_matching").and_then(JsonValue::as_u64), Some(3));
  let c2 = p_dir.get("counts").ok_or("counts2")?;
  assert_eq!((c2.get("error").and_then(JsonValue::as_u64), c2.get("warning").and_then(JsonValue::as_u64)), (Some(3), Some(4)));

  // min_severity="hint" with max_items=4
  let (_, p_max) = tp(&disp.handle_value(&tc(3, "get_diagnostics", obj([("paths", JsonValue::Array(vec!["sev.json".into()])), ("min_severity", "hint".into()), ("max_items", 4.into())]))).ok_or("r3")?)?;
  let c3 = p_max.get("counts").ok_or("counts3")?;
  assert_eq!(p_max.get("total_matching").and_then(JsonValue::as_u64), Some(14));
  assert_eq!(c3.get("truncated").and_then(JsonValue::as_u64), Some(10));
  assert_eq!(c3.get("truncated"), p_max.get("truncated_count"));

  // 16 KiB payload truncation keeps counts & server_status intact and exact
  let huge_rep = disp.handle_value(&tc(4, "get_diagnostics", obj([("path", "huge.json".into()), ("min_severity", "hint".into()), ("max_items", 100.into())]))).ok_or("r4")?;
  let raw_txt = huge_rep.get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("text")?;
  assert!(raw_txt.len() <= MAX_DIAG_PAYLOAD_BYTES);
  let (_, p_huge) = tp(&huge_rep)?;
  let c4 = p_huge.get("counts").ok_or("counts4")?;
  assert_eq!((c4.get("error").and_then(JsonValue::as_u64), c4.get("warning").and_then(JsonValue::as_u64), c4.get("info").and_then(JsonValue::as_u64), c4.get("hint").and_then(JsonValue::as_u64)), (Some(20), Some(20), Some(20), Some(20)));
  assert_eq!(c4.get("truncated"), p_huge.get("truncated_count"));
  assert!(c4.get("truncated").and_then(JsonValue::as_u64).unwrap_or(0) > 0);
  assert!(p_huge.get("server_status").is_some());
  sess.shutdown();
  Ok(())
}

#[test]
fn mcp_stateless_concurrent_and_untrusted_hint_bidi_sanitization() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("bidi")?;
  let ws1 = root.0.join("ws1_active");
  let ws_bidi = root.0.join("ws2_\u{202E}evil");
  fs::create_dir_all(&ws1)?;
  fs::create_dir_all(ws_bidi.join("src"))?;
  fs::write(ws1.join("a.json"), "{\"x\":1}\n")?;
  fs::write(ws_bidi.join("src/lib.rs"), "pub fn f() {}\n")?;
  fs::write(ws_bidi.join("crash.py"), "CRASH_TY\n")?;

  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws_bidi])?, &ws1, mock_spawner(None), 1 << 20)?.with_trust_policy(TrustPolicy::untrusted()));
  let disp = Arc::new(McpDispatcher::new(Arc::clone(&sess)));

  // Untrusted rust-analyzer on ws_bidi reports untrusted_skipped and sanitizes bidi from hint while naming ws2_evil, not ws1_active
  let (_, p_rs) = tp(&disp.handle_value(&tc(1, "get_diagnostics", obj([("path", ws_bidi.join("src/lib.rs").display().to_string().into())]))).ok_or("rs")?)?;
  let hint = p_rs.get("hint").and_then(JsonValue::as_str).ok_or("hint")?;
  assert!(hint.contains("ws2_evil") && !hint.contains('\u{202E}') && !hint.contains("ws1_active"), "hint={hint:?}");
  assert_eq!(p_rs.get("server_status"), Some(&JsonValue::Array(vec![obj([("tool", "rust-analyzer".into()), ("state", "untrusted_skipped".into())])])));

  // Crash Ty alongside Ready Ruff reports degraded + ready in server_status
  let (_, p_py) = tp(&disp.handle_value(&tc(2, "get_diagnostics", obj([("path", "crash.py".into()), ("workspace", ws_bidi.display().to_string().into()), ("wait_ready_ms", 0.into())]))).ok_or("py")?)?;
  assert_eq!(p_py.get("degraded").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(
    p_py.get("server_status"),
    Some(&JsonValue::Array(vec![
      obj([("tool", "ruff".into()), ("state", "ready".into())]),
      obj([("tool", "ty".into()), ("state", "degraded".into())]),
    ]))
  );

  // Concurrent dispatcher calls across ws1 & ws_bidi never mutate active_workspace
  let bar = Arc::new(Barrier::new(4));
  thread::scope(|sc| -> Result<(), Box<dyn std::error::Error>> {
    let mut hs = Vec::new();
    for idx in 0..4_usize {
      let (d, b, w2) = (Arc::clone(&disp), Arc::clone(&bar), ws_bidi.clone());
      hs.push(sc.spawn(move || -> Result<(), String> {
        b.wait();
        for _ in 0..4 {
          if idx % 2 == 0 {
            let r = d.handle_value(&tc(10, "inspect_symbol", obj([("file", "a.json".into()), ("line", 1.into()), ("symbol", "x".into())]))).ok_or("rep")?;
            let (_, body) = tp(&r).map_err(|e| e.to_string())?;
            assert!(body.get("hover").and_then(JsonValue::as_str).is_some_and(|h| h.contains("ws1_active")));
          } else {
            let r = d.handle_value(&tc(11, "get_diagnostics", obj([("path", w2.join("src/lib.rs").display().to_string().into())]))).ok_or("rep")?;
            let (_, body) = tp(&r).map_err(|e| e.to_string())?;
            assert!(body.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("ws2_evil")));
          }
        }
        Ok(())
      }));
    }
    for h in hs {
      assert_eq!(h.join().ok(), Some(Ok(())));
    }
    Ok(())
  })?;
  assert!(sess.active_workspace().display().to_string().contains("ws1_active"));
  sess.shutdown();
  Ok(())
}
