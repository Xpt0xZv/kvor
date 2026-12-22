#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, StatsStore, TrustPolicy, WorkspaceSession, path_to_file_uri,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{
  JsonValue, obj, parse_json, parse_json_bytes, rpc_request, rpc_response_ok, to_json_string,
};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, norm_uri};
use kvor_mcp::{
  McpConfig, McpDispatcher, WireStyle, mcp_instructions, run_stdio_server_with_config,
  tools_list_result_with_read_only, write_mcp_frame,
};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("kv-p5s2m-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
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

fn tc(id: u64, name: &str, args: JsonValue) -> JsonValue {
  rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]))
}

fn tp(resp: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let r = resp.get("result").ok_or("no result")?;
  let t = r
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("no text")?;
  Ok((res_err(r), parse_json(t)?))
}

fn res_err(r: &JsonValue) -> bool {
  r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false)
}

fn rng(l: u32, s: u32, e: u32) -> JsonValue {
  obj([
    ("start", obj([("line", l.into()), ("character", s.into())])),
    ("end", obj([("line", l.into()), ("character", e.into())])),
  ])
}

fn mock_spawner(spawns: Option<Arc<AtomicUsize>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, ws, root| {
    if let Some(c) = &spawns {
      c.fetch_add(1, Ordering::SeqCst);
    }
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw, wsc) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), ws.to_path_buf());
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params") {
          let td = p.get("textDocument");
          let u = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
          if let Some(t) = td
            .and_then(|d| d.get("text"))
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
          {
            docs.insert(norm_uri(u), t.to_owned());
          }
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
        let txt = docs.get(&norm_uri(u)).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"documentSymbolProvider":true,"callHierarchyProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("ERR_MARK") {
              items.push(obj([("range", rng(0, 0, 2)), ("severity", 1.into()), ("code", "E1".into()), ("message", "forced err".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "textDocument/documentSymbol" => JsonValue::Array(vec![
            obj([("name", "Alpha".into()), ("kind", 12.into()), ("range", rng(0, 0, 5)), ("selectionRange", rng(0, 0, 5))]),
            obj([("name", "Beta".into()), ("kind", 12.into()), ("range", rng(1, 0, 4)), ("selectionRange", rng(1, 0, 4))]),
          ]),
          "textDocument/hover" => obj([("contents", "fn Alpha()".into())]),
          "textDocument/definition" | "textDocument/references" => JsonValue::Array(Vec::new()),
          "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
            ("name", "Alpha".into()),
            ("kind", 12.into()),
            ("uri", path_to_file_uri(&wsc.join("a.py")).unwrap_or_default().into()),
            ("range", rng(0, 0, 5)),
            ("selectionRange", rng(0, 0, 5)),
          ])]),
          "callHierarchy/incomingCalls" => JsonValue::Array(vec![
            obj([
              ("from", obj([("name", "outside_leak".into()), ("kind", 12.into()), ("uri", "file:///etc/passwd".into()), ("range", rng(0, 0, 1)), ("selectionRange", rng(0, 0, 1))])),
              ("fromRanges", JsonValue::Array(Vec::new())),
            ]),
            obj([
              ("from", obj([("name", "b_caller".into()), ("kind", 12.into()), ("uri", path_to_file_uri(&wsc.join("b.py")).unwrap_or_default().into()), ("range", rng(0, 0, 5)), ("selectionRange", rng(0, 0, 5))])),
              ("fromRanges", JsonValue::Array(vec![rng(0, 0, 5)])),
            ]),
          ]),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_slice2_schemas_boundaries_and_domain_errors() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("sch")?;
  let (ws1, ws2) = (tmp.0.join("ws1"), tmp.0.join("ws2"));
  fs::create_dir_all(&ws1)?;
  fs::create_dir_all(&ws2)?;
  fs::write(ws1.join("a.py"), "x = 1\n")?;
  fs::write(ws1.join("b.py"), "y = 2\n")?;
  fs::write(ws1.join(".env"), "SECRET=1\n")?;
  fs::write(ws1.join("lib.rs"), "pub fn r() {}\n")?;
  fs::write(ws2.join("o.py"), "z = 3\n")?;
  for idx in 0..8 {
    fs::write(ws1.join(format!("m{idx}.py")), "k = 0\n")?;
  }

  for ro in [false, true] {
    let instr = mcp_instructions(ro);
    assert!(instr.len() <= 900);
    for kw in ["file_outline", "include_callers", "changes"] {
      assert!(instr.contains(kw), "missing {kw}");
    }
    let list_val = tools_list_result_with_read_only(ro);
    let tools = list_val
      .get("tools")
      .and_then(JsonValue::as_array)
      .ok_or("tools")?;
    assert_eq!(tools.len(), if ro { 6 } else { 7 });
    assert!(tools.iter().any(|t| t.get("name").and_then(JsonValue::as_str) == Some("file_outline")));
  }

  let spawns = Arc::new(AtomicUsize::new(0));
  let sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, mock_spawner(Some(Arc::clone(&spawns))), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted()),
  );
  let disp = McpDispatcher::new(Arc::clone(&sess));

  let h1 = obj([("old_text", "k".into()), ("new_text", "k".into())]);
  let c_item = obj([("file", "a.py".into()), ("full_content", "x = 2\n".into())]);

  // Strict -32602 parameter validation
  let max_129_across_8: Vec<JsonValue> = (0..8)
    .map(|i| obj([("file", format!("m{i}.py").into()), ("edits", JsonValue::Array(vec![h1.clone(); if i == 7 { 17 } else { 16 }]))]))
    .collect();
  for (tool, args) in [
    ("validate_edit", obj(Vec::<(&str, JsonValue)>::new())),
    ("validate_edit", obj([("changes", "not-array".into())])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("full_content", "x=1\n".into())])]))])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into()), ("write_if_clean", true.into())])]))])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![c_item.clone()])), ("file", "a.py".into())])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![c_item.clone()])), ("edits", JsonValue::Array(vec![h1.clone()]))])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![c_item])), ("full_content", "x=1\n".into())])),
    ("validate_edit", obj([("changes", JsonValue::Array(Vec::new()))])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]); 9]))])),
    ("validate_edit", obj([("changes", JsonValue::Array(max_129_across_8))])),
    ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("edits", JsonValue::Array(vec![h1.clone(); 129]))])]))])),
    ("file_outline", obj(Vec::<(&str, JsonValue)>::new())),
    ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 0.into())])),
    ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 201.into())])),
    ("file_outline", obj([("file", "a.py".into()), ("max_symbols", (-1_i64).into())])),
    ("file_outline", obj([("file", "a.py".into()), ("max_symbols", "10".into())])),
    ("file_outline", obj([("file", "a.py".into()), ("max_symbols", true.into())])),
    ("file_outline", obj([("file", "a.py".into()), ("wait_ready_ms", 5001.into())])),
    ("file_outline", obj([("file", "a.py".into()), ("extra", 1.into())])),
    ("inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("include_callers", "true".into())])),
  ] {
    let rep = disp.handle_value(&tc(1, tool, args)).ok_or("rep")?;
    assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool} {rep:?}");
  }

  // Exact upper boundary accepted: 8 files with 128 hunks total (16 each)
  let ok_128: Vec<JsonValue> = (0..8)
    .map(|i| obj([("file", format!("m{i}.py").into()), ("edits", JsonValue::Array(vec![h1.clone(); 16]))]))
    .collect();
  let (e_ok, b_ok) = tp(&disp.handle_value(&tc(2, "validate_edit", obj([("changes", JsonValue::Array(ok_128))]))).ok_or("ok128")?)?;
  assert!(!e_ok && b_ok.get("clean").and_then(JsonValue::as_bool) == Some(true));

  // Domain errors inside changes[]: edit_conflict (both edits+fc, neither, duplicate) and path_error (.env, cross-ws)
  for (args, expected_err) in [
    (obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("edits", JsonValue::Array(vec![h1])), ("full_content", "x=1\n".into())])]))]), "edit_conflict"),
    (obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into())])]))]), "edit_conflict"),
    (obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]), obj([("file", "./a.py".into()), ("full_content", "x=2\n".into())])]))]), "edit_conflict"),
    (obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]), obj([("file", ".env".into()), ("full_content", "K=1\n".into())])]))]), "path_error"),
    (obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]), obj([("file", ws2.join("o.py").display().to_string().into()), ("full_content", "z=1\n".into())])]))]), "path_error"),
  ] {
    let (is_err, body) = tp(&disp.handle_value(&tc(3, "validate_edit", args)).ok_or("dom")?)?;
    assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some(expected_err), "expected {expected_err}, got {body:?}");
  }

  // All-untrusted multi-file validate_edit emits status: "unvalidated_untrusted" + hint; mixed Python+Rust refuses commit!
  let (u1_err, u1_body) = tp(&disp.handle_value(&tc(4, "validate_edit", obj([
    ("changes", JsonValue::Array(vec![obj([("file", "lib.rs".into()), ("full_content", "pub fn x() {}\n".into())])])),
    ("write_if_clean", true.into()),
  ]))).ok_or("u1")?)?;
  assert!(!u1_err && u1_body.get("status").and_then(JsonValue::as_str) == Some("unvalidated_untrusted"));
  assert_eq!(u1_body.get("committed").and_then(JsonValue::as_bool), Some(false));
  assert!(u1_body.get("hint").is_some());

  let (u2_err, u2_body) = tp(&disp.handle_value(&tc(5, "validate_edit", obj([
    ("changes", JsonValue::Array(vec![
      obj([("file", "a.py".into()), ("full_content", "x = 9\n".into())]),
      obj([("file", "lib.rs".into()), ("full_content", "pub fn x() {}\n".into())]),
    ])),
    ("write_if_clean", true.into()),
  ]))).ok_or("u2")?)?;
  assert!(!u2_err && u2_body.get("clean").and_then(JsonValue::as_bool) == Some(false) && u2_body.get("committed").and_then(JsonValue::as_bool) == Some(false));
  assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "x = 1\n");

  // file_outline exact boundaries max_symbols=1 and max_symbols=200
  let (fo1_e, fo1_b) = tp(&disp.handle_value(&tc(6, "file_outline", obj([("file", "a.py".into()), ("max_symbols", 1.into())]))).ok_or("fo1")?)?;
  assert!(!fo1_e && fo1_b.get("truncated").and_then(JsonValue::as_bool) == Some(true) && fo1_b.get("symbols").and_then(JsonValue::as_array).map(<[JsonValue]>::len) == Some(1));
  let (fo200_e, fo200_b) = tp(&disp.handle_value(&tc(7, "file_outline", obj([("file", "a.py".into()), ("max_symbols", 200.into())]))).ok_or("fo200")?)?;
  assert!(!fo200_e && fo200_b.get("truncated").and_then(JsonValue::as_bool) == Some(false) && fo200_b.get("symbols").and_then(JsonValue::as_array).map(<[JsonValue]>::len) == Some(2));

  // Read-only stdio server allows dry-run multi-file, file_outline, inspect_symbol(include_callers=true), blocks write_if_clean=true
  let ro_sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, mock_spawner(None), 1 << 20)?.with_read_only(true));
  let mut ro_wire_in = String::new();
  for r in [
    tc(10, "validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x = 7\n".into())])])), ("write_if_clean", true.into())])),
    tc(11, "validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x = 7\n".into())])])), ("write_if_clean", false.into())])),
    tc(12, "file_outline", obj([("file", "a.py".into())])),
    tc(13, "inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "x".into()), ("include_callers", true.into())])),
  ] {
    ro_wire_in.push_str(&to_json_string(&r));
    ro_wire_in.push('\n');
  }
  let mut out_wire = Vec::new();
  run_stdio_server_with_config(BufReader::new(Cursor::new(ro_wire_in)), &mut out_wire, ro_sess, McpConfig { read_only: true, dynamic_roots: false })?;
  let reps: Vec<JsonValue> = String::from_utf8(out_wire)?.lines().map(parse_json).collect::<Result<_, _>>()?;
  assert_eq!(reps.len(), 4);
  assert_eq!(tp(&reps[0])?.1.get("error").and_then(JsonValue::as_str), Some("read_only"));
  assert_eq!(tp(&reps[1])?.1.get("clean").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(tp(&reps[2])?.1.get("outline_supported").and_then(JsonValue::as_bool), Some(true));
  let callers_rep = tp(&reps[3])?.1;
  assert_eq!(callers_rep.get("callers_supported").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(callers_rep.get("callers").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
  assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "x = 1\n");

  sess.shutdown();
  Ok(())
}

#[test]
fn mcp_stdio_content_length_and_telemetry_records_file_outline_without_leaks() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("tel")?;
  let (ws, stats_dir) = (tmp.0.join("secret_ws_marker/repo"), tmp.0.join("stats"));
  fs::create_dir_all(&ws)?;
  fs::create_dir_all(&stats_dir)?;
  fs::write(ws.join("a.py"), "x = 1\n")?;
  fs::write(ws.join("b.py"), "y = 2\n")?;

  let store = StatsStore::new(stats_dir.clone())?;
  let sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_spawner(None), 1 << 20)?
      .with_stats_store(store.clone()),
  );

  let mut wire_in = Vec::new();
  let mut sc = Vec::new();
  for req in [
    tc(1, "file_outline", obj([("file", "a.py".into())])),
    tc(2, "inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "x".into()), ("include_callers", true.into())])),
    tc(3, "validate_edit", obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "a.py".into()), ("full_content", "x = 10\n".into())]),
        obj([("file", "b.py".into()), ("full_content", "y = 20\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ])),
  ] {
    write_mcp_frame(&mut wire_in, &req, WireStyle::ContentLength, &mut sc)?;
  }
  let mut wire_out = Vec::new();
  run_stdio_server_with_config(BufReader::new(Cursor::new(wire_in)), &mut wire_out, sess, McpConfig::default())?;

  let mut rdr = BufReader::new(Cursor::new(wire_out));
  let mut rb = Vec::new();
  let mut replies = Vec::new();
  while let Some(frame) = read_content_length_frame(&mut rdr, &mut rb)? {
    replies.push(frame);
  }
  assert_eq!(replies.len(), 3);
  assert_eq!(tp(&replies[0])?.1.get("outline_supported").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(tp(&replies[1])?.1.get("callers_supported").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(tp(&replies[2])?.1.get("committed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(fs::read_to_string(ws.join("a.py"))?, "x = 10\n");
  assert_eq!(fs::read_to_string(ws.join("b.py"))?, "y = 20\n");

  let rep = store.query(None)?;
  assert_eq!(rep.by_mcp_tool.get("file_outline").map(|c| c.0[0]), Some(1));
  assert_eq!(rep.by_mcp_tool.get("inspect_symbol").map(|c| c.0[0]), Some(1));
  assert_eq!(rep.by_mcp_tool.get("validate_edit").map(|c| c.0[0]), Some(1));
  for entry in fs::read_dir(&stats_dir)? {
    let raw = fs::read_to_string(entry?.path())?;
    assert!(!raw.contains("secret_ws_marker") && !raw.contains("outside_leak"));
  }
  let _ = Mutex::new(());
  let _ = PoisonError::<()>::into_inner;
  let _ = parse_json_bytes(b"{}");
  Ok(())
}
