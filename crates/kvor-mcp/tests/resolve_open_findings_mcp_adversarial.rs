#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, StatsStore, TrustPolicy, WorkspaceSession,
  has_control_or_bidi, path_to_file_uri, strip_control_and_bidi,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_request, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, norm_uri};
use kvor_mcp::McpDispatcher;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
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
      .join(format!("qa-rof-mcp-{tag}-{}-{nanos}-{seq}", std::process::id()));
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

fn bidi_mock_spawner(target_rel: String, other_rel: String, calls: Arc<Mutex<Vec<String>>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (wsc, t_rel, o_rel, log) = (subroot.to_path_buf(), target_rel.clone(), other_rel.clone(), Arc::clone(&calls));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      let t_uri = path_to_file_uri(&wsc.join(&t_rel)).unwrap_or_default();
      let o_uri = path_to_file_uri(&wsc.join(&o_rel)).unwrap_or_default();

      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        lk(&log).push(meth.clone());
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
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"workspaceSymbolProvider":true,"documentSymbolProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "workspace/symbol" => JsonValue::Array(vec![
            obj([("name", "Alpha".into()), ("kind", 12.into()), ("location", obj([("uri", t_uri.clone().into()), ("range", rng(0, 7, 0, 12))]))]),
          ]),
          "textDocument/documentSymbol" => JsonValue::Array(vec![
            obj([
              ("name", "Alpha".into()),
              ("kind", 12.into()),
              ("range", rng(0, 0, 0, 20)),
              ("selectionRange", rng(0, 7, 0, 12)),
            ]),
          ]),
          "textDocument/hover" => obj([("contents", "fn Alpha()".into())]),
          "textDocument/definition" => JsonValue::Array(vec![obj([("uri", t_uri.clone().into()), ("range", rng(0, 7, 0, 12))])]),
          "textDocument/references" => JsonValue::Array(vec![obj([("uri", o_uri.clone().into()), ("range", rng(0, 7, 0, 12))])]),
          "textDocument/codeAction" => {
            if txt.contains("NEEDS_FIX") {
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "pub fn Alpha() {}\n".into())])]))]))])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/formatting" => JsonValue::Array(Vec::new()),
          "textDocument/diagnostic" => {
            let items = if txt.contains("SYNTAX_ERR") {
              vec![obj([("range", rng(0, 0, 0, 3)), ("severity", 1.into()), ("code", "E001".into()), ("message", "syntax error".into())])]
            } else {
              Vec::new()
            };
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
fn mcp_rejects_zwj_zws_bom_in_queries_and_sanitizes_all_display_paths() -> TestResult {
  let tmp = Tmp::new("sanitize")?;
  // Include invisible/bidi characters inside BOTH workspace dir name and source file names
  let dirty_ws_name = "ws\u{200B}\u{200C}\u{200D}\u{FEFF}\u{202E}";
  let dirty_file = "src/a\u{200B}\u{200C}\u{200D}\u{FEFF}\u{202E}.rs";
  let dirty_other = "src/b\u{200B}\u{FEFF}.rs";
  let ws = tmp.0.join(dirty_ws_name);
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"san\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join(dirty_file), "NEEDS_FIX\n")?;
  fs::write(ws.join(dirty_other), "pub fn Alpha() {}\n")?;

  let calls = Arc::new(Mutex::new(Vec::new()));
  let sess = Arc::new(
    WorkspaceSession::with_spawner(
      AllowedRoots::new([&ws])?,
      &ws,
      bidi_mock_spawner(dirty_file.to_owned(), dirty_other.to_owned(), calls),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
    .with_stats_store(StatsStore::new(tmp.0.join("stats"))?),
  );
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // find_symbol must reject ZWSP, ZWNJ, ZWJ, BOM in query with -32602
  for bad_q in ["a\u{200B}b", "a\u{200C}b", "a\u{200D}b", "\u{FEFF}Alpha", "Alpha\u{202E}"] {
    assert!(has_control_or_bidi(bad_q), "expected has_control_or_bidi for {bad_q:?}");
    let r = call_tool(&disp, 1, "find_symbol", obj([("query", bad_q.into())]))?;
    assert_eq!(
      r.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64),
      Some(-32602),
      "find_symbol must reject {bad_q:?}, got {r:?}"
    );
  }

  let assert_clean = |label: &str, v: &str| {
    assert!(!has_control_or_bidi(v), "{label} leaked control/bidi/invisible chars: {v:?}");
    assert_eq!(v, strip_control_and_bidi(v), "{label} must equal stripped string: {v:?}");
  };

  // find_symbol, inspect_symbol, apply_safe_fixes (single & batch)
  let (_, fs_body) = unwrap_tool_text(&call_tool(&disp, 2, "find_symbol", obj([("query", "Alpha".into())]))?)?;
  let fs_file = fs_body.get("symbols").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|s| s.get("file")).and_then(JsonValue::as_str).ok_or("missing find_symbol file")?;
  assert_clean("find_symbol.symbols[0].file", fs_file);
  assert_eq!(fs_file, "src/a.rs");

  let (_, ins_body) = unwrap_tool_text(&call_tool(
    &disp,
    3,
    "inspect_symbol",
    obj([("file", dirty_file.into()), ("line", 1.into()), ("include_references", true.into())]),
  )?)?;
  let ins_file = ins_body.get("file").and_then(JsonValue::as_str).ok_or("missing inspect file")?;
  assert_clean("inspect_symbol.file", ins_file);
  let def_file = ins_body.get("definitions").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|s| s.get("file")).and_then(JsonValue::as_str).ok_or("missing def file")?;
  assert_clean("inspect_symbol.definitions[0].file", def_file);
  let ref_file = ins_body.get("prod_references").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|s| s.get("file")).and_then(JsonValue::as_str).ok_or("missing ref file")?;
  assert_clean("inspect_symbol.prod_references[0].file", ref_file);

  let (_, fx_batch) = unwrap_tool_text(&call_tool(
    &disp,
    4,
    "apply_safe_fixes",
    obj([("paths", JsonValue::Array(vec![dirty_file.into(), dirty_other.into()]))]),
  )?)?;
  let p0 = fx_batch.get("results").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|r| r.get("path")).and_then(JsonValue::as_str).ok_or("missing batch path")?;
  assert_clean("apply_safe_fixes.results[0].path", p0);

  let (_, fx_single) = unwrap_tool_text(&call_tool(&disp, 5, "apply_safe_fixes", obj([("path", dirty_file.into())]))?)?;
  let sp = fx_single.get("path").and_then(JsonValue::as_str).ok_or("missing single path")?;
  assert_clean("apply_safe_fixes.path", sp);

  // Check remaining MCP display paths too: set_workspace.workspace, batch workspace, file_outline.file, validate_edit.file / files
  let (_, sw_body) = unwrap_tool_text(&call_tool(&disp, 6, "set_workspace", obj([("path", ws.display().to_string().into())]))?)?;
  let sw_ws = sw_body.get("workspace").and_then(JsonValue::as_str).ok_or("missing set_workspace.workspace")?;
  assert_clean("set_workspace.workspace", sw_ws);

  let batch_ws = fx_batch.get("workspace").and_then(JsonValue::as_str).ok_or("missing batch workspace")?;
  assert_clean("apply_safe_fixes.workspace", batch_ws);

  let (_, ol_body) = unwrap_tool_text(&call_tool(&disp, 7, "file_outline", obj([("file", dirty_file.into())]))?)?;
  let ol_file = ol_body.get("file").and_then(JsonValue::as_str).ok_or("missing file_outline.file")?;
  assert_clean("file_outline.file", ol_file);

  let (_, ve_body) = unwrap_tool_text(&call_tool(
    &disp,
    8,
    "validate_edit",
    obj([("file", dirty_file.into()), ("full_content", "pub fn Alpha() {}\n".into()), ("write_if_clean", true.into())]),
  )?)?;
  let ve_file = ve_body.get("file").and_then(JsonValue::as_str).ok_or("missing validate_edit.file")?;
  assert_clean("validate_edit.file", ve_file);

  let (_, multi_body) = unwrap_tool_text(&call_tool(
    &disp,
    9,
    "validate_edit",
    obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", dirty_file.into()), ("full_content", "pub fn Alpha() {}\n".into())]),
        obj([("file", dirty_other.into()), ("full_content", "pub fn Alpha() {}\n".into())]),
      ])),
      ("write_if_clean", true.into()),
      ("apply_safe_fixes", true.into()),
    ]),
  )?)?;
  let multi_f0 = multi_body.get("files").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(JsonValue::as_str).ok_or("missing validate_edit.files[0]")?;
  assert_clean("validate_edit.files[0]", multi_f0);

  let _ = to_json_string(&multi_body);
  sess.shutdown();
  Ok(())
}
