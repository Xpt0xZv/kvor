#![forbid(unsafe_code)]
use kvor_core::{AllowedRoots, CustomSpawner, ToolId, TrustPolicy, TrustRoot, WorkspaceSession, path_to_file_uri, resolve_tool};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, parse_json_bytes, rpc_notification, rpc_request, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_mcp::{MAX_DIAG_PAYLOAD_BYTES, MAX_MCP_FRAME_BYTES, McpConfig, McpDispatcher, McpWireError, WireStyle, run_stdio_server, run_stdio_server_with_config, tools_list_result_with_read_only, write_mcp_frame};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp { fn new(t: &str) -> io::Result<Self> { let p = std::env::temp_dir().join(format!("kv-m-{t}-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos()))); fs::create_dir_all(&p)?; Ok(Self(p)) } }
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
struct Inf(usize);
impl Read for Inf { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { b.fill(b'A'); self.0 += b.len(); Ok(b.len()) } }
struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);
impl Read for ChR {
  fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 { let Ok(v) = self.0.recv() else { return Ok(0) }; self.1 = Cursor::new(v); }
    self.1.read(o)
  }
}
struct ChW(SyncSender<Vec<u8>>);
impl Write for ChW { fn write(&mut self, d: &[u8]) -> io::Result<usize> { let _ = self.0.send(d.to_vec()); Ok(d.len()) } fn flush(&mut self) -> io::Result<()> { Ok(()) } }

fn rg(l: u32, s: u32, e: u32) -> JsonValue { obj([("start", obj([("line", l.into()), ("character", s.into())])), ("end", obj([("line", l.into()), ("character", e.into())]))]) }

fn mock_spawner() -> Arc<CustomSpawner> {
  Arc::new(|_, ws, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw, wsc) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)), ws.to_path_buf());
    thread::spawn(move || {
      let (mut wb, mut rb, mut texts) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("");
        if let Some(p) = m.get("params") {
          let u = p.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str);
          let t = p.get("textDocument").and_then(|t| t.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str);
          if let (Some(u), Some(t)) = (u, t) { texts.insert(u.to_owned(), t.to_owned()); }
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = texts.get(&u).cloned().unwrap_or_default();
        let res = match meth {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            for (li, ln) in txt.lines().enumerate() {
              let l = u32::try_from(li).unwrap_or(0);
              if ln.contains("BAD") { items.push(obj([("range", rg(l, 0, 3)), ("severity", 1.into()), ("code", "E1".into()), ("message", "bad".into())])); }
              else if ln.contains("FLOOD") { for k in 0..90u32 { items.push(obj([("range", rg(l, 0, 3)), ("severity", 1.into()), ("code", format!("F{k}").into()), ("message", "x".repeat(320).into())])); } }
              else if ln.contains("BIG_CODES") { for k in 0..150u32 { items.push(obj([("range", rg(l, 0, 3)), ("severity", 1.into()), ("code", format!("E{k:03}{}", "C".repeat(1200)).into()), ("message", "m".repeat(300).into())])); } }
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "textDocument/hover" => parse_json(r#"{"contents":{"kind":"markdown","value":"type: Widget"}}"#).unwrap_or(JsonValue::Null),
          "textDocument/definition" if txt.contains("MANY_REFS") => JsonValue::Array(vec![obj([("targetUri", path_to_file_uri(&wsc.join("src/def.json")).unwrap_or_default().into()), ("targetRange", rg(0, 0, 8)), ("targetSelectionRange", rg(0, 2, 7))])]),
          "textDocument/definition" => JsonValue::Array(vec![obj([("uri", path_to_file_uri(&wsc.join("src/def.json")).unwrap_or_default().into()), ("range", rg(0, 0, 4))])]),
          "textDocument/references" if txt.contains("MANY_REFS") => {
            let (pu, tu) = (path_to_file_uri(&wsc.join("src/prod.json")).unwrap_or_default(), path_to_file_uri(&wsc.join("tests/ref_test.json")).unwrap_or_default());
            let mut r: Vec<_> = (0..50u32).map(|i| obj([("uri", pu.as_str().into()), ("range", rg(i, 2, 5))])).chain((0..30u32).map(|i| obj([("uri", tu.as_str().into()), ("range", rg(i, 2, 5))]))).collect();
            r.push(obj([("uri", "file:///outside/secret.json".into()), ("range", rg(0, 0, 1))]));
            JsonValue::Array(r)
          }
          "textDocument/references" => JsonValue::Array(vec![
            obj([("uri", path_to_file_uri(&wsc.join("src/prod.json")).unwrap_or_default().into()), ("range", rg(0, 0, 4))]),
            obj([("uri", path_to_file_uri(&wsc.join("tests/widget_test.json")).unwrap_or_default().into()), ("range", rg(0, 0, 4))]),
            obj([("uri", "file:///etc/passwd".into()), ("range", rg(0, 0, 4))]),
          ]),
          "textDocument/codeAction" if txt.contains("OUT_PWN") => parse_json(r#"[{"kind":"source.fixAll","edit":{"changes":{"file:///outside/pwn.json":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"newText":"x"}]}}}]"#).unwrap_or(JsonValue::Null),
          "textDocument/codeAction" if txt.contains("SIB_PWN") => parse_json(&format!(r#"[{{"kind":"source.fixAll","edit":{{"documentChanges":[{{"textDocument":{{"uri":"{}"}},"edits":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":1}}}},"newText":"x"}}]}}]}}}}]"#, path_to_file_uri(&wsc.join("b.json")).unwrap_or_default())).unwrap_or(JsonValue::Null),
          "textDocument/codeAction" if txt.contains("UNSAFE_REF") => parse_json(&format!(r#"[{{"kind":"refactor.rewrite","edit":{{"changes":{{"{u}":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":4}}}},"newText":"BAD"}}]}} }}}}]"#)).unwrap_or(JsonValue::Null),
          "textDocument/codeAction" => match txt.find("FIX_ME") {
            Some(pos) => { let p = u32::try_from(pos).unwrap_or(0); JsonValue::Array(vec![obj([("kind", "source.fixAll".into()), ("edit", obj([("changes", obj([(u.as_str(), JsonValue::Array(vec![obj([("range", rg(0, p, p + 6)), ("newText", "FIXED".into())])]))]))]))])]) }
            None => JsonValue::Array(Vec::new()),
          },
          "textDocument/formatting" if txt.contains("OVL_FMT") => JsonValue::Array(vec![obj([("range", rg(0, 0, 4)), ("newText", "A".into())]), obj([("range", rg(0, 2, 6)), ("newText", "B".into())])]),
          "textDocument/formatting" => if txt.ends_with('\n') { JsonValue::Array(Vec::new()) } else {
            JsonValue::Array(vec![obj([("range", rg(0, 0, u32::try_from(txt.len()).unwrap_or(0))), ("newText", format!("{txt}\n").into())])])
          },
          "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  })
}

fn tp(resp: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let r = resp.get("result").ok_or("no result")?;
  let t = r.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("no text")?;
  Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(t)?))
}

#[test]
fn mcp_stdio_all_5_tools_framing_and_oom_bounds() -> Result<(), Box<dyn std::error::Error>> {
  let (root, outside) = (Tmp::new("all")?, Tmp::new("out_secret_dir")?);
  let (ws1, ws2) = (root.0.join("ws1"), root.0.join("ws2"));
  fs::create_dir_all(ws1.join("src"))?; fs::create_dir_all(ws1.join("tests"))?; fs::create_dir_all(&ws2)?;
  fs::write(ws1.join("src/def.json"), "{\"item\": 1}\n")?;
  fs::write(ws1.join("src/prod.json"), "{\n  \"ref\": \"item\"\n}\n")?;
  fs::write(ws1.join("tests/widget_test.json"), "{\"t\": \"item\"}\n")?;
  fs::write(ws1.join("fix.json"), "{\"k\":\"FIX_ME\"}")?;
  fs::write(ws1.join("pre.json"), "{\"a\":1}\n{\"b\":\"BAD\"}\n")?;
  fs::write(ws2.join("flood.json"), "{\"f\":\"FLOOD\"}\n")?;

  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, mock_spawner(), 64 * 1024 * 1024)?);
  let mut inp = Vec::new();
  for ln in [
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}"#,
    r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}"#,
    r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#,
    r#"{"jsonrpc":"2.0","id":4,"method":"unknown/method","params":null}"#,
    r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}"#,
    r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"inspect_symbol","arguments":{"file":"src/prod.json","line":1,"symbol":"item","max_references":1}}}"#,
    r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"inspect_symbol","arguments":{"file":"src/prod.json","line":2,"symbol":"item","max_references":5,"cursor":"1"}}}"#,
    r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"inspect_symbol","arguments":{"file":"src/prod.json","line":1,"symbol":"missing_sym"}}}"#,
    r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"apply_safe_fixes","arguments":{"path":"fix.json"}}}"#,
    r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"validate_edit","arguments":{"file":"pre.json","edits":[{"old_text":"{\"a\":1}","new_text":"{\"a\":1}\n{\"extra\":2}"}],"write_if_clean":true}}}"#,
  ] { inp.extend_from_slice(ln.as_bytes()); inp.push(b'\n'); }
  for (id, p) in [(11u64, &outside.0), (12, &ws2)] {
    inp.extend_from_slice(to_json_string(&rpc_request(id, "tools/call", obj([("name", "set_workspace".into()), ("arguments", obj([("path", p.display().to_string().into())]))]))).as_bytes());
    inp.push(b'\n');
  }
  inp.extend_from_slice(br#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_diagnostics","arguments":{"max_items":100}}}"#);
  inp.push(b'\n');
  let mut sc = Vec::new();
  write_mcp_frame(&mut inp, &rpc_request(14, "initialize", obj([("protocolVersion", "2024-11-05".into())])), WireStyle::ContentLength, &mut sc)?;

  let mut out = Vec::new();
  run_stdio_server(BufReader::new(Cursor::new(inp)), &mut out, sess)?;
  let out_s = String::from_utf8(out)?;
  let cl_pos = out_s.find("Content-Length:").ok_or("no CL")?;
  let nd: Vec<JsonValue> = out_s[..cl_pos].lines().map(parse_json).collect::<Result<_, _>>()?;
  assert_eq!((nd.len(), nd[0].get("result").and_then(|r| r.get("protocolVersion")).and_then(JsonValue::as_str)), (13, Some("2025-06-18")));
  assert_eq!(nd[2].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(7));
  assert_eq!((nd[3].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), nd[4].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64)), (Some(-32601), Some(-32602)));

  let (e6, p6) = tp(&nd[5])?;
  assert!(!e6 && p6.get("matched_line").and_then(JsonValue::as_u64) == Some(2) && p6.get("hover").and_then(JsonValue::as_str) == Some("type: Widget"));
  assert_eq!((p6.get("total_references").and_then(JsonValue::as_u64), p6.get("next_cursor").and_then(JsonValue::as_str)), (Some(2), Some("1")));
  let (e7, p7) = tp(&nd[6])?;
  assert!(!e7 && p7.get("test_references").and_then(JsonValue::as_array).map(<[JsonValue]>::len) == Some(1) && p7.get("next_cursor").is_some_and(JsonValue::is_null));
  let (e8, p8) = tp(&nd[7])?;
  assert!(e8 && p8.get("snippet").and_then(JsonValue::as_str).unwrap_or("").contains("2 |"));
  let (e9, p9) = tp(&nd[8])?;
  assert!(!e9 && p9.get("changed").and_then(JsonValue::as_bool) == Some(true) && fs::read_to_string(ws1.join("fix.json"))? == "{\"k\":\"FIXED\"}\n");
  let (e10, p10) = tp(&nd[9])?;
  assert!(!e10 && p10.get("clean").and_then(JsonValue::as_bool) == Some(true) && p10.get("pre_existing_count").and_then(JsonValue::as_u64) == Some(1) && p10.get("introduced_error_count").and_then(JsonValue::as_u64) == Some(0));
  let (e11, p11) = tp(&nd[10])?;
  assert!(e11 && !to_json_string(&p11).contains("out_secret_dir"));
  let (e12, p12) = tp(&nd[11])?;
  assert!(!e12 && p12.get("detected_languages").and_then(JsonValue::as_array).is_some_and(|a| !a.is_empty()));
  let (e13, p13) = tp(&nd[12])?;
  assert!(!e13 && to_json_string(&p13).len() <= MAX_DIAG_PAYLOAD_BYTES && p13.get("truncated_count").and_then(JsonValue::as_u64).unwrap_or(0) > 0);
  let (_, cl_b) = out_s[cl_pos..].split_once("\r\n\r\n").ok_or("bad CL")?;
  assert_eq!(parse_json_bytes(cl_b.as_bytes())?.get("result").and_then(|r| r.get("protocolVersion")).and_then(JsonValue::as_str), Some("2024-11-05"));

  let sess2 = Arc::new(WorkspaceSession::new(AllowedRoots::new([&ws1])?, &ws1)?);
  let (mut inf_r, mut sink) = (BufReader::with_capacity(8192, Inf(0)), Vec::new());
  assert!(matches!(run_stdio_server(&mut inf_r, &mut sink, sess2), Err(McpWireError::FrameTooLarge)) && inf_r.get_ref().0 <= MAX_MCP_FRAME_BYTES + 16_384);

  if resolve_tool(ToolId::Tvek).is_some() {
    let lt = Tmp::new("live")?; fs::write(lt.0.join("cfg.json"), "{\"x\":1,\"y\":2}")?;
    let ls = Arc::new(WorkspaceSession::new(AllowedRoots::new([&lt.0])?, &lt.0)?);
    let mut lo = Vec::new();
    let li = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"apply_safe_fixes\",\"arguments\":{\"path\":\"cfg.json\"}}}\n";
    run_stdio_server(BufReader::new(Cursor::new(&li[..])), &mut lo, ls)?;
    let lines: Vec<JsonValue> = String::from_utf8(lo)?.lines().map(parse_json).collect::<Result<_, _>>()?;
    assert_eq!(tp(&lines[1])?.1.get("changed").and_then(JsonValue::as_bool), Some(true));
  }
  Ok(())
}

type R = Result<(), Box<dyn std::error::Error>>;
fn mk_ws(t: &str) -> io::Result<PathBuf> {
  let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("qm-{t}-{}", std::process::id()));
  let _ = fs::remove_dir_all(&p); fs::create_dir_all(p.join("src"))?; fs::create_dir_all(p.join("tests"))?; Ok(p)
}
fn run_nd(ws: &std::path::Path, mock: bool, inp: &str) -> Result<String, Box<dyn std::error::Error>> {
  let al = AllowedRoots::new([ws])?;
  let s = if mock { WorkspaceSession::with_spawner(al, ws, mock_spawner(), 8 << 20)? } else { WorkspaceSession::new(al, ws)? };
  let mut o = Vec::new(); let r = run_stdio_server(BufReader::new(Cursor::new(inp.as_bytes())), &mut o, Arc::new(s));
  let _ = fs::remove_dir_all(ws); r?; Ok(String::from_utf8(o)?)
}
fn tc_s(id: u64, n: &str, a: &str) -> String { format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{n}","arguments":{a}}}}}"#) }

#[test]
fn notifications_zero_stdout_and_c_prefix_parse_error_32700() -> R {
  assert_eq!(run_nd(&mk_ws("n")?, false, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n")?.len(), 0);
  let v: Vec<JsonValue> = run_nd(&mk_ws("p")?, false, "{bad\ncorrupt_json\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"no/such\"}\n{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"ping\"}\n")?.lines().map(parse_json).collect::<Result<_, _>>()?;
  let ec = |i: usize| v[i].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64);
  assert_eq!((v.len(), ec(0), ec(1), ec(2)), (4, Some(-32700), Some(-32700), Some(-32601)));
  Ok(())
}

#[test]
fn inspect_symbol_location_link_and_80_refs_pagination() -> R {
  let ws = mk_ws("s")?;
  fs::write(ws.join("src/prod.json"), (0..50).map(|i| format!("{{\"MANY_REFS_{i}\":\"sym\"}}")).collect::<Vec<_>>().join("\n") + "\n")?;
  fs::write(ws.join("src/def.json"), "{\"d\":\"sym\"}\n")?;
  fs::write(ws.join("tests/ref_test.json"), (0..30).map(|i| format!("{{\"t{i}\":\"sym\"}}")).collect::<Vec<_>>().join("\n") + "\n")?;
  let q = format!("{}\n{}\n", tc_s(1, "inspect_symbol", r#"{"file":"src/prod.json","line":1,"symbol":"sym","max_references":50}"#), tc_s(2, "inspect_symbol", r#"{"file":"src/prod.json","line":1,"symbol":"sym","max_references":50,"cursor":"50"}"#));
  let rep: Vec<JsonValue> = run_nd(&ws, true, &q)?.lines().map(parse_json).collect::<Result<_, _>>()?;
  let ((e1, p1), (e2, p2)) = (tp(&rep[0])?, tp(&rep[1])?);
  assert!(!e1 && !e2 && p1.get("definitions").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|d| d.get("file")).and_then(JsonValue::as_str) == Some("src/def.json"));
  let c = |p: &JsonValue, k: &str| p.get(k).and_then(JsonValue::as_array).map_or(0, <[JsonValue]>::len);
  assert_eq!((c(&p1, "prod_references") + c(&p1, "test_references"), p1.get("total_references").and_then(JsonValue::as_u64), p1.get("next_cursor").and_then(JsonValue::as_str)), (50, Some(80), Some("50")));
  assert!((c(&p1, "prod_references") + c(&p2, "prod_references"), c(&p1, "test_references") + c(&p2, "test_references")) == (50, 30) && p2.get("next_cursor").is_some_and(JsonValue::is_null));
  Ok(())
}

#[test]
fn get_diagnostics_150_items_enforces_16k_payload_budget() -> R {
  let ws = mk_ws("b")?; fs::write(ws.join("src/f.json"), "{\"k\":\"BIG_CODES\"}\n")?;
  let resp = parse_json(run_nd(&ws, true, &format!("{}\n", tc_s(1, "get_diagnostics", r#"{"path":"src/f.json","max_items":100}"#)))?.trim())?;
  let raw = resp.get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("no text")?;
  assert!(raw.len() <= MAX_DIAG_PAYLOAD_BYTES, "payload {} B > {MAX_DIAG_PAYLOAD_BYTES} B", raw.len());
  assert!(tp(&resp)?.1.get("diagnostics").and_then(JsonValue::as_array).map_or(0, <[JsonValue]>::len) <= 100);
  Ok(())
}

#[test]
fn safe_fixes_rejects_cross_uri_overlapping_and_unsafe_kind() -> R {
  let ws = mk_ws("fx")?; fs::write(ws.join("b.json"), "{\"b\":1}\n")?;
  let s = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_spawner(), 8 << 20)?;
  for m in ["OUT_PWN", "SIB_PWN", "OVL_FMT"] { fs::write(ws.join("a.json"), format!("{{\"m\":\"{m}\"}}\n"))?; assert!(s.apply_safe_fixes("a.json".as_ref(), m == "OVL_FMT").is_err()); }
  assert_eq!(fs::read_to_string(ws.join("b.json"))?, "{\"b\":1}\n");
  fs::write(ws.join("a.json"), "{\"m\":\"UNSAFE_REF\"}\n")?;
  let (rep, disk) = (s.apply_safe_fixes("a.json".as_ref(), false)?, fs::read_to_string(ws.join("a.json"))?);
  let _ = fs::remove_dir_all(&ws);
  assert!(!rep.changed && disk == "{\"m\":\"UNSAFE_REF\"}\n");
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase5_slice1_mcp_stateless_paths_counts_readiness_and_readonly() -> R {
  let root = Tmp::new("p5mcp")?;
  let (ws1, ws2) = (root.0.join("ws1"), root.0.join("ws2"));
  fs::create_dir_all(ws1.join("src"))?;
  fs::create_dir_all(ws2.join("src"))?;
  fs::write(ws1.join("a.json"), "{\"BAD\":1}\n")?;
  fs::write(ws1.join("README.md"), "doc\n")?;
  fs::write(ws1.join(".env"), "SECRET=1\n")?;
  fs::write(ws1.join("flood.json"), "{\"f\":\"FLOOD\"}\n")?;
  fs::write(ws2.join("b.json"), "{\"ok\":1}\n")?;
  fs::write(ws2.join("src/lib.rs"), "pub fn f() {}\n")?;
  fs::write(ws2.join("slow.py"), "x = 1\n")?;

  // 1. Read-only mode: tools/list omits apply_safe_fixes, initialize includes instructions <= 900B,
  //    apply_safe_fixes and validate_edit(write_if_clean: true) return {"error":"read_only"} with zero spawns.
  let spawn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let sc = Arc::clone(&spawn_count);
  let base_spawner = mock_spawner();
  let counted_spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root_uri| {
    sc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    base_spawner(tool, subroot, root_uri)
  });

  let ro_list = tools_list_result_with_read_only(true);
  let ro_tools = ro_list.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
  assert_eq!(ro_tools.len(), 6);
  assert!(!ro_tools.iter().any(|t| t.get("name").and_then(JsonValue::as_str) == Some("apply_safe_fixes")));

  let ro_sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, counted_spawner, 8 << 20)?.with_read_only(true));
  let mut ro_out = Vec::new();
  let ro_inp = format!(
    "{}\n{}\n{}\n{}\n{}\n",
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    tc_s(3, "apply_safe_fixes", r#"{"path":"a.json"}"#),
    tc_s(4, "validate_edit", r#"{"file":"a.json","full_content":"{\"ok\":1}\n","write_if_clean":true}"#),
    tc_s(5, "validate_edit", r#"{"file":"a.json","full_content":"{\"ok\":1}\n","write_if_clean":false}"#),
  );
  run_stdio_server_with_config(BufReader::new(Cursor::new(ro_inp)), &mut ro_out, Arc::clone(&ro_sess), McpConfig { read_only: true, dynamic_roots: false })?;
  let ro_lines: Vec<JsonValue> = String::from_utf8(ro_out)?.lines().map(parse_json).collect::<Result<_, _>>()?;
  let instr = ro_lines[0].get("result").and_then(|r| r.get("instructions")).and_then(JsonValue::as_str).ok_or("missing instructions")?;
  assert!(instr.len() <= 900 && instr.contains("inspect_symbol") && instr.contains("Read-only mode"), "instr len={} body={instr}", instr.len());
  assert_eq!(ro_lines[1].get("result").and_then(|r| r.get("tools")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(6));

  let (e_fix, p_fix) = tp(&ro_lines[2])?;
  assert!(e_fix && p_fix.get("error").and_then(JsonValue::as_str) == Some("read_only"));
  let (e_ve, p_ve) = tp(&ro_lines[3])?;
  assert!(e_ve && p_ve.get("error").and_then(JsonValue::as_str) == Some("read_only"));
  // Until dry-run validate_edit (id=5), zero LSPs spawned; dry-run spawns 1 and succeeds without writing disk.
  assert_eq!(spawn_count.load(std::sync::atomic::Ordering::SeqCst), 1);
  let (e_dry, p_dry) = tp(&ro_lines[4])?;
  assert!(!e_dry && p_dry.get("clean").and_then(JsonValue::as_bool) == Some(true) && p_dry.get("committed").and_then(JsonValue::as_bool) == Some(false));
  assert_eq!(fs::read_to_string(ws1.join("a.json"))?, "{\"BAD\":1}\n");

  // 2. Stateless workspace resolution + untrusted_hint naming resolved ws2 + Item B validation + counts parity.
  let slow_spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, root_uri| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb, mut texts) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params") {
          let u = p.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str);
          let t = p.get("textDocument").and_then(|t| t.get("text")).and_then(JsonValue::as_str);
          if let (Some(u), Some(t)) = (u, t) { texts.insert(u.to_owned(), t.to_owned()); }
        }
        if meth == "initialized" && matches!(tool, ToolId::Ty | ToolId::RustAnalyzer) {
          let _ = write_content_length_frame(&mut sw, &rpc_request(7, "window/workDoneProgress/create", obj([("token", "busy".into())])), &mut wb);
          let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "busy".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = texts.get(&u).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("BAD") { items.push(obj([("range", rg(0, 0, 3)), ("severity", 1.into()), ("message", "bad".into())])); }
            if txt.contains("FLOOD") { for k in 0..40u32 { items.push(obj([("range", rg(0, 0, 3)), ("severity", 1.into()), ("code", format!("F{k}").into()), ("message", "x".repeat(420).into())])); } }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root_uri, subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  });

  let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, Arc::clone(&slow_spawner), 8 << 20)?.with_trust_policy(TrustPolicy::untrusted()));
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // Invalid params (-32602): path+paths, empty paths, >64 paths, wait_ready_ms > 5000
  for bad_args in [
    obj([("path", "a.json".into()), ("paths", JsonValue::Array(vec!["a.json".into()]))]),
    obj([("paths", JsonValue::Array(Vec::new()))]),
    obj([("paths", JsonValue::Array(vec!["a.json".into(); 65]))]),
    obj([("path", "a.json".into()), ("wait_ready_ms", 5001.into())]),
  ] {
    let rep = disp.handle_value(&rpc_request(10, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", bad_args)]))).ok_or("rep")?;
    assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  }

  // Stateless call targeting ws2/src/lib.rs while active_ws == ws1 -> hint names ws2, not ws1!
  let rs_rep = disp.handle_value(&rpc_request(11, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", ws2.join("src/lib.rs").display().to_string().into())]))]))).ok_or("rs")?;
  let (e_rs, p_rs) = tp(&rs_rep)?;
  assert!(!e_rs);
  assert!(p_rs.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("ws2") && !h.contains("ws1")), "wrong hint: {p_rs:?}");
  assert_eq!(p_rs.get("server_status").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|s| s.get("state")).and_then(JsonValue::as_str), Some("untrusted_skipped"));

  // set_workspace must NOT include server_status
  let sw_rep = disp.handle_value(&rpc_request(12, "tools/call", obj([("name", "set_workspace".into()), ("arguments", obj([("path", ".".into())]))]))).ok_or("sw")?;
  assert!(tp(&sw_rep)?.1.get("server_status").is_none());

  // counts parity across truncated flood run
  let fl_rep = disp.handle_value(&rpc_request(13, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "flood.json".into()), ("max_items", 50.into())]))]))).ok_or("fl")?;
  let (_, p_fl) = tp(&fl_rep)?;
  let counts = p_fl.get("counts").ok_or("counts")?;
  assert_eq!(counts.get("error").and_then(JsonValue::as_u64), p_fl.get("error_count").and_then(JsonValue::as_u64));
  assert_eq!(counts.get("warning").and_then(JsonValue::as_u64), p_fl.get("warning_count").and_then(JsonValue::as_u64));
  assert_eq!(counts.get("truncated").and_then(JsonValue::as_u64), p_fl.get("truncated_count").and_then(JsonValue::as_u64));
  assert!(counts.get("truncated").and_then(JsonValue::as_u64).unwrap_or(0) > 0);
  sess.shutdown();

  // Shared deadline across slow.py (ty) + src/lib.rs (rust-analyzer) with max_lsp_procs=1 never exceeds ~wait_ready_ms
  let sess2 = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, slow_spawner, 8 << 20)?.with_max_lsp_procs(1).with_cli_trust(TrustRoot::from_dir(&ws2)?));
  let disp2 = McpDispatcher::new(Arc::clone(&sess2));
  let t0 = std::time::Instant::now();
  let slow_rep = disp2.handle_value(&rpc_request(14, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("paths", JsonValue::Array(vec!["slow.py".into(), "src/lib.rs".into()])), ("workspace", ws2.display().to_string().into()), ("wait_ready_ms", 120.into())]))]))).ok_or("slow")?;
  assert!(t0.elapsed() < std::time::Duration::from_millis(600), "shared deadline took {:?}", t0.elapsed());
  let (e_slow, p_slow) = tp(&slow_rep)?;
  assert!(!e_slow);
  let statuses = p_slow.get("server_status").and_then(JsonValue::as_array).ok_or("server_status")?;
  assert!(statuses.iter().any(|s| s.get("tool").and_then(JsonValue::as_str) == Some("ty") && s.get("state").and_then(JsonValue::as_str) == Some("indexing")));
  assert!(statuses.iter().any(|s| s.get("tool").and_then(JsonValue::as_str) == Some("rust-analyzer") && s.get("state").and_then(JsonValue::as_str) == Some("indexing")));
  sess2.shutdown();
  Ok(())
}
