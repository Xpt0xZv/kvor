#![forbid(unsafe_code)]

use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_err, rpc_response_ok};
use kvor_lsp::{
  LspError, LspPosition, LspRange, LspServerHandle, LspSpawnConfig, MAX_RAW_DOCUMENT_SYMBOLS,
  MAX_RAW_INCOMING_CALLS, MAX_SYMBOL_NAME_BYTES, symbol_kind_name,
};
use std::collections::VecDeque;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;

type PipeInner = (Mutex<(VecDeque<u8>, bool)>, Condvar);

#[derive(Clone, Default)]
struct MemPipe(Arc<PipeInner>);

impl MemPipe {
  fn close(&self) {
    let mut g = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
    g.1 = true;
    self.0.1.notify_all();
  }
}

impl Read for MemPipe {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    let mut g = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
    while g.0.is_empty() && !g.1 {
      g = self.0.1.wait(g).unwrap_or_else(PoisonError::into_inner);
    }
    let n = out.len().min(g.0.len());
    for slot in &mut out[..n] {
      *slot = g.0.pop_front().unwrap_or(0);
    }
    Ok(n)
  }
}

impl Write for MemPipe {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    let mut g = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
    g.0.extend(data);
    self.0.1.notify_all();
    Ok(data.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn rng(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

#[test]
#[allow(clippy::too_many_lines)]
fn lsp_document_symbol_adversarial_trees_legacy_and_errors() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());

  let srv = thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let init = rd()?;
    let doc_sym_cap = init
      .get("params")
      .and_then(|p| p.get("capabilities"))
      .and_then(|c| c.get("textDocument"))
      .and_then(|t| t.get("documentSymbol"))
      .and_then(|d| d.get("hierarchicalDocumentSymbolSupport"))
      .and_then(JsonValue::as_bool);
    let ch_cap = init
      .get("params")
      .and_then(|p| p.get("capabilities"))
      .and_then(|c| c.get("textDocument"))
      .and_then(|t| t.get("callHierarchy"))
      .and_then(|d| d.get("dynamicRegistration"))
      .and_then(JsonValue::as_bool);
    assert_eq!(doc_sym_cap, Some(true));
    assert_eq!(ch_cap, Some(false));

    write_content_length_frame(
      &mut sw,
      &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true,"callHierarchyProvider":false}}}"#)?,
      &mut wb,
    )?;
    let _initialized = rd()?;

    let mut step = 0_u32;
    loop {
      let req = rd()?;
      let meth = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
      let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
      if meth == "shutdown" {
        write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
        break;
      }
      assert_eq!(meth, "textDocument/documentSymbol");
      step += 1;
      match step {
        // 1: Mixed malformed entries, selectionRange fallback, multibyte truncation, deep tree (>32), unknown kind
        1 => {
          // 28 nested levels (JSON depth = 2 + 2*29 + 3 = 63 <= MAX_DEPTH 64)
          let mut deep = obj([("name", "deep_leaf".into()), ("kind", 13.into()), ("range", rng(30, 0, 30, 1))]);
          for lvl in (0..28_u32).rev() {
            deep = obj([
              ("name", format!("d_{lvl}").into()),
              ("kind", 3.into()),
              ("range", rng(lvl, 0, lvl, 2)),
              ("children", JsonValue::Array(vec![deep])),
            ]);
          }
          let emoji_long = "🦀".repeat(80); // 320 bytes -> truncated safely <= 256 B
          let arr = vec![
            obj([("name", "".into()), ("kind", 12.into()), ("range", rng(0, 0, 0, 1))]),
            obj([("name", "no_range".into()), ("kind", 12.into())]),
            obj([
              ("name", emoji_long.into()),
              ("kind", 255.into()),
              ("selectionRange", rng(1, 0, 3, 2)),
              ("children", JsonValue::Null),
            ]),
            obj([
              ("name", "parent_ok".into()),
              ("kind", 5.into()),
              ("range", rng(4, 0, 10, 0)),
              ("children", JsonValue::Array(vec![
                obj([("name", "".into()), ("kind", 6.into()), ("range", rng(5, 0, 5, 1))]),
                obj([("name", "child_ok".into()), ("kind", 6.into()), ("range", rng(6, 2, 7, 1))]),
              ])),
            ]),
            deep,
          ];
          write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(arr)), &mut wb)?;
        }
        // 2: Legacy SymbolInformation[] with URI mismatch, case/encoded colon match, whitespace containerName
        2 => {
          let arr = vec![
            obj([
              ("name", "foreign".into()),
              ("kind", 12.into()),
              ("location", obj([("uri", "file:///etc/passwd".into()), ("range", rng(0, 0, 0, 1))])),
            ]),
            obj([
              ("name", "kept_blank_container".into()),
              ("kind", 12.into()),
              ("containerName", "   ".into()),
              ("location", obj([("uri", "file:///c%3a/w/a.py".into()), ("range", rng(2, 0, 4, 1))])),
            ]),
            obj([
              ("name", "kept_with_container".into()),
              ("kind", 6.into()),
              ("containerName", "Svc".into()),
              ("location", obj([("uri", "file:///C:/w/a.py".into()), ("range", rng(5, 0, 6, 1))])),
            ]),
          ];
          write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(arr)), &mut wb)?;
        }
        // 3: 5000 wide symbols -> capped at MAX_RAW_DOCUMENT_SYMBOLS (4096)
        3 => {
          let wide: Vec<JsonValue> = (0..5_000_u32)
            .map(|k| obj([("name", format!("sym_{k}").into()), ("kind", 12.into()), ("range", rng(k, 0, k, 1))]))
            .collect();
          write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(wide)), &mut wb)?;
        }
        // 4: Malformed non-array payload -> Protocol error
        4 => {
          write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("bad", true.into())])), &mut wb)?;
        }
        // 5: RPC -32603 internal error -> propagated
        5 => {
          write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "boom"), &mut wb)?;
        }
        // 6: RPC -32601 -> Ok(None)
        _ => {
          write_content_length_frame(&mut sw, &rpc_response_err(id, -32601, "unsupported"), &mut wb)?;
        }
      }
    }
    let _ = read_content_length_frame(&mut sr, &mut rb);
    sc.close();
    Ok(())
  });

  let mut h = LspServerHandle::from_io(
    LspSpawnConfig::new("mock", PathBuf::from("/m"), Vec::new(), "file:///C:/w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;

  // callHierarchyProvider is false -> Ok(None) without sending any RPC
  assert_eq!(h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 0, character: 0 })?, None);

  // Step 1
  let syms1 = h.document_symbols("file:///C:/w/a.py")?.ok_or("syms1")?;
  assert!(syms1[0].name.len() <= MAX_SYMBOL_NAME_BYTES && syms1[0].name.ends_with("..."));
  assert_eq!(symbol_kind_name(syms1[0].kind), "unknown");
  assert_eq!(syms1[0].range.start.line, 1);
  assert_eq!(syms1[1].name, "parent_ok");
  assert_eq!(syms1[2].name, "child_ok");
  assert_eq!(syms1[2].container.as_deref(), Some("parent_ok"));
  assert!(syms1.iter().any(|s| s.name == "deep_leaf"));
  assert_eq!(syms1.iter().filter(|s| s.name.starts_with("d_")).count(), 28);

  // Step 2
  let syms2 = h.document_symbols("file:///C:/w/a.py")?.ok_or("syms2")?;
  assert_eq!(syms2.len(), 2);
  assert_eq!((syms2[0].name.as_str(), syms2[0].container.as_deref()), ("kept_blank_container", None));
  assert_eq!((syms2[1].name.as_str(), syms2[1].container.as_deref()), ("kept_with_container", Some("Svc")));

  // Step 3
  let syms3 = h.document_symbols("file:///C:/w/a.py")?.ok_or("syms3")?;
  assert_eq!(syms3.len(), MAX_RAW_DOCUMENT_SYMBOLS);

  // Step 4 & 5 & 6
  assert!(matches!(h.document_symbols("file:///C:/w/a.py"), Err(LspError::Protocol(_))));
  assert!(matches!(h.document_symbols("file:///C:/w/a.py"), Err(LspError::RpcError(-32603, _))));
  assert_eq!(h.document_symbols("file:///C:/w/a.py")?, None);

  h.shutdown();
  c2s.close();
  assert!(matches!(srv.join(), Ok(Ok(()))));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn lsp_incoming_calls_adversarial_payloads_and_fallbacks() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());

  let srv = thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let _init = rd()?;
    write_content_length_frame(
      &mut sw,
      &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":false,"callHierarchyProvider":true}}}"#)?,
      &mut wb,
    )?;
    let _initialized = rd()?;

    let mut prep_step = 0_u32;
    loop {
      let req = rd()?;
      let meth = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
      let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
      if meth == "shutdown" {
        write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
        break;
      }
      match meth {
        "textDocument/prepareCallHierarchy" => {
          prep_step += 1;
          match prep_step {
            // 1: Single object (not array) with opaque data payload
            1 => {
              let item = obj([
                ("name", "target".into()),
                ("kind", 12.into()),
                ("uri", "file:///C:/w/a.py".into()),
                ("range", rng(1, 0, 2, 0)),
                ("selectionRange", rng(1, 4, 1, 10)),
                ("data", obj([("tok", "opaque-xyz".into()), ("nums", JsonValue::Array(vec![1.into(), 2.into()]))])),
              ]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, item), &mut wb)?;
            }
            // 2: Invalid non-array/non-object prepareCallHierarchy -> Protocol error
            2 => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, "bad".into()), &mut wb)?;
            }
            // 3 & 4: Valid prepare -> followed by invalid incomingCalls or -32601
            _ => {
              let item = obj([("name", "t".into()), ("kind", 12.into()), ("uri", "file:///C:/w/a.py".into()), ("range", rng(0, 0, 0, 1)), ("selectionRange", rng(0, 0, 0, 1))]);
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
            }
          }
        }
        "callHierarchy/incomingCalls" => {
          match prep_step {
            1 => {
              // Verify opaque data survived verbatim
              let data = req.get("params").and_then(|p| p.get("item")).and_then(|i| i.get("data"));
              assert_eq!(data.and_then(|d| d.get("tok")).and_then(JsonValue::as_str), Some("opaque-xyz"));
              let mut calls = vec![
                // Malformed entries skipped
                obj([("from", obj([("name", "".into()), ("uri", "file:///C:/w/a.py".into()), ("selectionRange", rng(0, 0, 0, 1))]))]),
                obj([("from", obj([("name", "no_rng".into()), ("uri", "file:///C:/w/a.py".into())]))]),
                // Fallback to from.range when selectionRange missing, and pick first valid fromRanges skipping invalid
                obj([
                  ("from", obj([("name", "fallback_rng".into()), ("kind", 12.into()), ("uri", "file:///C:/w/a.py".into()), ("range", rng(2, 1, 2, 5))])),
                  ("fromRanges", JsonValue::Array(vec![JsonValue::Null, rng(9, 3, 9, 8)])),
                ]),
              ];
              for k in 0..300_u32 {
                calls.push(obj([
                  ("from", obj([("name", format!("c_{k}").into()), ("kind", 12.into()), ("uri", "file:///C:/w/a.py".into()), ("selectionRange", rng(k, 0, k, 1))])),
                  ("fromRanges", JsonValue::Array(Vec::new())),
                ]));
              }
              write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
            }
            3 => {
              write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("not", "array".into())])), &mut wb)?;
            }
            _ => {
              write_content_length_frame(&mut sw, &rpc_response_err(id, -32601, "Method not found"), &mut wb)?;
            }
          }
        }
        _ => return Err(FrameError::UnexpectedEof),
      }
    }
    let _ = read_content_length_frame(&mut sr, &mut rb);
    sc.close();
    Ok(())
  });

  let mut h = LspServerHandle::from_io(
    LspSpawnConfig::new("mock", PathBuf::from("/m"), Vec::new(), "file:///C:/w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;

  // documentSymbolProvider is false -> Ok(None) without RPC
  assert_eq!(h.document_symbols("file:///C:/w/a.py")?, None);

  // 1: Capped at 256 raw items (2 malformed skipped -> 254 valid), range/fromRanges fallbacks accurate
  let calls = h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 1, character: 4 })?.ok_or("calls")?;
  assert_eq!(calls.len(), MAX_RAW_INCOMING_CALLS - 2);
  assert_eq!(calls[0].name, "fallback_rng");
  assert_eq!(calls[0].selection_range, LspRange { start: LspPosition { line: 2, character: 1 }, end: LspPosition { line: 2, character: 5 } });
  assert_eq!(calls[0].call_site, Some(LspRange { start: LspPosition { line: 9, character: 3 }, end: LspPosition { line: 9, character: 8 } }));
  assert_eq!(calls[1].name, "c_0");
  assert_eq!(calls[1].call_site, None);

  // 2 & 3 & 4
  assert!(matches!(h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 0, character: 0 }), Err(LspError::Protocol(_))));
  assert!(matches!(h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 0, character: 0 }), Err(LspError::Protocol(_))));
  assert_eq!(h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 0, character: 0 })?, None);

  h.shutdown();
  c2s.close();
  assert!(matches!(srv.join(), Ok(Ok(()))));
  Ok(())
}
