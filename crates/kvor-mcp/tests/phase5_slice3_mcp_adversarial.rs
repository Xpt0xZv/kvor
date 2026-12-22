#![forbid(unsafe_code)]

use kvor_core::{AllowedRoots, CustomSpawner, StatsStore, ToolId, TrustPolicy, WorkspaceSession};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_request, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, norm_uri};
use kvor_mcp::{McpConfig, McpDispatcher, run_stdio_server_with_config};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s3-mcp-{tag}-{}-{nanos}", std::process::id()));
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

fn rng(l: u32, s: u32, e: u32) -> JsonValue {
  obj([
    ("start", obj([("line", l.into()), ("character", s.into())])),
    ("end", obj([("line", l.into()), ("character", e.into())])),
  ])
}

fn mock_web_spawner(spawn_log: Arc<Mutex<Vec<ToolId>>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, ws, root| {
    lk(&spawn_log).push(tool);
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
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
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = docs.get(&norm_uri(&u)).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true,"documentSymbolProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("BIOME_ERR") && tool == ToolId::Biome {
              items.push(obj([("range", rng(0, 0, 3)), ("severity", 1.into()), ("code", "lint/err".into()), ("message", "biome err".into())]));
            }
            if txt.contains("TAPLO_ERR") && tool == ToolId::Taplo {
              items.push(obj([("range", rng(0, 0, 3)), ("severity", 1.into()), ("code", "toml/err".into()), ("message", "taplo err".into())]));
            }
            if txt.contains("TS_ERR") && tool == ToolId::TypeScriptLanguageServer {
              items.push(obj([("range", rng(0, 0, 3)), ("severity", 1.into()), ("code", "TS2322".into()), ("message", "ts err".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "textDocument/hover" => obj([("contents", format!("hover:{}", tool.bin_name()).into())]),
          "textDocument/codeAction" if tool == ToolId::Biome => match txt.find("FIX_ME") {
            Some(pos) => {
              let c = u32::try_from(pos).unwrap_or(0);
              let ed = obj([("changes", obj([(u.as_str(), JsonValue::Array(vec![obj([("range", rng(0, c, c + 6)), ("newText", "FIXED".into())])]))]))]);
              JsonValue::Array(vec![obj([("kind", "source.fixAll".into()), ("edit", ed)])])
            }
            None => JsonValue::Array(Vec::new()),
          },
          "textDocument/documentSymbol" => JsonValue::Array(vec![obj([
            ("name", format!("sym_{}", tool.bin_name()).into()),
            ("kind", 12.into()),
            ("range", rng(0, 0, 5)),
            ("selectionRange", rng(0, 0, 5)),
          ])]),
          "textDocument/definition" | "textDocument/references" | "textDocument/codeAction" | "textDocument/formatting" => JsonValue::Array(Vec::new()),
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
  Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(t)?))
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_partial_trust_all_5_tools_js_ts_css_toml_svelte_astro_and_telemetry() -> TestResult {
  let tmp = Tmp::new("partial")?;
  let (ws, stats_dir) = (tmp.0.join("ws"), tmp.0.join("stats"));
  fs::create_dir_all(&ws)?;
  fs::create_dir_all(&stats_dir)?;
  fs::write(ws.join("a.ts"), "export const val = 'FIX_ME'; // BIOME_ERR\n")?;
  fs::write(ws.join("b.tsx"), "export const B = () => <div/>;\n")?;
  fs::write(ws.join("s.css"), "body { color: red; }\n")?;
  fs::write(ws.join("k.toml"), "[pkg]\nname = \"demo\"\n")?;
  fs::write(ws.join("cfg.json"), "{\"ok\": true}\n")?;
  fs::write(ws.join("App.svelte"), "<script>let x = 1;</script>\n")?;
  fs::write(ws.join("Page.astro"), "---\nconst p = 1;\n---\n")?;

  let spawn_log = Arc::new(Mutex::new(Vec::new()));
  let store = StatsStore::new(stats_dir)?;
  let sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_web_spawner(Arc::clone(&spawn_log)), 1 << 20)?
      .with_stats_store(store.clone())
      .with_trust_policy(TrustPolicy::untrusted()),
  );
  let disp = McpDispatcher::new(Arc::clone(&sess));

  // 1. get_diagnostics on untrusted a.ts: Biome runs, TSLS is untrusted_skipped
  let (e_ts, p_ts) = tp(&disp.handle_value(&tc(1, "get_diagnostics", obj([("path", "a.ts".into())]))).ok_or("ts")?)?;
  assert!(!e_ts);
  assert_eq!(p_ts.get("checked_files").and_then(JsonValue::as_u64), Some(1));
  assert!(p_ts.get("skipped_files").is_none());
  assert_eq!(p_ts.get("error_count").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(
    p_ts.get("skipped_untrusted").and_then(JsonValue::as_array).map(|a| a.iter().filter_map(JsonValue::as_str).collect::<Vec<_>>()),
    Some(vec!["typescript-language-server"])
  );
  assert!(p_ts.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));
  assert_eq!(
    p_ts.get("server_status"),
    Some(&JsonValue::Array(vec![
      obj([("tool", "biome".into()), ("state", "ready".into())]),
      obj([("tool", "typescript-language-server".into()), ("state", "untrusted_skipped".into())]),
    ]))
  );

  // 2. get_diagnostics on untrusted App.svelte & Page.astro: skipped_files=1, checked_files=0
  for (file, exp_bin) in [("App.svelte", "svelteserver"), ("Page.astro", "astro-ls")] {
    let (err, rep) = tp(&disp.handle_value(&tc(2, "get_diagnostics", obj([("path", file.into())]))).ok_or(file)?)?;
    assert!(!err);
    assert_eq!(rep.get("checked_files").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(rep.get("skipped_files").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(rep.get("skipped_untrusted"), Some(&JsonValue::Array(vec![exp_bin.into()])));
    assert_eq!(
      rep.get("server_status"),
      Some(&JsonValue::Array(vec![obj([("tool", exp_bin.into()), ("state", "untrusted_skipped".into())])]))
    );
  }

  // 3. Directory sweep: 5 checked (a.ts, b.tsx, s.css, k.toml, cfg.json), 2 skipped (App.svelte, Page.astro)
  let (e_dir, p_dir) = tp(&disp.handle_value(&tc(3, "get_diagnostics", obj(Vec::<(&str, JsonValue)>::new()))).ok_or("dir")?)?;
  assert!(!e_dir);
  assert_eq!(p_dir.get("checked_files").and_then(JsonValue::as_u64), Some(5));
  assert_eq!(p_dir.get("skipped_files").and_then(JsonValue::as_u64), Some(2));
  assert_eq!(
    p_dir.get("skipped_untrusted").and_then(JsonValue::as_array).map(|a| a.iter().filter_map(JsonValue::as_str).collect::<Vec<_>>()),
    Some(vec!["typescript-language-server", "svelteserver", "astro-ls"])
  );

  // 4. inspect_symbol, file_outline, apply_safe_fixes, validate_edit on untrusted JS/TS
  let (e_sym, p_sym) = tp(&disp.handle_value(&tc(4, "inspect_symbol", obj([("file", "b.tsx".into()), ("line", 1.into()), ("symbol", "B".into())]))).ok_or("sym")?)?;
  assert!(!e_sym && p_sym.get("hover").and_then(JsonValue::as_str) == Some("hover:biome"));
  assert_eq!(p_sym.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["typescript-language-server".into()])));

  let (e_out, p_out) = tp(&disp.handle_value(&tc(5, "file_outline", obj([("file", "b.tsx".into())]))).ok_or("out")?)?;
  assert!(!e_out && p_out.get("outline_supported").and_then(JsonValue::as_bool) == Some(true));
  assert_eq!(p_out.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["typescript-language-server".into()])));

  let (e_fix, p_fix) = tp(&disp.handle_value(&tc(6, "apply_safe_fixes", obj([("path", "a.ts".into())]))).ok_or("fix")?)?;
  assert!(!e_fix && p_fix.get("changed").and_then(JsonValue::as_bool) == Some(true));
  assert!(fs::read_to_string(ws.join("a.ts"))?.contains("FIXED"));
  assert_eq!(p_fix.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["typescript-language-server".into()])));

  // Single-file validate_edit on untrusted b.tsx commits cleanly using Biome!
  let (e_ve, p_ve) = tp(&disp.handle_value(&tc(7, "validate_edit", obj([
    ("file", "b.tsx".into()),
    ("full_content", "export const B = () => <span/>;\n".into()),
    ("write_if_clean", true.into()),
  ]))).ok_or("ve")?)?;
  assert!(!e_ve && p_ve.get("clean").and_then(JsonValue::as_bool) == Some(true) && p_ve.get("committed").and_then(JsonValue::as_bool) == Some(true));
  assert!(p_ve.get("status").is_none(), "partial-trust JS/TS is validated by biome, not unvalidated_untrusted");
  assert_eq!(p_ve.get("validated_by"), Some(&JsonValue::Array(vec!["biome".into()])));
  assert_eq!(p_ve.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["typescript-language-server".into()])));
  assert_eq!(fs::read_to_string(ws.join("b.tsx"))?, "export const B = () => <span/>;\n");

  // Single-file validate_edit on untrusted App.svelte is unvalidated_untrusted & never writes!
  let (e_sv, p_sv) = tp(&disp.handle_value(&tc(8, "validate_edit", obj([
    ("file", "App.svelte".into()),
    ("full_content", "<script>let x = 2;</script>\n".into()),
    ("write_if_clean", true.into()),
  ]))).ok_or("sv")?)?;
  assert!(!e_sv && p_sv.get("status").and_then(JsonValue::as_str) == Some("unvalidated_untrusted"));
  assert_eq!(p_sv.get("committed").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(fs::read_to_string(ws.join("App.svelte"))?, "<script>let x = 1;</script>\n");

  // Multi-file validate_edit [b.tsx, k.toml] commits atomically; [b.tsx, Page.astro] refuses commit!
  let (e_m1, p_m1) = tp(&disp.handle_value(&tc(9, "validate_edit", obj([
    ("changes", JsonValue::Array(vec![
      obj([("file", "b.tsx".into()), ("full_content", "export const B = () => <p/>;\n".into())]),
      obj([("file", "k.toml".into()), ("full_content", "[pkg]\nname = \"updated\"\n".into())]),
    ])),
    ("write_if_clean", true.into()),
  ]))).ok_or("m1")?)?;
  assert!(!e_m1 && p_m1.get("clean").and_then(JsonValue::as_bool) == Some(true) && p_m1.get("committed").and_then(JsonValue::as_bool) == Some(true));
  assert_eq!(p_m1.get("validated_by"), Some(&JsonValue::Array(vec!["biome".into(), "taplo".into()])));

  let (e_m2, p_m2) = tp(&disp.handle_value(&tc(10, "validate_edit", obj([
    ("changes", JsonValue::Array(vec![
      obj([("file", "b.tsx".into()), ("full_content", "export const B = () => <main/>;\n".into())]),
      obj([("file", "Page.astro".into()), ("full_content", "---\nconst p = 2;\n---\n".into())]),
    ])),
    ("write_if_clean", true.into()),
  ]))).ok_or("m2")?)?;
  assert!(!e_m2 && p_m2.get("clean").and_then(JsonValue::as_bool) == Some(false) && p_m2.get("committed").and_then(JsonValue::as_bool) == Some(false));
  assert_eq!(fs::read_to_string(ws.join("b.tsx"))?, "export const B = () => <p/>;\n");

  assert!(!lk(&spawn_log).iter().any(|t| t.executes_repo_code()), "gated servers must never spawn while untrusted");
  assert!(lk(&spawn_log).contains(&ToolId::Tvek), "json must remain routed to tvek");
  assert!(lk(&spawn_log).contains(&ToolId::Taplo));
  assert!(lk(&spawn_log).contains(&ToolId::Biome));
  sess.shutdown();

  // 5. Stdio server + read_only + telemetry buckets
  let ro_sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock_web_spawner(Arc::clone(&spawn_log)), 1 << 20)?
      .with_stats_store(store.clone())
      .with_trust_policy(TrustPolicy::untrusted())
      .with_read_only(true),
  );
  let mut wire_in = String::new();
  for req in [
    tc(11, "get_diagnostics", obj([("path", "s.css".into())])),
    tc(12, "get_diagnostics", obj([("path", "k.toml".into())])),
    tc(13, "validate_edit", obj([("file", "k.toml".into()), ("full_content", "[pkg]\nname = \"ro\"\n".into()), ("write_if_clean", true.into())])),
    tc(14, "validate_edit", obj([("file", "k.toml".into()), ("full_content", "[pkg]\nname = \"ro\"\n".into()), ("write_if_clean", false.into())])),
  ] {
    wire_in.push_str(&to_json_string(&req));
    wire_in.push('\n');
  }
  let mut wire_out = Vec::new();
  run_stdio_server_with_config(BufReader::new(Cursor::new(wire_in)), &mut wire_out, ro_sess, McpConfig { read_only: true, dynamic_roots: false })?;
  let reps: Vec<JsonValue> = String::from_utf8(wire_out)?.lines().map(parse_json).collect::<Result<_, _>>()?;
  assert_eq!(reps.len(), 4);
  assert!(!tp(&reps[0])?.0 && !tp(&reps[1])?.0);
  assert_eq!(tp(&reps[2])?.1.get("error").and_then(JsonValue::as_str), Some("read_only"));
  assert_eq!(tp(&reps[3])?.1.get("clean").and_then(JsonValue::as_bool), Some(true));

  let stats = store.query(None)?;
  assert!(stats.by_lsp_language.contains_key(&("biome", "css")));
  assert!(stats.by_lsp_language.contains_key(&("taplo", "toml")));
  assert!(stats.by_lsp_language.contains_key(&("biome", "typescript")));
  assert!(stats.by_lsp_language.contains_key(&("biome", "typescriptreact")));
  let _ = AtomicUsize::new(0);
  Ok(())
}
