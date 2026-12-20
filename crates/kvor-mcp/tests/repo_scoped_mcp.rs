#![forbid(unsafe_code)]
//! Adversarial Slice 2 QA for MCP `initialize` instructions, `set_workspace` payload + cache refresh,
//! static `tools/list` schema, and single/multi-file `stack_inactive` behavior across all 5 tools.

use kvor_core::{AllowedRoots, CustomSpawner, ToolFilter, ToolId, TrustPolicy, WorkspaceSession};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_request, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_mcp::stdio::{MAX_MCP_INSTRUCTIONS_BYTES, mcp_instructions_for_session};
use kvor_mcp::{McpDispatcher, dispatch_tool_call, tools_list_result};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type SpawnLog = Arc<Mutex<Vec<(ToolId, PathBuf)>>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-s2-mcp-{tag}-{}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

impl Drop for TmpDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(chunk) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(chunk);
    }
    self.1.read(out)
  }
}

struct ChW(SyncSender<Vec<u8>>);

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    let _ = self.0.send(data.to_vec());
    Ok(data.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn serve_mock(tool: ToolId, rx: Receiver<Vec<u8>>, tx: SyncSender<Vec<u8>>) {
  let mut reader = BufReader::new(ChR(rx, Cursor::new(Vec::new())));
  let mut writer = BufWriter::new(ChW(tx));
  let (mut rb, mut wb) = (Vec::new(), Vec::new());
  while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut rb) {
    let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let Some(id) = msg.get("id").cloned() else { continue };
    let res = match method {
      "initialize" => parse_json(
        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"documentSymbolProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
      )
      .unwrap_or(JsonValue::Null),
      "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
      "workspace/diagnostic" => obj([("items", JsonValue::Array(Vec::new()))]),
      "textDocument/hover" => obj([("contents", format!("hover:{}", tool.bin_name()).into())]),
      "textDocument/documentSymbol"
      | "textDocument/codeAction"
      | "textDocument/formatting" => JsonValue::Array(Vec::new()),
      "shutdown" => {
        let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, JsonValue::Null), &mut wb);
        break;
      }
      _ => JsonValue::Null,
    };
    let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, res), &mut wb);
  }
}

fn recording_spawner(log: SpawnLog) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root_uri| {
    lk(&log).push((tool, subroot.to_path_buf()));
    let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    thread::spawn(move || serve_mock(tool, c2s_rx, s2c_tx));
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf()),
      ChR(s2c_rx, Cursor::new(Vec::new())),
      ChW(c2s_tx),
    )?)
  })
}

fn call(sess: &WorkspaceSession, name: &str, args: JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
  let rep = dispatch_tool_call(sess, Some(&obj([("name", name.into()), ("arguments", args)])))
    .map_err(|e| format!("InvalidParams: {}", e.0))?;
  let is_err = rep.get("isError").and_then(JsonValue::as_bool).ok_or("missing isError")?;
  let text = rep
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("missing text")?;
  Ok((is_err, parse_json(text)?))
}

fn str_vec(val: &JsonValue, key: &str) -> Vec<String> {
  val
    .get(key)
    .and_then(JsonValue::as_array)
    .map(|arr| arr.iter().filter_map(JsonValue::as_str).map(str::to_owned).collect())
    .unwrap_or_default()
}

fn assert_stack_inactive_shape(payload: &JsonValue, expected_inactive: &[&str], expected_active: &[&str]) {
  assert_eq!(str_vec(payload, "inactive_stacks"), expected_inactive);
  assert_eq!(str_vec(payload, "active_stacks"), expected_active);
  let hint = payload.get("hint").and_then(JsonValue::as_str).unwrap_or("");
  assert!(!hint.is_empty(), "expected non-empty hint on stack_inactive response");
  let statuses = payload.get("server_status").and_then(JsonValue::as_array).expect("server_status array");
  assert!(
    statuses.iter().any(|s| s.get("state").and_then(JsonValue::as_str) == Some("stack_inactive")),
    "expected stack_inactive in server_status: {statuses:?}"
  );
}

#[test]
fn all_five_mcp_tools_return_stack_inactive_with_zero_spawns_and_zero_writes() -> TestResult {
  let tmp = TmpDir::new("inactive-5tools")?;
  let ws = tmp.0.join("rust_repo");
  fs::create_dir_all(ws.join("src"))?;
  fs::create_dir_all(ws.join("scripts"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"rs\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
  fs::write(ws.join("scripts/bench.py"), "def run():\n    return 42\n")?;
  fs::write(ws.join("logo.svg"), "<svg><circle r=\"1\"/></svg>\n")?;

  let log: SpawnLog = Arc::default();
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  let py_before = fs::read_to_string(ws.join("scripts/bench.py"))?;
  let rs_before = fs::read_to_string(ws.join("src/lib.rs"))?;

  // 1. get_diagnostics
  let (err, diag) = call(&sess, "get_diagnostics", obj([("path", "scripts/bench.py".into())]))?;
  assert!(!err);
  assert_eq!(diag.get("checked_files").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(diag.get("skipped_inactive_files").and_then(JsonValue::as_u64), Some(1));
  assert_stack_inactive_shape(&diag, &["python"], &["rust"]);

  // 2. inspect_symbol
  let (err, sym) = call(&sess, "inspect_symbol", obj([("file", "scripts/bench.py".into()), ("line", 1.into())]))?;
  assert!(!err);
  assert!(matches!(sym.get("hover"), Some(JsonValue::Null)));
  assert_stack_inactive_shape(&sym, &["python"], &["rust"]);

  // 3. file_outline
  let (err, out) = call(&sess, "file_outline", obj([("file", "logo.svg".into())]))?;
  assert!(!err);
  assert_eq!(out.get("outline_supported").and_then(JsonValue::as_bool), Some(false));
  assert_stack_inactive_shape(&out, &["xml"], &["rust"]);

  // 4a. validate_edit (single file with write_if_clean: true)
  let (err, ve_single) = call(
    &sess,
    "validate_edit",
    obj([
      ("file", "scripts/bench.py".into()),
      ("full_content", "CORRUPTED = True\n".into()),
      ("write_if_clean", true.into()),
    ]),
  )?;
  assert!(!err);
  assert_eq!(ve_single.get("clean").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(ve_single.get("committed").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(ve_single.get("status").and_then(JsonValue::as_str), Some("stack_inactive"));
  assert_eq!(ve_single.get("validated_by"), Some(&JsonValue::Array(Vec::new())));
  assert_stack_inactive_shape(&ve_single, &["python"], &["rust"]);

  // 4b. validate_edit (multi-file changes[] with active lib.rs + inactive bench.py, write_if_clean: true)
  let (err, ve_multi) = call(
    &sess,
    "validate_edit",
    obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "src/lib.rs".into()), ("full_content", "pub fn ok() -> i32 { 2 }\n".into())]),
        obj([("file", "scripts/bench.py".into()), ("full_content", "def run():\n    return 99\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ]),
  )?;
  assert!(!err);
  assert_eq!(ve_multi.get("clean").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(ve_multi.get("committed").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(ve_multi.get("status").and_then(JsonValue::as_str), Some("stack_inactive"));
  assert_eq!(ve_multi.get("validated_by"), Some(&JsonValue::Array(Vec::new())));
  assert_stack_inactive_shape(&ve_multi, &["python"], &["rust"]);

  // 5. apply_safe_fixes
  let (err, fx) = call(&sess, "apply_safe_fixes", obj([("path", "scripts/bench.py".into())]))?;
  assert!(!err);
  assert_eq!(fx.get("changed").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(fx.get("edits_applied").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(fx.get("remaining_error_count").and_then(JsonValue::as_u64), Some(0));
  assert_stack_inactive_shape(&fx, &["python"], &["rust"]);

  assert!(lk(&log).is_empty(), "expected 0 LSP spawns for inactive calls, got {:?}", lk(&log));
  assert_eq!(fs::read_to_string(ws.join("scripts/bench.py"))?, py_before);
  assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, rs_before);
  sess.shutdown();
  Ok(())
}

#[test]
fn dynamic_initialize_instructions_and_set_workspace_cache_refresh() -> TestResult {
  let tmp = TmpDir::new("init-setws")?;
  let secret_ws_name = "SECRET_WORKSPACE_FOLDER_NAME_991";
  let rust_ws = tmp.0.join(secret_ws_name);
  let all6_ws = tmp.0.join("all_six_stacks");
  let markerless_ws = tmp.0.join("markerless_dir");
  let strict_empty_ws = tmp.0.join("strict_empty");

  fs::create_dir_all(rust_ws.join("src"))?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"r\"\nversion = \"0.1.0\"\n")?;
  fs::write(rust_ws.join("src/lib.rs"), "pub fn x() {}\n")?;

  fs::create_dir_all(&all6_ws)?;
  for marker in [
    "Cargo.toml",
    "go.mod",
    "pyproject.toml",
    "package.json",
    "svelte.config.js",
    "astro.config.mjs",
    "taplo.toml",
    "tvek.toml",
    "pom.xml",
  ] {
    fs::write(all6_ws.join(marker), "")?;
  }

  fs::create_dir_all(&markerless_ws)?;
  fs::write(markerless_ws.join("a.py"), "x = 1\n")?;

  fs::create_dir_all(&strict_empty_ws)?;

  let static_schema = tools_list_result();

  // 1. Rust workspace (untrusted): initialize instructions <= 900B, reflects rust + untrusted status, leaks no raw path.
  let rust_sess = Arc::new(
    WorkspaceSession::new(AllowedRoots::new([&rust_ws, &all6_ws, &markerless_ws, &strict_empty_ws])?, &rust_ws)?
      .with_trust_store_dir(tmp.0.join("empty_trust")),
  );
  let disp = McpDispatcher::new(Arc::clone(&rust_sess));
  let init_rep = disp
    .handle_value(&rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])))
    .ok_or("init reply")?;
  let instr = init_rep
    .get("result")
    .and_then(|r| r.get("instructions"))
    .and_then(JsonValue::as_str)
    .ok_or("missing instructions")?;
  assert!(instr.len() <= MAX_MCP_INSTRUCTIONS_BYTES, "instructions exceeded 900B: {}", instr.len());
  assert!(instr.contains("Active stacks: rust."), "instr={instr}");
  assert!(instr.contains("rust-analyzer(untrusted)"), "instr={instr}");
  assert!(!instr.contains(secret_ws_name), "raw workspace path leaked into instructions: {instr}");

  // tools/list stays identical to static schema.
  let list_rep = disp.handle_value(&rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new()))).ok_or("list")?;
  assert_eq!(list_rep.get("result"), Some(&static_schema));

  // 2. All 6 stacks + read_only <= 900B
  let all6_sess = WorkspaceSession::new(AllowedRoots::new([&all6_ws])?, &all6_ws)?;
  let all6_ro = mcp_instructions_for_session(&all6_sess, true);
  assert!(all6_ro.len() <= MAX_MCP_INSTRUCTIONS_BYTES, "all6 + read_only exceeded 900B: {}", all6_ro.len());

  // 3. Markerless auto vs strict empty
  let ml_sess = WorkspaceSession::new(AllowedRoots::new([&markerless_ws])?, &markerless_ws)?;
  let ml_instr = mcp_instructions_for_session(&ml_sess, false);
  assert!(ml_instr.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
  assert!(ml_instr.contains("Active stacks: auto(markerless)."), "ml_instr={ml_instr}");

  let strict_sess = WorkspaceSession::new(AllowedRoots::new([&strict_empty_ws])?, &strict_empty_ws)?
    .with_tool_filter(ToolFilter::strict());
  let strict_instr = mcp_instructions_for_session(&strict_sess, false);
  assert!(strict_instr.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
  assert!(strict_instr.contains("Active stacks: none (strict)."), "strict_instr={strict_instr}");

  // 4. set_workspace enriched payload + cache refresh when a new marker is added
  let log: SpawnLog = Arc::default();
  let sw_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&rust_ws])?, &rust_ws, recording_spawner(Arc::clone(&log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&rust_ws)?);

  fs::create_dir_all(rust_ws.join("ml"))?;
  fs::write(rust_ws.join("ml/train.py"), "x = 1\n")?;

  // Before adding pyproject.toml + set_workspace refresh, ml/train.py is stack_inactive.
  let (_, sw1) = call(&sw_sess, "set_workspace", obj([("path", rust_ws.display().to_string().into())]))?;
  assert_eq!(sw1.get("tool_scope").and_then(JsonValue::as_str), Some("auto"));
  assert_eq!(str_vec(&sw1, "detected_stacks"), vec!["rust"]);
  assert_eq!(str_vec(&sw1, "active_tools"), vec!["rust-analyzer", "taplo"]);
  assert!(str_vec(&sw1, "inactive_languages").contains(&"python".to_owned()));
  assert!(sw1.get("missing_active_tools").is_some());
  assert!(sw1.get("untrusted_active_tools").is_some());

  let (_, before_add) = call(&sw_sess, "get_diagnostics", obj([("path", "ml/train.py".into())]))?;
  assert_stack_inactive_shape(&before_add, &["python"], &["rust"]);
  assert!(lk(&log).is_empty());

  // Add ml/pyproject.toml and call set_workspace on the SAME workspace to refresh cached WorkspaceProfile.
  fs::write(rust_ws.join("ml/pyproject.toml"), "[project]\nname = \"ml\"\n")?;
  let (_, sw2) = call(&sw_sess, "set_workspace", obj([("path", rust_ws.display().to_string().into())]))?;
  assert_eq!(str_vec(&sw2, "detected_stacks"), vec!["rust", "python"]);
  let active2: BTreeSet<String> = str_vec(&sw2, "active_tools").into_iter().collect();
  assert!(active2.contains("ruff") && active2.contains("ty") && active2.contains("rust-analyzer"));

  let (_, after_add) = call(&sw_sess, "get_diagnostics", obj([("path", "ml/train.py".into())]))?;
  assert_eq!(after_add.get("checked_files").and_then(JsonValue::as_u64), Some(1));
  assert!(lk(&log).iter().any(|(t, _)| *t == ToolId::Ruff));

  sw_sess.shutdown();
  rust_sess.shutdown();
  all6_sess.shutdown();
  ml_sess.shutdown();
  strict_sess.shutdown();
  Ok(())
}
