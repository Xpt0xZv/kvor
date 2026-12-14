#![forbid(unsafe_code)]

use kvor_core::telemetry::{
  MAX_HISTORY_WORKSPACES, MAX_SHARD_FILES, MAX_STATS_FILE_BYTES, STATS_SCHEMA_VERSION,
};
use kvor_core::{
  AllowedRoots, CounterRow, CustomSpawner, HunkEdit, StatsStore, TelemetryRecorder, ToolId,
  WorkspaceId, WorkspaceSession, estimate_tokens, estimate_tokens_bytes, path_to_file_uri,
  trace_base, with_call_trace,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{
  JsonValue, obj, parse_json, parse_json_bytes, rpc_request, rpc_response_err, rpc_response_ok,
  to_json_string,
};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);

impl TempDir {
  fn new(label: &str) -> io::Result<Self> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-tel-{label}-{}-{}",
      std::process::id(),
      TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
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

struct ChanReader(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChanReader {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(chunk) = self.0.recv() else {
        return Ok(0);
      };
      self.1 = Cursor::new(chunk);
    }
    self.1.read(out)
  }
}

struct ChanWriter(SyncSender<Vec<u8>>);

impl Write for ChanWriter {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    let _ = self.0.send(data.to_vec());
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn lsp_range(line: u32, start: u32, end: u32) -> JsonValue {
  obj([
    ("start", obj([("line", line.into()), ("character", start.into())])),
    ("end", obj([("line", line.into()), ("character", end.into())])),
  ])
}

#[allow(clippy::too_many_lines)]
fn mock_lsp_spawner() -> Arc<CustomSpawner> {
  Arc::new(|_tool: ToolId, ws: &Path, root_uri: &str| {
    let ((tx_in, rx_in), (tx_out, rx_out)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let mut reader = BufReader::new(ChanReader(rx_in, Cursor::new(Vec::new())));
    let mut writer = BufWriter::new(ChanWriter(tx_out));
    let ws_dir = ws.to_path_buf();

    thread::spawn(move || {
      let (mut read_buf, mut write_buf) = (Vec::new(), Vec::new());
      let mut docs = HashMap::<String, String>::new();
      while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut read_buf) {
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
        if let Some(params) = msg.get("params") {
          let uri = params
            .get("textDocument")
            .and_then(|td| td.get("uri"))
            .and_then(JsonValue::as_str);
          let text = params
            .get("textDocument")
            .and_then(|td| td.get("text"))
            .or_else(|| {
              params
                .get("contentChanges")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(|ch| ch.get("text"))
            })
            .and_then(JsonValue::as_str);
          if let (Some(u), Some(t)) = (uri, text) {
            docs.insert(u.to_owned(), t.to_owned());
          }
        }
        let Some(req_id) = msg.get("id").cloned() else {
          continue;
        };
        let doc_uri = msg
          .get("params")
          .and_then(|p| p.get("textDocument"))
          .and_then(|td| td.get("uri"))
          .and_then(JsonValue::as_str)
          .unwrap_or("")
          .to_owned();
        let text = docs.get(&doc_uri).cloned().unwrap_or_default();

        let result = match method {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            for (idx, line) in text.lines().enumerate() {
              let line_u32 = u32::try_from(idx).unwrap_or(0);
              if line.contains("INTRO_ERR") {
                items.push(obj([
                  ("range", lsp_range(line_u32, 0, 5)),
                  ("severity", 1.into()),
                  ("code", "E_CANARY".into()),
                  ("message", "CANARY_DIAG_MESSAGE_SECRET broken".into()),
                ]));
              } else if line.contains("DIAG_FLOOD_CANARY") {
                for k in 0..45_u32 {
                  items.push(obj([
                    ("range", lsp_range(line_u32, 0, 5)),
                    ("severity", 1.into()),
                    ("code", format!("FL_{k}").into()),
                    (
                      "message",
                      format!("CANARY_DIAG_MESSAGE_SECRET_{k} {}", "diag_word ".repeat(25)).into(),
                    ),
                  ]));
                }
              }
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "textDocument/hover" => parse_json(
            r#"{"contents":{"kind":"markdown","value":"CANARY_HOVER_DOC: ConfidentialType"}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/definition" => JsonValue::Array(vec![
            obj([
              (
                "uri",
                path_to_file_uri(&ws_dir.join("src/CANARY_DEF_FILE.json"))
                  .unwrap_or_default()
                  .into(),
              ),
              ("range", lsp_range(0, 2, 10)),
            ]),
            obj([
              (
                "uri",
                path_to_file_uri(&ws_dir.join("src/CANARY_PROD_FILE.json"))
                  .unwrap_or_default()
                  .into(),
              ),
              ("range", lsp_range(0, 2, 10)),
            ]),
          ]),
          "textDocument/references" => JsonValue::Array(vec![
            obj([
              (
                "uri",
                path_to_file_uri(&ws_dir.join("src/CANARY_PROD_FILE.json"))
                  .unwrap_or_default()
                  .into(),
              ),
              ("range", lsp_range(0, 2, 10)),
            ]),
            obj([
              (
                "uri",
                path_to_file_uri(&ws_dir.join("tests/CANARY_TEST_FILE_test.json"))
                  .unwrap_or_default()
                  .into(),
              ),
              ("range", lsp_range(0, 2, 10)),
            ]),
          ]),
          "textDocument/codeAction" => match text.find("FIX_CANARY_TOKEN") {
            Some(byte_pos) => {
              let col = u32::try_from(byte_pos).unwrap_or(0);
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                (
                  "edit",
                  obj([(
                    "changes",
                    obj([(
                      doc_uri.as_str(),
                      JsonValue::Array(vec![obj([
                        ("range", lsp_range(0, col, col + 16)),
                        ("newText", "FIXED_CLEAN_VAL".into()),
                      ])]),
                    )]),
                  )]),
                ),
              ])])
            }
            None => JsonValue::Array(Vec::new()),
          },
          "textDocument/formatting" => JsonValue::Array(Vec::new()),
          "shutdown" => {
            let _ =
              write_content_length_frame(&mut writer, &rpc_response_ok(req_id, JsonValue::Null), &mut write_buf);
            break;
          }
          _ => JsonValue::Null,
        };
        let _ =
          write_content_length_frame(&mut writer, &rpc_response_ok(req_id, result), &mut write_buf);
      }
    });

    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new("mock", PathBuf::from("/mock"), Vec::new(), root_uri, ws.to_path_buf()),
      ChanReader(rx_out, Cursor::new(Vec::new())),
      ChanWriter(tx_in),
    )?)
  })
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

fn make_file_or_dir_link(target_file: &Path, target_dir: &Path, link_path: &Path) -> bool {
  #[cfg(windows)]
  {
    std::os::windows::fs::symlink_file(target_file, link_path).is_ok()
      || make_dir_link(target_dir, link_path)
  }
  #[cfg(unix)]
  {
    let _ = target_dir;
    std::os::unix::fs::symlink(target_file, link_path).is_ok()
  }
}

fn mcp_ok_reply(id: u64, payload: &JsonValue) -> JsonValue {
  rpc_response_ok(
    id.into(),
    obj([
      (
        "content",
        JsonValue::Array(vec![obj([
          ("type", "text".into()),
          ("text", to_json_string(payload).into()),
        ])]),
      ),
      ("isError", false.into()),
    ]),
  )
}

fn mcp_domain_err_reply(id: u64, msg: &str) -> JsonValue {
  rpc_response_ok(
    id.into(),
    obj([
      (
        "content",
        JsonValue::Array(vec![obj([
          ("type", "text".into()),
          ("text", to_json_string(&obj([("error", "domain_err".into()), ("message", msg.into())])).into()),
        ])]),
      ),
      ("isError", true.into()),
    ]),
  )
}

#[test]
fn token_estimator_and_counter_boundary_adversarial() {
  assert_eq!(estimate_tokens(b""), 0);
  assert_eq!(estimate_tokens_bytes(b" \t\r\n  \n"), 0);

  for len in 1..=5_usize {
    assert_eq!(estimate_tokens(&vec![b'a'; len]), 1, "len={len}");
  }
  for len in 6..=10_usize {
    assert_eq!(estimate_tokens(&vec![b'Z'; len]), 2, "len={len}");
  }
  for len in 11..=15_usize {
    assert_eq!(estimate_tokens(&vec![b'_'; len]), 3, "len={len}");
  }

  assert_eq!(estimate_tokens(b"abcde+abcde"), 3);
  assert_eq!(estimate_tokens(b"a\0b\x1fc\x7f"), 6);
  assert_eq!(estimate_tokens("é中\u{202E}🦀".as_bytes()), 4);
  assert_eq!(estimate_tokens("abcde🦀abcde".as_bytes()), 3);
  assert_eq!(estimate_tokens(&[0x80, 0x9F, 0xBF]), 0);
  assert_eq!(estimate_tokens(&[0xC0, 0xF8, 0xFF]), 3);

  let (z_hit, z_avg, z_red) = CounterRow::default().rates();
  assert!(z_hit.abs() < f64::EPSILON && z_avg == 0 && z_red.abs() < f64::EPSILON);

  let mut saturated = CounterRow([u64::MAX, u64::MAX, u64::MAX, 0, u64::MAX, 50, u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
  saturated.merge(&CounterRow([10, 10, 10, 10, 10, 999, 10, 10, 10, 10]));
  assert_eq!(saturated.0[0], u64::MAX);
  assert_eq!(saturated.0[5], 999);
  assert_eq!(saturated.0[9], u64::MAX);
  let (m_hit, m_avg, m_red) = saturated.rates();
  assert!(m_hit.is_finite() && m_red.is_finite() && m_avg == 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn vfs_exact_token_math_and_strict_disk_privacy_all_tools() -> TestResult {
  let tmp = TempDir::new("math-priv")?;
  let parent = tmp.0.join("CANARY_PARENT_DIR_99");
  let ws_main = parent.join("my_repo!@#_with_long_leaf_name_exceeding_32_bytes_limit");
  let ws_clean = parent.join("clean_secondary_ws");
  let outside_secret = tmp.0.join("OUTSIDE_SECRET_ROOT");
  fs::create_dir_all(ws_main.join("src"))?;
  fs::create_dir_all(ws_main.join("tests"))?;
  fs::create_dir_all(&ws_clean)?;
  fs::create_dir_all(&outside_secret)?;

  let pad = "alpha_beta_gamma ".repeat(120);
  let def_content = format!("{{\"CANARY_SYMBOL_ALPHA\": 1, \"pad\": \"{pad}\"}}\n");
  let prod_content = format!("{{\"ref\": \"CANARY_SYMBOL_ALPHA\", \"pad\": \"{pad}\"}}\n");
  let test_content = format!("{{\"test_ref\": \"CANARY_SYMBOL_ALPHA\", \"pad\": \"{pad}\"}}\n");
  let fix_content = format!("{{\"fix_k\": \"FIX_CANARY_TOKEN\", \"pad\": \"{pad}\"}}\n");
  let edit_content = format!("{{\"edit_key\": 100, \"pad\": \"{pad}\"}}\n");
  let diag_content = "{\"d\": \"DIAG_FLOOD_CANARY\"}\n";

  fs::write(ws_main.join("src/CANARY_DEF_FILE.json"), &def_content)?;
  fs::write(ws_main.join("src/CANARY_PROD_FILE.json"), &prod_content)?;
  fs::write(ws_main.join("tests/CANARY_TEST_FILE_test.json"), &test_content)?;
  fs::write(ws_main.join("src/CANARY_FIX_FILE.json"), &fix_content)?;
  fs::write(ws_main.join("src/CANARY_EDIT_FILE.json"), &edit_content)?;
  fs::write(ws_main.join("src/CANARY_DIAG_FILE.json"), diag_content)?;
  fs::write(ws_clean.join("clean_a.json"), &def_content)?;
  fs::write(ws_clean.join("clean_b.json"), &prod_content)?;

  let main_stats_dir = tmp.0.join("shared_stats");
  let main_store = StatsStore::new(main_stats_dir.clone())?;
  let allowed = AllowedRoots::new([&ws_main, &ws_clean])?;
  let sess = WorkspaceSession::with_spawner(allowed, &ws_main, mock_lsp_spawner(), 16 << 20)?
    .with_stats_store(main_store.clone());

  let ws_main_id = WorkspaceId::resolve_dir(&ws_main)?;
  let ws_clean_id = WorkspaceId::resolve_dir(&ws_clean)?;
  assert_eq!(ws_main_id.leaf.len(), 32);
  assert!(!ws_main_id.leaf.contains('!'));

  // 1. inspect_symbol page 1 (max_references = 1): deduplicates target + def, excludes page-2 test file
  let line_one = OneBasedLine::new(1).ok_or("line")?;
  let req_ins = rpc_request(
    1,
    "tools/call",
    obj([
      ("name", "inspect_symbol".into()),
      ("arguments", obj([("file", "src/CANARY_PROD_FILE.json".into()), ("line", 1.into())])),
    ]),
  );
  let (ins_outcome, ins_tr) = with_call_trace(sess.active_workspace_id(), || {
    sess.inspect_symbol(
      Path::new("src/CANARY_PROD_FILE.json"),
      line_one,
      Some("CANARY_SYMBOL_ALPHA"),
      0,
      None,
      true,
      1,
      None,
    )
  });
  let ins_report = ins_outcome?;
  let resp_ins = mcp_ok_reply(1, &obj([("matched_line", ins_report.matched_line.into())]));
  sess.telemetry().record_mcp(&ins_tr, false, Duration::from_micros(250), None, &req_ins, &resp_ins);

  // 2. inspect_symbol error: symbol not found -> errors == 1, tokens_saved == 0
  let (ins_err_outcome, ins_err_tr) = with_call_trace(sess.active_workspace_id(), || {
    sess.inspect_symbol(
      Path::new("src/CANARY_PROD_FILE.json"),
      line_one,
      Some("NON_EXISTENT_SYMBOL"),
      0,
      None,
      true,
      5,
      None,
    )
  });
  assert!(ins_err_outcome.is_err());
  let resp_ins_err = mcp_domain_err_reply(2, "symbol missing");
  sess.telemetry().record_mcp(&ins_err_tr, true, Duration::from_micros(80), None, &req_ins, &resp_ins_err);

  // 3. validate_edit exact math: full_content (0x) vs hunk uncommitted (1x) vs hunk committed (2x) vs error (0)
  let edit_tok = estimate_tokens(edit_content.as_bytes());
  let check_ve = |case: &str,
                  edits: Option<&[HunkEdit]>,
                  fc: Option<&str>,
                  write_clean: bool|
   -> Result<CounterRow, Box<dyn std::error::Error>> {
    let sub_store = StatsStore::new(tmp.0.join(format!("ve_{case}")))?;
    let sub_rec = TelemetryRecorder::new(Some(sub_store.clone()));
    let req = rpc_request(10, "tools/call", obj([("name", "validate_edit".into()), ("arguments", obj([("file", "f.json".into())]))]));
    let (res, tr) = with_call_trace(sess.active_workspace_id(), || {
      sess.validate_edit(Path::new("src/CANARY_EDIT_FILE.json"), edits, fc, write_clean, false)
    });
    let is_err = res.is_err();
    let resp = if let Ok(r) = &res {
      mcp_ok_reply(10, &obj([("committed", r.committed.into()), ("clean", r.clean.into())]))
    } else {
      mcp_domain_err_reply(10, "conflict")
    };
    sub_rec.record_mcp(&tr, is_err, Duration::from_micros(120), None, &req, &resp);
    sess.telemetry().record_mcp(&tr, is_err, Duration::from_micros(120), None, &req, &resp);
    sub_rec.shutdown();
    Ok(sub_store.query(None)?.totals)
  };

  let fc_row = check_ve("fc", None, Some(&edit_content), true)?;
  assert!(fc_row.0[8] > 0 && fc_row.0[9] == 0, "full_content must save 0 tokens: {fc_row:?}");

  let hunk_1x = [HunkEdit { old_text: "100".into(), new_text: "200".into(), occurrence: None }];
  let uncomm_row = check_ve("uncomm", Some(&hunk_1x), None, false)?;
  assert_eq!(uncomm_row.0[9], edit_tok.saturating_sub(uncomm_row.0[8]));
  assert!(uncomm_row.0[9] > 0);

  let comm_row = check_ve("comm", Some(&hunk_1x), None, true)?;
  assert_eq!(comm_row.0[9], edit_tok.saturating_mul(2).saturating_sub(comm_row.0[8]));
  assert!(comm_row.0[9] > uncomm_row.0[9]);

  let bad_hunk = [HunkEdit { old_text: "MISSING_OLD_TEXT".into(), new_text: "1".into(), occurrence: None }];
  let ve_err_row = check_ve("err", Some(&bad_hunk), None, true)?;
  assert_eq!((ve_err_row.0[1], ve_err_row.0[9]), (1, 0));

  // 4. apply_safe_fixes: changed == true -> tokens_saved > 0; changed == false -> tokens_saved == 0
  let check_fx = |case: &str| -> Result<(bool, CounterRow), Box<dyn std::error::Error>> {
    let sub_store = StatsStore::new(tmp.0.join(format!("fx_{case}")))?;
    let sub_rec = TelemetryRecorder::new(Some(sub_store.clone()));
    let req = rpc_request(20, "tools/call", obj([("name", "apply_safe_fixes".into()), ("arguments", obj([("path", "f.json".into())]))]));
    let (res, tr) = with_call_trace(sess.active_workspace_id(), || {
      sess.apply_safe_fixes(Path::new("src/CANARY_FIX_FILE.json"), true)
    });
    let fx = res?;
    let resp = mcp_ok_reply(20, &obj([("changed", fx.changed.into())]));
    sub_rec.record_mcp(&tr, false, Duration::from_micros(90), None, &req, &resp);
    sess.telemetry().record_mcp(&tr, false, Duration::from_micros(90), None, &req, &resp);
    sub_rec.shutdown();
    Ok((fx.changed, sub_store.query(None)?.totals))
  };
  let (changed_1, fx_row_1) = check_fx("changed")?;
  let (changed_2, fx_row_2) = check_fx("unchanged")?;
  assert!(changed_1 && fx_row_1.0[9] > 0);
  assert!(!changed_2 && fx_row_2.0[9] == 0);

  // 5. set_workspace (valid -> ws_clean, error -> outside_secret stays attributed to ws_clean, back -> ws_main)
  let req_sw = rpc_request(30, "tools/call", obj([("name", "set_workspace".into()), ("arguments", obj([("path", "ws".into())]))]));
  let (sw_ok, sw_ok_tr) = with_call_trace(sess.active_workspace_id(), || sess.set_workspace(&ws_clean));
  assert!(sw_ok.is_ok());
  sess.telemetry().record_mcp(&sw_ok_tr, false, Duration::from_micros(50), None, &req_sw, &mcp_ok_reply(30, &obj([("ok", true.into())])));

  let (sw_bad, sw_bad_tr) = with_call_trace(sess.active_workspace_id(), || sess.set_workspace(&outside_secret));
  assert!(sw_bad.is_err());
  sess.telemetry().record_mcp(&sw_bad_tr, true, Duration::from_micros(30), None, &req_sw, &mcp_domain_err_reply(31, "denied"));

  // Clean directory get_diagnostics in ws_clean must NOT sum untouched clean file bytes (tokens_saved == 0)
  let clean_dir_store = StatsStore::new(tmp.0.join("clean_dir_st"))?;
  let clean_dir_rec = TelemetryRecorder::new(Some(clean_dir_store.clone()));
  let req_gd = rpc_request(40, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj(Vec::<(&str, JsonValue)>::new()))]));
  let (gd_clean_outcome, gd_clean_tr) = with_call_trace(sess.active_workspace_id(), || {
    let (rep, is_dir) = sess.get_diagnostics(None)?;
    let raw_json = to_json_string(&JsonValue::Array(rep.diagnostics.iter().map(kvor_core::NormalizedDiagnostic::to_json).collect()));
    trace_base(estimate_tokens(raw_json.as_bytes()));
    Ok::<_, kvor_core::KvorError>((rep, is_dir))
  });
  let (gd_clean_report, gd_clean_is_dir) = gd_clean_outcome?;
  assert!(gd_clean_is_dir && gd_clean_report.checked_files == 2 && gd_clean_report.diagnostics.is_empty());
  let gd_clean_resp = mcp_ok_reply(40, &obj([("checked_files", 2.into())]));
  clean_dir_rec.record_mcp(&gd_clean_tr, false, Duration::from_micros(100), None, &req_gd, &gd_clean_resp);
  sess.telemetry().record_mcp(&gd_clean_tr, false, Duration::from_micros(100), None, &req_gd, &gd_clean_resp);
  clean_dir_rec.shutdown();
  assert_eq!(clean_dir_store.query(None)?.totals.0[9], 0, "clean dir must credit 0 saved tokens");

  // Switch back to ws_main and run noisy directory get_diagnostics -> raw_diag_tokens > tokens_used
  let _ = sess.set_workspace(&ws_main)?;
  let noisy_dir_store = StatsStore::new(tmp.0.join("noisy_dir_st"))?;
  let noisy_dir_rec = TelemetryRecorder::new(Some(noisy_dir_store.clone()));
  let (gd_noisy_res, gd_noisy_tr) = with_call_trace(sess.active_workspace_id(), || {
    let (rep, is_dir) = sess.get_diagnostics(None)?;
    let raw_json = to_json_string(&JsonValue::Array(rep.diagnostics.iter().map(kvor_core::NormalizedDiagnostic::to_json).collect()));
    trace_base(estimate_tokens(raw_json.as_bytes()));
    Ok::<_, kvor_core::KvorError>((rep, is_dir))
  });
  assert!(gd_noisy_res?.0.diagnostics.len() >= 45);
  let gd_noisy_resp = mcp_ok_reply(41, &obj([("truncated_count", 45.into())]));
  noisy_dir_rec.record_mcp(&gd_noisy_tr, false, Duration::from_micros(200), None, &req_gd, &gd_noisy_resp);
  sess.telemetry().record_mcp(&gd_noisy_tr, false, Duration::from_micros(200), None, &req_gd, &gd_noisy_resp);
  noisy_dir_rec.shutdown();
  assert!(noisy_dir_store.query(None)?.totals.0[9] > 0, "noisy compacted dir must credit saved diag tokens");

  // Invalid/unknown tool name via record_mcp must map to closed `invalid_call` with errors == 1, tokens_saved == 0
  let req_evil = rpc_request(
    50,
    "tools/call",
    obj([("name", "CANARY_EVIL_TOOL_NAME".into()), ("arguments", obj(Vec::<(&str, JsonValue)>::new()))]),
  );
  let ((), evil_tr) = with_call_trace(sess.active_workspace_id(), || ());
  sess.telemetry().record_mcp(
    &evil_tr,
    true,
    Duration::from_micros(10),
    None,
    &req_evil,
    &rpc_response_err(50.into(), -32602, "unknown tool"),
  );

  // Inspect live shard BEFORE compaction and history.json AFTER compaction for strict disk privacy!
  sess.shutdown();
  let forbidden = [
    "CANARY_PARENT_DIR_99",
    "OUTSIDE_SECRET_ROOT",
    "CANARY_DEF_FILE",
    "CANARY_PROD_FILE",
    "CANARY_TEST_FILE",
    "CANARY_FIX_FILE",
    "CANARY_EDIT_FILE",
    "CANARY_DIAG_FILE",
    "CANARY_SYMBOL_ALPHA",
    "FIX_CANARY_TOKEN",
    "DIAG_FLOOD_CANARY",
    "CANARY_DIAG_MESSAGE_SECRET",
    "CANARY_HOVER_DOC",
    "CANARY_EVIL_TOOL_NAME",
  ];
  let assert_stats_dir_clean = |dir: &Path| -> TestResult {
    let mut saw_file = false;
    for entry in fs::read_dir(dir)? {
      let path = entry?.path();
      if path.is_file() {
        saw_file = true;
        let bytes = fs::read(&path)?;
        let lossy = String::from_utf8_lossy(&bytes);
        for needle in forbidden {
          assert!(!lossy.contains(needle), "privacy leak `{needle}` in {}", path.display());
        }
      }
    }
    assert!(saw_file, "expected persisted stats artifact in {}", dir.display());
    Ok(())
  };

  // Pre-compaction check (live-<session>.json present)
  assert_stats_dir_clean(&main_stats_dir)?;

  // Trigger compaction into history.json and check workspace attribution + privacy again
  let full_rep = main_store.query(None)?;
  assert_eq!(full_rep.workspaces.len(), 2, "rejected outside_secret must not form a 3rd workspace");
  assert_eq!(main_store.query(Some(&ws_clean_id))?.by_mcp_tool["set_workspace"].0[1], 1);
  assert_eq!(full_rep.by_mcp_tool["invalid_call"].0[1], 1);
  assert_eq!(full_rep.by_mcp_tool["invalid_call"].0[9], 0);

  let expected_ins_base = estimate_tokens(prod_content.as_bytes()).saturating_add(estimate_tokens(def_content.as_bytes()));
  let ins_row = full_rep.by_mcp_tool["inspect_symbol"];
  assert_eq!(ins_row.0[0], 2);
  assert_eq!(ins_row.0[1], 1);
  assert!(ins_row.0[9] > 0 && ins_row.0[9] < expected_ins_base);

  assert!(main_stats_dir.join("history.json").is_file());
  assert_stats_dir_clean(&main_stats_dir)?;
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn corrupt_oversized_shards_and_symlink_rejection() -> TestResult {
  let tmp = TempDir::new("corrupt-sym")?;
  let stats_dir = tmp.0.join("stats");
  let store = StatsStore::new(stats_dir.clone())?;
  let ws = WorkspaceId { leaf: "repo".into(), hash: "0123456789abcdef".into() };

  let rec = TelemetryRecorder::new(Some(store.clone()));
  rec.record(ws.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([3, 0, 2, 1, 300, 150, 90, 120, 40, 260]));
  rec.shutdown();

  // Plant corrupt JSON, invalid schema, closed-bucket injection, oversized (>2MiB) shards, and non-matching junk
  let corrupt_1 = stats_dir.join("live-77-0000000000000001.json");
  let corrupt_2 = stats_dir.join("live-77-0000000000000002.json");
  let corrupt_3 = stats_dir.join("live-77-0000000000000003.json");
  let oversized_shard = stats_dir.join("live-77-0000000000000004.json");
  let ignored_junk = stats_dir.join("live-not-hex.json");

  fs::write(&corrupt_1, b"{\"broken\":")?;
  fs::write(&corrupt_2, format!("[{},\"0\\t1\\t10\\t\"]", STATS_SCHEMA_VERSION + 99))?;
  fs::write(
    &corrupt_3,
    r#"[1,"0\t1\t10\t\nrepo\t0123456789abcdef\t10\tevil_tool\ttvek\tjson\t1\t0\t0\t0\t1\t1\t1\t1\t1\t1"]"#,
  )?;
  fs::write(&oversized_shard, vec![b' '; MAX_STATS_FILE_BYTES + 4096])?;
  fs::write(&ignored_junk, b"not_a_valid_shard_name")?;

  let rep = store.query(None)?;
  assert_eq!((rep.totals.0[0], rep.totals.0[9]), (3, 260));
  assert!(!corrupt_1.exists() && !corrupt_2.exists() && !corrupt_3.exists() && !oversized_shard.exists());

  // Simulate crash mid-compaction: history.json written (with compacted_ids) while shard & .compact.lock remain!
  let hist_doc = parse_json_bytes(&fs::read(stats_dir.join("history.json"))?)?;
  let compacted_name = hist_doc
    .as_array()
    .and_then(|arr| arr.get(1))
    .and_then(JsonValue::as_str)
    .and_then(|s| s.lines().next())
    .and_then(|hdr| hdr.split('\t').nth(3))
    .ok_or("missing compacted_ids")?
    .to_owned();
  assert!(compacted_name.starts_with("live-"));
  let dup_shard = stats_dir.join(&compacted_name);
  fs::copy(stats_dir.join("history.json"), &dup_shard)?;
  let lock_file = stats_dir.join(".compact.lock");
  fs::write(&lock_file, b"held")?;
  assert_eq!(store.query(None)?.totals.0[0], 3, "compacted_ids must prevent double-counting when locked");
  fs::remove_file(&lock_file)?;
  assert_eq!(store.query(None)?.totals.0[0], 3);
  assert!(!dup_shard.exists(), "unlocked query must clean up already-compacted shard");

  // Oversized history.json and corrupt epoch must degrade safely without panic or OOM
  let bad_hist_dir = tmp.0.join("bad_hist");
  let bad_hist_store = StatsStore::new(bad_hist_dir.clone())?;
  fs::create_dir_all(&bad_hist_dir)?;
  fs::write(bad_hist_dir.join("history.json"), vec![b'['; MAX_STATS_FILE_BYTES + 512])?;
  fs::write(bad_hist_dir.join("epoch"), vec![b'9'; 128])?;
  assert_eq!(bad_hist_store.query(None)?.totals.0[0], 0);

  // Disallowed stats_dir paths (traversal, empty, reserved device, secret dirs)
  for disallowed in [
    PathBuf::new(),
    PathBuf::from("sub/../escape"),
    PathBuf::from("CON"),
    tmp.0.join(".ssh/stats"),
    tmp.0.join(".git/stats"),
  ] {
    assert!(StatsStore::new(disallowed).is_err());
  }

  // Symlinked stats_dir must be rejected
  let real_target = tmp.0.join("real_target_dir");
  fs::create_dir_all(&real_target)?;
  let target_sentinel = real_target.join("sentinel.txt");
  fs::write(&target_sentinel, b"DO_NOT_DELETE")?;

  let sym_stats_dir = tmp.0.join("symlink_stats_dir");
  if make_dir_link(&real_target, &sym_stats_dir) {
    assert!(StatsStore::new(sym_stats_dir).is_err());
  }

  // Path under a symlinked/junction ancestor pointing to a secret directory must be rejected
  let secret_target = tmp.0.join(".ssh/secret_target_root");
  fs::create_dir_all(secret_target.join("existing_sub"))?;
  let sym_secret_anc = tmp.0.join("benign_looking_ancestor");
  if make_dir_link(&secret_target, &sym_secret_anc) {
    assert!(StatsStore::new(sym_secret_anc.join("stats")).is_err());
    assert!(StatsStore::new(sym_secret_anc.join("existing_sub/stats")).is_err());
  }

  // Post-construction TOCTOU intermediate symlink swap to secret dir must be rejected on check_dirs
  let toctou_base = tmp.0.join("toctou_base");
  fs::create_dir_all(&toctou_base)?;
  let toctou_store = StatsStore::new(toctou_base.join("mid_link/stats"))?;
  if make_dir_link(&secret_target, &toctou_base.join("mid_link")) {
    assert!(toctou_store.reset().is_err());
    assert!(toctou_store.query(None).is_err());
  }

  // Symlinked history.json inside valid stats_dir must be rejected on both query() and reset()
  let sym_hist_dir = tmp.0.join("sym_hist_store");
  let sym_hist_store = StatsStore::new(sym_hist_dir.clone())?;
  fs::create_dir_all(&sym_hist_dir)?;
  let hist_link = sym_hist_dir.join("history.json");
  if make_file_or_dir_link(&target_sentinel, &real_target, &hist_link) {
    assert!(sym_hist_store.query(None).is_err());
    assert!(sym_hist_store.reset().is_err());
    assert_eq!(fs::read(&target_sentinel)?, b"DO_NOT_DELETE");
  }

  // Symlinked live shard inside valid stats_dir must cause reset() to reject without unlinking target
  let sym_shard_dir = tmp.0.join("sym_shard_store");
  let sym_shard_store = StatsStore::new(sym_shard_dir.clone())?;
  fs::create_dir_all(&sym_shard_dir)?;
  let shard_link = sym_shard_dir.join("live-99-0123456789abcdef.json");
  if make_file_or_dir_link(&target_sentinel, &real_target, &shard_link) {
    assert!(sym_shard_store.reset().is_err());
    assert_eq!(fs::read(&target_sentinel)?, b"DO_NOT_DELETE");
  }

  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn concurrent_recorders_compaction_resurrection_and_mid_session_reset() -> TestResult {
  let tmp = TempDir::new("conc-reset")?;
  let stats_dir = tmp.0.join("conc_stats");
  let store = StatsStore::new(stats_dir.clone())?;
  let ws_a = WorkspaceId { leaf: "alpha".into(), hash: "aaaaaaaaaaaaaaaa".into() };
  let ws_b = WorkspaceId { leaf: "beta".into(), hash: "bbbbbbbbbbbbbbbb".into() };
  let shared_rec = Arc::new(TelemetryRecorder::new(Some(store.clone())));

  // 1. Multi-recorder + shared-recorder + concurrent reader threads
  thread::scope(|scope| {
    for t_idx in 0..8_u64 {
      let st = store.clone();
      let ws = if t_idx % 2 == 0 { ws_a.clone() } else { ws_b.clone() };
      scope.spawn(move || {
        let rec = TelemetryRecorder::new(Some(st));
        for step in 0..50_u64 {
          rec.record(
            ws.clone(),
            ("validate_edit", "tvek", "json"),
            CounterRow([1, 0, 1, 0, 10 + step, 10 + step, 50, 60, 20, 100]),
          );
        }
        rec.shutdown();
      });
    }
    for _ in 0..4_u64 {
      let shared = Arc::clone(&shared_rec);
      let ws = ws_a.clone();
      scope.spawn(move || {
        for _ in 0..50_u64 {
          shared.record(
            ws.clone(),
            ("inspect_symbol", "tvek", "json"),
            CounterRow([1, 0, 1, 0, 25, 25, 40, 45, 15, 80]),
          );
        }
      });
    }
    for _ in 0..4_u64 {
      let st = store.clone();
      scope.spawn(move || {
        for _ in 0..10 {
          let _ = st.query(None);
        }
      });
    }
  });
  shared_rec.shutdown();

  let conc_rep = store.query(None)?;
  assert_eq!(conc_rep.totals.0[0], 8 * 50 + 4 * 50);
  assert_eq!(conc_rep.totals.0[9], 8 * 50 * 100 + 4 * 50 * 80);
  assert_eq!(conc_rep.by_mcp_tool["validate_edit"].0[0], 400);
  assert_eq!(conc_rep.by_mcp_tool["inspect_symbol"].0[0], 200);

  // 2. Stale (>24h) live shard compaction must NOT double-count or lose post-compaction deltas
  let stale_dir = tmp.0.join("stale_compaction");
  let stale_store = StatsStore::new(stale_dir.clone())?;
  let live_rec = TelemetryRecorder::new(Some(stale_store.clone()));
  live_rec.record(ws_a.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 0, 1, 50, 50, 30, 40, 10, 111]));

  // Rewrite updated_unix_s in the live shard to 1 (simulating >24h idle) so query() compacts & unlinks it
  let mut aged_one = false;
  for entry in fs::read_dir(&stale_dir)? {
    let path = entry?.path();
    if path.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.starts_with("live-")) {
      let doc = parse_json_bytes(&fs::read(&path)?)?;
      if let Some(arr) = doc.as_array()
        && let Some(payload) = arr.get(1).and_then(JsonValue::as_str)
        && let Some((hdr, rest)) = payload.split_once('\n')
      {
        let cols: Vec<&str> = hdr.split('\t').collect();
        let aged_payload = format!("{}\t{}\t1\t{}\n{rest}", cols[0], cols[1], cols[3]);
        fs::write(&path, to_json_string(&JsonValue::Array(vec![STATS_SCHEMA_VERSION.into(), aged_payload.into()])))?;
        aged_one = true;
      }
    }
  }
  assert!(aged_one);
  assert_eq!(stale_store.query(None)?.totals.0[9], 111);
  assert!(stale_dir.join("history.json").is_file());

  // Now live_rec flushes a post-compaction delta: total must be 111 + 222 == 333 (not 444 or 222!)
  live_rec.record(ws_a.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 40, 40, 30, 40, 10, 222]));
  live_rec.shutdown();
  let after_stale = stale_store.query(None)?;
  assert_eq!((after_stale.totals.0[0], after_stale.totals.0[9]), (2, 333));

  // 3. Mid-session StatsStore::reset() epoch isolation (both idle shutdown & 256-item live batch flush)
  let reset_dir = tmp.0.join("epoch_isolation");
  let reset_store = StatsStore::new(reset_dir)?;
  let active_rec = TelemetryRecorder::new(Some(reset_store.clone()));
  let idle_rec = TelemetryRecorder::new(Some(reset_store.clone()));

  // Flush 1st call on each recorder, then buffer a 2nd un-flushed call in `pending`
  active_rec.record(ws_a.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 500]));
  active_rec.record(ws_a.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 900]));
  idle_rec.record(ws_b.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 777]));
  idle_rec.record(ws_b.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 888]));
  assert_eq!(reset_store.query(None)?.totals.0[0], 2);

  // Run reset() while both sessions are open!
  reset_store.reset()?;
  assert_eq!(reset_store.query(None)?.totals.0[0], 0);

  // Shutting down idle_rec with zero post-reset calls must NOT resurrect 777 or 888!
  idle_rec.shutdown();
  assert_eq!(reset_store.query(None)?.totals.0[0], 0);

  // Push 255 post-reset calls into active_rec so pending hits 1 (pre-reset) + 255 == 256 -> live flush(false)!
  for _ in 0..255_u32 {
    active_rec.record(ws_a.clone(), ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 2]));
  }
  let mid_rep = reset_store.query(None)?;
  assert_eq!((mid_rep.totals.0[0], mid_rep.totals.0[9]), (255, 510));

  // Record 1 final call and shut down active_rec
  active_rec.record(ws_a, ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 10, 10, 5, 40]));
  active_rec.shutdown();
  let final_rep = reset_store.query(None)?;
  assert_eq!((final_rep.totals.0[0], final_rep.totals.0[9]), (256, 550));

  // Verify MAX_HISTORY_WORKSPACES and MAX_SHARD_FILES constants match ADR 0002 contract
  assert_eq!((MAX_SHARD_FILES, MAX_HISTORY_WORKSPACES), (128, 256));
  Ok(())
}

#[test]
fn shard_overflow_preserves_newest_active_and_folds_oldest() -> TestResult {
  let tmp = TempDir::new("shard-ovf")?;
  let stats_dir = tmp.0.join("ovf_stats");
  let store = StatsStore::new(stats_dir.clone())?;
  let ws_old = WorkspaceId { leaf: "old_ws".into(), hash: "1111111111111111".into() };
  let ws_newest = WorkspaceId { leaf: "newest_ws".into(), hash: "eeeeeeeeeeeeeeee".into() };

  let total_sessions = MAX_SHARD_FILES + 7; // 135 > 128
  let mut recorders = Vec::with_capacity(total_sessions);
  for idx in 0..total_sessions {
    let rec = TelemetryRecorder::new(Some(store.clone()));
    let ws = if idx >= total_sessions - 5 { &ws_newest } else { &ws_old };
    let saved = u64::try_from(idx + 1)?;
    rec.record(
      ws.clone(),
      ("get_diagnostics", "tvek", "json"),
      CounterRow([1, 0, 1, 0, 20, 20, 40, 50, 10, saved]),
    );
    recorders.push(rec);
  }

  let live_files = fs::read_dir(&stats_dir)?
    .flatten()
    .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("live-")))
    .count();
  assert!(live_files <= MAX_SHARD_FILES, "live shards {live_files} exceeded cap {MAX_SHARD_FILES}");

  let raw_history = fs::read_to_string(stats_dir.join("history.json"))?;
  assert!(raw_history.contains("old_ws"), "older overflow shards must fold into history.json");
  assert!(!raw_history.contains("newest_ws"), "newest active shards must remain live on disk");

  let newest_rep = store.query(Some(&ws_newest))?;
  assert_eq!((newest_rep.totals.0[0], newest_rep.totals.0[9]), (5, 131 + 132 + 133 + 134 + 135));

  let all_live_rep = store.query(None)?;
  assert_eq!((all_live_rep.totals.0[0], all_live_rep.totals.0[9]), (135, 135 * 136 / 2));

  // Post-overflow delta on both an evicted older recorder and the newest active recorder must not lose or duplicate counts
  recorders[0].record(ws_old, ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 15, 15, 40, 50, 10, 50]));
  recorders[total_sessions - 1].record(
    ws_newest,
    ("get_diagnostics", "tvek", "json"),
    CounterRow([1, 0, 1, 0, 15, 15, 40, 50, 10, 70]),
  );
  for rec in &recorders {
    rec.shutdown();
  }

  let final_rep = store.query(None)?;
  assert_eq!((final_rep.totals.0[0], final_rep.totals.0[9]), (137, (135 * 136 / 2) + 120));
  Ok(())
}

#[test]
fn disabled_and_broken_stats_store_high_cardinality_stress() -> TestResult {
  let tmp = TempDir::new("disabled-broken")?;
  let make_ws = |idx: u32| WorkspaceId {
    leaf: format!("ws_{idx}"),
    hash: format!("{idx:016x}"),
  };
  let req = rpc_request(
    1,
    "tools/call",
    obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "a.json".into())]))]),
  );
  let resp = mcp_ok_reply(1, &obj([("checked_files", 1.into())]));

  // 1. Existing regular file passed to StatsStore::new fails -> TelemetryRecorder::new(None) short-circuits
  let existing_file = tmp.0.join("not_a_dir.bin");
  fs::write(&existing_file, b"regular_file")?;
  assert!(StatsStore::new(existing_file.clone()).is_err());

  let disabled_rec = Arc::new(TelemetryRecorder::new(None));
  thread::scope(|scope| {
    for t_id in 0..4_u32 {
      let rec = Arc::clone(&disabled_rec);
      let (req_ref, resp_ref) = (&req, &resp);
      scope.spawn(move || {
        for i in 0..250_u32 {
          let ws = make_ws(t_id * 250 + i);
          let ((), tr) = with_call_trace(ws.clone(), || trace_base(500));
          rec.record(ws, ("get_diagnostics", "tvek", "json"), CounterRow([1, 0, 1, 0, 10, 10, 20, 30, 10, 90]));
          rec.record_mcp(&tr, false, Duration::from_micros(12), None, req_ref, resp_ref);
          rec.record_mcp_wire(&tr, false, Duration::from_micros(12), Some(b"{}"), req_ref, Some(b"{}"), resp_ref);
        }
      });
    }
  });
  disabled_rec.shutdown();
  disabled_rec.shutdown();
  assert_eq!(fs::read(&existing_file)?, b"regular_file");

  // 2. Permanently blocked StatsStore (regular file blocking mkdir on check_dirs(true)) across 1,000 calls & 400 workspaces
  let perm_base = tmp.0.join("perm_base");
  fs::create_dir_all(&perm_base)?;
  let perm_store = StatsStore::new(perm_base.join("file_blocker/stats"))?;
  fs::write(perm_base.join("file_blocker"), b"blocked")?;

  let perm_rec = Arc::new(TelemetryRecorder::new(Some(perm_store.clone())));
  thread::scope(|scope| {
    for t_id in 0..4_u32 {
      let rec = Arc::clone(&perm_rec);
      let (req_ref, resp_ref) = (&req, &resp);
      scope.spawn(move || {
        for i in 0..250_u32 {
          let ws = make_ws((t_id * 250 + i) % 400);
          let ((), tr) = with_call_trace(ws, || trace_base(300));
          rec.record_mcp_wire(&tr, false, Duration::from_micros(8), Some(b"{}"), req_ref, Some(b"{}"), resp_ref);
        }
      });
    }
  });
  assert!(perm_store.query(None).is_err());
  perm_rec.shutdown();
  perm_rec.shutdown();
  assert_eq!(fs::read(perm_base.join("file_blocker"))?, b"blocked");

  // 3. Transiently blocked StatsStore across 800 calls & 350 workspaces (> MAX_HISTORY_WORKSPACES): bounded <= 256 on recovery
  let recov_base = tmp.0.join("recov_base");
  fs::create_dir_all(&recov_base)?;
  let recov_store = StatsStore::new(recov_base.join("transient_blocker/stats"))?;
  fs::write(recov_base.join("transient_blocker"), b"temp_block")?;

  let recov_rec = TelemetryRecorder::new(Some(recov_store.clone()));
  for idx in 0..800_u32 {
    recov_rec.record(
      make_ws(idx % 350),
      ("validate_edit", "tvek", "json"),
      CounterRow([1, 0, 1, 0, 15, 15, 30, 40, 10, 50]),
    );
  }
  fs::remove_file(recov_base.join("transient_blocker"))?;
  recov_rec.shutdown();

  let recov_report = recov_store.query(None)?;
  assert_eq!(recov_report.workspaces.len(), MAX_HISTORY_WORKSPACES);
  assert!(recov_report.totals.0[0] >= u64::try_from(MAX_HISTORY_WORKSPACES)? && recov_report.totals.0[0] <= 800);
  Ok(())
}
