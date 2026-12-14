#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, FileEditRequest, HunkEdit, KvorError, MAX_CALLERS,
  MAX_FULL_CONTENT_LINES, MAX_MULTI_EDIT_FILES, MAX_OUTLINE_SYMBOLS, PathError, ServerState,
  ToolId, WorkspaceSession, path_to_file_uri,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_response_err, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine, norm_uri};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Barrier, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("kv-p5s2c-{tag}-{}-{nanos}", std::process::id()));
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

#[derive(Clone)]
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

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rng(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

fn symlink_or_junction_dir(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(link)
      .arg(target)
      .output()
      .is_ok_and(|o| o.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

fn symlink_file_best_effort(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    std::os::windows::fs::symlink_file(target, link).is_ok()
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

type WireEvent = (ToolId, String, Option<i64>, String, Option<String>);

#[derive(Default)]
struct MultiMockState {
  events: Mutex<Vec<WireEvent>>,
  push_mode: AtomicBool,
}

#[allow(clippy::too_many_lines)]
fn build_multi_mock_spawner(state: Arc<MultiMockState>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, ws, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(128), mpsc::sync_channel(128));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (st, wsc) = (Arc::clone(&state), ws.to_path_buf());
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      let compute_diags = |uri_norm: &str, docs_map: &HashMap<String, String>| -> Vec<JsonValue> {
        let txt = docs_map.get(uri_norm).cloned().unwrap_or_default();
        let mut out = Vec::new();
        for (lno, line) in txt.lines().enumerate() {
          let lu = u32::try_from(lno).unwrap_or(0);
          if line.contains("PRE_ERR") {
            out.push(obj([("range", rng(lu, 0, lu, 3)), ("severity", 1.into()), ("code", "P1".into()), ("message", "pre err".into())]));
          }
          if line.contains("PRE_WARN") {
            out.push(obj([("range", rng(lu, 0, lu, 3)), ("severity", 2.into()), ("code", "W1".into()), ("message", "pre warn".into())]));
          }
          if line.contains("NEW_ERR") {
            out.push(obj([("range", rng(lu, 0, lu, 3)), ("severity", 1.into()), ("code", "N1".into()), ("message", "new err".into())]));
          }
        }
        let a_u = norm_uri(&path_to_file_uri(&wsc.join("a.py")).unwrap_or_default());
        let c_u = norm_uri(&path_to_file_uri(&wsc.join("c.py")).unwrap_or_default());
        if tool == ToolId::Ty && uri_norm == c_u {
          let a_txt = docs_map.get(&a_u).cloned().or_else(|| fs::read_to_string(wsc.join("a.py")).ok()).unwrap_or_default();
          if a_txt.contains("BREAK_C") && txt.contains("NEEDS_A_V1") {
            out.push(obj([("range", rng(0, 0, 0, 3)), ("severity", 1.into()), ("code", "CF1".into()), ("message", "broken c".into())]));
          }
        }
        out
      };

      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params") {
          let td = p.get("textDocument");
          let uri = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
          let ver = td.and_then(|d| d.get("version")).and_then(JsonValue::as_i64);
          let txt = td
            .and_then(|d| d.get("text"))
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
          if let Some(ref t) = txt {
            docs.insert(norm_uri(uri), t.clone());
          }
          if matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didClose" | "textDocument/didSave") {
            let norm = norm_uri(uri);
            lk(&st.events).push((tool, meth.clone(), ver, norm.clone(), txt.clone()));
            if st.push_mode.load(Ordering::Relaxed) && matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange") {
              let items = compute_diags(&norm, &docs);
              let mut params = vec![("uri", JsonValue::from(uri)), ("diagnostics", JsonValue::Array(items))];
              if let Some(v) = ver {
                params.push(("version", v.into()));
              }
              let _ = write_content_length_frame(&mut sw, &rpc_notification("textDocument/publishDiagnostics", JsonValue::Object(params.into_iter().map(|(k, v)| (k.into(), v)).collect())), &mut wb);
              let _ = sw.flush();
            }
          }
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
        let norm = norm_uri(uri);
        let res = match meth.as_str() {
          "initialize" => {
            if st.push_mode.load(Ordering::Relaxed) {
              parse_json(r#"{"capabilities":{"positionEncoding":"utf-8"}}"#).unwrap_or(JsonValue::Null)
            } else {
              parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true}}}"#).unwrap_or(JsonValue::Null)
            }
          }
          "textDocument/diagnostic" => {
            obj([("kind", "full".into()), ("items", JsonValue::Array(compute_diags(&norm, &docs)))])
          }
          "workspace/diagnostic" => {
            let c_u = norm_uri(&path_to_file_uri(&wsc.join("c.py")).unwrap_or_default());
            let mut ws_items = Vec::new();
            if docs.contains_key(&c_u) || wsc.join("c.py").exists() {
              if !docs.contains_key(&c_u) && let Ok(c_disk) = fs::read_to_string(wsc.join("c.py")) {
                docs.insert(c_u.clone(), c_disk);
              }
              let ds = compute_diags(&c_u, &docs);
              if !ds.is_empty() {
                ws_items.push(obj([("kind", "full".into()), ("uri", c_u.into()), ("items", JsonValue::Array(ds))]));
              }
            }
            obj([("items", JsonValue::Array(ws_items))])
          }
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
fn item_d_adversarial_boundaries_symlinks_push_and_cross_file_third_file() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("bounds")?;
  let (ws1, ws2, outside) = (tmp.0.join("ws1"), tmp.0.join("ws2"), tmp.0.join("outside"));
  fs::create_dir_all(ws1.join("sub"))?;
  fs::create_dir_all(ws1.join(".git"))?;
  fs::create_dir_all(&ws2)?;
  fs::create_dir_all(&outside)?;

  fs::write(ws1.join("a.py"), "def f(): pass\n")?;
  fs::write(ws1.join("b.py"), "x = 1\n")?;
  fs::write(ws1.join("c.py"), "NEEDS_A_V1 = 1\n")?;
  fs::write(ws1.join("big.py"), (0..121).map(|i| format!("v_{i} = {i}")).collect::<Vec<_>>().join("\n"))?;
  fs::write(ws1.join("bin.py"), b"bad\0byte\n")?;
  fs::write(ws1.join("notes.md"), "# doc\n")?;
  fs::write(ws1.join(".env"), "KEY=1\n")?;
  fs::write(ws1.join(".git/config"), "[core]\n")?;
  fs::write(ws2.join("other.py"), "y = 2\n")?;
  fs::write(outside.join("secret.py"), "s = 3\n")?;
  for idx in 0..MAX_MULTI_EDIT_FILES {
    fs::write(ws1.join(format!("m_{idx}.py")), "val = 0\n")?;
  }

  let st = Arc::new(MultiMockState::default());
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1, &ws2])?, &ws1, build_multi_mock_spawner(Arc::clone(&st)), 1 << 20)?;

  // Exact boundaries: 8 files with 128 total hunks (16 per file) SUCCEEDS
  let ok_8: Vec<FileEditRequest> = (0..MAX_MULTI_EDIT_FILES)
    .map(|idx| FileEditRequest {
      file: PathBuf::from(format!("m_{idx}.py")),
      edits: Some(vec![HunkEdit { old_text: "val".into(), new_text: "val".into(), occurrence: None }; 16]),
      full_content: None,
    })
    .collect();
  let r8 = sess.validate_edits_with(&ok_8, false, false, CallOptions::default())?;
  assert!(r8.clean && !r8.committed && r8.files.len() == MAX_MULTI_EDIT_FILES);

  // 129 total hunks across 2 files REJECTED
  let h1 = HunkEdit { old_text: "x".into(), new_text: "x".into(), occurrence: None };
  let over_h = [
    FileEditRequest { file: PathBuf::from("b.py"), edits: Some(vec![h1.clone(); 65]), full_content: None },
    FileEditRequest { file: PathBuf::from("m_0.py"), edits: Some(vec![HunkEdit { old_text: "val".into(), new_text: "val".into(), occurrence: None }; 64]), full_content: None },
  ];
  assert!(matches!(sess.validate_edits_with(&over_h, false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));

  // Empty edits / both edits & full_content / neither / NUL byte / binary file / big file full_content / new file with edits / unsupported ext / dir
  let req_a = FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(): return 1\n".into()) };
  for bad in [
    vec![FileEditRequest { file: PathBuf::from("a.py"), edits: Some(Vec::new()), full_content: Some("x=1\n".into()) }],
    vec![FileEditRequest { file: PathBuf::from("a.py"), edits: Some(vec![h1.clone()]), full_content: Some("x=1\n".into()) }],
    vec![FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: None }],
    vec![FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("a\0b\n".into()) }],
    vec![FileEditRequest { file: PathBuf::from("new_x.py"), edits: Some(vec![h1]), full_content: None }],
    vec![FileEditRequest { file: PathBuf::from("big.py"), edits: None, full_content: Some("small = 1\n".into()) }],
    vec![FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some((0..=MAX_FULL_CONTENT_LINES).map(|i| format!("l{i}=1")).collect::<Vec<_>>().join("\n")) }],
  ] {
    assert!(sess.validate_edits_with(&bad, false, false, CallOptions::default()).is_err(), "accepted bad req {bad:?}");
  }
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("bin.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::BinaryOrInvalidUtf8(_))));
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("notes.md"), edits: None, full_content: Some("# hi\n".into()) }], false, false, CallOptions::default()), Err(KvorError::UnsupportedFileType(_))));
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("sub"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::NotARegularFile(_)))));

  // Duplicate canonical paths (including relative vs absolute, symlink, and Windows case variants)
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: ws1.join("a.py"), edits: None, full_content: Some("y=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("sub/../a.py"), edits: None, full_content: Some("y=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
  if cfg!(windows) {
    assert!(matches!(sess.validate_edits_with(&[
      FileEditRequest { file: PathBuf::from("NewCase.py"), edits: None, full_content: Some("x=1\n".into()) },
      FileEditRequest { file: PathBuf::from("newcase.py"), edits: None, full_content: Some("x=2\n".into()) },
    ], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
  }

  // Symlink confinement (escape dir/file + internal duplicate symlink) & reserved device name
  let link_out_dir = ws1.join("link_out");
  if symlink_or_junction_dir(&outside, &link_out_dir) {
    assert!(matches!(
      sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: link_out_dir.join("secret.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
    ));
    assert!(matches!(
      sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: link_out_dir.join("new_leak.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
    ));
    assert!(matches!(
      sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: link_out_dir.join("secret.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions { workspace: Some(&ws1), wait_ready_ms: None }),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));
  }
  let link_internal = ws1.join("a_alias.py");
  if symlink_file_best_effort(&ws1.join("a.py"), &link_internal) {
    assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("a_alias.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::EditConflict(_))));
  }
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from("CON.py"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::ReservedDeviceName(_)))));
  assert!(matches!(sess.validate_edits_with(&[req_a.clone(), FileEditRequest { file: PathBuf::from(".git/config"), edits: None, full_content: Some("x=1\n".into()) }], false, false, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));

  // Cross-file 3rd unedited file broken -> fails clean & rolls back BOTH overlays with v+2 DiskTruth!
  lk(&st.events).clear();
  let cf_fail = sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("# BREAK_C\ndef f(): pass\n".into()) },
    FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("x = 2\n".into()) },
  ], true, true, CallOptions::default())?;
  assert!(!cf_fail.clean && !cf_fail.committed && cf_fail.introduced_error_count == 1);
  assert_eq!(cf_fail.introduced_diagnostics[0].file, "c.py");
  assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(): pass\n");
  assert_eq!(fs::read_to_string(ws1.join("b.py"))?, "x = 1\n");
  // Drain FIFO notifications on the mock server before inspecting st.events for rollback didChange.
  sess.shutdown();
  // Verify exact v+2 DiskTruth restoration on both a.py and b.py on Ty
  let evs = lk(&st.events).clone();
  for fname in ["a.py", "b.py"] {
    let ty_changes: Vec<_> = evs.iter().filter(|(t, m, _, u, _)| *t == ToolId::Ty && m == "textDocument/didChange" && u.ends_with(&format!("/{fname}"))).collect();
    assert!(ty_changes.len() >= 2, "missing rollback didChange for {fname}: {ty_changes:?}");
    let last = ty_changes.last().ok_or("last")?;
    assert_eq!(last.2, Some(3), "expected v+2 (=3) rollback version for {fname}");
    assert_eq!(last.4.as_deref(), Some(if fname == "a.py" { "def f(): pass\n" } else { "x = 1\n" }));
  }

  // Push-based LSP (diagnosticProvider=false) mixed hunks + full_content + new file + >120-line hunk edit atomic commit
  let push_st = Arc::new(MultiMockState::default());
  push_st.push_mode.store(true, Ordering::Relaxed);
  let push_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, build_multi_mock_spawner(push_st), 1 << 20)?;
  let mixed_bad = push_sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("big.py"), edits: Some(vec![HunkEdit { old_text: "v_0 = 0".into(), new_text: "v_0 = 9".into(), occurrence: None }]), full_content: None },
    FileEditRequest { file: PathBuf::from("push_new.py"), edits: None, full_content: Some("# NEW_ERR\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(!mixed_bad.clean && !mixed_bad.committed && !ws1.join("push_new.py").exists());

  let mixed_ok = push_sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("big.py"), edits: Some(vec![HunkEdit { old_text: "v_0 = 0".into(), new_text: "v_0 = 9".into(), occurrence: None }]), full_content: None },
    FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("def f(): return 42\n".into()) },
    FileEditRequest { file: PathBuf::from("sub/push_new.py"), edits: None, full_content: Some("ok = 1\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(mixed_ok.clean && mixed_ok.committed);
  assert_eq!(mixed_ok.files, vec!["a.py", "big.py", "sub/push_new.py"]);
  assert!(fs::read_to_string(ws1.join("big.py"))?.starts_with("v_0 = 9\n"));
  assert_eq!(fs::read_to_string(ws1.join("a.py"))?, "def f(): return 42\n");
  assert_eq!(fs::read_to_string(ws1.join("sub/push_new.py"))?, "ok = 1\n");

  push_sess.shutdown();
  Ok(())
}

#[test]
fn item_d_pre_existing_line_shift_and_concurrent_cycle_no_deadlock() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("cycle")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.py"), "PRE_ERR = 1\nPRE_WARN = 2\n")?;
  fs::write(ws.join("b.py"), "PRE_ERR = 3\n")?;
  fs::write(ws.join("c.py"), "ok = 1\n")?;

  let st = Arc::new(MultiMockState::default());
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, build_multi_mock_spawner(st), 1 << 20)?;

  // Line-shifted pre-existing errors/warnings across two files stay clean
  let shifted = sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("a.py"), edits: None, full_content: Some("# hdr1\n# hdr2\nPRE_ERR = 1\nPRE_WARN = 2\n".into()) },
    FileEditRequest { file: PathBuf::from("b.py"), edits: None, full_content: Some("# moved\nPRE_ERR = 3\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(shifted.clean && shifted.committed && shifted.introduced_error_count == 0);
  assert!(shifted.pre_existing_count >= 3 && shifted.resolved_count == 0);

  // 3-thread cyclic overlapping locks: [A,B], [B,C], [C,A] with write_if_clean: true
  let bar = Arc::new(Barrier::new(3));
  thread::scope(|sc| {
    let s = &sess;
    let pairs = [("a.py", "b.py"), ("b.py", "c.py"), ("c.py", "a.py")];
    let hs: Vec<_> = pairs
      .into_iter()
      .enumerate()
      .map(|(tid, (f1, f2))| {
        let b = Arc::clone(&bar);
        sc.spawn(move || -> Result<(), String> {
          b.wait();
          for iter in 0..5 {
            let r = s
              .validate_edits_with(
                &[
                  FileEditRequest { file: PathBuf::from(f1), edits: None, full_content: Some(format!("v_{tid}_{iter} = 1\n")) },
                  FileEditRequest { file: PathBuf::from(f2), edits: None, full_content: Some(format!("w_{tid}_{iter} = 2\n")) },
                ],
                true,
                false,
                CallOptions::default(),
              )
              .map_err(|e| e.to_string())?;
            assert!(r.clean && r.committed);
          }
          Ok(())
        })
      })
      .collect();
    for h in hs {
      assert_eq!(h.join().ok(), Some(Ok(())));
    }
  });
  sess.shutdown();
  Ok(())
}

#[test]
fn item_d_windows_case_insensitive_concurrent_new_file_lock_coherence() -> Result<(), Box<dyn std::error::Error>> {
  if !cfg!(windows) {
    return Ok(());
  }
  let tmp = Tmp::new("wincase")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("seed.py"), "s = 0\n")?;

  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let gate = Arc::new((Mutex::new(0usize), Condvar::new()));

  let (inf_s, max_s, gate_s) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&gate));
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, w, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw, tx2_bg) = (
      BufReader::new(ChR(rx1, Cursor::new(Vec::new()))),
      BufWriter::new(ChW(tx2.clone())),
      tx2,
    );
    let (inf, maxf, gt) = (Arc::clone(&inf_s), Arc::clone(&max_s), Arc::clone(&gate_s));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        if meth == "textDocument/diagnostic" && tool == ToolId::Ruff {
          let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
          if uri.to_ascii_lowercase().ends_with("/race_new.py") {
            let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
            maxf.fetch_max(cur, Ordering::SeqCst);
            {
              let mut g = lk(&gt.0);
              *g += 1;
              gt.1.notify_all();
            }
            let (gt2, inf2) = (Arc::clone(&gt), Arc::clone(&inf));
            let mut sw_bg = BufWriter::new(ChW(tx2_bg.clone()));
            thread::spawn(move || {
              let g = lk(&gt2.0);
              let _ = gt2.1.wait_timeout_while(g, Duration::from_millis(200), |&mut c| c < 2);
              inf2.fetch_sub(1, Ordering::SeqCst);
              let mut b = Vec::new();
              let res = obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]);
              let _ = write_content_length_frame(&mut sw_bg, &rpc_response_ok(id, res), &mut b);
            });
            continue;
          }
        }
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, w.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  });

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?;
  // Pre-warm Ruff & Ty on seed.py so both threads enter validation without initialize serialization
  let _ = sess.get_diagnostics_with(None, Some(Path::new("seed.py")), CallOptions::default())?;
  let bar = Arc::new(Barrier::new(2));
  let (r1, r2) = thread::scope(|sc| {
    let (s, b1, b2) = (&sess, Arc::clone(&bar), Arc::clone(&bar));
    let j1 = sc.spawn(move || {
      b1.wait();
      s.validate_edits_with(&[FileEditRequest { file: PathBuf::from("RACE_NEW.py"), edits: None, full_content: Some("who = 1\n".into()) }], true, false, CallOptions::default())
    });
    let j2 = sc.spawn(move || {
      b2.wait();
      s.validate_edits_with(&[FileEditRequest { file: PathBuf::from("race_new.py"), edits: None, full_content: Some("who = 2\n".into()) }], true, false, CallOptions::default())
    });
    (j1.join(), j2.join())
  });
  sess.shutdown();

  // On Windows, RACE_NEW.py and race_new.py refer to the same NTFS file:
  // URI lease lock MUST serialize them (max_in_flight == 1) so they cannot race/clobber each other.
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1, "case-variant new files bypassed URI lock concurrently: r1={r1:?}, r2={r2:?}");
  let committed_cnt = usize::from(matches!(r1, Ok(Ok(ref rep)) if rep.committed))
    + usize::from(matches!(r2, Ok(Ok(ref rep)) if rep.committed));
  assert!(committed_cnt <= 1, "lost update: both case-variant writes claimed committed=true: r1={r1:?}, r2={r2:?}");
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn item_e_adversarial_outline_and_callers_unicode_fallbacks_and_confinement() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("iteme")?;
  let (ws1, ws2, outside) = (tmp.0.join("ws1"), tmp.0.join("ws2"), tmp.0.join("outside"));
  for d in [
    ws1.join("tests"),
    ws1.join("test"),
    ws1.join("__tests__"),
    ws1.join(".git/hooks"),
    ws1.join(".kvor"),
    ws2.clone(),
    outside.clone(),
  ] {
    fs::create_dir_all(&d)?;
  }
  fs::write(ws1.join("u.py"), "# 🦀\ndef ƒ(x):\n  return \"🎉\"\n")?;
  fs::write(ws1.join("empty.py"), "")?;
  fs::write(ws1.join("bin.py"), b"bad\0bin\n")?;
  fs::write(ws1.join("notes.md"), "# md\n")?;
  fs::write(ws1.join(".env"), "SECRET=1\n")?;
  fs::write(ws1.join(".git/hooks/h.py"), "def h(): pass\n")?;
  fs::write(ws1.join(".kvor/k.py"), "def k(): pass\n")?;
  fs::write(ws1.join("tests/test_u.py"), "def t1(): pass\n")?;
  fs::write(ws1.join("test/helper.py"), "def t2(): pass\n")?;
  fs::write(ws1.join("__tests__/spec.py"), "def t3(): pass\n")?;
  fs::write(ws1.join("mod_test.py"), "def t4(): pass\n")?;
  fs::write(ws1.join("a.spec.py"), "def t5(): pass\n")?;
  fs::write(ws1.join("testing_helper.py"), "def p1(): pass\n")?;
  fs::write(ws2.join("sib.py"), "def sib(): pass\n")?;
  fs::write(outside.join("leak.py"), "def leak(): pass\n")?;
  let esc_link = ws1.join("esc.py");
  let has_esc_link = symlink_file_best_effort(&outside.join("leak.py"), &esc_link);

  let mode = Arc::new(Mutex::new(0_u8));
  let docs_seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let (mode_s, seen_s) = (Arc::clone(&mode), Arc::clone(&docs_seen));

  let (out_leak_u, sib_u, esc_u) = (
    path_to_file_uri(&outside.join("leak.py")).unwrap_or_default(),
    path_to_file_uri(&ws2.join("sib.py")).unwrap_or_default(),
    path_to_file_uri(&esc_link).unwrap_or_default(),
  );
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (md, sn, wsc, out_u, sib_uc, esc_uc) = (
      Arc::clone(&mode_s),
      Arc::clone(&seen_s),
      ws.to_path_buf(),
      out_leak_u.clone(),
      sib_u.clone(),
      esc_u.clone(),
    );
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange")
          && let Some(p) = m.get("params")
          && let Some(t) = p.get("textDocument").and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
        {
          lk(&sn).push((meth.clone(), t.to_owned()));
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let cur_mode = *lk(&md);
        let res = match meth.as_str() {
          "initialize" => {
            if tool == ToolId::Ty && cur_mode == 1 {
              // Mode 1: Ty supports docSymbol (returns []), Ruff lacks it
              parse_json(r#"{"capabilities":{"positionEncoding":"utf-16","documentSymbolProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null)
            } else if tool == ToolId::Ty {
              parse_json(r#"{"capabilities":{"positionEncoding":"utf-16","hoverProvider":true,"documentSymbolProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null)
            } else {
              parse_json(r#"{"capabilities":{"positionEncoding":"utf-16","hoverProvider":true,"documentSymbolProvider":false,"callHierarchyProvider":false}}"#).unwrap_or(JsonValue::Null)
            }
          }
          "textDocument/documentSymbol" => {
            if cur_mode == 1 {
              JsonValue::Array(Vec::new())
            } else if cur_mode == 2 && tool == ToolId::Ty {
              let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "internal"), &mut wb);
              continue;
            } else {
              // Inverted end < start must clamp end_line >= start_line; line 2..1 (0-based) -> line 3..3 (1-based)
              JsonValue::Array(vec![obj([
                ("name", "ƒ".into()),
                ("kind", 12.into()),
                ("range", rng(2, 0, 1, 2)),
                ("selectionRange", rng(1, 4, 1, 5)),
              ])])
            }
          }
          "textDocument/hover" => obj([("contents", "def ƒ(x)".into())]),
          "textDocument/definition" | "textDocument/references" => JsonValue::Array(Vec::new()),
          "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
            ("name", "ƒ".into()),
            ("kind", 12.into()),
            ("uri", path_to_file_uri(&wsc.join("u.py")).unwrap_or_default().into()),
            ("range", rng(1, 0, 2, 10)),
            ("selectionRange", rng(1, 4, 1, 5)),
          ])]),
          "callHierarchy/incomingCalls" => {
            if cur_mode == 3 {
              let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "call err"), &mut wb);
              continue;
            }
            let u_for = |rel: &str| path_to_file_uri(&wsc.join(rel)).unwrap_or_default();
            let mk = |name: &str, uri: String| obj([
              ("from", obj([("name", name.into()), ("kind", 12.into()), ("uri", uri.into()), ("range", rng(0, 0, 0, 5)), ("selectionRange", rng(0, 4, 0, 5))])),
              ("fromRanges", JsonValue::Array(Vec::new())),
            ]);
            let mut calls = vec![
              // Stripped out-of-workspace, sibling workspace, secrets, device, non-file, symlink escape
              mk("out", out_u.clone()),
              mk("sib", sib_uc.clone()),
              mk("env", u_for(".env")),
              mk("git", u_for(".git/hooks/h.py")),
              mk("kvor", u_for(".kvor/k.py")),
              mk("nonfile", "untitled:1".into()),
              mk("dev", format!("file:///{}/CON.py", wsc.display().to_string().replace('\\', "/"))),
              // 5 test variants + 1 prod + 1 duplicate of prod -> total 6 unique!
              mk("t1", u_for("tests/test_u.py")),
              mk("t2", u_for("test/helper.py")),
              mk("t3", u_for("__tests__/spec.py")),
              mk("t4", u_for("mod_test.py")),
              mk("t5", u_for("a.spec.py")),
              mk("p1", u_for("testing_helper.py")),
              mk("p1", u_for("testing_helper.py")), // duplicate
            ];
            if has_esc_link {
              calls.push(mk("esc", esc_uc.clone()));
            }
            if cur_mode == 4 {
              // Exactly 15 unique in-workspace + duplicates + out-of-ws -> callers_truncated MUST stay false!
              for k in 0..9_u32 {
                calls.push(mk(&format!("extra_{k}"), u_for("testing_helper.py")));
              }
            }
            JsonValue::Array(calls)
          }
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
  });

  let allowed = AllowedRoots::new([&ws1, &ws2])?;
  let sess = WorkspaceSession::with_spawner(allowed, &ws1, spawner, 1 << 20)?;

  // Mode 0: inverted range clamp, max_symbols clamp (0 -> 1, 500 -> 200), empty/binary/unsupported/secret/confinement
  let out = sess.file_outline_with(Path::new("u.py"), 0, CallOptions::default())?;
  assert!(out.outline_supported && out.symbols.len() == 1 && out.symbols[0].start_line == 3 && out.symbols[0].end_line == 3);
  let _ = sess.file_outline_with(Path::new("u.py"), MAX_OUTLINE_SYMBOLS + 50, CallOptions::default())?;
  assert!(matches!(sess.file_outline_with(Path::new("bin.py"), 10, CallOptions::default()), Err(KvorError::BinaryOrInvalidUtf8(_))));
  assert!(matches!(sess.file_outline_with(Path::new("notes.md"), 10, CallOptions::default()), Err(KvorError::UnsupportedFileType(_))));
  assert!(matches!(sess.file_outline_with(Path::new(".env"), 10, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
  assert!(matches!(sess.file_outline_with(&ws2.join("sib.py"), 10, CallOptions { workspace: Some(&ws1), wait_ready_ms: None }), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  if has_esc_link {
    assert!(matches!(sess.file_outline_with(Path::new("esc.py"), 10, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  }

  // External disk modification before file_outline pushes fresh text before documentSymbol
  fs::write(ws1.join("u.py"), "# 🦀\ndef ƒ(x, y):\n  return \"🎉\"\n")?;
  let _ = sess.file_outline_with(Path::new("u.py"), 10, CallOptions::default())?;
  assert!(lk(&docs_seen).iter().any(|(m, t)| m == "textDocument/didChange" && t.contains("ƒ(x, y)")));

  // Mode 4: 15 unique callers + duplicates + stripped URIs => len == 15, callers_truncated == false, is_test accurate!
  *lk(&mode) = 4;
  let rep = sess.inspect_symbol_with(Path::new("u.py"), OneBasedLine::new(2).ok_or("l2")?, Some("ƒ"), 0, None, false, 15, None, true, CallOptions::default())?;
  assert!(rep.callers_supported && !rep.callers_truncated && rep.callers.len() == MAX_CALLERS);
  for bad in ["out", "sib", "env", "git", "kvor", "nonfile", "dev", "esc"] {
    assert!(!rep.callers.iter().any(|c| c.name == bad), "leaked {bad}");
  }
  for tname in ["t1", "t2", "t3", "t4", "t5"] {
    assert!(rep.callers.iter().any(|c| c.name == tname && c.is_test), "expected test {tname}");
  }
  assert!(rep.callers.iter().any(|c| c.name == "p1" && !c.is_test));
  sess.shutdown();

  // Mode 1: Ty supports docSymbol & returns [], Ruff lacks it -> outline_supported: true!
  *lk(&mode) = 1;
  let sess1 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, Arc::new(|t, w, r| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(16), mpsc::sync_channel(16));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let res = match meth.as_str() {
          "initialize" => {
            let cap = if t == ToolId::Ty {
              r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true}}"#
            } else {
              r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":false}}"#
            };
            parse_json(cap).unwrap_or(JsonValue::Null)
          }
          "textDocument/documentSymbol" => JsonValue::Array(Vec::new()),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(t.bin_name(), PathBuf::from("/m"), Vec::new(), r, w.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  }), 1 << 20)?;
  let emp = sess1.file_outline_with(Path::new("empty.py"), 100, CallOptions::default())?;
  assert!(emp.outline_supported && emp.symbols.is_empty() && emp.total_symbols == 0 && !emp.truncated);
  sess1.shutdown();

  // Mode 2: Ty RPC error on documentSymbol -> falls back to Ruff (outline_supported: false) and marks Ty Degraded
  let sess2 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws1])?, &ws1, Arc::new(|t, w, r| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(16), mpsc::sync_channel(16));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        if meth == "textDocument/documentSymbol" && t == ToolId::Ty {
          let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "boom"), &mut wb);
          continue;
        }
        let res = match meth.as_str() {
          "initialize" => {
            let cap = if t == ToolId::Ty {
              r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true}}"#
            } else {
              r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":false}}"#
            };
            parse_json(cap).unwrap_or(JsonValue::Null)
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(t.bin_name(), PathBuf::from("/m"), Vec::new(), r, w.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  }), 1 << 20)?;
  let fb_deg = sess2.file_outline_with(Path::new("u.py"), 10, CallOptions::default())?;
  assert!(!fb_deg.outline_supported);
  assert!(fb_deg.server_status.iter().any(|s| s.tool == "ty" && s.state == ServerState::Degraded));
  assert!(fb_deg.server_status.iter().any(|s| s.tool == "ruff" && s.state == ServerState::Ready));
  sess2.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn item_d_multi_subroot_indexing_and_sequential_pool_cap() -> Result<(), Box<dyn std::error::Error>> {
  let tmp = Tmp::new("msub")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("sub1"))?;
  fs::create_dir_all(ws.join("sub2"))?;
  fs::write(ws.join("sub1/pyproject.toml"), "[project]\nname='s1'\n")?;
  fs::write(ws.join("sub2/pyproject.toml"), "[project]\nname='s2'\n")?;
  fs::write(ws.join("sub1/a.py"), "a = 1\n")?;
  fs::write(ws.join("sub2/b.py"), "b = 2\n")?;

  let idx_sub2 = Arc::new(AtomicBool::new(true));
  let idx_s = Arc::clone(&idx_sub2);
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (idxf, sub_end) = (Arc::clone(&idx_s), subroot.ends_with("sub2"));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params")
          && let Some(u) = p.get("textDocument").and_then(|d| d.get("uri")).and_then(JsonValue::as_str)
          && let Some(t) = p.get("textDocument").and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        if meth == "initialized" && tool == ToolId::Ty && sub_end && idxf.load(Ordering::Relaxed) {
          let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "t2".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
        let txt = docs.get(&norm_uri(u)).cloned().unwrap_or_default();
        let reply_val = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("ERR_MARK") {
              items.push(obj([("range", rng(0, 0, 0, 1)), ("severity", 1.into()), ("code", "E1".into()), ("message", "err".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, reply_val), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  });

  // 4 unique routes ((Ruff, sub1), (Ruff, sub2), (Ty, sub1), (Ty, sub2)) with max_lsp_procs=2 -> sequential fallback
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?.with_max_lsp_procs(2);
  let reqs = [
    FileEditRequest { file: PathBuf::from("sub1/a.py"), edits: None, full_content: Some("a = 10\n".into()) },
    FileEditRequest { file: PathBuf::from("sub2/b.py"), edits: None, full_content: Some("b = 20\n".into()) },
  ];
  let idx_rep = sess.validate_edits_with(&reqs, true, false, CallOptions { workspace: None, wait_ready_ms: Some(0) })?;
  assert!(idx_rep.clean && !idx_rep.committed && sess.active_server_count() <= 2);
  assert!(idx_rep.server_status.iter().any(|s| s.tool == "ty" && s.state == ServerState::Indexing));
  assert_eq!(fs::read_to_string(ws.join("sub1/a.py"))?, "a = 1\n");
  assert_eq!(fs::read_to_string(ws.join("sub2/b.py"))?, "b = 2\n");

  // Once sub2 Ty is Ready, error in sub2 refuses both, then clean commits both sequentially
  idx_sub2.store(false, Ordering::Relaxed);
  sess.shutdown();
  let sess2 = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::new(|tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params")
          && let Some(u) = p.get("textDocument").and_then(|d| d.get("uri")).and_then(JsonValue::as_str)
          && let Some(t) = p.get("textDocument").and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
        let txt = docs.get(&norm_uri(u)).cloned().unwrap_or_default();
        let reply_val = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("ERR_MARK") {
              items.push(obj([("range", rng(0, 0, 0, 1)), ("severity", 1.into()), ("code", "E1".into()), ("message", "err".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, reply_val), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  }), 1 << 20)?.with_max_lsp_procs(2);

  let bad_seq = sess2.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("sub1/a.py"), edits: None, full_content: Some("a = 10\n".into()) },
    FileEditRequest { file: PathBuf::from("sub2/b.py"), edits: None, full_content: Some("ERR_MARK = 1\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(!bad_seq.clean && !bad_seq.committed && sess2.active_server_count() <= 2);
  assert_eq!(fs::read_to_string(ws.join("sub1/a.py"))?, "a = 1\n");

  let ok_seq = sess2.validate_edits_with(&reqs, true, false, CallOptions::default())?;
  assert!(ok_seq.clean && ok_seq.committed && sess2.active_server_count() <= 2);
  assert_eq!(fs::read_to_string(ws.join("sub1/a.py"))?, "a = 10\n");
  assert_eq!(fs::read_to_string(ws.join("sub2/b.py"))?, "b = 20\n");
  sess2.shutdown();
  Ok(())
}
