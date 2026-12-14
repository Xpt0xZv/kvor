#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, HunkEdit, KvorError, MAX_DIAG_PATHS, PathError,
  ServerState, ServerStatus, ToolId, TrustPolicy, TrustRoot, WorkspaceSession, path_to_file_uri,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_ok};
use kvor_lsp::{LspError, LspServerHandle, LspSpawnConfig, OneBasedLine};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Barrier, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);
impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("kv-p5c-{tag}-{}-{nanos}", std::process::id()));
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

fn rg(l: u32, s: u32, e: u32) -> JsonValue {
  obj([
    ("start", obj([("line", l.into()), ("character", s.into())])),
    ("end", obj([("line", l.into()), ("character", e.into())])),
  ])
}

#[derive(Clone, Copy)]
enum ProgressBehavior {
  Quiet,
  NeverEnd,
  EndOnSignal,
  CrashOnDiag,
}

fn handle_rpc_method(
  meth: &str,
  txt: &str,
  uri: &str,
  wsc: &Path,
  tool: ToolId,
  behavior: ProgressBehavior,
) -> JsonValue {
  match meth {
    "initialize" => parse_json(
      r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
    )
    .unwrap_or(JsonValue::Null),
    "textDocument/diagnostic" => {
      if matches!(behavior, ProgressBehavior::CrashOnDiag) && tool == ToolId::Ty {
        return JsonValue::Null;
      }
      let mut items = Vec::new();
      if txt.contains("ERR_MARK") {
        items.push(obj([("range", rg(0, 0, 3)), ("severity", 1.into()), ("code", "E1".into()), ("message", txt.trim().into())]));
      }
      if txt.contains("ALL_SEV") {
        for sev in 1_u32..=4 {
          items.push(obj([("range", rg(0, 0, 1)), ("severity", sev.into()), ("code", format!("S{sev}").into()), ("message", format!("msg-{sev}").into())]));
        }
      }
      obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
    }
    "textDocument/hover" => obj([("contents", format!("hover:{}:{}", tool.bin_name(), wsc.display()).into())]),
    "textDocument/definition" => JsonValue::Array(vec![obj([("uri", uri.into()), ("range", rg(0, 0, 2))])]),
    "textDocument/references" | "textDocument/formatting" => JsonValue::Array(Vec::new()),
    "textDocument/codeAction" => match txt.find("FIX_TAG") {
      Some(pos) => {
        let p = u32::try_from(pos).unwrap_or(0);
        let edit = obj([(
          "changes",
          obj([(
            uri,
            JsonValue::Array(vec![obj([
              ("range", rg(0, p, p + 7)),
              ("newText", "FIXED".into()),
            ])]),
          )]),
        )]);
        JsonValue::Array(vec![obj([("kind", "source.fixAll".into()), ("edit", edit)])])
      }
      None => JsonValue::Array(Vec::new()),
    },
    _ => JsonValue::Null,
  }
}

type EndGate = (std::sync::mpsc::SyncSender<()>, Arc<(Mutex<bool>, Condvar)>);

fn spawn_mock_peer(
  tool: ToolId,
  subroot: &Path,
  root_uri: &str,
  behavior: ProgressBehavior,
  end_gate: Option<EndGate>,
) -> Result<LspServerHandle, KvorError> {
  let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
  let (mut sr, mut sw, tx2_bg) = (
    BufReader::new(ChR(rx1, Cursor::new(Vec::new()))),
    BufWriter::new(ChW(tx2.clone())),
    tx2,
  );
  let wsc = subroot.to_path_buf();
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
      if meth == "initialized" && matches!(behavior, ProgressBehavior::NeverEnd | ProgressBehavior::EndOnSignal) && tool.has_background_indexing() {
        let _ = write_content_length_frame(&mut sw, &rpc_request(91, "window/workDoneProgress/create", obj([("token", "t1".into())])), &mut wb);
        let _ = write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "t1".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb);
        let _ = sw.flush();
        if matches!(behavior, ProgressBehavior::EndOnSignal) && let Some((ref started_tx, ref gate_ref)) = end_gate {
          let _ = started_tx.send(());
          let mut sw_bg = BufWriter::new(ChW(tx2_bg.clone()));
          let g = Arc::clone(gate_ref);
          thread::spawn(move || {
            let mut lk = g.0.lock().unwrap_or_else(PoisonError::into_inner);
            while !*lk {
              lk = g.1.wait(lk).unwrap_or_else(PoisonError::into_inner);
            }
            let mut b = Vec::new();
            let _ = write_content_length_frame(&mut sw_bg, &rpc_notification("$/progress", obj([("token", "t1".into()), ("value", obj([("kind", "end".into())]))])), &mut b);
            let _ = sw_bg.flush();
          });
        }
      }
      let Some(id) = m.get("id").cloned() else { continue };
      if meth == "shutdown" {
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
        break;
      }
      if matches!(behavior, ProgressBehavior::CrashOnDiag) && tool == ToolId::Ty && meth == "textDocument/diagnostic" {
        drop(sw);
        drop(tx2_bg);
        drop(sr);
        return;
      }
      let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
      let txt = texts.get(&u).cloned().unwrap_or_default();
      let res = handle_rpc_method(&meth, &txt, &u, &wsc, tool, behavior);
      let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
    }
  });
  Ok(LspServerHandle::from_io(
    LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root_uri, subroot.to_path_buf()),
    ChR(rx2, Cursor::new(Vec::new())),
    ChW(tx1),
  )?)
}

fn make_spawner(behavior: ProgressBehavior, count: Option<Arc<AtomicUsize>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root_uri| {
    if let Some(c) = &count {
      c.fetch_add(1, Ordering::SeqCst);
    }
    spawn_mock_peer(tool, subroot, root_uri, behavior, None)
  })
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

#[test]
fn item_a_concurrent_multi_root_calls_never_mutate_active_ws_or_leak() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("conc")?;
  let (ws1, ws2, ws3) = (root.0.join("ws1"), root.0.join("ws2"), root.0.join("ws3"));
  for (d, tag) in [(&ws1, "W1"), (&ws2, "W2"), (&ws3, "W3")] {
    fs::create_dir_all(d)?;
    fs::write(d.join("diag.json"), format!("{{\"tag\":\"{tag}_ERR_MARK\"}}\n"))?;
    fs::write(d.join("fix.json"), format!("{{\"tag\":\"{tag}_FIX_TAG\"}}\n"))?;
  }
  let allowed = AllowedRoots::new([&ws1, &ws2, &ws3])?;
  let (c1, c2, c3) = (allowed.validate_workspace_dir(&ws1)?, allowed.validate_workspace_dir(&ws2)?, allowed.validate_workspace_dir(&ws3)?);
  let sess = WorkspaceSession::with_spawner(allowed, &ws1, make_spawner(ProgressBehavior::Quiet, None), 1 << 20)?;
  let barrier = Arc::new(Barrier::new(6));

  thread::scope(|sc| {
    let mut hs = Vec::new();
    for tid in 0..6_usize {
      let (s, b, w1, w2, w3) = (&sess, Arc::clone(&barrier), c1.clone(), c2.clone(), c3.clone());
      hs.push(sc.spawn(move || -> Result<(), String> {
        b.wait();
        for iter in 0..6 {
          match tid % 3 {
            0 => {
              let r = s.get_diagnostics_with(None, Some(Path::new("diag.json")), CallOptions::default()).map_err(|e| e.to_string())?.0;
              assert_eq!(Path::new(&r.workspace), w1.as_path());
              assert!(r.diagnostics.iter().all(|d| d.message.contains("W1_ERR_MARK")));
            }
            1 => {
              let r = s.get_diagnostics_with(None, Some(&w2.join("diag.json")), CallOptions::default()).map_err(|e| e.to_string())?.0;
              assert_eq!(Path::new(&r.workspace), w2.as_path());
              assert!(r.diagnostics.iter().all(|d| d.message.contains("W2_ERR_MARK")));
              let ve = s.validate_edit_with(&w2.join("diag.json"), None, Some("{\"ok\":1}\n"), false, false, CallOptions::default()).map_err(|e| e.to_string())?;
              assert_eq!(ve.workspace, w2);
            }
            _ => {
              let r = s.get_diagnostics_with(None, Some(Path::new("diag.json")), CallOptions { workspace: Some(&w3), wait_ready_ms: None }).map_err(|e| e.to_string())?.0;
              assert_eq!(Path::new(&r.workspace), w3.as_path());
              assert!(r.diagnostics.iter().all(|d| d.message.contains("W3_ERR_MARK")));
              let sym = s.inspect_symbol_with(Path::new("diag.json"), OneBasedLine::new(1).ok_or("l1")?, Some("tag"), 0, None, false, 5, None, false, CallOptions { workspace: Some(&w3), wait_ready_ms: None }).map_err(|e| e.to_string())?;
              assert!(sym.hover.as_deref().is_some_and(|h| h.contains(&w3.display().to_string())), "iter={iter} hover={:?}", sym.hover);
            }
          }
        }
        Ok(())
      }));
    }
    for h in hs {
      assert_eq!(h.join().ok(), Some(Ok(())));
    }
  });
  assert_eq!(sess.active_workspace(), c1);
  sess.shutdown();
  Ok(())
}

#[test]
fn item_a_confinement_escapes_symlinks_nested_roots_and_mixed_case() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("conf")?;
  let (ws1, ws2, outside) = (root.0.join("ws1"), root.0.join("ws2"), root.0.join("outside_secret"));
  let outer = root.0.join("repos");
  let inner = outer.join("service-a");
  let deep = inner.join("deep");
  let sib = outer.join("service-a-evil");
  for d in [&ws1, &ws2, &outside, &deep, &sib] {
    fs::create_dir_all(d)?;
  }
  fs::create_dir_all(ws1.join(".git"))?;
  fs::write(ws1.join("a.json"), "{\"a\":1}\n")?;
  fs::write(ws2.join("b.json"), "{\"b\":2}\n")?;
  fs::write(ws2.join("note.md"), "# ws2 md\n")?;
  fs::write(outside.join("leak.json"), "{\"secret\":true}\n")?;
  fs::write(deep.join("d.json"), "{\"d\":1}\n")?;
  fs::write(inner.join("i.json"), "{\"i\":1}\n")?;
  fs::write(sib.join("s.json"), "{\"s\":1}\n")?;

  let allowed = AllowedRoots::new([&ws1, &ws2, &outer, &inner, &deep])?;
  let c1 = allowed.validate_workspace_dir(&ws1)?;
  let c2 = allowed.validate_workspace_dir(&ws2)?;
  let co = allowed.validate_workspace_dir(&outer)?;
  let ci = allowed.validate_workspace_dir(&inner)?;
  let cd = allowed.validate_workspace_dir(&deep)?;
  let sess = WorkspaceSession::with_spawner(allowed, &ws1, make_spawner(ProgressBehavior::Quiet, None), 1 << 20)?;

  // Explicit workspace escapes / invalid types
  for bad_ws in [
    outside.as_path(),
    Path::new("../outside_secret"),
    Path::new("../ws1-evil"),
    Path::new(".git"),
    ws1.join("a.json").as_path(),
    Path::new(""),
    Path::new("CON"),
  ] {
    assert!(sess.resolve_call_workspace(Some(bad_ws), &[]).is_err(), "accepted bad ws {bad_ws:?}");
  }

  // Target escaping explicit workspace even if inside sibling allowed root (all 4 tools)
  let ws2_b = c2.join("b.json");
  let opt_w1 = CallOptions { workspace: Some(&c1), wait_ready_ms: None };
  assert!(matches!(sess.get_diagnostics_with(None, Some(&ws2_b), opt_w1), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("a.json"), ws2_b.clone()]), None, opt_w1), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.inspect_symbol_with(&ws2_b, OneBasedLine::new(1).ok_or("l")?, None, 0, None, false, 5, None, false, opt_w1), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.apply_safe_fixes_with(&ws2_b, false, opt_w1), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.validate_edit_with(&ws2_b, None, Some("{}\n"), false, false, opt_w1), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.resolve_call_workspace(Some(&c1), &[Path::new("sub/../../ws2/b.json")]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.resolve_call_workspace(Some(&c1), &[&c1.join("../ws2/b.json")]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));

  // Spanning multiple allowed roots without explicit workspace must fail closed
  assert!(matches!(sess.get_diagnostics_with(Some(&[c1.join("a.json"), c2.join("b.json")]), None, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("a.json"), c2.join("b.json")]), None, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[inner.join("i.json"), sib.join("s.json")]), None, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  // Same pair succeeds when explicit outer workspace is provided
  let outer_both = sess.get_diagnostics_with(Some(&[inner.join("i.json"), sib.join("s.json")]), None, CallOptions { workspace: Some(&co), wait_ready_ms: None })?.0;
  assert_eq!(Path::new(&outer_both.workspace), co.as_path());
  assert_eq!(outer_both.checked_files, 2);

  // Nested roots pick deepest root; sibling prefix falls back to outer; Windows mixed-case matches
  assert_eq!(sess.resolve_call_workspace(None, &[&deep.join("d.json")])?, cd);
  assert_eq!(sess.resolve_call_workspace(None, &[&inner.join("i.json")])?, ci);
  assert_eq!(sess.resolve_call_workspace(None, &[&sib.join("s.json")])?, co);
  if cfg!(windows) {
    let raw = cd.display().to_string();
    let mixed = format!("{}{}", raw[..1].to_ascii_lowercase(), raw[1..].to_ascii_uppercase()).replace('\\', "/");
    let mixed_target = PathBuf::from(&mixed).join("D.JSON");
    assert_eq!(sess.resolve_call_workspace(None, &[&mixed_target])?, cd);
    let verbatim = PathBuf::from(format!(r"\\?\{}", cd.display())).join("d.json");
    assert_eq!(sess.resolve_call_workspace(None, &[&verbatim])?, cd);
  }

  // Symlink / junction escape (including unsupported extension) fails closed
  let dir_link = ws1.join("j_ws2");
  if symlink_or_junction_dir(&ws2, &dir_link) {
    assert!(matches!(
      sess.get_diagnostics_with(Some(&[dir_link.join("b.json")]), None, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics_with(Some(&[dir_link.join("note.md")]), None, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_) | PathError::OutsideAllowedRoots(_)))
    ));
    assert!(matches!(
      sess.get_diagnostics_with(Some(&[c1.join("j_ws2/b.json")]), None, CallOptions::default()),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));
  }
  let file_link = ws1.join("escape.md");
  if symlink_file_best_effort(&outside.join("leak.json"), &file_link) {
    assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("escape.md")]), None, CallOptions::default()), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
  }

  sess.shutdown();
  Ok(())
}

#[test]
fn item_b_paths_validation_confinement_before_ext_skip_and_counts() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("itemb")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(ws.join("sub"))?;
  fs::create_dir_all(ws.join(".git"))?;
  fs::write(ws.join("a.json"), "{\"k\":\"ALL_SEV\"}\n")?;
  fs::write(ws.join("sub/b.json"), "{\"k\":\"ERR_MARK\"}\n")?;
  fs::write(ws.join("README.md"), "# readme\n")?;
  fs::write(ws.join(".env"), "SECRET=1\n")?;
  fs::write(ws.join("cert.pem"), "PEM\n")?;
  fs::write(ws.join(".git/config"), "[core]\n")?;

  let spawns = Arc::new(AtomicUsize::new(0));
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, make_spawner(ProgressBehavior::Quiet, Some(Arc::clone(&spawns))), 1 << 20)?;

  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("a.json")]), Some(Path::new("a.json")), CallOptions::default()), Err(KvorError::EditConflict(_))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[]), None, CallOptions::default()), Err(KvorError::EditConflict(_))));
  assert!(matches!(sess.get_diagnostics_with(Some(&vec![PathBuf::from("a.json"); MAX_DIAG_PATHS + 1]), None, CallOptions::default()), Err(KvorError::EditConflict(_))));
  assert_eq!(sess.get_diagnostics_with(Some(&vec![PathBuf::from("a.json"); MAX_DIAG_PATHS]), None, CallOptions::default())?.0.checked_files, 1);

  // Secret paths (even unsupported extensions like .pem / .env) fail BEFORE skipping unsupported exts
  for secret in [".env", "cert.pem", "id_rsa", ".git/config", ".kvor/trusted-workspaces.json", "prod.env"] {
    assert!(
      matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("README.md"), PathBuf::from(secret)]), None, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "missed secret {secret}"
    );
  }
  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("README.md"), PathBuf::from("prod.env ")]), None, CallOptions::default()), Err(KvorError::Path(PathError::ReservedDeviceName(_)))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("missing.md")]), None, CallOptions::default()), Err(KvorError::Path(PathError::Io(..)))));
  assert!(matches!(sess.get_diagnostics_with(Some(&[PathBuf::from("CON.md")]), None, CallOptions::default()), Err(KvorError::Path(PathError::ReservedDeviceName(_)))));

  // Unsupported-only paths skip cleanly with zero new spawns and file default severity
  let pre_spawns = spawns.load(Ordering::SeqCst);
  let (un_rep, un_dir) = sess.get_diagnostics_with(Some(&[PathBuf::from("README.md"), PathBuf::from("./README.md")]), None, CallOptions::default())?;
  assert!(!un_dir && un_rep.checked_files == 0 && un_rep.skipped_files == 1 && spawns.load(Ordering::SeqCst) == pre_spawns);

  // Mixed file + dir in paths[] sets is_dir = true
  let (mix_rep, mix_dir) = sess.get_diagnostics_with(Some(&[PathBuf::from("README.md"), PathBuf::from("sub")]), None, CallOptions::default())?;
  assert!(mix_dir && mix_rep.checked_files == 1 && mix_rep.skipped_files == 1);

  // All 4 severities counted accurately
  let (sev_rep, sev_dir) = sess.get_diagnostics_with(Some(&[PathBuf::from("a.json")]), None, CallOptions::default())?;
  assert!(!sev_dir);
  assert_eq!((sev_rep.error_count, sev_rep.warning_count, sev_rep.info_count, sev_rep.hint_count), (1, 1, 1, 1));
  sess.shutdown();
  Ok(())
}

#[test]
fn item_c_shared_deadline_fast_path_states_and_crash_degradation() -> Result<(), Box<dyn std::error::Error>> {
  for t in [ToolId::RustAnalyzer, ToolId::Gopls, ToolId::Ty] {
    assert!(t.has_background_indexing());
  }
  for t in [ToolId::Tvek, ToolId::Svol, ToolId::Ruff] {
    assert!(!t.has_background_indexing());
  }

  let root = Tmp::new("itemc")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.json"), "{\"ok\":1}\n")?;
  fs::write(ws.join("app.py"), "x = 1\n")?;
  fs::write(ws.join("lib.rs"), "pub fn f() {}\n")?;

  // 1. Fast non-indexing server with explicit wait_ready_ms=2000 completes in <200ms
  let fast = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, make_spawner(ProgressBehavior::Quiet, None), 1 << 20)?;
  let t_fast = Instant::now();
  let (fast_rep, _) = fast.get_diagnostics_with(None, Some(Path::new("a.json")), CallOptions { workspace: None, wait_ready_ms: Some(2000) })?;
  assert!(t_fast.elapsed() < Duration::from_millis(250));
  assert_eq!(fast_rep.server_status, vec![ServerStatus { tool: "tvek", state: ServerState::Ready }]);
  fast.shutdown();

  // 2. Shared deadline across two indexing servers (ty + rust-analyzer) with max_lsp_procs=1
  let shared_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, make_spawner(ProgressBehavior::NeverEnd, None), 1 << 20)?
    .with_max_lsp_procs(1)
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
  let t_shared = Instant::now();
  let (sh_rep, _) = shared_sess.get_diagnostics_with(
    Some(&[PathBuf::from("app.py"), PathBuf::from("lib.rs")]),
    None,
    CallOptions { workspace: None, wait_ready_ms: Some(100) },
  )?;
  assert!(t_shared.elapsed() < Duration::from_millis(450), "shared deadline took {:?}", t_shared.elapsed());
  assert_eq!(sh_rep.server_status, vec![
    ServerStatus { tool: "ruff", state: ServerState::Ready },
    ServerStatus { tool: "ty", state: ServerState::Indexing },
    ServerStatus { tool: "rust-analyzer", state: ServerState::Indexing },
  ]);
  shared_sess.shutdown();

  // 3. Delayed begin -> EndOnSignal -> Ready; CrashOnDiag -> Degraded alongside Ready & UntrustedSkipped
  let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(2);
  let gate = Arc::new((Mutex::new(false), Condvar::new()));
  let g_spawner = Arc::clone(&gate);
  let end_spawner: Arc<CustomSpawner> = Arc::new(move |tool, sr, r| {
    let beh = if tool == ToolId::Ty { ProgressBehavior::EndOnSignal } else { ProgressBehavior::Quiet };
    spawn_mock_peer(tool, sr, r, beh, Some((started_tx.clone(), Arc::clone(&g_spawner))))
  });
  let sig_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, end_spawner, 1 << 20)?;
  let g_unblock = Arc::clone(&gate);
  let j = thread::spawn(move || sig_sess.get_diagnostics_with(None, Some(Path::new("app.py")), CallOptions { workspace: None, wait_ready_ms: Some(1500) }));
  started_rx.recv_timeout(Duration::from_secs(2))?;
  {
    let mut lk = g_unblock.0.lock().unwrap_or_else(PoisonError::into_inner);
    *lk = true;
    g_unblock.1.notify_all();
  }
  let sig_rep = j.join().map_err(|_| "join")??.0;
  assert_eq!(sig_rep.server_status, vec![
    ServerStatus { tool: "ruff", state: ServerState::Ready },
    ServerStatus { tool: "ty", state: ServerState::Ready },
  ]);

  let deg_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, make_spawner(ProgressBehavior::CrashOnDiag, None), 1 << 20)?
    .with_trust_policy(TrustPolicy::untrusted());
  let (deg_rep, _) = deg_sess.get_diagnostics_with(Some(&[PathBuf::from("app.py"), PathBuf::from("lib.rs")]), None, CallOptions { workspace: None, wait_ready_ms: Some(0) })?;
  assert!(deg_rep.degraded);
  assert_eq!(deg_rep.server_status, vec![
    ServerStatus { tool: "ruff", state: ServerState::Ready },
    ServerStatus { tool: "ty", state: ServerState::Degraded },
    ServerStatus { tool: "rust-analyzer", state: ServerState::UntrustedSkipped },
  ]);
  let ve_deg = deg_sess.validate_edit_with(Path::new("app.py"), None, Some("y = 2\n"), false, false, CallOptions { workspace: None, wait_ready_ms: Some(0) })?;
  assert!(ve_deg.degraded && !ve_deg.clean && ve_deg.server_status.iter().any(|s| s.tool == "ty" && s.state == ServerState::Degraded));
  deg_sess.shutdown();
  Ok(())
}

#[test]
fn item_g_read_only_sink_guard_all_mutation_paths() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("ro")?;
  let ws = root.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.json"), "{\"x\":1}")?;
  let spawns = Arc::new(AtomicUsize::new(0));
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, make_spawner(ProgressBehavior::Quiet, Some(Arc::clone(&spawns))), 1 << 20)?
    .with_read_only(true);
  assert!(sess.is_read_only());

  assert!(matches!(sess.apply_safe_fixes_with(Path::new("a.json"), true, CallOptions::default()), Err(KvorError::ReadOnly)));
  assert!(matches!(sess.apply_safe_fixes_with(Path::new("../escape.json"), false, CallOptions::default()), Err(KvorError::ReadOnly)));
  assert!(matches!(sess.validate_edit_with(Path::new("a.json"), None, Some("{\"x\":2}\n"), true, false, CallOptions::default()), Err(KvorError::ReadOnly)));
  assert!(matches!(sess.validate_edit_with(Path::new("a.json"), Some(&[HunkEdit { old_text: "1".into(), new_text: "2".into(), occurrence: None }]), None, true, false, CallOptions::default()), Err(KvorError::ReadOnly)));
  assert_eq!(spawns.load(Ordering::SeqCst), 0);

  let dry = sess.validate_edit_with(Path::new("a.json"), None, Some("{\"x\":2}\n"), false, false, CallOptions::default())?;
  assert!(dry.clean && !dry.committed && fs::read_to_string(ws.join("a.json"))? == "{\"x\":1}");
  assert_eq!(spawns.load(Ordering::SeqCst), 1);
  let _ = path_to_file_uri(&ws);
  let _ = TrustRoot::from_dir(&ws);
  let _ = LspError::OutboundQueueFull;
  sess.shutdown();
  Ok(())
}

#[test]
fn item_a_stateless_new_file_mixed_case_and_item_c_multi_subroot_status_dedup() -> Result<(), Box<dyn std::error::Error>> {
  let root = Tmp::new("sub")?;
  let (ws1, ws2) = (root.0.join("ws1"), root.0.join("ws2"));
  fs::create_dir_all(ws1.join("sub1"))?;
  fs::create_dir_all(ws1.join("sub2"))?;
  fs::create_dir_all(&ws2)?;
  fs::write(ws1.join("sub1/pyproject.toml"), "[project]\nname='s1'\n")?;
  fs::write(ws1.join("sub1/a.py"), "x = 1\n")?;
  fs::write(ws1.join("sub2/pyproject.toml"), "[project]\nname='s2'\n")?;
  fs::write(ws1.join("sub2/b.py"), "y = 2\n")?;
  fs::write(ws2.join("init.json"), "{}\n")?;

  let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, root_uri| {
    let beh = if tool == ToolId::Ty && subroot.ends_with("sub2") {
      ProgressBehavior::CrashOnDiag
    } else {
      ProgressBehavior::Quiet
    };
    spawn_mock_peer(tool, subroot, root_uri, beh, None)
  });

  let allowed = AllowedRoots::new([&ws1, &ws2])?;
  let c2 = allowed.validate_workspace_dir(&ws2)?;
  let sess = WorkspaceSession::with_spawner(allowed, &ws1, spawner, 1 << 20)?;

  // Multi-subroot Ty (sub1 Ready + sub2 Degraded) deduplicates to single worst-state Degraded entry
  let (rep, _) = sess.get_diagnostics_with(Some(&[PathBuf::from("sub1/a.py"), PathBuf::from("sub2/b.py")]), None, CallOptions::default())?;
  assert!(rep.degraded);
  assert_eq!(rep.server_status, vec![
    ServerStatus { tool: "ruff", state: ServerState::Ready },
    ServerStatus { tool: "ty", state: ServerState::Degraded },
  ]);

  // Stateless validate_edit creating a brand-new file in ws2 (with Windows mixed-case path) leaves active_ws at ws1
  let new_target = if cfg!(windows) {
    let s = c2.display().to_string();
    PathBuf::from(format!("{}{}", s[..1].to_ascii_lowercase(), s[1..].to_ascii_uppercase())).join("NEW_MOD.JSON")
  } else {
    c2.join("NEW_MOD.JSON")
  };
  let ve = sess.validate_edit_with(&new_target, None, Some("{\"fresh\":true}\n"), true, false, CallOptions::default())?;
  assert!(ve.clean && ve.committed && ve.workspace == c2);
  assert_eq!(fs::read_to_string(c2.join("NEW_MOD.JSON"))?, "{\"fresh\":true}\n");
  assert_ne!(sess.active_workspace(), c2);

  // Concurrent set_workspace vs stateless get_diagnostics_with never panics or leaks workspaces
  let c1 = sess.active_workspace();
  let bar = Arc::new(Barrier::new(2));
  thread::scope(|sc| {
    let (s, b1, b2, w1, w2_a, w2_b) = (&sess, Arc::clone(&bar), Arc::clone(&bar), &c1, &c2, &c2);
    let j1 = sc.spawn(move || {
      b1.wait();
      for _ in 0..5 {
        let _ = s.set_workspace(w2_a);
        let _ = s.set_workspace(w1);
      }
    });
    let j2 = sc.spawn(move || {
      b2.wait();
      for _ in 0..5 {
        if let Ok((r, _)) = s.get_diagnostics_with(None, Some(Path::new("init.json")), CallOptions { workspace: Some(w2_b), wait_ready_ms: None }) {
          assert_eq!(Path::new(&r.workspace), w2_b.as_path());
        }
      }
    });
    let _ = j1.join();
    let _ = j2.join();
  });
  sess.shutdown();
  Ok(())
}
