#![forbid(unsafe_code)]
use kvor_core::{AllowedRoots, CustomSpawner, HunkEdit, KvorError, PathError, ToolId, WorkspaceSession, resolve_tool};
use kvor_json::{JsonValue, framing::{read_content_length_frame, write_content_length_frame}, obj, parse_json, rpc_notification, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use std::{collections::HashMap, fs, io::{self, BufReader, Cursor, Read, Write}, panic::{AssertUnwindSafe, catch_unwind}, path::{Path, PathBuf}, process::Command, sync::{Arc, Mutex, PoisonError, atomic::{AtomicUsize, Ordering}, mpsc::{self, Receiver, SyncSender}}, thread, time::{Duration, Instant}};

type R = Result<(), Box<dyn std::error::Error>>;
type EvLog = Arc<Mutex<Vec<(String, Option<i64>, String)>>>;
static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);
impl Tmp {
  fn new(t: &str) -> io::Result<Self> {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("qv-{t}-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&d); fs::create_dir_all(&d)?; Ok(Self(d))
  }
}
impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);
impl Read for ChR {
  fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 { let Ok(v) = self.0.recv() else { return Ok(0) }; self.1 = Cursor::new(v); }
    self.1.read(o)
  }
}
#[derive(Clone)] struct ChW(SyncSender<Vec<u8>>);
impl Write for ChW { fn write(&mut self, d: &[u8]) -> io::Result<usize> { let _ = self.0.send(d.to_vec()); Ok(d.len()) } fn flush(&mut self) -> io::Result<()> { Ok(()) } }

fn pj(s: &str) -> JsonValue { parse_json(s).unwrap_or(JsonValue::Null) }
fn hk(o: &str, n: &str, occ: Option<usize>) -> HunkEdit { HunkEdit { old_text: o.into(), new_text: n.into(), occurrence: occ } }
fn ws_s(d: &Path, sp: Arc<CustomSpawner>, cap: usize) -> Result<WorkspaceSession, Box<dyn std::error::Error>> { Ok(WorkspaceSession::with_spawner(AllowedRoots::new([d])?, d, sp, cap)?) }

fn mk_lsp(push: bool, log: Option<EvLog>, p1: bool, st2: bool) -> Arc<CustomSpawner> {
  let sn = AtomicUsize::new(0);
  Arc::new(move |_, ws, root| {
    assert!(!p1 || sn.fetch_add(1, Ordering::SeqCst) > 0, "spawner panic");
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw, lg, dc) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), ChW(tx2), log.clone(), AtomicUsize::new(0));
    thread::spawn(move || {
      let (mut rb, mut wb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      let di = r#"[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":3}},"severity":1,"message":"bad"}]"#;
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params") {
          let td = p.get("textDocument");
          let x = td.and_then(|d| d.get("text")).or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str);
          if let (Some(u), Some(x)) = (td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str), x) {
            docs.insert(u.into(), x.into());
            if push && matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange") {
              let (uu, ds, mut swc) = (u.to_owned(), pj(if x.contains("ERR") { di } else { "[]" }), sw.clone());
              thread::spawn(move || { thread::sleep(Duration::from_millis(20)); let _ = write_content_length_frame(&mut swc, &rpc_notification("textDocument/publishDiagnostics", obj([("uri", uu.into()), ("diagnostics", ds)])), &mut Vec::new()); });
            }
          }
          if let Some(l) = lg.as_ref().filter(|_| matches!(meth.as_str(), "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didClose")) {
            let u_s = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
            l.lock().unwrap_or_else(PoisonError::into_inner).push((meth.clone(), td.and_then(|d| d.get("version")).and_then(JsonValue::as_i64), u_s));
          }
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
        if st2 && meth == "textDocument/diagnostic" && dc.fetch_add(1, Ordering::SeqCst) == 1 { thread::sleep(Duration::from_millis(120)); }
        let res = match meth.as_str() {
          "initialize" => pj(if push { r#"{"capabilities":{"positionEncoding":"utf-8"}}"# } else { r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"# }),
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", pj(if docs.get(u).is_some_and(|x| x.contains("ERR")) { di } else { "[]" }))]),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        if meth == "shutdown" { break; }
      }
    });
    let mut cfg = LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf());
    if st2 { cfg.rpc_timeout = Duration::from_millis(50); }
    Ok(LspServerHandle::from_io(cfg, ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  })
}

#[test]
fn set_workspace_confinement_escapes_and_no_host_oracle() -> R {
  let t = Tmp::new("cf")?;
  let (ws, od, of, jn) = (t.0.join("ws"), t.0.join("secret_out_dir"), t.0.join("secret_out_file.json"), t.0.join("ws/jn"));
  fs::create_dir_all(&ws)?; fs::create_dir_all(&od)?; fs::write(ws.join("a.json"), "{}\n")?; fs::write(&of, "{}\n")?;
  #[cfg(windows)] let lk = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&jn).arg(&od).output().is_ok_and(|o| o.status.success());
  #[cfg(unix)] let lk = std::os::unix::fs::symlink(&od, &jn).is_ok();
  let s = WorkspaceSession::new(AllowedRoots::new([&ws])?, &ws)?;
  let orig = s.active_workspace();
  let mut ps = vec![PathBuf::from("../secret_out_dir"), PathBuf::from("../missing_out_7"), PathBuf::from("../secret_out_file.json"), od, of, PathBuf::from(r"\??\UNC\198.51.100.7\share"), PathBuf::from("C:rel")];
  if lk { ps.push(jn); }
  for p in &ps {
    let Err(e) = s.set_workspace(p) else { return Err(format!("accepted {p:?}").into()) };
    assert!(!e.to_string().contains("secret_out") && !e.to_string().contains("missing_out") && s.active_workspace() == orig);
    assert!(!matches!(e, KvorError::Path(PathError::NotADirectory(_) | PathError::Io(..))), "oracle on {p:?}: {e:?}");
  }
  Ok(())
}

#[test]
fn validate_edit_rollback_new_file_limits_and_overlay_cap() -> R {
  let (evs, t): (EvLog, _) = (Arc::new(Mutex::new(Vec::new())), Tmp::new("rb")?);
  fs::write(t.0.join("ok.json"), "{\"x\":1}\n{\"x\":1}\n")?;
  fs::write(t.0.join("big.json"), (0..121).map(|i| format!("{{\"r\":{i}}}")).collect::<Vec<_>>().join("\n"))?;
  let s = ws_s(&t.0, mk_lsp(false, Some(Arc::clone(&evs)), false, false), 512)?;
  let nr = s.validate_edit("new.json".as_ref(), None, Some("{\"n\":1}\n"), false, false)?;
  assert!(nr.clean && !nr.committed && !t.0.join("new.json").exists() && s.unleased_overlay_bytes() == 0);
  assert!(matches!(s.validate_edit("big.json".as_ref(), None, Some("{}\n"), false, false), Err(KvorError::EditConflict(_))));
  assert!(matches!(s.validate_edit("ok.json".as_ref(), Some(&[hk("\"x\":1", "\"x\":2", None)]), None, false, false), Err(KvorError::EditConflict(_))));
  let br = s.validate_edit("ok.json".as_ref(), Some(&[hk("\"x\":1", "\"ERR\":1", Some(0))]), None, true, false)?;
  assert!(!br.clean && !br.committed && s.get_diagnostics(Some("ok.json".as_ref()))?.0.error_count == 0);
  assert!(!fs::read_dir(&t.0)?.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().starts_with(".kvor-tmp-")));
  for i in 0..4 { fs::write(t.0.join(format!("c{i}.json")), format!("{{\"p\":\"{}\"}}\n", "z".repeat(200)))?; let _ = s.get_diagnostics(Some(Path::new(&format!("c{i}.json"))))?; }
  assert!(s.unleased_overlay_bytes() <= 512);
  s.shutdown();
  let lg = evs.lock().unwrap_or_else(PoisonError::into_inner).clone();
  assert!(lg.iter().any(|(m, v, _)| m == "textDocument/didChange" && *v == Some(3)) && lg.iter().filter(|(m, _, _)| m == "textDocument/didClose").count() >= 2, "expected v>=1 DocVersion (v+2 == 3), got {lg:?}");
  Ok(())
}

#[test]
fn speculative_lease_timeout_and_panic_release_uri_lock() -> R {
  let t = Tmp::new("pn")?; fs::write(t.0.join("a.json"), "{\"v\":1}\n")?;
  let (s, ed) = (ws_s(&t.0, mk_lsp(false, None, true, true), 1 << 20)?, [hk("1", "2", None)]);
  assert!(catch_unwind(AssertUnwindSafe(|| s.validate_edit("a.json".as_ref(), Some(&ed), None, false, false))).is_err());
  let t0 = Instant::now();
  assert!(s.validate_edit("a.json".as_ref(), Some(&ed), None, true, false).is_err());
  assert!(t0.elapsed() < Duration::from_millis(1000), "UriLock leaked: {:?}", t0.elapsed());
  assert!(s.validate_edit("a.json".as_ref(), Some(&ed), None, false, false)?.clean);
  Ok(())
}

#[test]
fn push_lsp_rollback_and_zero_lag_external_write_freshness() -> R {
  let t = Tmp::new("ps")?; let f = t.0.join("a.json"); fs::write(&f, "{\"ok\":1}\n")?;
  let s = ws_s(&t.0, mk_lsp(true, None, false, false), 1 << 20)?;
  assert!(!s.validate_edit("a.json".as_ref(), Some(&[hk("1", "\"ERR\"", None)]), None, true, false)?.committed);
  assert_eq!(s.get_diagnostics(Some("a.json".as_ref()))?.0.error_count, 0, "stale speculative push leaked");
  fs::write(&f, "{\"s\":\"ERR\"}\n")?;
  assert_eq!(s.get_diagnostics(Some("a.json".as_ref()))?.0.error_count, 1, "missed 0ms external edit");
  if resolve_tool(ToolId::Tvek).is_some() {
    let lt = Tmp::new("tv")?; let lf = lt.0.join("l.json"); fs::write(&lf, "{\"ok\":1}\n")?;
    let ls = WorkspaceSession::new(AllowedRoots::new([&lt.0])?, &lt.0)?;
    let _ = ls.get_diagnostics(Some("l.json".as_ref()))?;
    fs::write(&lf, "{\"bad\": }\n")?;
    assert!(ls.get_diagnostics(Some("l.json".as_ref()))?.0.error_count >= 1, "live tvek missed 0ms break");
  }
  Ok(())
}

#[test]
fn tier3_trailing_dot_space_hunk_bounds_warm_batch_and_mass_evict() -> R {
  let (evs, t): (EvLog, _) = (Arc::new(Mutex::new(Vec::new())), Tmp::new("t3")?);
  fs::write(t.0.join("base.json"), "{\"v\":1}\n")?;
  let s = ws_s(&t.0, mk_lsp(false, Some(Arc::clone(&evs)), false, false), 8192)?;

  for bad in [".docker./config.json", ".azure /accessTokens.json", "sub./a.json"] {
    assert!(s.validate_edit(bad.as_ref(), None, Some("{}\n"), true, false).is_err(), "accepted {bad}");
  }
  let entries: Vec<_> = fs::read_dir(&t.0)?.filter_map(Result::ok).map(|e| e.file_name()).collect();
  assert_eq!(entries.len(), 1, "unexpected disk artifacts: {entries:?}");

  let many = vec![hk("1", "1", Some(0)); 129];
  assert!(matches!(s.validate_edit("base.json".as_ref(), Some(&many), None, false, false), Err(KvorError::EditConflict(_))));
  assert!(matches!(s.validate_edit("base.json".as_ref(), Some(&[hk("1", "2", Some(usize::MAX))]), None, false, false), Err(KvorError::EditConflict(_))));

  let wdir = t.0.join("warm");
  fs::create_dir_all(&wdir)?;
  for i in 0..300usize {
    let body = if i == 5 || i == 199 { "{\"k\":\"ERR\"}\n" } else { "{}\n" };
    let rel = format!("warm/f{i:03}.json");
    fs::write(t.0.join(&rel), body)?;
    let _ = s.get_diagnostics(Some(rel.as_ref()))?;
  }
  let t0 = Instant::now();
  let (rep, is_dir) = s.get_diagnostics(Some("warm".as_ref()))?;
  assert!(is_dir && rep.checked_files == 300 && rep.error_count == 2 && t0.elapsed() < Duration::from_millis(800));

  fs::write(t.0.join("evictor.json"), format!("{{\"p\":\"{}\"}}\n", "z".repeat(8150)))?;
  let _ = s.get_diagnostics(Some("evictor.json".as_ref()))?;
  assert!(s.unleased_overlay_bytes() <= 8192);
  s.shutdown();
  let closed = evs.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|(m, _, _)| m == "textDocument/didClose").count();
  assert!(closed > 260, "expected >260 didClose frames drained, got {closed}");
  Ok(())
}

#[test]
fn perf_oversize_overlay_zero_open_leak_and_fast_set_workspace() -> R {
  let (evs1, t): (EvLog, _) = (Arc::new(Mutex::new(Vec::new())), Tmp::new("pf")?);
  let pad = "p".repeat(220);
  fs::write(t.0.join("o0.json"), format!("{{\"k\":\"ERR\",\"p\":\"{pad}\"}}\n"))?;
  fs::write(t.0.join("o1.json"), format!("{{\"k\":\"ok\",\"p\":\"{pad}\"}}\n"))?;
  let s1 = ws_s(&t.0, mk_lsp(false, Some(Arc::clone(&evs1)), false, false), 64)?;
  assert_eq!(s1.get_diagnostics(Some("o0.json".as_ref()))?.0.error_count, 1);
  assert_eq!(s1.get_diagnostics(Some("o1.json".as_ref()))?.0.error_count, 0);
  assert_eq!(s1.unleased_overlay_bytes(), 0);
  s1.shutdown();
  let mut open1 = std::collections::HashSet::new();
  for (m, _, u) in evs1.lock().unwrap_or_else(PoisonError::into_inner).iter() {
    if m == "textDocument/didOpen" { open1.insert(u.clone()); } else if m == "textDocument/didClose" { open1.remove(u); }
  }
  assert!(open1.is_empty(), "untracked open URIs leaked when file > overlay_cap: {open1:?}");

  let (evs2, cdir): (EvLog, _) = (Arc::new(Mutex::new(Vec::new())), t.0.join("chunked"));
  fs::create_dir_all(&cdir)?;
  let s2 = ws_s(&t.0, mk_lsp(false, Some(Arc::clone(&evs2)), false, false), 900)?;
  for i in 0..70usize {
    let rel = format!("chunked/w{i:02}.json");
    fs::write(t.0.join(&rel), "{}\n")?;
    let _ = s2.get_diagnostics(Some(rel.as_ref()))?;
  }
  for i in 0..70usize {
    let tag = if i == 3 || i == 40 || i == 68 { "ERR" } else { "ok" };
    fs::write(cdir.join(format!("w{i:02}.json")), format!("{{\"t\":\"{tag}\",\"p\":\"{pad}\"}}\n"))?;
  }
  let (rep, is_dir) = s2.get_diagnostics(Some("chunked".as_ref()))?;
  assert!(is_dir && rep.checked_files == 70 && rep.error_count == 3 && s2.unleased_overlay_bytes() <= 900);
  s2.shutdown();
  let mut open2 = std::collections::HashSet::new();
  for (m, _, u) in evs2.lock().unwrap_or_else(PoisonError::into_inner).iter() {
    if m == "textDocument/didOpen" { open2.insert(u.clone()); } else if m == "textDocument/didClose" { open2.remove(u); }
  }
  assert!(open2.len() <= 3, "chunked warm eviction leaked open URIs: {}", open2.len());

  let (ws_a, ws_b) = (t.0.join("ws_a"), t.0.join("ws_b"));
  fs::create_dir_all(&ws_a)?; fs::create_dir_all(ws_b.join("sub"))?;
  for i in 0..110usize {
    fs::write(ws_b.join(format!("f{i}.json")), "{}\n")?;
    fs::write(ws_b.join("sub").join(format!("c{i}.jsonc")), "{}\n")?;
    fs::write(ws_b.join(format!("x{i}.xml")), "<r/>\n")?;
  }
  let sw_sess = WorkspaceSession::new(AllowedRoots::new([&ws_a, &ws_b])?, &ws_a)?;
  let t0 = Instant::now();
  let sum = sw_sess.set_workspace(&ws_b)?;
  let elapsed = t0.elapsed();
  assert!(elapsed < Duration::from_millis(500), "set_workspace on 330 files took {elapsed:?}");
  assert_eq!(sum.detected_languages, vec!["json", "jsonc", "xml"]);
  Ok(())
}
