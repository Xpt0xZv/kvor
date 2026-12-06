#![forbid(unsafe_code)]
use kvor_lsp::{BatchDoc, CircuitBreaker, DocVersion, LspError, LspServerHandle, LspSpawnConfig, SCRUB_ENV, TextBuffer};
use std::{fs, path::PathBuf, process::Command, sync::{Arc, Mutex, PoisonError}, time::{Duration, Instant}};

const M: &str = r##"
use std::{fs, io::{self, BufRead, BufReader, Write}, path::PathBuf, sync::mpsc, thread, time::{Duration, Instant}};
fn rd(r: &mut impl BufRead) -> Option<String> {
  let mut n = 0usize;
  loop {
    let mut l = String::new();
    if r.read_line(&mut l).ok()? == 0 { return None; }
    if l.trim().is_empty() { break; }
    if let Some(v) = l.trim().strip_prefix("Content-Length:") { n = v.trim().parse().ok()?; }
  }
  let mut b = vec![0u8; n]; r.read_exact(&mut b).ok()?; String::from_utf8(b).ok()
}
fn wr(w: &mut impl Write, s: &str) { let _ = write!(w, "Content-Length: {}\r\n\r\n{s}", s.len()); let _ = w.flush(); }
fn ok(w: &mut impl Write, m: &str, r: &str) {
  let id: u64 = m.find("\"id\":").and_then(|p| m[p+5..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()).unwrap_or(1);
  wr(w, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{r}}}"));
}
fn main() {
  let (mut si, mut so, c8) = (BufReader::new(io::stdin()), io::stdout(), r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#);
  let rng = r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}"#;
  match std::env::var("KVOR_MOCK_LSP_MODE").unwrap_or_default().as_str() {
    "crash" => { let _ = writeln!(io::stderr(), "boom"); std::process::exit(1); }
    "stall" => { let (_t, rx) = mpsc::channel::<()>(); let _ = rx.recv(); }
    "stall_ready" => { ok(&mut so, &rd(&mut si).unwrap_or_default(), c8); let (_t, rx) = mpsc::channel::<()>(); let _ = rx.recv(); }
    "oversize" => { let _ = so.write_all(b"Content-Length: 99999999999\r\n\r\n"); let _ = so.flush(); let (_t, rx) = mpsc::channel::<()>(); let _ = rx.recv(); }
    "env_echo" => {
      let ks: Vec<String> = std::env::var("KVOR_SCRUB_LIST").unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect();
      let lk: Vec<_> = std::env::vars().filter(|(k,_)| ks.iter().any(|s| k.eq_ignore_ascii_case(s))).map(|(k,_)| k).collect();
      let msg = if lk.is_empty() { format!("CLEAN:{}", std::env::var("KVOR_SAFE").unwrap_or_default()) } else { format!("LEAK:{}", lk.join(",")) };
      ok(&mut so, &rd(&mut si).unwrap_or_default(), c8); let _ = rd(&mut si); let _ = rd(&mut si);
      ok(&mut so, &rd(&mut si).unwrap_or_default(), &format!(r#"{{"kind":"full","resultId":"r1","items":[{{"range":{rng},"severity":1,"message":"{msg}"}}]}}"#));
      if !rd(&mut si).unwrap_or_default().contains("\"textDocument/didClose\"") { std::process::exit(6); }
      if !rd(&mut si).unwrap_or_default().contains("\"textDocument/didOpen\"") { std::process::exit(7); }
      let d2 = rd(&mut si).unwrap_or_default();
      if d2.contains("previousResultId") { std::process::exit(5); }
      ok(&mut so, &d2, &format!(r#"{{"kind":"full","items":[{{"range":{rng},"severity":1,"message":"REOPENED"}}]}}"#));
      if let Some(sd) = rd(&mut si) { ok(&mut so, &sd, "null"); }
    }
    "barrier_race" => {
      let (gd, i) = (PathBuf::from(std::env::args().nth(1).unwrap_or_default()), rd(&mut si).unwrap_or_default());
      let _ = fs::write(gd.join("ready"), b"1");
      let dl = Instant::now() + Duration::from_secs(3);
      while !gd.join("go").exists() { if Instant::now() >= dl { std::process::exit(8); } thread::yield_now(); }
      ok(&mut so, &i, c8);
      if !rd(&mut si).unwrap_or_default().contains("\"method\":\"initialized\"") { std::process::exit(9); }
      while let Some(m) = rd(&mut si) {
        if m.contains("\"textDocument/diagnostic\"") { ok(&mut so, &m, r#"{"kind":"full","items":[]}"#); }
        else if m.contains("\"shutdown\"") { ok(&mut so, &m, "null"); break; }
      }
    }
    "push_ooo" => {
      ok(&mut so, &rd(&mut si).unwrap_or_default(), r#"{"capabilities":{"positionEncoding":"utf-16"}}"#);
      let _ = rd(&mut si); let _ = rd(&mut si);
      wr(&mut so, &format!(r#"{{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"file:///w/a.json","version":2,"diagnostics":[{{"range":{rng},"severity":1,"message":"v2_err"}}]}}}}"#));
      wr(&mut so, r#"{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":"file:///w/a.json","version":1,"diagnostics":[]}}"#);
      if !rd(&mut si).unwrap_or_default().contains("\"textDocument/didClose\"") { std::process::exit(6); }
      if let Some(sd) = rd(&mut si) { ok(&mut so, &sd, "null"); }
    }
    _ => {}
  }
}
"##;

fn mb() -> Result<PathBuf, Box<dyn std::error::Error>> {
  static B: Mutex<Option<PathBuf>> = Mutex::new(None);
  let mut g = B.lock().unwrap_or_else(PoisonError::into_inner);
  if let Some(p) = &*g { return Ok(p.clone()); }
  if let Ok(p) = std::env::var("KVOR_MOCK_BIN") { let p = PathBuf::from(p); *g = Some(p.clone()); return Ok(p); }
  let d = std::env::temp_dir().join(format!("kv-m3-{}", std::process::id())); fs::create_dir_all(&d)?;
  let (s, e) = (d.join("m.rs"), d.join(if cfg!(windows) { "m.exe" } else { "m" })); fs::write(&s, M)?;
  if !Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).arg(&s).arg("-o").arg(&e).status()?.success() { return Err("rustc".into()); }
  *g = Some(e.clone()); Ok(e)
}
fn sp(a: Vec<String>, init_ms: u64, rpc_ms: u64) -> Result<LspServerHandle, Box<dyn std::error::Error>> {
  let mut c = LspSpawnConfig::new("m", mb()?, a, "file:///w", std::env::temp_dir());
  c.init_timeout = Duration::from_millis(init_ms); c.rpc_timeout = Duration::from_millis(rpc_ms); Ok(LspServerHandle::spawn(c)?)
}
fn sub(tf: &str, m: &str) -> Result<(), Box<dyn std::error::Error>> {
  let mut c = Command::new(std::env::current_exe()?);
  c.args(["--exact", tf, "--nocapture"]).env("KVOR_CHILD", "1").env("KVOR_MOCK_BIN", mb()?).env("KVOR_MOCK_LSP_MODE", m).env("KVOR_SAFE", "ok").env("KVOR_SCRUB_LIST", SCRUB_ENV.join(","));
  for &s in SCRUB_ENV { c.env(s, "dummy-redacted-value"); }
  let o = c.output()?; assert!(o.status.success(), "{m}: {}", String::from_utf8_lossy(&o.stderr)); Ok(())
}

#[test]
fn env_scrub_close_eviction_oversize_stall_and_barrier() -> Result<(), Box<dyn std::error::Error>> {
  if std::env::var("KVOR_CHILD").is_err() {
    for m in ["env_echo", "oversize", "stall", "stall_ready", "barrier_race"] { sub("env_scrub_close_eviction_oversize_stall_and_barrier", m)?; }
    return Ok(());
  }
  match std::env::var("KVOR_MOCK_LSP_MODE")?.as_str() {
    "env_echo" => {
      let mut h = sp(Vec::new(), 3000, 3000)?;
      let buf = TextBuffer::new("{}\n");
      let (_, d1) = h.check_document("file:///w/a.json", "json", DocVersion::INITIAL, &buf)?;
      h.close_document("file:///w/a.json")?;
      h.close_document("file:///w/a.json")?;
      assert_eq!(d1.first().map(|x| x.message.as_str()), Some("CLEAN:ok"));
      let (_, d2) = h.check_document("file:///w/a.json", "json", DocVersion::INITIAL, &buf)?;
      assert_eq!(d2.first().map(|x| x.message.as_str()), Some("REOPENED"));
      h.shutdown();
    }
    "oversize" => assert!(matches!(sp(Vec::new(), 3000, 3000)?.ensure_initialized(), Err(LspError::ServerClosed(_)))),
    "stall" => { let (t0, h) = (Instant::now(), sp(Vec::new(), 150, 150)?); assert!(matches!(h.ensure_initialized(), Err(LspError::Timeout("initialize")))); drop(h); assert!(t0.elapsed() < Duration::from_millis(2500)); }
    "stall_ready" => {
      let h = sp(Vec::new(), 3000, 15)?;
      let _ = h.ensure_initialized()?;
      let payload = TextBuffer::from_string(format!("{{\"k\":\"{}\"}}\n", "x".repeat(8192)));
      let uris: Vec<String> = (0..64).map(|i| format!("file:///w/s{i}.json")).collect();
      let batch: Vec<BatchDoc<'_>> = uris.iter().map(|u| (u.as_str(), "json", DocVersion::INITIAL, &payload)).collect();
      let (mut calls, mut hit_full) = (0usize, false);
      for _ in 0..8 {
        calls += batch.len() * 2;
        if matches!(h.check_documents_batch(&batch), Err(LspError::OutboundQueueFull)) { hit_full = true; break; }
      }
      assert!(calls > 260 && hit_full, "calls={calls} hit_full={hit_full}");
      let td = Instant::now();
      drop(h);
      assert!(td.elapsed() < Duration::from_millis(2500), "saturated drop took {:?}", td.elapsed());
    }
    "barrier_race" => {
      let gd = std::env::temp_dir().join(format!("kv-g-{}", std::process::id())); let _ = fs::remove_dir_all(&gd); fs::create_dir_all(&gd)?;
      let mut h = sp(vec![gd.display().to_string()], 3000, 3000)?;
      std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
        let ws: Vec<_> = (0..4).map(|i| { let hr = &h; s.spawn(move || hr.check_document(&format!("file:///w/{i}.json"), "json", DocVersion::INITIAL, &TextBuffer::new("{}\n"))) }).collect();
        let dl = Instant::now() + Duration::from_secs(3);
        while !gd.join("ready").exists() { if Instant::now() >= dl { return Err("to".into()); } std::thread::yield_now(); }
        fs::write(gd.join("go"), b"1")?;
        for w in ws { assert_eq!(w.join().map_err(|_| "p")??.1.len(), 0); }
        Ok(())
      })?;
      h.shutdown(); let _ = fs::remove_dir_all(&gd);
    }
    _ => {}
  }
  Ok(())
}

#[test]
fn push_out_of_order_versions_preserve_latest() -> Result<(), Box<dyn std::error::Error>> {
  if std::env::var("KVOR_CHILD").is_err() { return sub("push_out_of_order_versions_preserve_latest", "push_ooo"); }
  let mut h = sp(Vec::new(), 3000, 3000)?;
  let (_, d) = h.check_document("file:///w/a.json", "json", DocVersion::INITIAL.next(), &TextBuffer::new("{}\n"))?;
  h.close_document("file:///w/a.json")?;
  assert_eq!(d.first().map(|x| x.message.as_str()), Some("v2_err"));
  h.shutdown(); Ok(())
}

#[test]
fn fast_crash_loop_trips_circuit_breaker() -> Result<(), Box<dyn std::error::Error>> {
  if std::env::var("KVOR_CHILD").is_err() { return sub("fast_crash_loop_trips_circuit_breaker", "crash"); }
  let (exe, cb) = (mb()?, Arc::new(Mutex::new(CircuitBreaker::default())));
  for _ in 0..4 {
    let mut c = LspSpawnConfig::new("c", exe.clone(), Vec::new(), "file:///w", std::env::temp_dir());
    c.circuit_breaker = Arc::clone(&cb); assert!(LspServerHandle::spawn(c)?.ensure_initialized().is_err());
  }
  let mut c5 = LspSpawnConfig::new("c", exe, Vec::new(), "file:///w", std::env::temp_dir());
  c5.circuit_breaker = cb; assert!(matches!(LspServerHandle::spawn(c5), Err(LspError::CircuitOpen(_)))); Ok(())
}
