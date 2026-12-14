#![forbid(unsafe_code)]

use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_ok};
use kvor_lsp::{
  COLD_START_GRACE, LspPosition, LspServerHandle, LspSpawnConfig, MAX_PROGRESS_TOKEN_BYTES,
  MAX_PROGRESS_TOKENS, PROGRESS_CREATE_GRACE,
};
use std::collections::VecDeque;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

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

struct CloseOnDrop(MemPipe, MemPipe);
impl Drop for CloseOnDrop {
  fn drop(&mut self) {
    self.0.close();
    self.1.close();
  }
}

/// Sends a dummy `workspace/configuration` RPC and waits for its response so the caller knows
/// `r_loop` has synchronously processed all earlier notifications on the stream.
fn sync_reader_barrier(
  sw: &mut BufWriter<MemPipe>,
  rd: &mut dyn FnMut() -> Result<JsonValue, FrameError>,
  wb: &mut Vec<u8>,
  rpc_id: u64,
) -> Result<(), FrameError> {
  write_content_length_frame(
    sw,
    &rpc_request(rpc_id, "workspace/configuration", obj([("items", JsonValue::Array(Vec::new()))])),
    wb,
  )?;
  let rep = rd()?;
  assert_eq!(rep.get("id").and_then(JsonValue::as_u64), Some(rpc_id));
  Ok(())
}

fn spawn_multi_token_server(
  c2s: MemPipe,
  s2c: MemPipe,
  evt_tx: mpsc::SyncSender<u8>,
  cmd_rx: mpsc::Receiver<u8>,
  long_tok: String,
) -> thread::JoinHandle<Result<(), FrameError>> {
  let (mut sr, mut sw, sc) = (BufReader::new(c2s), BufWriter::new(s2c.clone()), s2c);
  thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let init = rd()?;
    let wd_cap = init
      .get("params")
      .and_then(|p| p.get("capabilities"))
      .and_then(|c| c.get("window"))
      .and_then(|w| w.get("workDoneProgress"))
      .and_then(JsonValue::as_bool);
    assert_eq!(wd_cap, Some(true));
    write_content_length_frame(
      &mut sw,
      &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8"}}}"#)?,
      &mut wb,
    )?;
    let _initialized = rd()?;

    for bad_tok in [JsonValue::Null, JsonValue::Bool(true), obj([("k", "v".into())]), JsonValue::Array(vec![1.into()])] {
      write_content_length_frame(
        &mut sw,
        &rpc_notification("$/progress", obj([("token", bad_tok), ("value", obj([("kind", "begin".into())]))])),
        &mut wb,
      )?;
    }
    write_content_length_frame(
      &mut sw,
      &rpc_notification("$/progress", obj([("token", "ignored".into()), ("value", obj([("kind", "bogus".into())]))])),
      &mut wb,
    )?;

    write_content_length_frame(&mut sw, &rpc_request(10, "window/workDoneProgress/create", obj([("token", long_tok.as_str().into())])), &mut wb)?;
    let _rep = rd()?;
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", long_tok.as_str().into()), ("value", obj([("kind", "begin".into())]))])), &mut wb)?;
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", 0.into()), ("value", obj([("kind", "begin".into())]))])), &mut wb)?;
    write_content_length_frame(&mut sw, &rpc_request(11, "window/workDoneProgress/create", obj([("token", 0.into())])), &mut wb)?;
    let _rep2 = rd()?;
    sync_reader_barrier(&mut sw, &mut rd, &mut wb, 100)?;
    let _ = evt_tx.send(1);

    let _ = cmd_rx.recv();
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", 0.into()), ("value", obj([("kind", "end".into())]))])), &mut wb)?;
    sync_reader_barrier(&mut sw, &mut rd, &mut wb, 101)?;
    let _ = evt_tx.send(2);

    let _ = cmd_rx.recv();
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", long_tok.as_str().into()), ("value", obj([("kind", "report".into())]))])), &mut wb)?;
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", long_tok.as_str().into()), ("value", obj([("kind", "end".into())]))])), &mut wb)?;

    if let Ok(sd) = rd() {
      let _ = write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb);
    }
    let _ = read_content_length_frame(&mut sr, &mut rb);
    sc.close();
    Ok(())
  })
}

#[test]
fn progress_multi_token_utf8_truncation_and_bad_tokens() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let _close = CloseOnDrop(c2s.clone(), s2c.clone());
  let (evt_tx, evt_rx) = mpsc::sync_channel::<u8>(8);
  let (cmd_tx, cmd_rx) = mpsc::sync_channel::<u8>(8);
  let long_tok = format!("🦀{}", "é".repeat(80));
  assert!(long_tok.len() > MAX_PROGRESS_TOKEN_BYTES);
  let srv = spawn_multi_token_server(c2s.clone(), s2c.clone(), evt_tx, cmd_rx, long_tok);

  let h = LspServerHandle::from_io(
    LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;
  let _ = h.ensure_initialized()?;

  assert_eq!(evt_rx.recv_timeout(Duration::from_secs(2))?, 1);
  assert!(h.has_active_progress());

  // End token 0; long_tok remains active so wait_ready(40ms) must return true (still indexing).
  let _ = cmd_tx.send(1);
  assert_eq!(evt_rx.recv_timeout(Duration::from_secs(2))?, 2);
  assert!(h.wait_ready(Duration::from_millis(40), COLD_START_GRACE));
  assert!(h.has_active_progress());

  // Two concurrent waiters must both wake immediately when long_tok ends.
  let h_arc = Arc::new(h);
  let t0 = Instant::now();
  thread::scope(|sc| {
    let a = Arc::clone(&h_arc);
    let b = Arc::clone(&h_arc);
    let tx = cmd_tx.clone();
    let j1 = sc.spawn(move || a.wait_ready(Duration::from_millis(2000), Duration::ZERO));
    let j2 = sc.spawn(move || b.wait_ready(Duration::from_millis(2000), Duration::ZERO));
    let _ = tx.send(2);
    assert_eq!(j1.join().ok(), Some(false));
    assert_eq!(j2.join().ok(), Some(false));
  });
  assert!(t0.elapsed() < Duration::from_millis(800), "elapsed={:?}", t0.elapsed());
  assert!(!h_arc.has_active_progress());
  assert!(h_arc.has_completed_initial_wait());

  let mut h = Arc::try_unwrap(h_arc).map_err(|_| "arc unwrap")?;
  h.shutdown();
  c2s.close();
  let _ = srv.join();
  Ok(())
}

#[test]
fn progress_cold_start_grace_and_rpc_completion_shortcircuit() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let _close = CloseOnDrop(c2s.clone(), s2c.clone());
  let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());

  let srv = thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let _init = rd()?;
    write_content_length_frame(
      &mut sw,
      &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true}}}"#)?,
      &mut wb,
    )?;
    let _initialized = rd()?;
    while let Ok(msg) = rd() {
      let meth = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
      if let Some(id) = msg.get("id").cloned() {
        let res = match meth {
          "textDocument/hover" => obj([("contents", "hi".into())]),
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
            break;
          }
          _ => JsonValue::Null,
        };
        write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb)?;
      }
    }
    sc.close();
    Ok(())
  });

  let mut h = LspServerHandle::from_io(
    LspSpawnConfig::new("ty", PathBuf::from("/ty"), Vec::new(), "file:///w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;
  let _ = h.ensure_initialized()?;

  // Short budget inside cold grace finishes within budget; full grace waits up to cold_grace.
  let long_grace = Duration::from_millis(400);
  let t0 = Instant::now();
  assert!(!h.wait_ready(Duration::from_millis(20), long_grace));
  assert!(t0.elapsed() < Duration::from_millis(200));

  // Once a non-init RPC completes, subsequent wait_ready short-circuits immediately even inside long_grace.
  let _ = h.hover("file:///w/a.py", LspPosition { line: 0, character: 0 })?;
  let t1 = Instant::now();
  assert!(!h.wait_ready(Duration::from_millis(1500), long_grace));
  assert!(t1.elapsed() < Duration::from_millis(80), "post-rpc wait={:?}", t1.elapsed());

  h.shutdown();
  c2s.close();
  let _ = srv.join();
  Ok(())
}

#[test]
fn progress_create_grace_and_zero_budget_with_active_token() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let _close = CloseOnDrop(c2s.clone(), s2c.clone());
  let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
  let (evt_tx, evt_rx) = mpsc::sync_channel::<u8>(2);

  let srv = thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let _init = rd()?;
    write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#)?, &mut wb)?;
    let _initialized = rd()?;
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "stuck".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb)?;
    sync_reader_barrier(&mut sw, &mut rd, &mut wb, 200)?;
    let _ = evt_tx.send(1);
    if let Ok(sd) = rd() {
      let _ = write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb);
    }
    let _ = read_content_length_frame(&mut sr, &mut rb);
    sc.close();
    Ok(())
  });

  let mut h = LspServerHandle::from_io(
    LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;
  let _ = h.ensure_initialized()?;
  assert_eq!(evt_rx.recv_timeout(Duration::from_secs(2))?, 1);
  assert!(h.has_active_progress());

  let t0 = Instant::now();
  assert!(h.wait_ready(Duration::ZERO, COLD_START_GRACE));
  assert!(t0.elapsed() < Duration::from_millis(50));
  assert_eq!(MAX_PROGRESS_TOKENS, 64);
  assert_eq!(PROGRESS_CREATE_GRACE, Duration::from_millis(250));
  h.shutdown();
  c2s.close();
  let _ = srv.join();
  Ok(())
}

#[test]
fn progress_crash_mid_wait_wakes_immediately() -> Result<(), Box<dyn std::error::Error>> {
  let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
  let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
  let (ready_tx, ready_rx) = mpsc::sync_channel::<u8>(2);
  let (kill_tx, kill_rx) = mpsc::sync_channel::<u8>(2);

  let srv = thread::spawn(move || -> Result<(), FrameError> {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
    let _init = rd()?;
    write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#)?, &mut wb)?;
    let _initialized = rd()?;
    write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "crash-tok".into()), ("value", obj([("kind", "begin".into())]))])), &mut wb)?;
    sync_reader_barrier(&mut sw, &mut rd, &mut wb, 300)?;
    let _ = ready_tx.send(1);
    let _ = kill_rx.recv();
    drop(sw);
    sc.close();
    Ok(())
  });

  let mut h = LspServerHandle::from_io(
    LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")),
    s2c,
    c2s.clone(),
  )?;
  let _ = h.ensure_initialized()?;
  assert_eq!(ready_rx.recv_timeout(Duration::from_secs(2))?, 1);
  let t0 = Instant::now();
  let still = thread::scope(|s| {
    let hr = &h;
    let j = s.spawn(move || hr.wait_ready(Duration::from_millis(3000), COLD_START_GRACE));
    let _ = kill_tx.send(1);
    j.join().unwrap_or(true)
  });
  assert!(!still, "closed handle must return false from wait_ready");
  assert!(t0.elapsed() < Duration::from_millis(800), "crash wakeup took {:?}", t0.elapsed());
  assert!(h.is_closed());
  assert!(!h.has_active_progress());
  h.shutdown();
  c2s.close();
  let _ = srv.join();
  Ok(())
}
