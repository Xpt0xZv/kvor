use crate::position::{DocVersion, LspPosition, LspRange, PositionEncoding, TextBuffer};
use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_err, rpc_response_ok, to_json_string};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const SCRUB_ENV: &[&str] = &[
  "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
  "GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN", "KVOR_MCP_TOKEN", "NPM_TOKEN", "PYPI_TOKEN", "CARGO_REGISTRY_TOKEN",
];

const BATCH_CAP: usize = 64;
const PUSH_MAP_CAP: usize = 4096;
const PUSH_QUIET: Duration = Duration::from_millis(25);
const PUSH_IDLE: Duration = Duration::from_millis(150);
const PUSH_MAX: Duration = Duration::from_millis(2500);

pub type BatchDoc<'a> = (&'a str, &'a str, DocVersion, &'a TextBuffer);

pub fn scrub_command_env(cmd: &mut Command) {
  for &v in SCRUB_ENV { cmd.env_remove(v); }
  for (k, _) in std::env::vars_os() {
    if k.to_str().is_some_and(|s| SCRUB_ENV.iter().any(|x| s.eq_ignore_ascii_case(x))) { cmd.env_remove(&k); }
  }
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }
fn spawn_t(n: &str, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, LspError> {
  thread::Builder::new().name(n.into()).stack_size(512 * 1024).spawn(f).map_err(LspError::SpawnFailed)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ServerCapabilities { pub position_encoding: PositionEncoding, pub diagnostic_provider: bool }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawLspDiagnostic { pub range: LspRange, pub severity: u8, pub code: Option<String>, pub source: Option<String>, pub message: String }

#[derive(Clone, Debug)]
pub struct LspSpawnConfig {
  pub server_name: String, pub executable: PathBuf, pub args: Vec<String>,
  pub root_uri: String, pub workspace_dir: PathBuf, pub init_timeout: Duration,
  pub rpc_timeout: Duration, pub circuit_breaker: Arc<Mutex<CircuitBreaker>>,
}
impl LspSpawnConfig {
  #[must_use]
  pub fn new(name: impl Into<String>, exe: PathBuf, args: Vec<String>, root_uri: impl Into<String>, ws: PathBuf) -> Self {
    Self { server_name: name.into(), executable: exe, args, root_uri: root_uri.into(), workspace_dir: ws, init_timeout: Duration::from_secs(20), rpc_timeout: Duration::from_secs(5), circuit_breaker: Arc::new(Mutex::new(CircuitBreaker::default())) }
  }
}

#[derive(Debug, Default)]
pub struct CircuitBreaker { crashes: VecDeque<Instant>, open_until: Option<Instant> }
impl CircuitBreaker {
  /// # Errors
  /// Returns remaining cooldown when open.
  pub fn check(&mut self, now: Instant) -> Result<(), Duration> {
    if let Some(u) = self.open_until { if now < u { return Err(u.saturating_duration_since(now)); } self.open_until = None; }
    Ok(())
  }
  pub fn record_crash(&mut self, now: Instant) -> bool {
    while self.crashes.front().is_some_and(|&t| now.saturating_duration_since(t) > Duration::from_secs(60)) { self.crashes.pop_front(); }
    self.crashes.push_back(now);
    if self.crashes.len() > 3 { self.open_until = Some(now + Duration::from_secs(60)); true } else { false }
  }
}

#[derive(Debug)]
pub enum LspError {
  InvalidExecutable(PathBuf), SpawnFailed(std::io::Error), CircuitOpen(u128),
  OutboundQueueFull, ServerClosed(String), Timeout(&'static str), RpcError(i64, String), Protocol(&'static str),
}
impl fmt::Display for LspError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidExecutable(_) => f.write_str("invalid or unsafe LSP executable"),
      Self::SpawnFailed(e) => write!(f, "failed to spawn LSP process: {}", e.kind()),
      Self::CircuitOpen(ms) => write!(f, "LSP crash circuit breaker open ({ms} ms remaining)"),
      Self::OutboundQueueFull => f.write_str("LSP outbound queue full"),
      Self::ServerClosed(_) => f.write_str("LSP server closed unexpectedly"),
      Self::Timeout(m) => write!(f, "LSP request `{m}` timed out"),
      Self::RpcError(code, _) => write!(f, "LSP JSON-RPC error ({code})"),
      Self::Protocol(p) => write!(f, "LSP protocol error: {p}"),
    }
  }
}
impl std::error::Error for LspError {}

#[derive(Clone, Debug)] enum State { Cold, Init, Ready(ServerCapabilities), Closed(String) }
type PushEntry = (u64, Option<i32>, Vec<RawLspDiagnostic>, Instant);
type PushState = (HashMap<String, PushEntry>, bool);

struct Shared {
  state: (Mutex<State>, Condvar), pending: Mutex<HashMap<u64, SyncSender<Result<JsonValue, LspError>>>>,
  push: (Mutex<PushState>, Condvar), pull: Mutex<HashMap<String, (String, Vec<RawLspDiagnostic>)>>,
  open: Mutex<HashSet<String>>, err: Mutex<(VecDeque<String>, usize)>,
  cb: Arc<Mutex<CircuitBreaker>>, stopping: AtomicBool, w_close: AtomicBool, w_abort: AtomicBool, crashed: AtomicBool,
}
impl Shared {
  fn closed(&self) -> LspError { LspError::ServerClosed(lk(&self.err).0.iter().cloned().collect::<Vec<_>>().join("\n")) }
  fn dead(&self, why: &str) {
    if !self.stopping.load(Ordering::SeqCst) && !self.crashed.swap(true, Ordering::SeqCst) {
      lk(&self.cb).record_crash(Instant::now());
    }
    let LspError::ServerClosed(t) = self.closed() else { return };
    *lk(&self.state.0) = State::Closed(if t.is_empty() { why.into() } else { format!("{why}: {t}") });
    self.state.1.notify_all(); lk(&self.push.0).1 = true; self.push.1.notify_all();
    for (_, tx) in std::mem::take(&mut *lk(&self.pending)) { let _ = tx.try_send(Err(LspError::ServerClosed(t.clone()))); }
  }
}

pub struct LspServerHandle {
  cfg: LspSpawnConfig, next_id: AtomicU64, w_tx: Option<SyncSender<Option<JsonValue>>>, s_tx: SyncSender<(bool, SyncSender<()>)>,
  sh: Arc<Shared>, stopped: AtomicBool, sup_join: Option<JoinHandle<()>>, joins: Vec<JoinHandle<()>>,
}

impl LspServerHandle {
  /// # Errors
  /// Returns [`LspError`] if circuit is open, executable is unsafe, or OS spawn fails.
  pub fn spawn(cfg: LspSpawnConfig) -> Result<Self, LspError> {
    if let Err(r) = lk(&cfg.circuit_breaker).check(Instant::now()) { return Err(LspError::CircuitOpen(r.as_millis())); }
    if !valid_exe(&cfg.executable) { return Err(LspError::InvalidExecutable(cfg.executable)); }
    let mut cmd = Command::new(&cfg.executable);
    cmd.args(&cfg.args).current_dir(&cfg.workspace_dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    scrub_command_env(&mut cmd);
    let mut ch = cmd.spawn().map_err(LspError::SpawnFailed)?;
    let (Some(si), Some(so), Some(se)) = (ch.stdin.take(), ch.stdout.take(), ch.stderr.take()) else {
      let _ = ch.kill(); let _ = ch.wait(); return Err(LspError::Protocol("missing stdio"));
    };
    Self::start(cfg, so, si, Some(se), Some(ch))
  }

  fn start<R: Read + Send + 'static, W: Write + Send + 'static>(cfg: LspSpawnConfig, r: R, w: W, se: Option<ChildStderr>, ch: Option<Child>) -> Result<Self, LspError> {
    let ((w_tx, w_rx), (s_tx, s_rx)) = (mpsc::sync_channel(256), mpsc::sync_channel(16));
    let sh = Arc::new(Shared {
      state: (Mutex::new(State::Cold), Condvar::new()), pending: Mutex::new(HashMap::new()),
      push: (Mutex::new((HashMap::new(), false)), Condvar::new()), pull: Mutex::new(HashMap::new()),
      open: Mutex::new(HashSet::new()), err: Mutex::new((VecDeque::new(), 0)),
      cb: Arc::clone(&cfg.circuit_breaker), stopping: AtomicBool::new(false),
      w_close: AtomicBool::new(false), w_abort: AtomicBool::new(false), crashed: AtomicBool::new(false),
    });
    let mut joins = vec![
      spawn_t("lsp-w", { let s = Arc::clone(&sh); move || w_loop(w, &w_rx, &s) })?,
      spawn_t("lsp-r", { let (s, tx) = (Arc::clone(&sh), w_tx.clone()); move || r_loop(r, &tx, &s) })?,
    ];
    if let Some(ep) = se { joins.push(spawn_t("lsp-e", { let s = Arc::clone(&sh); move || e_loop(ep, &s) })?); }
    let sup_join = match ch {
      Some(c) => Some(spawn_t("lsp-s", { let s = Arc::clone(&sh); move || s_loop(c, &s_rx, &s) })?),
      None => None,
    };
    Ok(Self { cfg, next_id: AtomicU64::new(1), w_tx: Some(w_tx), s_tx, sh, stopped: AtomicBool::new(false), sup_join, joins })
  }

  /// # Errors
  /// Returns [`LspError`] on handshake timeout, crash, or RPC error.
  pub fn ensure_initialized(&self) -> Result<ServerCapabilities, LspError> {
    {
      let (lock, cvar) = &self.sh.state;
      let mut st = lk(lock);
      match &*st {
        State::Ready(c) => return Ok(*c),
        State::Closed(d) => return Err(LspError::ServerClosed(d.clone())),
        State::Init => {
          let (g, tr) = cvar.wait_timeout_while(st, self.cfg.init_timeout, |s| matches!(s, State::Init)).unwrap_or_else(PoisonError::into_inner);
          return match &*g { State::Ready(c) => Ok(*c), State::Init if tr.timed_out() => Err(LspError::Timeout("initialize")), _ => Err(self.sh.closed()) };
        }
        State::Cold => *st = State::Init,
      }
    }
    let cc = parse_json(r#"{"general":{"positionEncodings":["utf-8","utf-16"]},"textDocument":{"publishDiagnostics":{"versionSupport":true},"diagnostic":{"dynamicRegistration":false}}}"#).unwrap_or(JsonValue::Null);
    let res = self.req("initialize", obj([("processId", std::process::id().into()), ("rootUri", self.cfg.root_uri.as_str().into()), ("capabilities", cc)]), self.cfg.init_timeout).and_then(|v| {
      let c = v.get("capabilities");
      let enc = c.and_then(|x| x.get("positionEncoding")).and_then(JsonValue::as_str).map_or(PositionEncoding::Utf16, |e| if e.eq_ignore_ascii_case("utf-8") { PositionEncoding::Utf8 } else { PositionEncoding::Utf16 });
      let diag = c.and_then(|x| x.get("diagnosticProvider")).is_some_and(|x| !x.is_null() && x.as_bool() != Some(false));
      self.send(Some(rpc_notification("initialized", obj(Vec::<(&str, JsonValue)>::new()))))?;
      Ok(ServerCapabilities { position_encoding: enc, diagnostic_provider: diag })
    });
    let (lock, cvar) = &self.sh.state;
    match res {
      Ok(c) => { *lk(lock) = State::Ready(c); cvar.notify_all(); Ok(c) }
      Err(e) => { *lk(lock) = State::Closed(e.to_string()); cvar.notify_all(); Err(e) }
    }
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn check_document(&self, uri: &str, lang: &str, ver: DocVersion, buf: &TextBuffer) -> Result<(ServerCapabilities, Vec<RawLspDiagnostic>), LspError> {
    let (caps, mut batch) = self.check_documents_batch(&[(uri, lang, ver, buf)])?;
    Ok((caps, batch.pop().unwrap_or_default()))
  }

  /// Checks `docs` in bounded `<= 64`-file chunks, pipelining Pull RPCs or batching Push quiescence.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn check_documents_batch(&self, docs: &[BatchDoc<'_>]) -> Result<(ServerCapabilities, Vec<Vec<RawLspDiagnostic>>), LspError> {
    let caps = self.ensure_initialized()?;
    if docs.is_empty() { return Ok((caps, Vec::new())); }
    let mut out = Vec::with_capacity(docs.len());

    for chunk in docs.chunks(BATCH_CAP) {
      let keys: Vec<String> = chunk.iter().map(|(u, _, _, _)| norm_uri(u)).collect();
      let seqs: Vec<(String, u64, i32)> = {
        let pm = lk(&self.sh.push.0);
        chunk.iter().zip(&keys).map(|((_, _, ver, _), k)| (k.clone(), pm.0.get(k).map_or(0, |r| r.0), ver.get())).collect()
      };
      for ((uri, lang, ver, buf), key) in chunk.iter().zip(&keys) {
        let msg = if lk(&self.sh.open).insert(key.clone()) {
          rpc_notification("textDocument/didOpen", obj([("textDocument", obj([("uri", (*uri).into()), ("languageId", (*lang).into()), ("version", ver.get().into()), ("text", buf.as_str().into())]))]))
        } else {
          rpc_notification("textDocument/didChange", obj([("textDocument", obj([("uri", (*uri).into()), ("version", ver.get().into())])), ("contentChanges", JsonValue::Array(vec![obj([("text", buf.as_str().into())])]))]))
        };
        self.send(Some(msg))?;
      }
      if caps.diagnostic_provider {
        match self.pull_chunk(chunk, &keys) {
          Ok(mut d) => { out.append(&mut d); continue; }
          Err(LspError::RpcError(-32601, _)) => {}
          Err(e) => return Err(e),
        }
      }
      out.append(&mut self.wait_push_batch(&seqs)?);
    }
    Ok((caps, out))
  }

  /// Sends `textDocument/didClose` and evicts `uri` from `open`, `push`, and `pull` maps.
  ///
  /// # Errors
  /// Returns [`LspError`] if writing `didClose` fails.
  pub fn close_document(&self, uri: &str) -> Result<(), LspError> {
    let key = norm_uri(uri);
    let was_open = lk(&self.sh.open).remove(&key);
    lk(&self.sh.push.0).0.remove(&key);
    lk(&self.sh.pull).remove(&key);
    if was_open {
      self.send(Some(rpc_notification("textDocument/didClose", obj([("textDocument", obj([("uri", uri.into())]))]))))?;
    }
    Ok(())
  }

  pub fn shutdown(&mut self) {
    if self.stopped.swap(true, Ordering::SeqCst) { return; }
    self.sh.stopping.store(true, Ordering::SeqCst);
    let was_ready = matches!(&*lk(&self.sh.state.0), State::Ready(_));
    if was_ready {
      let _ = self.req("shutdown", JsonValue::Null, Duration::from_millis(300));
      let _ = self.send(Some(rpc_notification("exit", JsonValue::Null)));
    }
    self.sh.w_close.store(true, Ordering::SeqCst);
    if let Some(tx) = self.w_tx.take() {
      if matches!(tx.try_send(None), Err(TrySendError::Full(_))) {
        self.sh.w_abort.store(true, Ordering::SeqCst);
      }
      drop(tx);
    }
    let (tx, rx) = mpsc::sync_channel(1);
    if self.s_tx.try_send((was_ready, tx)).is_ok() { let _ = rx.recv_timeout(Duration::from_millis(800)); }
    if let Some(sh) = self.sup_join.take() { let _ = sh.join(); }
    for h in self.joins.drain(..) { let _ = h.join(); }
  }

  fn req(&self, m: &'static str, p: JsonValue, timeout: Duration) -> Result<JsonValue, LspError> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel(1);
    lk(&self.sh.pending).insert(id, tx);
    if let Err(e) = self.send(Some(rpc_request(id, m, p))) { lk(&self.sh.pending).remove(&id); return Err(e); }
    match rx.recv_timeout(timeout) {
      Ok(r) => r,
      Err(RecvTimeoutError::Timeout) => { lk(&self.sh.pending).remove(&id); Err(LspError::Timeout(m)) }
      Err(RecvTimeoutError::Disconnected) => Err(self.sh.closed()),
    }
  }

  fn send(&self, f: Option<JsonValue>) -> Result<(), LspError> {
    let Some(tx) = &self.w_tx else { return Err(self.sh.closed()); };
    match tx.try_send(f) {
      Ok(()) => Ok(()),
      Err(TrySendError::Full(_)) => Err(LspError::OutboundQueueFull),
      Err(TrySendError::Disconnected(_)) => Err(self.sh.closed()),
    }
  }

  fn pull_chunk(&self, chunk: &[BatchDoc<'_>], keys: &[String]) -> Result<Vec<Vec<RawLspDiagnostic>>, LspError> {
    let mut waiters = Vec::with_capacity(chunk.len());
    for ((uri, _, _, _), key) in chunk.iter().zip(keys) {
      let mut p = vec![("textDocument", obj([("uri", (*uri).into())]))];
      if let Some(pid) = lk(&self.sh.pull).get(key).map(|e| e.0.clone()) { p.push(("previousResultId", pid.into())); }
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let (tx, rx) = mpsc::sync_channel(1);
      lk(&self.sh.pending).insert(id, tx);
      if let Err(e) = self.send(Some(rpc_request(id, "textDocument/diagnostic", obj(p)))) {
        let mut pend = lk(&self.sh.pending);
        pend.remove(&id);
        for (oid, _, _) in &waiters { pend.remove(oid); }
        return Err(e);
      }
      waiters.push((id, key, rx));
    }

    let dl = Instant::now() + self.cfg.rpc_timeout;
    let mut out = Vec::with_capacity(waiters.len());
    for (idx, (id, key, rx)) in waiters.iter().enumerate() {
      let rem = dl.saturating_duration_since(Instant::now());
      let rep = match rx.recv_timeout(rem) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
          let mut pend = lk(&self.sh.pending);
          for (oid, _, _) in &waiters[idx + 1..] { pend.remove(oid); }
          return Err(e);
        }
        Err(RecvTimeoutError::Timeout) => {
          let mut pend = lk(&self.sh.pending);
          pend.remove(id);
          for (oid, _, _) in &waiters[idx + 1..] { pend.remove(oid); }
          return Err(LspError::Timeout("textDocument/diagnostic"));
        }
        Err(RecvTimeoutError::Disconnected) => return Err(self.sh.closed()),
      };
      if rep.get("kind").and_then(JsonValue::as_str) == Some("unchanged") {
        out.push(lk(&self.sh.pull).get(*key).map(|h| h.1.clone()).unwrap_or_default());
      } else {
        let items = rep.get("items").and_then(JsonValue::as_array).map(parse_diags).unwrap_or_default();
        if let Some(rid) = rep.get("resultId").and_then(JsonValue::as_str) {
          lk(&self.sh.pull).insert((*key).clone(), (rid.to_owned(), items.clone()));
        }
        out.push(items);
      }
    }
    Ok(out)
  }

  fn wait_push_batch(&self, targets: &[(String, u64, i32)]) -> Result<Vec<Vec<RawLspDiagnostic>>, LspError> {
    let (st, (lock, cvar)) = (Instant::now(), &self.sh.push);
    let (dl, mut pm) = (st + PUSH_MAX, lk(lock));
    loop {
      if pm.1 { return Err(self.sh.closed()); }
      let now = Instant::now();
      if now >= dl { break; }
      let rem = dl.saturating_duration_since(now);
      let (mut all_pushed, mut need_quiet, mut latest_at) = (true, false, st);

      for (key, seq0, exp) in targets {
        if let Some(r) = pm.0.get(key).filter(|r| r.0 > *seq0) {
          if r.3 > latest_at { latest_at = r.3; }
          match r.1 {
            Some(v) if v >= *exp => {}
            Some(_) => all_pushed = false,
            None => need_quiet = true,
          }
        } else {
          all_pushed = false;
        }
      }

      let wait = if all_pushed {
        if !need_quiet { break; }
        let q = now.saturating_duration_since(latest_at);
        if q >= PUSH_QUIET { break; }
        PUSH_QUIET.saturating_sub(q).min(rem)
      } else {
        let idle = now.saturating_duration_since(latest_at);
        if idle >= PUSH_IDLE { break; }
        PUSH_IDLE.saturating_sub(idle).min(rem)
      };
      pm = cvar.wait_timeout(pm, wait).unwrap_or_else(PoisonError::into_inner).0;
    }
    Ok(targets.iter().map(|(k, _, _)| pm.0.get(k).map(|r| r.2.clone()).unwrap_or_default()).collect())
  }
}

impl Drop for LspServerHandle { fn drop(&mut self) { self.shutdown(); } }

fn valid_exe(p: &Path) -> bool {
  p.is_absolute() && !(cfg!(windows) && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd")))
}

fn w_loop<W: Write>(w: W, rx: &Receiver<Option<JsonValue>>, sh: &Shared) {
  let (mut bw, mut s) = (BufWriter::with_capacity(64 * 1024, w), Vec::with_capacity(4096));
  loop {
    if sh.w_abort.load(Ordering::SeqCst) { break; }
    let v = match rx.try_recv() {
      Ok(Some(v)) => v,
      Ok(None) | Err(TryRecvError::Disconnected) => break,
      Err(TryRecvError::Empty) => {
        if sh.w_close.load(Ordering::SeqCst) { break; }
        match rx.recv() {
          Ok(Some(v)) => v,
          Ok(None) | Err(_) => break,
        }
      }
    };
    if sh.w_abort.load(Ordering::SeqCst) { break; }
    if write_content_length_frame(&mut bw, &v, &mut s).is_err() {
      if !sh.stopping.load(Ordering::SeqCst) { sh.dead("stdin closed"); }
      break;
    }
    if s.capacity() > 1_048_576 { s.shrink_to(65_536); }
  }
}

fn r_loop<R: Read>(r: R, rtx: &SyncSender<Option<JsonValue>>, sh: &Shared) {
  let (mut br, mut s) = (BufReader::with_capacity(64 * 1024, r), Vec::with_capacity(4096));
  loop {
    match read_content_length_frame(&mut br, &mut s) {
      Ok(Some(m)) => {
        on_msg(&m, rtx, sh);
        if s.capacity() > 1_048_576 { s.shrink_to(65_536); }
      }
      Ok(None) => { if !sh.stopping.load(Ordering::SeqCst) { sh.dead("stdout EOF"); } break; }
      Err(FrameError::Io(_)) if sh.stopping.load(Ordering::SeqCst) => break,
      Err(e) => { if !sh.stopping.load(Ordering::SeqCst) { sh.dead(&e.to_string()); } break; }
    }
  }
}

fn on_msg(msg: &JsonValue, rtx: &SyncSender<Option<JsonValue>>, sh: &Shared) {
  match (msg.get("method").and_then(JsonValue::as_str), msg.get("id")) {
    (None, Some(id_v)) => {
      let Some(tx) = id_v.as_u64().and_then(|id| lk(&sh.pending).remove(&id)) else { return };
      let out = msg.get("error").map_or_else(
        || Ok(msg.get("result").cloned().unwrap_or(JsonValue::Null)),
        |eo| Err(LspError::RpcError(eo.get("code").and_then(JsonValue::as_i64).unwrap_or(-32603), eo.get("message").and_then(JsonValue::as_str).map_or_else(|| to_json_string(eo), str::to_owned))),
      );
      let _ = tx.try_send(out);
    }
    (Some("textDocument/publishDiagnostics"), None) => {
      let Some(p) = msg.get("params") else { return };
      let Some(u) = p.get("uri").and_then(JsonValue::as_str) else { return };
      let ver = p.get("version").and_then(JsonValue::as_i64).and_then(|v| i32::try_from(v).ok());
      let diags = p.get("diagnostics").and_then(JsonValue::as_array).map(parse_diags).unwrap_or_default();
      let (mut pm, k) = (lk(&sh.push.0), norm_uri(u));
      if let (Some((_, Some(pv), _, _)), Some(nv)) = (pm.0.get(&k), ver) {
        if nv < *pv { return; }
      }
      if !pm.0.contains_key(&k) && pm.0.len() >= PUSH_MAP_CAP {
        if let Some(evict) = pm.0.iter().min_by_key(|(_, v)| v.3).map(|(ek, _)| ek.clone()) { pm.0.remove(&evict); }
      }
      let seq = pm.0.get(&k).map_or(1, |r| r.0 + 1);
      pm.0.insert(k, (seq, ver, diags, Instant::now()));
      sh.push.1.notify_all();
    }
    (Some(m), Some(id_v)) => {
      let id = id_v.clone();
      let rep = match m {
        "workspace/applyEdit" => rpc_response_ok(id, obj([("applied", false.into()), ("failureReason", "rejected".into())])),
        "workspace/configuration" => rpc_response_ok(id, JsonValue::Array(vec![JsonValue::Null; msg.get("params").and_then(|p| p.get("items")).and_then(JsonValue::as_array).map_or(0, <[JsonValue]>::len)])),
        "client/registerCapability" | "client/unregisterCapability" | "window/workDoneProgress/create" | "workspace/diagnostic/refresh" => rpc_response_ok(id, JsonValue::Null),
        _ => rpc_response_err(id, -32601, "Method not found"),
      };
      if !sh.w_close.load(Ordering::SeqCst) { let _ = rtx.try_send(Some(rep)); }
    }
    _ => {}
  }
}

fn e_loop(se: ChildStderr, sh: &Shared) {
  let (mut r, mut b) = (BufReader::with_capacity(8 * 1024, se), Vec::with_capacity(256));
  while r.by_ref().take(4096).read_until(b'\n', &mut b).is_ok_and(|n| n > 0) {
    let mut s = String::from_utf8_lossy(&b).trim_end_matches(['\r', '\n']).to_owned();
    if s.len() > 65_536 { let mut c = 65_536; while c > 0 && !s.is_char_boundary(c) { c -= 1; } s.truncate(c); }
    let mut ring = lk(&sh.err);
    ring.1 += s.len(); ring.0.push_back(s);
    while ring.0.len() > 200 || ring.1 > 65_536 { let Some(o) = ring.0.pop_front() else { break }; ring.1 = ring.1.saturating_sub(o.len()); }
    b.clear();
  }
}

fn s_loop(mut ch: Child, rx: &Receiver<(bool, SyncSender<()>)>, sh: &Shared) {
  loop {
    match rx.recv_timeout(Duration::from_millis(50)) {
      Ok((graceful, ack)) => {
        let dl = Instant::now() + if graceful { Duration::from_millis(300) } else { Duration::ZERO };
        while ch.try_wait().ok().flatten().is_none() {
          if Instant::now() >= dl { let _ = ch.kill(); let _ = ch.wait(); break; }
          thread::sleep(Duration::from_millis(15));
        }
        sh.dead("stopped"); let _ = ack.try_send(()); break;
      }
      Err(RecvTimeoutError::Disconnected) => { let _ = ch.kill(); let _ = ch.wait(); sh.dead("disconnected"); break; }
      Err(RecvTimeoutError::Timeout) => {
        if let Ok(Some(st)) = ch.try_wait() {
          sh.dead(&format!("exit {st}"));
          break;
        }
      }
    }
  }
}

fn parse_diags(items: &[JsonValue]) -> Vec<RawLspDiagnostic> {
  items.iter().filter_map(|it| {
    let r = it.get("range")?;
    let (s, e) = (r.get("start")?, r.get("end")?);
    let range = LspRange {
      start: LspPosition { line: s.get("line")?.as_u32()?, character: s.get("character")?.as_u32()? },
      end: LspPosition { line: e.get("line")?.as_u32()?, character: e.get("character")?.as_u32()? },
    };
    let severity = it.get("severity").and_then(JsonValue::as_u64).and_then(|v| u8::try_from(v).ok()).unwrap_or(1);
    let code = it.get("code").and_then(|c| c.as_str().map(str::to_owned).or_else(|| c.as_i64().map(|i| i.to_string())));
    Some(RawLspDiagnostic { range, severity, code, source: it.get("source").and_then(JsonValue::as_str).map(str::to_owned), message: it.get("message").and_then(JsonValue::as_str).unwrap_or("").to_owned() })
  }).collect()
}

fn norm_uri(uri: &str) -> String {
  let s = uri.replace("%3a", ":").replace("%3A", ":");
  if let Some(r) = s.strip_prefix("file:///") {
    if r.len() >= 2 && r.as_bytes()[0].is_ascii_alphabetic() && r.as_bytes()[1] == b':' {
      return format!("file:///{}{}", char::from(r.as_bytes()[0]).to_ascii_uppercase(), &r[1..]);
    }
  }
  s
}

#[cfg(test)]
mod tests {
  use super::*;

  type PipeInner = (Mutex<(VecDeque<u8>, bool)>, Condvar);
  #[derive(Clone, Default)] struct MemPipe(Arc<PipeInner>);
  impl MemPipe { fn close(&self) { lk(&self.0.0).1 = true; self.0.1.notify_all(); } }
  impl Read for MemPipe {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
      let mut g = lk(&self.0.0);
      while g.0.is_empty() && !g.1 { g = self.0.1.wait(g).unwrap_or_else(PoisonError::into_inner); }
      let n = out.len().min(g.0.len());
      for slot in &mut out[..n] { *slot = g.0.pop_front().unwrap_or(0); }
      Ok(n)
    }
  }
  impl Write for MemPipe {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> { lk(&self.0.0).0.extend(d); self.0.1.notify_all(); Ok(d.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
  }
  struct GateW(Arc<(Mutex<bool>, Condvar)>);
  impl Write for GateW {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
      let mut g = lk(&self.0.0);
      while !*g { g = self.0.1.wait(g).unwrap_or_else(PoisonError::into_inner); }
      Ok(d.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
  }

  #[test]
  fn pull_batch_close_eviction_and_breaker() -> Result<(), Box<dyn std::error::Error>> {
    let (mut cb, t0) = (CircuitBreaker::default(), Instant::now());
    assert!(!cb.record_crash(t0) && !cb.record_crash(t0) && !cb.record_crash(t0) && cb.record_crash(t0));
    assert!(cb.check(t0 + Duration::from_secs(5)).is_err() && cb.check(t0 + Duration::from_secs(65)).is_ok());
    assert!(!valid_exe(Path::new("tvek")) && (!cfg!(windows) || !valid_exe(Path::new(r"C:\x.cmd"))));

    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut b, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let _ = rd()?;
      write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{}}}}"#)?, &mut b)?;
      let _ = rd()?; let _ = rd()?;
      write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":9,"method":"workspace/applyEdit","params":{}}"#)?, &mut b)?;
      let (fa, fb) = (rd()?, rd()?);
      let (pr, er) = if fa.get("method").is_some() { (fa, fb) } else { (fb, fa) };
      assert_eq!(er.get("result").and_then(|v| v.get("applied")).and_then(JsonValue::as_bool), Some(false));
      let rep = parse_json(r#"{"kind":"full","resultId":"r1","items":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":3}},"severity":1,"message":"lint"}]}"#)?;
      write_content_length_frame(&mut sw, &rpc_response_ok(pr.get("id").cloned().unwrap_or(JsonValue::Null), rep), &mut b)?;
      let _ = rd()?;
      let p2 = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(p2.get("id").cloned().unwrap_or(JsonValue::Null), parse_json(r#"{"kind":"unchanged","resultId":"r1"}"#)?), &mut b)?;
      let closed_msg = rd()?;
      assert_eq!(closed_msg.get("method").and_then(JsonValue::as_str), Some("textDocument/didClose"));
      let sd = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut b)?;
      drop(rd);
      let _ = read_content_length_frame(&mut sr, &mut rb);
      sc.close(); Ok(())
    });
    let mut h = LspServerHandle::start(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), "file:///w", PathBuf::from(".")), s2c, c2s.clone(), None, None)?;
    let buf = TextBuffer::new("bad\n");
    let (caps, d1) = h.check_document("file:///w/a.py", "python", DocVersion::INITIAL, &buf)?;
    assert_eq!((caps.position_encoding, d1.len()), (PositionEncoding::Utf8, 1));
    assert_eq!(h.check_document("file:///w/a.py", "python", DocVersion::INITIAL.next(), &buf)?.1.len(), 1);
    h.close_document("file:///w/a.py")?;
    assert!(!lk(&h.sh.open).contains("file:///w/a.py") && !lk(&h.sh.pull).contains_key("file:///w/a.py"));
    h.shutdown(); c2s.close(); let _ = srv.join();

    // Saturated w_tx(256) shutdown must not deadlock lsp-w
    let (gate, sat_r) = (Arc::new((Mutex::new(false), Condvar::new())), MemPipe::default());
    let mut sh_h = LspServerHandle::start(LspSpawnConfig::new("s", PathBuf::from("/s"), Vec::new(), "file:///w", PathBuf::from(".")), sat_r.clone(), GateW(Arc::clone(&gate)), None, None)?;
    let big = JsonValue::Str("x".repeat(70_000));
    let mut full = false;
    for _ in 0..300 {
      if matches!(sh_h.send(Some(big.clone())), Err(LspError::OutboundQueueFull)) { full = true; break; }
      thread::yield_now();
    }
    assert!(full);
    let unblocker = thread::spawn({ let g = Arc::clone(&gate); move || { thread::sleep(Duration::from_millis(10)); *lk(&g.0) = true; g.1.notify_all(); sat_r.close(); } });
    sh_h.shutdown();
    let _ = unblocker.join();
    Ok(())
  }
}
