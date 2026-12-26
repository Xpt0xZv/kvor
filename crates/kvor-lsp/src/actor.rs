use crate::position::{DocVersion, LspPosition, LspRange, PositionEncoding, TextBuffer};
use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_err, rpc_response_ok, to_json_string};
use std::collections::{HashMap, VecDeque};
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
  "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_RUNTIME_TOKEN", "CI_JOB_TOKEN",
  "AZURE_CLIENT_SECRET", "HF_TOKEN", "DATABASE_URL",
];

const BATCH_CAP: usize = 64;
const MAX_WORKSPACE_DIAG_ITEMS: usize = 1024;
const PUSH_MAP_CAP: usize = 4096;
const PUSH_QUIET: Duration = Duration::from_millis(25);
const PUSH_IDLE: Duration = Duration::from_millis(150);
const PUSH_MAX: Duration = Duration::from_millis(2500);

pub const MAX_PROGRESS_TOKENS: usize = 64;
pub const MAX_PROGRESS_TOKEN_BYTES: usize = 128;
pub const PROGRESS_CREATE_GRACE: Duration = Duration::from_millis(250);
pub const PROGRESS_TOKEN_TTL: Duration = Duration::from_secs(120);
pub const COLD_START_GRACE: Duration = Duration::from_millis(150);
pub const MAX_SYMBOL_TREE_DEPTH: usize = 32;
pub const MAX_RAW_DOCUMENT_SYMBOLS: usize = 4_096;
pub const MAX_RAW_WORKSPACE_SYMBOLS: usize = 256;
pub const MAX_RAW_LOCATIONS: usize = 32;
pub const MAX_RAW_INCOMING_CALLS: usize = 256;
pub const MAX_SYMBOL_NAME_BYTES: usize = 256;

pub const FILE_CHANGE_CREATED: u8 = 1;
pub const FILE_CHANGE_CHANGED: u8 = 2;
pub const FILE_CHANGE_DELETED: u8 = 3;

pub type BatchDoc<'a> = (&'a str, &'a str, DocVersion, &'a TextBuffer);
pub type WorkspaceDiagnosticItem = (String, Vec<RawLspDiagnostic>);

pub fn scrub_command_env(cmd: &mut Command) {
  for &v in SCRUB_ENV { cmd.env_remove(v); }
  for (k, _) in std::env::vars_os() {
    if k.to_str().is_some_and(|s| SCRUB_ENV.iter().any(|x| s.eq_ignore_ascii_case(x))) { cmd.env_remove(&k); }
  }
}

/// Applies per-server environment hardening after [`scrub_command_env`]: `set` entries are exported, then every
/// `remove` name is stripped. On Windows, removal also covers inherited variables whose names differ only in case.
pub fn apply_env_overrides<K: AsRef<str>, V: AsRef<str>>(cmd: &mut Command, set: &[(K, V)], remove: &[K]) {
  for (name, value) in set { cmd.env(name.as_ref(), value.as_ref()); }
  if remove.is_empty() { return; }
  for name in remove { cmd.env_remove(name.as_ref()); }
  if cfg!(windows) {
    for (inherited, _) in std::env::vars_os() {
      let matches_removed = inherited.to_str().is_some_and(|s| remove.iter().any(|r| s.eq_ignore_ascii_case(r.as_ref())));
      if matches_removed { cmd.env_remove(&inherited); }
    }
  }
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }
fn spawn_t(n: &str, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, LspError> {
  thread::Builder::new().name(n.into()).stack_size(512 * 1024).spawn(f).map_err(LspError::SpawnFailed)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServerCapabilities {
  pub position_encoding: PositionEncoding, pub diagnostic_provider: bool,
  pub workspace_diagnostic_provider: bool,
  pub workspace_symbol_provider: bool,
  pub hover_provider: bool, pub definition_provider: bool, pub references_provider: bool,
  pub implementation_provider: bool, pub type_definition_provider: bool,
  pub code_action_provider: bool, pub formatting_provider: bool,
  pub document_symbol_provider: bool, pub call_hierarchy_provider: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspDocumentSymbol {
  pub name: String,
  pub kind: u8,
  pub range: LspRange,
  pub container: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspIncomingCall {
  pub name: String,
  pub kind: u8,
  pub uri: String,
  pub selection_range: LspRange,
  pub call_site: Option<LspRange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspOutgoingCall {
  pub name: String,
  pub kind: u8,
  pub uri: String,
  pub selection_range: LspRange,
  pub call_site: Option<LspRange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspWorkspaceSymbol {
  pub name: String,
  pub kind: u8,
  pub uri: String,
  pub range: LspRange,
  pub container: Option<String>,
}

#[must_use]
pub const fn symbol_kind_name(kind: u8) -> &'static str {
  match kind {
    1 => "file",
    2 => "module",
    3 => "namespace",
    4 => "package",
    5 => "class",
    6 => "method",
    7 => "property",
    8 => "field",
    9 => "constructor",
    10 => "enum",
    11 => "interface",
    12 => "function",
    13 => "variable",
    14 => "constant",
    15 => "string",
    16 => "number",
    17 => "boolean",
    18 => "array",
    19 => "object",
    20 => "key",
    21 => "null",
    22 => "enum_member",
    23 => "struct",
    24 => "event",
    25 => "operator",
    26 => "type_parameter",
    _ => "unknown",
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawLspDiagnostic { pub range: LspRange, pub severity: u8, pub code: Option<String>, pub source: Option<String>, pub message: String }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspLocation { pub uri: String, pub range: LspRange }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LspTextEdit { pub range: LspRange, pub new_text: String }

#[derive(Clone, Debug)]
pub struct LspSpawnConfig {
  pub server_name: String, pub executable: PathBuf, pub args: Vec<String>,
  pub root_uri: String, pub workspace_dir: PathBuf, pub init_timeout: Duration,
  pub rpc_timeout: Duration, pub heavy_rpc_timeout: Duration,
  pub circuit_breaker: Arc<Mutex<CircuitBreaker>>,
  /// Variables exported to the child after `scrub_command_env`.
  pub env_set: Vec<(String, String)>,
  /// Variables stripped from the child after `scrub_command_env` (case-insensitive on Windows).
  pub env_remove: Vec<String>,
  /// Optional JSON value sent as `initializationOptions` during the LSP `initialize` handshake.
  pub initialization_options: Option<JsonValue>,
}
impl LspSpawnConfig {
  #[must_use]
  pub fn new(name: impl Into<String>, exe: PathBuf, args: Vec<String>, root_uri: impl Into<String>, ws: PathBuf) -> Self {
    Self {
      server_name: name.into(), executable: exe, args, root_uri: root_uri.into(), workspace_dir: ws,
      init_timeout: Duration::from_secs(20), rpc_timeout: Duration::from_secs(5),
      heavy_rpc_timeout: Duration::from_secs(5),
      circuit_breaker: Arc::new(Mutex::new(CircuitBreaker::default())), env_set: Vec::new(), env_remove: Vec::new(),
      initialization_options: None,
    }
  }

  /// Sets the timeout used for heavy RPCs (`references`, `callHierarchy`, `workspace/symbol`, `workspace/diagnostic`).
  #[must_use]
  pub fn with_heavy_rpc_timeout(mut self, timeout: Duration) -> Self {
    self.heavy_rpc_timeout = timeout;
    self
  }

  /// Replaces the environment overrides with the given static `(set, remove)` tables.
  #[must_use]
  pub fn with_env_overrides(mut self, set: &[(&str, &str)], remove: &[&str]) -> Self {
    self.env_set = set.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect();
    self.env_remove = remove.iter().map(|&k| k.to_owned()).collect();
    self
  }

  /// Attaches optional `initializationOptions` sent in the LSP `initialize` request.
  #[must_use]
  pub fn with_initialization_options(mut self, opts: JsonValue) -> Self {
    self.initialization_options = Some(opts);
    self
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
#[derive(Default)]
struct PushState { entries: HashMap<String, PushEntry>, min_seq: HashMap<String, u64>, next_seq: u64, closed: bool }

#[derive(Default)]
struct ProgressState {
  created_pending: HashMap<String, Instant>,
  active_tokens: HashMap<String, Instant>,
  ready_at: Option<Instant>,
  saw_completed_rpc_or_progress: bool,
  closed: bool,
}
impl ProgressState {
  fn prune(&mut self, now: Instant) {
    self.created_pending.retain(|_, t| now.saturating_duration_since(*t) < PROGRESS_CREATE_GRACE);
    self.active_tokens.retain(|_, t| now.saturating_duration_since(*t) < PROGRESS_TOKEN_TTL);
  }
  fn is_indexing(&mut self, now: Instant, cold_start_grace: Duration) -> bool {
    if self.closed { return false; }
    self.prune(now);
    if !self.active_tokens.is_empty() || !self.created_pending.is_empty() { return true; }
    !cold_start_grace.is_zero()
      && !self.saw_completed_rpc_or_progress
      && self.ready_at.is_some_and(|r| now.saturating_duration_since(r) < cold_start_grace)
  }
  fn next_expiry(&self) -> Option<Instant> {
    let c = self.created_pending.values().map(|&t| t + PROGRESS_CREATE_GRACE).min();
    let a = self.active_tokens.values().map(|&t| t + PROGRESS_TOKEN_TTL).min();
    match (c, a) { (Some(x), Some(y)) => Some(x.min(y)), (x, y) => x.or(y) }
  }
}

struct Shared {
  state: (Mutex<State>, Condvar), pending: Mutex<HashMap<u64, SyncSender<Result<JsonValue, LspError>>>>,
  draining: (Mutex<HashMap<u64, Instant>>, Condvar),
  push: (Mutex<PushState>, Condvar), pull: Mutex<HashMap<String, (String, Vec<RawLspDiagnostic>)>>,
  progress: (Mutex<ProgressState>, Condvar), first_wait_done: AtomicBool,
  open: Mutex<HashMap<String, i32>>, err: Mutex<(VecDeque<String>, usize)>,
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
    self.state.1.notify_all(); lk(&self.push.0).closed = true; self.push.1.notify_all();
    lk(&self.progress.0).closed = true; self.progress.1.notify_all();
    lk(&self.draining.0).clear(); self.draining.1.notify_all();
    for (_, tx) in std::mem::take(&mut *lk(&self.pending)) { let _ = tx.try_send(Err(LspError::ServerClosed(t.clone()))); }
  }
}

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

pub struct LspServerHandle {
  id: u64,
  cfg: LspSpawnConfig, next_id: AtomicU64, w_tx: Option<SyncSender<Option<JsonValue>>>, s_tx: SyncSender<(bool, SyncSender<()>)>,
  sh: Arc<Shared>, child_pid: Option<u32>, stopped: AtomicBool, sup_join: Option<JoinHandle<()>>, joins: Vec<JoinHandle<()>>,
}

impl LspServerHandle {
  /// # Errors
  /// Returns [`LspError`] if circuit is open, executable is unsafe, or OS spawn fails.
  pub fn spawn(cfg: LspSpawnConfig) -> Result<Self, LspError> {
    if let Err(r) = lk(&cfg.circuit_breaker).check(Instant::now()) { return Err(LspError::CircuitOpen(r.as_millis())); }
    if !valid_exe(&cfg.executable) { return Err(LspError::InvalidExecutable(cfg.executable)); }
    let mut ch = Self::build_command(&cfg).spawn().map_err(LspError::SpawnFailed)?;
    let child_pid = Some(ch.id());
    let (Some(si), Some(so), Some(se)) = (ch.stdin.take(), ch.stdout.take(), ch.stderr.take()) else {
      let _ = ch.kill(); let _ = ch.wait(); return Err(LspError::Protocol("missing stdio"));
    };
    Self::start(cfg, so, si, Some(se), Some(ch), child_pid)
  }

  /// Builds the child `Command` (piped stdio, scrubbed secrets, then `env_set`/`env_remove`) without spawning it.
  #[must_use]
  pub fn build_command(cfg: &LspSpawnConfig) -> Command {
    let mut cmd = Command::new(&cfg.executable);
    cmd.args(&cfg.args).current_dir(&cfg.workspace_dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    scrub_command_env(&mut cmd);
    apply_env_overrides(&mut cmd, &cfg.env_set, &cfg.env_remove);
    cmd
  }

  /// # Errors
  /// Returns [`LspError`] if actor threads fail to spawn.
  pub fn from_io<R: Read + Send + 'static, W: Write + Send + 'static>(cfg: LspSpawnConfig, r: R, w: W) -> Result<Self, LspError> {
    Self::start(cfg, r, w, None, None, None)
  }

  #[must_use]
  pub const fn handle_id(&self) -> u64 { self.id }

  #[must_use]
  pub fn workspace_dir(&self) -> &Path { &self.cfg.workspace_dir }

  #[must_use]
  pub const fn child_pid(&self) -> Option<u32> { self.child_pid }

  #[must_use]
  pub fn is_closed(&self) -> bool { self.stopped.load(Ordering::Relaxed) || matches!(&*lk(&self.sh.state.0), State::Closed(_)) }

  #[must_use]
  pub fn is_ready(&self) -> bool { !self.stopped.load(Ordering::Relaxed) && matches!(&*lk(&self.sh.state.0), State::Ready(_)) }

  #[must_use]
  pub fn is_document_open(&self, uri: &str) -> bool { lk(&self.sh.open).contains_key(&norm_uri(uri)) }

  #[must_use]
  pub fn has_completed_initial_wait(&self) -> bool { self.sh.first_wait_done.load(Ordering::Acquire) }

  #[must_use]
  pub fn has_active_progress(&self) -> bool {
    if self.is_closed() { return false; }
    let mut pg = lk(&self.sh.progress.0);
    if pg.closed { return false; }
    pg.prune(Instant::now());
    !pg.active_tokens.is_empty() || !pg.created_pending.is_empty()
  }

  #[must_use]
  pub fn is_indexing(&self, cold_start_grace: Duration) -> bool {
    if self.is_closed() { return false; }
    lk(&self.sh.progress.0).is_indexing(Instant::now(), cold_start_grace)
  }

  /// Waits up to `budget` for background `$/progress` tokens (and `cold_start_grace` for indexing servers).
  /// When `budget` is zero, returns [`Self::has_active_progress`] without marking the initial wait completed.
  /// Returns `true` iff the server is still indexing at return.
  pub fn wait_ready(&self, budget: Duration, cold_start_grace: Duration) -> bool {
    self.wait_ready_settled(budget, cold_start_grace, Duration::ZERO)
  }

  /// Waits up to `budget` for background `$/progress` tokens to finish and stay quiet for `settle`
  /// on the progress condvar (catching sequential progress phases without polling).
  /// When `budget` is zero, returns [`Self::has_active_progress`] without marking the initial wait completed.
  /// Returns `true` iff the server is still indexing at return.
  pub fn wait_ready_settled(&self, budget: Duration, cold_start_grace: Duration, settle: Duration) -> bool {
    if self.is_closed() {
      if !budget.is_zero() {
        self.sh.first_wait_done.store(true, Ordering::Release);
      }
      return false;
    }
    if budget.is_zero() {
      return self.has_active_progress();
    }
    let deadline = Instant::now() + budget;
    let mut quiet_since: Option<Instant> = None;
    let mut pg = lk(&self.sh.progress.0);
    loop {
      if pg.closed || self.stopped.load(Ordering::Relaxed) {
        self.sh.first_wait_done.store(true, Ordering::Release);
        return false;
      }
      let now = Instant::now();
      pg.prune(now);
      if !pg.active_tokens.is_empty() || !pg.created_pending.is_empty() {
        quiet_since = None;
        if now >= deadline {
          self.sh.first_wait_done.store(true, Ordering::Release);
          return true;
        }
        let target = pg.next_expiry().map_or(deadline, |exp| deadline.min(exp));
        let wait = target.saturating_duration_since(now);
        if wait.is_zero() { continue; }
        pg = self.sh.progress.1.wait_timeout(pg, wait).unwrap_or_else(PoisonError::into_inner).0;
        continue;
      }
      if !cold_start_grace.is_zero() && !pg.saw_completed_rpc_or_progress
        && let Some(ready_at) = pg.ready_at
      {
        let grace_end = ready_at + cold_start_grace;
        if now < grace_end && now < deadline {
          quiet_since = None;
          let wait = grace_end.min(deadline).saturating_duration_since(now);
          pg = self.sh.progress.1.wait_timeout(pg, wait).unwrap_or_else(PoisonError::into_inner).0;
          continue;
        }
      }
      if !settle.is_zero() && now < deadline {
        let since = *quiet_since.get_or_insert(now);
        let settle_end = since + settle;
        if now < settle_end {
          let wait = settle_end.min(deadline).saturating_duration_since(now);
          if !wait.is_zero() {
            pg = self.sh.progress.1.wait_timeout(pg, wait).unwrap_or_else(PoisonError::into_inner).0;
            continue;
          }
        }
      }
      self.sh.first_wait_done.store(true, Ordering::Release);
      return false;
    }
  }

  fn start<R: Read + Send + 'static, W: Write + Send + 'static>(cfg: LspSpawnConfig, r: R, w: W, se: Option<ChildStderr>, ch: Option<Child>, child_pid: Option<u32>) -> Result<Self, LspError> {
    let ((w_tx, w_rx), (s_tx, s_rx)) = (mpsc::sync_channel(256), mpsc::sync_channel(16));
    let sh = Arc::new(Shared {
      state: (Mutex::new(State::Cold), Condvar::new()), pending: Mutex::new(HashMap::new()),
      draining: (Mutex::new(HashMap::new()), Condvar::new()),
      push: (Mutex::new(PushState::default()), Condvar::new()), pull: Mutex::new(HashMap::new()),
      progress: (Mutex::new(ProgressState::default()), Condvar::new()), first_wait_done: AtomicBool::new(false),
      open: Mutex::new(HashMap::new()), err: Mutex::new((VecDeque::new(), 0)),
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
    let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
    Ok(Self { id, cfg, next_id: AtomicU64::new(1), w_tx: Some(w_tx), s_tx, sh, child_pid, stopped: AtomicBool::new(false), sup_join, joins })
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
    let cc = parse_json(r#"{"general":{"positionEncodings":["utf-8","utf-16"]},"window":{"workDoneProgress":true},"workspace":{"didChangeWatchedFiles":{"dynamicRegistration":false},"diagnostics":{"refreshSupport":true},"symbol":{"dynamicRegistration":false}},"textDocument":{"publishDiagnostics":{"versionSupport":true},"diagnostic":{"dynamicRegistration":false},"hover":{"contentFormat":["markdown","plaintext"]},"definition":{"linkSupport":true},"implementation":{"linkSupport":true},"typeDefinition":{"linkSupport":true},"references":{"dynamicRegistration":false},"documentSymbol":{"hierarchicalDocumentSymbolSupport":true},"callHierarchy":{"dynamicRegistration":false},"codeAction":{"codeActionLiteralSupport":{"codeActionKind":{"valueSet":["source.fixAll","source.organizeImports"]}}},"formatting":{"dynamicRegistration":false}}}"#).unwrap_or(JsonValue::Null);
    let mut init_params = vec![
      ("processId", std::process::id().into()),
      ("rootUri", self.cfg.root_uri.as_str().into()),
      ("capabilities", cc),
    ];
    if let Some(opts) = &self.cfg.initialization_options {
      init_params.push(("initializationOptions", opts.clone()));
    }
    let res = self.req("initialize", obj(init_params), self.cfg.init_timeout).and_then(|v| {
      let c = v.get("capabilities");
      let enc = c.and_then(|x| x.get("positionEncoding")).and_then(JsonValue::as_str).map_or(PositionEncoding::Utf16, |e| if e.eq_ignore_ascii_case("utf-8") { PositionEncoding::Utf8 } else { PositionEncoding::Utf16 });
      let ws_diag = c
        .and_then(|x| x.get("diagnosticProvider"))
        .and_then(|dp| dp.get("workspaceDiagnostics"))
        .and_then(JsonValue::as_bool)
        == Some(true);
      self.send(Some(rpc_notification("initialized", obj(Vec::<(&str, JsonValue)>::new()))))?;
      Ok(ServerCapabilities {
        position_encoding: enc, diagnostic_provider: cap_on(c, "diagnosticProvider"),
        workspace_diagnostic_provider: ws_diag,
        workspace_symbol_provider: cap_on(c, "workspaceSymbolProvider"),
        hover_provider: cap_on(c, "hoverProvider"), definition_provider: cap_on(c, "definitionProvider"),
        references_provider: cap_on(c, "referencesProvider"),
        implementation_provider: cap_on(c, "implementationProvider"),
        type_definition_provider: cap_on(c, "typeDefinitionProvider"),
        code_action_provider: cap_on(c, "codeActionProvider"),
        formatting_provider: cap_on(c, "documentFormattingProvider"),
        document_symbol_provider: cap_on(c, "documentSymbolProvider"),
        call_hierarchy_provider: cap_on(c, "callHierarchyProvider"),
      })
    });
    let (lock, cvar) = &self.sh.state;
    match res {
      Ok(c) => {
        {
          let mut pg = lk(&self.sh.progress.0);
          if pg.ready_at.is_none() { pg.ready_at = Some(Instant::now()); }
          self.sh.progress.1.notify_all();
        }
        *lk(lock) = State::Ready(c);
        cvar.notify_all();
        Ok(c)
      }
      Err(e) => {
        {
          let mut pg = lk(&self.sh.progress.0);
          pg.closed = true;
          self.sh.progress.1.notify_all();
        }
        *lk(lock) = State::Closed(e.to_string());
        cvar.notify_all();
        Err(e)
      }
    }
  }

  fn mark_sync(&self, key: &str) -> (u64, Option<u64>) {
    let mut pm = lk(&self.sh.push.0);
    let s0 = pm.next_seq;
    if !pm.min_seq.contains_key(key) && pm.min_seq.len() >= PUSH_MAP_CAP
      && let Some(ek) = pm.min_seq.iter().min_by_key(|(_, s)| **s).map(|(k, _)| k.clone())
    {
      pm.min_seq.remove(&ek);
    }
    let prev = pm.min_seq.insert(key.to_owned(), s0);
    (s0, prev)
  }

  fn restore_sync(&self, key: &str, prev: Option<u64>) {
    let mut pm = lk(&self.sh.push.0);
    if let Some(p) = prev { pm.min_seq.insert(key.to_owned(), p); } else { pm.min_seq.remove(key); }
  }

  /// # Errors
  /// Returns [`LspError`] on handshake or transport failure.
  pub fn ensure_open(&self, uri: &str, lang: &str, ver: DocVersion, text: &str) -> Result<ServerCapabilities, LspError> {
    let caps = self.ensure_initialized()?;
    if lk(&self.sh.open).get(&norm_uri(uri)).copied() == Some(ver.get()) {
      return Ok(caps);
    }
    self.sync_document(uri, lang, ver, text)
  }

  /// # Errors
  /// Returns [`LspError`] on handshake or transport failure.
  pub fn sync_document(&self, uri: &str, lang: &str, ver: DocVersion, text: &str) -> Result<ServerCapabilities, LspError> {
    let caps = self.ensure_initialized()?;
    let key = norm_uri(uri);
    let was_open = lk(&self.sh.open).contains_key(&key);
    let (_, prev) = self.mark_sync(&key);
    let msg = if was_open {
      rpc_notification("textDocument/didChange", obj([("textDocument", obj([("uri", uri.into()), ("version", ver.get().into())])), ("contentChanges", JsonValue::Array(vec![obj([("text", text.into())])]))]))
    } else {
      rpc_notification("textDocument/didOpen", obj([("textDocument", obj([("uri", uri.into()), ("languageId", lang.into()), ("version", ver.get().into()), ("text", text.into())]))]))
    };
    if let Err(e) = self.send(Some(msg)) {
      self.restore_sync(&key, prev);
      return Err(e);
    }
    lk(&self.sh.open).insert(key, ver.get());
    Ok(caps)
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn diagnostics_for_open(&self, uri: &str, lang: &str, ver: DocVersion, buf: &TextBuffer) -> Result<(ServerCapabilities, Vec<RawLspDiagnostic>), LspError> {
    let (caps, mut batch) = self.diagnostics_for_open_batch(&[(uri, lang, ver, buf)])?;
    Ok((caps, batch.pop().unwrap_or_default()))
  }

  /// Queries diagnostics for warm documents in `<= 64`-file chunks without closing them.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn diagnostics_for_open_batch(&self, docs: &[BatchDoc<'_>]) -> Result<(ServerCapabilities, Vec<Vec<RawLspDiagnostic>>), LspError> {
    let caps = self.ensure_initialized()?;
    if docs.is_empty() { return Ok((caps, Vec::new())); }
    let mut out = Vec::with_capacity(docs.len());
    for chunk in docs.chunks(BATCH_CAP) {
      let keys: Vec<String> = chunk.iter().map(|(u, _, _, _)| norm_uri(u)).collect();
      for (uri, lang, ver, buf) in chunk {
        self.ensure_open(uri, lang, *ver, buf.as_str())?;
      }
      if caps.diagnostic_provider {
        match self.pull_chunk(chunk, &keys) {
          Ok(mut d) => { out.append(&mut d); continue; }
          Err(LspError::RpcError(-32601, _)) => {}
          Err(e) => return Err(e),
        }
      }
      let (mut slots, mut waits) = (vec![Vec::new(); chunk.len()], Vec::new());
      {
        let pm = lk(&self.sh.push.0);
        for (idx, ((_, _, ver, _), key)) in chunk.iter().zip(&keys).enumerate() {
          let ms = pm.min_seq.get(key).copied().unwrap_or(0);
          if let Some(r) = pm.entries.get(key).filter(|r| r.0 > ms && r.1.is_none_or(|v| v >= ver.get()) && (r.1.is_some() || r.3.elapsed() >= PUSH_QUIET)) {
            slots[idx].clone_from(&r.2);
          } else {
            waits.push((idx, (key.clone(), ms, ver.get())));
          }
        }
      }
      if !waits.is_empty() {
        let targets: Vec<_> = waits.iter().map(|(_, t)| t.clone()).collect();
        for ((idx, _), diags) in waits.into_iter().zip(self.wait_push_batch(&targets)?) {
          slots[idx] = diags;
        }
      }
      out.append(&mut slots);
    }
    Ok((caps, out))
  }

  /// # Errors
  /// Returns [`LspError`] on transport failure.
  pub fn did_save(&self, uri: &str) -> Result<(), LspError> {
    let _ = self.ensure_initialized()?;
    self.send(Some(rpc_notification("textDocument/didSave", obj([("textDocument", obj([("uri", uri.into())]))]))))
  }

  /// Sends batched `workspace/didChangeWatchedFiles` notifications (`<= 64` items per frame).
  ///
  /// # Errors
  /// Returns [`LspError`] on handshake or transport failure.
  pub fn did_change_watched_files(&self, changes: &[(String, u8)]) -> Result<(), LspError> {
    if changes.is_empty() {
      return Ok(());
    }
    let _ = self.ensure_initialized()?;
    for chunk in changes.chunks(BATCH_CAP) {
      let items: Vec<JsonValue> = chunk
        .iter()
        .map(|(uri, change_type)| obj([("uri", uri.as_str().into()), ("type", u32::from(*change_type).into())]))
        .collect();
      self.send(Some(rpc_notification("workspace/didChangeWatchedFiles", obj([("changes", JsonValue::Array(items))]))))?;
    }
    Ok(())
  }

  /// Queries `workspace/diagnostic` (`<= 1,024` file items), returning `Ok(None)` when unsupported or `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn workspace_diagnostics(&self) -> Result<Option<Vec<WorkspaceDiagnosticItem>>, LspError> {
    let caps = self.ensure_initialized()?;
    if !caps.workspace_diagnostic_provider {
      return Ok(None);
    }
    let params = obj([("previousResultIds", JsonValue::Array(Vec::new()))]);
    match self.req("workspace/diagnostic", params, self.cfg.heavy_rpc_timeout) {
      Ok(JsonValue::Null) | Err(LspError::RpcError(-32601, _)) => Ok(None),
      Ok(val) => {
        let items = val
          .get("items")
          .and_then(JsonValue::as_array)
          .ok_or(LspError::Protocol("invalid workspace/diagnostic"))?;
        let mut out = Vec::with_capacity(items.len().min(MAX_WORKSPACE_DIAG_ITEMS));
        for entry in items.iter().take(MAX_WORKSPACE_DIAG_ITEMS) {
          let Some(uri) = entry.get("uri").and_then(JsonValue::as_str) else {
            continue;
          };
          let diags = if entry.get("kind").and_then(JsonValue::as_str) == Some("unchanged") {
            lk(&self.sh.pull).get(&norm_uri(uri)).map(|cached| cached.1.clone()).unwrap_or_default()
          } else {
            entry.get("items").and_then(JsonValue::as_array).map(parse_diags).unwrap_or_default()
          };
          out.push((uri.to_owned(), diags));
        }
        Ok(Some(out))
      }
      Err(err) => Err(err),
    }
  }

  /// Queries `workspace/symbol` (`<= 256` entries), returning `Ok(None)` when unsupported or `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn workspace_symbols(&self, query: &str) -> Result<Option<Vec<LspWorkspaceSymbol>>, LspError> {
    let caps = self.ensure_initialized()?;
    if !caps.workspace_symbol_provider {
      return Ok(None);
    }
    match self.req("workspace/symbol", obj([("query", query.into())]), self.cfg.heavy_rpc_timeout) {
      Err(LspError::RpcError(-32601, _)) => Ok(None),
      Ok(JsonValue::Null) => Ok(Some(Vec::new())),
      Ok(val) => {
        let arr = val.as_array().ok_or(LspError::Protocol("invalid workspace/symbol"))?;
        Ok(Some(parse_workspace_symbols(arr)))
      }
      Err(err) => Err(err),
    }
  }

  fn opt_req_with_timeout<T>(&self, en: fn(ServerCapabilities) -> bool, method: &'static str, params: JsonValue, timeout: Duration, def: T, parse: impl FnOnce(JsonValue) -> Result<T, LspError>) -> Result<T, LspError> {
    if !en(self.ensure_initialized()?) { return Ok(def); }
    match self.req(method, params, timeout) {
      Ok(JsonValue::Null) | Err(LspError::RpcError(-32601, _)) => Ok(def),
      Ok(val) => parse(val),
      Err(err) => Err(err),
    }
  }

  fn opt_req<T>(&self, en: fn(ServerCapabilities) -> bool, method: &'static str, params: JsonValue, def: T, parse: impl FnOnce(JsonValue) -> Result<T, LspError>) -> Result<T, LspError> {
    self.opt_req_with_timeout(en, method, params, self.cfg.rpc_timeout, def, parse)
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn hover(&self, uri: &str, pos: LspPosition) -> Result<Option<String>, LspError> {
    self.opt_req(|c| c.hover_provider, "textDocument/hover", td_pos(uri, pos), None, |v| {
      let s = v.get("contents").map(extract_hover).unwrap_or_default();
      let t = s.trim();
      Ok((!t.is_empty()).then(|| cap_utf8(t.to_owned(), 4096)))
    })
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn goto_definition(&self, uri: &str, pos: LspPosition) -> Result<Vec<LspLocation>, LspError> {
    self.opt_req(|c| c.definition_provider, "textDocument/definition", td_pos(uri, pos), Vec::new(), |v| match v {
      JsonValue::Array(a) => Ok(a.iter().take(256).filter_map(parse_loc).collect()),
      o => Ok(parse_loc(&o).into_iter().collect()),
    })
  }

  /// Queries `textDocument/implementation` (`<= 32` raw locations), returning `Ok(None)` when unsupported or `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn goto_implementation(&self, uri: &str, pos: LspPosition) -> Result<Option<Vec<LspLocation>>, LspError> {
    self.opt_req_with_timeout(|c| c.implementation_provider, "textDocument/implementation", td_pos(uri, pos), self.cfg.rpc_timeout, None, |v| match v {
      JsonValue::Array(a) => Ok(Some(a.iter().take(MAX_RAW_LOCATIONS).filter_map(parse_loc).collect())),
      o => Ok(Some(parse_loc(&o).into_iter().collect())),
    })
  }

  /// Queries `textDocument/typeDefinition` (`<= 32` raw locations), returning `Ok(None)` when unsupported or `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn goto_type_definition(&self, uri: &str, pos: LspPosition) -> Result<Option<Vec<LspLocation>>, LspError> {
    self.opt_req_with_timeout(|c| c.type_definition_provider, "textDocument/typeDefinition", td_pos(uri, pos), self.cfg.rpc_timeout, None, |v| match v {
      JsonValue::Array(a) => Ok(Some(a.iter().take(MAX_RAW_LOCATIONS).filter_map(parse_loc).collect())),
      o => Ok(Some(parse_loc(&o).into_iter().collect())),
    })
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or RPC failures.
  pub fn references(&self, uri: &str, pos: LspPosition) -> Result<Vec<LspLocation>, LspError> {
    let p = obj([("textDocument", obj([("uri", uri.into())])), ("position", pos_json(pos)), ("context", obj([("includeDeclaration", false.into())]))]);
    self.opt_req_with_timeout(|c| c.references_provider, "textDocument/references", p, self.cfg.heavy_rpc_timeout, Vec::new(), |v| {
      Ok(v.as_array().ok_or(LspError::Protocol("invalid references"))?.iter().take(5000).filter_map(parse_loc).collect())
    })
  }

  /// Queries `textDocument/documentSymbol` and iteratively flattens `DocumentSymbol` / `SymbolInformation`
  /// entries. Returns `Ok(None)` iff `documentSymbolProvider` is false or the server replies `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn document_symbols(&self, uri: &str) -> Result<Option<Vec<LspDocumentSymbol>>, LspError> {
    let caps = self.ensure_initialized()?;
    if !caps.document_symbol_provider {
      return Ok(None);
    }
    let params = obj([("textDocument", obj([("uri", uri.into())]))]);
    match self.req("textDocument/documentSymbol", params, self.cfg.rpc_timeout) {
      Err(LspError::RpcError(-32601, _)) => Ok(None),
      Ok(JsonValue::Null) => Ok(Some(Vec::new())),
      Ok(val) => {
        let arr = val.as_array().ok_or(LspError::Protocol("invalid documentSymbol"))?;
        Ok(Some(parse_document_symbols(arr, uri)))
      }
      Err(err) => Err(err),
    }
  }

  /// Queries `textDocument/prepareCallHierarchy`.
  /// Returns `Ok(None)` iff `callHierarchyProvider` is false or `-32601`;
  /// returns `Ok(Some(None))` when supported but no call hierarchy item exists at `pos`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn prepare_call_hierarchy(&self, uri: &str, pos: LspPosition) -> Result<Option<Option<JsonValue>>, LspError> {
    let caps = self.ensure_initialized()?;
    if !caps.call_hierarchy_provider {
      return Ok(None);
    }
    let prep_val = match self.req("textDocument/prepareCallHierarchy", td_pos(uri, pos), self.cfg.rpc_timeout) {
      Err(LspError::RpcError(-32601, _)) => return Ok(None),
      Ok(JsonValue::Null) => return Ok(Some(None)),
      Ok(val) => val,
      Err(err) => return Err(err),
    };
    match prep_val {
      JsonValue::Array(mut items) => {
        if items.is_empty() {
          Ok(Some(None))
        } else {
          Ok(Some(Some(items.swap_remove(0))))
        }
      }
      item @ JsonValue::Object(_) => Ok(Some(Some(item))),
      _ => Err(LspError::Protocol("invalid prepareCallHierarchy")),
    }
  }

  /// Queries `callHierarchy/incomingCalls` for a previously prepared `CallHierarchyItem`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn incoming_calls_for_item(&self, item: JsonValue) -> Result<Option<Vec<LspIncomingCall>>, LspError> {
    let calls_val = match self.req("callHierarchy/incomingCalls", obj([("item", item)]), self.cfg.heavy_rpc_timeout) {
      Err(LspError::RpcError(-32601, _)) => return Ok(None),
      Ok(JsonValue::Null) => return Ok(Some(Vec::new())),
      Ok(val) => val,
      Err(err) => return Err(err),
    };
    let arr = calls_val.as_array().ok_or(LspError::Protocol("invalid incomingCalls"))?;
    Ok(Some(parse_incoming_calls(arr)))
  }

  /// Queries `callHierarchy/outgoingCalls` for a previously prepared `CallHierarchyItem`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn outgoing_calls_for_item(&self, item: JsonValue) -> Result<Option<Vec<LspOutgoingCall>>, LspError> {
    let calls_val = match self.req("callHierarchy/outgoingCalls", obj([("item", item)]), self.cfg.heavy_rpc_timeout) {
      Err(LspError::RpcError(-32601, _)) => return Ok(None),
      Ok(JsonValue::Null) => return Ok(Some(Vec::new())),
      Ok(val) => val,
      Err(err) => return Err(err),
    };
    let arr = calls_val.as_array().ok_or(LspError::Protocol("invalid outgoingCalls"))?;
    Ok(Some(parse_outgoing_calls(arr)))
  }

  /// Queries `textDocument/prepareCallHierarchy` + `callHierarchy/incomingCalls`.
  /// Returns `Ok(None)` iff `callHierarchyProvider` is false or the server replies `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn incoming_calls(&self, uri: &str, pos: LspPosition) -> Result<Option<Vec<LspIncomingCall>>, LspError> {
    let Some(item_opt) = self.prepare_call_hierarchy(uri, pos)? else {
      return Ok(None);
    };
    let Some(item) = item_opt else {
      return Ok(Some(Vec::new()));
    };
    self.incoming_calls_for_item(item)
  }

  /// Queries `textDocument/prepareCallHierarchy` + `callHierarchy/outgoingCalls`.
  /// Returns `Ok(None)` iff `callHierarchyProvider` is false or the server replies `-32601`.
  ///
  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed payload, or non-`-32601` RPC failures.
  pub fn outgoing_calls(&self, uri: &str, pos: LspPosition) -> Result<Option<Vec<LspOutgoingCall>>, LspError> {
    let Some(item_opt) = self.prepare_call_hierarchy(uri, pos)? else {
      return Ok(None);
    };
    let Some(item) = item_opt else {
      return Ok(Some(Vec::new()));
    };
    self.outgoing_calls_for_item(item)
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, malformed edits, or cross-URI `WorkspaceEdit`s.
  pub fn code_action_edits(&self, uri: &str, range: LspRange) -> Result<Vec<LspTextEdit>, LspError> {
    let p = obj([("textDocument", obj([("uri", uri.into())])), ("range", range_json(range)), ("context", obj([("diagnostics", JsonValue::Array(Vec::new())), ("only", JsonValue::Array(vec!["source.fixAll".into(), "source.organizeImports".into()]))]))]);
    let tgt = norm_uri(uri);
    self.opt_req(|c| c.code_action_provider, "textDocument/codeAction", p, Vec::new(), |v| {
      let mut acts = Vec::new();
      for a in v.as_array().ok_or(LspError::Protocol("invalid codeAction"))? {
        let ok_kind = a.get("kind").and_then(JsonValue::as_str).is_some_and(|k| {
          k.starts_with("source.fixAll") || k.starts_with("source.organizeImports")
            || (k.starts_with("quickfix") && a.get("isPreferred").and_then(JsonValue::as_bool) == Some(true))
        });
        if !ok_kind { continue; }
        let Some(ed) = a.get("edit").filter(|x| !x.is_null()) else { continue };
        let e = extract_ws_edits(ed, &tgt)?;
        if !e.is_empty() { acts.push((a.get("kind").and_then(JsonValue::as_str).is_some_and(|k| k.starts_with("source.fixAll")), e)); }
      }
      acts.sort_by_key(|(f, _)| !*f);
      let mut out: Vec<LspTextEdit> = Vec::new();
      for (_, e) in acts {
        if out.is_empty() { out = e; } else if e.iter().all(|c| out.iter().all(|x| !ranges_overlap(c.range, x.range))) { out.extend(e); }
      }
      Ok(out)
    })
  }

  /// # Errors
  /// Returns [`LspError`] on transport, timeout, or malformed `TextEdit`s.
  pub fn formatting_edits(&self, uri: &str) -> Result<Vec<LspTextEdit>, LspError> {
    let p = obj([("textDocument", obj([("uri", uri.into())])), ("options", obj([("tabSize", 2.into()), ("insertSpaces", true.into())]))]);
    self.opt_req(|c| c.formatting_provider, "textDocument/formatting", p, Vec::new(), |v| parse_text_edits(Some(&v)))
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
      let mut seqs = Vec::with_capacity(chunk.len());
      for ((uri, lang, ver, buf), key) in chunk.iter().zip(&keys) {
        let was_open = lk(&self.sh.open).contains_key(key);
        let (s0, prev) = self.mark_sync(key);
        let msg = if was_open {
          rpc_notification("textDocument/didChange", obj([("textDocument", obj([("uri", (*uri).into()), ("version", ver.get().into())])), ("contentChanges", JsonValue::Array(vec![obj([("text", buf.as_str().into())])]))]))
        } else {
          rpc_notification("textDocument/didOpen", obj([("textDocument", obj([("uri", (*uri).into()), ("languageId", (*lang).into()), ("version", ver.get().into()), ("text", buf.as_str().into())]))]))
        };
        if let Err(e) = self.send(Some(msg)) {
          self.restore_sync(key, prev);
          return Err(e);
        }
        lk(&self.sh.open).insert(key.clone(), ver.get());
        seqs.push((key.clone(), s0, ver.get()));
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
    if lk(&self.sh.open).contains_key(&key) {
      self.send(Some(rpc_notification("textDocument/didClose", obj([("textDocument", obj([("uri", uri.into())]))]))))?;
      lk(&self.sh.open).remove(&key);
    }
    {
      let mut pm = lk(&self.sh.push.0);
      pm.entries.remove(&key);
      pm.min_seq.remove(&key);
    }
    lk(&self.sh.pull).remove(&key);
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

  pub fn wait_drained(&self, max_wait: Duration) {
    let ttl = self.cfg.heavy_rpc_timeout.max(self.cfg.rpc_timeout).max(Duration::from_millis(250));
    let (dl, (lock, cvar)) = (Instant::now() + max_wait, &self.sh.draining);
    let mut g = lk(lock);
    loop {
      let now = Instant::now();
      g.retain(|_, t| now.saturating_duration_since(*t) < ttl);
      if g.is_empty() || now >= dl { break; }
      let exp = g.values().map(|t| *t + ttl).min().unwrap_or(dl);
      let wait = dl.min(exp).saturating_duration_since(now);
      g = cvar.wait_timeout(g, wait).unwrap_or_else(PoisonError::into_inner).0;
    }
  }

  fn mark_draining(&self, ids: impl IntoIterator<Item = u64>) {
    let (now, ttl) = (Instant::now(), self.cfg.heavy_rpc_timeout.max(self.cfg.rpc_timeout).max(Duration::from_millis(250)));
    let mut dr = lk(&self.sh.draining.0);
    dr.retain(|_, t| now.saturating_duration_since(*t) < ttl);
    for id in ids {
      if dr.len() < 256 { dr.insert(id, now); }
    }
  }

  fn register_pending(&self, id: u64, tx: SyncSender<Result<JsonValue, LspError>>) -> Result<(), LspError> {
    // Lock order matches `dead()` (`state.0` -> `pending`) so a concurrent close
    // either fails here immediately or drains `id` from `pending`.
    let st = lk(&self.sh.state.0);
    if let State::Closed(reason) = &*st {
      return Err(LspError::ServerClosed(reason.clone()));
    }
    lk(&self.sh.pending).insert(id, tx);
    Ok(())
  }

  fn req(&self, m: &'static str, p: JsonValue, timeout: Duration) -> Result<JsonValue, LspError> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel(1);
    self.register_pending(id, tx)?;
    if let Err(e) = self.send(Some(rpc_request(id, m, p))) { lk(&self.sh.pending).remove(&id); return Err(e); }
    match rx.recv_timeout(timeout) {
      Ok(r) => r,
      Err(RecvTimeoutError::Timeout) => { lk(&self.sh.pending).remove(&id); self.mark_draining([id]); Err(LspError::Timeout(m)) }
      Err(RecvTimeoutError::Disconnected) => Err(self.sh.closed()),
    }
  }

  fn send(&self, mut f: Option<JsonValue>) -> Result<(), LspError> {
    let Some(tx) = &self.w_tx else { return Err(self.sh.closed()); };
    let dl = Instant::now() + self.cfg.rpc_timeout;
    let mut wait = Duration::from_micros(100);
    loop {
      match tx.try_send(f) {
        Ok(()) => return Ok(()),
        Err(TrySendError::Disconnected(_)) => return Err(self.sh.closed()),
        Err(TrySendError::Full(ret)) => {
          if self.sh.stopping.load(Ordering::Relaxed) { return Err(LspError::OutboundQueueFull); }
          let now = Instant::now();
          if now >= dl { return Err(LspError::OutboundQueueFull); }
          f = ret;
          thread::sleep(wait.min(dl.saturating_duration_since(now)));
          wait = (wait * 2).min(Duration::from_millis(2));
        }
      }
    }
  }

  fn pull_chunk(&self, chunk: &[BatchDoc<'_>], keys: &[String]) -> Result<Vec<Vec<RawLspDiagnostic>>, LspError> {
    let mut waiters = Vec::with_capacity(chunk.len());
    for ((uri, _, _, _), key) in chunk.iter().zip(keys) {
      let mut p = vec![("textDocument", obj([("uri", (*uri).into())]))];
      if let Some(pid) = lk(&self.sh.pull).get(key).map(|e| e.0.clone()) { p.push(("previousResultId", pid.into())); }
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let (tx, rx) = mpsc::sync_channel(1);
      if let Err(e) = self.register_pending(id, tx) {
        let mut pend = lk(&self.sh.pending);
        for (oid, _, _) in &waiters { pend.remove(oid); }
        return Err(e);
      }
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
          {
            let mut pend = lk(&self.sh.pending);
            pend.remove(id);
            for (oid, _, _) in &waiters[idx + 1..] { pend.remove(oid); }
          }
          self.mark_draining(std::iter::once(*id).chain(waiters[idx + 1..].iter().map(|(oid, _, _)| *oid)));
          return Err(LspError::Timeout("textDocument/diagnostic"));
        }
        Err(RecvTimeoutError::Disconnected) => {
          {
            let mut pend = lk(&self.sh.pending);
            for (oid, _, _) in &waiters[idx + 1..] { pend.remove(oid); }
          }
          return Err(self.sh.closed());
        }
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
      if pm.closed { return Err(self.sh.closed()); }
      let now = Instant::now();
      if now >= dl { break; }
      let rem = dl.saturating_duration_since(now);
      let (mut all_pushed, mut need_quiet, mut latest_at) = (true, false, st);

      for (key, seq0, exp) in targets {
        if let Some(r) = pm.entries.get(key).filter(|r| r.0 > *seq0) {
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
    Ok(targets.iter().map(|(k, seq0, _)| pm.entries.get(k).filter(|r| r.0 > *seq0).map(|r| r.2.clone()).unwrap_or_default()).collect())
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

fn progress_token_key(token: Option<&JsonValue>) -> Option<String> {
  let v = token?;
  match v {
    JsonValue::Str(_) | JsonValue::Num(_) => {
      let mut s = to_json_string(v);
      if s.len() > MAX_PROGRESS_TOKEN_BYTES {
        let mut cut = MAX_PROGRESS_TOKEN_BYTES;
        while cut > 0 && !s.is_char_boundary(cut) { cut -= 1; }
        s.truncate(cut);
      }
      Some(s)
    }
    _ => None,
  }
}

fn evict_oldest_progress(map: &mut HashMap<String, Instant>, key: &str) {
  if !map.contains_key(key) && map.len() >= MAX_PROGRESS_TOKENS
    && let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone())
  {
    map.remove(&oldest);
  }
}

fn on_msg(msg: &JsonValue, rtx: &SyncSender<Option<JsonValue>>, sh: &Shared) {
  match (msg.get("method").and_then(JsonValue::as_str), msg.get("id")) {
    (None, Some(id_v)) => {
      let Some(id) = id_v.as_u64() else { return };
      if lk(&sh.draining.0).remove(&id).is_some() { sh.draining.1.notify_all(); }
      let Some(tx) = lk(&sh.pending).remove(&id) else { return };
      let out = msg.get("error").map_or_else(
        || Ok(msg.get("result").cloned().unwrap_or(JsonValue::Null)),
        |eo| Err(LspError::RpcError(eo.get("code").and_then(JsonValue::as_i64).unwrap_or(-32603), eo.get("message").and_then(JsonValue::as_str).map_or_else(|| to_json_string(eo), str::to_owned))),
      );
      let _ = tx.try_send(out);
      let mut pg = lk(&sh.progress.0);
      if pg.ready_at.is_some() && !pg.saw_completed_rpc_or_progress {
        pg.saw_completed_rpc_or_progress = true;
        sh.progress.1.notify_all();
      }
    }
    (Some("$/progress"), None) => {
      let Some(p) = msg.get("params") else { return };
      let Some(key) = progress_token_key(p.get("token")) else { return };
      let Some(kind) = p.get("value").and_then(|v| v.get("kind")).and_then(JsonValue::as_str) else { return };
      let now = Instant::now();
      let mut pg = lk(&sh.progress.0);
      pg.prune(now);
      match kind {
        "begin" => {
          pg.created_pending.remove(&key);
          evict_oldest_progress(&mut pg.active_tokens, &key);
          pg.active_tokens.insert(key, now);
          sh.progress.1.notify_all();
        }
        "report" => {
          if let Some(ts) = pg.active_tokens.get_mut(&key) { *ts = now; }
        }
        "end" => {
          pg.created_pending.remove(&key);
          pg.active_tokens.remove(&key);
          pg.saw_completed_rpc_or_progress = true;
          sh.progress.1.notify_all();
        }
        _ => {}
      }
    }
    (Some("textDocument/publishDiagnostics"), None) => {
      let Some(p) = msg.get("params") else { return };
      let Some(u) = p.get("uri").and_then(JsonValue::as_str) else { return };
      let ver = p.get("version").and_then(JsonValue::as_i64).and_then(|v| i32::try_from(v).ok());
      let diags = p.get("diagnostics").and_then(JsonValue::as_array).map(parse_diags).unwrap_or_default();
      let (mut pm, k) = (lk(&sh.push.0), norm_uri(u));
      if let (Some((pseq, Some(pv), _, _)), Some(nv)) = (pm.entries.get(&k), ver)
        && *pseq > pm.min_seq.get(&k).copied().unwrap_or(0) && nv < *pv
      {
        return;
      }
      if !pm.entries.contains_key(&k) && pm.entries.len() >= PUSH_MAP_CAP
        && let Some(evict) = pm.entries.iter().min_by_key(|(_, v)| v.3).map(|(ek, _)| ek.clone())
      {
        pm.entries.remove(&evict);
      }
      pm.next_seq = pm.next_seq.saturating_add(1);
      let seq = pm.next_seq;
      pm.entries.insert(k, (seq, ver, diags, Instant::now()));
      sh.push.1.notify_all();
    }
    (Some(m), Some(id_v)) => {
      let id = id_v.clone();
      let rep = match m {
        "workspace/applyEdit" => rpc_response_ok(id, obj([("applied", false.into()), ("failureReason", "rejected".into())])),
        "workspace/configuration" => rpc_response_ok(id, JsonValue::Array(vec![JsonValue::Null; msg.get("params").and_then(|p| p.get("items")).and_then(JsonValue::as_array).map_or(0, <[JsonValue]>::len)])),
        "window/workDoneProgress/create" => {
          if let Some(key) = progress_token_key(msg.get("params").and_then(|p| p.get("token"))) {
            let now = Instant::now();
            let mut pg = lk(&sh.progress.0);
            pg.prune(now);
            if !pg.active_tokens.contains_key(&key) {
              evict_oldest_progress(&mut pg.created_pending, &key);
              pg.created_pending.insert(key, now);
              sh.progress.1.notify_all();
            }
          }
          rpc_response_ok(id, JsonValue::Null)
        }
        "client/registerCapability" | "client/unregisterCapability" | "workspace/diagnostic/refresh" => rpc_response_ok(id, JsonValue::Null),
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

fn cap_on(c: Option<&JsonValue>, k: &str) -> bool { c.and_then(|x| x.get(k)).is_some_and(|v| !v.is_null() && v.as_bool() != Some(false)) }
fn pos_json(p: LspPosition) -> JsonValue { obj([("line", p.line.into()), ("character", p.character.into())]) }
fn range_json(r: LspRange) -> JsonValue { obj([("start", pos_json(r.start)), ("end", pos_json(r.end))]) }
fn td_pos(uri: &str, p: LspPosition) -> JsonValue { obj([("textDocument", obj([("uri", uri.into())])), ("position", pos_json(p))]) }

fn parse_range(r: &JsonValue) -> Option<LspRange> {
  let (s, e) = (r.get("start")?, r.get("end")?);
  Some(LspRange {
    start: LspPosition { line: s.get("line")?.as_u32()?, character: s.get("character")?.as_u32()? },
    end: LspPosition { line: e.get("line")?.as_u32()?, character: e.get("character")?.as_u32()? },
  })
}

fn parse_loc(it: &JsonValue) -> Option<LspLocation> {
  if let Some(u) = it.get("uri").and_then(JsonValue::as_str) { return Some(LspLocation { uri: u.to_owned(), range: parse_range(it.get("range")?)? }); }
  let u = it.get("targetUri")?.as_str()?;
  Some(LspLocation { uri: u.to_owned(), range: it.get("targetSelectionRange").or_else(|| it.get("targetRange")).and_then(parse_range)? })
}

fn extract_hover(c: &JsonValue) -> String {
  match c {
    JsonValue::Str(s) => s.clone(),
    JsonValue::Object(_) => match (c.get("language").and_then(JsonValue::as_str), c.get("value").and_then(JsonValue::as_str)) {
      (Some(l), Some(v)) if !v.trim().is_empty() => format!("```{l}\n{v}\n```"),
      (_, Some(v)) => v.to_owned(),
      _ => String::new(),
    },
    JsonValue::Array(a) => a.iter().take(32).map(extract_hover).filter(|s| !s.trim().is_empty()).collect::<Vec<_>>().join("\n\n"),
    _ => String::new(),
  }
}

fn cap_utf8(mut s: String, max_b: usize) -> String {
  if s.len() <= max_b { return s; }
  let mut c = max_b.saturating_sub(3);
  while c > 0 && !s.is_char_boundary(c) { c -= 1; }
  s.truncate(c); if max_b >= 3 { s.push_str("..."); }
  s
}

fn parse_text_edits(v: Option<&JsonValue>) -> Result<Vec<LspTextEdit>, LspError> {
  let Some(arr) = v.and_then(JsonValue::as_array) else { return Err(LspError::Protocol("invalid TextEdit[]")) };
  arr.iter().map(|it| Ok(LspTextEdit {
    range: it.get("range").and_then(parse_range).ok_or(LspError::Protocol("invalid TextEdit.range"))?,
    new_text: it.get("newText").and_then(JsonValue::as_str).ok_or(LspError::Protocol("invalid TextEdit.newText"))?.to_owned(),
  })).collect()
}

fn extract_ws_edits(ed: &JsonValue, target: &str) -> Result<Vec<LspTextEdit>, LspError> {
  let mut ch = Vec::new();
  if let Some(JsonValue::Object(entries)) = ed.get("changes") {
    for (u, v) in entries {
      if norm_uri(u) != target { return Err(LspError::Protocol("cross-URI workspace edit rejected")); }
      ch.extend(parse_text_edits(Some(v))?);
    }
  }
  if let Some(JsonValue::Array(dcs)) = ed.get("documentChanges") {
    let mut dc_out = Vec::new();
    for dc in dcs {
      if dc.get("kind").is_some() { return Err(LspError::Protocol("workspace resource operation rejected")); }
      let du = dc.get("textDocument").and_then(|t| t.get("uri")).and_then(JsonValue::as_str).ok_or(LspError::Protocol("missing textDocument.uri"))?;
      if norm_uri(du) != target { return Err(LspError::Protocol("cross-URI workspace edit rejected")); }
      dc_out.extend(parse_text_edits(dc.get("edits"))?);
    }
    return Ok(dc_out);
  }
  Ok(ch)
}

fn ranges_overlap(a: LspRange, b: LspRange) -> bool {
  let pt = |p: LspPosition| (p.line, p.character);
  (pt(a.start) == pt(a.end) && pt(b.start) == pt(b.end) && pt(a.start) == pt(b.start)) || (pt(a.start) < pt(b.end) && pt(b.start) < pt(a.end))
}

fn parse_diags(items: &[JsonValue]) -> Vec<RawLspDiagnostic> {
  items.iter().filter_map(|it| {
    let range = parse_range(it.get("range")?)?;
    let severity = it.get("severity").and_then(JsonValue::as_u64).and_then(|v| u8::try_from(v).ok()).unwrap_or(1);
    let code = it.get("code").and_then(|c| c.as_str().map(str::to_owned).or_else(|| c.as_i64().map(|i| i.to_string())));
    Some(RawLspDiagnostic { range, severity, code, source: it.get("source").and_then(JsonValue::as_str).map(str::to_owned), message: it.get("message").and_then(JsonValue::as_str).unwrap_or("").to_owned() })
  }).collect()
}

fn cap_sym_name(raw: &str) -> String {
  cap_utf8(raw.to_owned(), MAX_SYMBOL_NAME_BYTES)
}

fn parse_document_symbols(arr: &[JsonValue], target_uri: &str) -> Vec<LspDocumentSymbol> {
  let target_norm = norm_uri(target_uri);
  let mut out = Vec::with_capacity(arr.len().min(MAX_RAW_DOCUMENT_SYMBOLS));
  let mut stack: Vec<(&JsonValue, usize, Option<String>)> = Vec::with_capacity(arr.len().min(MAX_RAW_DOCUMENT_SYMBOLS));
  for item in arr.iter().take(MAX_RAW_DOCUMENT_SYMBOLS).rev() {
    stack.push((item, 0, None));
  }
  let mut inspected = 0usize;
  let max_inspected = MAX_RAW_DOCUMENT_SYMBOLS.saturating_mul(4);
  while let Some((node, depth, container)) = stack.pop() {
    if out.len() >= MAX_RAW_DOCUMENT_SYMBOLS || inspected >= max_inspected {
      break;
    }
    inspected += 1;
    let Some(raw_name) = node.get("name").and_then(JsonValue::as_str).filter(|s| !s.is_empty()) else {
      continue;
    };
    let kind = node.get("kind").and_then(JsonValue::as_u64).and_then(|v| u8::try_from(v).ok()).unwrap_or(0);
    if let Some(loc) = node.get("location") {
      let Some(loc_uri) = loc.get("uri").and_then(JsonValue::as_str) else { continue };
      if norm_uri(loc_uri) != target_norm {
        continue;
      }
      let Some(range) = loc.get("range").and_then(parse_range) else { continue };
      let sym_container = node
        .get("containerName")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(cap_sym_name);
      out.push(LspDocumentSymbol { name: cap_sym_name(raw_name), kind, range, container: sym_container });
      continue;
    }
    let Some(range) = node.get("range").or_else(|| node.get("selectionRange")).and_then(parse_range) else {
      continue;
    };
    let name = cap_sym_name(raw_name);
    if depth + 1 < MAX_SYMBOL_TREE_DEPTH
      && let Some(children) = node.get("children").and_then(JsonValue::as_array)
    {
      let rem = MAX_RAW_DOCUMENT_SYMBOLS.saturating_sub(out.len() + 1);
      for child in children.iter().take(rem).rev() {
        stack.push((child, depth + 1, Some(name.clone())));
      }
    }
    out.push(LspDocumentSymbol { name, kind, range, container });
  }
  out
}

fn parse_call_entries(arr: &[JsonValue], item_key: &str) -> Vec<(String, u8, String, LspRange, Option<LspRange>)> {
  let mut out = Vec::with_capacity(arr.len().min(MAX_RAW_INCOMING_CALLS));
  for item in arr.iter().take(MAX_RAW_INCOMING_CALLS) {
    let Some(target) = item.get(item_key) else { continue };
    let Some(raw_name) = target.get("name").and_then(JsonValue::as_str).filter(|s| !s.is_empty()) else { continue };
    let Some(uri) = target.get("uri").and_then(JsonValue::as_str) else { continue };
    let Some(selection_range) = target.get("selectionRange").or_else(|| target.get("range")).and_then(parse_range) else {
      continue;
    };
    let kind = target.get("kind").and_then(JsonValue::as_u64).and_then(|v| u8::try_from(v).ok()).unwrap_or(0);
    let call_site = item.get("fromRanges").and_then(JsonValue::as_array).and_then(|rs| rs.iter().find_map(parse_range));
    out.push((cap_sym_name(raw_name), kind, uri.to_owned(), selection_range, call_site));
  }
  out
}

fn parse_incoming_calls(arr: &[JsonValue]) -> Vec<LspIncomingCall> {
  parse_call_entries(arr, "from")
    .into_iter()
    .map(|(name, kind, uri, selection_range, call_site)| LspIncomingCall { name, kind, uri, selection_range, call_site })
    .collect()
}

fn parse_outgoing_calls(arr: &[JsonValue]) -> Vec<LspOutgoingCall> {
  parse_call_entries(arr, "to")
    .into_iter()
    .map(|(name, kind, uri, selection_range, call_site)| LspOutgoingCall { name, kind, uri, selection_range, call_site })
    .collect()
}

fn parse_workspace_symbols(arr: &[JsonValue]) -> Vec<LspWorkspaceSymbol> {
  let zero_range = LspRange {
    start: LspPosition { line: 0, character: 0 },
    end: LspPosition { line: 0, character: 0 },
  };
  let mut out = Vec::with_capacity(arr.len().min(MAX_RAW_WORKSPACE_SYMBOLS));
  for item in arr.iter().take(MAX_RAW_WORKSPACE_SYMBOLS) {
    let Some(raw_name) = item.get("name").and_then(JsonValue::as_str).filter(|s| !s.is_empty()) else { continue };
    let Some(loc) = item.get("location") else { continue };
    let Some(uri) = loc.get("uri").and_then(JsonValue::as_str).filter(|s| !s.is_empty()) else { continue };
    let range = loc.get("range").and_then(parse_range).unwrap_or(zero_range);
    let kind = item.get("kind").and_then(JsonValue::as_u64).and_then(|v| u8::try_from(v).ok()).unwrap_or(0);
    let container = item
      .get("containerName")
      .and_then(JsonValue::as_str)
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(cap_sym_name);
    out.push(LspWorkspaceSymbol {
      name: cap_sym_name(raw_name),
      kind,
      uri: uri.to_owned(),
      range,
      container,
    });
  }
  out
}

#[must_use]
pub fn norm_uri(uri: &str) -> String {
  const HEX: &[u8; 16] = b"0123456789ABCDEF";
  let hx = |b: u8| match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None };
  let (bytes, mut out, mut i) = (uri.as_bytes(), Vec::with_capacity(uri.len()), 0);
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (hx(bytes[i + 1]), hx(bytes[i + 2]))
    {
      let v = (hi << 4) | lo;
      if v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~') { out.push(v); }
      else { out.extend_from_slice(&[b'%', HEX[usize::from(hi)], HEX[usize::from(lo)]]); }
      i += 3; continue;
    }
    out.push(bytes[i]); i += 1;
  }
  let mut s = String::from_utf8(out).unwrap_or_else(|_| uri.to_owned()).replace("%3A", ":");
  if s.len() >= 17 && s.as_bytes()[..17].eq_ignore_ascii_case(b"file://localhost/") { s = format!("file:///{}", &s[17..]); }
  if let Some(r) = s.strip_prefix("file:///")
    && r.len() >= 2 && r.as_bytes()[0].is_ascii_alphabetic() && r.as_bytes()[1] == b':'
  {
    return format!("file:///{}{}", char::from(r.as_bytes()[0]).to_ascii_uppercase(), &r[1..]);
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

  #[test]
  fn build_command_applies_env_overrides_after_scrub() {
    let cfg = LspSpawnConfig::new("srv", PathBuf::from("/opt/srv"), vec!["--stdio".into()], "file:///w", std::env::temp_dir())
      .with_env_overrides(&[("GOTOOLCHAIN", "local")], &["GOFLAGS", "NODE_OPTIONS"]);
    let cmd = LspServerHandle::build_command(&cfg);
    let envs: Vec<(String, Option<String>)> = cmd.get_envs()
      .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|x| x.to_string_lossy().into_owned())))
      .collect();
    let lookup = |name: &str| envs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone());
    assert_eq!(lookup("GOTOOLCHAIN"), Some(Some("local".to_owned())));
    assert_eq!(lookup("GOFLAGS"), Some(None));
    assert_eq!(lookup("NODE_OPTIONS"), Some(None));
    if cfg!(windows) { assert_eq!(lookup("node_options"), Some(None), "Windows env removal must be case-insensitive"); }
    assert_eq!(lookup("GITHUB_TOKEN"), Some(None), "secret scrub must still apply");
    assert_eq!(cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>(), vec!["--stdio".to_owned()]);
  }

  #[test]
  fn initialize_emits_initialization_options_only_when_configured() -> Result<(), Box<dyn std::error::Error>> {
    for with_opts in [false, true] {
      let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
      let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
      let seen_init = Arc::new(Mutex::new(None::<JsonValue>));
      let seen_s = Arc::clone(&seen_init);
      let srv = thread::spawn(move || -> Result<(), FrameError> {
        let (mut b, mut rb) = (Vec::new(), Vec::new());
        let init_msg = read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof)?;
        *lk(&seen_s) = init_msg.get("params").cloned();
        let id = init_msg.get("id").cloned().unwrap_or(JsonValue::Null);
        write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", obj(Vec::<(&str, JsonValue)>::new()))])), &mut b)?;
        let _ = read_content_length_frame(&mut sr, &mut rb)?;
        if let Some(sd) = read_content_length_frame(&mut sr, &mut rb)? {
          write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut b)?;
        }
        sc.close();
        Ok(())
      });
      let mut cfg = LspSpawnConfig::new("astro-ls", PathBuf::from("/astro"), Vec::new(), "file:///w", PathBuf::from("."));
      if with_opts {
        cfg = cfg.with_initialization_options(obj([("typescript", obj([("tsdk", "/w/node_modules/typescript/lib".into())]))]));
      }
      let mut h = LspServerHandle::start(cfg, s2c, c2s.clone(), None, None, None)?;
      h.ensure_initialized()?;
      h.shutdown();
      c2s.close();
      let _ = srv.join();
      let params = lk(&seen_init).take().ok_or("missing initialize params")?;
      if with_opts {
        assert_eq!(
          params.get("initializationOptions").and_then(|o| o.get("typescript")).and_then(|t| t.get("tsdk")).and_then(JsonValue::as_str),
          Some("/w/node_modules/typescript/lib")
        );
      } else {
        assert!(params.get("initializationOptions").is_none());
      }
    }
    Ok(())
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
    let mut h = LspServerHandle::start(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), "file:///w", PathBuf::from(".")), s2c, c2s.clone(), None, None, None)?;
    let buf = TextBuffer::new("bad\n");
    let (caps, d1) = h.check_document("file:///w/a.py", "python", DocVersion::INITIAL, &buf)?;
    assert_eq!((caps.position_encoding, d1.len()), (PositionEncoding::Utf8, 1));
    assert_eq!(h.check_document("file:///w/a.py", "python", DocVersion::INITIAL.next(), &buf)?.1.len(), 1);
    h.close_document("file:///w/a.py")?;
    assert!(!lk(&h.sh.open).contains_key("file:///w/a.py") && !lk(&h.sh.pull).contains_key("file:///w/a.py"));
    h.shutdown(); c2s.close(); let _ = srv.join();

    // Saturated w_tx(256) shutdown must not deadlock lsp-w
    let (gate, sat_r) = (Arc::new((Mutex::new(false), Condvar::new())), MemPipe::default());
    let mut sat_cfg = LspSpawnConfig::new("s", PathBuf::from("/s"), Vec::new(), "file:///w", PathBuf::from("."));
    sat_cfg.rpc_timeout = Duration::from_millis(20);
    let mut sh_h = LspServerHandle::start(sat_cfg, sat_r.clone(), GateW(Arc::clone(&gate)), None, None, None)?;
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

  #[test]
  fn semantic_ops_shortcircuit_and_cross_uri_rejection() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(norm_uri("file://localhost/c%3a/my%20dir/%61%2ejson"), "file:///C:/my%20dir/a.json");
    assert_eq!(norm_uri("file:///C:/caf%c3%a9/x%7e1.json"), "file:///C:/caf%C3%A9/x~1.json");
    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut b, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let _ = rd()?;
      write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true,"definitionProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}}"#)?, &mut b)?;
      let _ = rd()?;
      let hv = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(hv.get("id").cloned().unwrap_or(JsonValue::Null), obj([("contents", obj([("kind", "markdown".into()), ("value", format!("🦀{}", "a".repeat(5000)).into())]))])), &mut b)?;
      let df = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(df.get("id").cloned().unwrap_or(JsonValue::Null), parse_json(r#"[{"targetUri":"file:///w/b.json","targetSelectionRange":{"start":{"line":2,"character":1},"end":{"line":2,"character":4}}}]"#)?), &mut b)?;
      let ca_bad = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(ca_bad.get("id").cloned().unwrap_or(JsonValue::Null), parse_json(r#"[{"kind":"source.fixAll","edit":{"changes":{"file:///w/evil.json":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"newText":"x"}]}}}]"#)?), &mut b)?;
      let ca_ok = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(ca_ok.get("id").cloned().unwrap_or(JsonValue::Null), parse_json(r#"[{"kind":"source.fixAll","edit":{"changes":{"file:///c%3a/w/%61.json":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"newText":"{}"}]}}}]"#)?), &mut b)?;
      let fm = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(fm.get("id").cloned().unwrap_or(JsonValue::Null), parse_json(r#"[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":2}},"newText":"{}\n"}]"#)?), &mut b)?;
      assert_eq!(rd()?.get("method").and_then(JsonValue::as_str), Some("textDocument/didSave"));
      let sd = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut b)?;
      drop(rd); let _ = read_content_length_frame(&mut sr, &mut rb); sc.close(); Ok(())
    });
    let mut h = LspServerHandle::from_io(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), "file:///w", PathBuf::from(".")), s2c, c2s.clone())?;
    let p0 = LspPosition { line: 0, character: 0 };
    assert_eq!(h.references("file:///C:/w/a.json", p0)?, Vec::new());
    let hov = h.hover("file:///C:/w/a.json", p0)?.ok_or("hover")?;
    assert!(hov.len() <= 4096 && hov.ends_with("..."));
    assert_eq!(h.goto_definition("file:///C:/w/a.json", p0)?.len(), 1);
    assert!(matches!(h.code_action_edits("file:///C:/w/a.json", LspRange { start: p0, end: p0 }), Err(LspError::Protocol(_))));
    assert_eq!(h.code_action_edits("file:///C:/w/a.json", LspRange { start: p0, end: p0 })?.len(), 1);
    assert_eq!(h.formatting_edits("file:///C:/w/a.json")?.len(), 1);
    h.did_save("file:///C:/w/a.json")?;
    assert_eq!(h.workspace_diagnostics()?, None);
    h.shutdown(); c2s.close(); let _ = srv.join();
    Ok(())
  }

  #[test]
  fn workspace_diagnostics_cap_32601_and_watched_files() -> Result<(), Box<dyn std::error::Error>> {
    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let _init = rd()?;
      write_content_length_frame(
        &mut sw,
        &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true}}}}"#)?,
        &mut wb,
      )?;
      let _initialized = rd()?;
      let wf = rd()?;
      assert_eq!(wf.get("method").and_then(JsonValue::as_str), Some("workspace/didChangeWatchedFiles"));
      assert_eq!(wf.get("params").and_then(|p| p.get("changes")).and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(2));
      let wd1 = rd()?;
      assert_eq!(wd1.get("method").and_then(JsonValue::as_str), Some("workspace/diagnostic"));
      let many_items: Vec<JsonValue> = (0..1050_u32)
        .map(|idx| {
          obj([
            ("kind", "full".into()),
            ("uri", format!("file:///w/f{idx}.py").into()),
            ("items", JsonValue::Array(Vec::new())),
          ])
        })
        .collect();
      write_content_length_frame(&mut sw, &rpc_response_ok(wd1.get("id").cloned().unwrap_or(JsonValue::Null), obj([("items", JsonValue::Array(many_items))])), &mut wb)?;
      let wd2 = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_err(wd2.get("id").cloned().unwrap_or(JsonValue::Null), -32601, "Method not found"), &mut wb)?;
      let sd = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb)?;
      drop(rd);
      let _ = read_content_length_frame(&mut sr, &mut rb);
      sc.close();
      Ok(())
    });
    let mut handle = LspServerHandle::from_io(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), "file:///w", PathBuf::from(".")), s2c, c2s.clone())?;
    let caps = handle.ensure_initialized()?;
    assert!(caps.diagnostic_provider && caps.workspace_diagnostic_provider);
    handle.did_change_watched_files(&[
      ("file:///w/a.py".into(), FILE_CHANGE_CHANGED),
      ("file:///w/b.py".into(), FILE_CHANGE_DELETED),
    ])?;
    let ws_diags = handle.workspace_diagnostics()?.ok_or("expected workspace diags")?;
    assert_eq!(ws_diags.len(), 1024);
    assert_eq!(handle.workspace_diagnostics()?, None);
    handle.shutdown();
    c2s.close();
    let _ = srv.join();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn progress_tracking_bounds_cold_grace_expiry_and_crash_wakeup() -> Result<(), Box<dyn std::error::Error>> {
    struct ClosePipe(MemPipe, MemPipe);
    impl Drop for ClosePipe { fn drop(&mut self) { self.0.close(); self.1.close(); } }
    // 1. Advertises window.workDoneProgress, handles create/begin/end, wakes early, and detects crash.
    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let (step_tx, step_rx) = mpsc::sync_channel::<()>(1);
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let init = rd()?;
      let wd_cap = init.get("params").and_then(|p| p.get("capabilities")).and_then(|c| c.get("window")).and_then(|w| w.get("workDoneProgress")).and_then(JsonValue::as_bool);
      assert_eq!(wd_cap, Some(true));
      write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8"}}}"#)?, &mut wb)?;
      let _initialized = rd()?;
      write_content_length_frame(&mut sw, &rpc_request(77, "window/workDoneProgress/create", obj([("token", "idx-1".into())])), &mut wb)?;
      let create_rep = rd()?;
      assert_eq!(create_rep.get("id").and_then(JsonValue::as_u64), Some(77));
      write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "idx-1".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))])), &mut wb)?;
      thread::sleep(Duration::from_millis(60));
      write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", "idx-1".into()), ("value", obj([("kind", "end".into())]))])), &mut wb)?;

      let _ = step_rx.recv();
      // Second token that never ends -> times out wait_ready, then server closes mid-second-wait
      write_content_length_frame(&mut sw, &rpc_notification("$/progress", obj([("token", 99.into()), ("value", obj([("kind", "begin".into())]))])), &mut wb)?;
      let _ = step_rx.recv();
      thread::sleep(Duration::from_millis(30));
      sc.close();
      Ok(())
    });

    let h = LspServerHandle::from_io(LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")), s2c, c2s.clone())?;
    assert!(!h.has_completed_initial_wait());
    let _caps = h.ensure_initialized()?;
    let t0 = Instant::now();
    let still = h.wait_ready(Duration::from_millis(1500), COLD_START_GRACE);
    assert!(!still, "expected progress end to wake wait_ready");
    assert!(t0.elapsed() < Duration::from_millis(800));
    assert!(h.has_completed_initial_wait() && !h.has_active_progress());

    let _ = step_tx.send(());
    // Wait for token 99 begin
    let dl = Instant::now() + Duration::from_millis(500);
    while !h.has_active_progress() && Instant::now() < dl { thread::sleep(Duration::from_millis(5)); }
    assert!(h.has_active_progress() && h.is_indexing(Duration::ZERO));
    assert!(h.wait_ready(Duration::from_millis(40), Duration::ZERO), "must report still indexing at short budget");
    let _ = step_tx.send(());
    let t_crash = Instant::now();
    assert!(!h.wait_ready(Duration::from_millis(1500), Duration::ZERO), "crash must wake wait_ready immediately");
    assert!(t_crash.elapsed() < Duration::from_millis(800));
    c2s.close();
    drop(h);
    let _ = srv.join();

    // 2. Flood (>64 tokens, >128B) stays bounded, and pending create expires after PROGRESS_CREATE_GRACE.
    let (c2s2, s2c2) = (MemPipe::default(), MemPipe::default());
    let h2 = LspServerHandle::from_io(LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")), s2c2.clone(), c2s2.clone())?;
    let close2 = ClosePipe(s2c2, c2s2);
    let pad_tok = "x".repeat(200);
    for i in 0..100usize {
      let tok = format!("tok-{i:03}-{pad_tok}");
      on_msg(&rpc_notification("$/progress", obj([("token", tok.into()), ("value", obj([("kind", "begin".into())]))])), &h2.w_tx.as_ref().ok_or("tx")?.clone(), &h2.sh);
    }
    {
      let pg = lk(&h2.sh.progress.0);
      assert_eq!(pg.active_tokens.len(), MAX_PROGRESS_TOKENS);
      assert!(pg.active_tokens.keys().all(|k| k.len() <= MAX_PROGRESS_TOKEN_BYTES));
    }
    for i in 0..100usize {
      let tok = format!("pending-{i}");
      on_msg(&rpc_request(u64::try_from(i + 1)?, "window/workDoneProgress/create", obj([("token", tok.into())])), &h2.w_tx.as_ref().ok_or("tx")?.clone(), &h2.sh);
    }
    assert_eq!(lk(&h2.sh.progress.0).created_pending.len(), MAX_PROGRESS_TOKENS);
    drop(close2);
    drop(h2);

    // 3. Create without begin expires within PROGRESS_CREATE_GRACE
    let (pipe_c, pipe_s) = (MemPipe::default(), MemPipe::default());
    let (mut reader, mut writer, end_pipe) = (BufReader::new(pipe_c.clone()), BufWriter::new(pipe_s.clone()), pipe_s.clone());
    let server = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut reader, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let _ = rd()?;
      write_content_length_frame(&mut writer, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}"#)?, &mut wb)?;
      let _ = rd()?;
      write_content_length_frame(&mut writer, &rpc_request(2, "window/workDoneProgress/create", obj([("token", "orphan".into())])), &mut wb)?;
      let _ = rd()?;
      let sd = rd()?;
      write_content_length_frame(&mut writer, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb)?;
      let _ = read_content_length_frame(&mut reader, &mut rb);
      end_pipe.close();
      Ok(())
    });
    let mut h3 = LspServerHandle::from_io(LspSpawnConfig::new("ra", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from(".")), pipe_s, pipe_c.clone())?;
    let _ = h3.ensure_initialized()?;
    let t_orphan = Instant::now();
    assert!(!h3.wait_ready(Duration::from_millis(1500), COLD_START_GRACE), "orphan create must expire");
    assert!(t_orphan.elapsed() < Duration::from_millis(800));
    h3.shutdown();
    pipe_c.close();
    let _ = server.join();
    Ok(())
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn document_symbols_and_incoming_calls_bounds_and_capabilities() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(symbol_kind_name(1), "file");
    assert_eq!(symbol_kind_name(12), "function");
    assert_eq!(symbol_kind_name(26), "type_parameter");
    assert_eq!(symbol_kind_name(0), "unknown");
    assert_eq!(symbol_kind_name(99), "unknown");

    // 1. Server supporting hierarchical documentSymbol + callHierarchy with opaque `data`.
    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let init = rd()?;
      let td_caps = init.get("params").and_then(|p| p.get("capabilities")).and_then(|c| c.get("textDocument"));
      assert_eq!(td_caps.and_then(|t| t.get("documentSymbol")).and_then(|d| d.get("hierarchicalDocumentSymbolSupport")).and_then(JsonValue::as_bool), Some(true));
      assert_eq!(td_caps.and_then(|t| t.get("callHierarchy")).and_then(|c| c.get("dynamicRegistration")).and_then(JsonValue::as_bool), Some(false));
      write_content_length_frame(
        &mut sw,
        &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true,"callHierarchyProvider":{"workDoneProgress":true}}}}"#)?,
        &mut wb,
      )?;
      let _initialized = rd()?;

      let rng = |sl: u32, el: u32| obj([
        ("start", obj([("line", sl.into()), ("character", 0.into())])),
        ("end", obj([("line", el.into()), ("character", 5.into())])),
      ]);

      // Call 1: nested DocumentSymbol + long (>256B) UTF-8 name
      let ds1 = rd()?;
      assert_eq!(ds1.get("method").and_then(JsonValue::as_str), Some("textDocument/documentSymbol"));
      let long_name = format!("🦀{}", "a".repeat(300));
      let tree = vec![
        obj([
          ("name", long_name.into()),
          ("kind", 5.into()),
          ("range", rng(0, 10)),
          ("selectionRange", rng(0, 0)),
          ("children", JsonValue::Array(vec![
            obj([("name", "method_a".into()), ("kind", 6.into()), ("range", rng(2, 5)), ("selectionRange", rng(2, 2))]),
          ])),
        ]),
      ];
      write_content_length_frame(&mut sw, &rpc_response_ok(ds1.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Array(tree)), &mut wb)?;

      // Call 2: legacy SymbolInformation array filtering mismatched URI
      let ds2 = rd()?;
      let legacy = vec![
        obj([("name", "keep_fn".into()), ("kind", 12.into()), ("containerName", "mod_x".into()), ("location", obj([("uri", "file:///C:/w/a.py".into()), ("range", rng(1, 3))]))]),
        obj([("name", "drop_other".into()), ("kind", 12.into()), ("location", obj([("uri", "file:///C:/w/other.py".into()), ("range", rng(1, 1))]))]),
      ];
      write_content_length_frame(&mut sw, &rpc_response_ok(ds2.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Array(legacy)), &mut wb)?;

      // Call 3: null documentSymbol -> Ok(Some([]))
      let ds3 = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(ds3.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb)?;

      // Call 4: prepareCallHierarchy -> incomingCalls verifying verbatim `data` + empty fromRanges fallback + 256 cap
      let pch = rd()?;
      assert_eq!(pch.get("method").and_then(JsonValue::as_str), Some("textDocument/prepareCallHierarchy"));
      let opaque_item = obj([
        ("name", "target".into()),
        ("kind", 12.into()),
        ("uri", "file:///C:/w/a.py".into()),
        ("range", rng(1, 3)),
        ("selectionRange", rng(1, 1)),
        ("data", obj([("token", "opaque-99".into()), ("nested", JsonValue::Array(vec![1.into(), true.into()]))])),
      ]);
      write_content_length_frame(&mut sw, &rpc_response_ok(pch.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Array(vec![opaque_item.clone()])), &mut wb)?;

      let inc = rd()?;
      assert_eq!(inc.get("method").and_then(JsonValue::as_str), Some("callHierarchy/incomingCalls"));
      assert_eq!(inc.get("params").and_then(|p| p.get("item")), Some(&opaque_item));
      let mut incoming_arr = Vec::with_capacity(270);
      incoming_arr.push(obj([
        ("from", obj([("name", "caller_explicit".into()), ("kind", 12.into()), ("uri", "file:///C:/w/b.py".into()), ("range", rng(4, 9)), ("selectionRange", rng(4, 4))])),
        ("fromRanges", JsonValue::Array(vec![rng(7, 7)])),
      ]));
      incoming_arr.push(obj([
        ("from", obj([("name", "caller_fallback".into()), ("kind", 6.into()), ("uri", "file:///C:/w/c.py".into()), ("range", rng(10, 15)), ("selectionRange", rng(11, 11))])),
        ("fromRanges", JsonValue::Array(Vec::new())),
      ]));
      for idx in 2..270_u32 {
        incoming_arr.push(obj([
          ("from", obj([("name", format!("extra_{idx}").into()), ("kind", 12.into()), ("uri", "file:///C:/w/d.py".into()), ("range", rng(idx, idx)), ("selectionRange", rng(idx, idx))])),
          ("fromRanges", JsonValue::Array(Vec::new())),
        ]));
      }
      write_content_length_frame(&mut sw, &rpc_response_ok(inc.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Array(incoming_arr)), &mut wb)?;

      // Call 5: prepareCallHierarchy returns [] -> must NOT emit callHierarchy/incomingCalls
      let pch_empty = rd()?;
      write_content_length_frame(&mut sw, &rpc_response_ok(pch_empty.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Array(Vec::new())), &mut wb)?;

      let sd = rd()?;
      assert_eq!(sd.get("method").and_then(JsonValue::as_str), Some("shutdown"));
      write_content_length_frame(&mut sw, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb)?;
      drop(rd);
      let _ = read_content_length_frame(&mut sr, &mut rb);
      sc.close();
      Ok(())
    });

    let mut h = LspServerHandle::from_io(LspSpawnConfig::new("ty", PathBuf::from("/ty"), Vec::new(), "file:///C:/w", PathBuf::from(".")), s2c, c2s.clone())?;
    let caps = h.ensure_initialized()?;
    assert!(caps.document_symbol_provider && caps.call_hierarchy_provider);

    let syms = h.document_symbols("file:///c%3a/w/a.py")?.ok_or("syms")?;
    assert_eq!(syms.len(), 2);
    assert!(syms[0].name.len() <= MAX_SYMBOL_NAME_BYTES && syms[0].name.ends_with("..."));
    assert_eq!(syms[1].name, "method_a");
    assert_eq!(syms[1].container.as_deref(), Some(syms[0].name.as_str()));

    // Direct parser test for depth > 32 and node > 4096 bounds
    let mk_rng = |l: u32| obj([("start", obj([("line", l.into()), ("character", 0.into())])), ("end", obj([("line", l.into()), ("character", 1.into())]))]);
    let mut deep = obj([("name", "leaf_over_32".into()), ("kind", 13.into()), ("range", mk_rng(50))]);
    for d in (0..40_u32).rev() {
      deep = obj([("name", format!("lvl_{d}").into()), ("kind", 3.into()), ("range", mk_rng(d)), ("children", JsonValue::Array(vec![deep]))]);
    }
    let flat_deep = parse_document_symbols(&[deep], "file:///w/a.py");
    assert!(!flat_deep.iter().any(|s| s.name == "leaf_over_32"), "depth >= 32 must be pruned");
    assert_eq!(flat_deep.len(), MAX_SYMBOL_TREE_DEPTH);

    let wide: Vec<JsonValue> = (0..5_000_u32).map(|k| obj([("name", format!("s_{k}").into()), ("kind", 12.into()), ("range", mk_rng(k))])).collect();
    let flat_wide = parse_document_symbols(&wide, "file:///w/a.py");
    assert_eq!(flat_wide.len(), MAX_RAW_DOCUMENT_SYMBOLS);

    let leg_syms = h.document_symbols("file:///c%3a/w/a.py")?.ok_or("legacy")?;
    assert_eq!(leg_syms.len(), 1);
    assert_eq!((leg_syms[0].name.as_str(), leg_syms[0].container.as_deref()), ("keep_fn", Some("mod_x")));

    assert_eq!(h.document_symbols("file:///C:/w/a.py")?, Some(Vec::new()));

    let calls = h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 1, character: 0 })?.ok_or("calls")?;
    assert_eq!(calls.len(), MAX_RAW_INCOMING_CALLS);
    assert_eq!(calls[0].call_site, Some(LspRange { start: LspPosition { line: 7, character: 0 }, end: LspPosition { line: 7, character: 5 } }));
    assert_eq!(calls[1].call_site, None);
    assert_eq!(calls[1].selection_range.start.line, 11);

    assert_eq!(h.incoming_calls("file:///C:/w/a.py", LspPosition { line: 0, character: 0 })?, Some(Vec::new()));
    h.shutdown();
    c2s.close();
    let _ = srv.join();

    // 2. Server without capabilities or returning -32601 yields Ok(None)
    let (p_c, p_s) = (MemPipe::default(), MemPipe::default());
    let (mut sr2, mut sw2, sc2) = (BufReader::new(p_c.clone()), BufWriter::new(p_s.clone()), p_s.clone());
    let peer_thread = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr2, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let _ = rd()?;
      write_content_length_frame(&mut sw2, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"documentSymbolProvider":true,"callHierarchyProvider":true}}}"#)?, &mut wb)?;
      let _ = rd()?;
      for _ in 0..2 {
        let req = rd()?;
        write_content_length_frame(&mut sw2, &rpc_response_err(req.get("id").cloned().unwrap_or(JsonValue::Null), -32601, "Method not found"), &mut wb)?;
      }
      let sd = rd()?;
      write_content_length_frame(&mut sw2, &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null), &mut wb)?;
      let _ = read_content_length_frame(&mut sr2, &mut rb);
      sc2.close();
      Ok(())
    });
    let mut h2 = LspServerHandle::from_io(LspSpawnConfig::new("m", PathBuf::from("/m"), Vec::new(), "file:///w", PathBuf::from(".")), p_s, p_c.clone())?;
    assert_eq!(h2.document_symbols("file:///w/a.py")?, None);
    assert_eq!(h2.incoming_calls("file:///w/a.py", LspPosition { line: 0, character: 0 })?, None);
    h2.shutdown();
    p_c.close();
    let _ = peer_thread.join();
    Ok(())
  }

  #[test]
  fn workspace_symbols_impl_type_def_outgoing_calls_and_tiered_timeouts() -> Result<(), Box<dyn std::error::Error>> {
    let (s2c, c2s) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut rd = || read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof);
      let init = rd()?;
      let caps_sent = init.get("params").and_then(|p| p.get("capabilities"));
      assert!(caps_sent.and_then(|c| c.get("workspace")).and_then(|w| w.get("symbol")).is_some());
      assert!(caps_sent.and_then(|c| c.get("textDocument")).and_then(|t| t.get("implementation")).is_some());
      assert!(caps_sent.and_then(|c| c.get("textDocument")).and_then(|t| t.get("typeDefinition")).is_some());
      write_content_length_frame(&mut sw, &parse_json(r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"workspaceSymbolProvider":true,"implementationProvider":true,"typeDefinitionProvider":true,"callHierarchyProvider":true,"hoverProvider":true,"referencesProvider":true}}}"#)?, &mut wb)?;
      let _ = rd()?; // initialized

      let rng = |l: u32| obj([("start", obj([("line", l.into()), ("character", 0.into())])), ("end", obj([("line", l.into()), ("character", 3.into())]))]);
      while let Ok(msg) = rd() {
        let meth = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        match meth {
          "workspace/symbol" => {
            let mut items = Vec::with_capacity(270);
            items.push(obj([("name", "Alpha".into()), ("kind", 12.into()), ("location", obj([("uri", "file:///w/a.rs".into())])), ("containerName", "mod_a".into())]));
            for idx in 1..270_u32 {
              items.push(obj([("name", format!("Sym{idx}").into()), ("kind", 23.into()), ("location", obj([("uri", "file:///w/b.rs".into()), ("range", rng(idx))]))]));
            }
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(items)), &mut wb)?;
          }
          "textDocument/implementation" => {
            let items: Vec<JsonValue> = (0..40_u32).map(|i| obj([("uri", "file:///w/impl.rs".into()), ("range", rng(i))])).collect();
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(items)), &mut wb)?;
          }
          "textDocument/typeDefinition" => {
            let item = obj([("targetUri", "file:///w/types.rs".into()), ("targetRange", rng(5)), ("targetSelectionRange", rng(6))]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, item), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            let item = obj([("name", "root_fn".into()), ("kind", 12.into()), ("uri", "file:///w/a.rs".into()), ("range", rng(1)), ("selectionRange", rng(1))]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
          }
          "callHierarchy/outgoingCalls" => {
            let calls = vec![obj([
              ("to", obj([("name", "callee_fn".into()), ("kind", 12.into()), ("uri", "file:///w/c.rs".into()), ("range", rng(8)), ("selectionRange", rng(9))])),
              ("fromRanges", JsonValue::Array(vec![rng(2)])),
            ])];
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
          }
          "textDocument/hover" => {
            thread::sleep(Duration::from_millis(90));
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("contents", "late".into())])), &mut wb);
          }
          "textDocument/references" => {
            thread::sleep(Duration::from_millis(90));
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![obj([("uri", "file:///w/ref.rs".into()), ("range", rng(4))])])), &mut wb);
          }
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
            break;
          }
          _ => write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?,
        }
      }
      let _ = read_content_length_frame(&mut sr, &mut rb);
      sc.close();
      Ok(())
    });

    let mut cfg = LspSpawnConfig::new("rust-analyzer", PathBuf::from("/ra"), Vec::new(), "file:///w", PathBuf::from("."))
      .with_heavy_rpc_timeout(Duration::from_millis(400));
    cfg.rpc_timeout = Duration::from_millis(40);
    let mut h = LspServerHandle::from_io(cfg, s2c, c2s.clone())?;
    assert_eq!(h.child_pid(), None);
    let caps = h.ensure_initialized()?;
    assert!(caps.workspace_symbol_provider && caps.implementation_provider && caps.type_definition_provider);

    let ws_syms = h.workspace_symbols("Sym")?.ok_or("ws_syms")?;
    assert_eq!(ws_syms.len(), MAX_RAW_WORKSPACE_SYMBOLS);
    assert_eq!((ws_syms[0].name.as_str(), ws_syms[0].container.as_deref()), ("Alpha", Some("mod_a")));

    let impls = h.goto_implementation("file:///w/a.rs", LspPosition { line: 0, character: 0 })?.ok_or("impls")?;
    assert_eq!(impls.len(), MAX_RAW_LOCATIONS);

    let tdefs = h.goto_type_definition("file:///w/a.rs", LspPosition { line: 0, character: 0 })?.ok_or("tdefs")?;
    assert_eq!(tdefs.len(), 1);
    assert_eq!((tdefs[0].uri.as_str(), tdefs[0].range.start.line), ("file:///w/types.rs", 6));

    let out_calls = h.outgoing_calls("file:///w/a.rs", LspPosition { line: 1, character: 0 })?.ok_or("out_calls")?;
    assert_eq!(out_calls.len(), 1);
    assert_eq!((out_calls[0].name.as_str(), out_calls[0].call_site.map(|r| r.start.line)), ("callee_fn", Some(2)));

    // Fast tier (hover) times out at 40ms while server sleeps 90ms; heavy tier (references) succeeds under 400ms.
    assert!(matches!(h.hover("file:///w/a.rs", LspPosition { line: 0, character: 0 }), Err(LspError::Timeout("textDocument/hover"))));
    let refs = h.references("file:///w/a.rs", LspPosition { line: 0, character: 0 })?;
    assert_eq!(refs.len(), 1);

    h.shutdown();
    c2s.close();
    let _ = srv.join();
    Ok(())
  }
}
