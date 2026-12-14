#![forbid(unsafe_code)]

use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, SCRUB_ENV, TextBuffer};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type PipeInner = (Mutex<(VecDeque<u8>, bool)>, Condvar);

static SEQ: AtomicUsize = AtomicUsize::new(1);
const ENV_CHILD: &str = "KVOR_QA_SLICE3_LSP_CHILD";

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s3-lsp-{tag}-{}-{nanos}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }
}

impl Drop for TmpDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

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

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn init_options_omitted_by_default_and_preserved_verbatim_when_set() -> TestResult {
  let complex_tsdk = r"C:\Apps\astro 🦀\node_modules\typescript\lib";
  let cases = [
    None,
    Some(obj([("typescript", obj([("tsdk", complex_tsdk.into())]))])),
    Some(obj([("empty", JsonValue::Object(Vec::new())), ("flag", true.into())])),
  ];

  for opts in cases {
    let (c2s, s2c) = (MemPipe::default(), MemPipe::default());
    let (mut sr, mut sw, sc) = (BufReader::new(c2s.clone()), BufWriter::new(s2c.clone()), s2c.clone());
    let captured = Arc::new(Mutex::new(None::<JsonValue>));
    let cap_bg = Arc::clone(&captured);

    let srv = thread::spawn(move || -> Result<(), FrameError> {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let init_msg = read_content_length_frame(&mut sr, &mut rb)?.ok_or(FrameError::UnexpectedEof)?;
      *lk(&cap_bg) = init_msg.get("params").cloned();
      let id = init_msg.get("id").cloned().unwrap_or(JsonValue::Null);
      write_content_length_frame(
        &mut sw,
        &rpc_response_ok(id, obj([("capabilities", obj([("positionEncoding", "utf-8".into())]))])),
        &mut wb,
      )?;
      let _initialized = read_content_length_frame(&mut sr, &mut rb)?;
      if let Some(sd) = read_content_length_frame(&mut sr, &mut rb)? {
        write_content_length_frame(
          &mut sw,
          &rpc_response_ok(sd.get("id").cloned().unwrap_or(JsonValue::Null), JsonValue::Null),
          &mut wb,
        )?;
      }
      sc.close();
      Ok(())
    });

    let mut cfg = LspSpawnConfig::new("astro-ls", PathBuf::from("/astro-ls"), vec!["--stdio".into()], "file:///w", PathBuf::from("."));
    assert!(cfg.initialization_options.is_none(), "default initialization_options must be None");
    if let Some(ref val) = opts {
      cfg = cfg.with_initialization_options(val.clone());
    }
    let mut handle = LspServerHandle::from_io(cfg, s2c, c2s.clone())?;
    let caps1 = handle.ensure_initialized()?;
    let caps2 = handle.ensure_initialized()?;
    assert_eq!(caps1, caps2);
    handle.shutdown();
    c2s.close();
    assert!(matches!(srv.join(), Ok(Ok(()))));

    let params = lk(&captured).take().ok_or("missing initialize params")?;
    match opts {
      None => {
        let JsonValue::Object(ref fields) = params else {
          return Err("initialize params must be an object".into());
        };
        assert!(
          !fields.iter().any(|(k, _)| k == "initializationOptions"),
          "initializationOptions key must be completely omitted when None: {params:?}"
        );
      }
      Some(expected) => {
        assert_eq!(params.get("initializationOptions"), Some(&expected));
      }
    }
  }
  Ok(())
}

const MOCK_LSP_SRC: &str = r##"
use std::io::{self, BufRead, BufReader, Write};

fn rd(r: &mut impl BufRead) -> Option<String> {
  let mut n = 0usize;
  loop {
    let mut l = String::new();
    if r.read_line(&mut l).ok()? == 0 { return None; }
    if l.trim().is_empty() { break; }
    if let Some(v) = l.trim().strip_prefix("Content-Length:") { n = v.trim().parse().ok()?; }
  }
  let mut b = vec![0u8; n];
  r.read_exact(&mut b).ok()?;
  String::from_utf8(b).ok()
}

fn wr(w: &mut impl Write, s: &str) {
  let _ = write!(w, "Content-Length: {}\r\n\r\n{s}", s.len());
  let _ = w.flush();
}

fn ok(w: &mut impl Write, req: &str, result: &str) {
  let id: u64 = req
    .find("\"id\":")
    .and_then(|p| req[p + 5..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok())
    .unwrap_or(1);
  wr(w, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}"));
}

fn json_esc(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for ch in raw.chars() {
    match ch {
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      _ => out.push(ch),
    }
  }
  out
}

fn main() {
  let mut si = BufReader::new(io::stdin());
  let mut so = io::stdout();
  let init_req = rd(&mut si).unwrap_or_default();
  let has_init_opts = init_req.contains("\"initializationOptions\"");
  let has_node_opts = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS"));
  let has_openai = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("OPENAI_API_KEY"));
  let init_snippet = if let Some(idx) = init_req.find("\"tsdk\":\"") {
    let rest = &init_req[idx + 8..];
    rest.split('"').next().unwrap_or("")
  } else {
    ""
  };
  let summary = format!(
    "init_opts={has_init_opts};node_opts={has_node_opts};openai={has_openai};tsdk={}",
    json_esc(init_snippet)
  );
  ok(&mut so, &init_req, r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#);
  while let Some(msg) = rd(&mut si) {
    if msg.contains("\"textDocument/diagnostic\"") {
      let rng = r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}"#;
      ok(&mut so, &msg, &format!(r#"{{"kind":"full","items":[{{"range":{rng},"severity":1,"message":"{summary}"}}]}}"#));
    } else if msg.contains("\"shutdown\"") {
      ok(&mut so, &msg, "null");
      break;
    }
  }
}
"##;

fn compile_mock_lsp(dir: &std::path::Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("mock_lsp.rs");
  let exe = dir.join(if cfg!(windows) { "mock-astro.exe" } else { "mock-astro" });
  fs::write(&src, MOCK_LSP_SRC)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(exe)
}

#[test]
fn real_subprocess_node_options_scrubbing_and_init_options_wire_roundtrip() -> TestResult {
  if std::env::var_os(ENV_CHILD).is_none() {
    let tmp = TmpDir::new("subproc")?;
    let exe = compile_mock_lsp(&tmp.0)?;
    let node_var = if cfg!(windows) { "NoDe_OpTiOnS" } else { "NODE_OPTIONS" };
    let out = Command::new(std::env::current_exe()?)
      .args(["--exact", "real_subprocess_node_options_scrubbing_and_init_options_wire_roundtrip", "--nocapture"])
      .env(ENV_CHILD, "1")
      .env("KVOR_QA_MOCK_EXE", &exe)
      .env(node_var, "--require=/evil/preload.js")
      .env("OPENAI_API_KEY", "sk-must-be-scrubbed")
      .env("SAFE_CARRY", "keep-me")
      .output()?;
    assert!(
      out.status.success(),
      "child failed: stdout={}\nstderr={}",
      String::from_utf8_lossy(&out.stdout),
      String::from_utf8_lossy(&out.stderr)
    );
    return Ok(());
  }

  let exe = PathBuf::from(std::env::var_os("KVOR_QA_MOCK_EXE").ok_or("missing KVOR_QA_MOCK_EXE")?);
  let ws = std::env::temp_dir();

  // 1. Node LSP config: NODE_OPTIONS removed + initializationOptions sent
  let tsdk = "/ws/apps/web/node_modules/typescript/lib";
  let mut cfg_node = LspSpawnConfig::new("astro-ls", exe.clone(), Vec::new(), "file:///ws", ws.clone())
    .with_env_overrides(&[], &["NODE_OPTIONS"])
    .with_initialization_options(obj([("typescript", obj([("tsdk", tsdk.into())]))]));
  cfg_node.init_timeout = Duration::from_secs(5);
  cfg_node.rpc_timeout = Duration::from_secs(5);
  let mut h_node = LspServerHandle::spawn(cfg_node)?;
  let (_, d_node) = h_node.check_document("file:///ws/Page.astro", "astro", kvor_lsp::DocVersion::INITIAL, &TextBuffer::new("---\n---\n"))?;
  h_node.shutdown();
  let msg_node = d_node.first().map(|d| d.message.as_str()).ok_or("missing diag from mock astro")?;
  assert_eq!(msg_node, format!("init_opts=true;node_opts=false;openai=false;tsdk={tsdk}"));

  // 2. Non-Node LSP config: NODE_OPTIONS untouched, SCRUB_ENV still stripped, initializationOptions omitted
  let mut cfg_plain = LspSpawnConfig::new("biome", exe, Vec::new(), "file:///ws", ws)
    .with_env_overrides(&[], &[]);
  cfg_plain.init_timeout = Duration::from_secs(5);
  cfg_plain.rpc_timeout = Duration::from_secs(5);
  let mut h_plain = LspServerHandle::spawn(cfg_plain)?;
  let (_, d_plain) = h_plain.check_document("file:///ws/a.ts", "typescript", kvor_lsp::DocVersion::INITIAL, &TextBuffer::new("const x = 1;\n"))?;
  h_plain.shutdown();
  let msg_plain = d_plain.first().map(|d| d.message.as_str()).ok_or("missing diag from mock biome")?;
  assert_eq!(msg_plain, "init_opts=false;node_opts=true;openai=false;tsdk=");
  let _ = SCRUB_ENV;
  Ok(())
}
