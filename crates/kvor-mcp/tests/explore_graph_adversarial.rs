#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, StatsStore, ToolId, TrustPolicy, WorkspaceId, WorkspaceSession,
  has_control_or_bidi, path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_graph::{
  CodeGraph, EdgeKind, NodeKind, SymbolInput, load_snapshot, now_unix_secs, save_snapshot,
  snapshot_path,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, parse_json_bytes, rpc_notification, rpc_request, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_mcp::{
  MAX_DIAG_PAYLOAD_BYTES, McpConfig, McpDispatcher, WireStyle, dispatch_tool_call,
  dispatch_tool_call_with_read_only, run_stdio_server_with_config, tools_list_result,
  tools_list_result_with_read_only, write_mcp_frame,
};
use kvor_registry_sha256_helper::sha256_bytes;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CHILD_ENV: &str = "KVOR_EG_ADV_CHILD";
const KVOR_HOME_ENV: &str = "KVOR_HOME";
const STATS_DIR_ENV: &str = "KVOR_STATS_DIR";

static SEQ: AtomicU64 = AtomicU64::new(1);

mod kvor_registry_sha256_helper {
  // Deterministic SHA-256 helper? No: wait, we must match real file hashes via kvor_graph::harvest or real SHA-256!
  // Wait: let's check if kvor-registry is accessible — it's not a direct dep of kvor-mcp, so we use a compact pure-std FIPS 180-4 SHA-256!
  const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
  ];

  #[allow(clippy::many_single_char_names)]
  pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
      0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
      0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
      padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
      let mut w = [0u32; 64];
      for (i, slot) in w[..16].iter_mut().enumerate() {
        let base = i * 4;
        *slot = u32::from_be_bytes([chunk[base], chunk[base + 1], chunk[base + 2], chunk[base + 3]]);
      }
      for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
      }
      let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
      for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
      }
      h = [
        h[0].wrapping_add(a),
        h[1].wrapping_add(b),
        h[2].wrapping_add(c),
        h[3].wrapping_add(d),
        h[4].wrapping_add(e),
        h[5].wrapping_add(f),
        h[6].wrapping_add(g),
        h[7].wrapping_add(hh),
      ];
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
      let base = i * 4;
      out[base..base + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
  }
}

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-eg-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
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

fn is_child() -> bool {
  std::env::var_os(CHILD_ENV).as_deref() == Some(OsStr::new("1"))
}

fn run_in_isolated_home(test_name: &str, body: impl FnOnce(&Path, &Path) -> TestResult) -> TestResult {
  if is_child() {
    let kvor_home = PathBuf::from(
      std::env::var_os(KVOR_HOME_ENV).ok_or("missing KVOR_HOME in child")?,
    );
    let stats_dir = PathBuf::from(
      std::env::var_os(STATS_DIR_ENV).ok_or("missing STATS_DIR in child")?,
    );
    return body(&kvor_home, &stats_dir);
  }
  let tmp = TmpDir::new(test_name)?;
  let fake_home = tmp.0.join("home");
  let kvor_home_raw = tmp.0.join("kvor_home");
  let stats_dir_raw = tmp.0.join("kvor_stats");
  fs::create_dir_all(&fake_home)?;
  fs::create_dir_all(&kvor_home_raw)?;
  fs::create_dir_all(&stats_dir_raw)?;
  let kvor_home = strip_windows_verbatim_prefix(&fs::canonicalize(&kvor_home_raw)?);
  let stats_dir = strip_windows_verbatim_prefix(&fs::canonicalize(&stats_dir_raw)?);
  let exe = std::env::current_exe()?;
  let out = Command::new(exe)
    .arg("--exact")
    .arg(test_name)
    .env(CHILD_ENV, "1")
    .env("HOME", &fake_home)
    .env("USERPROFILE", &fake_home)
    .env(KVOR_HOME_ENV, &kvor_home)
    .env(STATS_DIR_ENV, &stats_dir)
    .output()?;
  if !out.status.success() {
    return Err(
      format!(
        "isolated test `{test_name}` failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
      )
      .into(),
    );
  }
  assert!(
    !fake_home.join(".kvor").exists(),
    "test `{test_name}` must not leak state into HOME/.kvor"
  );
  Ok(())
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(v) = self.0.recv() else {
        return Ok(0);
      };
      self.1 = Cursor::new(v);
    }
    self.1.read(out)
  }
}

struct ChW(SyncSender<Vec<u8>>);

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
      return Ok(0);
    }
    self
      .0
      .send(data.to_vec())
      .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn range_json(l: u32, s: u32, e: u32) -> JsonValue {
  obj([
    ("start", obj([("line", l.into()), ("character", s.into())])),
    ("end", obj([("line", l.into()), ("character", e.into())])),
  ])
}

fn panic_spawner(counter: Arc<AtomicUsize>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, _| {
    counter.fetch_add(1, Ordering::SeqCst);
    Err(KvorErrorWrap::unexpected_spawn(tool, subroot))
  })
}

struct KvorErrorWrap;
impl KvorErrorWrap {
  fn unexpected_spawn(tool: ToolId, subroot: &Path) -> kvor_core::KvorError {
    kvor_core::KvorError::Io(
      subroot.to_path_buf(),
      io::Error::other(format!("unexpected LSP spawn: {}", tool.bin_name())),
    )
  }
}

fn mock_graph_spawner(
  spawn_log: Arc<Mutex<Vec<ToolId>>>,
  edge_target_uri: Option<String>,
) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root| {
    if tool != ToolId::RustAnalyzer {
      return Err(kvor_core::KvorError::ToolNotInstalled {
        tool: tool.bin_name(),
        extension: root.to_owned(),
      });
    }
    lock(&spawn_log).push(tool);
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let mut sr = BufReader::new(ChR(rx1, Cursor::new(Vec::new())));
    let mut sw = BufWriter::new(ChW(tx2));
    let target_uri = edge_target_uri.clone();
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let rng = range_json(0, 0, 12);
      while let Ok(Some(msg)) = read_content_length_frame(&mut sr, &mut rb) {
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = msg.get("id").cloned() else {
          continue;
        };
        if method == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let uri = msg
          .get("params")
          .and_then(|p| p.get("textDocument").or_else(|| p.get("item")))
          .and_then(|t| t.get("uri"))
          .and_then(JsonValue::as_str)
          .unwrap_or("")
          .to_owned();
        let stem = uri
          .rsplit('/')
          .next()
          .unwrap_or("sym")
          .trim_end_matches(".rs")
          .to_owned();
        let res = match method.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true,"callHierarchyProvider":true,"referencesProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/documentSymbol" => JsonValue::Array(vec![obj([
            ("name", stem.as_str().into()),
            ("kind", 12.into()),
            ("range", rng.clone()),
            ("selectionRange", rng.clone()),
          ])]),
          "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
            ("name", stem.as_str().into()),
            ("kind", 12.into()),
            ("uri", uri.as_str().into()),
            ("range", rng.clone()),
            ("selectionRange", rng.clone()),
          ])]),
          "callHierarchy/outgoingCalls" => {
            let item_name = msg
              .get("params")
              .and_then(|p| p.get("item"))
              .and_then(|i| i.get("name"))
              .and_then(JsonValue::as_str)
              .unwrap_or("");
            if item_name == "f00"
              && let Some(ref t_uri) = target_uri
            {
              JsonValue::Array(vec![obj([
                (
                  "to",
                  obj([
                    ("name", "f01".into()),
                    ("kind", 12.into()),
                    ("uri", t_uri.as_str().into()),
                    ("range", rng.clone()),
                    ("selectionRange", rng.clone()),
                  ]),
                ),
                ("fromRanges", JsonValue::Array(vec![rng.clone(), rng.clone()])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "callHierarchy/incomingCalls" | "textDocument/references" => JsonValue::Array(Vec::new()),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(
        tool.bin_name(),
        PathBuf::from("/mock"),
        Vec::new(),
        root.to_owned(),
        subroot.to_path_buf(),
      ),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  })
}

fn sym_in(name: &str, container: Option<&str>, start_line: u32, end_line: u32) -> SymbolInput {
  SymbolInput {
    kind: NodeKind::Function,
    name: name.to_owned(),
    container: container.map(str::to_owned),
    start_line,
    start_col: 1,
    end_line,
    end_col: 10,
    lang: "rust".to_owned(),
  }
}

fn decode_tool_reply(resp: &JsonValue) -> Result<(bool, String, JsonValue), Box<dyn std::error::Error>> {
  let result = resp.get("result").ok_or("expected JSON-RPC result")?;
  let is_err = result.get("isError").and_then(JsonValue::as_bool).unwrap_or(false);
  let text = result
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("missing content[0].text")?;
  let parsed = parse_json(text)?;
  Ok((is_err, text.to_owned(), parsed))
}

fn stdio_roundtrip(
  session: Arc<WorkspaceSession>,
  config: McpConfig,
  style: WireStyle,
  messages: &[JsonValue],
) -> Result<Vec<JsonValue>, Box<dyn std::error::Error>> {
  let mut input = Vec::new();
  let mut scratch = Vec::new();
  for m in messages {
    write_mcp_frame(&mut input, m, style, &mut scratch)?;
  }
  let mut output = Vec::new();
  run_stdio_server_with_config(Cursor::new(input), &mut output, session, config)?;
  let mut out_msgs = Vec::new();
  match style {
    WireStyle::Ndjson => {
      for line in output.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if !trimmed.is_empty() {
          out_msgs.push(parse_json_bytes(trimmed)?);
        }
      }
    }
    WireStyle::ContentLength => {
      let mut reader = BufReader::new(Cursor::new(output));
      let mut buf = Vec::new();
      while let Some(msg) = read_content_length_frame(&mut reader, &mut buf)? {
        out_msgs.push(msg);
      }
    }
  }
  Ok(out_msgs)
}

fn call_eg(
  sess: &WorkspaceSession,
  args: JsonValue,
) -> Result<JsonValue, Box<dyn std::error::Error>> {
  dispatch_tool_call(sess, Some(&obj([("name", "explore_graph".into()), ("arguments", args)])))
    .map_err(|e| format!("invalid params: {}", e.0).into())
}

fn call_eg_ro(
  sess: &WorkspaceSession,
  args: JsonValue,
  read_only: bool,
) -> Result<JsonValue, Box<dyn std::error::Error>> {
  dispatch_tool_call_with_read_only(
    sess,
    Some(&obj([("name", "explore_graph".into()), ("arguments", args)])),
    read_only,
  )
  .map_err(|e| format!("invalid params: {}", e.0).into())
}

fn assert_no_control_or_bidi_in_json(val: &JsonValue) {
  match val {
    JsonValue::Str(s) => {
      assert!(!has_control_or_bidi(s), "leaked control/bidi char in JSON string: {s:?}");
    }
    JsonValue::Array(arr) => {
      for item in arr {
        assert_no_control_or_bidi_in_json(item);
      }
    }
    JsonValue::Object(fields) => {
      for (k, v) in fields {
        assert!(!has_control_or_bidi(k), "control/bidi in JSON key: {k:?}");
        assert_no_control_or_bidi_in_json(v);
      }
    }
    _ => {}
  }
}

fn assert_no_dangling_edges(nodes: &[JsonValue], edges: &[JsonValue]) {
  let ids: BTreeSet<u64> = nodes
    .iter()
    .filter_map(|n| n.get("id").and_then(JsonValue::as_u64))
    .collect();
  for e in edges {
    let from = e.get("from").and_then(JsonValue::as_u64);
    let to = e.get("to").and_then(JsonValue::as_u64);
    assert!(from.is_some_and(|id| ids.contains(&id)), "dangling edge.from: {e:?}");
    assert!(to.is_some_and(|id| ids.contains(&id)), "dangling edge.to: {e:?}");
  }
}

fn make_canonical_ws(base: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let raw = base.join(name);
  fs::create_dir_all(raw.join("src"))?;
  Ok(strip_windows_verbatim_prefix(&fs::canonicalize(&raw)?))
}

#[test]
#[allow(clippy::too_many_lines)]
fn schema_presence_and_strict_argument_validation() -> TestResult {
  run_in_isolated_home("schema_presence_and_strict_argument_validation", |kvor_home, _| {
    // 1. tools/list schema check in both read-write and read-only modes
    for list in [tools_list_result(), tools_list_result_with_read_only(true)] {
      let tools = list.get("tools").and_then(JsonValue::as_array).ok_or("tools array")?;
      let eg = tools
        .iter()
        .find(|t| t.get("name").and_then(JsonValue::as_str) == Some("explore_graph"))
        .ok_or("explore_graph missing from tools/list")?;
      let schema = eg.get("inputSchema").ok_or("missing inputSchema")?;
      assert_eq!(schema.get("type").and_then(JsonValue::as_str), Some("object"));
      assert_eq!(schema.get("additionalProperties").and_then(JsonValue::as_bool), Some(false));
      assert_eq!(
        schema.get("required"),
        Some(&JsonValue::Array(vec!["mode".into()]))
      );
      let props = schema.get("properties").ok_or("missing properties")?;
      assert_eq!(
        props.get("mode").and_then(|p| p.get("enum")),
        Some(&JsonValue::Array(vec![
          "ego".into(),
          "impact".into(),
          "hotspots".into(),
          "file_coupling".into()
        ]))
      );
      let sym = props.get("symbol").ok_or("missing symbol prop")?;
      assert_eq!(sym.get("minLength").and_then(JsonValue::as_u64), Some(1));
      assert_eq!(sym.get("maxLength").and_then(JsonValue::as_u64), Some(256));
      let hops = props.get("hops").ok_or("missing hops prop")?;
      assert_eq!(hops.get("minimum").and_then(JsonValue::as_u64), Some(1));
      assert_eq!(hops.get("maximum").and_then(JsonValue::as_u64), Some(3));
      assert_eq!(hops.get("default").and_then(JsonValue::as_u64), Some(2));
      let lim = props.get("limit").ok_or("missing limit prop")?;
      assert_eq!(lim.get("minimum").and_then(JsonValue::as_u64), Some(1));
      assert_eq!(lim.get("maximum").and_then(JsonValue::as_u64), Some(50));
      assert_eq!(lim.get("default").and_then(JsonValue::as_u64), Some(20));
      let rf = props.get("refresh").ok_or("missing refresh prop")?;
      assert_eq!(rf.get("type").and_then(JsonValue::as_str), Some("boolean"));
      assert_eq!(rf.get("default").and_then(JsonValue::as_bool), Some(false));
      let wr = props.get("wait_ready_ms").ok_or("missing wait_ready_ms prop")?;
      assert_eq!(wr.get("minimum").and_then(JsonValue::as_u64), Some(0));
      assert_eq!(wr.get("maximum").and_then(JsonValue::as_u64), Some(5000));
    }

    let tmp = TmpDir::new("val-ws")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    fs::write(ws.join("src/lib.rs"), "pub fn a() {}\n")?;
    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        panic_spawner(Arc::clone(&spawns)),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::untrusted()),
    );
    let disp = McpDispatcher::new(Arc::clone(&sess));

    // 2. Malformed envelope / arguments
    for bad_msg in [
      rpc_request(1, "tools/call", JsonValue::Null),
      obj([("jsonrpc", "2.0".into()), ("id", 2.into()), ("method", "tools/call".into())]),
      rpc_request(3, "tools/call", obj([("name", "explore_graph".into())])),
      rpc_request(4, "tools/call", obj([("name", "explore_graph".into()), ("arguments", JsonValue::Null)])),
      rpc_request(5, "tools/call", obj([("name", "explore_graph".into()), ("arguments", JsonValue::Array(Vec::new()))])),
      rpc_request(6, "tools/call", obj([("name", "explore_graph".into()), ("arguments", "bad".into())])),
    ] {
      let rep = disp.handle_value(&bad_msg).ok_or("missing reply")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "expected -32602 for {bad_msg:?}");
    }

    // 3. Strict argument validation cases
    let invalid_args: Vec<JsonValue> = vec![
      obj(Vec::<(&str, JsonValue)>::new()),
      obj([("mode", JsonValue::Null)]),
      obj([("mode", 42.into())]),
      obj([("mode", "".into())]),
      obj([("mode", "coupling".into())]),
      obj([("mode", "HOTSPOTS".into())]),
      obj([("mode", "ego ".into())]),
      obj([("mode", "ego".into())]),
      obj([("mode", "ego".into()), ("symbol", JsonValue::Null)]),
      obj([("mode", "impact".into())]),
      obj([("mode", "impact".into()), ("symbol", JsonValue::Null)]),
      obj([("mode", "ego".into()), ("symbol", "".into())]),
      obj([("mode", "ego".into()), ("symbol", "   \t".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\0b".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\nb".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\rb".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\u{007f}b".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\u{202E}b".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\u{2066}b".into())]),
      obj([("mode", "ego".into()), ("symbol", "a\u{200F}b".into())]),
      obj([("mode", "ego".into()), ("symbol", "x".repeat(257).into())]),
      obj([("mode", "ego".into()), ("symbol", "é".repeat(129).into())]),
      obj([("mode", "ego".into()), ("symbol", 42.into())]),
      obj([("mode", "hotspots".into()), ("symbol", "".into())]),
      obj([("mode", "file_coupling".into()), ("symbol", "bad\n".into())]),
      obj([("mode", "hotspots".into()), ("hops", (-1_i64).into())]),
      obj([("mode", "hotspots".into()), ("hops", 0.into())]),
      obj([("mode", "hotspots".into()), ("hops", 4.into())]),
      obj([("mode", "hotspots".into()), ("hops", JsonValue::Num(1.5))]),
      obj([("mode", "hotspots".into()), ("hops", "2".into())]),
      obj([("mode", "hotspots".into()), ("hops", true.into())]),
      obj([("mode", "hotspots".into()), ("hops", u64::MAX.into())]),
      obj([("mode", "hotspots".into()), ("limit", (-1_i64).into())]),
      obj([("mode", "hotspots".into()), ("limit", 0.into())]),
      obj([("mode", "hotspots".into()), ("limit", 51.into())]),
      obj([("mode", "hotspots".into()), ("limit", JsonValue::Num(2.5))]),
      obj([("mode", "hotspots".into()), ("limit", "20".into())]),
      obj([("mode", "hotspots".into()), ("limit", false.into())]),
      obj([("mode", "hotspots".into()), ("limit", u64::MAX.into())]),
      obj([("mode", "hotspots".into()), ("refresh", "true".into())]),
      obj([("mode", "hotspots".into()), ("refresh", 1.into())]),
      obj([("mode", "hotspots".into()), ("refresh", 0.into())]),
      obj([("mode", "hotspots".into()), ("refresh", JsonValue::Array(Vec::new()))]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", (-1_i64).into())]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", 5001.into())]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", JsonValue::Num(1.5))]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", "100".into())]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", true.into())]),
      obj([("mode", "hotspots".into()), ("wait_ready_ms", u64::MAX.into())]),
      obj([("mode", "hotspots".into()), ("workspace", 123.into())]),
      obj([("mode", "hotspots".into()), ("workspace", true.into())]),
      obj([("mode", "hotspots".into()), ("extra", true.into())]),
      obj([("mode", "hotspots".into()), ("full", true.into())]),
      obj([("mode", "hotspots".into()), ("scope", JsonValue::Array(Vec::new()))]),
      obj([("mode", "hotspots".into()), ("max_nodes", 10.into())]),
    ];

    for (idx, args) in invalid_args.into_iter().enumerate() {
      let rep = dispatch_tool_call(&sess, Some(&obj([("name", "explore_graph".into()), ("arguments", args.clone())])));
      assert!(rep.is_err(), "case {idx} must fail validation: {args:?}");
      let rpc = disp
        .handle_value(&rpc_request(100 + idx as u64, "tools/call", obj([("name", "explore_graph".into()), ("arguments", args.clone())])))
        .ok_or("missing rpc reply")?;
      assert_eq!(
        rpc.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64),
        Some(-32602),
        "case {idx} expected -32602 for {args:?}"
      );
    }

    // 4. Boundary valid args succeed over stdio (Content-Length) and report missing snapshot.
    let valid_reqs: Vec<JsonValue> = [
      obj([("mode", "ego".into()), ("symbol", "a".repeat(256).into()), ("hops", 1.into()), ("limit", 1.into()), ("wait_ready_ms", 0.into())]),
      obj([("mode", "impact".into()), ("symbol", "é".repeat(128).into()), ("hops", 3.into()), ("limit", 50.into()), ("wait_ready_ms", 5000.into())]),
      obj([("mode", "hotspots".into()), ("refresh", false.into())]),
      obj([("mode", "file_coupling".into()), ("hops", 2.into()), ("limit", 20.into())]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, a)| rpc_request(500 + i as u64, "tools/call", obj([("name", "explore_graph".into()), ("arguments", a)])))
    .collect();

    let replies = stdio_roundtrip(Arc::clone(&sess), McpConfig::default(), WireStyle::ContentLength, &valid_reqs)?;
    assert_eq!(replies.len(), 4);
    for r in &replies {
      let (is_err, _, body) = decode_tool_reply(r)?;
      assert!(!is_err);
      assert_eq!(body.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
      assert_eq!(body.get("cache_missing").and_then(JsonValue::as_bool), Some(true));
    }
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert!(!snapshot_path(kvor_home, &WorkspaceId::from_canonical_dir(&ws)).exists());
    Ok(())
  })
}

#[test]
fn missing_corrupted_snapshot_and_telemetry_bucket() -> TestResult {
  run_in_isolated_home("missing_corrupted_snapshot_and_telemetry_bucket", |kvor_home, stats_dir| {
    let tmp = TmpDir::new("miss-ws")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    fs::write(ws.join("src/lib.rs"), "pub fn entry() {}\n")?;
    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);
    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        panic_spawner(Arc::clone(&spawns)),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::untrusted()),
    );

    // Missing snapshot across all 4 modes over NDJSON stdio
    let reqs = vec![
      rpc_request(1, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "ego".into()), ("symbol", "entry".into())]))])),
      rpc_request(2, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "impact".into()), ("symbol", "entry".into())]))])),
      rpc_request(3, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "hotspots".into())]))])),
      rpc_request(4, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "file_coupling".into())]))])),
    ];
    let replies = stdio_roundtrip(Arc::clone(&sess), McpConfig::default(), WireStyle::Ndjson, &reqs)?;
    assert_eq!(replies.len(), 4);
    for (mode, rep) in ["ego", "impact", "hotspots", "file_coupling"].into_iter().zip(&replies) {
      let (is_err, _, body) = decode_tool_reply(rep)?;
      assert!(!is_err, "mode {mode} returned isError");
      assert_eq!(body.get("mode").and_then(JsonValue::as_str), Some(mode));
      assert_eq!(body.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
      assert_eq!(body.get("cache_missing").and_then(JsonValue::as_bool), Some(true));
      let hint = body.get("hint").and_then(JsonValue::as_str).unwrap_or("");
      assert!(hint.contains("kvor graph build") && hint.contains("refresh: true"), "bad hint: {hint}");
    }
    assert!(!snap.exists());

    // Verify telemetry recorded under `explore_graph` (not `invalid_call`).
    let store = StatsStore::new(stats_dir.to_path_buf())?;
    let report = store.query(None)?;
    let eg_calls = report
      .by_mcp_tool
      .get("explore_graph")
      .map_or(0, |row| row.0[0]);
    assert!(eg_calls >= 4, "expected >= 4 explore_graph telemetry calls, got {eg_calls}; map={:?}", report.by_mcp_tool);
    assert_eq!(report.by_mcp_tool.get("invalid_call").map_or(0, |r| r.0[0]), 0);

    // Corrupted snapshot fails closed on both refresh: false and refresh: true.
    let graphs_dir = snap.parent().ok_or("snap parent")?;
    fs::create_dir_all(graphs_dir)?;
    let corrupt_bytes = b"BADMAGIC-truncated-garbage";
    fs::write(&snap, corrupt_bytes)?;
    for refresh in [false, true] {
      let rep = call_eg(&sess, obj([("mode", "hotspots".into()), ("refresh", refresh.into())]))?;
      let is_err = rep.get("isError").and_then(JsonValue::as_bool).unwrap_or(false);
      assert!(is_err, "corrupted snapshot with refresh={refresh} must fail closed");
      assert_eq!(fs::read(&snap)?, corrupt_bytes, "corrupted snapshot must not be silently overwritten");
    }
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    sess.shutdown();
    Ok(())
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_four_modes_accuracy_and_staleness_cap_via_stdio() -> TestResult {
  run_in_isolated_home("all_four_modes_accuracy_and_staleness_cap_via_stdio", |kvor_home, _| {
    let tmp = TmpDir::new("modes-ws")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    let a_bytes = b"pub fn entry() {}\n";
    let b_bytes = b"pub fn mid() {}\npub struct Svc; impl Svc { pub fn helper() {} }\n";
    let c_bytes = b"pub fn leaf() {}\n";
    fs::write(ws.join("src/a.rs"), a_bytes)?;
    fs::write(ws.join("src/b.rs"), b_bytes)?;
    fs::write(ws.join("src/c.rs"), c_bytes)?;

    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", sha256_bytes(a_bytes), "rust", true)?;
    let fb = g.add_file("src/b.rs", sha256_bytes(b_bytes), "rust", true)?;
    let fc = g.add_file("src/c.rs", sha256_bytes(c_bytes), "rust", true)?;
    let entry = g.add_symbol(fa, &sym_in("entry", None, 1, 2))?;
    let mid = g.add_symbol(fb, &sym_in("mid", None, 1, 2))?;
    let helper = g.add_symbol(fb, &sym_in("helper", Some("Svc"), 2, 3))?;
    let leaf = g.add_symbol(fc, &sym_in("leaf", None, 1, 2))?;

    g.add_edge(entry, mid, EdgeKind::Calls { site_count: 2 }, fa)?;
    g.add_edge(entry, leaf, EdgeKind::References { site_count: 3 }, fa)?;
    g.add_edge(mid, leaf, EdgeKind::Calls { site_count: 1 }, fb)?;
    g.add_edge(leaf, entry, EdgeKind::Calls { site_count: 1 }, fc)?;
    g.add_edge(mid, helper, EdgeKind::Calls { site_count: 9 }, fb)?; // same-file edge excluded from coupling
    g.add_edge(mid, mid, EdgeKind::Calls { site_count: 5 }, fb)?; // self-loop

    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);
    save_snapshot(&snap, &ws_id, &mut g, now_unix_secs())?;

    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        panic_spawner(Arc::clone(&spawns)),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::untrusted()),
    );

    // 1. Fresh snapshot queries across all 4 modes
    let reqs = vec![
      rpc_request(1, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "file_coupling".into())]))])),
      rpc_request(2, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "hotspots".into())]))])),
      rpc_request(3, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "ego".into()), ("symbol", "mid".into()), ("hops", 1.into())]))])),
      rpc_request(4, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "ego".into()), ("symbol", "Svc::helper".into()), ("hops", 1.into())]))])),
      rpc_request(5, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "ego".into()), ("symbol", "nonexistent_sym".into()), ("hops", 2.into())]))])),
      rpc_request(6, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "impact".into()), ("symbol", "leaf".into()), ("hops", 2.into())]))])),
    ];
    let replies = stdio_roundtrip(Arc::clone(&sess), McpConfig::default(), WireStyle::ContentLength, &reqs)?;
    assert_eq!(replies.len(), 6);

    let (e, _, cp) = decode_tool_reply(&replies[0])?;
    assert!(!e);
    assert_eq!(cp.get("graph_status").and_then(JsonValue::as_str), Some("fresh"));
    assert_eq!(cp.get("stale_file_count").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(cp.get("stale_files"), Some(&JsonValue::Array(Vec::new())));
    let rows = cp.get("coupling").and_then(JsonValue::as_array).ok_or("coupling array")?;
    assert_eq!(rows.len(), 4, "same-file mid->helper and self-loop must be excluded");
    assert_eq!(rows[0].get("from_file").and_then(JsonValue::as_str), Some("src/a.rs"));
    assert_eq!(rows[0].get("to_file").and_then(JsonValue::as_str), Some("src/c.rs"));
    assert_eq!(rows[0].get("ref_sites").and_then(JsonValue::as_u64), Some(3));
    assert_eq!(rows[0].get("total_sites").and_then(JsonValue::as_u64), Some(3));
    assert_eq!(rows[1].get("from_file").and_then(JsonValue::as_str), Some("src/a.rs"));
    assert_eq!(rows[1].get("to_file").and_then(JsonValue::as_str), Some("src/b.rs"));
    assert_eq!(rows[1].get("call_sites").and_then(JsonValue::as_u64), Some(2));

    let (_, _, hs) = decode_tool_reply(&replies[1])?;
    let hrows = hs.get("hotspots").and_then(JsonValue::as_array).ok_or("hotspots array")?;
    assert_eq!(hrows.len(), 4);
    assert_eq!(
      hrows[0].get("node").and_then(|n| n.get("name")).and_then(JsonValue::as_str),
      Some("mid")
    );
    assert_eq!(hrows[0].get("fan_in").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(hrows[0].get("fan_out").and_then(JsonValue::as_u64), Some(3));
    assert_eq!(hrows[0].get("total_degree").and_then(JsonValue::as_u64), Some(5));

    let (_, _, eg) = decode_tool_reply(&replies[2])?;
    assert_eq!(eg.get("nodes").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(4));
    assert_eq!(eg.get("edges").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(6));

    let (_, _, eg_q) = decode_tool_reply(&replies[3])?;
    assert_eq!(eg_q.get("seeds").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(
      eg_q
        .get("seeds")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|s| s.get("container"))
        .and_then(JsonValue::as_str),
      Some("Svc")
    );

    let (_, _, eg_none) = decode_tool_reply(&replies[4])?;
    assert_eq!(eg_none.get("seeds").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));
    assert_eq!(eg_none.get("nodes").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));
    assert_eq!(eg_none.get("edges").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));
    assert_eq!(eg_none.get("truncated").and_then(JsonValue::as_bool), Some(false));

    let (_, _, im) = decode_tool_reply(&replies[5])?;
    let impacted = im.get("impacted").and_then(JsonValue::as_array).ok_or("impacted")?;
    assert_eq!(impacted.len(), 2, "entry and mid both reach leaf in 1 hop (no dup despite cycle)");
    for row in impacted {
      assert_eq!(row.get("hop").and_then(JsonValue::as_u64), Some(1));
    }

    // 2. Mutate disk: 1 modified + 1 deleted + 12 added = 14 stale files; cap shown at 10.
    fs::write(ws.join("src/a.rs"), b"pub fn entry() { let _ = 1; }\n")?;
    fs::remove_file(ws.join("src/c.rs"))?;
    for i in 0..12u32 {
      fs::write(ws.join(format!("src/new_{i:02}.rs")), "pub fn n() {}\n")?;
    }

    let batch = JsonValue::Array(vec![
      rpc_request(10, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      rpc_request(11, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "hotspots".into())]))])),
    ]);
    let batch_replies = stdio_roundtrip(Arc::clone(&sess), McpConfig::default(), WireStyle::Ndjson, &[batch])?;
    assert_eq!(batch_replies.len(), 1);
    let arr = batch_replies[0].as_array().ok_or("batch reply array")?;
    assert_eq!(arr.len(), 2);
    let (_, _, stale_body) = decode_tool_reply(&arr[1])?;
    assert_eq!(stale_body.get("graph_status").and_then(JsonValue::as_str), Some("stale"));
    assert_eq!(stale_body.get("stale_file_count").and_then(JsonValue::as_u64), Some(14));
    let shown = stale_body.get("stale_files").and_then(JsonValue::as_array).ok_or("stale_files")?;
    assert_eq!(shown.len(), 10, "stale_files must be capped at 10");
    assert!(shown.iter().any(|v| v.as_str() == Some("src/a.rs")));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    sess.shutdown();
    Ok(())
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn payload_cap_16kib_across_all_four_modes() -> TestResult {
  run_in_isolated_home("payload_cap_16kib_across_all_four_modes", |kvor_home, _| {
    let tmp = TmpDir::new("cap-ws")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;

    let mut g = CodeGraph::new();
    let mut files = Vec::new();
    let mut syms = Vec::new();
    // 55 files with long relative paths (~260 bytes) and long symbol names containing quotes,
    // backslashes, control chars, bidi overrides, and 4-byte UTF-8 emoji.
    for i in 0..55u32 {
      let rel = format!("src/{}/f{i:02}.rs", format!("dir_{i:02}_").repeat(30));
      let fid = g.add_file(&rel, [u8::try_from(i).unwrap_or(0); 32], "rust", true)?;
      let name = format!("fn_{i:02}_\"quoted\"\\slash\n\u{202E}rtl_{}", "🚀".repeat(120));
      let container = format!("Mod_{i:02}_\u{2066}_{}", "c".repeat(230));
      let sid = g.add_symbol(fid, &sym_in(&name, Some(&container), i + 1, i + 5))?;
      files.push(fid);
      syms.push(sid);
    }
    // Hub & leaf for dense ego/impact/hotspots/file_coupling.
    let hub_f = g.add_file(&format!("src/{}/hub.rs", "h".repeat(220)), [99; 32], "rust", true)?;
    let hub = g.add_symbol(hub_f, &sym_in("mega_hub", Some("Core"), 1, 2))?;
    let leaf_f = g.add_file(&format!("src/{}/leaf.rs", "l".repeat(220)), [98; 32], "rust", true)?;
    let leaf = g.add_symbol(leaf_f, &sym_in("mega_leaf", Some("Core"), 1, 2))?;
    for (i, &sid) in syms.iter().enumerate() {
      let fi = files[i];
      g.add_edge(hub, sid, EdgeKind::Calls { site_count: 2 }, hub_f)?;
      g.add_edge(sid, leaf, EdgeKind::References { site_count: 3 }, fi)?;
      if i + 1 < syms.len() {
        g.add_edge(sid, syms[i + 1], EdgeKind::Calls { site_count: 1 }, fi)?;
      }
    }
    // 30 duplicate-named seeds whose serialized `seeds` array alone exceeds 16 KiB.
    for i in 0..30u32 {
      let df = g.add_file(&format!("src/{}/dup_{i:02}.rs", "d".repeat(260)), [200 + u8::try_from(i).unwrap_or(0); 32], "rust", true)?;
      g.add_symbol(df, &sym_in("dup_hub", Some(&format!("LongMod_{i:02}_{}", "m".repeat(220))), 1, 2))?;
    }

    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);
    save_snapshot(&snap, &ws_id, &mut g, now_unix_secs())?;

    // Create 15 stale files on disk with long names.
    for i in 0..15u32 {
      fs::write(ws.join(format!("src/stale_{i:02}_{}.rs", "s".repeat(120))), "pub fn s() {}\n")?;
    }

    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        panic_spawner(Arc::clone(&spawns)),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::untrusted()),
    );

    let cases = [
      ("hotspots", obj([("mode", "hotspots".into()), ("limit", 50.into())])),
      ("file_coupling", obj([("mode", "file_coupling".into()), ("limit", 50.into())])),
      ("ego_hub", obj([("mode", "ego".into()), ("symbol", "mega_hub".into()), ("hops", 3.into()), ("limit", 50.into())])),
      ("ego_dup_seeds", obj([("mode", "ego".into()), ("symbol", "dup_hub".into()), ("hops", 1.into()), ("limit", 50.into())])),
      ("impact_leaf", obj([("mode", "impact".into()), ("symbol", "mega_leaf".into()), ("hops", 3.into()), ("limit", 50.into())])),
    ];

    for (label, args) in cases {
      let rep = call_eg(&sess, args)?;
      let is_err = rep.get("isError").and_then(JsonValue::as_bool).unwrap_or(false);
      assert!(!is_err, "{label} returned isError");
      let txt = rep
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .ok_or("missing text")?;
      assert!(
        txt.len() <= MAX_DIAG_PAYLOAD_BYTES,
        "{label} exceeded 16 KiB: {} bytes",
        txt.len()
      );
      let body = parse_json(txt)?;
      assert_eq!(body.get("truncated").and_then(JsonValue::as_bool), Some(true), "{label} must set truncated=true");
      assert_no_control_or_bidi_in_json(&body);
      if label.starts_with("ego") {
        let nodes = body.get("nodes").and_then(JsonValue::as_array).ok_or("nodes")?;
        let edges = body.get("edges").and_then(JsonValue::as_array).ok_or("edges")?;
        assert_no_dangling_edges(nodes, edges);
      } else if label == "impact_leaf" {
        let mut all_nodes = body.get("seeds").and_then(JsonValue::as_array).map(<[JsonValue]>::to_vec).unwrap_or_default();
        if let Some(imp) = body.get("impacted").and_then(JsonValue::as_array) {
          for row in imp {
            if let Some(n) = row.get("node") {
              all_nodes.push(n.clone());
            }
          }
        }
        let edges = body.get("edges").and_then(JsonValue::as_array).ok_or("edges")?;
        assert_no_dangling_edges(&all_nodes, edges);
      }
    }

    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    sess.shutdown();
    Ok(())
  })
}

#[test]
fn read_only_rejects_refresh_and_preserves_snapshot() -> TestResult {
  run_in_isolated_home("read_only_rejects_refresh_and_preserves_snapshot", |kvor_home, _| {
    let tmp = TmpDir::new("ro-ws")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    let src = b"pub fn entry() {}\n";
    fs::write(ws.join("src/a.rs"), src)?;
    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);

    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        panic_spawner(Arc::clone(&spawns)),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
    );

    // 1. Missing snapshot + read_only + refresh: true -> ReadOnly error, no file written.
    let call_refresh = obj([
      ("name", "explore_graph".into()),
      ("arguments", obj([("mode", "hotspots".into()), ("refresh", true.into())])),
    ]);
    let rep_fn = call_eg_ro(
      &sess,
      obj([("mode", "hotspots".into()), ("refresh", true.into())]),
      true,
    )?;
    assert_eq!(rep_fn.get("isError").and_then(JsonValue::as_bool), Some(true));
    let txt_fn = rep_fn
      .get("content")
      .and_then(JsonValue::as_array)
      .and_then(|a| a.first())
      .and_then(|c| c.get("text"))
      .and_then(JsonValue::as_str)
      .ok_or("text")?;
    assert_eq!(parse_json(txt_fn)?.get("error").and_then(JsonValue::as_str), Some("read_only"));
    assert!(!snap.exists());

    // 2. Existing snapshot + McpDispatcher::with_read_only(true) + stdio read_only: true
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", sha256_bytes(src), "rust", true)?;
    g.add_symbol(fa, &sym_in("entry", None, 1, 2))?;
    save_snapshot(&snap, &ws_id, &mut g, now_unix_secs())?;
    let before = fs::read(&snap)?;

    // Mutate file on disk so a buggy refresh would definitely rewrite the snapshot.
    fs::write(ws.join("src/a.rs"), b"pub fn modified() {}\n")?;

    let disp_ro = McpDispatcher::new(Arc::clone(&sess)).with_read_only(true);
    let rpc_ro = disp_ro
      .handle_value(&rpc_request(1, "tools/call", call_refresh.clone()))
      .ok_or("missing reply")?;
    let (is_err, _, err_body) = decode_tool_reply(&rpc_ro)?;
    assert!(is_err);
    assert_eq!(err_body.get("error").and_then(JsonValue::as_str), Some("read_only"));

    let stdio_ro = stdio_roundtrip(
      Arc::clone(&sess),
      McpConfig { read_only: true, dynamic_roots: false },
      WireStyle::Ndjson,
      &[
        rpc_request(2, "tools/call", call_refresh),
        rpc_request(3, "tools/call", obj([("name", "explore_graph".into()), ("arguments", obj([("mode", "hotspots".into()), ("refresh", false.into())]))])),
      ],
    )?;
    assert_eq!(stdio_ro.len(), 2);
    let (is_err_rf, _, body_rf) = decode_tool_reply(&stdio_ro[0])?;
    assert!(is_err_rf);
    assert_eq!(body_rf.get("error").and_then(JsonValue::as_str), Some("read_only"));
    let (is_err_q, _, body_q) = decode_tool_reply(&stdio_ro[1])?;
    assert!(!is_err_q);
    assert_eq!(body_q.get("graph_status").and_then(JsonValue::as_str), Some("stale"));
    assert_eq!(fs::read(&snap)?, before, "read-only mode must leave snapshot untouched");
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    Ok(())
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn refresh_bounded_incremental_untrusted_and_confinement() -> TestResult {
  run_in_isolated_home("refresh_bounded_incremental_untrusted_and_confinement", |kvor_home, _| {
    let tmp = TmpDir::new("rf-ws")?;
    let ws = make_canonical_ws(&tmp.0, "trusted_repo")?;
    let outside = make_canonical_ws(&tmp.0, "outside_repo")?;
    fs::write(outside.join("src/secret.rs"), "pub fn secret() {}\n")?;
    for i in 0..12u32 {
      fs::write(ws.join(format!("src/f{i:02}.rs")), format!("pub fn f{i:02}() {{}}\n"))?;
    }
    let f01_uri = path_to_file_uri(&ws.join("src/f01.rs"))?;
    let spawn_log = Arc::new(Mutex::new(Vec::new()));
    let spawner = mock_graph_spawner(Arc::clone(&spawn_log), Some(f01_uri));
    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);

    // Subtest A: Trusted bounded incremental refresh (<= 10 dirty files per call)
    let tsess = Arc::new(
      WorkspaceSession::with_spawner(
        AllowedRoots::new([&ws])?,
        &ws,
        Arc::clone(&spawner),
        1 << 20,
      )?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
    );
    let r1 = call_eg(
      &tsess,
      obj([("mode", "hotspots".into()), ("refresh", true.into()), ("wait_ready_ms", 4000.into())]),
    )?;
    let body1 = parse_json(
      r1.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("t1")?,
    )?;
    assert_eq!(body1.get("refreshed").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(body1.get("added_files").and_then(JsonValue::as_u64), Some(10));
    assert_eq!(body1.get("hydrated_files").and_then(JsonValue::as_u64), Some(10));
    assert_eq!(body1.get("refresh_capped").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(body1.get("stale_file_count").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(body1.get("graph_status").and_then(JsonValue::as_str), Some("stale"));
    assert!(snap.exists());

    // Second refresh picks up remaining 2 files and reaches fresh state.
    let r2 = call_eg(
      &tsess,
      obj([("mode", "file_coupling".into()), ("refresh", true.into()), ("wait_ready_ms", 4000.into())]),
    )?;
    let body2 = parse_json(
      r2.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("t2")?,
    )?;
    assert_eq!(body2.get("added_files").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(body2.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(body2.get("refresh_capped").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(body2.get("stale_file_count").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(body2.get("graph_status").and_then(JsonValue::as_str), Some("fresh"));
    let coupling = body2.get("coupling").and_then(JsonValue::as_array).ok_or("coupling")?;
    assert_eq!(coupling.len(), 1);
    assert_eq!(coupling[0].get("from_file").and_then(JsonValue::as_str), Some("src/f00.rs"));
    assert_eq!(coupling[0].get("to_file").and_then(JsonValue::as_str), Some("src/f01.rs"));
    assert_eq!(coupling[0].get("call_sites").and_then(JsonValue::as_u64), Some(1));
    tsess.shutdown();

    // Verify persisted snapshot loads cleanly and serves refresh: false with zero spawns.
    let loaded = load_snapshot(&snap, Some(&ws_id))?;
    assert_eq!(loaded.graph.file_count(), 12);
    assert!(loaded.graph.edge_count() >= 13); // 12 Defines + 1 Calls

    // Subtest A2: Workspace confinement rejects outside, relative escape, and protected kvor_home.
    let conf_spawns = Arc::new(AtomicUsize::new(0));
    let csess = WorkspaceSession::with_spawner(
      AllowedRoots::new([&ws])?,
      &ws,
      panic_spawner(Arc::clone(&conf_spawns)),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
    let outside_id = WorkspaceId::from_canonical_dir(&outside);
    let outside_snap = snapshot_path(kvor_home, &outside_id);
    for bad_ws in [
      outside.display().to_string(),
      "../outside_repo".to_owned(),
      kvor_home.display().to_string(),
    ] {
      for refresh in [false, true] {
        let rep = call_eg(
          &csess,
          obj([
            ("mode", "hotspots".into()),
            ("workspace", bad_ws.as_str().into()),
            ("refresh", refresh.into()),
          ]),
        )?;
        assert_eq!(
          rep.get("isError").and_then(JsonValue::as_bool),
          Some(true),
          "expected confinement rejection for workspace={bad_ws}, refresh={refresh}"
        );
        let txt = rep
          .get("content")
          .and_then(JsonValue::as_array)
          .and_then(|a| a.first())
          .and_then(|c| c.get("text"))
          .and_then(JsonValue::as_str)
          .ok_or("err text")?;
        assert_eq!(
          parse_json(txt)?.get("error").and_then(JsonValue::as_str),
          Some("path_error"),
          "expected path_error for workspace={bad_ws}, refresh={refresh}, got {txt}"
        );
      }
    }
    assert!(!outside_snap.exists());
    assert_eq!(conf_spawns.load(Ordering::SeqCst), 0);
    csess.shutdown();

    // Subtest B: Untrusted workspace with NO snapshot -> skipped_untrusted + hint, no snapshot written.
    let uws = make_canonical_ws(&tmp.0, "untrusted_repo")?;
    fs::write(uws.join("src/a.rs"), "pub fn a() {}\n")?;
    let u_spawns = Arc::new(AtomicUsize::new(0));
    let usess = WorkspaceSession::with_spawner(
      AllowedRoots::new([&uws])?,
      &uws,
      panic_spawner(Arc::clone(&u_spawns)),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::untrusted());
    let urep = call_eg(&usess, obj([("mode", "hotspots".into()), ("refresh", true.into())]))?;
    let ubody = parse_json(
      urep.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("utext")?,
    )?;
    assert_eq!(ubody.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(ubody.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
    assert!(ubody.get("hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));
    assert!(!snapshot_path(kvor_home, &WorkspaceId::from_canonical_dir(&uws)).exists());
    assert_eq!(u_spawns.load(Ordering::SeqCst), 0);
    usess.shutdown();

    // Subtest A3: wait_ready_ms = 0 clamps refresh immediately without hanging.
    let zws = make_canonical_ws(&tmp.0, "zero_wait")?;
    for i in 0..5u32 {
      fs::write(zws.join(format!("src/f{i:02}.rs")), format!("pub fn f{i:02}() {{}}\n"))?;
    }
    let z_log = Arc::new(Mutex::new(Vec::new()));
    let z_sess = WorkspaceSession::with_spawner(
      AllowedRoots::new([&zws])?,
      &zws,
      mock_graph_spawner(Arc::clone(&z_log), None),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&zws)?);
    let z_rep = call_eg(
      &z_sess,
      obj([("mode", "hotspots".into()), ("refresh", true.into()), ("wait_ready_ms", 0.into())]),
    )?;
    let z_body = parse_json(
      z_rep.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("ztext")?,
    )?;
    assert_eq!(z_body.get("refresh_capped").and_then(JsonValue::as_bool), Some(true));
    assert!(z_body.get("added_files").and_then(JsonValue::as_u64).is_some_and(|n| n < 5));
    z_sess.shutdown();
    Ok(())
  })
}

#[test]
fn untrusted_refresh_preserves_existing_snapshot() -> TestResult {
  run_in_isolated_home("untrusted_refresh_preserves_existing_snapshot", |kvor_home, _| {
    let tmp = TmpDir::new("b2-ws")?;
    let b2_ws = make_canonical_ws(&tmp.0, "trusted_then_untrusted")?;
    let b2_src = b"pub fn keep_me() {}\n";
    fs::write(b2_ws.join("src/keep.rs"), b2_src)?;
    let b2_id = WorkspaceId::from_canonical_dir(&b2_ws);
    let b2_snap = snapshot_path(kvor_home, &b2_id);
    let mut b2_graph = CodeGraph::new();
    let kf = b2_graph.add_file("src/keep.rs", sha256_bytes(b2_src), "rust", true)?;
    b2_graph.add_symbol(kf, &sym_in("keep_me", None, 1, 2))?;
    save_snapshot(&b2_snap, &b2_id, &mut b2_graph, now_unix_secs())?;
    let b2_before = fs::read(&b2_snap)?;

    fs::write(b2_ws.join("src/keep.rs"), b"pub fn keep_me() { let _ = 1; }\n")?;
    let b2_spawns = Arc::new(AtomicUsize::new(0));
    let b2_sess = WorkspaceSession::with_spawner(
      AllowedRoots::new([&b2_ws])?,
      &b2_ws,
      panic_spawner(Arc::clone(&b2_spawns)),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::untrusted());
    let b2_rep = call_eg(&b2_sess, obj([("mode", "hotspots".into()), ("refresh", true.into())]))?;
    let b2_body = parse_json(
      b2_rep.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("b2text")?,
    )?;
    assert_eq!(b2_body.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
    assert_eq!(b2_spawns.load(Ordering::SeqCst), 0);
    let b2_after = fs::read(&b2_snap)?;
    let b2_loaded = load_snapshot(&b2_snap, Some(&b2_id))?;
    assert_eq!(
      b2_after,
      b2_before,
      "untrusted refresh silently overwrote existing snapshot and wiped 1 -> {} files",
      b2_loaded.graph.file_count()
    );
    b2_sess.shutdown();
    Ok(())
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn explore_graph_wait_ready_ms_bounded_never_inherits_cli_default() -> TestResult {
  run_in_isolated_home("explore_graph_wait_ready_ms_bounded_never_inherits_cli_default", |kvor_home, _| {
    let tmp = TmpDir::new("eg-bound")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    fs::write(ws.join("src/a.rs"), "pub fn alpha() {}\n")?;
    fs::write(ws.join("src/b.rs"), "pub fn beta() {}\n")?;

    let ch_calls = Arc::new(AtomicUsize::new(0));
    let ch_calls_c = Arc::clone(&ch_calls);
    let hang_spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
      if tool != ToolId::RustAnalyzer {
        return Err(kvor_core::KvorError::ToolNotInstalled {
          tool: tool.bin_name(),
          extension: root.to_owned(),
        });
      }
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let mut sr = BufReader::new(ChR(rx1, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(tx2));
      let ch = Arc::clone(&ch_calls_c);
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let rng = range_json(0, 0, 12);
        let mut sent_begin = false;
        while let Ok(Some(msg)) = read_content_length_frame(&mut sr, &mut rb) {
          let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = msg.get("id").cloned() else {
            continue;
          };
          if method == "shutdown" {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          if method == "textDocument/documentSymbol" && !sent_begin {
            sent_begin = true;
            let notif = rpc_notification(
              "$/progress",
              obj([("token", "mcp-idx".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))]),
            );
            let _ = write_content_length_frame(&mut sw, &notif, &mut wb);
          } else if method == "textDocument/prepareCallHierarchy" {
            ch.fetch_add(1, Ordering::SeqCst);
          }
          let res = match method.as_str() {
            "initialize" => parse_json(
              r#"{"capabilities":{"positionEncoding":"utf-8","documentSymbolProvider":true,"callHierarchyProvider":true,"referencesProvider":true}}"#,
            )
            .unwrap_or(JsonValue::Null),
            "textDocument/documentSymbol" => JsonValue::Array(vec![obj([
              ("name", "alpha".into()),
              ("kind", 12.into()),
              ("range", rng.clone()),
              ("selectionRange", rng.clone()),
            ])]),
            "textDocument/prepareCallHierarchy"
            | "callHierarchy/outgoingCalls"
            | "callHierarchy/incomingCalls"
            | "textDocument/references" => JsonValue::Array(Vec::new()),
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(
        LspSpawnConfig::new(
          tool.bin_name(),
          PathBuf::from("/mock"),
          Vec::new(),
          root.to_owned(),
          subroot.to_path_buf(),
        ),
        ChR(rx2, Cursor::new(Vec::new())),
        ChW(tx1),
      )?)
    });

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, hang_spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

    // 1. Strict upper bound: 5001 and -1 rejected; 5000 accepted (with refresh: false, fast).
    assert!(call_eg(&sess, obj([("mode", "hotspots".into()), ("wait_ready_ms", 5001.into())])).is_err());
    assert!(call_eg(&sess, obj([("mode", "hotspots".into()), ("wait_ready_ms", (-1).into())])).is_err());
    let ok_max = call_eg(&sess, obj([("mode", "hotspots".into()), ("wait_ready_ms", 5000.into())]))?;
    assert_eq!(ok_max.get("isError").and_then(JsonValue::as_bool), Some(false));

    // 2. Omitting wait_ready_ms on refresh: true uses the 1500ms MCP bound (never 120s CLI default)
    //    and fails closed (edges_hydrated stays false, 0 callHierarchy calls).
    let t0 = Instant::now();
    let rf = call_eg(&sess, obj([("mode", "hotspots".into()), ("refresh", true.into())]))?;
    let elapsed = t0.elapsed();
    assert!(
      elapsed < Duration::from_secs(5),
      "MCP explore_graph refresh stalled ({elapsed:?}); must stay bounded <= 5000ms"
    );
    let txt = rf
      .get("content")
      .and_then(JsonValue::as_array)
      .and_then(|a| a.first())
      .and_then(|c| c.get("text"))
      .and_then(JsonValue::as_str)
      .ok_or("missing text")?;
    let body = parse_json(txt)?;
    assert_eq!(body.get("added_files").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(body.get("hydrated_files").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(ch_calls.load(Ordering::SeqCst), 0);

    let snap = snapshot_path(kvor_home, &WorkspaceId::from_canonical_dir(&ws));
    let loaded = load_snapshot(&snap, Some(&WorkspaceId::from_canonical_dir(&ws)))?;
    assert!(loaded.graph.files_iter().all(|m| !m.edges_hydrated));
    sess.shutdown();
    Ok(())
  })
}

#[test]
fn explore_graph_snapshot_cache_invalidates_on_external_replace_corrupt_and_delete() -> TestResult {
  run_in_isolated_home("explore_graph_snapshot_cache_invalidates_on_external_replace_corrupt_and_delete", |kvor_home, _| {
    let tmp = TmpDir::new("eg-cache")?;
    let ws = make_canonical_ws(&tmp.0, "repo")?;
    let src_a = b"pub fn sym_v1() {}\n";
    fs::write(ws.join("src/a.rs"), src_a)?;
    let ws_id = WorkspaceId::from_canonical_dir(&ws);
    let snap = snapshot_path(kvor_home, &ws_id);

    let spawns = Arc::new(AtomicUsize::new(0));
    let sess = WorkspaceSession::with_spawner(
      AllowedRoots::new([&ws])?,
      &ws,
      panic_spawner(Arc::clone(&spawns)),
      1 << 20,
    )?
    .with_trust_policy(TrustPolicy::untrusted());

    // 1. Initial snapshot cached in GraphCache.
    let mut g1 = CodeGraph::new();
    let f1 = g1.add_file("src/a.rs", sha256_bytes(src_a), "rust", true)?;
    g1.add_symbol(f1, &sym_in("sym_v1", None, 1, 2))?;
    save_snapshot(&snap, &ws_id, &mut g1, now_unix_secs())?;

    let r1 = call_eg(&sess, obj([("mode", "ego".into()), ("symbol", "sym_v1".into())]))?;
    let b1 = parse_json(r1.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("b1")?)?;
    assert_eq!(b1.get("seeds").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // 2. External replacement on disk with larger snapshot (sym_v2) invalidates GraphCache.
    let src_a2 = b"pub fn sym_v1() {}\npub fn sym_v2_extra_symbol_name() {}\n";
    fs::write(ws.join("src/a.rs"), src_a2)?;
    let mut g2 = CodeGraph::new();
    let f2 = g2.add_file("src/a.rs", sha256_bytes(src_a2), "rust", true)?;
    g2.add_symbol(f2, &sym_in("sym_v1", None, 1, 2))?;
    g2.add_symbol(f2, &sym_in("sym_v2_extra_symbol_name", None, 2, 3))?;
    save_snapshot(&snap, &ws_id, &mut g2, now_unix_secs())?;

    let r2 = call_eg(&sess, obj([("mode", "ego".into()), ("symbol", "sym_v2_extra_symbol_name".into())]))?;
    let b2 = parse_json(r2.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("b2")?)?;
    assert_eq!(b2.get("seeds").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // 3. External corruption on disk fails closed instead of serving stale GraphCache.
    let mut corrupt = fs::read(&snap)?;
    corrupt.push(0xAA);
    fs::write(&snap, corrupt)?;
    let r3 = call_eg(&sess, obj([("mode", "hotspots".into())]))?;
    assert_eq!(r3.get("isError").and_then(JsonValue::as_bool), Some(true));

    // 4. External deletion on disk returns graph_status: "missing" instead of stale GraphCache.
    fs::remove_file(&snap)?;
    let r4 = call_eg(&sess, obj([("mode", "hotspots".into())]))?;
    assert_eq!(r4.get("isError").and_then(JsonValue::as_bool), Some(false));
    let b4 = parse_json(r4.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("b4")?)?;
    assert_eq!(b4.get("graph_status").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    sess.shutdown();
    Ok(())
  })
}
