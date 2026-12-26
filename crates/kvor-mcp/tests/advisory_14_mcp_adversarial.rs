#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, KvorError, StatsStore, TrustPolicy, WorkspaceId, WorkspaceSession,
  path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_graph::{CodeGraph, EdgeKind, NodeKind, SymbolInput, now_unix_secs, save_snapshot, snapshot_path};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_mcp::{McpDispatcher, dispatch_tool_call};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CHILD_ENV: &str = "KVOR_ADV14_MCP_CHILD";
const KVOR_HOME_ENV: &str = "KVOR_HOME";
const STATS_DIR_ENV: &str = "KVOR_STATS_DIR";

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adv14-mcp-{tag}-{}-{nanos}-{}",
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

fn run_isolated(test_name: &str, body: impl FnOnce(&Path, &Path) -> TestResult) -> TestResult {
  if std::env::var_os(CHILD_ENV).as_deref() == Some(OsStr::new("1")) {
    let kh = PathBuf::from(std::env::var_os(KVOR_HOME_ENV).ok_or("missing KVOR_HOME")?);
    let sd = PathBuf::from(std::env::var_os(STATS_DIR_ENV).ok_or("missing KVOR_STATS_DIR")?);
    return body(&kh, &sd);
  }
  let tmp = TmpDir::new(test_name)?;
  let fake_home = tmp.0.join("home");
  let kh_raw = tmp.0.join("kvor_home");
  let sd_raw = tmp.0.join("kvor_stats");
  fs::create_dir_all(&fake_home)?;
  fs::create_dir_all(&kh_raw)?;
  fs::create_dir_all(&sd_raw)?;
  let kh = strip_windows_verbatim_prefix(&fs::canonicalize(&kh_raw)?);
  let sd = strip_windows_verbatim_prefix(&fs::canonicalize(&sd_raw)?);
  let out = Command::new(std::env::current_exe()?)
    .arg("--exact")
    .arg(test_name)
    .env(CHILD_ENV, "1")
    .env("HOME", &fake_home)
    .env("USERPROFILE", &fake_home)
    .env(KVOR_HOME_ENV, &kh)
    .env(STATS_DIR_ENV, &sd)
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
  Ok(())
}

fn mk_ws(base: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let raw = base.join(name);
  fs::create_dir_all(raw.join("src"))?;
  fs::write(raw.join("Cargo.toml"), "[package]\nname = \"w\"\nversion = \"0.1.0\"\n")?;
  fs::write(raw.join("src/a.rs"), "pub fn alpha() {}\n")?;
  Ok(strip_windows_verbatim_prefix(&fs::canonicalize(&raw)?))
}

fn sym(name: &str, sl: u32, el: u32) -> SymbolInput {
  SymbolInput {
    kind: NodeKind::Function,
    name: name.to_owned(),
    container: None,
    start_line: sl,
    start_col: 1,
    end_line: el,
    end_col: 10,
    lang: "rust".to_owned(),
  }
}

struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(v) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(v);
    }
    self.1.read(out)
  }
}

struct ChW(mpsc::Sender<Vec<u8>>);
impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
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

#[test]
fn explore_graph_cross_workspace_attributes_telemetry_to_target_ws() -> TestResult {
  run_isolated("explore_graph_cross_workspace_attributes_telemetry_to_target_ws", |kvor_home, stats_dir| {
    let tmp = TmpDir::new("trace-ws")?;
    let ws_a = mk_ws(&tmp.0, "ws_a")?;
    let ws_b = mk_ws(&tmp.0, "ws_b")?;
    let id_a = WorkspaceId::from_canonical_dir(&ws_a);
    let id_b = WorkspaceId::from_canonical_dir(&ws_b);

    // Seed snapshot for ws_b only; ws_a has none.
    let snap_b = snapshot_path(kvor_home, &id_b);
    let mut gb = CodeGraph::new();
    let fb = gb.add_file("src/a.rs", [1; 32], "rust", true)?;
    gb.add_symbol(fb, &sym("beta_only", 1, 2))?;
    save_snapshot(&snap_b, &id_b, &mut gb, now_unix_secs())?;

    let spawner: Arc<CustomSpawner> = Arc::new(|tool, _, ext| {
      Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() })
    });
    let session = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&ws_a, &ws_b])?, &ws_a, spawner, 1 << 20)?
        .with_trust_policy(TrustPolicy::untrusted()),
    );
    let disp = McpDispatcher::new(Arc::clone(&session));

    let req = obj([
      ("jsonrpc", "2.0".into()),
      ("id", 1.into()),
      ("method", "tools/call".into()),
      (
        "params",
        obj([
          ("name", "explore_graph".into()),
          (
            "arguments",
            obj([
              ("mode", "hotspots".into()),
              ("workspace", ws_b.to_string_lossy().as_ref().into()),
            ]),
          ),
        ]),
      ),
    ]);
    let resp = disp.handle_value(&req).ok_or("expected JSON-RPC reply")?;
    assert_eq!(resp.get("result").and_then(|r| r.get("isError")).and_then(JsonValue::as_bool), Some(false));
    assert_eq!(session.active_workspace(), ws_a, "cross-workspace call must not mutate active_workspace");

    // Shut down to flush telemetry synchronously into stats_dir.
    session.shutdown();
    let store = StatsStore::new(stats_dir.to_path_buf())?;
    let rep_a = store.query(Some(&id_a))?;
    let rep_b = store.query(Some(&id_b))?;
    let a_eg: u64 = rep_a.by_mcp_tool.get("explore_graph").map_or(0, |r| r.0[0]);
    let b_eg: u64 = rep_b.by_mcp_tool.get("explore_graph").map_or(0, |r| r.0[0]);
    assert_eq!(a_eg, 0, "explore_graph call must NOT be attributed to active ws_a");
    assert_eq!(b_eg, 1, "explore_graph call MUST be attributed to explicit target ws_b");
    Ok(())
  })
}

#[test]
fn session_graph_cache_sibling_prefix_budget_clamp_and_concurrency() -> TestResult {
  run_isolated("session_graph_cache_sibling_prefix_budget_clamp_and_concurrency", |kvor_home, _| {
    let tmp = TmpDir::new("cache-conc")?;
    let ws1 = mk_ws(&tmp.0, "repo")?;
    let ws2 = mk_ws(&tmp.0, "repo2")?; // sibling prefix of `repo`
    let id1 = WorkspaceId::from_canonical_dir(&ws1);
    let id2 = WorkspaceId::from_canonical_dir(&ws2);
    for (ws_id, name) in [(&id1, "sym_repo1"), (&id2, "sym_repo2")] {
      let mut g = CodeGraph::new();
      let f = g.add_file("src/a.rs", [1; 32], "rust", true)?;
      g.add_symbol(f, &sym(name, 1, 2))?;
      save_snapshot(&snapshot_path(kvor_home, ws_id), ws_id, &mut g, now_unix_secs())?;
    }

    // Extreme memory budgets must clamp safely without panic/overflow.
    for budget in [0u64, 1u64, u64::MAX] {
      let s = WorkspaceSession::new(AllowedRoots::new([&ws1])?, &ws1)?.with_memory_budget_bytes(budget);
      let resp = dispatch_tool_call(
        &s,
        Some(&obj([
          ("name", "explore_graph".into()),
          ("arguments", obj([("mode", "hotspots".into())])),
        ])),
      )
      .map_err(|_| "invalid params")?;
      assert_eq!(resp.get("isError").and_then(JsonValue::as_bool), Some(false));
      s.shutdown();
    }

    // Concurrent reads + dynamic root eviction (keeping sibling `repo`, dropping `repo2`) + shutdown.
    let session = Arc::new(
      WorkspaceSession::new(AllowedRoots::new([&ws1, &ws2])?, &ws1)?
        .with_dynamic_roots(true)
        .with_memory_budget_bytes(64 * 1024 * 1024),
    );
    let mut handles = Vec::new();
    for t in 0..4u32 {
      let s = Arc::clone(&session);
      let target = if t % 2 == 0 { ws1.clone() } else { ws2.clone() };
      handles.push(thread::spawn(move || {
        for _ in 0..8 {
          let _ = dispatch_tool_call(
            &s,
            Some(&obj([
              ("name", "explore_graph".into()),
              (
                "arguments",
                obj([
                  ("mode", "hotspots".into()),
                  ("workspace", target.to_string_lossy().as_ref().into()),
                ]),
              ),
            ])),
          );
        }
      }));
    }
    let ws1_uri = path_to_file_uri(&ws1)?;
    let _ = session.update_roots_from_host(&[ws1_uri]);
    for h in handles {
      let _ = h.join();
    }
    assert!(session.allowed_roots().contains(&ws1));
    assert!(!session.allowed_roots().contains(&ws2));
    session.shutdown();
    Ok(())
  })
}

#[allow(clippy::too_many_lines)]
#[test]
fn explore_graph_refresh_mutating_read_only_snapshot_never_duplicates_edges() -> TestResult {
  run_isolated("explore_graph_refresh_mutating_read_only_snapshot_never_duplicates_edges", |kvor_home, _| {
    let tmp = TmpDir::new("ro-refresh")?;
    let ws = mk_ws(&tmp.0, "repo")?;
    let fa = ws.join("src/a.rs");
    let fb = ws.join("src/b.rs");
    fs::write(&fa, "pub fn a() { b(); }\n")?;
    fs::write(&fb, "pub fn b() {}\n")?;
    let uri_a = path_to_file_uri(&fa)?;
    let uri_b = path_to_file_uri(&fb)?;
    let ws_id = WorkspaceId::from_canonical_dir(&ws);

    // Seed read-only snapshot containing stale sha for a.rs & b.rs plus existing Calls edge a -> b.
    let mut g = CodeGraph::new();
    let nfa = g.add_file("src/a.rs", [0x11; 32], "rust", true)?;
    let nfb = g.add_file("src/b.rs", [0x22; 32], "rust", true)?;
    let sa = g.add_symbol(nfa, &sym("a", 1, 1))?;
    let sb = g.add_symbol(nfb, &sym("b", 1, 1))?;
    g.add_edge(sa, sb, EdgeKind::Calls { site_count: 1 }, nfa)?;
    save_snapshot(&snapshot_path(kvor_home, &ws_id), &ws_id, &mut g, now_unix_secs())?;

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
      if tool != kvor_core::ToolId::RustAnalyzer {
        return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
      }
      let (c2s_tx, c2s_rx) = mpsc::channel();
      let (s2c_tx, s2c_rx) = mpsc::channel();
      let ua = uri_a.clone();
      let ub = uri_b.clone();
      thread::spawn(move || {
        let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
        let mut sw = BufWriter::new(ChW(s2c_tx));
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        let rng = obj([
          ("start", obj([("line", 0.into()), ("character", 0.into())])),
          ("end", obj([("line", 0.into()), ("character", 12.into())])),
        ]);
        let rng2 = obj([
          ("start", obj([("line", 0.into()), ("character", 13.into())])),
          ("end", obj([("line", 0.into()), ("character", 17.into())])),
        ]);
        while let Ok(Some(msg)) = read_content_length_frame(&mut sr, &mut rb) {
          let Some(method) = msg.get("method").and_then(JsonValue::as_str) else { continue };
          let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
          let doc_uri = msg
            .get("params")
            .and_then(|p| p.get("textDocument").or_else(|| p.get("item")))
            .and_then(|t| t.get("uri"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
          let is_a = doc_uri.ends_with("/a.rs");
          let res = match method {
            "initialize" => obj([(
              "capabilities",
              obj([
                ("positionEncoding", "utf-8".into()),
                ("documentSymbolProvider", true.into()),
                ("callHierarchyProvider", true.into()),
                ("referencesProvider", true.into()),
              ]),
            )]),
            "textDocument/documentSymbol" => JsonValue::Array(vec![obj([
              ("name", if is_a { "a" } else { "b" }.into()),
              ("kind", 12.into()),
              ("range", rng.clone()),
              ("selectionRange", rng.clone()),
            ])]),
            "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
              ("name", if is_a { "a" } else { "b" }.into()),
              ("kind", 12.into()),
              ("uri", if is_a { ua.as_str() } else { ub.as_str() }.into()),
              ("range", rng.clone()),
              ("selectionRange", rng.clone()),
            ])]),
            "callHierarchy/outgoingCalls" if is_a => JsonValue::Array(vec![obj([
              (
                "to",
                obj([
                  ("name", "b".into()),
                  ("kind", 12.into()),
                  ("uri", ub.as_str().into()),
                  ("range", rng.clone()),
                  ("selectionRange", rng.clone()),
                ]),
              ),
              ("fromRanges", JsonValue::Array(vec![rng.clone(), rng2.clone()])),
            ])]),
            "callHierarchy/incomingCalls" if !is_a => JsonValue::Array(vec![obj([
              (
                "from",
                obj([
                  ("name", "a".into()),
                  ("kind", 12.into()),
                  ("uri", ua.as_str().into()),
                  ("range", rng.clone()),
                  ("selectionRange", rng.clone()),
                ]),
              ),
              ("fromRanges", JsonValue::Array(vec![rng.clone(), rng2.clone()])),
            ])]),
            "shutdown" => {
              let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
              break;
            }
            _ => JsonValue::Array(Vec::new()),
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
      LspServerHandle::from_io(
        LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf()),
        ChR(s2c_rx, Cursor::new(Vec::new())),
        ChW(c2s_tx),
      )
      .map_err(KvorError::Lsp)
    });

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

    // First read-only load (edge_dedup dropped), then refresh mutates loaded CodeGraph in place.
    let _ = dispatch_tool_call(
      &sess,
      Some(&obj([
        ("name", "explore_graph".into()),
        ("arguments", obj([("mode", "hotspots".into())])),
      ])),
    )
    .map_err(|_| "invalid params")?;
    let r2 = dispatch_tool_call(
      &sess,
      Some(&obj([
        ("name", "explore_graph".into()),
        (
          "arguments",
          obj([("mode", "ego".into()), ("symbol", "a".into()), ("refresh", true.into())]),
        ),
      ])),
    )
    .map_err(|_| "invalid params")?;
    let txt = r2
      .get("content")
      .and_then(JsonValue::as_array)
      .and_then(|a| a.first())
      .and_then(|c| c.get("text"))
      .and_then(JsonValue::as_str)
      .ok_or("missing text")?;
    let parsed = parse_json(txt)?;
    assert_eq!(parsed.get("modified_files").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(parsed.get("hydrated_files").and_then(JsonValue::as_u64), Some(2));
    let edges = parsed.get("edges").and_then(JsonValue::as_array).ok_or("missing edges")?;
    assert_eq!(edges.len(), 1, "expected exactly 1 merged Calls edge, got {edges:?}");
    assert_eq!(edges[0].get("site_count").and_then(JsonValue::as_u64), Some(1));
    sess.shutdown();
    Ok(())
  })
}
