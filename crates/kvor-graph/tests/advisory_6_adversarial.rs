#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, KvorError, ToolId, TrustPolicy, WorkspaceId, WorkspaceSession,
  path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_graph::{
  CodeGraph, EdgeKind, HarvestOptions, NodeKind, SNAPSHOT_FLAGS, SNAPSHOT_MAGIC, SNAPSHOT_VERSION,
  SnapshotError, SymbolInput, decode_snapshot, ego, file_coupling,
  filter_function_local_variables, harvest_workspace, hotspots, impact, load_snapshot,
};
use kvor_hash::Sha256;
use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adv6-g-{tag}-{}-{nanos}-{}",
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

struct XorShift64(u64);

impl XorShift64 {
  fn next_u64(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range_u32(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
    if hi_inclusive <= lo {
      return lo;
    }
    let span = u64::from(hi_inclusive - lo) + 1;
    let offset = self.next_u64() % span;
    lo.saturating_add(u32::try_from(offset).unwrap_or(0))
  }

  fn pick_bool(&mut self) -> bool {
    (self.next_u64() & 1) == 1
  }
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

struct ChW(Sender<Vec<u8>>);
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

fn sym(
  kind: NodeKind,
  name: &str,
  container: Option<&str>,
  sl: u32,
  sc: u32,
  el: u32,
  ec: u32,
) -> SymbolInput {
  SymbolInput {
    kind,
    name: name.to_owned(),
    container: container.map(str::to_owned),
    start_line: sl,
    start_col: sc,
    end_line: el,
    end_col: ec,
    lang: "rust".to_owned(),
  }
}

fn linear_filter_reference(symbols: &[SymbolInput]) -> Vec<SymbolInput> {
  let fn_names: HashSet<&str> = symbols
    .iter()
    .filter(|s| s.kind == NodeKind::Function)
    .map(|s| s.name.as_str())
    .collect();
  let fn_ranges: Vec<((u32, u32), (u32, u32))> = symbols
    .iter()
    .filter(|s| s.kind == NodeKind::Function)
    .map(|s| ((s.start_line, s.start_col), (s.end_line, s.end_col)))
    .collect();
  let mut kept = Vec::with_capacity(symbols.len());
  for s in symbols {
    if s.kind == NodeKind::Variable {
      if s.container.as_deref().is_some_and(|c| fn_names.contains(c)) {
        continue;
      }
      let start = (s.start_line, s.start_col);
      let end = (s.end_line, s.end_col);
      if fn_ranges
        .iter()
        .any(|&(fs, fe)| fs <= start && end <= fe && (fs < start || end < fe))
      {
        continue;
      }
    }
    kept.push(s.clone());
  }
  kept
}

fn empty_doc_sym_spawner() -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else { continue };
        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        match method {
          "initialize" => {
            let caps = obj([
              ("positionEncoding", "utf-8".into()),
              ("documentSymbolProvider", true.into()),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
          }
          "textDocument/documentSymbol" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
          }
          "exit" => break,
          _ => {}
        }
      }
      Ok(())
    });
    let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
    let cfg = LspSpawnConfig::new(
      tool.bin_name(),
      PathBuf::from("/mock"),
      Vec::new(),
      root_uri,
      subroot.to_path_buf(),
    );
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
      .map_err(KvorError::Lsp)
  })
}

// ============================================================================
// F-0b8aae79: normalize_scopes rejects UNC variants & allows verbatim drives
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn harvest_scope_rejects_unc_and_device_paths_while_accepting_verbatim_drive() -> TestResult {
  let tmp = TmpDir::new("unc-scope")?;
  let ws_raw = tmp.0.join("ws");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::create_dir_all(ws_raw.join("other"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"sc\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_raw.join("src/in_scope.rs"), "// empty\n")?;
  fs::write(ws_raw.join("other/out_scope.rs"), "// empty\n")?;
  let ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let ws_id = WorkspaceId::from_canonical_dir(&ws);
  let kvor_dir = tmp.0.join("kvor_state");
  fs::create_dir_all(&kvor_dir)?;

  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&ws])?,
    &ws,
    empty_doc_sym_spawner(),
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  let bad_scopes: &[&str] = &[
    r"\\server\share\src",
    "//server/share/src",
    r"\\?\UNC\server\share\src",
    r"\\?\unc\server\share\src",
    "//?/UNC/server/share/src",
    r"\/server/share/src",
    r"/\server/share/src",
    r"\\\server\share\src",
    r"\\.\pipe\kvor_probe",
    r"\\.\C:\Windows\System32",
    r"\\?\Volume{00000000-0000-0000-0000-000000000000}\src",
  ];
  for &bad in bad_scopes {
    let mut g = CodeGraph::new();
    let opts = HarvestOptions {
      scope: vec![PathBuf::from(bad)],
      full: true,
      ..HarvestOptions::default()
    };
    let rep = harvest_workspace(&session, &ws, &mut g, &opts)?;
    assert_eq!(
      rep.hydrated_files, 0,
      "malicious scope `{bad}` must fail closed (0 hydrated files)"
    );
    assert_eq!(rep.discovered_files, 3, "discovery still sees Cargo.toml and both .rs files");
  }

  // Also test mixed list: bad UNC + valid relative path -> only valid relative path hydrates.
  {
    let mut g = CodeGraph::new();
    let opts = HarvestOptions {
      scope: vec![PathBuf::from(r"\\?\UNC\server\share\src"), PathBuf::from("src")],
      full: true,
      ..HarvestOptions::default()
    };
    let rep = harvest_workspace(&session, &ws, &mut g, &opts)?;
    assert_eq!(rep.hydrated_files, 1, "only src/in_scope.rs should hydrate");
    let fid_in = g.file_id_by_path("src/in_scope.rs").ok_or("missing in_scope.rs")?;
    let fid_out = g.file_id_by_path("other/out_scope.rs").ok_or("missing out_scope.rs")?;
    assert!(g.file_meta(fid_in).is_some_and(|m| m.edges_hydrated));
    assert!(g.file_meta(fid_out).is_some_and(|m| !m.edges_hydrated));
  }

  #[cfg(windows)]
  {
    let src_canon = strip_windows_verbatim_prefix(&fs::canonicalize(ws.join("src"))?);
    let verbatim_src = PathBuf::from(format!(r"\\?\{}", src_canon.display()));
    let mut g = CodeGraph::new();
    let opts = HarvestOptions {
      scope: vec![verbatim_src.clone()],
      full: true,
      ..HarvestOptions::default()
    };
    let rep = harvest_workspace(&session, &ws, &mut g, &opts)?;
    assert_eq!(
      rep.hydrated_files, 1,
      "verbatim drive scope `{}` must hydrate src/in_scope.rs",
      verbatim_src.display()
    );
    let fid_in = g.file_id_by_path("src/in_scope.rs").ok_or("missing in_scope.rs")?;
    let fid_out = g.file_id_by_path("other/out_scope.rs").ok_or("missing out_scope.rs")?;
    assert!(g.file_meta(fid_in).is_some_and(|m| m.edges_hydrated));
    assert!(g.file_meta(fid_out).is_some_and(|m| !m.edges_hydrated));

    // Verbatim workspace root covers the entire workspace (both files hydrate).
    let verbatim_ws = PathBuf::from(format!(r"\\?\{}", ws.display()));
    let mut g2 = CodeGraph::new();
    let opts2 = HarvestOptions {
      scope: vec![verbatim_ws],
      full: true,
      ..HarvestOptions::default()
    };
    let rep2 = harvest_workspace(&session, &ws, &mut g2, &opts2)?;
    assert_eq!(rep2.hydrated_files, 2, "verbatim workspace root must hydrate both .rs files");

    // Verbatim drive path with ADS or reserved device name must still fail closed.
    for bad_v in [
      format!(r"\\?\{}\CON", src_canon.display()),
      format!(r"\\?\{}\in_scope.rs:stream", src_canon.display()),
    ] {
      let mut g3 = CodeGraph::new();
      let opts3 = HarvestOptions {
        scope: vec![PathBuf::from(&bad_v)],
        full: true,
        ..HarvestOptions::default()
      };
      let rep3 = harvest_workspace(&session, &ws, &mut g3, &opts3)?;
      assert_eq!(rep3.hydrated_files, 0, "verbatim bad scope `{bad_v}` must fail closed");
    }

    // Lowercase drive letter verbatim path under ws still works.
    let src_str = src_canon.display().to_string();
    if let Some(first) = src_str.as_bytes().first()
      && first.is_ascii_alphabetic()
      && src_str.as_bytes().get(1) == Some(&b':')
    {
      let lower_drive = format!(r"\\?\{}{}", first.to_ascii_lowercase() as char, &src_str[1..]);
      let mut g4 = CodeGraph::new();
      let opts4 = HarvestOptions {
        scope: vec![PathBuf::from(&lower_drive)],
        full: true,
        ..HarvestOptions::default()
      };
      let rep4 = harvest_workspace(&session, &ws, &mut g4, &opts4)?;
      assert_eq!(rep4.hydrated_files, 1, "lowercase verbatim drive `{lower_drive}` must work");
    }
  }

  let _ = ws_id;
  session.shutdown();
  Ok(())
}

// ============================================================================
// F-ac338d91: compact() drops old index maps and preserves all queries
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn compact_clears_indexes_and_preserves_every_query_surface() -> TestResult {
  let mut g = CodeGraph::new();
  let f_dead = g.add_file("src/dead.rs", [1; 32], "rust", true)?;
  let f_a = g.add_file("src/a.rs", [2; 32], "rust", true)?;
  let f_mid = g.add_file("src/mid.rs", [3; 32], "rust", true)?;
  let f_b = g.add_file("src/b.rs", [4; 32], "rust", true)?;
  let f_c = g.add_file("src/c.rs", [5; 32], "rust", true)?;

  let dead_sym = g.add_symbol(f_dead, &sym(NodeKind::Function, "dead_fn", None, 1, 1, 5, 1))?;
  let s_a_outer = g.add_symbol(f_a, &sym(NodeKind::Type, "Svc", None, 1, 1, 80, 1))?;
  let s_a_fn = g.add_symbol(f_a, &sym(NodeKind::Function, "run", Some("Svc"), 10, 3, 40, 3))?;
  let s_a_inner = g.add_symbol(f_a, &sym(NodeKind::Function, "inner", Some("run"), 20, 5, 30, 5))?;
  let s_a_dup1 = g.add_symbol(f_a, &sym(NodeKind::Function, "shared", None, 50, 1, 55, 1))?;
  let s_a_dup2 = g.add_symbol(f_a, &sym(NodeKind::Function, "shared", None, 60, 1, 65, 1))?;
  let s_mid = g.add_symbol(f_mid, &sym(NodeKind::Function, "mid_fn", None, 1, 1, 5, 1))?;
  let s_b = g.add_symbol(f_b, &sym(NodeKind::Function, "worker", None, 5, 1, 25, 1))?;
  let s_c = g.add_symbol(f_c, &sym(NodeKind::Function, "sink", None, 1, 1, 15, 1))?;

  g.add_edge(dead_sym, s_a_fn, EdgeKind::Calls { site_count: 9 }, f_dead)?;
  g.add_edge(s_mid, s_b, EdgeKind::Calls { site_count: 8 }, f_mid)?;
  g.add_edge(s_a_fn, s_b, EdgeKind::Calls { site_count: 3 }, f_a)?;
  g.add_edge(s_a_inner, s_b, EdgeKind::References { site_count: 2 }, f_a)?;
  g.add_edge(s_b, s_c, EdgeKind::Calls { site_count: 5 }, f_b)?;
  g.add_edge(s_a_dup1, s_c, EdgeKind::Calls { site_count: 1 }, f_a)?;
  g.add_edge(s_a_dup2, s_a_outer, EdgeKind::References { site_count: 4 }, f_a)?;

  // Materialize lazy per-file symbol indexes on every file before compaction.
  for fid in [f_dead, f_a, f_mid, f_b, f_c] {
    g.ensure_file_symbol_index(fid);
  }
  let heap_with_indexes = g.estimated_heap_bytes();

  // Invalidate f_dead and f_mid to create tombstones and shrink live set.
  assert!(g.invalidate_file(f_dead));
  assert!(g.invalidate_file(f_mid));
  assert!(g.has_tombstones());

  // Capture semantic expectations (keyed by rel_path/name/line, not raw NodeId).
  let label_of = |graph: &CodeGraph, opt: Option<kvor_graph::NodeId>| -> Option<(String, String, u32)> {
    opt.and_then(|nid| {
      let n = graph.node(nid)?;
      Some((
        graph.file_rel_path(n.file).to_owned(),
        graph.str_of(n.name).to_owned(),
        n.start_line,
      ))
    })
  };
  let pre_enc = [
    ((5u32, 1u32), label_of(&g, g.enclosing_symbol(f_a, 5, 1))),
    ((15, 4), label_of(&g, g.enclosing_symbol(f_a, 15, 4))),
    ((25, 6), label_of(&g, g.enclosing_symbol(f_a, 25, 6))),
    ((52, 1), label_of(&g, g.enclosing_symbol(f_a, 52, 1))),
    ((62, 1), label_of(&g, g.enclosing_symbol(f_a, 62, 1))),
    ((90, 1), label_of(&g, g.enclosing_symbol(f_a, 90, 1))),
  ];
  let pre_find_52 = label_of(&g, g.find_symbol_in_file(f_a, "shared", 52));
  let pre_find_55 = label_of(&g, g.find_symbol_in_file(f_a, "shared", 55)); // exact midpoint tie -> dup1
  let pre_find_58 = label_of(&g, g.find_symbol_in_file(f_a, "shared", 58));
  let pre_named_shared: Vec<(String, u32)> = g
    .symbols_named("shared")
    .into_iter()
    .filter_map(|nid| {
      let n = g.node(nid)?;
      Some((g.file_rel_path(n.file).to_owned(), n.start_line))
    })
    .collect();
  let norm_node = |n: &kvor_graph::NodeSummary| {
    (
      n.kind,
      n.name.clone(),
      n.file.clone(),
      n.container.clone(),
      n.start_line,
      n.end_line,
      n.lang.clone(),
    )
  };
  let norm_edge = |g_ref: &CodeGraph, e: &kvor_graph::EdgeSummary| {
    let from = g_ref.node(e.from).map(|n| (g_ref.file_rel_path(n.file).to_owned(), g_ref.str_of(n.name).to_owned()));
    let to = g_ref.node(e.to).map(|n| (g_ref.file_rel_path(n.file).to_owned(), g_ref.str_of(n.name).to_owned()));
    (from, to, e.kind, e.site_count, e.site_file.clone())
  };
  let norm_hotspots = |list: &[kvor_graph::HotspotEntry]| {
    list
      .iter()
      .map(|h| (norm_node(&h.node), h.fan_in, h.fan_out, h.total_degree, h.call_in, h.ref_in, h.call_out, h.ref_out))
      .collect::<Vec<_>>()
  };
  let pre_coupling = file_coupling(&g, 20);
  let pre_hotspots = norm_hotspots(&hotspots(&g, 20));
  let pre_ego_raw = ego(&g, "worker", 2, 20);
  let pre_ego = (
    pre_ego_raw.seeds.iter().map(norm_node).collect::<Vec<_>>(),
    pre_ego_raw.nodes.iter().map(norm_node).collect::<Vec<_>>(),
    pre_ego_raw.edges.iter().map(|e| norm_edge(&g, e)).collect::<Vec<_>>(),
    pre_ego_raw.truncated,
  );
  let pre_impact_raw = impact(&g, "sink", 3, 20);
  let pre_impact = (
    pre_impact_raw.seeds.iter().map(norm_node).collect::<Vec<_>>(),
    pre_impact_raw.impacted.iter().map(|e| (norm_node(&e.node), e.hop)).collect::<Vec<_>>(),
    pre_impact_raw.edges.iter().map(|e| norm_edge(&g, e)).collect::<Vec<_>>(),
    pre_impact_raw.truncated,
  );
  let pre_nodes = g.node_count();
  let pre_edges = g.edge_count();
  let pre_files = g.file_count();

  g.compact();
  assert!(!g.has_tombstones());
  assert!(g.has_edge_dedup());
  assert_eq!(g.node_count(), pre_nodes);
  assert_eq!(g.edge_count(), pre_edges);
  assert_eq!(g.file_count(), pre_files);
  assert!(
    g.estimated_heap_bytes() <= heap_with_indexes,
    "compaction must drop tombstones and lazy per-file indexes"
  );
  assert!(g.file_id_by_path("src/dead.rs").is_none());
  assert!(g.file_id_by_path("src/mid.rs").is_none());
  assert_eq!(g.symbols_named("dead_fn"), [] as [kvor_graph::NodeId; 0]);
  assert_eq!(g.symbols_named("mid_fn"), [] as [kvor_graph::NodeId; 0]);

  let compacted_a = g.file_id_by_path("src/a.rs").ok_or("missing src/a.rs")?;
  let compacted_b = g.file_id_by_path("src/b.rs").ok_or("missing src/b.rs")?;

  // Check both BEFORE and AFTER ensure_file_symbol_index on compacted graph.
  for indexed in [false, true] {
    if indexed {
      g.ensure_file_symbol_index(compacted_a);
      g.ensure_file_symbol_index(compacted_b);
    }
    for ((line, col), expected) in &pre_enc {
      assert_eq!(
        label_of(&g, g.enclosing_symbol(compacted_a, *line, *col)),
        *expected,
        "enclosing ({line},{col}) indexed={indexed}"
      );
    }
    assert_eq!(label_of(&g, g.find_symbol_in_file(compacted_a, "shared", 52)), pre_find_52);
    assert_eq!(label_of(&g, g.find_symbol_in_file(compacted_a, "shared", 55)), pre_find_55);
    assert_eq!(label_of(&g, g.find_symbol_in_file(compacted_a, "shared", 58)), pre_find_58);
    assert_eq!(g.find_symbol_in_file(compacted_a, "dead_fn", 1), None);
  }

  let post_named_shared: Vec<(String, u32)> = g
    .symbols_named("shared")
    .into_iter()
    .filter_map(|nid| {
      let n = g.node(nid)?;
      Some((g.file_rel_path(n.file).to_owned(), n.start_line))
    })
    .collect();
  assert_eq!(post_named_shared, pre_named_shared);
  assert_eq!(file_coupling(&g, 20), pre_coupling);
  let post_hotspots_raw = hotspots(&g, 20);
  assert_eq!(norm_hotspots(&post_hotspots_raw), pre_hotspots);
  assert!(post_hotspots_raw.iter().all(|h| (h.node.id.0 as usize) < g.node_count()));
  let post_ego_raw = ego(&g, "worker", 2, 20);
  let post_ego = (
    post_ego_raw.seeds.iter().map(norm_node).collect::<Vec<_>>(),
    post_ego_raw.nodes.iter().map(norm_node).collect::<Vec<_>>(),
    post_ego_raw.edges.iter().map(|e| norm_edge(&g, e)).collect::<Vec<_>>(),
    post_ego_raw.truncated,
  );
  assert_eq!(post_ego, pre_ego);
  let post_impact_raw = impact(&g, "sink", 3, 20);
  let post_impact = (
    post_impact_raw.seeds.iter().map(norm_node).collect::<Vec<_>>(),
    post_impact_raw.impacted.iter().map(|e| (norm_node(&e.node), e.hop)).collect::<Vec<_>>(),
    post_impact_raw.edges.iter().map(|e| norm_edge(&g, e)).collect::<Vec<_>>(),
    post_impact_raw.truncated,
  );
  assert_eq!(post_impact, pre_impact);

  // Confirm edge_dedup was rebuilt soundly: re-adding existing edge merges site_count instead of duplicating.
  let c_run = g.find_symbol_in_file(compacted_a, "run", 10).ok_or("missing run")?;
  let c_worker = g.find_symbol_in_file(compacted_b, "worker", 5).ok_or("missing worker")?;
  g.add_edge(c_run, c_worker, EdgeKind::Calls { site_count: 1 }, compacted_a)?;
  assert_eq!(g.edge_count(), pre_edges);
  g.add_edge(c_run, c_worker, EdgeKind::Calls { site_count: 11 }, compacted_a)?;
  assert_eq!(g.edge_count(), pre_edges);
  let after_coupling = file_coupling(&g, 20);
  let ab = after_coupling
    .iter()
    .find(|c| c.from_file == "src/a.rs" && c.to_file == "src/b.rs")
    .ok_or("missing a->b coupling")?;
  assert_eq!(ab.call_sites, 11);
  assert_eq!(ab.ref_sites, 2);
  let bc = after_coupling
    .iter()
    .find(|c| c.from_file == "src/b.rs" && c.to_file == "src/c.rs")
    .ok_or("missing b->c coupling")?;
  assert_eq!(bc.call_sites, 5);
  Ok(())
}

// ============================================================================
// F-70d07178: Interval-tree & prefix-max differential fuzz + tricky ties
// ============================================================================

#[test]
fn filter_function_local_variables_boundary_and_seeded_differential_fuzz() {
  // Hand-crafted boundary matrix: exact start/end lines, column strictness, identical starts, zero-length.
  let boundary = vec![
    sym(NodeKind::Function, "f_a", None, 10, 5, 20, 10),
    sym(NodeKind::Function, "f_b", None, 10, 5, 15, 1), // same exact start as f_a, shorter end
    sym(NodeKind::Variable, "v_before_start_col", None, 10, 4, 20, 10), // fs > start -> KEPT
    sym(NodeKind::Variable, "v_same_start_col_shorter_end", None, 10, 5, 15, 1), // strict via f_a -> DROPPED
    sym(NodeKind::Variable, "v_same_start_col_same_end_as_fa", None, 10, 5, 20, 10), // exact match max -> KEPT
    sym(NodeKind::Variable, "v_exact_start_line_inner_col", None, 10, 6, 10, 6), // strict -> DROPPED
    sym(NodeKind::Variable, "v_exact_end_line_inner_col", None, 20, 1, 20, 9), // strict -> DROPPED
    sym(NodeKind::Variable, "v_exact_end_point", None, 20, 10, 20, 10), // fs < start && end <= fe -> DROPPED
    sym(NodeKind::Variable, "v_after_end_col", None, 20, 10, 20, 11), // end > fe -> KEPT
    sym(NodeKind::Variable, "v_straddle_end", None, 19, 1, 21, 1), // KEPT
    // Zero-length degenerate function/variable at (0, 0) and (u32::MAX, u32::MAX).
    sym(NodeKind::Function, "f_zero", None, 0, 0, 0, 0),
    sym(NodeKind::Variable, "v_zero_exact", None, 0, 0, 0, 0), // exact -> KEPT
    sym(NodeKind::Function, "f_max", None, u32::MAX, u32::MAX - 5, u32::MAX, u32::MAX),
    sym(NodeKind::Variable, "v_max_in", None, u32::MAX, u32::MAX - 4, u32::MAX, u32::MAX), // strict -> DROPPED
    sym(NodeKind::Variable, "v_max_eq", None, u32::MAX, u32::MAX - 5, u32::MAX, u32::MAX), // exact -> KEPT
    // Container-named variable outside any range -> DROPPED by container match.
    sym(NodeKind::Variable, "v_by_container", Some("f_zero"), 999, 1, 999, 2),
    // Non-Variable inside function -> KEPT.
    sym(NodeKind::Type, "InnerType", Some("f_a"), 12, 1, 14, 1),
    // Inverted variable span completely inside f_a -> both linear and indexed agree.
    sym(NodeKind::Variable, "v_inverted_in", None, 15, 1, 12, 1),
  ];
  assert_eq!(filter_function_local_variables(&boundary), linear_filter_reference(&boundary));

  // Deterministic seeded PRNG differential fuzz (500 cases including ties, inversions, u32::MAX).
  let mut rng = XorShift64(0x70D0_7178_CAFE_BABEu64);
  for case in 0..500u32 {
    let n = 1 + (rng.next_u64() % 40) as usize;
    let mut syms = Vec::with_capacity(n);
    for i in 0..n {
      let kind = match rng.next_u64() % 4 {
        0 => NodeKind::Function,
        1 | 2 => NodeKind::Variable,
        _ => NodeKind::Type,
      };
      let (sl, sc, el, ec) = if rng.next_u64().is_multiple_of(10) {
        let base = if rng.pick_bool() { 0 } else { u32::MAX - 10 };
        let l1 = base.saturating_add(rng.range_u32(0, 5));
        let c1 = rng.range_u32(0, 5);
        let l2 = base.saturating_add(rng.range_u32(0, 5));
        let c2 = rng.range_u32(0, 5);
        (l1, c1, l2, c2)
      } else {
        let l1 = rng.range_u32(1, 12);
        let c1 = rng.range_u32(1, 8);
        let l2 = l1.saturating_add(rng.range_u32(0, 6));
        let c2 = if l2 == l1 {
          c1.saturating_add(rng.range_u32(0, 6))
        } else {
          rng.range_u32(1, 8)
        };
        (l1, c1, l2, c2)
      };
      let container = if rng.pick_bool() {
        Some("fn_0".to_owned())
      } else {
        None
      };
      let name = if kind == NodeKind::Function {
        format!("fn_{}", i % 4)
      } else {
        format!("s_{i}")
      };
      syms.push(sym(kind, &name, container.as_deref(), sl, sc, el, ec));
    }
    let got = filter_function_local_variables(&syms);
    let want = linear_filter_reference(&syms);
    assert_eq!(got, want, "mismatch on fuzz case {case}");
  }
}

#[test]
#[allow(clippy::too_many_lines)]
fn enclosing_and_find_symbol_differential_deep_nesting_ties_and_scale() -> TestResult {
  let mut g = CodeGraph::new();
  let f = g.add_file("src/deep.rs", [7; 32], "rust", true)?;

  // 1. Deeply nested chain of 40 functions/closures/methods.
  for depth in 0..40u32 {
    let start_l = depth + 1;
    let end_l = 200 - depth;
    let kind = if depth % 3 == 0 { NodeKind::Type } else { NodeKind::Function };
    g.add_symbol(
      f,
      &sym(kind, &format!("lvl_{depth}"), (depth > 0).then_some("parent"), start_l, depth + 1, end_l, 20),
    )?;
  }

  // 2. Identical start line/col with different ends and mixed kinds (Type added before Function).
  g.add_symbol(f, &sym(NodeKind::Type, "same_t_long", None, 250, 5, 260, 1))?;
  g.add_symbol(f, &sym(NodeKind::Function, "same_f_long", None, 250, 5, 260, 1))?;
  g.add_symbol(f, &sym(NodeKind::Type, "same_t_short", None, 250, 5, 255, 1))?;
  g.add_symbol(f, &sym(NodeKind::Function, "same_f_short", None, 250, 5, 255, 1))?;
  // Same-line col tie-breaking and single-line vs multi-line span tie-breaking.
  g.add_symbol(f, &sym(NodeKind::Function, "line_wide", None, 300, 1, 300, 50))?;
  g.add_symbol(f, &sym(NodeKind::Function, "line_mid", None, 300, 1, 300, 20))?;
  g.add_symbol(f, &sym(NodeKind::Function, "line_pt", None, 300, 10, 300, 10))?;
  g.add_symbol(f, &sym(NodeKind::Type, "ml_tie_a", None, 310, 1, 311, 2))?;
  g.add_symbol(f, &sym(NodeKind::Type, "ml_tie_b", None, 310, 1, 311, 100))?;
  // Exact-start duplicates for find_symbol_in_file tie-breaking.
  g.add_symbol(f, &sym(NodeKind::Function, "twin", None, 320, 1, 320, 5))?;
  g.add_symbol(f, &sym(NodeKind::Function, "twin", None, 320, 10, 320, 15))?;
  g.add_symbol(f, &sym(NodeKind::Function, "twin", None, 330, 1, 330, 5))?;
  g.add_symbol(f, &sym(NodeKind::Function, "twin", None, 340, 1, 340, 5))?;
  g.add_symbol(f, &sym(NodeKind::Function, "twin", None, 340, 8, 340, 12))?;

  // 3. Seeded random overlapping/nested intervals in the same file (200 more symbols).
  let mut rng = XorShift64(0x1234_5678_9ABC_DEF0u64);
  for i in 0..200u32 {
    let kind = match rng.next_u64() % 3 {
      0 => NodeKind::Function,
      1 => NodeKind::Type,
      _ => NodeKind::Variable,
    };
    let sl = rng.range_u32(400, 520);
    let sc = rng.range_u32(1, 20);
    let el = sl.saturating_add(rng.range_u32(0, 30));
    let ec = if el == sl {
      sc.saturating_add(rng.range_u32(0, 20))
    } else {
      rng.range_u32(1, 40)
    };
    let name = format!("r_{}", i % 15);
    g.add_symbol(f, &sym(kind, &name, None, sl, sc, el, ec))?;
  }

  // 4. Scale: 2,000 disjoint/overlapping symbols after line 600.
  for i in 0..2_000u32 {
    let base = 600 + i * 2;
    g.add_symbol(
      f,
      &sym(NodeKind::Function, &format!("bulk_{}", i % 50), None, base, 1, base + 1, 10),
    )?;
  }

  // Capture linear baseline across dense query points and extreme boundaries.
  let mut points: Vec<(u32, u32)> = vec![
    (0, 0),
    (1, 1),
    (40, 39),
    (40, 40),
    (40, 41),
    (100, 1),
    (161, 20),
    (161, 21),
    (250, 5),
    (255, 1),
    (255, 2),
    (260, 1),
    (300, 1),
    (300, 10),
    (300, 11),
    (300, 20),
    (300, 21),
    (300, 50),
    (310, 1),
    (311, 2),
    (311, 50),
    (u32::MAX, u32::MAX),
  ];
  for _ in 0..400 {
    points.push((rng.range_u32(395, 560), rng.range_u32(1, 42)));
  }
  for i in (0..2_000u32).step_by(37) {
    points.push((600 + i * 2, 1));
    points.push((600 + i * 2 + 1, 10));
    points.push((600 + i * 2 + 1, 11));
  }

  let linear_enc: Vec<_> = points.iter().map(|&(l, c)| g.enclosing_symbol(f, l, c)).collect();
  let find_queries = [
    ("twin", 0u32),
    ("twin", 1),
    ("twin", 320),
    ("twin", 325), // exact midpoint tie between 320 and 330 -> smallest NodeId at 320
    ("twin", 335),
    ("twin", 340),
    ("twin", u32::MAX),
    ("bulk_7", 0),
    ("bulk_7", 2500),
    ("bulk_7", u32::MAX),
    ("r_3", 450),
    ("does_not_exist", 10),
  ];
  let linear_find: Vec<_> = find_queries
    .iter()
    .map(|&(name, line)| g.find_symbol_in_file(f, name, line))
    .collect();

  // Build index and verify exact parity across every single query.
  g.ensure_file_symbol_index(f);
  for (i, &(l, c)) in points.iter().enumerate() {
    assert_eq!(g.enclosing_symbol(f, l, c), linear_enc[i], "enclosing mismatch at ({l}, {c})");
  }
  for (i, &(name, line)) in find_queries.iter().enumerate() {
    assert_eq!(
      g.find_symbol_in_file(f, name, line),
      linear_find[i],
      "find_symbol_in_file mismatch for ({name}, {line})"
    );
  }

  // Empty file index build is a harmless no-op.
  let empty_f = g.add_file("src/empty.rs", [8; 32], "rust", true)?;
  g.ensure_file_symbol_index(empty_f);
  assert_eq!(g.enclosing_symbol(empty_f, 1, 1), None);
  assert_eq!(g.find_symbol_in_file(empty_f, "x", 1), None);

  Ok(())
}

// ============================================================================
// F-17e3661b: decode_snapshot / load_snapshot split + HashSet edge dedup
// ============================================================================

#[derive(Clone)]
struct RawEdge {
  from: u32,
  to: u32,
  site_file: u32,
  disc: u8,
  site_count: u32,
}

type RawNode = (u8, u32, u32, u32, u32, u32, u32, u32, u32);

fn build_raw_snapshot(
  ws_hash: [u8; 16],
  strings: &[&str],
  edges: &[RawEdge],
  nodes_override: Option<Vec<RawNode>>,
  trailing: &[u8],
) -> Vec<u8> {
  let file_count = 1u32;
  let default_nodes = vec![
    // File node 0: rel_path = 0, lang = 1
    (0u8, 0u32, 0u32, u32::MAX, 0u32, 0u32, 0u32, 0u32, 1u32),
    // Function node 1: name = 2, file = 0, lang = 1, 1:1..5:1
    (1u8, 2u32, 0u32, u32::MAX, 1u32, 1u32, 5u32, 1u32, 1u32),
    // Function node 2: name = 3, file = 0, lang = 1, 6:1..10:1
    (1u8, 3u32, 0u32, u32::MAX, 6u32, 1u32, 10u32, 1u32, 1u32),
  ];
  let nodes = nodes_override.unwrap_or(default_nodes);

  let mut buf = Vec::new();
  buf.extend_from_slice(SNAPSHOT_MAGIC);
  buf.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
  buf.extend_from_slice(&SNAPSHOT_FLAGS.to_le_bytes());
  buf.extend_from_slice(&1_700_000_000u64.to_le_bytes());
  buf.extend_from_slice(&u32::try_from(strings.len()).unwrap_or(0).to_le_bytes());
  buf.extend_from_slice(&file_count.to_le_bytes());
  buf.extend_from_slice(&u32::try_from(nodes.len()).unwrap_or(0).to_le_bytes());
  buf.extend_from_slice(&u32::try_from(edges.len()).unwrap_or(0).to_le_bytes());
  buf.extend_from_slice(&ws_hash);
  buf.extend_from_slice(&[0u8; 16]); // reserved

  for s in strings {
    buf.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
  }
  // File entry for node 0.
  buf.extend_from_slice(&0u32.to_le_bytes());
  buf.extend_from_slice(&0u32.to_le_bytes());
  buf.extend_from_slice(&[0xABu8; 32]);
  buf.push(1u8);

  for (kind, name, file, container, sl, sc, el, ec, lang) in nodes {
    buf.push(kind);
    buf.extend_from_slice(&name.to_le_bytes());
    buf.extend_from_slice(&file.to_le_bytes());
    buf.extend_from_slice(&container.to_le_bytes());
    buf.extend_from_slice(&sl.to_le_bytes());
    buf.extend_from_slice(&sc.to_le_bytes());
    buf.extend_from_slice(&el.to_le_bytes());
    buf.extend_from_slice(&ec.to_le_bytes());
    buf.extend_from_slice(&lang.to_le_bytes());
  }
  for e in edges {
    buf.extend_from_slice(&e.from.to_le_bytes());
    buf.extend_from_slice(&e.to.to_le_bytes());
    buf.extend_from_slice(&e.site_file.to_le_bytes());
    buf.push(e.disc);
    buf.extend_from_slice(&e.site_count.to_le_bytes());
  }
  buf.extend_from_slice(trailing);

  let mut h = Sha256::new();
  h.update(&buf);
  let digest = h.finalize();
  buf.extend_from_slice(&digest);
  buf
}

#[test]
#[allow(clippy::too_many_lines)]
fn decode_and_load_snapshot_reject_duplicate_and_corrupt_edges_identically() -> TestResult {
  let tmp = TmpDir::new("snap-split")?;
  let ws_id = WorkspaceId {
    leaf: "snap".to_owned(),
    hash: "0123456789abcdef".to_owned(),
  };
  let mut ws_hash = [0u8; 16];
  ws_hash.copy_from_slice(ws_id.hash.as_bytes());
  let strings = ["src/a.rs", "rust", "alpha", "beta"];

  // Valid baseline: same (from, to, site_file) with distinct edge discriminants (Defines=0, Calls=1, Refs=2).
  let valid_edges = [
    RawEdge { from: 0, to: 1, site_file: 0, disc: 0, site_count: 1 },
    RawEdge { from: 0, to: 2, site_file: 0, disc: 0, site_count: 1 },
    RawEdge { from: 1, to: 2, site_file: 0, disc: 1, site_count: 3 },
    RawEdge { from: 1, to: 2, site_file: 0, disc: 2, site_count: 2 },
  ];
  let valid_raw = build_raw_snapshot(ws_hash, &strings, &valid_edges, None, &[]);
  let snap_file = tmp.0.join("valid.kgraph");
  fs::write(&snap_file, &valid_raw)?;
  let d_ok = decode_snapshot(&valid_raw, Some(&ws_id))?;
  let l_ok = load_snapshot(&snap_file, Some(&ws_id))?;
  assert_eq!(d_ok.graph.edge_count(), 4);
  assert_eq!(l_ok.graph.edge_count(), 4);
  assert!(!l_ok.graph.has_edge_dedup());

  // Corrupt / duplicate-edge matrix must fail identically via both decode_snapshot and load_snapshot.
  let mut flipped = valid_raw.clone();
  let last = flipped.len() - 1;
  flipped[last] ^= 0x01;

  let cases: Vec<(&str, Vec<u8>)> = vec![
    (
      "dup_calls_diff_site_count",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[
          RawEdge { from: 1, to: 2, site_file: 0, disc: 1, site_count: 1 },
          RawEdge { from: 1, to: 2, site_file: 0, disc: 1, site_count: 9 },
        ],
        None,
        &[],
      ),
    ),
    (
      "dup_refs_diff_site_count",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[
          RawEdge { from: 1, to: 2, site_file: 0, disc: 2, site_count: 2 },
          RawEdge { from: 1, to: 2, site_file: 0, disc: 2, site_count: 4 },
        ],
        None,
        &[],
      ),
    ),
    (
      "dup_defines",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[
          RawEdge { from: 0, to: 1, site_file: 0, disc: 0, site_count: 1 },
          RawEdge { from: 0, to: 1, site_file: 0, disc: 0, site_count: 1 },
        ],
        None,
        &[],
      ),
    ),
    (
      "edge_zero_site_count",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[RawEdge { from: 1, to: 2, site_file: 0, disc: 1, site_count: 0 }],
        None,
        &[],
      ),
    ),
    (
      "edge_non_file_site",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[RawEdge { from: 1, to: 2, site_file: 1, disc: 1, site_count: 1 }],
        None,
        &[],
      ),
    ),
    (
      "edge_oob_to",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[RawEdge { from: 1, to: 99, site_file: 0, disc: 1, site_count: 1 }],
        None,
        &[],
      ),
    ),
    (
      "dup_string_table",
      build_raw_snapshot(ws_hash, &["src/a.rs", "rust", "dup", "dup"], &[], None, &[]),
    ),
    (
      "inverted_symbol_range",
      build_raw_snapshot(
        ws_hash,
        &strings,
        &[],
        Some(vec![
          (0, 0, 0, u32::MAX, 0, 0, 0, 0, 1),
          (1, 2, 0, u32::MAX, 10, 1, 5, 1, 1),
          (1, 3, 0, u32::MAX, 6, 1, 10, 1, 1),
        ]),
        &[],
      ),
    ),
    ("trailing_byte", build_raw_snapshot(ws_hash, &strings, &valid_edges, None, &[0xFF])),
    ("bad_checksum", flipped),
    ("truncated", valid_raw[..valid_raw.len() - 10].to_vec()),
  ];

  for (label, raw) in cases {
    let p = tmp.0.join(format!("{label}.kgraph"));
    fs::write(&p, &raw)?;
    let dec_err = decode_snapshot(&raw, Some(&ws_id)).err().ok_or_else(|| format!("decode accepted {label}"))?;
    let load_err = load_snapshot(&p, Some(&ws_id)).err().ok_or_else(|| format!("load accepted {label}"))?;
    assert_eq!(
      format!("{dec_err:?}"),
      format!("{load_err:?}"),
      "decode vs load error mismatch for {label}"
    );
    if label.starts_with("dup_") {
      assert!(
        matches!(load_err, SnapshotError::Graph(_)),
        "expected Graph DuplicateEntry for {label}, got {load_err:?}"
      );
    }
  }

  // Distinct site_file values with same (from, to, disc) MUST be allowed (non-duplicate).
  let mut g_two = CodeGraph::new();
  let f1 = g_two.add_file("src/a.rs", [1; 32], "rust", true)?;
  let f2 = g_two.add_file("src/b.rs", [2; 32], "rust", true)?;
  let sa = g_two.add_symbol(f1, &sym(NodeKind::Function, "a", None, 1, 1, 2, 1))?;
  let sb = g_two.add_symbol(f2, &sym(NodeKind::Function, "b", None, 1, 1, 2, 1))?;
  g_two.add_edge(sa, sb, EdgeKind::Calls { site_count: 1 }, f1)?;
  g_two.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, f2)?;
  assert_eq!(g_two.edge_count(), 4);

  // Confirm build works without relying on BTreeMap ordering artifacts.
  let map_check: BTreeMap<String, usize> = file_coupling(&g_two, 10)
    .into_iter()
    .map(|e| (format!("{}->{}", e.from_file, e.to_file), usize::try_from(e.total_sites).unwrap_or(0)))
    .collect();
  assert_eq!(map_check.get("src/a.rs->src/b.rs"), Some(&3));
  Ok(())
}
