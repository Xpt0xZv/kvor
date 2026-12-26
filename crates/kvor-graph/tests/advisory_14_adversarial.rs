#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, KvorError, ToolId, TrustPolicy, WorkspaceId, WorkspaceSession,
  path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_graph::{
  CodeGraph, EdgeKind, ExportFormat, ExportMode, ExportOptions, FileHashCache, FileStatStamp,
  HarvestOptions, NodeId, NodeKind, SymbolInput, ego, escape_dot_label, escape_mermaid_label,
  export_graph, harvest_workspace, hotspots, impact, is_valid_rel_path, load_snapshot,
  save_snapshot, snapshot_path, staleness_check_cached_with_deadline,
};
use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use kvor_registry::sha256::sha256_bytes;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-adv14-g-{tag}-{}-{seq}", std::process::id()));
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

fn fn_sym(name: &str, sl: u32, sc: u32, el: u32, ec: u32) -> SymbolInput {
  SymbolInput {
    kind: NodeKind::Function,
    name: name.to_owned(),
    container: None,
    start_line: sl,
    start_col: sc,
    end_line: el,
    end_col: ec,
    lang: "rust".to_owned(),
  }
}

fn sample_ws_id() -> WorkspaceId {
  WorkspaceId {
    leaf: "adv14".to_owned(),
    hash: "fedcba9876543210".to_owned(),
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

fn range_json(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

/// Blocks deterministically on a `Condvar` until `Instant::now() >= target` without `thread::sleep`.
fn wait_until(target: Instant) {
  let pair = (Mutex::new(()), Condvar::new());
  let mut guard = pair.0.lock().unwrap_or_else(PoisonError::into_inner);
  loop {
    let now = Instant::now();
    if now >= target {
      return;
    }
    let rem = target.saturating_duration_since(now);
    let (g, _) = pair.1.wait_timeout(guard, rem).unwrap_or_else(PoisonError::into_inner);
    guard = g;
  }
}

// ============================================================================
// 1. Lazy edge_dedup after load_snapshot / shrink_for_read_only
// ============================================================================

#[test]
fn lazy_edge_dedup_after_load_snapshot_invalidation_and_compact_preserves_invariants() -> TestResult {
  let tmp = TmpDir::new("dedup-ro")?;
  let ws_id = sample_ws_id();
  let path = snapshot_path(&tmp.0, &ws_id);

  let mut g = CodeGraph::new();
  let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
  let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
  let sa = g.add_symbol(fa, &fn_sym("alpha", 1, 1, 2, 1))?;
  let sb = g.add_symbol(fb, &fn_sym("beta", 1, 1, 2, 1))?;
  g.add_edge(sa, sb, EdgeKind::Calls { site_count: 3 }, fa)?;
  g.add_edge(sa, sb, EdgeKind::References { site_count: 2 }, fa)?;
  g.add_edge(sb, sa, EdgeKind::Calls { site_count: 4 }, fb)?; // cross-file edge owned by fb
  assert_eq!(g.edge_count(), 5); // 2 Defines + 3 cross edges

  save_snapshot(&path, &ws_id, &mut g, 100)?;
  let mut loaded = load_snapshot(&path, Some(&ws_id))?.graph;
  assert!(!loaded.has_edge_dedup());
  let bytes_ro = loaded.estimated_heap_bytes();

  let lfa = loaded.file_id_by_path("src/a.rs").ok_or("missing a")?;
  let lfb = loaded.file_id_by_path("src/b.rs").ok_or("missing b")?;
  let lsa = loaded.symbols_named("alpha")[0];
  let lsb = loaded.symbols_named("beta")[0];

  // Duplicate Calls (smaller & larger), duplicate References, duplicate Defines -> zero duplicates!
  loaded.add_edge(lsa, lsb, EdgeKind::Calls { site_count: 1 }, lfa)?;
  assert!(loaded.has_edge_dedup());
  assert!(loaded.estimated_heap_bytes() > bytes_ro);
  loaded.add_edge(lsa, lsb, EdgeKind::Calls { site_count: 9 }, lfa)?;
  loaded.add_edge(lsa, lsb, EdgeKind::References { site_count: 5 }, lfa)?;
  loaded.add_edge(lfa, lsa, EdgeKind::Defines, lfa)?;
  assert_eq!(loaded.edge_count(), 5);
  let calls_cnt = loaded
    .out_edges_of(lsa)
    .filter(|(_, e)| e.to == lsb && matches!(e.kind, EdgeKind::Calls { .. }))
    .map(|(_, e)| e.kind.site_count())
    .collect::<Vec<_>>();
  assert_eq!(calls_cnt, vec![9]);
  let refs_cnt = loaded
    .out_edges_of(lsa)
    .filter(|(_, e)| e.to == lsb && matches!(e.kind, EdgeKind::References { .. }))
    .map(|(_, e)| e.kind.site_count())
    .collect::<Vec<_>>();
  assert_eq!(refs_cnt, vec![5]);

  // Drop dedup, invalidate fa (creates tombstones including cross-file edge owned by fb).
  loaded.shrink_for_read_only();
  assert!(!loaded.has_edge_dedup());
  assert!(loaded.invalidate_file(lfa));
  assert!(loaded.has_edge_dedup());
  assert_eq!(loaded.file_meta(lfb).map(|m| m.edges_hydrated), Some(false));
  assert_eq!(loaded.edge_count(), 1); // only fb -> sb Defines survives

  // Drop dedup while tombstones exist, then add_edge must skip tombstones during ensure_edge_dedup.
  loaded.shrink_for_read_only();
  let lfa2 = loaded.add_file("src/a.rs", [3; 32], "rust", true)?;
  let lsym_a2 = loaded.add_symbol(lfa2, &fn_sym("alpha", 1, 1, 2, 1))?;
  loaded.add_edge(lsym_a2, lsb, EdgeKind::Calls { site_count: 2 }, lfa2)?;
  loaded.add_edge(lsym_a2, lsb, EdgeKind::Calls { site_count: 7 }, lfa2)?;
  assert_eq!(loaded.edge_count(), 3); // fb->sb Defines, lfa2->lsa2 Defines, lsa2->lsb Calls(7)

  // Drop dedup -> compact -> add duplicate -> still no duplicates.
  loaded.shrink_for_read_only();
  assert!(!loaded.has_edge_dedup());
  loaded.compact();
  assert!(loaded.has_edge_dedup());
  let cfa = loaded.file_id_by_path("src/a.rs").ok_or("missing a after compact")?;
  let csa = loaded.symbols_named("alpha")[0];
  let csb = loaded.symbols_named("beta")[0];
  loaded.add_edge(csa, csb, EdgeKind::Calls { site_count: 3 }, cfa)?;
  assert_eq!(loaded.edge_count(), 3);
  Ok(())
}

// ============================================================================
// 2. Zero-alloc borrowed BFS exact `truncated` flags & top-K hotspots ties
// ============================================================================

#[test]
fn bfs_exact_truncated_flags_across_self_loop_exact_fit_stale_heap_and_direction() -> TestResult {
  let mut graph = CodeGraph::new();
  let file_id = graph.add_file("src/g.rs", [1; 32], "rust", true)?;
  let node_a = graph.add_symbol(file_id, &fn_sym("a", 1, 1, 2, 1))?;
  let node_b = graph.add_symbol(file_id, &fn_sym("b", 3, 1, 4, 1))?;
  let node_c = graph.add_symbol(file_id, &fn_sym("c", 5, 1, 6, 1))?;
  let solo = graph.add_symbol(file_id, &fn_sym("solo", 7, 1, 8, 1))?;
  let out_only = graph.add_symbol(file_id, &fn_sym("out_only", 9, 1, 10, 1))?;
  let sink = graph.add_symbol(file_id, &fn_sym("sink", 11, 1, 12, 1))?;

  // Self-loop must NOT trigger truncated when limit == 1.
  graph.add_edge(solo, solo, EdgeKind::Calls { site_count: 1 }, file_id)?;
  let ego_solo = ego(&graph, "solo", 3, 1);
  assert_eq!(ego_solo.nodes.len(), 1);
  assert!(!ego_solo.truncated, "self-loop must not set truncated");
  let imp_solo = impact(&graph, "solo", 3, 1);
  assert!(!imp_solo.truncated, "self-loop in impact must not set truncated");

  // Outgoing-only edge: impact sees only incoming, so limit == 1 is NOT truncated.
  graph.add_edge(out_only, sink, EdgeKind::Calls { site_count: 1 }, file_id)?;
  assert!(!impact(&graph, "out_only", 3, 1).truncated);
  assert!(impact(&graph, "sink", 3, 1).truncated);
  assert!(ego(&graph, "out_only", 1, 1).truncated);

  // Chain a -> b -> c with duplicate edges (Calls + References) to create stale heap entries.
  graph.add_edge(node_a, node_b, EdgeKind::Calls { site_count: 1 }, file_id)?;
  graph.add_edge(node_a, node_b, EdgeKind::References { site_count: 1 }, file_id)?;
  graph.add_edge(node_b, node_c, EdgeKind::Calls { site_count: 1 }, file_id)?;

  // Exact fit at dist == max_hops (b at dist 1 == hops 1): c is beyond max_hops -> NOT truncated.
  let r_exact_hop = ego(&graph, "a", 1, 2);
  assert_eq!(r_exact_hop.nodes.len(), 2);
  assert!(!r_exact_hop.truncated, "neighbor beyond max_hops must not set truncated");

  // Exact fit at dist < max_hops (b at dist 1 < hops 2): c is unvisited -> MUST be truncated.
  let r_more_hop = ego(&graph, "a", 2, 2);
  assert_eq!(r_more_hop.nodes.len(), 2);
  assert!(r_more_hop.truncated, "unvisited neighbor within max_hops must set truncated");

  // Full reachability with back-edge cycle (c -> a) and stale heap entries -> NOT truncated.
  graph.add_edge(node_c, node_a, EdgeKind::Calls { site_count: 1 }, file_id)?;
  let ego_full = ego(&graph, "a", 3, 3);
  assert_eq!(ego_full.nodes.len(), 3);
  assert!(!ego_full.truncated, "cycle with exact limit must not set truncated");

  let imp_full = impact(&graph, "c", 3, 3);
  assert_eq!(imp_full.impacted.len(), 2);
  assert!(!imp_full.truncated);

  // limit == 0 semantics.
  assert!(ego(&graph, "a", 1, 0).truncated);
  assert!(!ego(&graph, "missing_sym", 1, 0).truncated);
  assert!(impact(&graph, "a", 1, 0).truncated);
  assert!(!impact(&graph, "missing_sym", 1, 0).truncated);

  // hops clamping: 0 -> 1, 255 -> 3.
  assert_eq!(ego(&graph, "a", 0, 10), ego(&graph, "a", 1, 10));
  assert_eq!(ego(&graph, "a", 255, 10), ego(&graph, "a", 3, 10));

  // Exact fit at dist == max_hops with ANOTHER sibling already in heap -> MUST be truncated.
  let hub = graph.add_symbol(file_id, &fn_sym("hub", 20, 1, 21, 1))?;
  let sib1 = graph.add_symbol(file_id, &fn_sym("sib1", 22, 1, 23, 1))?;
  let sib2 = graph.add_symbol(file_id, &fn_sym("sib2", 24, 1, 25, 1))?;
  graph.add_edge(hub, sib1, EdgeKind::Calls { site_count: 1 }, file_id)?;
  graph.add_edge(hub, sib2, EdgeKind::Calls { site_count: 1 }, file_id)?;
  let r_sib = ego(&graph, "hub", 1, 2);
  assert_eq!(r_sib.nodes.len(), 2);
  assert!(r_sib.truncated, "unpopped sibling in heap must set truncated");
  Ok(())
}

#[test]
fn hotspots_topk_tie_breaking_matches_full_sort_for_every_k() -> TestResult {
  let mut g = CodeGraph::new();
  let f1 = g.add_file("src/z.rs", [1; 32], "rust", true)?;
  let f2 = g.add_file("src/a.rs", [2; 32], "rust", true)?;
  let hub = g.add_symbol(f2, &fn_sym("hub", 1, 1, 2, 1))?;

  // 48 tied symbols with identical total_degree=1, fan_in=1, including Unicode/RTL and dup names.
  let names = ["مرحبا", "α", "β", "same", "same", "zzz", "aaa", "m"];
  for i in 0..48u32 {
    let file = if i % 2 == 0 { f1 } else { f2 };
    let line = if i % 4 == 0 { 10 } else { (i % 7) + 2 };
    let sid = g.add_symbol(file, &fn_sym(names[i as usize % names.len()], line, 1, line, 5))?;
    g.add_edge(hub, sid, EdgeKind::Calls { site_count: 1 }, f2)?;
  }
  let full = hotspots(&g, 100);
  assert_eq!(full.len(), 49);
  for k in 0..=52 {
    let got = hotspots(&g, k);
    let expected_len = k.min(full.len());
    assert_eq!(got, full[..expected_len], "top-K mismatch at k={k}");
  }
  assert_eq!(hotspots(&g, usize::MAX), full);
  Ok(())
}

// ============================================================================
// 3. Export edge caps (hotspots/ego/impact) & Mermaid/DOT escaping
// ============================================================================

#[test]
fn export_edge_cap_enforced_on_hotspots_ego_and_impact_with_exact_boundary() -> TestResult {
  // Exact boundary: 17 nodes complete digraph => 17 * 16 = 272 edges == max_nodes(17) * 16.
  let mut g_exact = CodeGraph::new();
  let f = g_exact.add_file("src/clique.rs", [1; 32], "rust", true)?;
  let mut syms: Vec<NodeId> = Vec::new();
  for i in 0..17u32 {
    syms.push(g_exact.add_symbol(f, &fn_sym(&format!("f{i:02}"), i + 1, 1, i + 1, 10))?);
  }
  for (i, &u) in syms.iter().enumerate() {
    for (j, &v) in syms.iter().enumerate() {
      if i != j {
        g_exact.add_edge(u, v, EdgeKind::Calls { site_count: 1 }, f)?;
      }
    }
  }
  for mode in [ExportMode::Hotspots, ExportMode::Ego, ExportMode::Impact] {
    let opts = ExportOptions {
      format: ExportFormat::Json,
      mode,
      symbol: Some("f00"),
      hops: 2,
      max_nodes: 17,
    };
    let parsed = parse_json(&export_graph(&g_exact, &opts)?)?;
    assert_eq!(parsed.get("edge_count").and_then(JsonValue::as_u64), Some(272), "mode={mode:?}");
    assert_eq!(parsed.get("truncated").and_then(JsonValue::as_bool), Some(false), "mode={mode:?}");
  }

  // Push 1 edge past the cap (273 > 272) -> MUST truncate deterministically to 272.
  g_exact.add_edge(syms[0], syms[1], EdgeKind::References { site_count: 1 }, f)?;
  for mode in [ExportMode::Hotspots, ExportMode::Ego, ExportMode::Impact] {
    let opts = ExportOptions {
      format: ExportFormat::Json,
      mode,
      symbol: Some("f00"),
      hops: 2,
      max_nodes: 17,
    };
    let s1 = export_graph(&g_exact, &opts)?;
    let s2 = export_graph(&g_exact, &opts)?;
    assert_eq!(s1, s2, "non-deterministic export for mode={mode:?}");
    let parsed = parse_json(&s1)?;
    assert_eq!(parsed.get("edge_count").and_then(JsonValue::as_u64), Some(272), "mode={mode:?}");
    assert_eq!(parsed.get("truncated").and_then(JsonValue::as_bool), Some(true), "mode={mode:?}");
  }
  Ok(())
}

#[test]
fn mermaid_and_dot_exports_neutralize_percent_line_seps_bidi_and_directives() -> TestResult {
  let payload = "%%{init:{'theme':'dark'}}%%\u{2028}injected\u{2029}line\r\n\u{202E}<script>|\"[];`";
  assert!(!escape_mermaid_label(payload).contains(['%', '\u{2028}', '\u{2029}', '\u{202E}', '\r', '\n']));
  assert!(!escape_dot_label(payload).contains(['\u{2028}', '\u{2029}', '\u{202E}', '\r', '\n']));

  let mut g = CodeGraph::new();
  let f = g.add_file("src/esc.rs", [1; 32], "rust", true)?;
  let a = g.add_symbol(f, &fn_sym(payload, 1, 1, 2, 1))?;
  let b = g.add_symbol(f, &fn_sym("safe_fn", 3, 1, 4, 1))?;
  g.add_edge(a, b, EdgeKind::Calls { site_count: 1 }, f)?;

  let mmd = export_graph(
    &g,
    &ExportOptions {
      format: ExportFormat::Mermaid,
      mode: ExportMode::Hotspots,
      symbol: None,
      hops: 1,
      max_nodes: 10,
    },
  )?;
  assert!(!mmd.contains(['%', '\u{2028}', '\u{2029}', '\u{202E}', '\r']));
  assert_eq!(mmd.lines().count(), 4, "unexpected injected newline in Mermaid:\n{mmd}");
  assert!(mmd.contains("#37;#37;#123;init:"));

  let dot = export_graph(
    &g,
    &ExportOptions {
      format: ExportFormat::Dot,
      mode: ExportMode::Hotspots,
      symbol: None,
      hops: 1,
      max_nodes: 10,
    },
  )?;
  assert!(!dot.contains(['\u{2028}', '\u{2029}', '\u{202E}', '\r']));
  assert_eq!(dot.lines().count(), 7, "unexpected injected newline in DOT:\n{dot}");
  Ok(())
}

// ============================================================================
// 4. Racy-clean + per-miss deadline checks & no false deletes
// ============================================================================

#[test]
fn staleness_racy_clean_future_mtime_and_expired_deadline_never_report_false_deletes() -> TestResult {
  let tmp = TmpDir::new("stale-dl")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  let fa = ws_raw.join("src/a.rs");
  let bytes_a = b"pub fn a() {}\n";
  fs::write(&fa, bytes_a)?;
  let ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);

  let mut g = CodeGraph::new();
  g.add_file("src/a.rs", sha256_bytes(bytes_a), "rust", true)?;
  g.add_file("src/deleted_later.rs", [0xAB; 32], "rust", true)?;

  let meta = fs::symlink_metadata(&fa)?;
  let fresh_stamp = FileStatStamp { mtime: meta.modified().ok(), len: meta.len() };
  let mut hc = FileHashCache::new();
  // Seed cache with matching stamp that is FRESH (within 2s racy-clean margin) and wrong sha.
  hc.insert("src/a.rs".to_owned(), (fresh_stamp, [0xEE; 32]));

  let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
  let rep = staleness_check_cached_with_deadline(&g, &ws, &[], &mut hc, Some(expired));
  assert!(rep.truncated, "racy-clean cache miss must honor expired deadline at idx=0");
  assert!(rep.deleted_files.is_empty(), "truncated check must not report false deleted_files");
  assert!(rep.stale_files.is_empty(), "must not trust racy-clean cached wrong hash");

  // Future mtime must also miss the cache and honor expired deadline.
  let future_stamp = FileStatStamp {
    mtime: SystemTime::now().checked_add(Duration::from_secs(60)),
    len: meta.len(),
  };
  hc.insert("src/a.rs".to_owned(), (future_stamp, [0xEE; 32]));
  let rep_future = staleness_check_cached_with_deadline(&g, &ws, &[], &mut hc, Some(expired));
  assert!(rep_future.truncated);
  assert_eq!(rep_future.deleted_files, [] as [String; 0]);
  Ok(())
}

// ============================================================================
// 5. Call hierarchy: Ok(None) fallback & inter-RPC deadline checks
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ChScenario {
  OutgoingNoneFallbackRefs,
  DeadlineAfterPrepare,
  DeadlineAfterOutgoing,
}

#[allow(clippy::too_many_lines)]
fn run_ch_scenario(scenario: ChScenario) -> TestResult {
  let tmp = TmpDir::new("ch-sc")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"ch\"\nversion = \"0.1.0\"\n")?;
  let file_a = ws_raw.join("src/a.rs");
  let file_b = ws_raw.join("src/b.rs");
  fs::write(&file_a, "pub fn alpha() {}\n")?;
  fs::write(&file_b, "pub fn beta() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_a)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&file_b)?))?;

  let called_outgoing = Arc::new(AtomicBool::new(false));
  let called_incoming = Arc::new(AtomicBool::new(false));
  let called_refs = Arc::new(AtomicBool::new(false));
  let out_f = Arc::clone(&called_outgoing);
  let inc_f = Arc::clone(&called_incoming);
  let ref_f = Arc::clone(&called_refs);
  let deadline = match scenario {
    ChScenario::OutgoingNoneFallbackRefs => None,
    ChScenario::DeadlineAfterPrepare | ChScenario::DeadlineAfterOutgoing => {
      Some(Instant::now() + Duration::from_millis(500))
    }
  };
  let dl_copy = deadline;
  let doc_sym_calls = Arc::new(AtomicU32::new(0));
  let dsc_c = Arc::clone(&doc_sym_calls);

  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let ua = uri_a.clone();
    let ub = uri_b.clone();
    let out_c = Arc::clone(&out_f);
    let inc_c = Arc::clone(&inc_f);
    let ref_c = Arc::clone(&ref_f);
    let dsc = Arc::clone(&dsc_c);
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
              ("callHierarchyProvider", true.into()),
              ("referencesProvider", true.into()),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
          }
          "textDocument/documentSymbol" => {
            let n = dsc.fetch_add(1, Ordering::SeqCst);
            let name = if n == 0 { "alpha" } else { "beta" };
            let syms = JsonValue::Array(vec![obj([
              ("name", name.into()),
              ("kind", 12u32.into()),
              ("range", range_json(0, 0, 0, 17)),
              ("selectionRange", range_json(0, 7, 0, 12)),
            ])]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            if scenario == ChScenario::DeadlineAfterPrepare
              && let Some(at) = dl_copy
            {
              wait_until(at);
            }
            let item = obj([
              ("name", "alpha".into()),
              ("kind", 12u32.into()),
              ("uri", ua.as_str().into()),
              ("range", range_json(0, 0, 0, 17)),
              ("selectionRange", range_json(0, 7, 0, 12)),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
          }
          "callHierarchy/outgoingCalls" => {
            out_c.store(true, Ordering::SeqCst);
            match scenario {
              ChScenario::OutgoingNoneFallbackRefs => {
                let err = obj([
                  ("jsonrpc", "2.0".into()),
                  ("id", id),
                  ("error", obj([("code", (-32601i64).into()), ("message", "Method not found".into())])),
                ]);
                write_content_length_frame(&mut sw, &err, &mut wb)?;
              }
              ChScenario::DeadlineAfterOutgoing => {
                if let Some(at) = dl_copy {
                  wait_until(at);
                }
                let out_item = obj([
                  (
                    "to",
                    obj([
                      ("name", "beta".into()),
                      ("kind", 12u32.into()),
                      ("uri", ub.as_str().into()),
                      ("range", range_json(0, 0, 0, 16)),
                      ("selectionRange", range_json(0, 7, 0, 11)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(0, 1, 0, 5)])),
                ]);
                write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![out_item])), &mut wb)?;
              }
              ChScenario::DeadlineAfterPrepare => {
                write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
              }
            }
          }
          "callHierarchy/incomingCalls" => {
            inc_c.store(true, Ordering::SeqCst);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "textDocument/references" => {
            ref_c.store(true, Ordering::SeqCst);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
            break;
          }
          _ => {}
        }
      }
      Ok(())
    });
    let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
    let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
      .map_err(KvorError::Lsp)
  });

  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let rep = harvest_workspace(
    &session,
    &canon_ws,
    &mut graph,
    &HarvestOptions {
      deadline,
      ..HarvestOptions::default()
    },
  )?;
  session.shutdown();

  match scenario {
    ChScenario::OutgoingNoneFallbackRefs => {
      assert!(called_outgoing.load(Ordering::SeqCst));
      assert!(!called_incoming.load(Ordering::SeqCst), "incomingCalls must be skipped on Ok(None)");
      assert!(called_refs.load(Ordering::SeqCst), "must fall back to references on Ok(None)");
      assert_eq!(rep.dirty_files_remaining, 0);
    }
    ChScenario::DeadlineAfterPrepare => {
      assert!(!called_outgoing.load(Ordering::SeqCst), "outgoingCalls must not run past deadline");
      assert!(!called_incoming.load(Ordering::SeqCst), "incomingCalls must not run past deadline");
      assert!(rep.capped);
      assert!(rep.dirty_files_remaining >= 1);
    }
    ChScenario::DeadlineAfterOutgoing => {
      assert!(called_outgoing.load(Ordering::SeqCst));
      assert!(!called_incoming.load(Ordering::SeqCst), "incomingCalls must not run past deadline");
      assert!(rep.capped);
      assert!(rep.dirty_files_remaining >= 1);
      // No partial outgoing Calls edge should have been committed.
      let calls = graph
        .live_edges()
        .filter(|(_, e)| matches!(e.kind, EdgeKind::Calls { .. }))
        .count();
      assert_eq!(calls, 0, "partial outgoingCalls edge must not be committed on deadline hit");
    }
  }
  Ok(())
}

#[test]
fn call_hierarchy_ok_none_fallback_and_inter_rpc_deadlines() -> TestResult {
  run_ch_scenario(ChScenario::OutgoingNoneFallbackRefs)?;
  run_ch_scenario(ChScenario::DeadlineAfterPrepare)?;
  run_ch_scenario(ChScenario::DeadlineAfterOutgoing)?;
  Ok(())
}

// ============================================================================
// 6. Minified-line scan cap tail bypass probe (F-da18ee54)
// ============================================================================

#[test]
fn minified_line_tail_start_col_must_not_rescan_entire_line_via_symbol_anchor() -> TestResult {
  let tmp = TmpDir::new("min-cap")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"mc\"\nversion = \"0.1.0\"\n")?;
  // Single 100 KB line with `early` at col 7, padding, and `/*` tail at 95_000 where `early` does NOT appear.
  let prefix = "pub fn early() {} ";
  let pad = "a".repeat(95_000);
  let tail = " /* end_only */";
  let line = format!("{prefix}{pad}{tail}");
  let tail_col_u32 = u32::try_from(prefix.len() + pad.len() + 1)?;
  let line_len_u32 = u32::try_from(line.len())?;
  let file_a = ws_raw.join("src/a.rs");
  fs::write(&file_a, format!("{line}\n"))?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);

  let seen_prep_char = Arc::new(AtomicU32::new(u32::MAX));
  let seen_c = Arc::clone(&seen_prep_char);
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let sc = Arc::clone(&seen_c);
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
              ("callHierarchyProvider", true.into()),
              ("referencesProvider", true.into()),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
          }
          "textDocument/documentSymbol" => {
            let syms = JsonValue::Array(vec![obj([
              ("name", "early".into()),
              ("kind", 12u32.into()),
              ("range", range_json(0, tail_col_u32 - 1, 0, line_len_u32)),
              ("selectionRange", range_json(0, tail_col_u32 - 1, 0, line_len_u32)),
            ])]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            if let Some(ch) = msg
              .get("params")
              .and_then(|p| p.get("position"))
              .and_then(|p| p.get("character"))
              .and_then(JsonValue::as_u64)
            {
              sc.store(u32::try_from(ch).unwrap_or(u32::MAX), Ordering::SeqCst);
            }
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "textDocument/references" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
            break;
          }
          _ => {}
        }
      }
      Ok(())
    });
    let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
    let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
      .map_err(KvorError::Lsp)
  });

  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let _ = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  session.shutdown();

  let got_char = seen_prep_char.load(Ordering::SeqCst);
  // Window started at tail_col_u32 - 1 (past 95 KB) and hit EOL, so window_capped stayed false
  // and SymbolAnchor::resolve rescanned the entire 95 KB line back to byte 7!
  assert_eq!(
    got_char,
    tail_col_u32 - 1,
    "minified-line scan cap bypassed: SymbolAnchor::resolve rescanned full line and matched byte {got_char} instead of falling back to {}",
    tail_col_u32 - 1
  );
  Ok(())
}

// ============================================================================
// 7. Reserved device names on is_valid_rel_path & mixed --scope
// ============================================================================

#[allow(clippy::too_many_lines)]
#[test]
fn reserved_device_names_rejected_in_rel_paths_and_mixed_scopes() -> TestResult {
  for bad in [
    "CON",
    "con.rs",
    "src/PRN.rs",
    "src/AUX",
    "src/nul.txt",
    "src/CLOCK$.rs",
    "src/CONIN$.rs",
    "src/CONOUT$.rs",
    "src/COM1.rs",
    "src/LPT9.rs",
    "src/COM\u{00B9}.rs",
    "src/LPT\u{00B2}.rs",
    "src/COM\u{00B3}.rs",
    "src/ok.rs:ads",
    "src/ok.rs.",
    "src/ok.rs ",
  ] {
    assert!(!is_valid_rel_path(bad), "expected is_valid_rel_path to reject {bad:?}");
  }

  let tmp = TmpDir::new("scope-mix")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"sm\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_raw.join("src/a.rs"), "pub fn a() {}\n")?;
  fs::write(ws_raw.join("src/b.rs"), "pub fn b() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);

  let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, ext| {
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
              ("callHierarchyProvider", false.into()),
              ("referencesProvider", true.into()),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
          }
          "textDocument/documentSymbol" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "shutdown" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb)?;
            break;
          }
          _ => {}
        }
      }
      Ok(())
    });
    let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
    let cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx))
      .map_err(KvorError::Lsp)
  });

  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  // Only reserved device names in scope -> fail closed (0 files hydrated).
  let mut g1 = CodeGraph::new();
  let r1 = harvest_workspace(
    &session,
    &canon_ws,
    &mut g1,
    &HarvestOptions {
      scope: vec![PathBuf::from("CON"), PathBuf::from("src/nul.rs"), PathBuf::from("src/ok.rs:ads")],
      ..HarvestOptions::default()
    },
  )?;
  assert_eq!(r1.hydrated_files, 0);
  assert_eq!(r1.dirty_files_remaining, 2);

  // Mixed scope with valid path + reserved device name -> only src/a.rs hydrated.
  let mut g2 = CodeGraph::new();
  let r2 = harvest_workspace(
    &session,
    &canon_ws,
    &mut g2,
    &HarvestOptions {
      scope: vec![PathBuf::from("CON"), PathBuf::from("src/a.rs")],
      ..HarvestOptions::default()
    },
  )?;
  assert_eq!(r2.hydrated_files, 1);
  assert_eq!(r2.dirty_files_remaining, 1);
  session.shutdown();
  Ok(())
}

// ============================================================================
// 8. --force purge preserves snapshot when untrusted files exist
// ============================================================================

#[test]
fn force_purge_preserves_existing_snapshot_when_untrusted_files_present() -> TestResult {
  let tmp = TmpDir::new("force-ut")?;
  let ws_raw = tmp.0.join("repo");
  let kvor_dir = tmp.0.join("kvor");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"fut\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_raw.join("src/a.rs"), "pub fn a() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_dir, &ws_id);

  let mut old_g = CodeGraph::new();
  old_g.add_file("src/a.rs", [1; 32], "rust", true)?;
  save_snapshot(&snap_path, &ws_id, &mut old_g, 1)?;

  let spawner: Arc<CustomSpawner> = Arc::new(|tool, _, ext| {
    Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() })
  });
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::untrusted());

  let mut fresh = CodeGraph::new();
  let rep = harvest_workspace(
    &session,
    &canon_ws,
    &mut fresh,
    &HarvestOptions {
      force: true,
      snapshot_path: Some(snap_path.clone()),
      ..HarvestOptions::default()
    },
  )?;
  assert_eq!(rep.checkpoints_written, 0);
  assert!(!rep.skipped_untrusted.is_empty());
  assert_eq!(load_snapshot(&snap_path, Some(&ws_id))?.graph.file_count(), 1);
  session.shutdown();
  Ok(())
}

// ============================================================================
// 9. Level-by-level BFS & bounded top-K hotspots/file_coupling edge cases
// ============================================================================

#[test]
fn bfs_level_truncation_multi_seed_diamond_and_shortest_hop_stability() -> TestResult {
  let mut graph = CodeGraph::new();
  let f_a = graph.add_file("src/a.rs", [1; 32], "rust", true)?;
  let f_z = graph.add_file("src/z.rs", [2; 32], "rust", true)?;

  // Multi-seed frontier truncation: 3 seeds with same name "dup" across files/lines.
  let seed_z = graph.add_symbol(f_z, &fn_sym("dup", 1, 1, 2, 1))?;
  let seed_a2 = graph.add_symbol(f_a, &fn_sym("dup", 10, 1, 11, 1))?;
  let seed_a1 = graph.add_symbol(f_a, &fn_sym("dup", 2, 1, 3, 1))?;
  let extra = graph.add_symbol(f_a, &fn_sym("extra", 20, 1, 21, 1))?;
  let capped_seeds = ego(&graph, "dup", 2, 2);
  assert!(capped_seeds.truncated);
  assert_eq!(capped_seeds.nodes.len(), 2);
  assert_eq!(
    capped_seeds.seeds.iter().map(|n| n.id).collect::<Vec<_>>(),
    vec![seed_a1, seed_a2]
  );

  // Exact-fit multi-seed with internal edge only -> NOT truncated; with outgoing -> truncated.
  graph.add_edge(seed_a1, seed_a2, EdgeKind::Calls { site_count: 1 }, f_a)?;
  let exact_seeds = ego(&graph, "dup", 2, 3);
  assert!(!exact_seeds.truncated);
  graph.add_edge(seed_z, extra, EdgeKind::Calls { site_count: 1 }, f_z)?;
  assert!(ego(&graph, "dup", 2, 3).truncated);
  assert!(!ego(&graph, "dup", 2, 4).truncated);

  // Diamond + shortcut: root -> mid_a -> leaf, root -> mid_b -> leaf, root -> leaf (shortest hop=1).
  let root = graph.add_symbol(f_a, &fn_sym("d_root", 30, 1, 31, 1))?;
  let mid_b = graph.add_symbol(f_z, &fn_sym("d_mid_b", 30, 1, 31, 1))?;
  let mid_a = graph.add_symbol(f_a, &fn_sym("d_mid_a", 32, 1, 33, 1))?;
  let d_leaf = graph.add_symbol(f_a, &fn_sym("d_leaf", 34, 1, 35, 1))?;
  let d_far = graph.add_symbol(f_a, &fn_sym("d_far", 36, 1, 37, 1))?;
  let d_far_z = graph.add_symbol(f_z, &fn_sym("d_far_z", 36, 1, 37, 1))?;
  graph.add_edge(mid_b, root, EdgeKind::Calls { site_count: 1 }, f_z)?;
  graph.add_edge(mid_a, root, EdgeKind::Calls { site_count: 1 }, f_a)?;
  graph.add_edge(d_leaf, mid_a, EdgeKind::Calls { site_count: 1 }, f_a)?;
  graph.add_edge(d_leaf, mid_b, EdgeKind::Calls { site_count: 1 }, f_a)?;
  graph.add_edge(d_leaf, root, EdgeKind::Calls { site_count: 1 }, f_a)?; // shortcut hop=1
  graph.add_edge(d_far_z, mid_b, EdgeKind::Calls { site_count: 1 }, f_z)?;
  graph.add_edge(d_far, mid_a, EdgeKind::Calls { site_count: 1 }, f_a)?;

  // Truncate inside level 1 (root + 2 of 3 level-1 nodes: d_leaf and d_mid_a beat d_mid_b).
  let imp_l1 = impact(&graph, "d_root", 3, 3);
  assert!(imp_l1.truncated);
  assert_eq!(
    imp_l1.impacted.iter().map(|i| (i.node.id, i.hop)).collect::<Vec<_>>(),
    vec![(mid_a, 1), (d_leaf, 1)]
  );

  // Full diamond: d_leaf stays at hop 1 (never overwritten to hop 2 by mid_a/mid_b).
  let imp_full = impact(&graph, "d_root", 3, 10);
  assert!(!imp_full.truncated);
  let leaf_hop = imp_full.impacted.iter().find(|i| i.node.id == d_leaf).map(|i| i.hop);
  assert_eq!(leaf_hop, Some(1));
  let far_ids = imp_full
    .impacted
    .iter()
    .filter(|i| i.hop == 2)
    .map(|i| i.node.id)
    .collect::<Vec<_>>();
  assert_eq!(far_ids, vec![d_far, d_far_z]);

  // Truncate inside level 2 (root + 3 level-1 + 1 of 2 level-2 => d_far beats d_far_z).
  let imp_l2 = impact(&graph, "d_root", 3, 5);
  assert!(imp_l2.truncated);
  assert_eq!(
    imp_l2.impacted.iter().filter(|i| i.hop == 2).map(|i| i.node.id).collect::<Vec<_>>(),
    vec![d_far]
  );
  Ok(())
}

#[test]
fn hotspots_mixed_degree_fan_in_ties_and_file_coupling_topk_match_full_sort() -> TestResult {
  let mut graph = CodeGraph::new();
  let files = [
    graph.add_file("src/d.rs", [1; 32], "rust", true)?,
    graph.add_file("src/b.rs", [2; 32], "rust", true)?,
    graph.add_file("src/a.rs", [3; 32], "rust", true)?,
    graph.add_file("src/c.rs", [4; 32], "rust", true)?,
  ];
  let mut syms = Vec::new();
  for (fi, &fid) in files.iter().enumerate() {
    let fi_u32 = u32::try_from(fi)?;
    syms.push(graph.add_symbol(fid, &fn_sym("hub", fi_u32 + 1, 1, fi_u32 + 2, 1))?);
    syms.push(graph.add_symbol(fid, &fn_sym("peer", fi_u32 + 10, 1, fi_u32 + 11, 1))?);
  }
  // Mixed total_degree / fan_in / fan_out ratios plus tied file_coupling pairs.
  graph.add_edge(syms[0], syms[2], EdgeKind::Calls { site_count: 3 }, files[0])?;
  graph.add_edge(syms[2], syms[4], EdgeKind::Calls { site_count: 3 }, files[1])?;
  graph.add_edge(syms[4], syms[6], EdgeKind::References { site_count: 3 }, files[2])?;
  graph.add_edge(syms[6], syms[0], EdgeKind::Calls { site_count: 3 }, files[3])?;
  graph.add_edge(syms[1], syms[3], EdgeKind::Calls { site_count: 1 }, files[0])?;
  graph.add_edge(syms[1], syms[3], EdgeKind::References { site_count: 2 }, files[0])?; // same total=3, edge_count=2
  graph.add_edge(syms[5], syms[7], EdgeKind::Calls { site_count: 5 }, files[2])?;
  graph.add_edge(syms[3], syms[5], EdgeKind::Calls { site_count: 3 }, files[1])?;
  // Distinct pairs with tied total_sites=3 / edge_count=1 and tied total_sites=3 / edge_count=2.
  graph.add_edge(syms[0], syms[4], EdgeKind::Calls { site_count: 3 }, files[0])?; // d->a (3, 1)
  graph.add_edge(syms[1], syms[7], EdgeKind::Calls { site_count: 1 }, files[0])?; // d->c (3, 2)
  graph.add_edge(syms[1], syms[7], EdgeKind::References { site_count: 2 }, files[0])?;
  // Same-file edge must be ignored by file_coupling.
  graph.add_edge(syms[0], syms[1], EdgeKind::Calls { site_count: 99 }, files[0])?;

  let hs_full = kvor_graph::hotspots(&graph, 100);
  for k in 0..=hs_full.len() + 2 {
    assert_eq!(kvor_graph::hotspots(&graph, k), hs_full[..k.min(hs_full.len())], "hotspots k={k}");
  }
  assert_eq!(kvor_graph::hotspots(&graph, usize::MAX), hs_full);

  let fc_full = kvor_graph::file_coupling(&graph, 100);
  assert_eq!(fc_full.len(), 6);
  for k in 0..=fc_full.len() + 2 {
    assert_eq!(kvor_graph::file_coupling(&graph, k), fc_full[..k.min(fc_full.len())], "coupling k={k}");
  }
  assert_eq!(kvor_graph::file_coupling(&graph, usize::MAX), fc_full);
  Ok(())
}
