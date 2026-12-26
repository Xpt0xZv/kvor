#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CustomSpawner, KvorError, TrustPolicy, WorkspaceId, WorkspaceSession,
  path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_graph::{
  CodeGraph, DEFAULT_MAX_EXPORT_NODES, EDGE_RECORD_BYTES, EdgeKind, ExportError, ExportFormat,
  ExportMode, ExportOptions, FILE_RECORD_BYTES, GRAPHS_DIR_NAME, GraphError, HEADER_BYTES,
  HarvestOptions, MAX_EDGES, MAX_FILES, MAX_NODES, MAX_STRINGS, MAX_STRING_BYTES,
  NODE_RECORD_BYTES, NodeKind, SNAPSHOT_MAGIC, SNAPSHOT_VERSION, SnapshotError,
  SymbolInput, TRAILER_BYTES, decode_snapshot, ego, escape_dot_label, escape_mermaid_label,
  export_graph, file_coupling, filter_function_local_variables, harvest_workspace, hotspots,
  impact, is_valid_rel_path, load_snapshot, save_snapshot, snapshot_path, staleness_check,
};
use kvor_json::framing::{FrameError, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_notification, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, norm_uri};
use kvor_registry::sha256::{Sha256, sha256_bytes};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-graph-{tag}-{}-{seq}", std::process::id()));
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

fn fn_sym(name: &str, sl: u32, el: u32) -> SymbolInput {
  sym(NodeKind::Function, name, None, sl, 1, el, 1)
}

fn sample_ws_id() -> WorkspaceId {
  WorkspaceId {
    leaf: "qa_demo".to_owned(),
    hash: "0123456789abcdef".to_owned(),
  }
}

fn resign(mut payload: Vec<u8>) -> Vec<u8> {
  let mut h = Sha256::new();
  h.update(&payload);
  payload.extend_from_slice(&h.finalize());
  payload
}

type NodeRec = (u8, u32, u32, u32, u32, u32, u32, u32, u32);

struct SnapshotBuilder {
  strings: Vec<String>,
  files: Vec<(u32, u32, [u8; 32], u8)>,
  nodes: Vec<NodeRec>,
  edges: Vec<(u32, u32, u32, u8, u32)>,
  ws_hash: [u8; 16],
}

impl SnapshotBuilder {
  fn minimal() -> Self {
    Self {
      strings: vec!["src/a.rs".into(), "rust".into(), "alpha".into()],
      files: vec![(0, 0, [0x11; 32], 1)],
      nodes: vec![
        (0, 0, 0, u32::MAX, 0, 0, 0, 0, 1),
        (1, 2, 0, u32::MAX, 1, 1, 5, 1, 1),
      ],
      edges: vec![(0, 1, 0, 0, 1)],
      ws_hash: *b"0123456789abcdef",
    }
  }

  fn build_signed(&self) -> Result<Vec<u8>, std::num::TryFromIntError> {
    let mut p = Vec::new();
    p.extend_from_slice(SNAPSHOT_MAGIC);
    p.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&1_700_000_000u64.to_le_bytes());
    p.extend_from_slice(&u32::try_from(self.strings.len())?.to_le_bytes());
    p.extend_from_slice(&u32::try_from(self.files.len())?.to_le_bytes());
    p.extend_from_slice(&u32::try_from(self.nodes.len())?.to_le_bytes());
    p.extend_from_slice(&u32::try_from(self.edges.len())?.to_le_bytes());
    p.extend_from_slice(&self.ws_hash);
    p.extend_from_slice(&[0u8; 16]);
    for s in &self.strings {
      p.extend_from_slice(&u32::try_from(s.len())?.to_le_bytes());
      p.extend_from_slice(s.as_bytes());
    }
    for &(nid, rel, sha, hyd) in &self.files {
      p.extend_from_slice(&nid.to_le_bytes());
      p.extend_from_slice(&rel.to_le_bytes());
      p.extend_from_slice(&sha);
      p.push(hyd);
    }
    for &(kind, name, file, cont, sl, sc, el, ec, lang) in &self.nodes {
      p.push(kind);
      p.extend_from_slice(&name.to_le_bytes());
      p.extend_from_slice(&file.to_le_bytes());
      p.extend_from_slice(&cont.to_le_bytes());
      p.extend_from_slice(&sl.to_le_bytes());
      p.extend_from_slice(&sc.to_le_bytes());
      p.extend_from_slice(&el.to_le_bytes());
      p.extend_from_slice(&ec.to_le_bytes());
      p.extend_from_slice(&lang.to_le_bytes());
    }
    for &(from, to, site, disc, cnt) in &self.edges {
      p.extend_from_slice(&from.to_le_bytes());
      p.extend_from_slice(&to.to_le_bytes());
      p.extend_from_slice(&site.to_le_bytes());
      p.push(disc);
      p.extend_from_slice(&cnt.to_le_bytes());
    }
    Ok(resign(p))
  }
}

fn assert_graph_integrity(g: &CodeGraph) {
  for node in g.live_nodes() {
    assert!(g.node(node.id).is_some(), "live node missing by id");
    if node.kind == NodeKind::File {
      assert_eq!(node.file, node.id);
      assert!(g.file_meta(node.id).is_some(), "file node missing FileMeta");
    } else {
      let owner = g.node(node.file);
      assert!(owner.is_some_and(|o| o.kind == NodeKind::File), "dangling symbol file owner");
    }
  }
  for (eid, edge) in g.live_edges() {
    assert!(g.edge(eid).is_some(), "live edge missing by id");
    assert!(g.node(edge.from).is_some(), "dangling edge.from {:?}", edge.from);
    assert!(g.node(edge.to).is_some(), "dangling edge.to {:?}", edge.to);
    assert!(
      g.node(edge.site_file).is_some_and(|n| n.kind == NodeKind::File),
      "dangling or non-File edge.site_file {:?}",
      edge.site_file
    );
    assert!(edge.kind.site_count() >= 1);
  }
  for meta in g.files_iter() {
    assert!(
      g.node(meta.node_id).is_some_and(|n| n.kind == NodeKind::File),
      "dangling FileMeta {:?}",
      meta.node_id
    );
    assert_eq!(g.file_id_by_path(g.str_of(meta.rel_path)), Some(meta.node_id));
  }
}

// ============================================================================
// 1. Arena & site_file invalidation
// ============================================================================

#[test]
fn arena_site_file_invalidation_purges_cross_file_edges_without_ghosts() -> TestResult {
  let mut g = CodeGraph::new();
  let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
  let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
  let fc = g.add_file("src/c.rs", [3; 32], "rust", true)?;

  let sa = g.add_symbol(fa, &fn_sym("alpha", 1, 5))?;
  let sb = g.add_symbol(fb, &fn_sym("beta", 1, 5))?;
  let sc = g.add_symbol(fc, &fn_sym("gamma", 1, 5))?;

  // Outgoing from A to B (site_file = A)
  g.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, fa)?;
  // Edge whose endpoints are BOTH in other files (B -> C), yet site_file is A!
  g.add_edge(sb, sc, EdgeKind::References { site_count: 3 }, fa)?;
  // Incoming into A from C (site_file = C)
  g.add_edge(sc, sa, EdgeKind::Calls { site_count: 1 }, fc)?;
  // Unrelated edge B -> C owned by B (must survive invalidation of A)
  g.add_edge(sb, sc, EdgeKind::Calls { site_count: 5 }, fb)?;

  // Invalidating a non-File node and double-checking rejection invariants.
  assert!(!g.invalidate_file(sa));
  assert!(matches!(g.add_symbol(sa, &fn_sym("bad", 1, 2)), Err(GraphError::InvalidId(_))));
  assert!(matches!(g.add_symbol(fa, &sym(NodeKind::File, "x", None, 0, 0, 0, 0)), Err(GraphError::Invariant(_))));
  assert!(matches!(g.add_file("src/a.rs", [9; 32], "rust", false), Err(GraphError::DuplicateEntry(_))));
  assert!(matches!(g.add_edge(sa, sb, EdgeKind::Calls { site_count: 0 }, fa), Err(GraphError::Invariant(_))));
  assert!(matches!(g.add_edge(sa, sb, EdgeKind::Calls { site_count: 1 }, sa), Err(GraphError::InvalidId(_))));

  // Invalidate A: purges A->B (site A), B->C (site A), and C->A (site C, marks C dirty).
  assert!(g.invalidate_file(fa));
  assert!(!g.invalidate_file(fa)); // double invalidate is a safe no-op
  assert_graph_integrity(&g);

  assert_eq!(g.file_id_by_path("src/a.rs"), None);
  assert_eq!(g.node(fa), None);
  assert_eq!(g.node(sa), None);
  assert_eq!(g.symbols_named("alpha"), [] as [kvor_graph::NodeId; 0]);
  assert!(g.symbols_in_file(fa).next().is_none());

  let remaining_non_def: Vec<_> = g
    .live_edges()
    .filter(|(_, e)| e.kind != EdgeKind::Defines)
    .collect();
  assert_eq!(remaining_non_def.len(), 1);
  assert_eq!(remaining_non_def[0].1.from, sb);
  assert_eq!(remaining_non_def[0].1.to, sc);
  assert_eq!(remaining_non_def[0].1.site_file, fb);
  assert_eq!(remaining_non_def[0].1.kind, EdgeKind::Calls { site_count: 5 });

  // C had an edge (site_file=C) pointing to deleted node in A -> marked unhydrated.
  assert!(g.file_meta(fc).is_some_and(|m| !m.edges_hydrated));
  // B only lost an edge whose site_file was A -> stays hydrated.
  assert!(g.file_meta(fb).is_some_and(|m| m.edges_hydrated));

  // Replace A with a completely different symbol before compaction; verify zero ghost collisions.
  let fa2 = g.add_file("src/a.rs", [0xAA; 32], "rust", false)?;
  let sa2 = g.add_symbol(fa2, &fn_sym("alpha_v2", 1, 8))?;
  g.add_edge(sc, sa2, EdgeKind::Calls { site_count: 1 }, fc)?;
  assert_graph_integrity(&g);
  assert_eq!(g.symbols_named("alpha"), [] as [kvor_graph::NodeId; 0]);
  assert_eq!(g.symbols_named("alpha_v2"), vec![sa2]);

  // Compact and re-verify every invariant and lookup.
  assert!(g.has_tombstones());
  g.compact();
  assert!(!g.has_tombstones());
  assert_graph_integrity(&g);
  assert_eq!(g.file_count(), 3);
  assert_eq!(g.node_count(), 6);
  assert_eq!(g.edge_count(), 5); // 3 Defines + B->C(Calls 5) + C->alpha_v2(Calls 1)
  assert_eq!(g.symbols_named("alpha"), [] as [kvor_graph::NodeId; 0]);
  assert_eq!(g.symbols_named("alpha_v2").len(), 1);
  Ok(())
}

#[test]
fn arena_filter_locals_and_rel_path_boundaries() {
  let syms = vec![
    sym(NodeKind::Variable, "GLOBAL_CONST", None, 1, 1, 1, 25),
    sym(NodeKind::Type, "S", None, 3, 1, 8, 1),
    sym(NodeKind::Variable, "field", Some("S"), 4, 3, 4, 15),
    sym(NodeKind::Function, "outer", None, 10, 1, 30, 1),
    sym(NodeKind::Function, "inner", Some("outer"), 15, 3, 20, 3),
    sym(NodeKind::Variable, "x_by_outer_range", None, 12, 5, 12, 12),
    sym(NodeKind::Variable, "x_by_inner_container", Some("inner"), 40, 1, 40, 9),
    // Exact identical range as function is NOT strictly enclosed.
    sym(NodeKind::Variable, "same_range_var", None, 10, 1, 30, 1),
    // Multi-byte Unicode/RTL symbol name at top level is preserved.
    sym(NodeKind::Variable, "π_مرحبا", None, 35, 1, 35, 20),
  ];
  let kept: Vec<String> = filter_function_local_variables(&syms)
    .into_iter()
    .map(|s| s.name)
    .collect();
  assert_eq!(kept, vec!["GLOBAL_CONST", "S", "field", "outer", "inner", "same_range_var", "π_مرحبا"]);

  assert!(is_valid_rel_path("src/lib.rs"));
  assert!(is_valid_rel_path("pkg/mod_π.py"));
  for bad in [
    "",
    "/",
    "/etc/passwd",
    "../a.rs",
    "src/../lib.rs",
    "src/./lib.rs",
    "src//lib.rs",
    "src/lib.rs/",
    "src\\lib.rs",
    "C:/a.rs",
    "src/a.rs:stream",
    ".env",
    ".env.local",
    ".git/config",
    ".git/hooks/pre-commit",
    "src/.ssh/id_rsa",
    "src/nul\0.rs",
    "src/rtl\u{202E}rs",
    "src/ctl\x07.rs",
    "src/nl\n.rs",
  ] {
    assert!(!is_valid_rel_path(bad), "expected reject for {bad:?}");
  }
  let long_valid = format!("src/{}.rs", "a".repeat(MAX_STRING_BYTES));
  assert!(!is_valid_rel_path(&long_valid));
}

// ============================================================================
// 2. Binary KVGR v1 storage adversarial
// ============================================================================

#[test]
fn kvgr_roundtrip_and_empty_snapshot_fidelity() -> TestResult {
  let tmp = TmpDir::new("rt")?;
  let ws_id = sample_ws_id();
  let path = snapshot_path(&tmp.0, &ws_id);

  // Empty graph round-trip
  let mut empty = CodeGraph::new();
  save_snapshot(&path, &ws_id, &mut empty, 0)?;
  let loaded_empty = load_snapshot(&path, Some(&ws_id))?;
  assert_eq!(loaded_empty.built_at_unix_secs, 0);
  assert_eq!(loaded_empty.graph.file_count(), 0);
  assert_eq!(loaded_empty.graph.node_count(), 0);
  assert_eq!(loaded_empty.graph.edge_count(), 0);
  assert_eq!(loaded_empty.graph.string_count(), 0);

  // Populated graph with tombstones + Unicode + container Some/None + all EdgeKinds
  let mut g = CodeGraph::new();
  let dead_f = g.add_file("src/dead.rs", [0xFF; 32], "rust", true)?;
  let _ = g.add_symbol(dead_f, &fn_sym("gone", 1, 2))?;
  let fa = g.add_file("src/a.rs", [0xAA; 32], "rust", true)?;
  let fb = g.add_file("src/b.rs", [0xBB; 32], "python", false)?;
  let sa = g.add_symbol(fa, &sym(NodeKind::Function, "café_α", Some("Mod"), 3, 5, 9, 2))?;
  let sb = g.add_symbol(fb, &sym(NodeKind::Type, "Βeta", None, 2, 1, 20, 4))?;
  g.add_edge(sa, sb, EdgeKind::Calls { site_count: 7 }, fa)?;
  g.add_edge(sa, sb, EdgeKind::References { site_count: 4 }, fa)?;
  assert!(g.invalidate_file(dead_f));

  save_snapshot(&path, &ws_id, &mut g, 1_750_000_000)?;
  let loaded = load_snapshot(&path, Some(&ws_id))?;
  assert_eq!(loaded.built_at_unix_secs, 1_750_000_000);
  assert_eq!(loaded.workspace_hash, *b"0123456789abcdef");
  assert_graph_integrity(&loaded.graph);
  assert_eq!(loaded.graph.file_count(), 2);
  assert_eq!(loaded.graph.node_count(), 4);
  assert_eq!(loaded.graph.edge_count(), 4); // 2 Defines + Calls + References
  assert_eq!(loaded.graph.file_id_by_path("src/dead.rs"), None);
  let file_a = loaded.graph.file_id_by_path("src/a.rs").ok_or("missing src/a.rs")?;
  let syms_a = loaded.graph.symbols_named("café_α");
  assert_eq!(syms_a.len(), 1);
  let sa_node = loaded.graph.node(syms_a[0]).ok_or("missing sa node")?;
  assert_eq!(sa_node.container.map(|c| loaded.graph.str_of(c)), Some("Mod"));
  assert_eq!((sa_node.start_line, sa_node.start_col, sa_node.end_line, sa_node.end_col), (3, 5, 9, 2));
  assert_eq!(loaded.graph.file_meta(file_a).map(|m| m.content_sha256), Some([0xAA; 32]));
  assert_eq!(loaded.graph.file_meta(file_a).map(|m| m.edges_hydrated), Some(true));
  let file_b = loaded.graph.file_id_by_path("src/b.rs").ok_or("missing src/b.rs")?;
  assert_eq!(loaded.graph.file_meta(file_b).map(|m| m.edges_hydrated), Some(false));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn kvgr_bitflip_truncation_header_and_cap_rejection() -> TestResult {
  let valid = SnapshotBuilder::minimal().build_signed()?;
  let valid_payload = valid[..valid.len() - TRAILER_BYTES].to_vec();
  assert!(decode_snapshot(&valid, Some(&sample_ws_id())).is_ok());

  // Flip a bit in every region including header, string, file, node, edge, and SHA-256 trailer.
  for off in [0, 4, 16, HEADER_BYTES, HEADER_BYTES + 10, valid.len() - 40, valid.len() - 1] {
    let mut mutated = valid.clone();
    mutated[off] ^= 0x01;
    assert!(
      matches!(decode_snapshot(&mutated, None), Err(SnapshotError::ChecksumMismatch)),
      "bit flip at offset {off} was not rejected"
    );
  }

  // Truncated buffers
  for len in [0, 1, 32, HEADER_BYTES, HEADER_BYTES + TRAILER_BYTES - 1] {
    assert!(
      matches!(decode_snapshot(&valid[..len], None), Err(SnapshotError::Truncated)),
      "truncation at len {len} was not rejected"
    );
  }

  // Invalid magic / version / flags / reserved / workspace hash
  let mut p = valid_payload.clone();
  p[0..4].copy_from_slice(b"NOPE");
  assert!(matches!(decode_snapshot(&resign(p), None), Err(SnapshotError::BadMagic)));

  for bad_ver in [0u16, 2, u16::MAX] {
    let mut pv = valid_payload.clone();
    pv[4..6].copy_from_slice(&bad_ver.to_le_bytes());
    assert!(matches!(
      decode_snapshot(&resign(pv), None),
      Err(SnapshotError::UnsupportedVersion(v)) if v == bad_ver
    ));
  }

  for bad_flags in [1u16, 0x8000] {
    let mut pf = valid_payload.clone();
    pf[6..8].copy_from_slice(&bad_flags.to_le_bytes());
    assert!(matches!(
      decode_snapshot(&resign(pf), None),
      Err(SnapshotError::NonZeroFlags(fl)) if fl == bad_flags
    ));
  }

  for off in [48usize, 63] {
    let mut pr = valid_payload.clone();
    pr[off] = 0x80;
    assert!(matches!(decode_snapshot(&resign(pr), None), Err(SnapshotError::NonZeroReserved)));
  }

  let mut upper_ws = valid_payload.clone();
  upper_ws[32..48].copy_from_slice(b"0123456789ABCDEF");
  assert!(matches!(decode_snapshot(&resign(upper_ws), None), Err(SnapshotError::InvalidWorkspaceHash)));

  let wrong_ws = WorkspaceId { leaf: "x".into(), hash: "fedcba9876543210".into() };
  assert!(matches!(decode_snapshot(&valid, Some(&wrong_ws)), Err(SnapshotError::WorkspaceMismatch)));

  // Trailing byte rejected
  let mut trailing = valid_payload.clone();
  trailing.push(0);
  assert!(matches!(decode_snapshot(&resign(trailing), None), Err(SnapshotError::TrailingBytes)));

  // Oversized header counts (including u32::MAX) rejected without OOM/panic.
  for (offset, bad_count, expected) in [
    (16usize, u32::try_from(MAX_STRINGS + 1)?, "MAX_STRINGS"),
    (16, u32::MAX, "MAX_STRINGS"),
    (20, u32::try_from(MAX_FILES + 1)?, "MAX_FILES"),
    (20, u32::MAX, "MAX_FILES"),
    (24, u32::try_from(MAX_NODES + 1)?, "MAX_NODES"),
    (24, u32::MAX, "MAX_NODES"),
    (28, u32::try_from(MAX_EDGES + 1)?, "MAX_EDGES"),
    (28, u32::MAX, "MAX_EDGES"),
  ] {
    let mut pc = valid_payload.clone();
    pc[offset..offset + 4].copy_from_slice(&bad_count.to_le_bytes());
    assert!(
      matches!(decode_snapshot(&resign(pc), None), Err(SnapshotError::LimitExceeded(lim)) if lim == expected),
      "expected LimitExceeded({expected}) for offset {offset} val {bad_count}"
    );
  }

  // Valid counts under cap with tiny body -> Truncated (must not pre-allocate).
  for (offset, val) in [
    (16usize, u32::try_from(MAX_STRINGS)?),
    (20, u32::try_from(MAX_FILES)?),
    (24, u32::try_from(MAX_NODES)?),
    (28, u32::try_from(MAX_EDGES)?),
  ] {
    let mut pt = vec![0u8; HEADER_BYTES];
    pt[0..4].copy_from_slice(SNAPSHOT_MAGIC);
    pt[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    pt[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
    pt[32..48].copy_from_slice(b"0123456789abcdef");
    assert!(matches!(decode_snapshot(&resign(pt), None), Err(SnapshotError::Truncated)));
  }

  // Oversized string length header rejected (MAX_STRING_BYTES + 1 and u32::MAX).
  for bad_len in [u32::try_from(MAX_STRING_BYTES + 1)?, u32::MAX] {
    let mut ps = vec![0u8; HEADER_BYTES];
    ps[0..4].copy_from_slice(SNAPSHOT_MAGIC);
    ps[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    ps[16..20].copy_from_slice(&1u32.to_le_bytes());
    ps[32..48].copy_from_slice(b"0123456789abcdef");
    ps.extend_from_slice(&bad_len.to_le_bytes());
    assert!(matches!(
      decode_snapshot(&resign(ps), None),
      Err(SnapshotError::LimitExceeded("MAX_STRING_BYTES"))
    ));
  }

  // Invalid UTF-8 in string table
  let mut bad_utf8 = valid_payload.clone();
  bad_utf8[HEADER_BYTES + 4] = 0xFF;
  assert!(matches!(
    decode_snapshot(&resign(bad_utf8), None),
    Err(SnapshotError::Malformed("invalid UTF-8 string"))
  ));

  // Verify fixed record byte constants match serializer/decoder assumptions.
  assert_eq!(
    valid_payload.len(),
    HEADER_BYTES
      + (4 + "src/a.rs".len())
      + (4 + "rust".len())
      + (4 + "alpha".len())
      + FILE_RECORD_BYTES
      + 2 * NODE_RECORD_BYTES
      + EDGE_RECORD_BYTES
  );
  Ok(())
}

#[test]
fn kvgr_corrupt_ids_and_cross_table_invariants_rejected() -> TestResult {
  // file.node_id out of range
  let mut b = SnapshotBuilder::minimal();
  b.files[0].0 = 99;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  // file.rel_path StrId out of range
  let mut b = SnapshotBuilder::minimal();
  b.files[0].1 = 99;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  // file.edges_hydrated invalid byte
  let mut b = SnapshotBuilder::minimal();
  b.files[0].3 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Malformed(_))));

  // file.node_id points to non-File node
  let mut b = SnapshotBuilder::minimal();
  b.files[0].0 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  // file.rel_path contains secret path
  let mut b = SnapshotBuilder::minimal();
  b.strings[0] = ".env".into();
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidPath(_)))));

  // node.kind invalid
  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].0 = 4;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Malformed(_))));

  // node.name / node.file / node.container / node.lang out of bounds
  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].1 = 3;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].2 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].3 = 3; // not u32::MAX, out of bounds StrId
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].8 = 3;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  // File node with non-zero start_line / container / mismatched file self-ref
  let mut b = SnapshotBuilder::minimal();
  b.nodes[0].4 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.nodes[0].3 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.nodes[0].2 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  // Symbol node.file pointing to non-File node
  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].2 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  // Symbol inverted range
  let mut b = SnapshotBuilder::minimal();
  b.nodes[1].4 = 10;
  b.nodes[1].6 = 5;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  // edge.from / edge.to / edge.site_file out of bounds
  let mut b = SnapshotBuilder::minimal();
  b.edges[0].0 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.edges[0].1 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  let mut b = SnapshotBuilder::minimal();
  b.edges[0].2 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::InvalidId(_)))));

  // edge.site_file pointing to non-File node
  let mut b = SnapshotBuilder::minimal();
  b.edges[0].2 = 1;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Graph(GraphError::Invariant(_)))));

  // Invalid edge discriminant & invalid site_count
  let mut b = SnapshotBuilder::minimal();
  b.edges[0].3 = 3;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Malformed(_))));

  let mut b = SnapshotBuilder::minimal();
  b.edges[0].3 = 0; // Defines with site_count=2
  b.edges[0].4 = 2;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Malformed(_))));

  let mut b = SnapshotBuilder::minimal();
  b.edges[0].3 = 1; // Calls with site_count=0
  b.edges[0].4 = 0;
  assert!(matches!(decode_snapshot(&b.build_signed()?, None), Err(SnapshotError::Malformed(_))));

  // Duplicate edge dedup key
  let mut b = SnapshotBuilder::minimal();
  b.edges.push((0, 1, 0, 0, 1));
  assert!(matches!(
    decode_snapshot(&b.build_signed()?, None),
    Err(SnapshotError::Graph(GraphError::DuplicateEntry(_)))
  ));

  // Symlinked graphs dir fails closed if OS permits symlink creation.
  let tmp = TmpDir::new("symdir")?;
  let real_dir = tmp.0.join("real_graphs");
  fs::create_dir_all(&real_dir)?;
  let sym_graphs = tmp.0.join(GRAPHS_DIR_NAME);
  let target_file = real_dir.join("x.kgraph");
  fs::write(&target_file, SnapshotBuilder::minimal().build_signed()?)?;
  #[cfg(windows)]
  let made = std::os::windows::fs::symlink_dir(&real_dir, &sym_graphs).is_ok();
  #[cfg(unix)]
  let made = std::os::unix::fs::symlink(&real_dir, &sym_graphs).is_ok();
  if made {
    assert!(matches!(load_snapshot(&sym_graphs.join("x.kgraph"), None), Err(SnapshotError::Symlinked)));
  }
  Ok(())
}

// ============================================================================
// 3. Harvester with mock LSP
// ============================================================================

struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
impl Read for ChR {
  fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
    loop {
      let n = self.1.read(buf)?;
      if n > 0 {
        return Ok(n);
      }
      let Ok(chunk) = self.0.recv() else {
        return Ok(0);
      };
      if chunk.is_empty() {
        return Ok(0);
      }
      self.1 = Cursor::new(chunk);
    }
  }
}

struct ChW(mpsc::Sender<Vec<u8>>);
impl Write for ChW {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    let _ = self.0.send(buf.to_vec());
    Ok(buf.len())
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

#[derive(Default)]
struct MockMetrics {
  doc_symbol_calls: Mutex<HashMap<String, usize>>,
  ref_calls: AtomicUsize,
  call_hier_calls: AtomicUsize,
  spawn_count: AtomicUsize,
}

impl MockMetrics {
  fn total_doc_symbols(&self) -> usize {
    self
      .doc_symbol_calls
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
      .values()
      .sum()
  }

  fn reset_doc_symbols(&self) {
    self
      .doc_symbol_calls
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
      .clear();
  }
}

#[allow(clippy::too_many_lines)]
fn make_rich_mock_spawner(
  metrics: Arc<MockMetrics>,
  a_refs_b: Arc<AtomicBool>,
  provide_call_hierarchy: bool,
  file_uris: Vec<(String, String)>, // (norm_uri, symbol_name)
  uri_a: String,
  uri_b: String,
) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, ext| {
    if tool != kvor_core::ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled {
        tool: tool.bin_name(),
        extension: ext.to_owned(),
      });
    }
    metrics.spawn_count.fetch_add(1, Ordering::SeqCst);
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let m = Arc::clone(&metrics);
    let flag = Arc::clone(&a_refs_b);
    let syms_map = file_uris.clone();
    let ua = uri_a.clone();
    let ub = uri_b.clone();
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
          continue;
        };
        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        match method {
          "initialize" => {
            let caps = obj([
              ("positionEncoding", "utf-8".into()),
              ("documentSymbolProvider", true.into()),
              ("callHierarchyProvider", provide_call_hierarchy.into()),
              ("referencesProvider", true.into()),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, obj([("capabilities", caps)])), &mut wb)?;
          }
          "textDocument/documentSymbol" => {
            let doc_uri = msg
              .get("params")
              .and_then(|p| p.get("textDocument"))
              .and_then(|t| t.get("uri"))
              .and_then(JsonValue::as_str)
              .unwrap_or("");
            let nu = norm_uri(doc_uri);
            *m.doc_symbol_calls
              .lock()
              .unwrap_or_else(std::sync::PoisonError::into_inner)
              .entry(nu.clone())
              .or_insert(0) += 1;
            let sym_name = syms_map
              .iter()
              .find(|(u, _)| norm_uri(u) == nu)
              .map_or("unknown", |(_, n)| n.as_str());
            let syms = JsonValue::Array(vec![obj([
              ("name", sym_name.into()),
              ("kind", 12u32.into()),
              ("range", range_json(0, 0, 2, 1)),
              ("selectionRange", range_json(0, 7, 0, 13)),
            ])]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            m.call_hier_calls.fetch_add(1, Ordering::SeqCst);
            let doc_uri = msg
              .get("params")
              .and_then(|p| p.get("textDocument"))
              .and_then(|t| t.get("uri"))
              .and_then(JsonValue::as_str)
              .unwrap_or("");
            let nu = norm_uri(doc_uri);
            let sym_name = syms_map
              .iter()
              .find(|(u, _)| norm_uri(u) == nu)
              .map_or("unknown", |(_, n)| n.as_str());
            let item = obj([
              ("name", sym_name.into()),
              ("kind", 12u32.into()),
              ("uri", doc_uri.into()),
              ("range", range_json(0, 0, 2, 1)),
              ("selectionRange", range_json(0, 7, 0, 13)),
            ]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![item])), &mut wb)?;
          }
          "callHierarchy/incomingCalls" => {
            let name = msg
              .get("params")
              .and_then(|p| p.get("item"))
              .and_then(|i| i.get("name"))
              .and_then(JsonValue::as_str)
              .unwrap_or("");
            let calls = if name == "target" && flag.load(Ordering::SeqCst) {
              vec![
                obj([
                  (
                    "from",
                    obj([
                      ("name", "caller".into()),
                      ("kind", 12u32.into()),
                      ("uri", ua.as_str().into()),
                      ("range", range_json(0, 0, 2, 1)),
                      ("selectionRange", range_json(0, 7, 0, 13)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)])),
                ]),
                // Out-of-workspace caller URI must be dropped silently.
                obj([
                  (
                    "from",
                    obj([
                      ("name", "external".into()),
                      ("kind", 12u32.into()),
                      ("uri", "file:///outside/nowhere.rs".into()),
                      ("range", range_json(0, 0, 0, 10)),
                      ("selectionRange", range_json(0, 3, 0, 11)),
                    ]),
                  ),
                  ("fromRanges", JsonValue::Array(vec![range_json(0, 3, 0, 11)])),
                ]),
              ]
            } else {
              Vec::new()
            };
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(calls)), &mut wb)?;
          }
          "callHierarchy/outgoingCalls" => {
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), &mut wb)?;
          }
          "textDocument/references" => {
            m.ref_calls.fetch_add(1, Ordering::SeqCst);
            let doc_uri = msg
              .get("params")
              .and_then(|p| p.get("textDocument"))
              .and_then(|t| t.get("uri"))
              .and_then(JsonValue::as_str)
              .unwrap_or("");
            let locs = if norm_uri(doc_uri) == norm_uri(&ub) && flag.load(Ordering::SeqCst) {
              vec![
                obj([("uri", ua.as_str().into()), ("range", range_json(1, 2, 1, 8))]),
                obj([("uri", "file:///outside/stdlib.rs".into()), ("range", range_json(0, 0, 0, 5))]),
              ]
            } else {
              Vec::new()
            };
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(locs)), &mut wb)?;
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

#[test]
fn harvester_tier1_incremental_skips_unchanged_and_excludes_secrets_and_gitignored() -> TestResult {
  let tmp = TmpDir::new("tier1-sec")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::create_dir_all(ws_raw.join(".git/hooks"))?;
  fs::create_dir_all(ws_raw.join("src/.ssh"))?;
  fs::create_dir_all(ws_raw.join("ignored_dir"))?;
  fs::create_dir_all(ws_raw.join("target/debug"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_raw.join(".gitignore"), "ignored.rs\nignored_dir/\n")?;
  fs::write(ws_raw.join(".env"), "SECRET=1\n")?;
  fs::write(ws_raw.join(".env.rs"), "pub fn secret_env() {}\n")?;
  fs::write(ws_raw.join(".git/hooks/pre.rs"), "pub fn hook() {}\n")?;
  fs::write(ws_raw.join("src/.ssh/id.rs"), "pub fn ssh() {}\n")?;
  fs::write(ws_raw.join("src/ignored.rs"), "pub fn ign() {}\n")?;
  fs::write(ws_raw.join("ignored_dir/x.rs"), "pub fn ign_dir() {}\n")?;
  fs::write(ws_raw.join("target/debug/gen.rs"), "pub fn gen() {}\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let metrics = Arc::new(MockMetrics::default());
  let flag = Arc::new(AtomicBool::new(true));
  let spawner = make_rich_mock_spawner(
    Arc::clone(&metrics),
    Arc::clone(&flag),
    true,
    vec![(uri_a.clone(), "caller".into()), (uri_b.clone(), "target".into())],
    uri_a,
    uri_b,
  );
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let rep1 = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  // Cargo.toml is routable (taplo), while .env/.env.rs/.git/.ssh/ignored/target are excluded.
  assert_eq!(rep1.discovered_files, 3);
  assert_eq!(rep1.added_files, 2);
  assert!(rep1.skipped_missing_tools.contains("taplo"));
  assert_eq!(metrics.total_doc_symbols(), 2);
  for forbidden in [
    ".env",
    ".env.rs",
    ".git/hooks/pre.rs",
    "src/.ssh/id.rs",
    "src/ignored.rs",
    "ignored_dir/x.rs",
    "target/debug/gen.rs",
  ] {
    assert_eq!(graph.file_id_by_path(forbidden), None, "secret/ignored file indexed: {forbidden}");
  }

  // Second run with identical SHA-256 skips documentSymbol completely!
  metrics.reset_doc_symbols();
  let rep2 = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  assert_eq!(rep2.unchanged_files, 2);
  assert_eq!(rep2.added_files, 0);
  assert_eq!(rep2.modified_files, 0);
  assert_eq!(rep2.hydrated_files, 0);
  assert_eq!(metrics.total_doc_symbols(), 0);

  // Delete B: removes A->B edge (site_file=A), marks A dirty, and re-hydrates A!
  flag.store(false, Ordering::SeqCst);
  fs::remove_file(&fb)?;
  let rep3 = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  assert_eq!(rep3.deleted_files, 1);
  assert_eq!(rep3.hydrated_files, 1);
  assert_eq!(graph.file_id_by_path("src/b.rs"), None);
  assert_eq!(graph.live_edges().filter(|(_, e)| e.kind != EdgeKind::Defines).count(), 0);
  assert_graph_integrity(&graph);
  session.shutdown();
  Ok(())
}

#[test]
fn harvester_tier2_bounded_cap_vs_full_and_references_fallback() -> TestResult {
  let tmp = TmpDir::new("tier2-cap")?;
  let ws_raw = tmp.0.join("repo");
  let kvor_dir = tmp.0.join("kvor");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"cap\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  let fc = ws_raw.join("src/c.rs");
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;
  fs::write(&fc, "pub fn extra() {}\n")?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let uri_c = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fc)?))?;
  let metrics = Arc::new(MockMetrics::default());
  let flag = Arc::new(AtomicBool::new(true));
  // callHierarchyProvider = false -> forces references fallback!
  let spawner = make_rich_mock_spawner(
    Arc::clone(&metrics),
    Arc::clone(&flag),
    false,
    vec![
      (uri_a.clone(), "caller".into()),
      (uri_b.clone(), "target".into()),
      (uri_c, "extra".into()),
    ],
    uri_a,
    uri_b,
  );
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_dir, &ws_id);
  let mut graph = CodeGraph::new();

  // Bounded cap = 1 symbol stops after first file and leaves dirty_files_remaining == 2.
  let rep_cap = harvest_workspace(
    &session,
    &canon_ws,
    &mut graph,
    &HarvestOptions {
      max_edge_symbols: 1,
      full: false,
      snapshot_path: Some(snap_path.clone()),
      ..HarvestOptions::default()
    },
  )?;
  assert!(rep_cap.capped);
  assert_eq!(rep_cap.hydrated_symbols, 1);
  assert_eq!(rep_cap.hydrated_files, 1);
  assert_eq!(rep_cap.dirty_files_remaining, 2);
  assert_eq!(metrics.call_hier_calls.load(Ordering::SeqCst), 0);
  assert!(metrics.ref_calls.load(Ordering::SeqCst) >= 1);

  // --full hydrates remaining dirty files with zero cap and records References edge with site_file=A.
  let rep_full = harvest_workspace(
    &session,
    &canon_ws,
    &mut graph,
    &HarvestOptions {
      max_edge_symbols: 1,
      full: true,
      snapshot_path: Some(snap_path.clone()),
      checkpoint_files: 1,
      checkpoint_interval: Duration::ZERO,
      emit_progress: false,
      ..HarvestOptions::default()
    },
  )?;
  assert!(!rep_full.capped);
  assert_eq!(rep_full.dirty_files_remaining, 0);
  assert_eq!(rep_full.hydrated_files, 2);
  assert!(rep_full.checkpoints_written >= 2);
  let file_a_id = graph.file_id_by_path("src/a.rs").ok_or("missing src/a.rs")?;
  let ref_edges: Vec<_> = graph
    .live_edges()
    .filter(|(_, e)| matches!(e.kind, EdgeKind::References { .. }))
    .collect();
  assert_eq!(ref_edges.len(), 1);
  assert_eq!(ref_edges[0].1.site_file, file_a_id);
  // Out-of-workspace stdlib.rs URI was dropped.
  assert_eq!(graph.file_count(), 3);
  assert_graph_integrity(&graph);

  session.shutdown();
  Ok(())
}

#[test]
fn harvester_scope_outside_workspace_must_not_widen_to_all_files() -> TestResult {
  let tmp = TmpDir::new("scope-esc")?;
  let ws_raw = tmp.0.join("repo");
  let outside = tmp.0.join("outside");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::create_dir_all(&outside)?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"sc\"\nversion = \"0.1.0\"\n")?;
  let fa = ws_raw.join("src/a.rs");
  fs::write(&fa, "pub fn alpha() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let metrics = Arc::new(MockMetrics::default());
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    make_rich_mock_spawner(
      Arc::clone(&metrics),
      Arc::new(AtomicBool::new(false)),
      true,
      vec![(uri_a.clone(), "alpha".into())],
      uri_a.clone(),
      uri_a,
    ),
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let rep = harvest_workspace(
    &session,
    &canon_ws,
    &mut graph,
    &HarvestOptions {
      scope: vec![PathBuf::from("../outside")],
      ..HarvestOptions::default()
    },
  )?;
  session.shutdown();
  assert_eq!(
    rep.hydrated_files, 0,
    "out-of-workspace scope `../outside` silently widened to hydrate entire workspace"
  );
  Ok(())
}

#[test]
fn harvester_untrusted_workspace_never_spawns_gated_server() -> TestResult {
  let tmp = TmpDir::new("untrusted")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"u\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_raw.join("src/lib.rs"), "pub fn secret() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let metrics = Arc::new(MockMetrics::default());
  let spawner = make_rich_mock_spawner(
    Arc::clone(&metrics),
    Arc::new(AtomicBool::new(false)),
    true,
    Vec::new(),
    String::new(),
    String::new(),
  );
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::untrusted());

  let mut graph = CodeGraph::new();
  let rep = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  assert_eq!(metrics.spawn_count.load(Ordering::SeqCst), 0);
  assert!(rep.skipped_untrusted.contains("rust-analyzer"));
  assert_eq!(graph.file_count(), 0);
  session.shutdown();
  Ok(())
}

// ============================================================================
// 4. Query & Exporter adversarial
// ============================================================================

#[test]
fn exporter_escapes_quotes_brackets_newlines_backticks_html_and_bidi() -> TestResult {
  let payload = "a\"b\\c[d]e(f)g{h}i|j#k;l\r\n-->m`<script>alert(1)</script>`\x00\x07\x1B\u{202E}\u{2066}end";

  let m = escape_mermaid_label(payload);
  for forbidden in ['"', '\\', '[', ']', '(', ')', '{', '}', '|', '\r', '\n', '<', '>', '`', '\0', '\x07', '\x1B', '\u{202E}', '\u{2066}'] {
    assert!(!m.contains(forbidden), "unescaped char {forbidden:?} in mermaid label: {m:?}");
  }
  assert!(!m.contains("-->"));
  // Raw ';' must only terminate Mermaid #...; entities (never unescaped).
  assert!(m.contains("k#59;l"), "literal ';' was not escaped as #59;: {m:?}");

  let d = escape_dot_label(payload);
  for forbidden in ['\r', '\n', '\0', '\x07', '\x1B', '\u{202E}', '\u{2066}'] {
    assert!(!d.contains(forbidden), "unescaped control/bidi char {forbidden:?} in dot label: {d:?}");
  }
  assert!(!d.contains("<script>"));
  assert!(d.contains("\\\""));
  assert!(d.contains("\\\\"));
  assert!(d.contains("\\<script\\>"));

  // Full export_graph round-trip check across mermaid, dot, and json.
  let mut g = CodeGraph::new();
  let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
  let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
  let sa = g.add_symbol(fa, &fn_sym(payload, 1, 2))?;
  let sb = g.add_symbol(fb, &fn_sym("safe", 1, 2))?;
  g.add_edge(sa, sb, EdgeKind::Calls { site_count: 1 }, fa)?;

  let j = export_graph(
    &g,
    &ExportOptions {
      format: ExportFormat::Json,
      mode: ExportMode::Hotspots,
      ..ExportOptions::default()
    },
  )?;
  let parsed = parse_json(&j)?;
  let label = parsed
    .get("nodes")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|n| n.get("label"))
    .and_then(JsonValue::as_str)
    .ok_or("missing node label")?;
  assert!(!label.contains('\0') && !label.contains('\u{202E}') && !label.contains('\u{2066}'));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn queries_and_exporter_handle_empty_cycles_self_loops_missing_and_truncation() -> TestResult {
  // Empty graph
  let empty = CodeGraph::new();
  assert_eq!(file_coupling(&empty, 10), [] as [kvor_graph::FileCouplingEntry; 0]);
  assert_eq!(hotspots(&empty, 10), [] as [kvor_graph::HotspotEntry; 0]);
  let ego_empty = ego(&empty, "missing", 2, 10);
  assert!(ego_empty.seeds.is_empty() && ego_empty.nodes.is_empty() && !ego_empty.truncated);
  let imp_empty = impact(&empty, "missing", 2, 10);
  assert!(imp_empty.seeds.is_empty() && imp_empty.impacted.is_empty() && !imp_empty.truncated);

  // Missing symbol errors in export_graph for ego/impact
  assert_eq!(
    export_graph(&empty, &ExportOptions { mode: ExportMode::Ego, symbol: None, ..ExportOptions::default() }),
    Err(ExportError::MissingSymbol(ExportMode::Ego))
  );
  assert_eq!(
    export_graph(&empty, &ExportOptions { mode: ExportMode::Impact, symbol: Some("   "), ..ExportOptions::default() }),
    Err(ExportError::MissingSymbol(ExportMode::Impact))
  );

  // Cycle A -> B -> C -> A plus self-loop A -> A plus multi-edge A -> B (Calls + References)
  let mut g = CodeGraph::new();
  let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
  let fb = g.add_file("src/ab.rs", [2; 32], "rust", true)?;
  let fc = g.add_file("src/c.rs", [3; 32], "rust", true)?;
  let sa = g.add_symbol(fa, &sym(NodeKind::Function, "shared", Some("ModA"), 1, 5, 1, 1))?;
  let sb = g.add_symbol(fb, &sym(NodeKind::Function, "shared", Some("ModB"), 1, 5, 1, 1))?;
  let sc = g.add_symbol(fc, &fn_sym("gamma", 1, 5))?;

  g.add_edge(sa, sa, EdgeKind::Calls { site_count: 1 }, fa)?;
  g.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, fa)?;
  g.add_edge(sa, sb, EdgeKind::References { site_count: 3 }, fa)?;
  g.add_edge(sb, sc, EdgeKind::Calls { site_count: 1 }, fb)?;
  g.add_edge(sc, sa, EdgeKind::Calls { site_count: 4 }, fc)?;

  // Self-loop excluded from cross-file coupling; A->B aggregates Calls(2)+References(3)=5.
  let cpl = file_coupling(&g, 10);
  assert_eq!(cpl.len(), 3);
  assert_eq!((cpl[0].from_file.as_str(), cpl[0].to_file.as_str(), cpl[0].call_sites, cpl[0].ref_sites, cpl[0].total_sites, cpl[0].edge_count),
    ("src/a.rs", "src/ab.rs", 2, 3, 5, 2));
  assert_eq!(file_coupling(&g, 0), [] as [kvor_graph::FileCouplingEntry; 0]);

  // Self-loop counts in hotspots (in + out).
  let hs = hotspots(&g, 10);
  let hs_a = hs.iter().find(|h| h.node.id == sa).ok_or("missing sa")?;
  assert_eq!(hs_a.call_in, 2); // self + C->A
  assert_eq!(hs_a.call_out, 2); // self + A->B
  assert_eq!(hs_a.ref_out, 1); // A->B
  assert_eq!(hotspots(&g, 0), [] as [kvor_graph::HotspotEntry; 0]);

  // Qualified lookup avoids suffix false positive ("b.rs" must NOT match "src/ab.rs").
  assert_eq!(ego(&g, "b.rs::shared", 1, 10).seeds, [] as [kvor_graph::NodeSummary; 0]);
  let qual = ego(&g, "ModA::shared", 255, 10);
  assert_eq!(qual.seeds.len(), 1);
  assert_eq!(qual.seeds[0].id, sa);
  assert_eq!(qual.nodes.len(), 3);
  assert!(!qual.truncated);

  // limit = 0 with existing symbol reports truncated = true
  assert!(ego(&g, "gamma", 1, 0).truncated);
  assert!(impact(&g, "gamma", 1, 0).truncated);

  // Reverse impact over cycle stops cleanly with exact hop distances (hops=0 clamps to 1).
  let imp1 = impact(&g, "ModA::shared", 0, 10);
  assert_eq!(imp1.impacted.len(), 1);
  assert_eq!(imp1.impacted[0].node.name, "gamma");
  assert_eq!(imp1.impacted[0].hop, 1);

  let imp3 = impact(&g, "ModA::shared", 3, 10);
  assert_eq!(imp3.impacted.len(), 2);
  assert_eq!(imp3.impacted[0].hop, 1);
  assert_eq!(imp3.impacted[1].hop, 2);

  // Coupling export with max_nodes=1 safely reports truncated=true, 0 nodes/edges.
  let cpl_one = export_graph(
    &g,
    &ExportOptions {
      format: ExportFormat::Json,
      mode: ExportMode::Coupling,
      max_nodes: 1,
      ..ExportOptions::default()
    },
  )?;
  let cpl_j = parse_json(&cpl_one)?;
  assert_eq!(cpl_j.get("node_count").and_then(JsonValue::as_u64), Some(0));
  assert_eq!(cpl_j.get("truncated").and_then(JsonValue::as_bool), Some(true));

  // Deterministic truncation at DEFAULT_MAX_EXPORT_NODES (150) on 300 nodes.
  let mut big = CodeGraph::new();
  let bf = big.add_file("src/big.rs", [9; 32], "rust", true)?;
  for i in 0..300u32 {
    let _ = big.add_symbol(bf, &fn_sym(&format!("f_{i:03}"), i + 1, i + 1))?;
  }
  let opts = ExportOptions {
    format: ExportFormat::Json,
    mode: ExportMode::Hotspots,
    max_nodes: DEFAULT_MAX_EXPORT_NODES,
    ..ExportOptions::default()
  };
  let e1 = export_graph(&big, &opts)?;
  let e2 = export_graph(&big, &opts)?;
  assert_eq!(e1, e2);
  let ej = parse_json(&e1)?;
  assert_eq!(ej.get("node_count").and_then(JsonValue::as_u64), Some(150));
  assert_eq!(ej.get("truncated").and_then(JsonValue::as_bool), Some(true));

  // staleness_check ignores .env, .git, and .gitignore entries.
  let tmp = TmpDir::new("stale")?;
  fs::create_dir_all(tmp.0.join("src"))?;
  fs::create_dir_all(tmp.0.join(".git/hooks"))?;
  fs::write(tmp.0.join(".gitignore"), "ignored.rs\n")?;
  fs::write(tmp.0.join(".env"), "KEY=VAL\n")?;
  fs::write(tmp.0.join(".git/hooks/h.rs"), "fn h() {}\n")?;
  fs::write(tmp.0.join("src/ignored.rs"), "fn i() {}\n")?;
  fs::write(tmp.0.join("src/same.rs"), b"fn s() {}\n")?;
  fs::write(tmp.0.join("src/mod.rs"), b"fn new() {}\n")?;
  fs::write(tmp.0.join("src/add.rs"), b"fn a() {}\n")?;
  let mut sg = CodeGraph::new();
  sg.add_file("src/same.rs", sha256_bytes(b"fn s() {}\n"), "rust", true)?;
  sg.add_file("src/mod.rs", sha256_bytes(b"fn old() {}\n"), "rust", true)?;
  sg.add_file("src/del.rs", sha256_bytes(b"fn d() {}\n"), "rust", true)?;
  let sr = staleness_check(&sg, &tmp.0, &[]);
  assert_eq!(sr.stale_file_count, 3);
  assert_eq!(sr.stale_files, vec!["src/mod.rs"]);
  assert_eq!(sr.added_files, vec!["src/add.rs"]);
  assert_eq!(sr.deleted_files, vec!["src/del.rs"]);
  Ok(())
}

// ============================================================================
// 5. Harvester LSP position resolution & mid-flight indexing guard
// ============================================================================

#[derive(Clone)]
struct DocSymSpec {
  name: &'static str,
  kind: u32,
  range: (u32, u32, u32, u32),
  sel_range: (u32, u32, u32, u32),
}

type PosLog = Arc<Mutex<Vec<(String, u32, u32)>>>;
type ProgressTxSlot = Option<Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>>;

struct CaptureMockCfg {
  encoding: &'static str,
  syms_by_uri: Vec<(String, Vec<DocSymSpec>)>,
  captured_pos: PosLog,
  mid_flight_indexing: bool,
  progress_tx_slot: ProgressTxSlot,
  caller_uri: String,
  target_uri: String,
}

fn msg_uri(msg: &JsonValue) -> &str {
  msg
    .get("params")
    .and_then(|p| p.get("textDocument"))
    .and_then(|t| t.get("uri"))
    .and_then(JsonValue::as_str)
    .unwrap_or("")
}

fn msg_pos(msg: &JsonValue) -> (u32, u32) {
  let pos = msg.get("params").and_then(|p| p.get("position"));
  let line = pos
    .and_then(|p| p.get("line"))
    .and_then(JsonValue::as_u64)
    .and_then(|v| u32::try_from(v).ok())
    .unwrap_or(u32::MAX);
  let ch = pos
    .and_then(|p| p.get("character"))
    .and_then(JsonValue::as_u64)
    .and_then(|v| u32::try_from(v).ok())
    .unwrap_or(u32::MAX);
  (line, ch)
}

fn sym_json(s: &DocSymSpec, uri: Option<&str>) -> JsonValue {
  let mut fields = vec![
    ("name", s.name.into()),
    ("kind", s.kind.into()),
    ("range", range_json(s.range.0, s.range.1, s.range.2, s.range.3)),
    ("selectionRange", range_json(s.sel_range.0, s.sel_range.1, s.sel_range.2, s.sel_range.3)),
  ];
  if let Some(u) = uri {
    fields.push(("uri", u.into()));
  }
  obj(fields)
}

fn handle_capture_mock_req(
  msg: &JsonValue,
  cfg: &CaptureMockCfg,
  sent_begin: &AtomicBool,
  sw: &mut BufWriter<ChW>,
  wb: &mut Vec<u8>,
) -> Result<bool, FrameError> {
  let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
    return Ok(true);
  };
  let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
  match method {
    "initialize" => {
      let caps = obj([
        ("positionEncoding", cfg.encoding.into()),
        ("documentSymbolProvider", true.into()),
        ("callHierarchyProvider", true.into()),
        ("referencesProvider", true.into()),
      ]);
      write_content_length_frame(sw, &rpc_response_ok(id, obj([("capabilities", caps)])), wb)?;
    }
    "textDocument/documentSymbol" => {
      let nu = norm_uri(msg_uri(msg));
      let specs = cfg.syms_by_uri.iter().find(|(u, _)| norm_uri(u) == nu).map_or(&[][..], |(_, v)| v.as_slice());
      let arr: Vec<JsonValue> = specs.iter().map(|s| sym_json(s, None)).collect();
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(arr)), wb)?;
    }
    "textDocument/prepareCallHierarchy" => {
      if cfg.mid_flight_indexing && !sent_begin.swap(true, Ordering::SeqCst) {
        let notif = rpc_notification(
          "$/progress",
          obj([("token", "idx-mid".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))]),
        );
        write_content_length_frame(sw, &notif, wb)?;
        write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), wb)?;
        return Ok(true);
      }
      let doc_uri = msg_uri(msg);
      let (line, ch) = msg_pos(msg);
      cfg.captured_pos.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((format!("callHierarchy:{doc_uri}"), line, ch));
      let nu = norm_uri(doc_uri);
      let spec = cfg.syms_by_uri.iter().find(|(u, _)| norm_uri(u) == nu).and_then(|(_, v)| v.iter().find(|s| s.kind == 12));
      let items = spec.map_or_else(Vec::new, |s| vec![sym_json(s, Some(doc_uri))]);
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(items)), wb)?;
    }
    "callHierarchy/incomingCalls" => {
      let name = msg.get("params").and_then(|p| p.get("item")).and_then(|i| i.get("name")).and_then(JsonValue::as_str).unwrap_or("");
      let calls = if name == "target" && !cfg.caller_uri.is_empty() {
        let from = DocSymSpec { name: "caller", kind: 12, range: (0, 0, 2, 1), sel_range: (0, 7, 0, 13) };
        vec![obj([("from", sym_json(&from, Some(&cfg.caller_uri))), ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)]))])]
      } else {
        Vec::new()
      };
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(calls)), wb)?;
    }
    "callHierarchy/outgoingCalls" => {
      let name = msg.get("params").and_then(|p| p.get("item")).and_then(|i| i.get("name")).and_then(JsonValue::as_str).unwrap_or("");
      let calls = if name == "caller" && !cfg.target_uri.is_empty() {
        let to = DocSymSpec { name: "target", kind: 12, range: (0, 0, 0, 18), sel_range: (0, 7, 0, 13) };
        vec![obj([("to", sym_json(&to, Some(&cfg.target_uri))), ("fromRanges", JsonValue::Array(vec![range_json(1, 2, 1, 8)]))])]
      } else {
        Vec::new()
      };
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(calls)), wb)?;
    }
    "textDocument/references" => {
      let (line, ch) = msg_pos(msg);
      cfg.captured_pos.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((format!("references:{}", msg_uri(msg)), line, ch));
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Array(Vec::new())), wb)?;
    }
    "shutdown" => {
      write_content_length_frame(sw, &rpc_response_ok(id, JsonValue::Null), wb)?;
      return Ok(false);
    }
    _ => {}
  }
  Ok(true)
}

fn make_pos_capture_spawner(cfg: Arc<CaptureMockCfg>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, ext| {
    if tool != kvor_core::ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    if let Some(slot) = &cfg.progress_tx_slot {
      *slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(s2c_tx.clone());
    }
    let cfg_c = Arc::clone(&cfg);
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let sent_begin = AtomicBool::new(false);
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        if !handle_capture_mock_req(&msg, &cfg_c, &sent_begin, &mut sw, &mut wb)? {
          break;
        }
      }
      Ok(())
    });
    let root_uri = path_to_file_uri(subroot).unwrap_or_else(|_| "file:///".into());
    let lsp_cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf());
    LspServerHandle::from_io(lsp_cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx)).map_err(KvorError::Lsp)
  })
}

#[test]
fn harvester_resolve_symbol_lsp_pos_handles_docs_blocks_attrs_and_lifetimes() -> TestResult {
  let tmp = TmpDir::new("lsp-pos-ok")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"pos\"\nversion = \"0.1.0\"\n")?;

  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  // Multi-line /// doc comments, block comments (with and without `*`), multi-line #[allow(...)],
  // Rust lifetimes `'a`, and non-BMP `🦀` emoji on the declaration line to exercise UTF-16 offsets.
  let src_a = "\
/// Summary of `compute_foo`.
/// Line 2 mentioning compute_foo.
/*
 * Block comment mentioning compute_foo.
 */
/* Block comment without leading star mentioning compute_foo */
#[allow(
  clippy::too_many_arguments,
  compute_foo
)]
/* 🦀 */ pub fn compute_foo<'a>(x: &'a str) -> &'a str {
  x
}
";
  let src_b = "\
/// Doc for Holder
/* Block doc for Holder */
#[derive(
  Debug,
  Clone,
  PartialEq
)]
pub struct Holder<'a> {
  pub s: &'a str,
}
";
  fs::write(&fa, src_a)?;
  fs::write(&fb, src_b)?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let captured = Arc::new(Mutex::new(Vec::new()));
  let spawner = make_pos_capture_spawner(Arc::new(CaptureMockCfg {
    encoding: "utf-16",
    syms_by_uri: vec![
      (
        uri_a.clone(),
        vec![DocSymSpec {
          name: "compute_foo",
          kind: 12,
          range: (0, 0, 12, 1),
          sel_range: (10, 16, 10, 27),
        }],
      ),
      (
        uri_b.clone(),
        vec![DocSymSpec {
          name: "Holder",
          kind: 23,
          range: (0, 0, 9, 1),
          sel_range: (7, 11, 7, 17),
        }],
      ),
    ],
    captured_pos: Arc::clone(&captured),
    mid_flight_indexing: false,
    progress_tx_slot: None,
    caller_uri: String::new(),
    target_uri: String::new(),
  }));
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let rep = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  assert_eq!(rep.hydrated_files, 2);
  let log = captured.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
  assert!(
    log.iter().any(|(k, l, c)| k == &format!("callHierarchy:{uri_a}") && *l == 10 && *c == 16),
    "expected compute_foo at UTF-16 (10, 16), got {log:?}"
  );
  assert!(
    log.iter().any(|(k, l, c)| k == &format!("references:{uri_b}") && *l == 7 && *c == 11),
    "expected Holder at UTF-16 (7, 11), got {log:?}"
  );
  session.shutdown();
  Ok(())
}

#[test]
fn harvester_resolve_symbol_lsp_pos_nested_block_comment_and_multiline_attr_string() -> TestResult {
  let tmp = TmpDir::new("lsp-pos-adv")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"adv\"\nversion = \"0.1.0\"\n")?;

  let fa = ws_raw.join("src/a.rs");
  let fb = ws_raw.join("src/b.rs");
  let src_a = "\
/* outer
  /* inner */
  still inside comment mentioning nested_target
*/
pub fn nested_target<'a>(x: &'a str) -> &'a str {
  x
}
";
  let src_b = "\
#[doc = \"line 1
attr_str_target
line 3\"]
pub fn attr_str_target<'a>(x: &'a str) -> &'a str {
  x
}
";
  fs::write(&fa, src_a)?;
  fs::write(&fb, src_b)?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let captured = Arc::new(Mutex::new(Vec::new()));
  let spawner = make_pos_capture_spawner(Arc::new(CaptureMockCfg {
    encoding: "utf-8",
    syms_by_uri: vec![
      (
        uri_a.clone(),
        vec![DocSymSpec {
          name: "nested_target",
          kind: 12,
          range: (0, 0, 6, 1),
          sel_range: (4, 7, 4, 20),
        }],
      ),
      (
        uri_b.clone(),
        vec![DocSymSpec {
          name: "attr_str_target",
          kind: 12,
          range: (0, 0, 5, 1),
          sel_range: (3, 7, 3, 22),
        }],
      ),
    ],
    captured_pos: Arc::clone(&captured),
    mid_flight_indexing: false,
    progress_tx_slot: None,
    caller_uri: String::new(),
    target_uri: String::new(),
  }));
  let session = WorkspaceSession::with_spawner(
    AllowedRoots::new([&canon_ws])?,
    &canon_ws,
    spawner,
    64 * 1024 * 1024,
  )?
  .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let mut graph = CodeGraph::new();
  let _ = harvest_workspace(&session, &canon_ws, &mut graph, &HarvestOptions::default())?;
  let log = captured.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
  session.shutdown();

  assert!(
    log.iter().any(|(k, l, c)| k == &format!("callHierarchy:{uri_a}") && *l == 4 && *c == 7),
    "nested block comment fooled resolve_symbol_lsp_pos; expected (4, 7), got {log:?}"
  );
  assert!(
    log.iter().any(|(k, l, c)| k == &format!("callHierarchy:{uri_b}") && *l == 3 && *c == 7),
    "multi-line string inside #[doc = \"...\"] fooled resolve_symbol_lsp_pos; expected (3, 7), got {log:?}"
  );
  Ok(())
}

#[test]
fn harvester_indexing_guard_across_mid_flight_progress_and_snapshot_reload() -> TestResult {
  let tmp = TmpDir::new("mid-idx")?;
  let ws_raw = tmp.0.join("repo");
  let kvor_dir = tmp.0.join("kvor");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"idx\"\nversion = \"0.1.0\"\n")?;
  let (fa, fb) = (ws_raw.join("src/a.rs"), ws_raw.join("src/b.rs"));
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;

  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;
  let tx_slot = Arc::new(Mutex::new(None));
  let spawner = make_pos_capture_spawner(Arc::new(CaptureMockCfg {
    encoding: "utf-8",
    syms_by_uri: vec![
      (uri_a.clone(), vec![DocSymSpec { name: "caller", kind: 12, range: (0, 0, 2, 1), sel_range: (0, 7, 0, 13) }]),
      (uri_b.clone(), vec![DocSymSpec { name: "target", kind: 12, range: (0, 0, 0, 18), sel_range: (0, 7, 0, 13) }]),
    ],
    captured_pos: Arc::new(Mutex::new(Vec::new())),
    mid_flight_indexing: true,
    progress_tx_slot: Some(Arc::clone(&tx_slot)),
    caller_uri: uri_a,
    target_uri: uri_b,
  }));
  let session = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_ws])?, &canon_ws, spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);

  let ws_id = WorkspaceId::from_canonical_dir(&canon_ws);
  let snap_path = snapshot_path(&kvor_dir, &ws_id);
  let mut graph = CodeGraph::new();
  let rep1 = harvest_workspace(
    &session,
    &canon_ws,
    &mut graph,
    &HarvestOptions { wait_ready_ms: Some(100), snapshot_path: Some(snap_path.clone()), ..HarvestOptions::default() },
  )?;
  assert_eq!((rep1.added_files, rep1.hydrated_files, rep1.dirty_files_remaining), (2, 0, 2));
  assert!(graph.files_iter().all(|m| !m.edges_hydrated));

  // Finish indexing, reload persisted snapshot from disk, and re-run harvest: must recover edges.
  let tx = tx_slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take().ok_or("missing mock sender")?;
  let (mut end_frame, mut scratch) = (Vec::new(), Vec::new());
  let notif = rpc_notification("$/progress", obj([("token", "idx-mid".into()), ("value", obj([("kind", "end".into())]))]));
  write_content_length_frame(&mut end_frame, &notif, &mut scratch)?;
  tx.send(end_frame)?;
  drop(tx);

  let mut reloaded = load_snapshot(&snap_path, Some(&ws_id))?.graph;
  assert!(reloaded.files_iter().all(|m| !m.edges_hydrated));
  let rep2 = harvest_workspace(
    &session,
    &canon_ws,
    &mut reloaded,
    &HarvestOptions { wait_ready_ms: Some(1_000), snapshot_path: Some(snap_path), ..HarvestOptions::default() },
  )?;
  assert_eq!((rep2.unchanged_files, rep2.hydrated_files, rep2.dirty_files_remaining), (2, 2, 0));
  assert!(reloaded.files_iter().all(|m| m.edges_hydrated));
  assert!(reloaded.live_edges().filter(|(_, e)| e.kind != EdgeKind::Defines).count() >= 1);
  session.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn harvester_tier2_deadline_zero_wait_and_server_crash_fail_closed() -> TestResult {
  use kvor_core::{ToolId, route_path};
  use std::time::Instant;

  // 1. wait_ready_ms = Some(0) and tight deadline against indexing RustAnalyzer both fail closed.
  let tmp = TmpDir::new("t2-dl")?;
  let ws_raw = tmp.0.join("repo");
  fs::create_dir_all(ws_raw.join("src"))?;
  fs::write(ws_raw.join("Cargo.toml"), "[package]\nname = \"dl\"\nversion = \"0.1.0\"\n")?;
  let (fa, fb) = (ws_raw.join("src/a.rs"), ws_raw.join("src/b.rs"));
  fs::write(&fa, "pub fn caller() {\n  target();\n}\n")?;
  fs::write(&fb, "pub fn target() {}\n")?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_raw)?);
  let uri_a = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fa)?))?;
  let uri_b = path_to_file_uri(&strip_windows_verbatim_prefix(&fs::canonicalize(&fb)?))?;

  let ch_calls = Arc::new(AtomicUsize::new(0));
  let ch_calls_c = Arc::clone(&ch_calls);
  let crash_on_ch = Arc::new(AtomicBool::new(false));
  let crash_on_ch_c = Arc::clone(&crash_on_ch);
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let ua = uri_a.clone();
    let ub = uri_b.clone();
    let ch = Arc::clone(&ch_calls_c);
    let crash = Arc::clone(&crash_on_ch_c);
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut sent_begin = false;
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
          continue;
        };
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
            if !crash.load(Ordering::SeqCst) && !sent_begin {
              sent_begin = true;
              let notif = rpc_notification(
                "$/progress",
                obj([("token", "idx-dl".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))]),
              );
              write_content_length_frame(&mut sw, &notif, &mut wb)?;
            }
            let is_a = norm_uri(msg_uri(&msg)) == norm_uri(&ua);
            let spec = if is_a {
              DocSymSpec { name: "caller", kind: 12, range: (0, 0, 2, 1), sel_range: (0, 7, 0, 13) }
            } else {
              DocSymSpec { name: "target", kind: 12, range: (0, 0, 0, 18), sel_range: (0, 7, 0, 13) }
            };
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![sym_json(&spec, None)])), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            ch.fetch_add(1, Ordering::SeqCst);
            if crash.load(Ordering::SeqCst) {
              // Simulate abrupt LSP process crash / EOF mid-Tier 2.
              drop(sw);
              break;
            }
            let _ = &ub;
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
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx)).map_err(KvorError::Lsp)
  });

  // Subcase A: wait_ready_ms = Some(0) skips 250ms settle window and fails closed immediately.
  let sess0 = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_ws])?, &canon_ws, Arc::clone(&spawner), 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);
  let mut g0 = CodeGraph::new();
  let t0 = Instant::now();
  let rep0 = harvest_workspace(
    &sess0,
    &canon_ws,
    &mut g0,
    &HarvestOptions { wait_ready_ms: Some(0), ..HarvestOptions::default() },
  )?;
  assert!(t0.elapsed() < Duration::from_millis(200), "wait_ready_ms=0 stalled: {:?}", t0.elapsed());
  assert_eq!((rep0.added_files, rep0.hydrated_files, rep0.dirty_files_remaining), (2, 0, 2));
  assert_eq!(ch_calls.load(Ordering::SeqCst), 0);
  assert!(g0.files_iter().all(|m| !m.edges_hydrated));

  // Subcase B: Tight deadline (80ms) overrides 120s wait_ready_ms and fails closed cleanly.
  let t1 = Instant::now();
  let rep1 = harvest_workspace(
    &sess0,
    &canon_ws,
    &mut g0,
    &HarvestOptions {
      wait_ready_ms: Some(120_000),
      deadline: Some(Instant::now() + Duration::from_millis(80)),
      ..HarvestOptions::default()
    },
  )?;
  assert!(t1.elapsed() < Duration::from_millis(500), "tight deadline exceeded: {:?}", t1.elapsed());
  assert_eq!((rep1.hydrated_files, rep1.dirty_files_remaining), (0, 2));
  assert_eq!(ch_calls.load(Ordering::SeqCst), 0);
  assert!(g0.files_iter().all(|m| !m.edges_hydrated));
  sess0.shutdown();

  // Subcase C: Crash / EOF mid-Tier 2 leaves edges_hydrated = false.
  crash_on_ch.store(true, Ordering::SeqCst);
  let sess_crash = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_ws])?, &canon_ws, spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_ws)?);
  let mut g_crash = CodeGraph::new();
  let rep_crash = harvest_workspace(
    &sess_crash,
    &canon_ws,
    &mut g_crash,
    &HarvestOptions { wait_ready_ms: Some(50), ..HarvestOptions::default() },
  )?;
  assert_eq!(rep_crash.added_files, 2);
  assert_eq!(rep_crash.hydrated_files, 0);
  assert_eq!(rep_crash.dirty_files_remaining, 2);
  assert_ne!(rep_crash.errors, Vec::<String>::new());
  assert!(g_crash.files_iter().all(|m| !m.edges_hydrated));
  sess_crash.shutdown();

  // 2. Multi-tool route ([Ty, Ruff]): mid-flight $/progress on Ty short-circuits b.py/c.py without Ruff fallback.
  let py_tmp = TmpDir::new("py-mid")?;
  let py_raw = py_tmp.0.join("repo");
  fs::create_dir_all(py_raw.join("src"))?;
  fs::write(py_raw.join("pyproject.toml"), "[project]\nname = \"mid\"\nversion = \"0.1.0\"\n")?;
  for stem in ["a", "b", "c"] {
    fs::write(py_raw.join(format!("src/{stem}.py")), format!("def fn_{stem}():\n  pass\n"))?;
  }
  let py_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&py_raw)?);
  assert_eq!(
    route_path(std::path::Path::new("src/a.py")).map(|(s, _)| s.semantic),
    Some(&[ToolId::Ty, ToolId::Ruff][..])
  );

  let ty_ref_calls = Arc::new(AtomicUsize::new(0));
  let ruff_spawns = Arc::new(AtomicUsize::new(0));
  let ty_ref_c = Arc::clone(&ty_ref_calls);
  let ruff_c = Arc::clone(&ruff_spawns);
  let py_spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool == ToolId::Ruff {
      ruff_c.fetch_add(1, Ordering::SeqCst);
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    if tool != ToolId::Ty {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let refs = Arc::clone(&ty_ref_c);
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut started_mid = false;
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
          continue;
        };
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
            let syms = JsonValue::Array(vec![obj([
              ("name", "fn_x".into()),
              ("kind", 12u32.into()),
              ("range", range_json(0, 0, 1, 6)),
              ("selectionRange", range_json(0, 4, 0, 8)),
            ])]);
            write_content_length_frame(&mut sw, &rpc_response_ok(id, syms), &mut wb)?;
          }
          "textDocument/references" => {
            refs.fetch_add(1, Ordering::SeqCst);
            if !started_mid {
              started_mid = true;
              let notif = rpc_notification(
                "$/progress",
                obj([("token", "ty-mid".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))]),
              );
              write_content_length_frame(&mut sw, &notif, &mut wb)?;
            }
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
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx)).map_err(KvorError::Lsp)
  });

  let py_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&py_ws])?, &py_ws, py_spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&py_ws)?);
  let mut py_graph = CodeGraph::new();
  let py_rep = harvest_workspace(
    &py_sess,
    &py_ws,
    &mut py_graph,
    &HarvestOptions { wait_ready_ms: Some(400), ..HarvestOptions::default() },
  )?;
  assert_eq!(py_rep.added_files, 3);
  assert_eq!(py_rep.hydrated_files, 0);
  assert_eq!(py_rep.dirty_files_remaining, 3);
  assert_eq!(ty_ref_calls.load(Ordering::SeqCst), 1, "b.py/c.py must short-circuit after Ty mid-flight indexing");
  assert_eq!(ruff_spawns.load(Ordering::SeqCst), 0, "must not fall back to Ruff when Ty is indexing");
  assert!(py_graph.files_iter().all(|m| !m.edges_hydrated));
  py_sess.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn harvester_audit_regressions_dup_strings_truncated_walk_and_multi_subroot() -> TestResult {
  use kvor_core::ToolId;
  use std::time::Instant;

  // 1. Duplicate string table entries in KVGR fail closed with DuplicateEntry("string table").
  let mut dup_sb = SnapshotBuilder::minimal();
  dup_sb.strings = vec!["src/a.rs".into(), "src/a.rs".into(), "alpha".into()];
  let dup_bytes = dup_sb.build_signed()?;
  assert!(matches!(
    decode_snapshot(&dup_bytes, None),
    Err(SnapshotError::Graph(GraphError::DuplicateEntry("string table")))
  ));

  // 2. Expired deadline during discovery truncates walk without falsely pruning existing files.
  let tmp_trunc = TmpDir::new("trunc-prune")?;
  let ws_trunc = tmp_trunc.0.join("repo");
  fs::create_dir_all(ws_trunc.join("src"))?;
  fs::write(ws_trunc.join("src/a.rs"), "pub fn a() {}\n")?;
  let canon_trunc = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_trunc)?);
  let panic_spawner: Arc<CustomSpawner> = Arc::new(|tool, _, ext| {
    Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() })
  });
  let trunc_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_trunc])?, &canon_trunc, panic_spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_trunc)?);
  let mut g_trunc = CodeGraph::new();
  g_trunc.add_file("src/a.rs", [1; 32], "rust", true)?;
  let rep_trunc = harvest_workspace(
    &trunc_sess,
    &canon_trunc,
    &mut g_trunc,
    &HarvestOptions {
      deadline: Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now)),
      ..HarvestOptions::default()
    },
  )?;
  assert!(rep_trunc.capped);
  assert_eq!(rep_trunc.deleted_files, 0, "truncated walk must not delete existing cached files");
  assert_eq!(g_trunc.file_count(), 1);
  trunc_sess.shutdown();

  // 3. Multi-subroot monorepo: crate_a indexing never blocks crate_b hydration, and crate_a/a2.rs
  //    short-circuits without extra prepareCallHierarchy calls.
  let tmp_mono = TmpDir::new("mono")?;
  let ws_mono = tmp_mono.0.join("mono");
  fs::create_dir_all(ws_mono.join("crate_a/src"))?;
  fs::create_dir_all(ws_mono.join("crate_b/src"))?;
  fs::write(ws_mono.join("crate_a/Cargo.toml"), "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_mono.join("crate_b/Cargo.toml"), "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_mono.join("crate_a/src/a1.rs"), "pub fn fa1() {}\n")?;
  fs::write(ws_mono.join("crate_a/src/a2.rs"), "pub fn fa2() {}\n")?;
  fs::write(ws_mono.join("crate_b/src/b1.rs"), "pub fn fb1() {}\n")?;
  let canon_mono = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_mono)?);
  let canon_a = strip_windows_verbatim_prefix(&fs::canonicalize(ws_mono.join("crate_a"))?);

  let ch_a = Arc::new(AtomicUsize::new(0));
  let ch_b = Arc::new(AtomicUsize::new(0));
  let ch_crate_a = Arc::clone(&ch_a);
  let ch_crate_b = Arc::clone(&ch_b);
  let mono_spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let is_crate_a = strip_windows_verbatim_prefix(subroot) == canon_a;
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let ch_cnt = Arc::clone(if is_crate_a { &ch_crate_a } else { &ch_crate_b });
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut sent_begin = false;
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
          continue;
        };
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
          "initialized" => {
            if is_crate_a && !sent_begin {
              sent_begin = true;
              let notif = rpc_notification(
                "$/progress",
                obj([("token", "a-idx".into()), ("value", obj([("kind", "begin".into()), ("title", "Indexing".into())]))]),
              );
              write_content_length_frame(&mut sw, &notif, &mut wb)?;
            }
          }
          "textDocument/documentSymbol" => {
            let sym = DocSymSpec { name: if is_crate_a { "fa1" } else { "fb1" }, kind: 12, range: (0, 0, 0, 15), sel_range: (0, 7, 0, 10) };
            let name = if msg_uri(&msg).ends_with("a2.rs") { "fa2" } else { sym.name };
            let spec = DocSymSpec { name, ..sym };
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![sym_json(&spec, None)])), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" | "textDocument/references" => {
            if method == "textDocument/prepareCallHierarchy" {
              ch_cnt.fetch_add(1, Ordering::SeqCst);
            }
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
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx)).map_err(KvorError::Lsp)
  });

  let mono_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_mono])?, &canon_mono, mono_spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_mono)?);
  let mut mono_graph = CodeGraph::new();
  let mono_rep = harvest_workspace(
    &mono_sess,
    &canon_mono,
    &mut mono_graph,
    &HarvestOptions { wait_ready_ms: Some(100), ..HarvestOptions::default() },
  )?;
  assert_eq!(mono_rep.added_files, 3);
  assert_eq!(mono_rep.hydrated_files, 1);
  assert_eq!(mono_rep.dirty_files_remaining, 2);
  assert_eq!(ch_a.load(Ordering::SeqCst), 0, "indexing crate_a must not query callHierarchy");
  assert_eq!(ch_b.load(Ordering::SeqCst), 1, "ready crate_b must hydrate despite crate_a indexing");
  let fa1 = mono_graph.file_id_by_path("crate_a/src/a1.rs").ok_or("missing a1")?;
  let fa2 = mono_graph.file_id_by_path("crate_a/src/a2.rs").ok_or("missing a2")?;
  let fb1 = mono_graph.file_id_by_path("crate_b/src/b1.rs").ok_or("missing b1")?;
  assert!(!mono_graph.file_meta(fa1).ok_or("meta a1")?.edges_hydrated);
  assert!(!mono_graph.file_meta(fa2).ok_or("meta a2")?.edges_hydrated);
  assert!(mono_graph.file_meta(fb1).ok_or("meta b1")?.edges_hydrated);
  mono_sess.shutdown();

  // 4. 0ms Tier 1 wait does not flip first_wait_done: delayed $/progress (within COLD_START_GRACE)
  //    is still awaited by Tier 2 before prepareCallHierarchy runs.
  let tmp_grace = TmpDir::new("grace0")?;
  let ws_grace = tmp_grace.0.join("repo");
  fs::create_dir_all(ws_grace.join("src"))?;
  fs::write(ws_grace.join("Cargo.toml"), "[package]\nname = \"gr\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws_grace.join("src/a.rs"), "pub fn solo() {}\n")?;
  let canon_grace = strip_windows_verbatim_prefix(&fs::canonicalize(&ws_grace)?);
  let p_ended = Arc::new(AtomicBool::new(false));
  let early_ch = Arc::new(AtomicBool::new(false));
  let p_ended_c = Arc::clone(&p_ended);
  let early_ch_c = Arc::clone(&early_ch);
  let grace_spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, ext| {
    if tool != ToolId::RustAnalyzer {
      return Err(KvorError::ToolNotInstalled { tool: tool.bin_name(), extension: ext.to_owned() });
    }
    let (c2s_tx, c2s_rx) = mpsc::channel();
    let (s2c_tx, s2c_rx) = mpsc::channel();
    let pe = Arc::clone(&p_ended_c);
    let early = Arc::clone(&early_ch_c);
    thread::spawn(move || -> Result<(), FrameError> {
      let mut sr = BufReader::new(ChR(c2s_rx, Cursor::new(Vec::new())));
      let mut sw = BufWriter::new(ChW(s2c_tx.clone()));
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let mut started_bg = false;
      while let Some(msg) = read_content_length_frame(&mut sr, &mut rb)? {
        let Some(method) = msg.get("method").and_then(JsonValue::as_str) else {
          continue;
        };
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
          "initialized" => {
            if !started_bg {
              started_bg = true;
              let tx_bg = s2c_tx.clone();
              let pe_bg = Arc::clone(&pe);
              thread::spawn(move || {
                let send = |kind: &str, title: Option<&str>| {
                  let (mut frame, mut scratch) = (Vec::new(), Vec::new());
                  let val = match title {
                    Some(t) => obj([("kind", kind.into()), ("title", t.into())]),
                    None => obj([("kind", kind.into())]),
                  };
                  if write_content_length_frame(&mut frame, &rpc_notification("$/progress", obj([("token", "late-1".into()), ("value", val)])), &mut scratch).is_ok() {
                    let _ = tx_bg.send(frame);
                  }
                };
                // Arrives after Tier 1 documentSymbol but within Tier 2 settle/grace window.
                thread::sleep(Duration::from_millis(60));
                send("begin", Some("Indexing"));
                thread::sleep(Duration::from_millis(120));
                pe_bg.store(true, Ordering::SeqCst);
                send("end", None);
              });
            }
          }
          "textDocument/documentSymbol" => {
            let spec = DocSymSpec { name: "solo", kind: 12, range: (0, 0, 0, 16), sel_range: (0, 7, 0, 11) };
            write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Array(vec![sym_json(&spec, None)])), &mut wb)?;
          }
          "textDocument/prepareCallHierarchy" => {
            if !pe.load(Ordering::SeqCst) {
              early.store(true, Ordering::SeqCst);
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
    LspServerHandle::from_io(cfg, ChR(s2c_rx, Cursor::new(Vec::new())), ChW(c2s_tx)).map_err(KvorError::Lsp)
  });

  let grace_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&canon_grace])?, &canon_grace, grace_spawner, 64 * 1024 * 1024)?
    .with_trust_policy(TrustPolicy::for_cli_root(&canon_grace)?);
  let mut grace_graph = CodeGraph::new();
  let grace_rep = harvest_workspace(
    &grace_sess,
    &canon_grace,
    &mut grace_graph,
    &HarvestOptions { wait_ready_ms: Some(1_500), ..HarvestOptions::default() },
  )?;
  assert!(p_ended.load(Ordering::SeqCst));
  assert!(!early_ch.load(Ordering::SeqCst), "0ms Tier 1 wait must not bypass Tier 2 grace/settle window");
  assert_eq!(grace_rep.hydrated_files, 1);
  grace_sess.shutdown();
  Ok(())
}

#[test]
fn staleness_deadline_truncation_and_racy_clean_rehash() -> TestResult {
  use kvor_graph::{
    FileHashCache, FileStatStamp, is_racy_clean, staleness_check_cached_with_deadline,
  };
  use std::time::{Instant, SystemTime};

  let tmp = TmpDir::new("stale-dl")?;
  let ws = tmp.0.join("repo");
  fs::create_dir_all(ws.join("src"))?;
  let fa = ws.join("src/a.rs");
  let v1 = b"pub fn a1() {}\n";
  let v2 = b"pub fn a2() {}\n"; // exact same byte length as v1
  assert_eq!(v1.len(), v2.len());
  fs::write(&fa, v1)?;
  let canon_ws = strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?);

  let mut g = CodeGraph::new();
  g.add_file("src/a.rs", sha256_bytes(v1), "rust", true)?;
  g.add_file("src/missing.rs", [0x22; 32], "rust", true)?;

  // 1. Expired deadline truncates discovery and omits unvisited files from deleted_files.
  let mut cache = FileHashCache::new();
  let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
  let trunc = staleness_check_cached_with_deadline(&g, &canon_ws, &[], &mut cache, Some(expired));
  assert!(trunc.truncated);
  assert!(trunc.deleted_files.is_empty(), "truncated staleness must not mark unvisited files deleted");

  // 2. Freshly written file is not racy-clean (< 2s); same-size mutation with matching stamp forces re-hash.
  let fresh_stamp = FileStatStamp {
    mtime: fs::symlink_metadata(&fa)?.modified().ok(),
    len: v1.len() as u64,
  };
  assert!(!is_racy_clean(fresh_stamp, SystemTime::now()));
  cache.insert("src/a.rs".to_owned(), (fresh_stamp, sha256_bytes(v1)));
  fs::write(&fa, v2)?;
  // Even if the FS mtime tick didn't advance, racy-clean guard must re-hash and detect v2 != v1.
  let rep = staleness_check_cached_with_deadline(&g, &canon_ws, &[], &mut cache, None);
  assert!(!rep.truncated);
  assert_eq!(rep.stale_files, vec!["src/a.rs"]);
  assert_eq!(rep.deleted_files, vec!["src/missing.rs"]);
  Ok(())
}
