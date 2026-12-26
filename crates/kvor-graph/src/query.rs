//! Deterministic analytical queries and zero-LSP disk staleness checks over [`CodeGraph`].

use crate::harvest::{
  MAX_STALENESS_VISITED_ENTRIES, discover_workspace_files_bounded, sha256_file_with_meta,
};
use crate::model::{CodeGraph, EdgeKind, MAX_FILES, NodeId};
use kvor_core::MAX_FILE_BYTES;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const HASH_BUF_BYTES: usize = 64 * 1024;
const RACY_CLEAN_MARGIN: Duration = Duration::from_secs(2);
pub(crate) const MAX_EXPORT_EDGES_PER_NODE: usize = 16;
pub(crate) const MAX_EXPORT_EDGES_CAP: usize = 32_768;

#[must_use]
pub(crate) const fn edge_cap_for_nodes(max_nodes: usize) -> usize {
  let scaled = max_nodes.saturating_mul(MAX_EXPORT_EDGES_PER_NODE);
  if scaled < MAX_EXPORT_EDGES_CAP { scaled } else { MAX_EXPORT_EDGES_CAP }
}

/// Estimates resident heap bytes owned by a [`FileHashCache`] for cache budgeting.
#[must_use]
pub fn estimated_file_hash_cache_bytes(cache: &FileHashCache) -> usize {
  let keys: usize = cache.keys().fold(0usize, |acc, k| acc.saturating_add(k.capacity()));
  cache
    .capacity()
    .saturating_mul(
      size_of::<String>()
        .saturating_add(size_of::<(FileStatStamp, [u8; 32])>())
        .saturating_add(8),
    )
    .saturating_add(keys)
}

/// File metadata stamp used for racy-clean `(mtime, len)` hash caching and snapshot validation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileStatStamp {
  pub mtime: Option<SystemTime>,
  pub len: u64,
}

/// Bounded map from workspace-relative path to `(last_stat_stamp, content_sha256)`.
pub type FileHashCache = HashMap<String, (FileStatStamp, [u8; 32])>;

/// Returns `true` iff `stamp.mtime` is present and strictly older than the 2s racy-clean margin.
#[must_use]
pub fn is_racy_clean(stamp: FileStatStamp, now: SystemTime) -> bool {
  stamp
    .mtime
    .is_some_and(|mt| now.duration_since(mt).is_ok_and(|age| age > RACY_CLEAN_MARGIN))
}

pub(crate) fn sha256_file_with_cache(
  path: &Path,
  rel_slash: &str,
  hint_stamp: Option<FileStatStamp>,
  cache: &mut FileHashCache,
  now: SystemTime,
  deadline: Option<Instant>,
  buf: &mut [u8],
) -> io::Result<Option<[u8; 32]>> {
  // Reuse `entry.metadata()` stamp on racy-clean hits to skip a duplicate `symlink_metadata`.
  if let Some(stamp) = hint_stamp
    && let Some(&(cached_stamp, cached_sha)) = cache.get(rel_slash)
    && cached_stamp == stamp
    && is_racy_clean(stamp, now)
  {
    return Ok(Some(cached_sha));
  }
  if deadline.is_some_and(|at| Instant::now() >= at) {
    return Ok(None);
  }
  let link_meta = fs::symlink_metadata(path)?;
  if link_meta.file_type().is_symlink() || !link_meta.is_file() {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
  }
  if link_meta.len() > MAX_FILE_BYTES {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
  }
  let stamp = FileStatStamp {
    mtime: link_meta.modified().ok(),
    len: link_meta.len(),
  };
  if let Some(&(cached_stamp, cached_sha)) = cache.get(rel_slash)
    && cached_stamp == stamp
    && is_racy_clean(stamp, now)
  {
    return Ok(Some(cached_sha));
  }
  let sha = sha256_file_with_meta(path, &link_meta, buf)?;
  if cache.contains_key(rel_slash) || cache.len() < MAX_FILES {
    cache.insert(rel_slash.to_owned(), (stamp, sha));
  }
  Ok(Some(sha))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSummary {
  pub id: NodeId,
  pub kind: &'static str,
  pub name: String,
  pub file: String,
  pub container: Option<String>,
  pub start_line: u32,
  pub end_line: u32,
  pub lang: String,
}

impl NodeSummary {
  pub(crate) fn from_graph(graph: &CodeGraph, id: NodeId) -> Option<Self> {
    let n = graph.node(id)?;
    Some(Self {
      id,
      kind: n.kind.as_str(),
      name: graph.str_of(n.name).to_owned(),
      file: graph.file_rel_path(n.file).to_owned(),
      container: n.container.map(|c| graph.str_of(c).to_owned()),
      start_line: n.start_line,
      end_line: n.end_line,
      lang: graph.str_of(n.lang).to_owned(),
    })
  }

  fn sort_key(&self) -> (&str, u32, &str, NodeId) {
    (&self.file, self.start_line, &self.name, self.id)
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeSummary {
  pub from: NodeId,
  pub to: NodeId,
  pub kind: &'static str,
  pub site_count: u32,
  pub site_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCouplingEntry {
  pub from_file: String,
  pub to_file: String,
  pub call_sites: u64,
  pub ref_sites: u64,
  pub total_sites: u64,
  pub edge_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotspotEntry {
  pub node: NodeSummary,
  pub fan_in: usize,
  pub fan_out: usize,
  pub total_degree: usize,
  pub call_in: usize,
  pub ref_in: usize,
  pub call_out: usize,
  pub ref_out: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgoResult {
  pub seeds: Vec<NodeSummary>,
  pub nodes: Vec<NodeSummary>,
  pub edges: Vec<EdgeSummary>,
  pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactEntry {
  pub node: NodeSummary,
  pub hop: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactResult {
  pub seeds: Vec<NodeSummary>,
  pub impacted: Vec<ImpactEntry>,
  pub edges: Vec<EdgeSummary>,
  pub truncated: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StalenessReport {
  pub stale_file_count: usize,
  pub stale_files: Vec<String>,
  pub added_files: Vec<String>,
  pub deleted_files: Vec<String>,
  pub truncated: bool,
}

fn node_sort_key(graph: &CodeGraph, id: NodeId) -> (&str, u32, &str, NodeId) {
  let Some(n) = graph.node(id) else {
    return ("", u32::MAX, "", id);
  };
  (
    graph.file_rel_path(n.file),
    n.start_line,
    graph.str_of(n.name),
    id,
  )
}

struct CouplingRow<'a> {
  from_file: &'a str,
  to_file: &'a str,
  call_sites: u64,
  ref_sites: u64,
  total_sites: u64,
  edge_count: u64,
}

struct HotspotScore<'a> {
  total_degree: usize,
  fan_in: usize,
  call_in: usize,
  ref_in: usize,
  call_out: usize,
  ref_out: usize,
  sort_key: (&'a str, u32, &'a str, NodeId),
}

impl PartialEq for HotspotScore<'_> {
  fn eq(&self, other: &Self) -> bool {
    self.total_degree == other.total_degree
      && self.fan_in == other.fan_in
      && self.sort_key == other.sort_key
  }
}

impl Eq for HotspotScore<'_> {}

impl Ord for HotspotScore<'_> {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    // Max-heap places the worst-ranked candidate at peek(): lower total_degree,
    // lower fan_in, or greater sort_key compares Greater.
    other
      .total_degree
      .cmp(&self.total_degree)
      .then_with(|| other.fan_in.cmp(&self.fan_in))
      .then_with(|| self.sort_key.cmp(&other.sort_key))
  }
}

impl PartialOrd for HotspotScore<'_> {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

/// Derives cross-file `Calls` + `References` coupling on-the-fly in O(|E|).
#[must_use]
pub fn file_coupling(graph: &CodeGraph, limit: usize) -> Vec<FileCouplingEntry> {
  if limit == 0 {
    return Vec::new();
  }
  let mut agg: HashMap<(NodeId, NodeId), (u64, u64, u64)> = HashMap::new();
  for (_, edge) in graph.live_edges() {
    let (is_call, sites) = match edge.kind {
      EdgeKind::Defines => continue,
      EdgeKind::Calls { site_count } => (true, u64::from(site_count)),
      EdgeKind::References { site_count } => (false, u64::from(site_count)),
    };
    let (Some(from_node), Some(to_node)) = (graph.node(edge.from), graph.node(edge.to)) else {
      continue;
    };
    if from_node.file == to_node.file {
      continue;
    }
    let entry = agg.entry((from_node.file, to_node.file)).or_insert((0, 0, 0));
    if is_call {
      entry.0 = entry.0.saturating_add(sites);
    } else {
      entry.1 = entry.1.saturating_add(sites);
    }
    entry.2 = entry.2.saturating_add(1);
  }
  let mut rows: Vec<CouplingRow<'_>> = agg
    .into_iter()
    .map(|((from_fid, to_fid), (call_sites, ref_sites, edge_count))| CouplingRow {
      from_file: graph.file_rel_path(from_fid),
      to_file: graph.file_rel_path(to_fid),
      call_sites,
      ref_sites,
      total_sites: call_sites.saturating_add(ref_sites),
      edge_count,
    })
    .collect();
  let cmp_row = |a: &CouplingRow<'_>, b: &CouplingRow<'_>| {
    b.total_sites
      .cmp(&a.total_sites)
      .then_with(|| b.edge_count.cmp(&a.edge_count))
      .then_with(|| a.from_file.cmp(b.from_file))
      .then_with(|| a.to_file.cmp(b.to_file))
  };
  if rows.len() > limit {
    rows.select_nth_unstable_by(limit, cmp_row);
    rows.truncate(limit);
  }
  rows.sort_by(cmp_row);
  rows
    .into_iter()
    .map(|r| FileCouplingEntry {
      from_file: r.from_file.to_owned(),
      to_file: r.to_file.to_owned(),
      call_sites: r.call_sites,
      ref_sites: r.ref_sites,
      total_sites: r.total_sites,
      edge_count: r.edge_count,
    })
    .collect()
}

/// Ranks non-`File` symbols by `(fan_in + fan_out desc, fan_in desc, file asc, start_line asc, name asc, id asc)`.
#[must_use]
pub fn hotspots(graph: &CodeGraph, limit: usize) -> Vec<HotspotEntry> {
  if limit == 0 {
    return Vec::new();
  }
  let mut top: BinaryHeap<HotspotScore<'_>> = BinaryHeap::with_capacity(limit.min(1024));
  for node in graph.live_nodes() {
    if node.kind == crate::model::NodeKind::File {
      continue;
    }
    let (mut call_in, mut ref_in, mut call_out, mut ref_out) = (0usize, 0usize, 0usize, 0usize);
    for (_, e) in graph.in_edges_of(node.id) {
      match e.kind {
        EdgeKind::Defines => {}
        EdgeKind::Calls { .. } => call_in += 1,
        EdgeKind::References { .. } => ref_in += 1,
      }
    }
    for (_, e) in graph.out_edges_of(node.id) {
      match e.kind {
        EdgeKind::Defines => {}
        EdgeKind::Calls { .. } => call_out += 1,
        EdgeKind::References { .. } => ref_out += 1,
      }
    }
    let fan_in = call_in + ref_in;
    let fan_out = call_out + ref_out;
    let total_degree = fan_in + fan_out;
    if top.len() == limit
      && let Some(worst) = top.peek()
      && (total_degree, fan_in) < (worst.total_degree, worst.fan_in)
    {
      continue;
    }
    let cand = HotspotScore {
      total_degree,
      fan_in,
      call_in,
      ref_in,
      call_out,
      ref_out,
      sort_key: (
        graph.file_rel_path(node.file),
        node.start_line,
        graph.str_of(node.name),
        node.id,
      ),
    };
    if top.len() < limit {
      top.push(cand);
    } else if top.peek().is_some_and(|worst| cand < *worst) {
      let _ = top.pop();
      top.push(cand);
    }
  }
  top
    .into_sorted_vec()
    .into_iter()
    .filter_map(|s| {
      let node = NodeSummary::from_graph(graph, s.sort_key.3)?;
      Some(HotspotEntry {
        node,
        fan_in: s.fan_in,
        fan_out: s.total_degree.saturating_sub(s.fan_in),
        total_degree: s.total_degree,
        call_in: s.call_in,
        ref_in: s.ref_in,
        call_out: s.call_out,
        ref_out: s.ref_out,
      })
    })
    .collect()
}

fn resolve_seed_nodes(graph: &CodeGraph, symbol: &str) -> Vec<NodeId> {
  let trimmed = symbol.trim();
  if trimmed.is_empty() {
    return Vec::new();
  }
  let mut seeds = graph.symbols_named(trimmed);
  if seeds.is_empty()
    && let Some((qualifier, name)) = trimmed.rsplit_once("::")
  {
    let q = qualifier.trim();
    let n = name.trim();
    for nid in graph.symbols_named(n) {
      if let Some(node) = graph.node(nid) {
        let file_rel = graph.file_rel_path(node.file);
        let container = node.container.map_or("", |c| graph.str_of(c));
        if container == q
          || file_rel == q
          || file_rel.strip_suffix(q).is_some_and(|p| p.ends_with('/'))
        {
          seeds.push(nid);
        }
      }
    }
  }
  seeds.sort_by(|&a, &b| node_sort_key(graph, a).cmp(&node_sort_key(graph, b)));
  seeds.dedup();
  seeds
}

fn collect_induced_edges(
  graph: &CodeGraph,
  included: &BTreeSet<NodeId>,
  max_edges: usize,
) -> (Vec<EdgeSummary>, bool) {
  let mut edges = Vec::new();
  let mut truncated = false;
  for &nid in included {
    let remaining = max_edges.saturating_sub(edges.len());
    if remaining == 0 {
      if graph
        .out_edges_of(nid)
        .any(|(_, e)| e.kind != EdgeKind::Defines && included.contains(&e.to))
      {
        truncated = true;
        break;
      }
      continue;
    }
    // Bounded max-heap keeps only the smallest `remaining` edges in canonical `(to, kind, site_file)` order.
    let mut node_heap: BinaryHeap<(NodeId, &'static str, &str, u32)> = BinaryHeap::new();
    for (_, e) in graph.out_edges_of(nid) {
      if e.kind == EdgeKind::Defines || !included.contains(&e.to) {
        continue;
      }
      let cand = (e.to, e.kind.as_str(), graph.file_rel_path(e.site_file), e.kind.site_count());
      if node_heap.len() < remaining {
        node_heap.push(cand);
      } else {
        truncated = true;
        if node_heap.peek().is_some_and(|top| cand < *top) {
          let _ = node_heap.pop();
          node_heap.push(cand);
        }
      }
    }
    for (to, kind, site_file, site_count) in node_heap.into_sorted_vec() {
      edges.push(EdgeSummary {
        from: nid,
        to,
        kind,
        site_count,
        site_file: site_file.to_owned(),
      });
    }
    if truncated {
      break;
    }
  }
  (edges, truncated)
}

fn bfs_select_levels<F>(
  graph: &CodeGraph,
  all_seeds: &[NodeId],
  max_hops: u8,
  limit: usize,
  mut record_hop: Option<&mut HashMap<NodeId, u8>>,
  mut for_each_neighbor: F,
) -> (BTreeSet<NodeId>, bool)
where
  F: FnMut(NodeId, &mut dyn FnMut(NodeId)),
{
  let mut visited: HashSet<NodeId> = HashSet::with_capacity(all_seeds.len());
  let mut frontier: Vec<NodeId> = Vec::with_capacity(all_seeds.len());
  for &sid in all_seeds {
    if visited.insert(sid) {
      frontier.push(sid);
    }
  }
  let mut selected: BTreeSet<NodeId> = BTreeSet::new();
  let mut truncated = false;

  for dist in 0..=max_hops {
    if frontier.is_empty() {
      break;
    }
    let rem = limit.saturating_sub(selected.len());
    if frontier.len() >= rem {
      if frontier.len() > rem {
        if rem > 0 {
          frontier.select_nth_unstable_by(rem, |&a, &b| {
            node_sort_key(graph, a).cmp(&node_sort_key(graph, b))
          });
          frontier.truncate(rem);
        } else {
          frontier.clear();
        }
        truncated = true;
      }
      for &nid in &frontier {
        selected.insert(nid);
        if let Some(hops) = record_hop.as_deref_mut() {
          hops.insert(nid, dist);
        }
      }
      if !truncated && dist < max_hops {
        for &nid in &frontier {
          let mut found_extra = false;
          for_each_neighbor(nid, &mut |nb| {
            if !selected.contains(&nb) {
              found_extra = true;
            }
          });
          if found_extra {
            truncated = true;
            break;
          }
        }
      }
      break;
    }

    for &nid in &frontier {
      selected.insert(nid);
      if let Some(hops) = record_hop.as_deref_mut() {
        hops.insert(nid, dist);
      }
    }
    if dist == max_hops {
      break;
    }
    let mut next_frontier: Vec<NodeId> = Vec::new();
    for &nid in &frontier {
      for_each_neighbor(nid, &mut |nb| {
        if visited.insert(nb) {
          next_frontier.push(nb);
        }
      });
    }
    frontier = next_frontier;
  }

  (selected, truncated)
}

/// Bidirectional bounded BFS over `Calls` + `References` edges starting at `symbol`.
#[must_use]
pub fn ego(graph: &CodeGraph, symbol: &str, hops: u8, limit: usize) -> EgoResult {
  let max_hops = hops.clamp(1, 3);
  if limit == 0 {
    return EgoResult {
      seeds: Vec::new(),
      nodes: Vec::new(),
      edges: Vec::new(),
      truncated: !resolve_seed_nodes(graph, symbol).is_empty(),
    };
  }
  let all_seeds = resolve_seed_nodes(graph, symbol);
  if all_seeds.is_empty() {
    return EgoResult {
      seeds: Vec::new(),
      nodes: Vec::new(),
      edges: Vec::new(),
      truncated: false,
    };
  }

  let (selected, truncated) = bfs_select_levels(graph, &all_seeds, max_hops, limit, None, |nid, emit| {
    for (_, e) in graph.out_edges_of(nid) {
      if e.kind != EdgeKind::Defines {
        emit(e.to);
      }
    }
    for (_, e) in graph.in_edges_of(nid) {
      if e.kind != EdgeKind::Defines {
        emit(e.from);
      }
    }
  });

  let seeds: Vec<NodeSummary> = all_seeds
    .into_iter()
    .filter(|id| selected.contains(id))
    .filter_map(|id| NodeSummary::from_graph(graph, id))
    .collect();
  let mut nodes: Vec<NodeSummary> = selected
    .iter()
    .filter_map(|&id| NodeSummary::from_graph(graph, id))
    .collect();
  nodes.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
  let (edges, edge_truncated) = collect_induced_edges(graph, &selected, edge_cap_for_nodes(limit));
  EgoResult { seeds, nodes, edges, truncated: truncated || edge_truncated }
}

/// Reverse-BFS over incoming `Calls` + `References` edges starting at `symbol`.
#[must_use]
pub fn impact(graph: &CodeGraph, symbol: &str, hops: u8, limit: usize) -> ImpactResult {
  let max_hops = hops.clamp(1, 3);
  let all_seeds = resolve_seed_nodes(graph, symbol);
  if all_seeds.is_empty() || limit == 0 {
    return ImpactResult {
      seeds: Vec::new(),
      impacted: Vec::new(),
      edges: Vec::new(),
      truncated: !all_seeds.is_empty() && limit == 0,
    };
  }

  let seed_set: BTreeSet<NodeId> = all_seeds.iter().copied().collect();
  let mut hop_of: HashMap<NodeId, u8> = HashMap::new();
  let (selected, truncated) = bfs_select_levels(
    graph,
    &all_seeds,
    max_hops,
    limit,
    Some(&mut hop_of),
    |nid, emit| {
      for (_, e) in graph.in_edges_of(nid) {
        if e.kind != EdgeKind::Defines {
          emit(e.from);
        }
      }
    },
  );

  let seeds: Vec<NodeSummary> = all_seeds
    .into_iter()
    .filter(|id| selected.contains(id))
    .filter_map(|id| NodeSummary::from_graph(graph, id))
    .collect();
  let mut impacted: Vec<ImpactEntry> = selected
    .iter()
    .copied()
    .filter(|id| !seed_set.contains(id))
    .filter_map(|id| {
      Some(ImpactEntry {
        node: NodeSummary::from_graph(graph, id)?,
        hop: hop_of.get(&id).copied().unwrap_or(0),
      })
    })
    .collect();
  impacted.sort_by(|a, b| {
    a.hop
      .cmp(&b.hop)
      .then_with(|| a.node.sort_key().cmp(&b.node.sort_key()))
  });
  let (edges, edge_truncated) = collect_induced_edges(graph, &selected, edge_cap_for_nodes(limit));
  ImpactResult { seeds, impacted, edges, truncated: truncated || edge_truncated }
}

/// Zero-LSP disk diff comparing `graph` against the current workspace files.
#[must_use]
pub fn staleness_check(graph: &CodeGraph, ws: &Path, protected: &[PathBuf]) -> StalenessReport {
  let mut cache = FileHashCache::new();
  staleness_check_cached(graph, ws, protected, &mut cache)
}

/// Zero-LSP disk diff using a racy-clean `(mtime, len)` hash cache (files modified within the last
/// 2s, with future mtimes, or with changed `(mtime, len)` are always re-hashed).
#[must_use]
pub fn staleness_check_cached(
  graph: &CodeGraph,
  ws: &Path,
  protected: &[PathBuf],
  hash_cache: &mut FileHashCache,
) -> StalenessReport {
  staleness_check_cached_with_deadline(graph, ws, protected, hash_cache, None)
}

/// Same as [`staleness_check_cached`], checking `deadline` every 64 entries during discovery and
/// hashing and setting `truncated = true` on expiry (without reporting unvisited files as deleted).
#[must_use]
pub fn staleness_check_cached_with_deadline(
  graph: &CodeGraph,
  ws: &Path,
  protected: &[PathBuf],
  hash_cache: &mut FileHashCache,
  deadline: Option<Instant>,
) -> StalenessReport {
  let discovery =
    discover_workspace_files_bounded(ws, protected, MAX_STALENESS_VISITED_ENTRIES, deadline);
  let discovered = discovery.files;
  let mut truncated = discovery.truncated;
  let mut seen: HashSet<&str> = HashSet::with_capacity(discovered.len());
  let mut stale_files = Vec::new();
  let mut added_files = Vec::new();
  let mut hash_buf = vec![0u8; HASH_BUF_BYTES];
  let now = SystemTime::now();

  for (idx, df) in discovered.iter().enumerate() {
    if idx > 0 && idx.is_multiple_of(64) && deadline.is_some_and(|at| Instant::now() >= at) {
      truncated = true;
      break;
    }
    seen.insert(df.rel_slash.as_str());
    match graph.file_id_by_path(&df.rel_slash).and_then(|id| graph.file_meta(id)) {
      None => {
        hash_cache.remove(&df.rel_slash);
        added_files.push(df.rel_slash.clone());
      }
      Some(meta) => match sha256_file_with_cache(
        &df.path,
        &df.rel_slash,
        df.stat_stamp,
        hash_cache,
        now,
        deadline,
        &mut hash_buf,
      ) {
        Ok(Some(sha)) if sha != meta.content_sha256 => stale_files.push(df.rel_slash.clone()),
        Ok(Some(_)) => {}
        Ok(None) => {
          truncated = true;
          break;
        }
        Err(_) => {
          hash_cache.remove(&df.rel_slash);
          stale_files.push(df.rel_slash.clone());
        }
      },
    }
  }

  let mut deleted_files = if truncated {
    Vec::new()
  } else {
    hash_cache.retain(|k, _| seen.contains(k.as_str()));
    graph
      .files_iter()
      .map(|m| graph.str_of(m.rel_path))
      .filter(|rel| !seen.contains(rel))
      .map(str::to_owned)
      .collect()
  };

  stale_files.sort();
  added_files.sort();
  deleted_files.sort();
  let stale_file_count = stale_files.len() + added_files.len() + deleted_files.len();
  StalenessReport {
    stale_file_count,
    stale_files,
    added_files,
    deleted_files,
    truncated,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::model::{GraphError, NodeKind, SymbolInput};
  use kvor_registry::sha256::sha256_bytes;
  use std::fs;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::{SystemTime, UNIX_EPOCH};

  static SEQ: AtomicU64 = AtomicU64::new(1);

  fn sym(name: &str, sl: u32, el: u32) -> SymbolInput {
    SymbolInput {
      kind: NodeKind::Function,
      name: name.to_owned(),
      container: None,
      start_line: sl,
      start_col: 1,
      end_line: el,
      end_col: 1,
      lang: "rust".to_owned(),
    }
  }

  #[test]
  fn queries_coupling_hotspots_ego_and_impact() -> Result<(), GraphError> {
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
    let fc = g.add_file("src/c.rs", [3; 32], "rust", true)?;
    let sa = g.add_symbol(fa, &sym("entry", 1, 5))?;
    let sb = g.add_symbol(fb, &sym("mid", 1, 5))?;
    let sc = g.add_symbol(fc, &sym("leaf", 1, 5))?;

    g.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, fa)?;
    g.add_edge(sb, sc, EdgeKind::Calls { site_count: 1 }, fb)?;
    g.add_edge(sa, sc, EdgeKind::References { site_count: 3 }, fa)?;

    let coupling = file_coupling(&g, 10);
    assert_eq!(coupling.len(), 3);
    assert_eq!(coupling[0].from_file, "src/a.rs");
    assert_eq!(coupling[0].to_file, "src/c.rs");
    assert_eq!(coupling[0].total_sites, 3);

    let hs = hotspots(&g, 10);
    assert_eq!(hs.len(), 3);
    assert_eq!(hs[0].node.name, "leaf");
    assert_eq!(hs[0].fan_in, 2);

    let ego_res = ego(&g, "mid", 1, 10);
    assert_eq!(ego_res.nodes.len(), 3);
    assert_eq!(ego_res.edges.len(), 3);

    let impact_res = impact(&g, "leaf", 2, 10);
    assert_eq!(impact_res.impacted.len(), 2);
    assert_eq!(impact_res.impacted[0].hop, 1);
    Ok(())
  }

  #[test]
  fn staleness_check_detects_modified_added_and_deleted() -> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let ws = std::env::temp_dir().join(format!(
      "kv-stale-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(ws.join("src"))?;
    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
      fs::write(ws.join("src/same.rs"), b"fn same() {}\n")?;
      fs::write(ws.join("src/mod.rs"), b"fn changed() {}\n")?;
      fs::write(ws.join("src/added.rs"), b"fn added() {}\n")?;

      let mut g = CodeGraph::new();
      g.add_file("src/same.rs", sha256_bytes(b"fn same() {}\n"), "rust", true)?;
      g.add_file("src/mod.rs", sha256_bytes(b"fn old() {}\n"), "rust", true)?;
      g.add_file("src/gone.rs", sha256_bytes(b"fn gone() {}\n"), "rust", true)?;

      let rep = staleness_check(&g, &ws, &[]);
      assert_eq!(rep.stale_file_count, 3);
      assert_eq!(rep.stale_files, vec!["src/mod.rs"]);
      assert_eq!(rep.added_files, vec!["src/added.rs"]);
      assert_eq!(rep.deleted_files, vec!["src/gone.rs"]);
      assert!(!rep.truncated);

      let mut cache = FileHashCache::new();
      let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
      let trunc = staleness_check_cached_with_deadline(&g, &ws, &[], &mut cache, Some(expired));
      assert!(trunc.truncated);
      assert_eq!(trunc.deleted_files, Vec::<String>::new());
      Ok(())
    })();
    let _ = fs::remove_dir_all(&ws);
    res
  }

  #[test]
  fn bfs_early_stop_induced_edge_cap_and_cached_hash_stamp_hit() -> Result<(), Box<dyn std::error::Error>> {
    let mut g = CodeGraph::new();
    let f1 = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let f2 = g.add_file("src/sub/b.rs", [2; 32], "rust", true)?;
    let s1 = g.add_symbol(f1, &sym("root", 1, 2))?;
    let s2 = g.add_symbol(f2, &sym("leaf", 1, 2))?;
    let s3 = g.add_symbol(f2, &sym("leaf2", 3, 4))?;
    g.add_edge(s1, s2, EdgeKind::Calls { site_count: 1 }, f1)?;
    g.add_edge(s1, s3, EdgeKind::Calls { site_count: 1 }, f1)?;
    g.add_edge(s2, s3, EdgeKind::References { site_count: 1 }, f2)?;

    // Suffix qualifier matching without format!("/{q}")
    let q_res = ego(&g, "sub/b.rs::leaf", 1, 10);
    assert_eq!(q_res.seeds.len(), 1);
    assert_eq!(q_res.seeds[0].name, "leaf");
    assert_eq!(ego(&g, "xsub/b.rs::leaf", 1, 10).seeds, Vec::new());

    // Early stop at limit sets truncated accurately when unselected reachable nodes remain
    let capped_ego = ego(&g, "root", 2, 1);
    assert_eq!(capped_ego.nodes.len(), 1);
    assert!(capped_ego.truncated);
    let capped_imp = impact(&g, "leaf2", 2, 1);
    assert_eq!(capped_imp.seeds.len(), 1);
    assert_eq!(capped_imp.impacted, Vec::new());
    assert!(capped_imp.truncated);

    // Deterministic induced edge cap
    let included: BTreeSet<NodeId> = [s1, s2, s3].into_iter().collect();
    let (ed1, tr1) = collect_induced_edges(&g, &included, 2);
    let (ed2, tr2) = collect_induced_edges(&g, &included, 2);
    assert!(tr1 && tr2);
    assert_eq!(ed1, ed2);
    assert_eq!(ed1.len(), 2);

    // hotspots top-K selection preserves canonical order
    let hs_top = hotspots(&g, 2);
    let hs_all = hotspots(&g, 10);
    assert_eq!(hs_top, hs_all[..2]);

    // Hint stamp cache hit skips symlink_metadata (verified via nonexistent path) and miss respects deadline
    let old_mtime = SystemTime::now().checked_sub(Duration::from_secs(10));
    let stamp = FileStatStamp { mtime: old_mtime, len: 42 };
    let mut cache = FileHashCache::new();
    cache.insert("src/ghost.rs".to_owned(), (stamp, [9; 32]));
    assert!(estimated_file_hash_cache_bytes(&cache) > 0);
    let mut buf = [0u8; 64];
    let hit = sha256_file_with_cache(
      Path::new("/nonexistent/path/for/stamp-hit-test"),
      "src/ghost.rs",
      Some(stamp),
      &mut cache,
      SystemTime::now(),
      None,
      &mut buf,
    )?;
    assert_eq!(hit, Some([9; 32]));

    let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap_or_else(Instant::now);
    let miss_expired = sha256_file_with_cache(
      Path::new("/nonexistent/path/for/deadline-test"),
      "src/miss.rs",
      None,
      &mut cache,
      SystemTime::now(),
      Some(expired),
      &mut buf,
    )?;
    assert_eq!(miss_expired, None);
    Ok(())
  }
}
