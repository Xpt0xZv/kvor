//! Pure-`std` arena graph model, function-local variable filter, `site_file` invalidation, and compaction.

use kvor_core::{has_control_or_bidi, has_reserved_device_name, is_secret_or_vcs_path};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

pub const MAX_STRINGS: usize = 500_000;
pub const MAX_STRING_BYTES: usize = 4_096;
pub const MAX_FILES: usize = 100_000;
pub const MAX_NODES: usize = 500_000;
pub const MAX_EDGES: usize = 2_000_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EdgeId(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StrId(pub u32);

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
  File = 0,
  Function = 1, // LSP SymbolKind: Method(6), Constructor(9), Function(12)
  Type = 2,     // LSP SymbolKind: Class(5), Enum(10), Interface(11), Struct(23)
  Variable = 3, // LSP SymbolKind: Property(7), Field(8), Variable(13), Constant(14), EnumMember(22)
}

impl NodeKind {
  #[must_use]
  pub const fn from_u8(raw: u8) -> Option<Self> {
    match raw {
      0 => Some(Self::File),
      1 => Some(Self::Function),
      2 => Some(Self::Type),
      3 => Some(Self::Variable),
      _ => None,
    }
  }

  #[must_use]
  pub const fn from_lsp_symbol_kind(lsp_kind: u8) -> Option<Self> {
    match lsp_kind {
      6 | 9 | 12 => Some(Self::Function),
      5 | 10 | 11 | 23 => Some(Self::Type),
      7 | 8 | 13 | 14 | 22 => Some(Self::Variable),
      _ => None,
    }
  }

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::File => "file",
      Self::Function => "function",
      Self::Type => "type",
      Self::Variable => "variable",
    }
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EdgeKind {
  Defines,
  Calls { site_count: u32 },
  References { site_count: u32 },
}

impl EdgeKind {
  #[must_use]
  pub const fn discriminant(self) -> u8 {
    match self {
      Self::Defines => 0,
      Self::Calls { .. } => 1,
      Self::References { .. } => 2,
    }
  }

  #[must_use]
  pub const fn site_count(self) -> u32 {
    match self {
      Self::Defines => 1,
      Self::Calls { site_count } | Self::References { site_count } => site_count,
    }
  }

  #[must_use]
  pub const fn from_parts(disc: u8, site_count: u32) -> Option<Self> {
    match disc {
      0 if site_count == 1 => Some(Self::Defines),
      1 if site_count >= 1 => Some(Self::Calls { site_count }),
      2 if site_count >= 1 => Some(Self::References { site_count }),
      _ => None,
    }
  }

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Defines => "defines",
      Self::Calls { .. } => "calls",
      Self::References { .. } => "references",
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
  pub id: NodeId,
  pub kind: NodeKind,
  pub name: StrId,
  pub file: NodeId,
  pub container: Option<StrId>,
  pub start_line: u32,
  pub start_col: u32,
  pub end_line: u32,
  pub end_col: u32,
  pub lang: StrId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
  pub node_id: NodeId,
  pub rel_path: StrId,
  pub content_sha256: [u8; 32],
  pub edges_hydrated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
  pub from: NodeId,
  pub to: NodeId,
  pub kind: EdgeKind,
  pub site_file: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolInput {
  pub kind: NodeKind,
  pub name: String,
  pub container: Option<String>,
  pub start_line: u32,
  pub start_col: u32,
  pub end_line: u32,
  pub end_col: u32,
  pub lang: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphError {
  LimitExceeded(&'static str),
  InvalidId(&'static str),
  InvalidPath(String),
  DuplicateEntry(&'static str),
  Invariant(&'static str),
}

impl fmt::Display for GraphError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::LimitExceeded(limit) => write!(f, "graph limit exceeded: {limit}"),
      Self::InvalidId(what) => write!(f, "invalid graph identifier: {what}"),
      Self::InvalidPath(p) => write!(f, "invalid workspace-relative path: {p}"),
      Self::DuplicateEntry(what) => write!(f, "duplicate graph entry: {what}"),
      Self::Invariant(msg) => write!(f, "graph invariant violated: {msg}"),
    }
  }
}

impl std::error::Error for GraphError {}

/// Validates a workspace-relative forward-slash path for graph storage and deserialization.
#[must_use]
pub fn is_valid_rel_path(raw: &str) -> bool {
  if raw.is_empty()
    || raw.len() > MAX_STRING_BYTES
    || raw.contains('\0')
    || raw.contains('\\')
    || raw.starts_with('/')
    || raw.ends_with('/')
    || has_control_or_bidi(raw)
  {
    return false;
  }
  let bytes = raw.as_bytes();
  if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
    return false;
  }
  for seg in raw.split('/') {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
      return false;
    }
  }
  let p = Path::new(raw);
  !is_secret_or_vcs_path(p) && !has_reserved_device_name(p)
}

/// Drops any `NodeKind::Variable` whose container matches a `Function` in the same file
/// or whose `(start_line, start_col)..=(end_line, end_col)` range is strictly enclosed by
/// a `Function` symbol's range in the same file.
#[must_use]
pub fn filter_function_local_variables(symbols: &[SymbolInput]) -> Vec<SymbolInput> {
  let mut fn_names: HashSet<&str> = HashSet::new();
  let mut fn_ranges: Vec<((u32, u32), (u32, u32))> = Vec::new();
  for sym in symbols {
    if sym.kind == NodeKind::Function {
      fn_names.insert(sym.name.as_str());
      fn_ranges.push(((sym.start_line, sym.start_col), (sym.end_line, sym.end_col)));
    }
  }
  fn_ranges.sort_unstable_by_key(|&(start, _)| start);
  let mut prefix_max_end: Vec<(u32, u32)> = Vec::with_capacity(fn_ranges.len());
  let mut running_max = (0u32, 0u32);
  for &(_, end) in &fn_ranges {
    if end > running_max {
      running_max = end;
    }
    prefix_max_end.push(running_max);
  }
  let mut kept = Vec::with_capacity(symbols.len());
  for sym in symbols {
    if sym.kind == NodeKind::Variable {
      if sym.container.as_deref().is_some_and(|c| fn_names.contains(c)) {
        continue;
      }
      let start = (sym.start_line, sym.start_col);
      let end = (sym.end_line, sym.end_col);
      let j = fn_ranges.partition_point(|&(fs, _)| fs < start);
      let k = fn_ranges[j..].partition_point(|&(fs, _)| fs == start) + j;
      let strictly_enclosed = (j > 0 && prefix_max_end[j - 1] >= end)
        || (k > j && prefix_max_end[k - 1] > end);
      if strictly_enclosed {
        continue;
      }
    }
    kept.push(sym.clone());
  }
  kept
}

type EdgeDedupKey = (NodeId, NodeId, u8, NodeId);

#[derive(Clone, Debug, Default)]
pub(crate) struct FileSymbolIndex {
  /// Live symbol IDs in this file sorted by `(start_line, start_col, id)`.
  by_start: Vec<NodeId>,
  /// Implicit midpoint-split augmented interval-tree `max_end` parallel to `by_start`.
  /// At `mid = lo + (hi - lo) / 2`, stores max `(end_line, end_col)` over `by_start[lo..hi]`.
  subtree_max_end: Vec<(u32, u32)>,
  /// Live symbol IDs in this file sorted by `(name, start_line, id)`.
  by_name: Vec<NodeId>,
}

#[inline]
fn enclosing_rank(node: &Node, nid: NodeId) -> (u32, u32, u8, NodeId) {
  let span_lines = node.end_line.saturating_sub(node.start_line);
  let span_cols = if span_lines == 0 {
    node.end_col.saturating_sub(node.start_col)
  } else {
    u32::MAX
  };
  let kind_rank = u8::from(node.kind != NodeKind::Function);
  (span_lines, span_cols, kind_rank, nid)
}

fn build_subtree_max_end(
  nodes: &[Node],
  by_start: &[NodeId],
  out: &mut [(u32, u32)],
  lo: usize,
  hi: usize,
) -> (u32, u32) {
  if lo >= hi {
    return (0, 0);
  }
  let mid = lo + (hi - lo) / 2;
  let n = &nodes[by_start[mid].0 as usize];
  let mut max_end = (n.end_line, n.end_col);
  if lo < mid {
    max_end = max_end.max(build_subtree_max_end(nodes, by_start, out, lo, mid));
  }
  if mid + 1 < hi {
    max_end = max_end.max(build_subtree_max_end(nodes, by_start, out, mid + 1, hi));
  }
  out[mid] = max_end;
  max_end
}

#[derive(Clone, Debug, Default)]
pub struct CodeGraph {
  pub(crate) strings: Vec<String>,
  pub(crate) str_intern: HashMap<String, StrId>,
  pub(crate) nodes: Vec<Node>,
  pub(crate) node_alive: Vec<bool>,
  pub(crate) edges: Vec<Edge>,
  pub(crate) edge_alive: Vec<bool>,
  pub(crate) out_edges: Vec<Vec<EdgeId>>,
  pub(crate) in_edges: Vec<Vec<EdgeId>>,
  pub(crate) edges_by_site_file: HashMap<NodeId, Vec<EdgeId>>,
  pub(crate) edge_dedup: Option<HashMap<EdgeDedupKey, EdgeId>>,
  pub(crate) file_by_path: BTreeMap<String, NodeId>,
  pub(crate) files: BTreeMap<NodeId, FileMeta>,
  pub(crate) symbols_by_name: HashMap<StrId, Vec<NodeId>>,
  pub(crate) symbols_by_file: HashMap<NodeId, Vec<NodeId>>,
  pub(crate) file_sym_indexes: HashMap<NodeId, FileSymbolIndex>,
  live_node_count: usize,
  live_edge_count: usize,
  tombstone_nodes: usize,
  tombstone_edges: usize,
}

impl CodeGraph {
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  #[must_use]
  pub const fn node_count(&self) -> usize {
    self.live_node_count
  }

  #[must_use]
  pub const fn edge_count(&self) -> usize {
    self.live_edge_count
  }

  #[must_use]
  pub fn file_count(&self) -> usize {
    self.files.len()
  }

  #[must_use]
  pub fn string_count(&self) -> usize {
    self.strings.len()
  }

  #[must_use]
  pub const fn has_tombstones(&self) -> bool {
    self.tombstone_nodes > 0 || self.tombstone_edges > 0
  }

  /// Drops write-only and lazy lookup caches to reduce RSS for read-only snapshots.
  /// They are lazily rebuilt on demand by mutations or `ensure_file_symbol_index`.
  pub fn shrink_for_read_only(&mut self) {
    self.edge_dedup = None;
    drop(std::mem::take(&mut self.file_sym_indexes));
  }

  /// Returns `true` when the edge deduplication map is currently materialized.
  #[must_use]
  pub const fn has_edge_dedup(&self) -> bool {
    self.edge_dedup.is_some()
  }

  /// Estimates resident heap bytes owned by this graph for cache budgeting.
  #[must_use]
  pub fn estimated_heap_bytes(&self) -> usize {
    let vec_vec_bytes = |outer: &[Vec<EdgeId>]| -> usize {
      let inner: usize = outer.iter().fold(0usize, |acc, v| {
        acc.saturating_add(v.capacity().saturating_mul(size_of::<EdgeId>()))
      });
      outer.len().saturating_mul(size_of::<Vec<EdgeId>>()).saturating_add(inner)
    };
    let map_vec_bytes = |m: &HashMap<NodeId, Vec<NodeId>>| -> usize {
      let inner: usize = m.values().fold(0usize, |acc, v| {
        acc.saturating_add(v.capacity().saturating_mul(size_of::<NodeId>()))
      });
      m.capacity()
        .saturating_mul(size_of::<NodeId>().saturating_add(size_of::<Vec<NodeId>>()).saturating_add(8))
        .saturating_add(inner)
    };

    let str_vec_data: usize = self.strings.iter().fold(0usize, |acc, s| acc.saturating_add(s.capacity()));
    let str_intern_keys: usize = self.str_intern.keys().fold(0usize, |acc, k| acc.saturating_add(k.capacity()));
    let file_path_keys: usize = self.file_by_path.keys().fold(0usize, |acc, k| acc.saturating_add(k.capacity()));

    let mut total = self.strings.capacity().saturating_mul(size_of::<String>()).saturating_add(str_vec_data);
    total = total.saturating_add(
      self
        .str_intern
        .capacity()
        .saturating_mul(size_of::<String>().saturating_add(size_of::<StrId>()).saturating_add(8))
        .saturating_add(str_intern_keys),
    );
    total = total.saturating_add(self.nodes.capacity().saturating_mul(size_of::<Node>()));
    total = total.saturating_add(self.node_alive.capacity().saturating_mul(size_of::<bool>()));
    total = total.saturating_add(self.edges.capacity().saturating_mul(size_of::<Edge>()));
    total = total.saturating_add(self.edge_alive.capacity().saturating_mul(size_of::<bool>()));
    total = total.saturating_add(vec_vec_bytes(&self.out_edges));
    total = total.saturating_add(vec_vec_bytes(&self.in_edges));
    let site_inner: usize = self.edges_by_site_file.values().fold(0usize, |acc, v| {
      acc.saturating_add(v.capacity().saturating_mul(size_of::<EdgeId>()))
    });
    total = total.saturating_add(
      self
        .edges_by_site_file
        .capacity()
        .saturating_mul(size_of::<NodeId>().saturating_add(size_of::<Vec<EdgeId>>()).saturating_add(8))
        .saturating_add(site_inner),
    );
    if let Some(ref dedup) = self.edge_dedup {
      total = total.saturating_add(
        dedup
          .capacity()
          .saturating_mul(size_of::<EdgeDedupKey>().saturating_add(size_of::<EdgeId>()).saturating_add(8)),
      );
    }
    total = total.saturating_add(
      self
        .file_by_path
        .len()
        .saturating_mul(size_of::<String>().saturating_add(size_of::<NodeId>()).saturating_add(16))
        .saturating_add(file_path_keys),
    );
    total = total.saturating_add(
      self
        .files
        .len()
        .saturating_mul(size_of::<NodeId>().saturating_add(size_of::<FileMeta>()).saturating_add(16)),
    );
    let sym_name_inner: usize = self.symbols_by_name.values().fold(0usize, |acc, v| {
      acc.saturating_add(v.capacity().saturating_mul(size_of::<NodeId>()))
    });
    total = total.saturating_add(
      self
        .symbols_by_name
        .capacity()
        .saturating_mul(size_of::<StrId>().saturating_add(size_of::<Vec<NodeId>>()).saturating_add(8))
        .saturating_add(sym_name_inner),
    );
    total = total.saturating_add(map_vec_bytes(&self.symbols_by_file));
    let sym_idx_inner: usize = self.file_sym_indexes.values().fold(0usize, |acc, idx| {
      acc
        .saturating_add(idx.by_start.capacity().saturating_mul(size_of::<NodeId>()))
        .saturating_add(idx.subtree_max_end.capacity().saturating_mul(size_of::<(u32, u32)>()))
        .saturating_add(idx.by_name.capacity().saturating_mul(size_of::<NodeId>()))
    });
    total = total.saturating_add(
      self
        .file_sym_indexes
        .capacity()
        .saturating_mul(size_of::<NodeId>().saturating_add(size_of::<FileSymbolIndex>()).saturating_add(8))
        .saturating_add(sym_idx_inner),
    );
    total
  }

  fn ensure_edge_dedup(&mut self) {
    if self.edge_dedup.is_some() {
      return;
    }
    let mut map = HashMap::with_capacity(self.live_edge_count);
    for (idx, edge) in self.edges.iter().enumerate() {
      if !self.edge_alive[idx] {
        continue;
      }
      let Ok(id_u32) = u32::try_from(idx) else {
        break;
      };
      map.insert(
        (edge.from, edge.to, edge.kind.discriminant(), edge.site_file),
        EdgeId(id_u32),
      );
    }
    self.edge_dedup = Some(map);
  }

  #[must_use]
  pub fn str_of(&self, id: StrId) -> &str {
    self.strings.get(id.0 as usize).map_or("", String::as_str)
  }

  #[must_use]
  pub fn node(&self, id: NodeId) -> Option<&Node> {
    let idx = id.0 as usize;
    (*self.node_alive.get(idx)?).then_some(self.nodes.get(idx)?)
  }

  #[must_use]
  pub fn edge(&self, id: EdgeId) -> Option<&Edge> {
    let idx = id.0 as usize;
    (*self.edge_alive.get(idx)?).then_some(self.edges.get(idx)?)
  }

  #[must_use]
  pub fn file_meta(&self, file_id: NodeId) -> Option<&FileMeta> {
    self.files.get(&file_id)
  }

  #[must_use]
  pub fn file_id_by_path(&self, rel_path: &str) -> Option<NodeId> {
    self.file_by_path.get(rel_path).copied()
  }

  #[must_use]
  pub fn file_rel_path(&self, file_id: NodeId) -> &str {
    self
      .node(file_id)
      .filter(|n| n.kind == NodeKind::File)
      .map_or("", |n| self.str_of(n.name))
  }

  pub fn files_iter(&self) -> impl Iterator<Item = &FileMeta> {
    self.files.values()
  }

  pub fn live_nodes(&self) -> impl Iterator<Item = &Node> {
    self
      .nodes
      .iter()
      .zip(self.node_alive.iter())
      .filter_map(|(n, &alive)| alive.then_some(n))
  }

  pub fn live_edges(&self) -> impl Iterator<Item = (EdgeId, &Edge)> {
    self
      .edges
      .iter()
      .enumerate()
      .zip(self.edge_alive.iter())
      .filter_map(|((idx, e), &alive)| {
        if !alive {
          return None;
        }
        let id = u32::try_from(idx).ok().map(EdgeId)?;
        Some((id, e))
      })
  }

  pub fn out_edges_of(&self, id: NodeId) -> impl Iterator<Item = (EdgeId, &Edge)> {
    self
      .out_edges
      .get(id.0 as usize)
      .into_iter()
      .flat_map(|list| list.iter().copied())
      .filter_map(|eid| self.edge(eid).map(|e| (eid, e)))
  }

  pub fn in_edges_of(&self, id: NodeId) -> impl Iterator<Item = (EdgeId, &Edge)> {
    self
      .in_edges
      .get(id.0 as usize)
      .into_iter()
      .flat_map(|list| list.iter().copied())
      .filter_map(|eid| self.edge(eid).map(|e| (eid, e)))
  }

  pub fn symbols_in_file(&self, file_id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
    self
      .symbols_by_file
      .get(&file_id)
      .into_iter()
      .flat_map(|list| list.iter().copied())
      .filter(|&nid| self.node(nid).is_some())
  }

  #[must_use]
  pub fn symbols_named(&self, name: &str) -> Vec<NodeId> {
    let Some(&sid) = self.str_intern.get(name) else {
      return Vec::new();
    };
    let Some(list) = self.symbols_by_name.get(&sid) else {
      return Vec::new();
    };
    list.iter().copied().filter(|&nid| self.node(nid).is_some()).collect()
  }

  pub fn set_file_hydrated(&mut self, file_id: NodeId, hydrated: bool) {
    if let Some(meta) = self.files.get_mut(&file_id) {
      meta.edges_hydrated = hydrated;
    }
  }

  /// Interns a UTF-8 string enforcing `MAX_STRING_BYTES` and `MAX_STRINGS`.
  ///
  /// # Errors
  /// Returns [`GraphError::LimitExceeded`] when string length or table capacity exceeds hard caps.
  pub fn try_intern_str(&mut self, s: &str) -> Result<StrId, GraphError> {
    if s.len() > MAX_STRING_BYTES {
      return Err(GraphError::LimitExceeded("MAX_STRING_BYTES"));
    }
    if let Some(&id) = self.str_intern.get(s) {
      return Ok(id);
    }
    if self.strings.len() >= MAX_STRINGS {
      return Err(GraphError::LimitExceeded("MAX_STRINGS"));
    }
    let id_u32 = u32::try_from(self.strings.len()).map_err(|_| GraphError::LimitExceeded("MAX_STRINGS"))?;
    let id = StrId(id_u32);
    let owned = s.to_owned();
    self.strings.push(owned.clone());
    self.str_intern.insert(owned, id);
    Ok(id)
  }

  /// Adds a `NodeKind::File` node and its [`FileMeta`] record.
  ///
  /// # Errors
  /// Returns [`GraphError`] on invalid path, duplicate path, or arena cap exhaustion.
  pub fn add_file(
    &mut self,
    rel_path: &str,
    content_sha256: [u8; 32],
    lang: &str,
    edges_hydrated: bool,
  ) -> Result<NodeId, GraphError> {
    if !is_valid_rel_path(rel_path) {
      return Err(GraphError::InvalidPath(rel_path.to_owned()));
    }
    if self.file_by_path.contains_key(rel_path) {
      return Err(GraphError::DuplicateEntry("file rel_path"));
    }
    if self.files.len() >= MAX_FILES {
      return Err(GraphError::LimitExceeded("MAX_FILES"));
    }
    if self.nodes.len() >= MAX_NODES {
      return Err(GraphError::LimitExceeded("MAX_NODES"));
    }
    let name = self.try_intern_str(rel_path)?;
    let lang_id = self.try_intern_str(lang)?;
    let id_u32 = u32::try_from(self.nodes.len()).map_err(|_| GraphError::LimitExceeded("MAX_NODES"))?;
    let id = NodeId(id_u32);
    self.nodes.push(Node {
      id,
      kind: NodeKind::File,
      name,
      file: id,
      container: None,
      start_line: 0,
      start_col: 0,
      end_line: 0,
      end_col: 0,
      lang: lang_id,
    });
    self.node_alive.push(true);
    self.out_edges.push(Vec::new());
    self.in_edges.push(Vec::new());
    self.live_node_count += 1;
    self.file_by_path.insert(rel_path.to_owned(), id);
    self.files.insert(
      id,
      FileMeta {
        node_id: id,
        rel_path: name,
        content_sha256,
        edges_hydrated,
      },
    );
    Ok(id)
  }

  /// Adds a non-`File` symbol owned by `file_id` and emits the `(file_id -> sym, Defines, site_file = file_id)` edge.
  ///
  /// # Errors
  /// Returns [`GraphError`] if `file_id` is not a live `File` node, `input.kind == File`, or limits are hit.
  pub fn add_symbol(&mut self, file_id: NodeId, input: &SymbolInput) -> Result<NodeId, GraphError> {
    if input.kind == NodeKind::File {
      return Err(GraphError::Invariant("add_symbol cannot create File node"));
    }
    if !self.files.contains_key(&file_id) {
      return Err(GraphError::InvalidId("symbol owning file_id"));
    }
    if self.nodes.len() >= MAX_NODES {
      return Err(GraphError::LimitExceeded("MAX_NODES"));
    }
    let name_id = self.try_intern_str(&input.name)?;
    let container_id = match input.container.as_deref() {
      Some(c) if !c.is_empty() => Some(self.try_intern_str(c)?),
      _ => None,
    };
    let lang_id = self.try_intern_str(&input.lang)?;
    let start_line = input.start_line.max(1);
    let start_col = input.start_col.max(1);
    let end_line = input.end_line.max(start_line);
    let end_col = if end_line == start_line {
      input.end_col.max(start_col)
    } else {
      input.end_col.max(1)
    };
    let id_u32 = u32::try_from(self.nodes.len()).map_err(|_| GraphError::LimitExceeded("MAX_NODES"))?;
    let sym_id = NodeId(id_u32);
    self.nodes.push(Node {
      id: sym_id,
      kind: input.kind,
      name: name_id,
      file: file_id,
      container: container_id,
      start_line,
      start_col,
      end_line,
      end_col,
      lang: lang_id,
    });
    self.node_alive.push(true);
    self.out_edges.push(Vec::new());
    self.in_edges.push(Vec::new());
    self.live_node_count += 1;
    self.symbols_by_name.entry(name_id).or_default().push(sym_id);
    self.symbols_by_file.entry(file_id).or_default().push(sym_id);
    self.file_sym_indexes.remove(&file_id);
    self.add_edge(file_id, sym_id, EdgeKind::Defines, file_id)?;
    Ok(sym_id)
  }

  /// Adds or merges an edge keyed by `(from, to, kind_discriminant, site_file)`.
  ///
  /// Merging sets `site_count = existing.max(observed).max(1)`.
  ///
  /// # Errors
  /// Returns [`GraphError`] if endpoints or `site_file` are invalid, `site_count == 0`, or `MAX_EDGES` is exceeded.
  pub fn add_edge(
    &mut self,
    from: NodeId,
    to: NodeId,
    kind: EdgeKind,
    site_file: NodeId,
  ) -> Result<EdgeId, GraphError> {
    if self.node(from).is_none() {
      return Err(GraphError::InvalidId("edge.from"));
    }
    if self.node(to).is_none() {
      return Err(GraphError::InvalidId("edge.to"));
    }
    if !self.files.contains_key(&site_file) {
      return Err(GraphError::InvalidId("edge.site_file must be a live File node"));
    }
    if kind.site_count() == 0 {
      return Err(GraphError::Invariant("edge site_count must be >= 1"));
    }
    self.ensure_edge_dedup();
    let key = (from, to, kind.discriminant(), site_file);
    if let Some(&existing_id) = self.edge_dedup.as_ref().and_then(|m| m.get(&key)) {
      if let Some(edge) = self.edges.get_mut(existing_id.0 as usize) {
        edge.kind = match (edge.kind, kind) {
          (EdgeKind::Calls { site_count: old }, EdgeKind::Calls { site_count: obs }) => {
            EdgeKind::Calls { site_count: old.max(obs).max(1) }
          }
          (EdgeKind::References { site_count: old }, EdgeKind::References { site_count: obs }) => {
            EdgeKind::References { site_count: old.max(obs).max(1) }
          }
          _ => EdgeKind::Defines,
        };
      }
      return Ok(existing_id);
    }
    if self.edges.len() >= MAX_EDGES {
      return Err(GraphError::LimitExceeded("MAX_EDGES"));
    }
    let id_u32 = u32::try_from(self.edges.len()).map_err(|_| GraphError::LimitExceeded("MAX_EDGES"))?;
    let eid = EdgeId(id_u32);
    self.edges.push(Edge { from, to, kind, site_file });
    self.edge_alive.push(true);
    self.out_edges[from.0 as usize].push(eid);
    self.in_edges[to.0 as usize].push(eid);
    self.edges_by_site_file.entry(site_file).or_default().push(eid);
    if let Some(dedup) = self.edge_dedup.as_mut() {
      dedup.insert(key, eid);
    }
    self.live_edge_count += 1;
    Ok(eid)
  }

  /// Soundly invalidates file `file_id` and every node and edge touching it.
  ///
  /// For any removed edge whose `site_file != file_id`, marks `files[site_file].edges_hydrated = false`
  /// so referencing files re-hydrate against any recreated symbols.
  pub fn invalidate_file(&mut self, file_id: NodeId) -> bool {
    let Some(meta) = self.files.remove(&file_id) else {
      return false;
    };
    self.ensure_edge_dedup();
    let rel_path = self.str_of(meta.rel_path).to_owned();
    self.file_by_path.remove(&rel_path);

    self.file_sym_indexes.remove(&file_id);
    let mut file_nodes = self.symbols_by_file.remove(&file_id).unwrap_or_default();
    file_nodes.push(file_id);

    let mut edges_to_remove: HashSet<EdgeId> = HashSet::new();
    if let Some(site_edges) = self.edges_by_site_file.remove(&file_id) {
      edges_to_remove.extend(site_edges);
    }
    for &nid in &file_nodes {
      let idx = nid.0 as usize;
      if let Some(outs) = self.out_edges.get(idx) {
        edges_to_remove.extend(outs.iter().copied());
      }
      if let Some(ins) = self.in_edges.get(idx) {
        edges_to_remove.extend(ins.iter().copied());
      }
    }

    for eid in edges_to_remove {
      let idx = eid.0 as usize;
      let Some(alive) = self.edge_alive.get_mut(idx) else {
        continue;
      };
      if !*alive {
        continue;
      }
      *alive = false;
      self.live_edge_count = self.live_edge_count.saturating_sub(1);
      self.tombstone_edges += 1;
      let edge = &self.edges[idx];
      let key = (edge.from, edge.to, edge.kind.discriminant(), edge.site_file);
      if let Some(dedup) = self.edge_dedup.as_mut() {
        dedup.remove(&key);
      }
      if edge.site_file != file_id
        && let Some(other_meta) = self.files.get_mut(&edge.site_file)
      {
        other_meta.edges_hydrated = false;
      }
    }

    for nid in file_nodes {
      let idx = nid.0 as usize;
      if let Some(alive) = self.node_alive.get_mut(idx)
        && *alive
      {
        *alive = false;
        self.live_node_count = self.live_node_count.saturating_sub(1);
        self.tombstone_nodes += 1;
      }
    }
    true
  }

  /// Builds the per-file sorted interval and name lookup index for `file_id` if not already cached.
  pub fn ensure_file_symbol_index(&mut self, file_id: NodeId) {
    if self.file_sym_indexes.contains_key(&file_id) {
      return;
    }
    let Some(raw) = self.symbols_by_file.get(&file_id) else {
      return;
    };
    let mut by_start: Vec<NodeId> = raw
      .iter()
      .copied()
      .filter(|&nid| self.node(nid).is_some())
      .collect();
    if by_start.is_empty() {
      return;
    }
    let nodes = &self.nodes;
    by_start.sort_unstable_by_key(|&nid| {
      let n = &nodes[nid.0 as usize];
      (n.start_line, n.start_col, nid)
    });
    let mut subtree_max_end = vec![(0u32, 0u32); by_start.len()];
    let _ = build_subtree_max_end(nodes, &by_start, &mut subtree_max_end, 0, by_start.len());
    let mut by_name = by_start.clone();
    by_name.sort_unstable_by_key(|&nid| {
      let n = &nodes[nid.0 as usize];
      (n.name, n.start_line, nid)
    });
    self.file_sym_indexes.insert(
      file_id,
      FileSymbolIndex { by_start, subtree_max_end, by_name },
    );
  }

  /// Finds the smallest live symbol in `file_id` enclosing 1-based `(line, col)`.
  #[must_use]
  pub fn enclosing_symbol(&self, file_id: NodeId, line: u32, col: u32) -> Option<NodeId> {
    let pos = (line, col);
    if let Some(idx) = self.file_sym_indexes.get(&file_id) {
      return self.query_enclosing_indexed(idx, pos);
    }
    let mut best: Option<(u32, u32, u8, NodeId)> = None;
    for nid in self.symbols_in_file(file_id) {
      let Some(node) = self.node(nid) else {
        continue;
      };
      let start = (node.start_line, node.start_col);
      let end = (node.end_line, node.end_col);
      if start <= pos && pos <= end {
        let cand = enclosing_rank(node, nid);
        if best.is_none_or(|b| cand < b) {
          best = Some(cand);
        }
      }
    }
    best.map(|(_, _, _, nid)| nid)
  }

  fn query_enclosing_indexed(&self, idx: &FileSymbolIndex, pos: (u32, u32)) -> Option<NodeId> {
    if idx.by_start.is_empty() {
      return None;
    }
    let mut best: Option<(u32, u32, u8, NodeId)> = None;
    let mut stack = [(0usize, 0usize); 64];
    stack[0] = (0, idx.by_start.len());
    let mut sp = 1usize;
    while sp > 0 {
      sp -= 1;
      let (lo, hi) = stack[sp];
      if lo >= hi {
        continue;
      }
      let mid = lo + (hi - lo) / 2;
      if idx.subtree_max_end.get(mid).is_none_or(|&m| m < pos) {
        continue;
      }
      let nid = idx.by_start[mid];
      if let Some(node) = self.node(nid) {
        let start = (node.start_line, node.start_col);
        let end = (node.end_line, node.end_col);
        if start <= pos {
          if pos <= end {
            let cand = enclosing_rank(node, nid);
            if best.is_none_or(|b| cand < b) {
              best = Some(cand);
            }
          }
          if mid + 1 < hi && sp < stack.len() {
            stack[sp] = (mid + 1, hi);
            sp += 1;
          }
        }
      }
      if lo < mid && sp < stack.len() {
        stack[sp] = (lo, mid);
        sp += 1;
      }
    }
    best.map(|(_, _, _, nid)| nid)
  }

  /// Finds the best matching symbol inside `file_id` by exact name, preferring closest `start_line`.
  #[must_use]
  pub fn find_symbol_in_file(&self, file_id: NodeId, name: &str, approx_line: u32) -> Option<NodeId> {
    if let Some(idx) = self.file_sym_indexes.get(&file_id) {
      return self.query_find_symbol_indexed(idx, name, approx_line);
    }
    let mut best: Option<(u32, NodeId)> = None;
    for nid in self.symbols_in_file(file_id) {
      let Some(node) = self.node(nid) else {
        continue;
      };
      if self.str_of(node.name) == name {
        let dist = node.start_line.abs_diff(approx_line);
        let cand = (dist, nid);
        if best.is_none_or(|b| cand < b) {
          best = Some(cand);
        }
      }
    }
    best.map(|(_, nid)| nid)
  }

  fn query_find_symbol_indexed(
    &self,
    idx: &FileSymbolIndex,
    name: &str,
    approx_line: u32,
  ) -> Option<NodeId> {
    let &name_id = self.str_intern.get(name)?;
    let by_name = &idx.by_name;
    let first = by_name.partition_point(|&nid| {
      self.nodes.get(nid.0 as usize).is_some_and(|n| n.name < name_id)
    });
    if first >= by_name.len()
      || self.nodes.get(by_name[first].0 as usize).is_none_or(|n| n.name != name_id)
    {
      return None;
    }
    let end = first
      + by_name[first..].partition_point(|&nid| {
        self.nodes.get(nid.0 as usize).is_some_and(|n| n.name == name_id)
      });
    let bucket = &by_name[first..end];
    let pos = bucket.partition_point(|&nid| {
      self.nodes.get(nid.0 as usize).is_some_and(|n| n.start_line < approx_line)
    });

    let mut best: Option<(u32, NodeId)> = None;
    let mut consider = |nid: NodeId| {
      if let Some(node) = self.node(nid) {
        let cand = (node.start_line.abs_diff(approx_line), nid);
        if best.is_none_or(|b| cand < b) {
          best = Some(cand);
        }
      }
    };
    if let Some(&nid) = bucket.get(pos)
      && let Some(target_line) = self.nodes.get(nid.0 as usize).map(|n| n.start_line)
    {
      let mut i = pos;
      while let Some(&cur) = bucket.get(i) {
        if self.nodes.get(cur.0 as usize).is_none_or(|n| n.start_line != target_line) {
          break;
        }
        consider(cur);
        i += 1;
      }
    }
    if pos > 0
      && let Some(target_line) = self.nodes.get(bucket[pos - 1].0 as usize).map(|n| n.start_line)
    {
      let mut i = pos;
      while i > 0 {
        i -= 1;
        let cur = bucket[i];
        if self.nodes.get(cur.0 as usize).is_none_or(|n| n.start_line != target_line) {
          break;
        }
        consider(cur);
      }
    }
    best.map(|(_, nid)| nid)
  }

  /// Compacts live strings, live nodes, and live edges densely into `0..len` in deterministic order
  /// and rebuilds all in-memory indexes.
  pub fn compact(&mut self) {
    // Release old index maps before allocating compacted tables to cut peak RSS.
    drop(std::mem::take(&mut self.out_edges));
    drop(std::mem::take(&mut self.in_edges));
    drop(std::mem::take(&mut self.edges_by_site_file));
    self.edge_dedup = None;
    drop(std::mem::take(&mut self.symbols_by_name));
    drop(std::mem::take(&mut self.symbols_by_file));
    drop(std::mem::take(&mut self.file_sym_indexes));
    drop(std::mem::take(&mut self.str_intern));
    drop(std::mem::take(&mut self.file_by_path));

    let mut node_remap: Vec<Option<NodeId>> = vec![None; self.nodes.len()];
    let mut new_strings: Vec<String> = Vec::new();
    let mut new_str_intern: HashMap<String, StrId> = HashMap::new();
    let intern_into = |s: &str, strs: &mut Vec<String>, map: &mut HashMap<String, StrId>| -> StrId {
      if let Some(&id) = map.get(s) {
        return id;
      }
      let id = StrId(u32::try_from(strs.len()).unwrap_or(u32::MAX));
      let owned = s.to_owned();
      strs.push(owned.clone());
      map.insert(owned, id);
      id
    };

    let mut new_nodes: Vec<Node> = Vec::with_capacity(self.live_node_count);
    for (old_idx, (node, &alive)) in self.nodes.iter().zip(self.node_alive.iter()).enumerate() {
      if !alive {
        continue;
      }
      let new_id = NodeId(u32::try_from(new_nodes.len()).unwrap_or(u32::MAX));
      node_remap[old_idx] = Some(new_id);
      let name = intern_into(self.str_of(node.name), &mut new_strings, &mut new_str_intern);
      let container = node
        .container
        .map(|c| intern_into(self.str_of(c), &mut new_strings, &mut new_str_intern));
      let lang = intern_into(self.str_of(node.lang), &mut new_strings, &mut new_str_intern);
      new_nodes.push(Node {
        id: new_id,
        kind: node.kind,
        name,
        file: node.file, // remapped below once all live nodes are assigned
        container,
        start_line: node.start_line,
        start_col: node.start_col,
        end_line: node.end_line,
        end_col: node.end_col,
        lang,
      });
    }
    for node in &mut new_nodes {
      if let Some(mapped) = node_remap.get(node.file.0 as usize).copied().flatten() {
        node.file = mapped;
      }
    }

    let mut new_files: BTreeMap<NodeId, FileMeta> = BTreeMap::new();
    let mut new_file_by_path: BTreeMap<String, NodeId> = BTreeMap::new();
    for (&old_fid, meta) in &self.files {
      let Some(new_fid) = node_remap.get(old_fid.0 as usize).copied().flatten() else {
        continue;
      };
      let rel_str = self.str_of(meta.rel_path);
      let new_rel = intern_into(rel_str, &mut new_strings, &mut new_str_intern);
      new_file_by_path.insert(rel_str.to_owned(), new_fid);
      new_files.insert(
        new_fid,
        FileMeta {
          node_id: new_fid,
          rel_path: new_rel,
          content_sha256: meta.content_sha256,
          edges_hydrated: meta.edges_hydrated,
        },
      );
    }

    let mut new_edges: Vec<Edge> = Vec::with_capacity(self.live_edge_count);
    for (edge, &alive) in self.edges.iter().zip(self.edge_alive.iter()) {
      if !alive {
        continue;
      }
      let (Some(from), Some(to), Some(site_file)) = (
        node_remap.get(edge.from.0 as usize).copied().flatten(),
        node_remap.get(edge.to.0 as usize).copied().flatten(),
        node_remap.get(edge.site_file.0 as usize).copied().flatten(),
      ) else {
        continue;
      };
      new_edges.push(Edge { from, to, kind: edge.kind, site_file });
    }

    self.strings = new_strings;
    self.str_intern = new_str_intern;
    self.live_node_count = new_nodes.len();
    self.live_edge_count = new_edges.len();
    self.node_alive = vec![true; new_nodes.len()];
    self.edge_alive = vec![true; new_edges.len()];
    self.nodes = new_nodes;
    self.edges = new_edges;
    self.files = new_files;
    self.file_by_path = new_file_by_path;
    self.tombstone_nodes = 0;
    self.tombstone_edges = 0;
    self.rebuild_indexes(true);
  }

  /// Reconstructs a validated [`CodeGraph`] from densely packed deserialized tables.
  ///
  /// # Errors
  /// Returns [`GraphError`] if any cross-table invariant or capacity cap is violated.
  #[allow(clippy::too_many_lines)]
  pub(crate) fn from_dense_tables(
    strings: Vec<String>,
    file_entries: Vec<FileMeta>,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
  ) -> Result<Self, GraphError> {
    if strings.len() > MAX_STRINGS {
      return Err(GraphError::LimitExceeded("MAX_STRINGS"));
    }
    if file_entries.len() > MAX_FILES {
      return Err(GraphError::LimitExceeded("MAX_FILES"));
    }
    if nodes.len() > MAX_NODES {
      return Err(GraphError::LimitExceeded("MAX_NODES"));
    }
    if edges.len() > MAX_EDGES {
      return Err(GraphError::LimitExceeded("MAX_EDGES"));
    }

    let str_count = strings.len();
    let node_count = nodes.len();
    let mut str_intern = HashMap::with_capacity(str_count);
    for (idx, s) in strings.iter().enumerate() {
      if s.len() > MAX_STRING_BYTES {
        return Err(GraphError::LimitExceeded("MAX_STRING_BYTES"));
      }
      let sid = StrId(u32::try_from(idx).map_err(|_| GraphError::LimitExceeded("MAX_STRINGS"))?);
      if str_intern.insert(s.clone(), sid).is_some() {
        return Err(GraphError::DuplicateEntry("string table"));
      }
    }

    let mut files: BTreeMap<NodeId, FileMeta> = BTreeMap::new();
    let mut file_by_path: BTreeMap<String, NodeId> = BTreeMap::new();
    for meta in file_entries {
      let nid = meta.node_id.0 as usize;
      if nid >= node_count {
        return Err(GraphError::InvalidId("file.node_id out of bounds"));
      }
      if (meta.rel_path.0 as usize) >= str_count {
        return Err(GraphError::InvalidId("file.rel_path out of bounds"));
      }
      let rel = strings[meta.rel_path.0 as usize].as_str();
      if !is_valid_rel_path(rel) {
        return Err(GraphError::InvalidPath(rel.to_owned()));
      }
      if files.contains_key(&meta.node_id) {
        return Err(GraphError::DuplicateEntry("file.node_id"));
      }
      if file_by_path.contains_key(rel) {
        return Err(GraphError::DuplicateEntry("file.rel_path"));
      }
      if nodes[nid].kind != NodeKind::File {
        return Err(GraphError::Invariant("file entry references non-File node"));
      }
      if nodes[nid].name != meta.rel_path {
        return Err(GraphError::Invariant("file node name does not match rel_path"));
      }
      file_by_path.insert(rel.to_owned(), meta.node_id);
      files.insert(meta.node_id, meta);
    }

    let mut file_node_count = 0usize;
    for (idx, node) in nodes.iter().enumerate() {
      let expected_id = NodeId(u32::try_from(idx).map_err(|_| GraphError::LimitExceeded("MAX_NODES"))?);
      if node.id != expected_id {
        return Err(GraphError::Invariant("node.id mismatch"));
      }
      if (node.name.0 as usize) >= str_count {
        return Err(GraphError::InvalidId("node.name out of bounds"));
      }
      if (node.file.0 as usize) >= node_count {
        return Err(GraphError::InvalidId("node.file out of bounds"));
      }
      if let Some(cid) = node.container
        && (cid.0 as usize) >= str_count
      {
        return Err(GraphError::InvalidId("node.container out of bounds"));
      }
      if (node.lang.0 as usize) >= str_count {
        return Err(GraphError::InvalidId("node.lang out of bounds"));
      }
      if node.kind == NodeKind::File {
        file_node_count += 1;
        if node.file != node.id
          || node.container.is_some()
          || node.start_line != 0
          || node.start_col != 0
          || node.end_line != 0
          || node.end_col != 0
        {
          return Err(GraphError::Invariant("invalid File node metadata"));
        }
        if !files.contains_key(&node.id) {
          return Err(GraphError::Invariant("File node missing FileMeta entry"));
        }
      } else {
        if nodes[node.file.0 as usize].kind != NodeKind::File {
          return Err(GraphError::Invariant("symbol node.file must reference a File node"));
        }
        if node.end_line < node.start_line
          || (node.end_line == node.start_line && node.end_col < node.start_col)
        {
          return Err(GraphError::Invariant("symbol range is inverted"));
        }
      }
    }
    if file_node_count != files.len() {
      return Err(GraphError::Invariant("file table count mismatch"));
    }

    let mut edge_dedup: HashSet<EdgeDedupKey> = HashSet::with_capacity(edges.len());
    for (idx, edge) in edges.iter().enumerate() {
      if (edge.from.0 as usize) >= node_count {
        return Err(GraphError::InvalidId("edge.from out of bounds"));
      }
      if (edge.to.0 as usize) >= node_count {
        return Err(GraphError::InvalidId("edge.to out of bounds"));
      }
      if (edge.site_file.0 as usize) >= node_count {
        return Err(GraphError::InvalidId("edge.site_file out of bounds"));
      }
      if nodes[edge.site_file.0 as usize].kind != NodeKind::File {
        return Err(GraphError::Invariant("edge.site_file must reference a File node"));
      }
      if edge.kind.site_count() == 0 {
        return Err(GraphError::Invariant("edge.site_count must be >= 1"));
      }
      let _ = u32::try_from(idx).map_err(|_| GraphError::LimitExceeded("MAX_EDGES"))?;
      let key = (edge.from, edge.to, edge.kind.discriminant(), edge.site_file);
      if !edge_dedup.insert(key) {
        return Err(GraphError::DuplicateEntry("edge dedup key"));
      }
    }
    // Drop validation-only edge_dedup before allocating index tables to cut peak load RSS.
    drop(edge_dedup);

    let mut graph = Self {
      strings,
      str_intern,
      live_node_count: node_count,
      live_edge_count: edges.len(),
      node_alive: vec![true; node_count],
      edge_alive: vec![true; edges.len()],
      nodes,
      edges,
      out_edges: Vec::new(),
      in_edges: Vec::new(),
      edges_by_site_file: HashMap::new(),
      edge_dedup: None,
      file_by_path,
      files,
      symbols_by_name: HashMap::new(),
      symbols_by_file: HashMap::new(),
      file_sym_indexes: HashMap::new(),
      tombstone_nodes: 0,
      tombstone_edges: 0,
    };
    graph.rebuild_indexes(false);
    Ok(graph)
  }

  fn rebuild_indexes(&mut self, rebuild_edge_dedup: bool) {
    self.edge_dedup = None;
    drop(std::mem::take(&mut self.out_edges));
    drop(std::mem::take(&mut self.in_edges));
    drop(std::mem::take(&mut self.edges_by_site_file));
    drop(std::mem::take(&mut self.symbols_by_name));
    drop(std::mem::take(&mut self.symbols_by_file));
    drop(std::mem::take(&mut self.file_sym_indexes));
    let n = self.nodes.len();
    self.out_edges = vec![Vec::new(); n];
    self.in_edges = vec![Vec::new(); n];
    let mut dedup_opt = if rebuild_edge_dedup {
      Some(HashMap::with_capacity(self.live_edge_count))
    } else {
      None
    };

    for (idx, node) in self.nodes.iter().enumerate() {
      if !self.node_alive[idx] {
        continue;
      }
      if node.kind != NodeKind::File {
        self.symbols_by_name.entry(node.name).or_default().push(node.id);
        self.symbols_by_file.entry(node.file).or_default().push(node.id);
      }
    }

    for (idx, edge) in self.edges.iter().enumerate() {
      if !self.edge_alive[idx] {
        continue;
      }
      let Ok(id_u32) = u32::try_from(idx) else {
        break;
      };
      let eid = EdgeId(id_u32);
      self.out_edges[edge.from.0 as usize].push(eid);
      self.in_edges[edge.to.0 as usize].push(eid);
      self.edges_by_site_file.entry(edge.site_file).or_default().push(eid);
      if let Some(ref mut dedup) = dedup_opt {
        dedup.insert((edge.from, edge.to, edge.kind.discriminant(), edge.site_file), eid);
      }
    }
    if rebuild_edge_dedup {
      self.edge_dedup = dedup_opt;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sym(kind: NodeKind, name: &str, container: Option<&str>, sl: u32, sc: u32, el: u32, ec: u32) -> SymbolInput {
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

  #[test]
  fn filters_function_local_variables_and_preserves_consts_and_fields() {
    let inputs = vec![
      sym(NodeKind::Variable, "TOP_CONST", None, 1, 1, 1, 20),
      sym(NodeKind::Type, "Cfg", None, 3, 1, 6, 1),
      sym(NodeKind::Variable, "field_a", Some("Cfg"), 4, 3, 4, 15),
      sym(NodeKind::Function, "run", None, 8, 1, 15, 1),
      sym(NodeKind::Variable, "local_by_container", Some("run"), 20, 1, 20, 10),
      sym(NodeKind::Variable, "local_by_range", None, 10, 5, 10, 18),
      sym(NodeKind::Variable, "local_ending_at_fn_end", None, 12, 5, 15, 1),
      sym(NodeKind::Type, "InnerType", None, 11, 5, 11, 20),
    ];
    let kept = filter_function_local_variables(&inputs);
    let names: Vec<&str> = kept.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["TOP_CONST", "Cfg", "field_a", "run", "InnerType"]);
  }

  #[test]
  fn invalidation_purges_site_file_edges_and_marks_referrers_dirty() -> Result<(), GraphError> {
    let mut g = CodeGraph::new();
    let file_a = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let file_b = g.add_file("src/b.rs", [2; 32], "rust", true)?;
    let file_c = g.add_file("src/c.rs", [3; 32], "rust", true)?;
    let fn_a = g.add_symbol(file_a, &sym(NodeKind::Function, "caller", None, 1, 1, 5, 1))?;
    let fn_b = g.add_symbol(file_b, &sym(NodeKind::Function, "target", None, 1, 1, 5, 1))?;
    let fn_c = g.add_symbol(file_c, &sym(NodeKind::Function, "other_caller", None, 1, 1, 5, 1))?;

    // Edge discovered via incomingCalls(target): site_file is file_a!
    g.add_edge(fn_a, fn_b, EdgeKind::Calls { site_count: 1 }, file_a)?;
    // Edge discovered via references(target) from file_c: site_file is file_c!
    g.add_edge(fn_c, fn_b, EdgeKind::References { site_count: 2 }, file_c)?;
    // Merge updates site_count using max
    g.add_edge(fn_c, fn_b, EdgeKind::References { site_count: 4 }, file_c)?;
    g.add_edge(fn_c, fn_b, EdgeKind::References { site_count: 1 }, file_c)?;
    let merged = g
      .out_edges_of(fn_c)
      .find(|(_, e)| e.to == fn_b)
      .map(|(_, e)| e.kind.site_count());
    assert_eq!(merged, Some(4));

    // Invalidate A: removes A -> B edge; C -> B stays intact and C stays hydrated.
    assert!(g.invalidate_file(file_a));
    assert_eq!(g.file_id_by_path("src/a.rs"), None);
    assert_eq!(g.in_edges_of(fn_b).filter(|(_, e)| e.kind != EdgeKind::Defines).count(), 1);
    assert!(g.file_meta(file_c).is_some_and(|m| m.edges_hydrated));

    // Invalidate B: removes C -> B edge and marks C unhydrated so it re-hydrates.
    assert!(g.invalidate_file(file_b));
    assert!(g.file_meta(file_c).is_some_and(|m| !m.edges_hydrated));
    assert_eq!(g.out_edges_of(fn_c).count(), 0);

    g.compact();
    assert_eq!(g.file_count(), 1);
    assert_eq!(g.node_count(), 2);
    assert_eq!(g.edge_count(), 1);
    assert!(!g.has_tombstones());
    Ok(())
  }

  #[test]
  fn rel_path_validation_rejects_traversal_and_secrets() {
    assert!(is_valid_rel_path("src/lib.rs"));
    assert!(is_valid_rel_path("a/b/c.py"));
    for bad in [
      "",
      "/abs/path.rs",
      "../escape.rs",
      "src/../lib.rs",
      "src/./lib.rs",
      "src//lib.rs",
      "src\\lib.rs",
      "C:/src/lib.rs",
      ".env",
      ".git/config",
      "src/.ssh/id_rsa",
      "src/foo\0.rs",
      "src/foo\u{202E}.rs",
      "src/lib.rs/",
      "CON.rs",
      "src/nul.txt",
      "src/com1.rs",
      "src/lpt9.rs",
      "src/file.rs.",
      "src/file.rs ",
    ] {
      assert!(!is_valid_rel_path(bad), "expected reject for {bad:?}");
    }
  }

  #[test]
  fn lazy_edge_dedup_drops_on_read_only_and_rebuilds_on_mutation() -> Result<(), GraphError> {
    let mut g = CodeGraph::new();
    let fa = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    let fb = g.add_file("src/b.rs", [2; 32], "rust", true)?;
    let sa = g.add_symbol(fa, &sym(NodeKind::Function, "a", None, 1, 1, 2, 1))?;
    let sb = g.add_symbol(fb, &sym(NodeKind::Function, "b", None, 1, 1, 2, 1))?;
    g.add_edge(sa, sb, EdgeKind::Calls { site_count: 2 }, fa)?;
    assert!(g.has_edge_dedup());
    let with_dedup = g.estimated_heap_bytes();

    // shrink_for_read_only drops edge_dedup and lowers estimated heap bytes.
    g.shrink_for_read_only();
    assert!(!g.has_edge_dedup());
    assert!(g.estimated_heap_bytes() < with_dedup);

    // 1. add_edge lazily rebuilds and merges duplicate edges instead of duplicating.
    g.add_edge(sa, sb, EdgeKind::Calls { site_count: 5 }, fa)?;
    assert!(g.has_edge_dedup());
    assert_eq!(g.edge_count(), 3); // 2 Defines + 1 merged Calls
    let merged = g
      .out_edges_of(sa)
      .find(|(_, e)| e.to == sb)
      .map(|(_, e)| e.kind.site_count());
    assert_eq!(merged, Some(5));

    // 2. compact lazily rebuilds.
    g.shrink_for_read_only();
    assert!(!g.has_edge_dedup());
    g.compact();
    assert!(g.has_edge_dedup());

    // 3. invalidate_file lazily rebuilds.
    g.shrink_for_read_only();
    assert!(!g.has_edge_dedup());
    assert!(g.invalidate_file(fa));
    assert!(g.has_edge_dedup());
    Ok(())
  }

  #[test]
  fn filter_function_local_variables_handles_ties_and_prefix_max() {
    let inputs = vec![
      // Outer function strictly encloses later same-end variable.
      sym(NodeKind::Function, "outer", None, 5, 1, 20, 10),
      // Inner function has identical start & end to `same_span_var`, but `outer` starts earlier!
      sym(NodeKind::Function, "exact_fn", None, 10, 1, 10, 20),
      sym(NodeKind::Variable, "enclosed_by_outer", None, 10, 1, 10, 20),
      // Separate equal-start functions: one matches `v_eq` exactly, one extends further.
      sym(NodeKind::Function, "tie_short", None, 30, 1, 30, 15),
      sym(NodeKind::Function, "tie_long", None, 30, 1, 35, 1),
      sym(NodeKind::Variable, "v_eq_strict_by_end", None, 30, 1, 30, 15),
      // Exact same range as the only enclosing function -> NOT strictly enclosed -> kept!
      sym(NodeKind::Function, "solo_fn", None, 50, 1, 50, 10),
      sym(NodeKind::Variable, "solo_same_span", None, 50, 1, 50, 10),
      // Sibling outside all ranges -> kept!
      sym(NodeKind::Variable, "outside", None, 60, 1, 60, 5),
      // Variable straddling end of earlier function -> kept!
      sym(NodeKind::Variable, "straddling", None, 15, 1, 21, 1),
    ];
    let kept = filter_function_local_variables(&inputs);
    let names: Vec<&str> = kept.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
      names,
      vec!["outer", "exact_fn", "tie_short", "tie_long", "solo_fn", "solo_same_span", "outside", "straddling"]
    );
  }

  #[test]
  fn indexed_enclosing_and_find_match_linear_on_nested_and_overlapping_symbols() -> Result<(), GraphError> {
    let mut g = CodeGraph::new();
    let f = g.add_file("src/nested.rs", [9; 32], "rust", true)?;
    let s_struct = g.add_symbol(f, &sym(NodeKind::Type, "Svc", None, 1, 1, 200, 1))?;
    let s_impl = g.add_symbol(f, &sym(NodeKind::Type, "Svc", None, 10, 1, 190, 1))?;
    let s_method = g.add_symbol(f, &sym(NodeKind::Function, "handle", Some("Svc"), 20, 3, 60, 3))?;
    let s_nested = g.add_symbol(f, &sym(NodeKind::Function, "helper", Some("handle"), 30, 5, 40, 5))?;
    // Identical range tie-break: Function must win over Type.
    let _s_tie_type = g.add_symbol(f, &sym(NodeKind::Type, "Tie", None, 70, 1, 80, 1))?;
    let s_tie_fn = g.add_symbol(f, &sym(NodeKind::Function, "tie", None, 70, 1, 80, 1))?;
    // Same-line span_cols tie-break.
    let s_line_outer = g.add_symbol(f, &sym(NodeKind::Function, "outer_line", None, 90, 1, 90, 40))?;
    let s_line_inner = g.add_symbol(f, &sym(NodeKind::Function, "inner_line", None, 90, 5, 90, 20))?;
    // Many disjoint sibling methods inside the outer `Svc` span.
    for i in 0..100u32 {
      let base = 100 + i;
      g.add_symbol(f, &sym(NodeKind::Function, "dup", Some("Svc"), base, 3, base, 25))?;
    }

    let queries = [
      (1, 1, Some(s_struct)),
      (12, 1, Some(s_impl)),
      (25, 4, Some(s_method)),
      (35, 6, Some(s_nested)),
      (75, 1, Some(s_tie_fn)),
      (90, 2, Some(s_line_outer)),
      (90, 10, Some(s_line_inner)),
      (201, 1, None),
    ];
    for (line, col, expected) in queries {
      assert_eq!(g.enclosing_symbol(f, line, col), expected, "linear ({line}, {col})");
    }
    let before_order: Vec<NodeId> = g.symbols_in_file(f).collect();
    g.ensure_file_symbol_index(f);
    assert!(g.file_sym_indexes.contains_key(&f));
    assert_eq!(g.symbols_in_file(f).collect::<Vec<_>>(), before_order);
    for (line, col, expected) in queries {
      assert_eq!(g.enclosing_symbol(f, line, col), expected, "indexed ({line}, {col})");
    }

    // find_symbol_in_file closest start_line and tie-breaking by NodeId.
    let first_dup = g.find_symbol_in_file(f, "dup", 150);
    g.shrink_for_read_only();
    assert!(!g.file_sym_indexes.contains_key(&f));
    g.ensure_file_symbol_index(f);
    assert_eq!(g.find_symbol_in_file(f, "dup", 150), first_dup);
    assert_eq!(g.find_symbol_in_file(f, "Svc", 5), Some(s_struct));
    assert_eq!(g.find_symbol_in_file(f, "Svc", 6), Some(s_impl));
    assert_eq!(g.find_symbol_in_file(f, "missing", 1), None);

    // Equal-distance tie breaks to smallest NodeId (s_struct at line 1 vs s_impl at line 10 for approx=5..6).
    let tie_sym = g.add_symbol(f, &sym(NodeKind::Function, "pair", None, 10, 1, 10, 5))?;
    assert!(!g.file_sym_indexes.contains_key(&f), "add_symbol must invalidate file index");
    let _tie_sym2 = g.add_symbol(f, &sym(NodeKind::Function, "pair", None, 14, 1, 14, 5))?;
    g.ensure_file_symbol_index(f);
    assert_eq!(g.find_symbol_in_file(f, "pair", 12), Some(tie_sym));

    // compact and invalidate_file drop the lazy index.
    g.compact();
    assert!(g.file_sym_indexes.is_empty());
    g.ensure_file_symbol_index(NodeId(0));
    assert!(g.invalidate_file(NodeId(0)));
    assert!(g.file_sym_indexes.is_empty());
    Ok(())
  }
}
