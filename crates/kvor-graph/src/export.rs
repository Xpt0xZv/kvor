//! Deterministic `mermaid`, `dot`, and `json` exporters with safe IDs, escaping, and node caps.

use crate::model::CodeGraph;
use crate::query::{ego, file_coupling, hotspots, impact};
use kvor_core::strip_control_and_bidi;
use kvor_json::{JsonValue, obj, to_json_string};
use std::collections::{BTreeMap, BinaryHeap};
use std::fmt::{self, Write as _};

pub const DEFAULT_MAX_EXPORT_NODES: usize = 150;
pub const MAX_EXPORT_NODES: usize = 2_000;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ExportFormat {
  #[default]
  Mermaid,
  Dot,
  Json,
}

impl ExportFormat {
  #[must_use]
  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "mermaid" => Some(Self::Mermaid),
      "dot" => Some(Self::Dot),
      "json" => Some(Self::Json),
      _ => None,
    }
  }

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Mermaid => "mermaid",
      Self::Dot => "dot",
      Self::Json => "json",
    }
  }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ExportMode {
  #[default]
  Coupling,
  Hotspots,
  Ego,
  Impact,
}

impl ExportMode {
  #[must_use]
  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "coupling" | "file_coupling" => Some(Self::Coupling),
      "hotspots" => Some(Self::Hotspots),
      "ego" => Some(Self::Ego),
      "impact" => Some(Self::Impact),
      _ => None,
    }
  }

  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Coupling => "coupling",
      Self::Hotspots => "hotspots",
      Self::Ego => "ego",
      Self::Impact => "impact",
    }
  }
}

#[derive(Clone, Debug)]
pub struct ExportOptions<'a> {
  pub format: ExportFormat,
  pub mode: ExportMode,
  pub symbol: Option<&'a str>,
  pub hops: u8,
  pub max_nodes: usize,
}

impl Default for ExportOptions<'_> {
  fn default() -> Self {
    Self {
      format: ExportFormat::Mermaid,
      mode: ExportMode::Coupling,
      symbol: None,
      hops: 2,
      max_nodes: DEFAULT_MAX_EXPORT_NODES,
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
  MissingSymbol(ExportMode),
}

impl fmt::Display for ExportError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::MissingSymbol(mode) => write!(f, "export mode `{}` requires `--symbol <name>`", mode.as_str()),
    }
  }
}

impl std::error::Error for ExportError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RenderNode {
  id: usize,
  label: String,
  kind: String,
  file: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RenderEdge {
  from: usize,
  to: usize,
  label: String,
  kind: String,
  weight: u64,
}

/// Strips control/bidi chars and escapes Mermaid flowchart label metacharacters in one pass.
#[must_use]
pub fn escape_mermaid_label(raw: &str) -> String {
  let cleaned = strip_control_and_bidi(raw);
  let mut out = String::with_capacity(cleaned.len());
  for ch in cleaned.chars() {
    match ch {
      '"' => out.push_str("#quot;"),
      '\\' => out.push_str("#92;"),
      '<' => out.push_str("#lt;"),
      '>' => out.push_str("#gt;"),
      '[' => out.push_str("#91;"),
      ']' => out.push_str("#93;"),
      '(' => out.push_str("#40;"),
      ')' => out.push_str("#41;"),
      '{' => out.push_str("#123;"),
      '}' => out.push_str("#125;"),
      '|' => out.push_str("#124;"),
      '#' => out.push_str("#35;"),
      '%' => out.push_str("#37;"),
      ';' => out.push_str("#59;"),
      '`' => out.push_str("#96;"),
      '\r' | '\n' | '\u{2028}' | '\u{2029}' => out.push(' '),
      _ => out.push(ch),
    }
  }
  out
}

/// Strips control/bidi chars and escapes Graphviz DOT quoted label metacharacters in one pass.
#[must_use]
pub fn escape_dot_label(raw: &str) -> String {
  let cleaned = strip_control_and_bidi(raw);
  let mut out = String::with_capacity(cleaned.len());
  for ch in cleaned.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '<' => out.push_str("\\<"),
      '>' => out.push_str("\\>"),
      '[' => out.push_str("&#91;"),
      ']' => out.push_str("&#93;"),
      '(' => out.push_str("&#40;"),
      ')' => out.push_str("&#41;"),
      '{' => out.push_str("\\{"),
      '}' => out.push_str("\\}"),
      '|' => out.push_str("\\|"),
      '#' => out.push_str("&#35;"),
      ';' => out.push_str("&#59;"),
      '\r' | '\n' | '\u{2028}' | '\u{2029}' => out.push(' '),
      _ => out.push(ch),
    }
  }
  out
}

fn build_coupling_render(graph: &CodeGraph, max_nodes: usize) -> (Vec<RenderNode>, Vec<RenderEdge>, bool) {
  let rows = file_coupling(graph, max_nodes.saturating_mul(8));
  let mut id_by_file: BTreeMap<String, usize> = BTreeMap::new();
  let mut nodes = Vec::new();
  let mut edges = Vec::new();
  let mut truncated = false;
  for row in rows {
    let from_present = id_by_file.contains_key(&row.from_file);
    let to_present = id_by_file.contains_key(&row.to_file);
    let need = usize::from(!from_present) + usize::from(!to_present && row.to_file != row.from_file);
    if nodes.len() + need > max_nodes {
      truncated = true;
      continue;
    }
    let from_id = *id_by_file.entry(row.from_file.clone()).or_insert_with(|| {
      let id = nodes.len();
      nodes.push(RenderNode {
        id,
        label: row.from_file.clone(),
        kind: "file".to_owned(),
        file: row.from_file.clone(),
      });
      id
    });
    let to_id = *id_by_file.entry(row.to_file.clone()).or_insert_with(|| {
      let id = nodes.len();
      nodes.push(RenderNode {
        id,
        label: row.to_file.clone(),
        kind: "file".to_owned(),
        file: row.to_file.clone(),
      });
      id
    });
    edges.push(RenderEdge {
      from: from_id,
      to: to_id,
      label: format!("{} sites", row.total_sites),
      kind: "coupling".to_owned(),
      weight: row.total_sites,
    });
  }
  (nodes, edges, truncated)
}

fn build_hotspots_render(graph: &CodeGraph, max_nodes: usize) -> (Vec<RenderNode>, Vec<RenderEdge>, bool) {
  let max_edges = crate::query::edge_cap_for_nodes(max_nodes);
  let all = hotspots(graph, max_nodes.saturating_add(1));
  let mut truncated = all.len() > max_nodes;
  let kept: Vec<_> = all.into_iter().take(max_nodes).collect();
  let mut id_by_node: BTreeMap<crate::model::NodeId, usize> = BTreeMap::new();
  let mut nodes = Vec::with_capacity(kept.len());
  for h in &kept {
    let id = nodes.len();
    id_by_node.insert(h.node.id, id);
    nodes.push(RenderNode {
      id,
      label: format!("{} ({})", h.node.name, h.node.file),
      kind: h.node.kind.to_owned(),
      file: h.node.file.clone(),
    });
  }
  let mut edges = Vec::new();
  let mut edge_truncated = false;
  for (from_id, h) in kept.iter().enumerate() {
    let remaining = max_edges.saturating_sub(edges.len());
    if remaining == 0 {
      if graph
        .out_edges_of(h.node.id)
        .any(|(_, e)| e.kind != crate::model::EdgeKind::Defines && id_by_node.contains_key(&e.to))
      {
        edge_truncated = true;
        break;
      }
      continue;
    }
    let mut node_heap: BinaryHeap<(usize, &'static str, u32)> = BinaryHeap::new();
    for (_, e) in graph.out_edges_of(h.node.id) {
      if e.kind == crate::model::EdgeKind::Defines {
        continue;
      }
      if let Some(&to_id) = id_by_node.get(&e.to) {
        let cand = (to_id, e.kind.as_str(), e.kind.site_count());
        if node_heap.len() < remaining {
          node_heap.push(cand);
        } else {
          edge_truncated = true;
          if node_heap.peek().is_some_and(|top| cand < *top) {
            let _ = node_heap.pop();
            node_heap.push(cand);
          }
        }
      }
    }
    for (to_id, kind, site_count) in node_heap.into_sorted_vec() {
      edges.push(RenderEdge {
        from: from_id,
        to: to_id,
        label: format!("{kind} ({site_count})"),
        kind: kind.to_owned(),
        weight: u64::from(site_count),
      });
    }
    if edge_truncated {
      break;
    }
  }
  truncated |= edge_truncated;
  (nodes, edges, truncated)
}

fn map_edge_summaries(
  id_by_node: &BTreeMap<crate::model::NodeId, usize>,
  edges: &[crate::query::EdgeSummary],
) -> Vec<RenderEdge> {
  edges
    .iter()
    .filter_map(|e| {
      Some(RenderEdge {
        from: *id_by_node.get(&e.from)?,
        to: *id_by_node.get(&e.to)?,
        label: format!("{} ({})", e.kind, e.site_count),
        kind: e.kind.to_owned(),
        weight: u64::from(e.site_count),
      })
    })
    .collect()
}

fn build_ego_render(
  graph: &CodeGraph,
  symbol: &str,
  hops: u8,
  max_nodes: usize,
) -> (Vec<RenderNode>, Vec<RenderEdge>, bool) {
  let res = ego(graph, symbol, hops, max_nodes);
  let mut id_by_node: BTreeMap<crate::model::NodeId, usize> = BTreeMap::new();
  let nodes: Vec<RenderNode> = res
    .nodes
    .iter()
    .enumerate()
    .map(|(id, n)| {
      id_by_node.insert(n.id, id);
      RenderNode {
        id,
        label: format!("{} ({})", n.name, n.file),
        kind: n.kind.to_owned(),
        file: n.file.clone(),
      }
    })
    .collect();
  let edges = map_edge_summaries(&id_by_node, &res.edges);
  (nodes, edges, res.truncated)
}

fn build_impact_render(
  graph: &CodeGraph,
  symbol: &str,
  hops: u8,
  max_nodes: usize,
) -> (Vec<RenderNode>, Vec<RenderEdge>, bool) {
  let res = impact(graph, symbol, hops, max_nodes);
  let mut id_by_node: BTreeMap<crate::model::NodeId, usize> = BTreeMap::new();
  let mut nodes = Vec::new();
  let mut combined: Vec<&crate::query::NodeSummary> = res
    .seeds
    .iter()
    .chain(res.impacted.iter().map(|i| &i.node))
    .collect();
  combined.sort_by(|a, b| {
    a.file
      .cmp(&b.file)
      .then_with(|| a.start_line.cmp(&b.start_line))
      .then_with(|| a.name.cmp(&b.name))
      .then_with(|| a.id.cmp(&b.id))
  });
  for n in combined {
    if id_by_node.contains_key(&n.id) {
      continue;
    }
    let id = nodes.len();
    id_by_node.insert(n.id, id);
    nodes.push(RenderNode {
      id,
      label: format!("{} ({})", n.name, n.file),
      kind: n.kind.to_owned(),
      file: n.file.clone(),
    });
  }
  let edges = map_edge_summaries(&id_by_node, &res.edges);
  (nodes, edges, res.truncated)
}

fn build_render_graph(
  graph: &CodeGraph,
  opts: &ExportOptions<'_>,
) -> Result<(Vec<RenderNode>, Vec<RenderEdge>, bool), ExportError> {
  let max_nodes = opts.max_nodes.clamp(1, MAX_EXPORT_NODES);
  let hops = opts.hops.clamp(1, 3);
  match opts.mode {
    ExportMode::Coupling => Ok(build_coupling_render(graph, max_nodes)),
    ExportMode::Hotspots => Ok(build_hotspots_render(graph, max_nodes)),
    ExportMode::Ego => {
      let symbol = opts
        .symbol
        .filter(|s| !s.trim().is_empty())
        .ok_or(ExportError::MissingSymbol(ExportMode::Ego))?;
      Ok(build_ego_render(graph, symbol, hops, max_nodes))
    }
    ExportMode::Impact => {
      let symbol = opts
        .symbol
        .filter(|s| !s.trim().is_empty())
        .ok_or(ExportError::MissingSymbol(ExportMode::Impact))?;
      Ok(build_impact_render(graph, symbol, hops, max_nodes))
    }
  }
}

/// Exports `graph` in deterministic `mermaid`, `dot`, or `json` format.
///
/// # Errors
/// Returns [`ExportError::MissingSymbol`] when `mode` is `Ego` or `Impact` without a symbol name.
pub fn export_graph(graph: &CodeGraph, opts: &ExportOptions<'_>) -> Result<String, ExportError> {
  let (nodes, edges, truncated) = build_render_graph(graph, opts)?;
  match opts.format {
    ExportFormat::Mermaid => {
      let mut out = String::from("flowchart LR\n");
      for n in &nodes {
        let _ = writeln!(out, "    n{}[\"{}\"]", n.id, escape_mermaid_label(&n.label));
      }
      for e in &edges {
        let _ = writeln!(out, "    n{} -->|\"{}\"| n{}", e.from, escape_mermaid_label(&e.label), e.to);
      }
      Ok(out)
    }
    ExportFormat::Dot => {
      let mut out = String::from("digraph kvor_graph {\n    rankdir=LR;\n    node [shape=box];\n");
      for n in &nodes {
        let _ = writeln!(out, "    n{} [label=\"{}\"];", n.id, escape_dot_label(&n.label));
      }
      for e in &edges {
        let _ = writeln!(
          out,
          "    n{} -> n{} [label=\"{}\"];",
          e.from,
          e.to,
          escape_dot_label(&e.label)
        );
      }
      out.push_str("}\n");
      Ok(out)
    }
    ExportFormat::Json => {
      let j_nodes: Vec<JsonValue> = nodes
        .iter()
        .map(|n| {
          obj([
            ("id", format!("n{}", n.id).into()),
            ("label", strip_control_and_bidi(&n.label).into()),
            ("kind", n.kind.as_str().into()),
            ("file", strip_control_and_bidi(&n.file).into()),
          ])
        })
        .collect();
      let j_edges: Vec<JsonValue> = edges
        .iter()
        .map(|e| {
          obj([
            ("from", format!("n{}", e.from).into()),
            ("to", format!("n{}", e.to).into()),
            ("kind", e.kind.as_str().into()),
            ("label", strip_control_and_bidi(&e.label).into()),
            ("weight", e.weight.into()),
          ])
        })
        .collect();
      let payload = obj([
        ("mode", opts.mode.as_str().into()),
        ("truncated", truncated.into()),
        ("node_count", nodes.len().into()),
        ("edge_count", edges.len().into()),
        ("nodes", JsonValue::Array(j_nodes)),
        ("edges", JsonValue::Array(j_edges)),
      ]);
      let mut s = to_json_string(&payload);
      s.push('\n');
      Ok(s)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::model::{EdgeKind, NodeKind, SymbolInput};

  #[test]
  fn escapes_injection_payloads_in_mermaid_and_dot() -> Result<(), Box<dyn std::error::Error>> {
    let mut g = CodeGraph::new();
    let f = g.add_file("src/evil.rs", [1; 32], "rust", true)?;
    let evil = "bad\"]\n-->evil\u{202E}#;|{}()<>\\";
    let s1 = g.add_symbol(
      f,
      &SymbolInput {
        kind: NodeKind::Function,
        name: evil.to_owned(),
        container: None,
        start_line: 1,
        start_col: 1,
        end_line: 2,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    let s2 = g.add_symbol(
      f,
      &SymbolInput {
        kind: NodeKind::Function,
        name: "safe".to_owned(),
        container: None,
        start_line: 3,
        start_col: 1,
        end_line: 4,
        end_col: 1,
        lang: "rust".to_owned(),
      },
    )?;
    g.add_edge(s1, s2, EdgeKind::Calls { site_count: 1 }, f)?;

    let m = export_graph(
      &g,
      &ExportOptions {
        format: ExportFormat::Mermaid,
        mode: ExportMode::Hotspots,
        ..ExportOptions::default()
      },
    )?;
    assert!(!m.contains('\u{202E}'));
    assert!(!m.contains("-->evil"));
    assert!(m.contains("#quot;"));
    assert!(m.contains("n0[\""));

    let d = export_graph(
      &g,
      &ExportOptions {
        format: ExportFormat::Dot,
        mode: ExportMode::Hotspots,
        ..ExportOptions::default()
      },
    )?;
    assert!(!d.contains('\u{202E}'));
    assert!(d.contains("\\\""));
    assert!(d.contains("\\\\"));
    Ok(())
  }

  #[test]
  fn truncates_large_graph_deterministically_at_max_nodes() -> Result<(), Box<dyn std::error::Error>> {
    let mut g = CodeGraph::new();
    let f = g.add_file("src/big.rs", [1; 32], "rust", true)?;
    for i in 0..300u32 {
      g.add_symbol(
        f,
        &SymbolInput {
          kind: NodeKind::Function,
          name: format!("sym_{i:03}"),
          container: None,
          start_line: i + 1,
          start_col: 1,
          end_line: i + 1,
          end_col: 10,
          lang: "rust".to_owned(),
        },
      )?;
    }
    let opts = ExportOptions {
      format: ExportFormat::Json,
      mode: ExportMode::Hotspots,
      max_nodes: DEFAULT_MAX_EXPORT_NODES,
      ..ExportOptions::default()
    };
    let out1 = export_graph(&g, &opts)?;
    let out2 = export_graph(&g, &opts)?;
    assert_eq!(out1, out2);
    let parsed = kvor_json::parse_json(&out1)?;
    assert_eq!(parsed.get("node_count").and_then(JsonValue::as_u64), Some(150));
    assert_eq!(parsed.get("truncated").and_then(JsonValue::as_bool), Some(true));
    Ok(())
  }

  #[test]
  fn escapes_percent_and_unicode_line_separators() {
    let m = escape_mermaid_label("a%b\u{2028}c\u{2029}d");
    assert_eq!(m, "a#37;b c d");
    let d = escape_dot_label("a\u{2028}b\u{2029}c");
    assert_eq!(d, "a b c");
  }

  #[test]
  fn hotspots_export_enforces_deterministic_edge_cap() -> Result<(), Box<dyn std::error::Error>> {
    let mut g = CodeGraph::new();
    let f = g.add_file("src/dense.rs", [1; 32], "rust", true)?;
    let mut syms = Vec::new();
    for i in 0..20u32 {
      syms.push(g.add_symbol(
        f,
        &SymbolInput {
          kind: NodeKind::Function,
          name: format!("fn_{i:02}"),
          container: None,
          start_line: i + 1,
          start_col: 1,
          end_line: i + 1,
          end_col: 10,
          lang: "rust".to_owned(),
        },
      )?);
    }
    // 20 * 19 = 380 directed Calls edges > max_nodes(20) * 16 = 320.
    for (i, &from) in syms.iter().enumerate() {
      for (j, &to) in syms.iter().enumerate() {
        if i != j {
          g.add_edge(from, to, EdgeKind::Calls { site_count: 1 }, f)?;
        }
      }
    }
    let opts = ExportOptions {
      format: ExportFormat::Json,
      mode: ExportMode::Hotspots,
      max_nodes: 20,
      ..ExportOptions::default()
    };
    let out1 = export_graph(&g, &opts)?;
    let out2 = export_graph(&g, &opts)?;
    assert_eq!(out1, out2);
    let parsed = kvor_json::parse_json(&out1)?;
    assert_eq!(parsed.get("edge_count").and_then(JsonValue::as_u64), Some(320));
    assert_eq!(parsed.get("truncated").and_then(JsonValue::as_bool), Some(true));
    Ok(())
  }
}
