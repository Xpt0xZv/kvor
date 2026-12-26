#![forbid(unsafe_code)]
//! Pure-`std` incremental code graph, `KVGR` v1 binary snapshot cache, analytical queries, and exporters.

pub mod export;
pub mod harvest;
pub mod model;
pub mod query;
pub mod storage;

pub use export::{
  DEFAULT_MAX_EXPORT_NODES, ExportError, ExportFormat, ExportMode, ExportOptions,
  MAX_EXPORT_NODES, escape_dot_label, escape_mermaid_label, export_graph,
};
pub use harvest::{
  DEFAULT_CHECKPOINT_FILES, DEFAULT_CHECKPOINT_INTERVAL, DEFAULT_GRAPH_WAIT_READY_MS,
  DEFAULT_MAX_EDGE_SYMBOLS, HarvestOptions, HarvestReport, MAX_DISCOVERY_VISITED_ENTRIES,
  MAX_GRAPH_WAIT_READY_MS, MAX_MAX_EDGE_SYMBOLS, MAX_STALENESS_VISITED_ENTRIES,
  harvest_workspace, harvest_workspace_cached,
};
pub use model::{
  CodeGraph, Edge, EdgeId, EdgeKind, FileMeta, GraphError, MAX_EDGES, MAX_FILES, MAX_NODES,
  MAX_STRINGS, MAX_STRING_BYTES, Node, NodeId, NodeKind, StrId, SymbolInput,
  filter_function_local_variables, is_valid_rel_path,
};
pub use query::{
  EdgeSummary, EgoResult, FileCouplingEntry, FileHashCache, FileStatStamp, HotspotEntry,
  ImpactEntry, ImpactResult, NodeSummary, StalenessReport, ego, estimated_file_hash_cache_bytes,
  file_coupling, hotspots, impact, is_racy_clean, staleness_check, staleness_check_cached,
  staleness_check_cached_with_deadline,
};
pub use storage::{
  EDGE_RECORD_BYTES, FILE_RECORD_BYTES, GRAPHS_DIR_NAME, HEADER_BYTES, LoadedSnapshot,
  MAX_SNAPSHOT_BYTES, NODE_RECORD_BYTES, SNAPSHOT_FLAGS, SNAPSHOT_MAGIC, SNAPSHOT_VERSION,
  SnapshotError, TRAILER_BYTES, decode_snapshot, load_snapshot, now_unix_secs, save_snapshot,
  snapshot_file_stamp, snapshot_path,
};
