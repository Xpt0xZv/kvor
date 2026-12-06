#![forbid(unsafe_code)]
//! Workspace confinement, safe tool discovery, and multi-LSP diagnostic runner.

pub mod check;
pub mod fixes;
pub mod path;
pub mod telemetry;
pub mod toolchain;
pub mod vfs;

pub use check::{CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, route_extension, run_check};
pub use fixes::SafeFixReport;
pub use path::{
    AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, file_uri_to_path,
    file_uri_to_path_with_roots, has_reserved_device_name, is_safe_cli_rel_probe,
    path_to_file_uri, strip_windows_verbatim_prefix,
};
pub use telemetry::{CounterRow, StatsReport, StatsStore, TelemetryRecorder, Trace, WorkspaceId, estimate_tokens, estimate_tokens_bytes, trace_base, with_call_trace};
pub use toolchain::{DoctorToolReport, ResolvedTool, ToolId, ToolSource, resolve_tool, run_doctor};
pub use vfs::{
    CustomSpawner, HunkEdit, InspectSymbolReport, LEASE_TIMEOUT, MAX_FULL_CONTENT_LINES,
    MAX_HUNK_EDITS, MAX_OVERLAY_BYTES, SymbolLocation, ValidateEditReport, WorkspaceSession,
    WorkspaceSummary, apply_hunk_edits, apply_lsp_text_edits,
};
