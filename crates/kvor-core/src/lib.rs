#![forbid(unsafe_code)]
//! Workspace confinement, safe tool discovery, and multi-LSP diagnostic runner.

pub mod check;
pub mod diagnostics;
pub mod fixes;
pub mod path;
pub mod profile;
pub mod routing;
pub mod scanner;
pub mod state;
pub mod telemetry;
pub mod toolchain;
pub mod trust;
pub mod vfs;

pub use check::{
    CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, ServerState, ServerStatus,
    route_extension, run_check, run_check_with_filter, run_check_with_limit, run_check_with_trust,
};
pub use diagnostics::{
    DiagFingerprint, DiagnosticKey, classify_diagnostic_delta, classify_diagnostic_delta_multi,
    diagnostic_fingerprint, diagnostic_key, fnv1a_64, merge_and_dedup_diagnostics,
    merge_source_label,
};
pub use fixes::SafeFixReport;
pub use path::{
    AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, file_uri_to_path,
    file_uri_to_path_with_roots, has_reserved_device_name, is_safe_cli_rel_probe,
    path_to_file_uri, strip_windows_verbatim_prefix,
};
pub use profile::{
    CompanionKind, LangSpec, MAX_CSV_BYTES, MAX_CSV_ITEMS, MAX_MARKER_SCAN_DEPTH,
    MAX_MARKER_SCAN_DIRS, MAX_MARKER_SCAN_ENTRIES, StackId, ToolActivation, ToolFilter, ToolRole,
    ToolScope, WorkspaceProfile, parse_lang_csv, parse_tools_csv, scan_workspace_profile,
    stack_inactive_hint,
};
pub use routing::{
    ROUTABLE_LANG_COUNT, RouteSpec, SubrootResolution, resolve_subroot, resolve_subroot_cached,
    resolve_subroot_detailed, resolve_subroot_detailed_cached, root_markers, route_path,
};
pub use scanner::{
    DEFAULT_SCAN_INTERVAL, IgnoreStack, MAX_IGNORE_FILE_BYTES, MAX_PATTERN_BYTES,
    MAX_PATTERN_STARS, MAX_RULES_PER_FILE, MAX_SCAN_STATS, MAX_TOTAL_RULES, MAX_TRACKED_STAMPS,
    MAX_WALK_DEPTH, PRUNED, is_pruned_dir_name, match_segment,
};
pub use state::{
    KVOR_XDG_DIR, MAX_PROC_STATUS_BYTES, ResolvedStateDir, parse_proc_status_ids,
    resolve_kvor_dir, resolve_kvor_dir_with, resolve_kvor_dir_with_platform,
};
pub use telemetry::{
    CounterRow, StatsReport, StatsStore, TelemetryRecorder, Trace, WorkspaceId, estimate_tokens,
    estimate_tokens_bytes, trace_base, with_call_trace,
};
pub use toolchain::{
    DoctorToolReport, ResolvedTool, ToolHealth, ToolId, ToolSource, resolve_tool,
    resolve_tool_in_dirs, resolve_tools_batch, run_doctor, run_doctor_for_profile,
};
pub use trust::{
    MAX_CLI_TRUST_ROOTS, MAX_TRUST_HINT_BYTES, MAX_TRUST_ROOTS, MAX_TRUST_STORE_BYTES,
    TRUST_STORE_FILE_NAME, TrustPolicy, TrustRoot, TrustRootContext, TrustRootError, TrustStoreError,
    add_trusted_root, default_kvor_dir, load_store, remove_trusted_root, strip_control_and_bidi,
    untrusted_hint, write_store,
};
pub use vfs::{
    CallOptions, CallerLocation, CustomSpawner, DEFAULT_COLD_WAIT_READY_MS, DEFAULT_MAX_LSP_PROCS,
    DEFAULT_OUTLINE_SYMBOLS, FileEditRequest, FileOutlineReport, HunkEdit, InspectSymbolReport,
    LEASE_TIMEOUT, MAX_CALLERS, MAX_DIAG_PATHS, MAX_FULL_CONTENT_LINES, MAX_HUNK_EDITS,
    MAX_MAX_LSP_PROCS, MAX_MULTI_EDIT_FILES, MAX_OUTLINE_SYMBOLS, MAX_OVERLAY_BYTES,
    MAX_WAIT_READY_MS, MIN_MAX_LSP_PROCS, MultiValidateEditReport, OutlineSymbol, SymbolLocation,
    ValidateEditReport, WorkspaceSession, WorkspaceSummary, apply_hunk_edits,
    apply_lsp_text_edits,
};
