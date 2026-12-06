#![forbid(unsafe_code)]
//! Workspace confinement, safe tool discovery, and multi-LSP diagnostic runner.

pub mod check;
pub mod path;
pub mod toolchain;

pub use check::{CheckReport, DiagSeverity, KvorError, NormalizedDiagnostic, run_check};
pub use path::{
    AllowedRoots, MAX_FILE_BYTES, PathError, ValidatedWorkspacePath, file_uri_to_path,
    file_uri_to_path_with_roots, has_reserved_device_name, is_safe_cli_rel_probe,
    path_to_file_uri, strip_windows_verbatim_prefix,
};
pub use toolchain::{DoctorToolReport, ResolvedTool, ToolId, ToolSource, resolve_tool, run_doctor};
