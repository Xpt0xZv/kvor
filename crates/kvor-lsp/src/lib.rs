#![forbid(unsafe_code)]
//! Pure-`std` supervised LSP actor, UTF-8/UTF-16 `TextBuffer`, and `SymbolAnchor`.

pub mod actor;
pub mod position;

pub use actor::{
    BatchDoc, COLD_START_GRACE, CircuitBreaker, FILE_CHANGE_CHANGED, FILE_CHANGE_CREATED,
    FILE_CHANGE_DELETED, LspError, LspLocation, LspServerHandle, LspSpawnConfig, LspTextEdit,
    MAX_PROGRESS_TOKEN_BYTES, MAX_PROGRESS_TOKENS, PROGRESS_CREATE_GRACE, PROGRESS_TOKEN_TTL,
    RawLspDiagnostic, SCRUB_ENV, ServerCapabilities, WorkspaceDiagnosticItem,
    apply_env_overrides, norm_uri, scrub_command_env,
};
pub use position::{
    ByteSpan, DocVersion, LspPosition, LspRange, OneBasedLine, PositionEncoding, ResolvedAnchor,
    SymbolAnchor, SymbolResolveError, TextBuffer,
};
