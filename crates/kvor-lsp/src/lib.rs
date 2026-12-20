#![forbid(unsafe_code)]
//! Pure-`std` supervised LSP actor, UTF-8/UTF-16 `TextBuffer`, and `SymbolAnchor`.

pub mod actor;
pub mod position;

pub use actor::{
    BatchDoc, COLD_START_GRACE, CircuitBreaker, FILE_CHANGE_CHANGED, FILE_CHANGE_CREATED,
    FILE_CHANGE_DELETED, LspDocumentSymbol, LspError, LspIncomingCall, LspLocation, LspOutgoingCall,
    LspServerHandle, LspSpawnConfig, LspTextEdit, LspWorkspaceSymbol, MAX_PROGRESS_TOKEN_BYTES,
    MAX_PROGRESS_TOKENS, MAX_RAW_DOCUMENT_SYMBOLS, MAX_RAW_INCOMING_CALLS, MAX_RAW_LOCATIONS,
    MAX_RAW_WORKSPACE_SYMBOLS, MAX_SYMBOL_NAME_BYTES, MAX_SYMBOL_TREE_DEPTH,
    PROGRESS_CREATE_GRACE, PROGRESS_TOKEN_TTL, RawLspDiagnostic, SCRUB_ENV, ServerCapabilities,
    WorkspaceDiagnosticItem, apply_env_overrides, norm_uri, scrub_command_env, symbol_kind_name,
};
pub use position::{
    ByteSpan, DocVersion, LspPosition, LspRange, OneBasedLine, PositionEncoding, ResolvedAnchor,
    SymbolAnchor, SymbolResolveError, TextBuffer,
};
