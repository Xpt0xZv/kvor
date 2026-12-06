#![forbid(unsafe_code)]
//! Pure-`std` supervised LSP actor, UTF-8/UTF-16 `TextBuffer`, and `SymbolAnchor`.

pub mod actor;
pub mod position;

pub use actor::{
    BatchDoc, CircuitBreaker, LspError, LspLocation, LspServerHandle, LspSpawnConfig, LspTextEdit,
    RawLspDiagnostic, SCRUB_ENV, ServerCapabilities, norm_uri, scrub_command_env,
};
pub use position::{
    ByteSpan, DocVersion, LspPosition, LspRange, OneBasedLine, PositionEncoding, ResolvedAnchor,
    SymbolAnchor, SymbolResolveError, TextBuffer,
};
