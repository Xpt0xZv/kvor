#![forbid(unsafe_code)]
//! Pure-`std` Model Context Protocol (`stdio`) transport and 5-tool router.

pub mod schema;
pub mod stdio;
pub mod tools;

pub use schema::tools_list_result;
pub use stdio::{MAX_MCP_FRAME_BYTES, McpDispatcher, McpWireError, WireStyle, run_stdio_server, write_mcp_frame};
pub use tools::{InvalidParams, MAX_DIAG_PAYLOAD_BYTES, dispatch_tool_call};
