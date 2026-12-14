#![forbid(unsafe_code)]
//! Pure-`std` Model Context Protocol (`stdio`) transport and 5-tool router.

pub mod schema;
pub mod stdio;
pub mod tools;

pub use schema::{tools_list_result, tools_list_result_with_read_only};
pub use stdio::{
    MAX_MCP_FRAME_BYTES, McpConfig, McpDispatcher, McpWireError, WireStyle, mcp_instructions,
    run_stdio_server, run_stdio_server_with_config, write_mcp_frame,
};
pub use tools::{
    InvalidParams, MAX_DIAG_PAYLOAD_BYTES, dispatch_tool_call, dispatch_tool_call_with_read_only,
};
