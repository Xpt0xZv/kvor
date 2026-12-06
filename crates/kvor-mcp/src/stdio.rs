use crate::schema::tools_list_result;
use crate::tools::dispatch_tool_call;
use kvor_core::WorkspaceSession;
use kvor_json::framing::MAX_HEADER_BYTES;
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_response_err, rpc_response_ok, write_json};
use std::fmt;
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::sync::Arc;

pub const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WireStyle { Ndjson, ContentLength }

#[derive(Debug)]
pub enum McpWireError { Io(io::Error), FrameTooLarge, InvalidHeader, UnexpectedEof }
impl fmt::Display for McpWireError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Io(e) => write!(f, "MCP stdio I/O error: {}", e.kind()),
      Self::FrameTooLarge => write!(f, "MCP frame exceeds {MAX_MCP_FRAME_BYTES} B"),
      Self::InvalidHeader => f.write_str("invalid MCP header"),
      Self::UnexpectedEof => f.write_str("unexpected EOF"),
    }
  }
}
impl std::error::Error for McpWireError {}
impl From<io::Error> for McpWireError { fn from(v: io::Error) -> Self { Self::Io(v) } }

pub struct McpDispatcher { session: Arc<WorkspaceSession> }
impl McpDispatcher {
  #[must_use] pub fn new(session: Arc<WorkspaceSession>) -> Self { Self { session } }

  #[must_use]
  pub fn handle_value(&self, msg: &JsonValue) -> Option<JsonValue> {
    if let JsonValue::Array(b) = msg {
      if b.is_empty() || b.len() > 64 { return Some(rpc_response_err(JsonValue::Null, -32600, "Invalid Request")); }
      let r: Vec<_> = b.iter().filter_map(|m| self.one(m)).collect();
      return (!r.is_empty()).then_some(JsonValue::Array(r));
    }
    self.one(msg)
  }

  fn one(&self, msg: &JsonValue) -> Option<JsonValue> {
    if !matches!(msg, JsonValue::Object(_)) { return Some(rpc_response_err(JsonValue::Null, -32600, "Invalid Request")); }
    let id_opt = msg.get("id").cloned();
    if msg.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
      return Some(rpc_response_err(id_opt.unwrap_or(JsonValue::Null), -32600, "Invalid Request"));
    }
    let Some(m) = msg.get("method").and_then(JsonValue::as_str) else { return id_opt.map(|id| rpc_response_err(id, -32600, "Invalid Request")) };
    let id = id_opt?;
    match m {
      "initialize" => {
        let pv = msg.get("params").and_then(|p| p.get("protocolVersion")).and_then(JsonValue::as_str)
          .filter(|&v| matches!(v, "2024-11-05" | "2025-03-26" | "2025-06-18")).unwrap_or("2025-06-18");
        Some(rpc_response_ok(id, obj([
          ("protocolVersion", pv.into()), ("capabilities", obj([("tools", obj([("listChanged", false.into())]))])),
          ("serverInfo", obj([("name", "kvor".into()), ("version", env!("CARGO_PKG_VERSION").into())])),
        ])))
      }
      "ping" => Some(rpc_response_ok(id, obj(Vec::<(&str, JsonValue)>::new()))),
      "tools/list" => Some(rpc_response_ok(id, tools_list_result())),
      "tools/call" => match dispatch_tool_call(&self.session, msg.get("params")) {
        Ok(r) => Some(rpc_response_ok(id, r)),
        Err(e) => Some(rpc_response_err(id, -32602, e.0)),
      },
      _ => Some(rpc_response_err(id, -32601, "Method not found")),
    }
  }
}

/// # Errors
/// Returns [`McpWireError`] on fatal transport or oversized frame errors.
pub fn run_stdio_server<R: BufRead, W: Write>(mut reader: R, writer: W, session: Arc<WorkspaceSession>) -> Result<(), McpWireError> {
  let (disp, mut bw, mut rb, mut wb) = (McpDispatcher::new(session), BufWriter::with_capacity(64 * 1024, writer), Vec::with_capacity(4096), Vec::with_capacity(4096));
  let res = (|| -> Result<(), McpWireError> {
    while let Some((st, parsed)) = read_frame(&mut reader, &mut rb)? {
      match parsed {
        Ok(v) => if let Some(rep) = disp.handle_value(&v) { write_mcp_frame(&mut bw, &rep, st, &mut wb)?; },
        Err(()) => write_mcp_frame(&mut bw, &rpc_response_err(JsonValue::Null, -32700, "Parse error"), st, &mut wb)?,
      }
      if rb.capacity() > 1_048_576 { rb.shrink_to(65_536); }
      if wb.capacity() > 1_048_576 { wb.shrink_to(65_536); }
    }
    Ok(())
  })();
  disp.session.shutdown();
  res
}

type RawFrame = (WireStyle, Result<JsonValue, ()>);

fn read_frame<R: BufRead>(r: &mut R, sc: &mut Vec<u8>) -> Result<Option<RawFrame>, McpWireError> {
  let (mut hdr_bytes, mut cl_len) = (0usize, None);
  loop {
    sc.clear();
    let cap = if hdr_bytes == 0 { MAX_MCP_FRAME_BYTES } else { MAX_HEADER_BYTES.saturating_sub(hdr_bytes) };
    let n = r.by_ref().take((cap as u64) + 1).read_until(b'\n', sc)?;
    if n == 0 {
      return if hdr_bytes == 0 { Ok(None) } else { Err(McpWireError::UnexpectedEof) };
    }
    if hdr_bytes == 0 && sc.len() > MAX_MCP_FRAME_BYTES { return Err(McpWireError::FrameTooLarge); }
    if hdr_bytes > 0 && hdr_bytes.saturating_add(n) > MAX_HEADER_BYTES { return Err(McpWireError::InvalidHeader); }
    let tr = sc.trim_ascii();
    if hdr_bytes == 0 && tr.is_empty() { continue; }
    let has_len = tr.len() >= 15 && tr[..15].eq_ignore_ascii_case(b"content-length:");
    let has_type = tr.len() >= 13 && tr[..13].eq_ignore_ascii_case(b"content-type:");
    if hdr_bytes == 0 && !has_len && !has_type {
      return Ok(Some((WireStyle::Ndjson, parse_json_bytes(tr).map_err(|_| ()))));
    }
    hdr_bytes = hdr_bytes.saturating_add(n);
    if hdr_bytes > MAX_HEADER_BYTES { return Err(McpWireError::InvalidHeader); }
    if tr.is_empty() {
      let len = cl_len.ok_or(McpWireError::InvalidHeader)?;
      sc.clear();
      if r.by_ref().take(len as u64).read_to_end(sc)? < len { return Err(McpWireError::UnexpectedEof); }
      return Ok(Some((WireStyle::ContentLength, parse_json_bytes(sc).map_err(|_| ()))));
    }
    if has_len {
      if cl_len.is_some() { return Err(McpWireError::InvalidHeader); }
      let v = std::str::from_utf8(tr[15..].trim_ascii()).ok().and_then(|s| s.parse::<usize>().ok()).ok_or(McpWireError::InvalidHeader)?;
      if v > MAX_MCP_FRAME_BYTES { return Err(McpWireError::FrameTooLarge); }
      cl_len = Some(v);
    } else if !has_type && !tr.contains(&b':') {
      return Err(McpWireError::InvalidHeader);
    }
  }
}

/// # Errors
/// Returns [`McpWireError`] if payload exceeds [`MAX_MCP_FRAME_BYTES`] or writing fails.
pub fn write_mcp_frame<W: Write>(w: &mut W, val: &JsonValue, style: WireStyle, sc: &mut Vec<u8>) -> Result<(), McpWireError> {
  sc.clear(); write_json(sc, val);
  if sc.len() > MAX_MCP_FRAME_BYTES { return Err(McpWireError::FrameTooLarge); }
  match style {
    WireStyle::Ndjson => { w.write_all(sc)?; w.write_all(b"\n")?; }
    WireStyle::ContentLength => { write!(w, "Content-Length: {}\r\n\r\n", sc.len())?; w.write_all(sc)?; }
  }
  w.flush().map_err(McpWireError::from)
}
