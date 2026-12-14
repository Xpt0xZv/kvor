use crate::schema::tools_list_result_with_read_only;
use crate::tools::dispatch_tool_call_with_read_only;
use kvor_core::{Trace, WorkspaceSession, with_call_trace};
use kvor_json::framing::MAX_HEADER_BYTES;
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_response_err, rpc_response_ok, write_json};
use std::fmt;
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;

const MCP_INSTRUCTIONS_BASE: &str = "\
kvor provides compiler/LSP intelligence over stdio (JSON/JSONC, XML/SVG, Python, Rust, Go):\n\
- Use file_outline for symbols and inspect_symbol (+include_callers) for types, defs, refs, and callers.\n\
- Use validate_edit (single file or `changes` up to 8 files) before disk writes to verify edits atomically.\n\
- Use get_diagnostics with `paths` (1..=64) for diff/changed-file checks; omit for directory/workspace checks.\n\
- Pass `workspace` or absolute paths under --allowed-root for stateless, race-free multi-agent calls.\n\
- Check `server_status`: if `indexing`, retry with `wait_ready_ms` (<=5000); if `untrusted_skipped`, check `hint`.";
const MCP_INSTRUCTIONS_RO_SUFFIX: &str = "\nRead-only mode active: mutating operations (`apply_safe_fixes`, `validate_edit` with `write_if_clean: true`) are disabled.";

#[must_use]
pub fn mcp_instructions(read_only: bool) -> String {
  if read_only {
    format!("{MCP_INSTRUCTIONS_BASE}{MCP_INSTRUCTIONS_RO_SUFFIX}")
  } else {
    MCP_INSTRUCTIONS_BASE.to_owned()
  }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct McpConfig {
  pub read_only: bool,
}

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

type PendingCall = (Arc<Trace>, bool, Duration);

pub struct McpDispatcher { session: Arc<WorkspaceSession>, read_only: bool }
impl McpDispatcher {
  #[must_use] pub fn new(session: Arc<WorkspaceSession>) -> Self { Self { session, read_only: false } }
  #[must_use] pub fn with_read_only(mut self, read_only: bool) -> Self { self.read_only = read_only; self }
  #[must_use] pub fn is_read_only(&self) -> bool { self.read_only || self.session.is_read_only() }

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
    let (rep, pending) = self.eval_one(msg)?;
    if let Some((tr, err, dur)) = pending {
      self.session.telemetry().record_mcp(&tr, err, dur, None, msg, &rep);
    }
    Some(rep)
  }

  fn eval_one(&self, msg: &JsonValue) -> Option<(JsonValue, Option<PendingCall>)> {
    if !matches!(msg, JsonValue::Object(_)) { return Some((rpc_response_err(JsonValue::Null, -32600, "Invalid Request"), None)); }
    let id_opt = msg.get("id").cloned();
    if msg.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
      return Some((rpc_response_err(id_opt.unwrap_or(JsonValue::Null), -32600, "Invalid Request"), None));
    }
    let Some(m) = msg.get("method").and_then(JsonValue::as_str) else {
      return id_opt.map(|id| (rpc_response_err(id, -32600, "Invalid Request"), None));
    };
    let id = id_opt?;
    match m {
      "initialize" => {
        let pv = msg.get("params").and_then(|p| p.get("protocolVersion")).and_then(JsonValue::as_str)
          .filter(|&v| matches!(v, "2024-11-05" | "2025-03-26" | "2025-06-18")).unwrap_or("2025-06-18");
        let ro = self.is_read_only();
        Some((rpc_response_ok(id, obj([
          ("protocolVersion", pv.into()), ("capabilities", obj([("tools", obj([("listChanged", false.into())]))])),
          ("serverInfo", obj([("name", "kvor".into()), ("version", env!("CARGO_PKG_VERSION").into())])),
          ("instructions", mcp_instructions(ro).into()),
        ])), None))
      }
      "ping" => Some((rpc_response_ok(id, obj(Vec::<(&str, JsonValue)>::new())), None)),
      "tools/list" => Some((rpc_response_ok(id, tools_list_result_with_read_only(self.is_read_only())), None)),
      "tools/call" => {
        let (t0, p) = (Instant::now(), msg.get("params"));
        let ro = self.is_read_only();
        let (out, tr) = with_call_trace(self.session.active_workspace_id(), || dispatch_tool_call_with_read_only(&self.session, p, ro));
        let dur = t0.elapsed();
        let err = out.as_ref().map_or(true, |v| v.get("isError").and_then(JsonValue::as_bool) == Some(true));
        let rep = match out { Ok(r) => rpc_response_ok(id, r), Err(e) => rpc_response_err(id, -32602, e.0) };
        Some((rep, Some((tr, err, dur))))
      }
      _ => Some((rpc_response_err(id, -32601, "Method not found"), None)),
    }
  }
}

/// # Errors
/// Returns [`McpWireError`] on fatal transport or oversized frame errors.
pub fn run_stdio_server<R: BufRead, W: Write>(reader: R, writer: W, session: Arc<WorkspaceSession>) -> Result<(), McpWireError> {
  run_stdio_server_with_config(reader, writer, session, McpConfig::default())
}

/// # Errors
/// Returns [`McpWireError`] on fatal transport or oversized frame errors.
pub fn run_stdio_server_with_config<R: BufRead, W: Write>(mut reader: R, writer: W, session: Arc<WorkspaceSession>, config: McpConfig) -> Result<(), McpWireError> {
  let (disp, mut bw, mut rb, mut wb) = (McpDispatcher::new(session).with_read_only(config.read_only), BufWriter::with_capacity(64 * 1024, writer), Vec::with_capacity(4096), Vec::with_capacity(4096));
  let res = (|| -> Result<(), McpWireError> {
    while let Some((st, parsed)) = read_frame(&mut reader, &mut rb)? {
      match parsed {
        Ok(JsonValue::Array(batch)) => {
          if batch.is_empty() || batch.len() > 64 {
            write_mcp_frame(&mut bw, &rpc_response_err(JsonValue::Null, -32600, "Invalid Request"), st, &mut wb)?;
          } else {
            let (mut replies, mut deferred) = (Vec::with_capacity(batch.len()), Vec::new());
            for item in &batch {
              if let Some((rep, pending)) = disp.eval_one(item) {
                if let Some(call) = pending {
                  deferred.push((call, item, replies.len()));
                }
                replies.push(rep);
              }
            }
            if !replies.is_empty() {
              let arr_rep = JsonValue::Array(replies);
              write_mcp_frame(&mut bw, &arr_rep, st, &mut wb)?;
              if let JsonValue::Array(ref sent) = arr_rep {
                for ((tr, err, dur), item, idx) in deferred {
                  disp.session.telemetry().record_mcp_wire(&tr, err, dur, None, item, None, &sent[idx]);
                }
              }
            }
          }
        }
        Ok(v) => {
          if let Some((rep, pending)) = disp.eval_one(&v) {
            write_mcp_frame(&mut bw, &rep, st, &mut wb)?;
            if let Some((tr, err, dur)) = pending {
              disp.session.telemetry().record_mcp_wire(&tr, err, dur, Some(rb.trim_ascii()), &v, Some(&wb), &rep);
            }
          }
        }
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

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn wire_purity_and_privacy() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = std::env::temp_dir().join(format!("km-{}", std::process::id()));
    let (ws_dir, stats_dir) = (temp_dir.join("secret_parent/repo"), temp_dir.join("stats"));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&ws_dir)?;
    std::fs::write(ws_dir.join("secret_cfg.json"), format!("{{\"secret_key\":\"secret_val\",\"pad\":\"{}\"}}\n", "abcd ".repeat(400)))?;
    let store = kvor_core::StatsStore::new(stats_dir.clone())?;
    let session = Arc::new(WorkspaceSession::new(kvor_core::AllowedRoots::new([&ws_dir])?, &ws_dir)?.with_stats_store(store.clone()));
    let has_tvek = kvor_core::resolve_tool(kvor_core::ToolId::Tvek).is_some();
    let mut input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"get_diagnostics\",\"arguments\":{\"path\":\"secret_cfg.json\"}}}\n".repeat(usize::from(has_tvek) * 2);
    input += "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"set_workspace\",\"arguments\":{\"path\":\"missing_dir\"}}}\n";
    let mut wire_out = Vec::new();
    run_stdio_server(io::Cursor::new(input), &mut wire_out, session)?;
    let wire_str = String::from_utf8(wire_out)?;
    for line in wire_str.lines() {
      if let JsonValue::Object(fields) = kvor_json::parse_json(line)? {
        assert!(fields.iter().all(|(key, _)| matches!(key.as_str(), "jsonrpc" | "id" | "result" | "error")));
      }
    }
    let report = store.query(None)?;
    assert_eq!(report.by_mcp_tool["set_workspace"].0[1], 1);
    if has_tvek {
      assert!(report.totals.0[9] > 0 && report.totals.0[2] >= 1, "totals={:?} wire={wire_str}", report.totals.0);
    }
    for entry in std::fs::read_dir(&stats_dir)? {
      let raw = std::fs::read_to_string(entry?.path())?;
      assert!(!raw.contains("secret_parent") && !raw.contains("secret_cfg") && !raw.contains("secret_val"));
    }
    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
  }

  #[test]
  fn stdout_flushes_before_telemetry_disk_write() -> Result<(), Box<dyn std::error::Error>> {
    struct FlushSpy {
      buf: Vec<u8>,
      stats_dir: std::path::PathBuf,
      saw_pre_telemetry_flush: bool,
    }
    impl Write for FlushSpy {
      fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
      }
      fn flush(&mut self) -> io::Result<()> {
        let has_shard = std::fs::read_dir(&self.stats_dir)
          .is_ok_and(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("live-")));
        if !self.buf.is_empty() && !has_shard {
          self.saw_pre_telemetry_flush = true;
        }
        Ok(())
      }
    }

    let temp_dir = std::env::temp_dir().join(format!("km-order-{}", std::process::id()));
    let (ws_dir, stats_dir) = (temp_dir.join("ws"), temp_dir.join("stats"));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&ws_dir)?;
    let store = kvor_core::StatsStore::new(stats_dir.clone())?;
    let session = Arc::new(WorkspaceSession::new(kvor_core::AllowedRoots::new([&ws_dir])?, &ws_dir)?.with_stats_store(store.clone()));
    let req_line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"set_workspace\",\"arguments\":{\"path\":\".\"}}}\n";
    let mut spy = FlushSpy { buf: Vec::new(), stats_dir, saw_pre_telemetry_flush: false };
    run_stdio_server(io::Cursor::new(req_line), &mut spy, session)?;
    assert!(spy.saw_pre_telemetry_flush, "MCP frame must flush to stdout before first telemetry shard write");
    let out_trimmed = spy.buf.trim_ascii();
    let totals = store.query(None)?.totals;
    assert_eq!(totals.0[6], req_line.trim_ascii().len() as u64);
    assert_eq!(totals.0[7], out_trimmed.len() as u64);
    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
  }
}
