use crate::schema::tools_list_result_with_read_only;
use crate::tools::dispatch_tool_call_with_read_only;
use kvor_core::{MAX_RAW_HOST_URIS, Trace, WorkspaceSession, resolve_tools_batch, with_call_trace};
use kvor_json::framing::MAX_HEADER_BYTES;
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_response_err, rpc_response_ok, write_json};
use std::fmt;
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MCP_INSTRUCTIONS_BYTES: usize = 900;

const MCP_INSTRUCTIONS_BASE: &str = "\
kvor provides LSP intelligence over stdio:\n\
- find_symbol: workspace symbol search; file_outline: file symbols.\n\
- inspect_symbol (+include_callers/callees/implementations/type_definition/snippets): defs, refs.\n\
- validate_edit (file or `changes`<=8, +apply_safe_fixes) verifies edits atomically.\n\
- get_diagnostics: `paths` (1..=64) or omit for dir.\n\
- Pass `workspace` or abs paths (--allowed-root) for stateless calls.\n\
- `server_status`: `indexing`->wait_ready_ms<=5000; `untrusted_skipped`/`stack_inactive`->`hint`.";
const MCP_INSTRUCTIONS_RO_SUFFIX: &str = "\nRead-only mode: apply_safe_fixes and validate_edit(write_if_clean:true) disabled.";

#[must_use]
pub fn mcp_instructions(read_only: bool) -> String {
  let raw = if read_only {
    format!("{MCP_INSTRUCTIONS_BASE}{MCP_INSTRUCTIONS_RO_SUFFIX}")
  } else {
    MCP_INSTRUCTIONS_BASE.to_owned()
  };
  truncate_utf8_bytes(raw, MAX_MCP_INSTRUCTIONS_BYTES)
}

#[must_use]
pub fn mcp_instructions_for_session(session: &WorkspaceSession, read_only: bool) -> String {
  let profile = session.active_workspace_profile();
  let trust = session.trust_policy();
  let ws = session.active_workspace();

  let workspace_line = if profile.markerless_fallback {
    "Active stacks: auto(markerless).".to_owned()
  } else {
    let plan_tools: Vec<_> = profile
      .active_tools
      .iter()
      .filter(|(_, act)| act.is_plan_active())
      .map(|(&tool, _)| tool)
      .collect();
    let to_resolve: Vec<_> = plan_tools
      .iter()
      .copied()
      .filter(|&tool| trust.allows(tool, &ws))
      .collect();
    let resolved = resolve_tools_batch(&to_resolve);
    let mut tool_statuses = Vec::with_capacity(plan_tools.len());
    for tool in plan_tools {
      let status = if !trust.allows(tool, &ws) {
        "untrusted"
      } else if resolved.iter().any(|(t, r)| *t == tool && r.is_some()) {
        "ready"
      } else {
        "missing"
      };
      tool_statuses.push(format!("{}({status})", tool.bin_name()));
    }
    if tool_statuses.is_empty() {
      "Active stacks: none (strict).".to_owned()
    } else {
      let stacks = if profile.active_stacks.is_empty() {
        "none".to_owned()
      } else {
        profile.active_stack_labels().join(", ")
      };
      format!(
        "Active stacks: {stacks}. Tools: {}. Only use kvor for active stacks; use normal file tools for others.",
        tool_statuses.join(", ")
      )
    }
  };

  let mut out = format!("{MCP_INSTRUCTIONS_BASE}\n{workspace_line}");
  if read_only {
    out.push_str(MCP_INSTRUCTIONS_RO_SUFFIX);
  }
  truncate_utf8_bytes(out, MAX_MCP_INSTRUCTIONS_BYTES)
}

fn truncate_utf8_bytes(mut s: String, max_bytes: usize) -> String {
  if s.len() <= max_bytes {
    return s;
  }
  let mut end = max_bytes;
  while end > 0 && !s.is_char_boundary(end) {
    end -= 1;
  }
  s.truncate(end);
  s
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct McpConfig {
  pub read_only: bool,
  pub dynamic_roots: bool,
}

struct RootsSyncState {
  enabled: bool,
  client_supports_roots: bool,
  in_flight_id: Option<String>,
  next_seq: u64,
  resync_needed: bool,
}

impl RootsSyncState {
  const fn new(enabled: bool) -> Self {
    Self {
      enabled,
      client_supports_roots: false,
      in_flight_id: None,
      next_seq: 1,
      resync_needed: false,
    }
  }

  fn on_initialize(&mut self, msg: &JsonValue) {
    if !self.client_supports_roots
      && msg.get("jsonrpc").and_then(JsonValue::as_str) == Some("2.0")
      && msg.get("id").is_some()
      && msg.get("method").and_then(JsonValue::as_str) == Some("initialize")
      && matches!(
        msg
          .get("params")
          .and_then(|p| p.get("capabilities"))
          .and_then(|c| c.get("roots")),
        Some(JsonValue::Object(_))
      )
    {
      self.client_supports_roots = true;
    }
  }

  fn take_roots_list_request(&mut self, queue_if_in_flight: bool) -> Option<JsonValue> {
    if !self.enabled || !self.client_supports_roots {
      return None;
    }
    if self.in_flight_id.is_some() {
      if queue_if_in_flight {
        self.resync_needed = true;
      }
      return None;
    }
    let id = format!("kvor-roots-{}", self.next_seq);
    self.next_seq = self.next_seq.saturating_add(1);
    self.in_flight_id = Some(id.clone());
    Some(obj([
      ("jsonrpc", "2.0".into()),
      ("id", id.into()),
      ("method", "roots/list".into()),
      ("params", obj(Vec::<(&str, JsonValue)>::new())),
    ]))
  }

  fn handle_response(&mut self, msg: &JsonValue, session: &WorkspaceSession) -> Option<JsonValue> {
    let id_matches = msg
      .get("id")
      .and_then(JsonValue::as_str)
      .is_some_and(|id| self.in_flight_id.as_deref() == Some(id));
    if !id_matches {
      return None;
    }
    self.in_flight_id = None;
    if self.enabled
      && msg.get("error").is_none()
      && let Some(items) = msg
        .get("result")
        .and_then(|r| r.get("roots"))
        .and_then(JsonValue::as_array)
    {
      let uris: Vec<String> = items
        .iter()
        .take(MAX_RAW_HOST_URIS)
        .filter_map(|item| item.get("uri").and_then(JsonValue::as_str).map(str::to_owned))
        .collect();
      let _ = session.update_roots_from_host(&uris);
    }
    if self.resync_needed {
      self.resync_needed = false;
      return self.take_roots_list_request(false);
    }
    None
  }
}

fn is_jsonrpc_response(msg: &JsonValue) -> bool {
  matches!(msg, JsonValue::Object(_))
    && msg.get("jsonrpc").and_then(JsonValue::as_str) == Some("2.0")
    && msg.get("method").is_none()
    && msg.get("id").is_some()
    && (msg.get("result").is_some() || msg.get("error").is_some())
}

fn is_roots_notification(msg: &JsonValue) -> Option<bool> {
  if !matches!(msg, JsonValue::Object(_))
    || msg.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0")
    || msg.get("id").is_some()
  {
    return None;
  }
  match msg.get("method").and_then(JsonValue::as_str) {
    Some("notifications/initialized") => Some(false),
    Some("notifications/roots/list_changed") => Some(true),
    _ => None,
  }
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
          ("instructions", mcp_instructions_for_session(&self.session, ro).into()),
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
  let dynamic_enabled = config.dynamic_roots && session.dynamic_roots();
  let (disp, mut bw, mut rb, mut wb) = (McpDispatcher::new(session).with_read_only(config.read_only), BufWriter::with_capacity(64 * 1024, writer), Vec::with_capacity(4096), Vec::with_capacity(4096));
  let mut roots_sync = RootsSyncState::new(dynamic_enabled);
  let res = (|| -> Result<(), McpWireError> {
    while let Some((st, parsed)) = read_frame(&mut reader, &mut rb)? {
      match parsed {
        Ok(JsonValue::Array(batch)) => {
          if batch.is_empty() || batch.len() > 64 {
            write_mcp_frame(&mut bw, &rpc_response_err(JsonValue::Null, -32600, "Invalid Request"), st, &mut wb)?;
          } else {
            let (mut replies, mut deferred, mut follow_up_req) = (Vec::with_capacity(batch.len()), Vec::new(), None);
            for item in &batch {
              if is_jsonrpc_response(item) {
                if let Some(req) = roots_sync.handle_response(item, &disp.session) {
                  follow_up_req = Some(req);
                }
                continue;
              }
              if let Some(queue_if_in_flight) = is_roots_notification(item) {
                if let Some(req) = roots_sync.take_roots_list_request(queue_if_in_flight) {
                  follow_up_req = Some(req);
                }
                continue;
              }
              roots_sync.on_initialize(item);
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
            if let Some(req) = follow_up_req {
              write_mcp_frame(&mut bw, &req, st, &mut wb)?;
            }
          }
        }
        Ok(v) => {
          if is_jsonrpc_response(&v) {
            if let Some(req) = roots_sync.handle_response(&v, &disp.session) {
              write_mcp_frame(&mut bw, &req, st, &mut wb)?;
            }
          } else if let Some(queue_if_in_flight) = is_roots_notification(&v) {
            if let Some(req) = roots_sync.take_roots_list_request(queue_if_in_flight) {
              write_mcp_frame(&mut bw, &req, st, &mut wb)?;
            }
          } else {
            roots_sync.on_initialize(&v);
            if let Some((rep, pending)) = disp.eval_one(&v) {
              write_mcp_frame(&mut bw, &rep, st, &mut wb)?;
              if let Some((tr, err, dur)) = pending {
                disp.session.telemetry().record_mcp_wire(&tr, err, dur, Some(rb.trim_ascii()), &v, Some(&wb), &rep);
              }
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

  #[test]
  fn dynamic_initialize_instructions_bounded_and_reflect_stacks() -> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = std::env::temp_dir().join(format!("km-instr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let ws_markerless = temp_dir.join("markerless");
    let ws_rust = temp_dir.join("rust_repo");
    let ws_all = temp_dir.join("all_stacks");
    std::fs::create_dir_all(&ws_markerless)?;
    std::fs::create_dir_all(&ws_rust)?;
    std::fs::create_dir_all(&ws_all)?;

    std::fs::write(ws_rust.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;

    for f in [
      "Cargo.toml",
      "go.mod",
      "pyproject.toml",
      "package.json",
      "svelte.config.js",
      "astro.config.mjs",
      "pom.xml",
      ".taplo.toml",
      ".tvek.toml",
    ] {
      std::fs::write(ws_all.join(f), b"")?;
    }

    let allowed = kvor_core::AllowedRoots::new([&ws_markerless, &ws_rust, &ws_all])?;

    // Markerless -> auto(markerless)
    let s_ml = Arc::new(WorkspaceSession::new(allowed.clone(), &ws_markerless)?);
    for ro in [false, true] {
      let ins = mcp_instructions_for_session(&s_ml, ro);
      assert!(ins.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
      assert!(ins.contains("auto(markerless)"));
    }
    s_ml.shutdown();

    // Strict empty -> none (strict)
    let s_strict = Arc::new(
      WorkspaceSession::new(allowed.clone(), &ws_markerless)?
        .with_tool_filter(kvor_core::ToolFilter::strict()),
    );
    let ins_strict = mcp_instructions_for_session(&s_strict, false);
    assert!(ins_strict.len() <= MAX_MCP_INSTRUCTIONS_BYTES && ins_strict.contains("none (strict)"));
    s_strict.shutdown();

    // Single Rust stack (untrusted) -> rust-analyzer(untrusted) & taplo, zero raw paths
    let s_rust = Arc::new(
      WorkspaceSession::new(allowed.clone(), &ws_rust)?
        .with_trust_policy(kvor_core::TrustPolicy::untrusted()),
    );
    let ins_rust = mcp_instructions_for_session(&s_rust, true);
    assert!(ins_rust.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(ins_rust.contains("Active stacks: rust."));
    assert!(ins_rust.contains("rust-analyzer(untrusted)"));
    assert!(ins_rust.contains("taplo("));
    assert!(!ins_rust.contains("rust_repo"));
    s_rust.shutdown();

    // All 6 stacks + companions + --read-only MUST still fit <= 900 bytes with all required keywords
    let s_all = Arc::new(
      WorkspaceSession::new(allowed, &ws_all)?
        .with_trust_policy(kvor_core::TrustPolicy::untrusted()),
    );
    let ins_all = mcp_instructions_for_session(&s_all, true);
    assert!(ins_all.len() <= MAX_MCP_INSTRUCTIONS_BYTES, "len={}: {ins_all}", ins_all.len());
    for kw in [
      "file_outline",
      "include_callers",
      "changes",
      "get_diagnostics",
      "validate_edit",
      "server_status",
      "indexing",
      "wait_ready_ms",
      "untrusted_skipped",
      "stack_inactive",
    ] {
      assert!(ins_all.contains(kw), "missing keyword {kw}");
    }
    s_all.shutdown();
    let _ = std::fs::remove_dir_all(&temp_dir);
    Ok(())
  }

  #[test]
  fn dynamic_roots_sync_interleaves_without_deadlock_and_drops_unmatched_responses() -> Result<(), Box<dyn std::error::Error>> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!("km-dyn-roots-{}-{nonce}", std::process::id()));
    let init_ws = base.join("init");
    let host_ws1 = base.join("host1");
    let host_ws2 = base.join("host2");
    std::fs::create_dir_all(&init_ws)?;
    std::fs::create_dir_all(&host_ws1)?;
    std::fs::create_dir_all(&host_ws2)?;
    let ws1_c = kvor_core::strip_windows_verbatim_prefix(&std::fs::canonicalize(&host_ws1)?);
    let ws2_c = kvor_core::strip_windows_verbatim_prefix(&std::fs::canonicalize(&host_ws2)?);
    let uri1 = kvor_core::path_to_file_uri(&ws1_c)?;
    let uri2 = kvor_core::path_to_file_uri(&ws2_c)?;

    // Enabled flow: initialize -> initialized -> ping (before reply!) -> unmatched resp -> list_changed x2 (coalesced) -> reply 1 -> reply 2
    let sess = Arc::new(
      WorkspaceSession::new(kvor_core::AllowedRoots::new([&init_ws])?, &init_ws)?
        .with_dynamic_roots(true)
        .with_trust_policy(kvor_core::TrustPolicy::untrusted()),
    );
    let resp1 = format!(r#"{{"jsonrpc":"2.0","id":"kvor-roots-1","result":{{"roots":[{{"uri":"{uri1}"}}]}}}}"#);
    let resp2 = format!(r#"{{"jsonrpc":"2.0","id":"kvor-roots-2","result":{{"roots":[{{"uri":"{uri2}"}}]}}}}"#);
    let input = format!(
      "{}\n{}\n{}\n{}\n{}\n{}\n{resp1}\n{resp2}\n",
      r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"roots":{"listChanged":true}}}}"#,
      r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
      r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
      r#"{"jsonrpc":"2.0","id":"stale-99","result":{"roots":[]}}"#,
      r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
      r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
    );
    let mut out = Vec::new();
    run_stdio_server_with_config(
      io::Cursor::new(input),
      &mut out,
      Arc::clone(&sess),
      McpConfig { read_only: false, dynamic_roots: true },
    )?;
    let frames: Vec<JsonValue> = String::from_utf8(out)?
      .lines()
      .map(kvor_json::parse_json)
      .collect::<Result<_, _>>()?;
    // Expected frames: init reply, kvor-roots-1 req, ping reply, kvor-roots-2 req (no -32600 for stale-99!)
    assert_eq!(frames.len(), 4, "frames={frames:?}");
    assert_eq!(frames[0].get("id").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(frames[1].get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));
    assert_eq!(frames[1].get("method").and_then(JsonValue::as_str), Some("roots/list"));
    assert_eq!(frames[2].get("id").and_then(JsonValue::as_i64), Some(2));
    assert_eq!(frames[3].get("id").and_then(JsonValue::as_str), Some("kvor-roots-2"));
    assert_eq!(sess.active_workspace(), ws2_c);
    assert!(!sess.trust_policy().is_trusted(&ws2_c));

    // Static mode (dynamic_roots: false) never emits roots/list and ignores host roots.
    let sess_static = Arc::new(WorkspaceSession::new(kvor_core::AllowedRoots::new([&init_ws])?, &init_ws)?);
    let static_init_c = sess_static.active_workspace();
    let static_in = format!(
      "{}\n{}\n{resp1}\n",
      r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"roots":{"listChanged":true}}}}"#,
      r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    let mut static_out = Vec::new();
    run_stdio_server_with_config(
      io::Cursor::new(static_in),
      &mut static_out,
      Arc::clone(&sess_static),
      McpConfig::default(),
    )?;
    let static_frames: Vec<JsonValue> = String::from_utf8(static_out)?
      .lines()
      .map(kvor_json::parse_json)
      .collect::<Result<_, _>>()?;
    assert_eq!(static_frames.len(), 1);
    assert_eq!(sess_static.active_workspace(), static_init_c);

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
  }
}
