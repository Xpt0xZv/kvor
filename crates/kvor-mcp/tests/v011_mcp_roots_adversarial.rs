#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, MAX_HOST_ROOTS, MAX_HOST_URI_BYTES, MAX_RAW_HOST_URIS, ToolFilter, TrustPolicy,
  WorkspaceSession, path_to_file_uri, strip_windows_verbatim_prefix,
};
use kvor_json::{JsonValue, obj, parse_json, to_json_string};
use kvor_mcp::{McpConfig, WireStyle, run_stdio_server_with_config, write_mcp_frame};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-v011-mcp-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct ChR {
  rx: Receiver<Vec<u8>>,
  cur: Cursor<Vec<u8>>,
}

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.cur.position() >= self.cur.get_ref().len() as u64 {
      let Ok(chunk) = self.rx.recv() else {
        return Ok(0);
      };
      self.cur = Cursor::new(chunk);
    }
    self.cur.read(out)
  }
}

struct ChW {
  tx: SyncSender<Vec<u8>>,
}

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    let _ = self.tx.send(data.to_vec());
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

struct LiveMcpHarness {
  to_server: SyncSender<Vec<u8>>,
  from_server: BufReader<ChR>,
  handle: Option<thread::JoinHandle<Result<(), kvor_mcp::McpWireError>>>,
}

impl LiveMcpHarness {
  fn spawn(session: Arc<WorkspaceSession>, config: McpConfig) -> Self {
    let (in_tx, in_rx) = mpsc::sync_channel(128);
    let (out_tx, out_rx) = mpsc::sync_channel(128);
    let handle = thread::spawn(move || {
      let reader = BufReader::new(ChR { rx: in_rx, cur: Cursor::new(Vec::new()) });
      let writer = BufWriter::new(ChW { tx: out_tx });
      run_stdio_server_with_config(reader, writer, session, config)
    });
    Self {
      to_server: in_tx,
      from_server: BufReader::new(ChR { rx: out_rx, cur: Cursor::new(Vec::new()) }),
      handle: Some(handle),
    }
  }

  fn send_ndjson(&self, val: &JsonValue) -> TestResult {
    let mut line = to_json_string(val).into_bytes();
    line.push(b'\n');
    self.to_server.send(line)?;
    Ok(())
  }

  fn recv_ndjson(&mut self) -> TestResult<JsonValue> {
    let mut line = String::new();
    let n = self.from_server.read_line(&mut line)?;
    if n == 0 {
      return Err("unexpected EOF reading MCP server NDJSON frame".into());
    }
    Ok(parse_json(line.trim_end())?)
  }

  fn finish(mut self) -> TestResult {
    drop(self.to_server);
    if let Some(h) = self.handle.take() {
      let res = h.join().map_err(|_| "MCP server thread panicked")?;
      res?;
    }
    Ok(())
  }
}

fn canon_clean(p: &Path) -> TestResult<PathBuf> {
  Ok(strip_windows_verbatim_prefix(&fs::canonicalize(p)?))
}

fn init_msg(id: u64, with_roots_cap: bool) -> JsonValue {
  let caps = if with_roots_cap {
    obj([("roots", obj([("listChanged", true.into())]))])
  } else {
    obj(Vec::<(&str, JsonValue)>::new())
  };
  obj([
    ("jsonrpc", "2.0".into()),
    ("id", id.into()),
    ("method", "initialize".into()),
    (
      "params",
      obj([("protocolVersion", "2025-06-18".into()), ("capabilities", caps)]),
    ),
  ])
}

fn notif(method: &str) -> JsonValue {
  obj([("jsonrpc", "2.0".into()), ("method", method.into())])
}

fn set_ws_call(id: u64, path: &Path) -> JsonValue {
  obj([
    ("jsonrpc", "2.0".into()),
    ("id", id.into()),
    ("method", "tools/call".into()),
    (
      "params",
      obj([
        ("name", "set_workspace".into()),
        ("arguments", obj([("path", path.display().to_string().into())])),
      ]),
    ),
  ])
}

fn roots_resp(id: &str, uris: &[String]) -> JsonValue {
  let items: Vec<JsonValue> = uris.iter().map(|u| obj([("uri", u.as_str().into())])).collect();
  obj([
    ("jsonrpc", "2.0".into()),
    ("id", id.into()),
    ("result", obj([("roots", JsonValue::Array(items))])),
  ])
}

fn tool_reply(resp: &JsonValue) -> TestResult<(bool, JsonValue)> {
  let res = resp.get("result").ok_or("missing result on tool call")?;
  let txt = res
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("missing content[0].text")?;
  Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(txt)?))
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(link)
      .arg(target)
      .output()
      .is_ok_and(|o| o.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

#[test]
fn handshake_interleaved_tools_call_and_dynamic_root_switch() -> TestResult {
  let tmp = Tmp::new("handshake")?;
  let init_ws = tmp.0.join("init_ws");
  let host_ws1 = tmp.0.join("host_ws1");
  fs::create_dir_all(&init_ws)?;
  fs::create_dir_all(&host_ws1)?;
  let init_c = canon_clean(&init_ws)?;
  let host1_c = canon_clean(&host_ws1)?;
  let host1_uri = path_to_file_uri(&host1_c)?;

  let session = Arc::new(
    WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?
      .with_dynamic_roots(true)
      .with_trust_policy(TrustPolicy::untrusted()),
  );
  let mut harness = LiveMcpHarness::spawn(
    Arc::clone(&session),
    McpConfig { read_only: false, dynamic_roots: true },
  );

  // 1. initialize with capabilities.roots.listChanged = true.
  harness.send_ndjson(&init_msg(1, true))?;
  let init_rep = harness.recv_ndjson()?;
  assert_eq!(init_rep.get("id").and_then(JsonValue::as_i64), Some(1));
  assert!(init_rep.get("result").is_some());

  // 2. notifications/initialized -> server emits kvor-roots-1 request.
  harness.send_ndjson(&notif("notifications/initialized"))?;
  let roots_req = harness.recv_ndjson()?;
  assert_eq!(roots_req.get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));
  assert_eq!(roots_req.get("method").and_then(JsonValue::as_str), Some("roots/list"));
  assert!(matches!(roots_req.get("params"), Some(JsonValue::Object(entries)) if entries.is_empty()));

  // 3. Interleaved tools/call BEFORE replying to kvor-roots-1 must NOT deadlock.
  harness.send_ndjson(&set_ws_call(2, &host1_c))?;
  let pre_err = harness.recv_ndjson()?;
  assert_eq!(pre_err.get("id").and_then(JsonValue::as_i64), Some(2));
  let (is_err, body) = tool_reply(&pre_err)?;
  assert!(is_err && body.get("error").and_then(JsonValue::as_str) == Some("path_error"));

  harness.send_ndjson(&set_ws_call(3, &init_c))?;
  let pre_ok = harness.recv_ndjson()?;
  assert_eq!(pre_ok.get("id").and_then(JsonValue::as_i64), Some(3));
  let (is_err_ok, _) = tool_reply(&pre_ok)?;
  assert!(!is_err_ok);

  // 4. Reply to kvor-roots-1 with host_ws1. Now tools/call succeeds inside host_ws1,
  //    and init_ws is no longer allowed.
  harness.send_ndjson(&roots_resp("kvor-roots-1", &[host1_uri]))?;
  harness.send_ndjson(&set_ws_call(4, &host1_c))?;
  let post_ok = harness.recv_ndjson()?;
  assert_eq!(post_ok.get("id").and_then(JsonValue::as_i64), Some(4));
  let (post_err, _) = tool_reply(&post_ok)?;
  assert!(!post_err);

  harness.send_ndjson(&set_ws_call(5, &init_c))?;
  let old_denied = harness.recv_ndjson()?;
  assert_eq!(old_denied.get("id").and_then(JsonValue::as_i64), Some(5));
  let (old_is_err, old_body) = tool_reply(&old_denied)?;
  assert!(old_is_err && old_body.get("error").and_then(JsonValue::as_str) == Some("path_error"));

  assert_eq!(session.active_workspace(), host1_c);
  assert!(!session.trust_policy().is_trusted(&host1_c));
  harness.finish()?;
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn list_changed_coalesces_switches_workspace_never_grants_trust_and_recovers_errors() -> TestResult {
  let tmp = Tmp::new("resync")?;
  let kvor_dir = tmp.0.join("kvor_state");
  let init_ws = tmp.0.join("init");
  let ws_a = tmp.0.join("ws_a");
  let ws_b = tmp.0.join("ws_b");
  let ws_c = tmp.0.join("ws_c");
  for d in [&kvor_dir, &init_ws, &ws_a, &ws_b, &ws_c] {
    fs::create_dir_all(d)?;
  }
  fs::write(ws_b.join("Cargo.toml"), "[package]\nname = \"b\"\nversion = \"0.1.0\"\n")?;
  let ws_alpha = canon_clean(&ws_a)?;
  let ws_beta = canon_clean(&ws_b)?;
  let ws_gamma = canon_clean(&ws_c)?;
  let uri_alpha = path_to_file_uri(&ws_alpha)?;
  let uri_beta = path_to_file_uri(&ws_beta)?;
  let uri_gamma = path_to_file_uri(&ws_gamma)?;

  let session = Arc::new(
    WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?
      .with_dynamic_roots(true)
      .with_tool_filter(ToolFilter::strict())
      .with_trust_store_dir(kvor_dir.clone()),
  );
  let mut harness = LiveMcpHarness::spawn(
    Arc::clone(&session),
    McpConfig { read_only: false, dynamic_roots: true },
  );

  // Batch [initialize, notifications/initialized] -> init reply then kvor-roots-1.
  harness.send_ndjson(&JsonValue::Array(vec![
    init_msg(1, true),
    notif("notifications/initialized"),
  ]))?;
  let batch_rep = harness.recv_ndjson()?;
  let batch_arr = batch_rep.as_array().ok_or("expected batch reply array")?;
  assert_eq!(batch_arr.len(), 1);
  assert_eq!(batch_arr[0].get("id").and_then(JsonValue::as_i64), Some(1));
  let req1 = harness.recv_ndjson()?;
  assert_eq!(req1.get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));

  // A request with matching id + method="ping" is NOT a response; it must not consume in_flight_id.
  harness.send_ndjson(&obj([
    ("jsonrpc", "2.0".into()),
    ("id", "kvor-roots-1".into()),
    ("method", "ping".into()),
  ]))?;
  let ping_rep = harness.recv_ndjson()?;
  assert_eq!(ping_rep.get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));
  assert!(ping_rep.get("result").is_some());

  // Request with id on notifications/roots/list_changed is a request (-32601), not a notification.
  harness.send_ndjson(&obj([
    ("jsonrpc", "2.0".into()),
    ("id", 77.into()),
    ("method", "notifications/roots/list_changed".into()),
  ]))?;
  let bad_notif = harness.recv_ndjson()?;
  assert_eq!(bad_notif.get("id").and_then(JsonValue::as_i64), Some(77));
  assert_eq!(bad_notif.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32601));

  // Burst of 3 real list_changed notifications while kvor-roots-1 is in flight coalesces to 1 resync.
  for _ in 0..3 {
    harness.send_ndjson(&notif("notifications/roots/list_changed"))?;
  }
  harness.send_ndjson(&roots_resp("kvor-roots-1", &[uri_alpha]))?;
  let req2 = harness.recv_ndjson()?;
  assert_eq!(req2.get("id").and_then(JsonValue::as_str), Some("kvor-roots-2"));
  assert_eq!(session.active_workspace(), ws_alpha);

  // Switch active_workspace from ws_alpha -> ws_beta by dropping ws_alpha from roots list.
  harness.send_ndjson(&roots_resp("kvor-roots-2", &[uri_beta]))?;
  harness.send_ndjson(&set_ws_call(2, &ws_alpha))?;
  let ws_a_err = harness.recv_ndjson()?;
  let (a_is_err, a_body) = tool_reply(&ws_a_err)?;
  assert!(a_is_err && a_body.get("error").and_then(JsonValue::as_str) == Some("path_error"));
  assert_eq!(session.active_workspace(), ws_beta);
  assert!(!session.trust_policy().is_trusted(&ws_beta));
  assert!(!kvor_dir.join("trusted-workspaces.json").exists());

  // Error response to roots/list must clear in_flight_id so subsequent list_changed succeeds.
  harness.send_ndjson(&notif("notifications/roots/list_changed"))?;
  let req3 = harness.recv_ndjson()?;
  assert_eq!(req3.get("id").and_then(JsonValue::as_str), Some("kvor-roots-3"));
  harness.send_ndjson(&obj([
    ("jsonrpc", "2.0".into()),
    ("id", "kvor-roots-3".into()),
    ("error", obj([("code", (-32601).into()), ("message", "unsupported".into())])),
  ]))?;
  assert_eq!(session.active_workspace(), ws_beta);

  // Malformed result clears in_flight_id without panicking or dropping prior roots.
  harness.send_ndjson(&notif("notifications/roots/list_changed"))?;
  let req4 = harness.recv_ndjson()?;
  assert_eq!(req4.get("id").and_then(JsonValue::as_str), Some("kvor-roots-4"));
  harness.send_ndjson(&obj([
    ("jsonrpc", "2.0".into()),
    ("id", "kvor-roots-4".into()),
    ("result", obj([("roots", "not-an-array".into())])),
  ]))?;
  assert_eq!(session.active_workspace(), ws_beta);

  // Mixed malformed entries inside roots array still extract valid URI string.
  harness.send_ndjson(&notif("notifications/roots/list_changed"))?;
  let req5 = harness.recv_ndjson()?;
  assert_eq!(req5.get("id").and_then(JsonValue::as_str), Some("kvor-roots-5"));
  harness.send_ndjson(&obj([
    ("jsonrpc", "2.0".into()),
    ("id", "kvor-roots-5".into()),
    (
      "result",
      obj([(
        "roots",
        JsonValue::Array(vec![
          obj([("uri", 123.into())]),
          obj([("name", "missing-uri".into())]),
          obj([("uri", uri_gamma.as_str().into())]),
        ]),
      )]),
    ),
  ]))?;
  harness.send_ndjson(&set_ws_call(3, &ws_gamma))?;
  let ok_c = harness.recv_ndjson()?;
  let (c_err, _) = tool_reply(&ok_c)?;
  assert!(!c_err);
  assert_eq!(session.active_workspace(), ws_gamma);
  assert!(!session.trust_policy().is_trusted(&ws_gamma));
  assert!(!kvor_dir.join("trusted-workspaces.json").exists());

  harness.finish()?;
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn adversarial_host_roots_rejected_fail_closed_and_capped() -> TestResult {
  let tmp = Tmp::new("adv-roots")?;
  let protected_state = tmp.0.join("protected_state");
  let init_ws = tmp.0.join("safe_init");
  let repo = tmp.0.join("repo");
  let git_dir = repo.join(".git");
  let ssh_dir = tmp.0.join(".ssh");
  let kvor_dir = tmp.0.join(".kvor");
  let kvor_stats = kvor_dir.join("stats");
  let regular_file = tmp.0.join("file.txt");
  let link_dir = tmp.0.join("sym_repo");
  for d in [&protected_state, &init_ws, &repo, &git_dir, &ssh_dir, &kvor_dir, &kvor_stats] {
    fs::create_dir_all(d)?;
  }
  fs::write(&regular_file, "not a dir")?;

  let init_c = canon_clean(&init_ws)?;
  let repo_c = canon_clean(&repo)?;
  let repo_uri = path_to_file_uri(&repo_c)?;
  let protected_uri = path_to_file_uri(&canon_clean(&protected_state)?)?;
  let fs_root_uris: Vec<String> = if cfg!(windows) {
    vec!["file:///C:/".to_owned(), "file:///C:%5C".to_owned(), "file:///C:".to_owned(), "file:///".to_owned()]
  } else {
    vec!["file:///".to_owned(), "file://localhost/".to_owned()]
  };

  let mut bad_uris = vec![
    String::new(),
    "http://example.com/repo".to_owned(),
    "https://example.com/repo".to_owned(),
    repo_uri.replacen("file://", "FILE://", 1),
    "file://server/share/repo".to_owned(),
    "file:////server/share/repo".to_owned(),
    "file://localhost//server/share/repo".to_owned(),
    "file://127.0.0.1/repo".to_owned(),
    repo_uri.replacen("file:///", "file://local%68ost/", 1),
    repo_uri.replacen("file:///", "file://user@localhost/", 1),
    format!("{repo_uri}/../repo"),
    format!("{repo_uri}/./"),
    format!("{repo_uri}/%2e%2e/repo"),
    format!("{repo_uri}%5c..%5crepo"),
    format!("{repo_uri}%00"),
    format!("{repo_uri}%0a"),
    format!("{repo_uri}%0d"),
    format!("{repo_uri}%1f"),
    format!("{repo_uri}%7f"),
    format!("{repo_uri}%e2%80%ae"),
    format!("{repo_uri}\u{202E}"),
    format!("{repo_uri}\u{2066}"),
    format!("{repo_uri}\u{FEFF}"),
    format!("{repo_uri}%2"),
    format!("{repo_uri}%ZZ"),
    format!("{repo_uri}%ff"),
    format!("{repo_uri}%20"),
    format!("{repo_uri}:stream"),
    format!("{repo_uri}/CON"),
    format!("{repo_uri}/missing_dir"),
    path_to_file_uri(&canon_clean(&git_dir)?)?,
    path_to_file_uri(&canon_clean(&ssh_dir)?)?,
    path_to_file_uri(&canon_clean(&kvor_dir)?)?,
    path_to_file_uri(&canon_clean(&kvor_stats)?)?,
    protected_uri,
    path_to_file_uri(&canon_clean(&regular_file)?)?,
    format!("file:///{}", "a".repeat(MAX_HOST_URI_BYTES)),
  ];
  bad_uris.extend(fs_root_uris);
  if make_dir_link(&repo_c, &link_dir) {
    let abs_link = if link_dir.is_absolute() {
      link_dir.clone()
    } else {
      std::env::current_dir()?.join(&link_dir)
    };
    bad_uris.push(path_to_file_uri(&abs_link)?);
    bad_uris.push(format!("{}/", path_to_file_uri(&abs_link)?));
  }

  let session = Arc::new(
    WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?
      .with_dynamic_roots(true)
      .with_trust_store_dir(protected_state),
  );
  // Every individual adversarial URI must be rejected fail-closed with 0 accepted roots.
  for bad in &bad_uris {
    assert_eq!(
      session.update_roots_from_host(std::slice::from_ref(bad)),
      0,
      "adversarial host root URI was unexpectedly accepted: {bad:?}"
    );
    assert_eq!(session.active_workspace(), init_c);
  }

  // Raw URI cap (64): 64 invalid URIs followed by 1 valid URI yields 0 accepted.
  let mut overflow_raw: Vec<String> = (0..MAX_RAW_HOST_URIS)
    .map(|i| format!("http://invalid.example/{i}"))
    .collect();
  overflow_raw.push(repo_uri.clone());
  assert_eq!(session.update_roots_from_host(&overflow_raw), 0);
  assert_eq!(session.active_workspace(), init_c);

  // Accepted root cap (32): 40 valid dirs -> only first 32 accepted.
  let mut many_dirs = Vec::with_capacity(MAX_HOST_ROOTS + 8);
  let mut many_uris = Vec::with_capacity(MAX_HOST_ROOTS + 8);
  for i in 0..(MAX_HOST_ROOTS + 8) {
    let d = tmp.0.join(format!("ws_{i:02}"));
    fs::create_dir_all(&d)?;
    let dc = canon_clean(&d)?;
    many_uris.push(path_to_file_uri(&dc)?);
    many_dirs.push(dc);
  }
  assert_eq!(session.update_roots_from_host(&many_uris), MAX_HOST_ROOTS);
  assert_eq!(session.active_workspace(), many_dirs[0]);
  let allowed = session.allowed_roots();
  assert!(allowed.contains(&many_dirs[MAX_HOST_ROOTS - 1]));
  assert!(!allowed.contains(&many_dirs[MAX_HOST_ROOTS]));

  // Mixed invalid + valid over MCP stdio accepts only the valid root and switches.
  let mut mixed = vec![
    "http://evil.example/repo".to_owned(),
    "file://server/share/repo".to_owned(),
    format!("{repo_uri}/../repo"),
    repo_uri,
  ];
  mixed.push("file:///".to_owned());
  let mut harness = LiveMcpHarness::spawn(
    Arc::clone(&session),
    McpConfig { read_only: false, dynamic_roots: true },
  );
  harness.send_ndjson(&init_msg(1, true))?;
  let _ = harness.recv_ndjson()?;
  harness.send_ndjson(&notif("notifications/initialized"))?;
  let req = harness.recv_ndjson()?;
  assert_eq!(req.get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));
  harness.send_ndjson(&roots_resp("kvor-roots-1", &mixed))?;
  harness.send_ndjson(&set_ws_call(2, &repo_c))?;
  let ok = harness.recv_ndjson()?;
  let (is_err, _) = tool_reply(&ok)?;
  assert!(!is_err);
  assert_eq!(session.active_workspace(), repo_c);
  harness.finish()?;
  Ok(())
}

#[test]
fn static_mode_non_object_caps_content_length_and_unmatched_responses() -> TestResult {
  let tmp = Tmp::new("static")?;
  let init_ws = tmp.0.join("init");
  let host_ws = tmp.0.join("host");
  fs::create_dir_all(&init_ws)?;
  fs::create_dir_all(&host_ws)?;
  let init_c = canon_clean(&init_ws)?;
  let host_uri = path_to_file_uri(&canon_clean(&host_ws)?)?;

  // 1. config.dynamic_roots=false ignores everything even if session.dynamic_roots=true.
  let s1 = Arc::new(WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?.with_dynamic_roots(true));
  let input_static = [
    to_json_string(&init_msg(1, true)),
    to_json_string(&notif("notifications/initialized")),
    to_json_string(&notif("notifications/roots/list_changed")),
    to_json_string(&roots_resp("kvor-roots-1", std::slice::from_ref(&host_uri))),
    to_json_string(&roots_resp("unmatched-str", &[])),
    r#"{"jsonrpc":"2.0","id":42,"result":{}}"#.to_owned(),
    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"x"}}"#.to_owned(),
    to_json_string(&JsonValue::Array(vec![
      roots_resp("stale-in-batch", &[]),
      obj([("jsonrpc", "2.0".into()), ("id", 2.into()), ("method", "ping".into())]),
    ])),
  ]
  .join("\n")
    + "\n";
  let mut out1 = Vec::new();
  run_stdio_server_with_config(
    Cursor::new(input_static),
    &mut out1,
    Arc::clone(&s1),
    McpConfig { read_only: false, dynamic_roots: false },
  )?;
  let frames1: Vec<JsonValue> = String::from_utf8(out1)?
    .lines()
    .map(parse_json)
    .collect::<Result<_, _>>()?;
  // Only initialize (id 1) and batch ping (id 2) replies; zero roots/list, zero -32600.
  assert_eq!(frames1.len(), 2, "frames1={frames1:?}");
  assert_eq!(frames1[0].get("id").and_then(JsonValue::as_i64), Some(1));
  assert_eq!(frames1[1].as_array().and_then(|a| a.first()).and_then(|m| m.get("id")).and_then(JsonValue::as_i64), Some(2));
  assert_eq!(s1.active_workspace(), init_c);

  // 2. session.dynamic_roots=false disables dynamic roots even if config.dynamic_roots=true.
  let s2 = Arc::new(WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?.with_dynamic_roots(false));
  assert_eq!(s2.update_roots_from_host(std::slice::from_ref(&host_uri)), 0);
  let mut out2 = Vec::new();
  let in2 = format!(
    "{}\n{}\n{}\n",
    to_json_string(&init_msg(1, true)),
    to_json_string(&notif("notifications/initialized")),
    to_json_string(&roots_resp("kvor-roots-1", std::slice::from_ref(&host_uri))),
  );
  run_stdio_server_with_config(
    Cursor::new(in2),
    &mut out2,
    Arc::clone(&s2),
    McpConfig { read_only: false, dynamic_roots: true },
  )?;
  let frames2: Vec<JsonValue> = String::from_utf8(out2)?
    .lines()
    .map(parse_json)
    .collect::<Result<_, _>>()?;
  assert_eq!(frames2.len(), 1);
  assert_eq!(s2.active_workspace(), init_c);

  // 3. Non-object capabilities.roots (true / null) never triggers roots/list.
  for roots_cap in [JsonValue::Bool(true), JsonValue::Null] {
    let s3 = Arc::new(WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?.with_dynamic_roots(true));
    let init = obj([
      ("jsonrpc", "2.0".into()),
      ("id", 1.into()),
      ("method", "initialize".into()),
      ("params", obj([("protocolVersion", "2025-06-18".into()), ("capabilities", obj([("roots", roots_cap)]))])),
    ]);
    let in3 = format!("{}\n{}\n", to_json_string(&init), to_json_string(&notif("notifications/initialized")));
    let mut out3 = Vec::new();
    run_stdio_server_with_config(
      Cursor::new(in3),
      &mut out3,
      s3,
      McpConfig { read_only: false, dynamic_roots: true },
    )?;
    assert_eq!(String::from_utf8(out3)?.lines().count(), 1);
  }

  // 4. Content-Length framing emits roots/list in Content-Length framing and processes reply.
  let s4 = Arc::new(WorkspaceSession::new(AllowedRoots::new([&init_ws])?, &init_ws)?.with_dynamic_roots(true));
  let mut cl_in = Vec::new();
  let mut scratch = Vec::new();
  for m in [
    init_msg(1, true),
    notif("notifications/initialized"),
    roots_resp("kvor-roots-1", &[host_uri]),
  ] {
    write_mcp_frame(&mut cl_in, &m, WireStyle::ContentLength, &mut scratch)?;
  }
  let mut cl_out = Vec::new();
  run_stdio_server_with_config(
    Cursor::new(cl_in),
    &mut cl_out,
    Arc::clone(&s4),
    McpConfig { read_only: false, dynamic_roots: true },
  )?;
  let cl_str = String::from_utf8(cl_out)?;
  assert!(cl_str.starts_with("Content-Length: "));
  assert!(cl_str.contains(r#""method":"roots/list""#));
  assert_eq!(s4.active_workspace(), canon_clean(&host_ws)?);
  Ok(())
}
