#![forbid(unsafe_code)]

use kvor_core::resources::parse_cgroup_v2_dir;
use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, FileEditRequest, HunkEdit, InspectSymbolOptions,
  MAX_SNIPPET_BYTES, PathError, ServerState, ToolFilter, ToolId, ToolScope, TrustPolicy,
  WorkspaceSession, has_control_or_bidi, has_reserved_device_name, path_to_file_uri,
  resolve_kvor_dir_with, run_check_with_options, scan_workspace_profile, strip_control_and_bidi,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine, norm_uri};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-rof-core-{tag}-{}-{nanos}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(v) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(v);
    }
    self.1.read(out)
  }
}

struct ChW(SyncSender<Vec<u8>>);

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
      return Ok(0);
    }
    self.0.send(data.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rng(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

#[test]
#[allow(clippy::too_many_lines)]
fn f_2d19d0b7_cold_multiline_snippets_over_256kib_and_nul_rejection() -> TestResult {
  let tmp = Tmp::new("cold-snip")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"snip\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn entry() {}\n")?;

  // > 256 KiB clean cold file (lines 1, 50, 500, 2000 all < 1 MiB)
  let mut big = String::with_capacity(320 * 1024);
  for i in 1..=5500_u32 {
    let _ = writeln!(big, "pub fn fn_{i:04}() {{ let _v = {i}; }} // pad_pad_pad_pad_pad_pad_pad");
  }
  assert!(big.len() > 256 * 1024);
  let big_path = ws.join("src/big.rs");
  fs::write(&big_path, &big)?;

  // Binary file with NUL byte inside chunk 1 (first 8 KiB)
  let nul1_path = ws.join("src/nul_chunk1.rs");
  fs::write(&nul1_path, b"pub fn nul1_line1() {}\npub fn bad\0line2() {}\n")?;

  // Binary file with clean line 1 (> 8 KiB padding before chunk 2), then NUL byte in chunk 2
  let mut nul2 = Vec::with_capacity(16 * 1024);
  nul2.extend_from_slice(b"pub fn nul2_line1() {}\n");
  for i in 2..=200_u32 {
    nul2.extend_from_slice(format!("// filler line {i:04} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n").as_bytes());
  }
  nul2.extend_from_slice(b"pub fn nul2_line201() { let _x = \"\0\"; }\n");
  assert!(nul2.len() > 8192);
  let nul2_path = ws.join("src/nul_chunk2.rs");
  fs::write(&nul2_path, &nul2)?;

  // > 256 KiB cold binary file with clean line 1 in chunk 1 and NUL byte in chunk 2 (bypasses read_utf8)
  let mut big_nul2 = Vec::with_capacity(270 * 1024);
  big_nul2.extend_from_slice(b"pub fn big_nul_line1() {}\n");
  for i in 2..=200_u32 {
    big_nul2.extend_from_slice(format!("// filler line {i:04} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n").as_bytes());
  }
  big_nul2.extend_from_slice(b"pub fn big_nul_line201() { let _x = \"\0\"; }\n");
  while big_nul2.len() <= 260 * 1024 {
    big_nul2.extend_from_slice(b"// trailing padding line xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
  }
  let big_nul2_path = ws.join("src/big_nul_chunk2.rs");
  fs::write(&big_nul2_path, &big_nul2)?;

  let big_u = path_to_file_uri(&big_path)?;
  let nul1_u = path_to_file_uri(&nul1_path)?;
  let nul2_u = path_to_file_uri(&nul2_path)?;
  let big_nul2_u = path_to_file_uri(&big_nul2_path)?;
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(32), mpsc::sync_channel(32));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (bu, n1u, n2u, bnu) = (big_u.clone(), nul1_u.clone(), nul2_u.clone(), big_nul2_u.clone());
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true,"definitionProvider":true,"referencesProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/hover" => obj([("contents", "fn entry()".into())]),
          "textDocument/definition" => JsonValue::Array(vec![
            obj([("uri", bu.clone().into()), ("range", rng(0, 7, 0, 14))]),
            obj([("uri", n1u.clone().into()), ("range", rng(0, 7, 0, 17))]),
            obj([("uri", n2u.clone().into()), ("range", rng(0, 7, 0, 17))]),
            obj([("uri", bnu.clone().into()), ("range", rng(0, 7, 0, 19))]),
          ]),
          "textDocument/references" => JsonValue::Array(vec![
            obj([("uri", bu.clone().into()), ("range", rng(49, 7, 49, 14))]),
            obj([("uri", bu.clone().into()), ("range", rng(499, 7, 499, 14))]),
            obj([("uri", bu.clone().into()), ("range", rng(1999, 7, 1999, 14))]),
            obj([("uri", n2u.clone().into()), ("range", rng(200, 7, 200, 19))]),
            obj([("uri", bnu.clone().into()), ("range", rng(200, 7, 200, 22))]),
          ]),
          "shutdown" => {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  });

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
  let rep = sess.inspect_symbol_options(
    Path::new("src/lib.rs"),
    OneBasedLine::new(1).ok_or("bad line")?,
    Some("entry"),
    0,
    None,
    InspectSymbolOptions {
      include_references: true,
      max_references: 10,
      cursor: None,
      include_callers: false,
      include_implementations: false,
      include_type_definition: false,
      include_callees: false,
      include_snippets: true,
    },
    CallOptions::default(),
  )?;
  sess.shutdown();

  let big_def = rep.definitions.iter().find(|d| d.file == "src/big.rs").ok_or("missing big def")?;
  assert!(big_def.snippet.as_deref().is_some_and(|s| s.contains("fn_0001") && s.len() <= MAX_SNIPPET_BYTES));
  for (ln, needle) in [(50_u32, "fn_0050"), (500, "fn_0500"), (2000, "fn_2000")] {
    let r = rep.prod_references.iter().find(|r| r.file == "src/big.rs" && r.line == ln).ok_or("missing big ref")?;
    assert!(r.snippet.as_deref().is_some_and(|s| s.contains(needle) && s.len() <= MAX_SNIPPET_BYTES), "line {ln} snippet={:?}", r.snippet);
  }
  let first_nul_def = rep.definitions.iter().find(|d| d.file == "src/nul_chunk1.rs").ok_or("missing n1 def")?;
  assert_eq!(first_nul_def.snippet, None, "NUL byte in chunk 1 must reject snippet");

  // Chunk 2 NUL in >256 KiB cold file must reject line 201 AND line 1 (read_bounded_snippet_lines must not return partial out).
  let big_nul_line201 = rep.prod_references.iter().find(|r| r.file == "src/big_nul_chunk2.rs" && r.line == 201).ok_or("missing big nul ref")?;
  assert_eq!(big_nul_line201.snippet, None, "cold >256 KiB NUL byte in chunk 2 must reject line 201");
  let big_nul_line1 = rep.definitions.iter().find(|d| d.file == "src/big_nul_chunk2.rs" && d.line == 1).ok_or("missing big nul def")?;
  assert_eq!(big_nul_line1.snippet, None, "cold >256 KiB binary file with NUL in chunk 2 must not leak partial line 1");

  // Chunk 2 NUL in <256 KiB file hits resolve_line_col_cached -> read_utf8 (8 KiB NUL scan only!) and leaks line 201!
  let small_nul_line201 = rep.prod_references.iter().find(|r| r.file == "src/nul_chunk2.rs" && r.line == 201).ok_or("missing n2 ref")?;
  assert_eq!(small_nul_line201.snippet, None, "NUL byte in chunk 2 must reject line 201 snippet");
  let small_nul_line1 = rep.definitions.iter().find(|d| d.file == "src/nul_chunk2.rs" && d.line == 1).ok_or("missing n2 def")?;
  assert_eq!(small_nul_line1.snippet, None, "binary file with NUL byte in chunk 2 must not leak partial line 1 snippet");
  Ok(())
}

#[test]
fn f_e05ae65b_pre_io_fast_and_check_skips_inactive_stray_files() -> TestResult {
  let tmp = Tmp::new("inactive-check")?;
  let ws = tmp.0.join("ws");
  let stray_dir = ws.join("stray");
  fs::create_dir_all(&stray_dir)?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"act\"\nversion = \"0.1.0\"\n")?;
  fs::write(stray_dir.join("notes.py"), "def stray() -> int:\n    return 1\n")?;
  fs::write(stray_dir.join("extra.ts"), "export const x: number = 1;\n")?;

  // Pre-I/O confinement check must remain < 20ms
  let al = AllowedRoots::new([&ws])?;
  let t0 = Instant::now();
  for bad in [
    r"C:\CON",
    r"C:\u:ads",
    r"\\.\pipe\evil",
    r"\??\UNC\198.51.100.7\share",
    r"\\198.51.100.7\share\a.rs",
    "../escape.rs",
    "NUL.json",
  ] {
    let err = run_check_with_options(&ws, &[PathBuf::from(bad)], 1, None, &TrustPolicy::untrusted(), &ToolFilter::default());
    assert!(err.is_err(), "must reject {bad}");
  }
  assert!(al.validate_workspace_dir(&ws).is_ok());
  assert!(t0.elapsed() < Duration::from_millis(20), "pre-I/O checks took {:?}", t0.elapsed());

  // Workspace check with ONLY stray inactive files skips them cleanly into skipped_inactive_files
  let rep = run_check_with_options(&ws, &[], 2, None, &TrustPolicy::untrusted(), &ToolFilter::default())?;
  assert_eq!(rep.checked_files, 0);
  // Cargo.toml (toml), notes.py (python), extra.ts (js_ts) are all inactive in a Rust-only workspace with no taplo/ruff/ty/ts markers
  assert_eq!(rep.skipped_inactive_files, 3, "expected 3 inactive files skipped, got {rep:?}");
  assert!(rep.inactive_stacks.contains(&"python"));
  assert!(rep.inactive_stacks.contains(&"js_ts"), "inactive_stacks={:?}", rep.inactive_stacks);
  assert!(rep.inactive_stacks.contains(&"toml"), "inactive_stacks={:?}", rep.inactive_stacks);
  assert!(rep.server_status.iter().any(|s| s.state == ServerState::StackInactive));
  Ok(())
}

#[test]
fn f_306fc626_scan_profile_secret_and_protected_root_strict_empty() -> TestResult {
  let tmp = Tmp::new("secret-prof")?;
  let protected_root = tmp.0.join("custom-state");
  for name in [".git", ".ssh", ".kvor"] {
    let d = tmp.0.join(name);
    fs::create_dir_all(&d)?;
    // Even if a marker and source file sit inside, it must return strict empty
    fs::write(d.join("Cargo.toml"), "[package]\nname = \"nope\"\n")?;
    fs::write(d.join("main.rs"), "fn main() {}\n")?;
    for filter in [ToolFilter::default(), ToolFilter::all()] {
      let prof = scan_workspace_profile(&d, &filter, &[]);
      assert!(!prof.markerless_fallback, "{name}: markerless_fallback must be false");
      assert!(prof.active_tools.is_empty(), "{name}: active_tools must be empty");
      assert!(prof.active_stacks.is_empty(), "{name}: active_stacks must be empty");
      assert_eq!(prof.scope, ToolScope::Strict, "{name}: scope must be Strict");
    }
  }
  fs::create_dir_all(&protected_root)?;
  fs::write(protected_root.join("pyproject.toml"), "[project]\nname = \"nope\"\n")?;
  let prof_prot = scan_workspace_profile(&protected_root, &ToolFilter::all(), std::slice::from_ref(&protected_root));
  assert!(!prof_prot.markerless_fallback);
  assert!(prof_prot.active_tools.is_empty());
  assert!(prof_prot.active_stacks.is_empty());
  assert_eq!(prof_prot.scope, ToolScope::Strict);
  Ok(())
}

#[test]
fn f_d14f972f_cgroup_v2_nested_slice_parser_boundaries() {
  let expected = PathBuf::from("/sys/fs/cgroup")
    .join("kubepods.slice")
    .join("kubepods-burstable.slice")
    .join("crio-abc.scope");
  assert_eq!(
    parse_cgroup_v2_dir("10:memory:/old\n0::/kubepods.slice/kubepods-burstable.slice/crio-abc.scope\r\n"),
    Some(expected)
  );
  assert_eq!(
    parse_cgroup_v2_dir("0:://user.slice//session-1.scope\n"),
    Some(PathBuf::from("/sys/fs/cgroup").join("user.slice").join("session-1.scope"))
  );
  assert_eq!(parse_cgroup_v2_dir("0::/\n"), Some(PathBuf::from("/sys/fs/cgroup")));
  let too_deep = format!("0::/{}", vec!["s"; 65].join("/"));
  for bad in [
    "",
    "1:pids:/init.scope\n",
    "0::user.slice/bad\n",
    "0::/user.slice/../other\n",
    "0::/..\n",
    "0::/.\n",
    "0::/a\\b\n",
    "0::/a\0b\n",
    "0::/a\x1bb\n",
    "0::/a\n0::/b\n",
    too_deep.as_str(),
  ] {
    assert_eq!(parse_cgroup_v2_dir(bad), None, "must reject {bad:?}");
  }
}

#[test]
fn f_c9b7ecd4_f_d7926ea4_reserved_devices_ads_and_invisible_unicode() -> TestResult {
  for bad in [r"C:\CON", r"C:\u:ads", r"C:\Users\dev\NUL.txt", r"\\.\pipe\x", "/CON", "/tmp/u:ads", "ok.rs:stream"] {
    assert!(has_reserved_device_name(Path::new(bad)), "expected reserved/ADS rejection for {bad}");
    assert!(
      resolve_kvor_dir_with(|k| (k == "KVOR_HOME").then(|| OsString::from(bad))).is_none(),
      "resolve_kvor_dir_with must reject {bad}"
    );
  }
  let tmp = Tmp::new("al-dev")?;
  let al = AllowedRoots::new([&tmp.0])?;
  for bad in [r"C:\CON", r"C:\u:ads"] {
    assert!(matches!(al.validate_workspace_dir(Path::new(bad)), Err(PathError::ReservedDeviceName(_))));
  }
  for s in ["\u{200B}", "\u{200C}", "\u{200D}", "\u{FEFF}", "x\u{200B}y\u{FEFF}z"] {
    assert!(has_control_or_bidi(s), "expected has_control_or_bidi({s:?})");
  }
  assert_eq!(strip_control_and_bidi("\u{FEFF}src/\u{200B}a\u{200C}b\u{200D}c.rs\u{202E}"), "src/abc.rs");
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn f_0a46e565_f_04f20695_batch_safe_fixes_and_multifile_validate_edit_with_2_routes() -> TestResult {
  let tmp = Tmp::new("batch-fx")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("pyproject.toml"), "[project]\nname = \"bfx\"\n")?;
  fs::write(ws.join("src/a.py"), "NEEDS_CA_FIX\n")?;
  fs::write(ws.join("src/b.py"), "NEEDS_FMT_ONLY\n")?;
  fs::write(ws.join("src/c.py"), "CANCEL_ROUNDTRIP\n")?;
  fs::write(ws.join("src/d.py"), "CLEAN_FILE\n")?;

  let batch_calls = Arc::new(AtomicUsize::new(0));
  let did_save_uris = Arc::new(Mutex::new(Vec::<String>::new()));
  let bc = Arc::clone(&batch_calls);
  let ds = Arc::clone(&did_save_uris);
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (bc_t, ds_t) = (Arc::clone(&bc), Arc::clone(&ds));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if meth == "textDocument/didSave"
          && let Some(u) = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str)
        {
          lk(&ds_t).push(u.to_owned());
        }
        if let Some(p) = m.get("params")
          && let Some(td) = p.get("textDocument")
          && let Some(u) = td.get("uri").and_then(JsonValue::as_str)
          && let Some(t) = td
            .get("text")
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = docs.get(&norm_uri(&uri)).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/codeAction" if tool == ToolId::Ruff => {
            if txt.contains("NEEDS_CA_FIX") || txt.contains("CLEAN_CA_FIX") {
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "CA_FIXED\n".into())])]))]))])),
              ])])
            } else if txt.contains("CANCEL_ROUNDTRIP") {
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "TEMP_CANCEL\n".into())])]))]))])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/formatting" if tool == ToolId::Ruff => {
            if txt.contains("NEEDS_FMT_ONLY") || txt.contains("CLEAN_FMT_ONLY") {
              JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "FMT_FIXED\n".into())])])
            } else if txt.contains("TEMP_CANCEL") {
              JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "CANCEL_ROUNDTRIP\n".into())])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/diagnostic" => {
            bc_t.fetch_add(1, Ordering::Relaxed);
            let items = if txt.contains("NEEDS_FMT_ONLY") || txt.contains("NEEDS_CA_FIX") || txt.contains("STILL_ERR") {
              vec![obj([("range", rng(0, 0, 0, 3)), ("severity", 1.into()), ("code", "E9".into()), ("message", "unfixed".into())])]
            } else {
              Vec::new()
            };
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "shutdown" => {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  });

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  let rep = sess.apply_safe_fixes_batch_with(
    &[
      PathBuf::from("src/a.py"),
      PathBuf::from("src/b.py"),
      PathBuf::from("src/c.py"),
      PathBuf::from("src/d.py"),
      PathBuf::from("src/a.py"), // duplicate deduplicated
    ],
    true,
    CallOptions::default(),
  )?;
  assert_eq!(rep.results.len(), 4);
  assert_eq!(rep.changed_files, 2, "only a.py and b.py should change, got {rep:?}");
  assert_eq!(rep.remaining_error_count, 0, "both ruff & basedpyright must see FMT_FIXED/CA_FIXED: {rep:?}");
  assert_eq!(fs::read_to_string(ws.join("src/a.py"))?, "CA_FIXED\n");
  assert_eq!(fs::read_to_string(ws.join("src/b.py"))?, "FMT_FIXED\n");
  assert_eq!(fs::read_to_string(ws.join("src/c.py"))?, "CANCEL_ROUNDTRIP\n");
  assert_eq!(fs::read_to_string(ws.join("src/d.py"))?, "CLEAN_FILE\n");
  assert!(batch_calls.load(Ordering::Relaxed) >= 4);
  let saves = lk(&did_save_uris).clone();
  assert!(saves.iter().any(|u| u.ends_with("/a.py")));
  assert!(saves.iter().any(|u| u.ends_with("/b.py")));
  assert!(!saves.iter().any(|u| u.ends_with("/c.py")));
  assert!(!saves.iter().any(|u| u.ends_with("/d.py")));

  // Multi-file validate_edit(apply_safe_fixes: true) across 2 routes (ruff + ty)
  let mv = sess.validate_edits_with_fixes(
    &[
      FileEditRequest { file: PathBuf::from("src/a.py"), edits: Some(vec![HunkEdit { old_text: "CA_FIXED".into(), new_text: "CLEAN_CA_FIX".into(), occurrence: None }]), full_content: None },
      FileEditRequest { file: PathBuf::from("src/b.py"), edits: None, full_content: Some("CLEAN_FMT_ONLY\n".into()) },
    ],
    true,
    false,
    true,
    CallOptions::default(),
  )?;
  assert!(mv.committed && mv.clean, "expected clean commit, got {mv:?}");
  assert!(mv.safe_fixes_applied);
  assert!(mv.safe_fix_edits_applied >= 2);
  assert_eq!(fs::read_to_string(ws.join("src/a.py"))?, "CA_FIXED\n");
  assert_eq!(fs::read_to_string(ws.join("src/b.py"))?, "FMT_FIXED\n");

  sess.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn f_0a46e565_batch_safe_fixes_concurrent_edit_must_not_regress_lsp_version() -> TestResult {
  let tmp = Tmp::new("batch-race")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"race\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/a.rs"), "NEEDS_FIX_A\n")?;
  fs::write(ws.join("src/b.rs"), "NEEDS_FIX_B\n")?;

  let a_uri_norm = norm_uri(&path_to_file_uri(&ws.join("src/a.rs"))?);
  let b_uri_norm = norm_uri(&path_to_file_uri(&ws.join("src/b.rs"))?);
  let a_versions = Arc::new(Mutex::new(Vec::<(String, i64, String)>::new()));
  let (b_entered_tx, b_entered_rx) = mpsc::sync_channel::<()>(1);
  let (t2_done_tx, t2_done_rx) = mpsc::sync_channel::<()>(1);
  let b_entered_tx = Arc::new(Mutex::new(Some(b_entered_tx)));
  let t2_done_rx = Arc::new(Mutex::new(Some(t2_done_rx)));
  let fired = Arc::new(AtomicBool::new(false));

  let av = Arc::clone(&a_versions);
  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (au, bu, av_t) = (a_uri_norm.clone(), b_uri_norm.clone(), Arc::clone(&av));
    let (be_tx, td_rx, fired_t) = (Arc::clone(&b_entered_tx), Arc::clone(&t2_done_rx), Arc::clone(&fired));
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if (meth == "textDocument/didOpen" || meth == "textDocument/didChange")
          && let Some(p) = m.get("params")
          && let Some(td) = p.get("textDocument")
          && let Some(u) = td.get("uri").and_then(JsonValue::as_str)
        {
          let ver = td.get("version").and_then(JsonValue::as_i64).unwrap_or(-1);
          let txt = td
            .get("text")
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
          let nu = norm_uri(u);
          if nu == au {
            lk(&av_t).push((meth.clone(), ver, txt.clone()));
          }
          docs.insert(nu, txt);
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let nu = norm_uri(&uri);
        let txt = docs.get(&nu).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"codeActionProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/codeAction" => {
            if nu == bu && !fired_t.swap(true, Ordering::SeqCst) {
              if let Some(tx) = lk(&be_tx).take() {
                let _ = tx.send(());
              }
              if let Some(rx) = lk(&td_rx).take() {
                let _ = rx.recv_timeout(Duration::from_millis(500));
              }
            }
            if txt.contains("NEEDS_FIX_A") {
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "FIXED_A_V2\n".into())])]))]))])),
              ])])
            } else if txt.contains("NEEDS_FIX_B") {
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "FIXED_B\n".into())])]))]))])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
          "shutdown" => {
            let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
            break;
          }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root, subroot.to_path_buf()),
      ChR(rx2, Cursor::new(Vec::new())),
      ChW(tx1),
    )?)
  });

  let sess = Arc::new(
    WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
  );
  let sess_t2 = Arc::clone(&sess);
  let t2 = thread::spawn(move || -> Result<bool, String> {
    if b_entered_rx.recv_timeout(Duration::from_secs(5)).is_err() {
      return Err("timed out waiting for batch to enter b.rs".into());
    }
    let res = sess_t2
      .validate_edit(Path::new("src/a.rs"), None, Some("CONCURRENT_V3\n"), true, false)
      .map_err(|e| e.to_string())?;
    let _ = t2_done_tx.send(());
    Ok(res.committed)
  });

  let _batch = sess.apply_safe_fixes_batch_with(
    &[PathBuf::from("src/a.rs"), PathBuf::from("src/b.rs")],
    false,
    CallOptions::default(),
  )?;
  let t2_committed = t2.join().map_err(|_| "t2 panicked")?.map_err(io::Error::other)?;
  assert!(t2_committed, "concurrent validate_edit should commit");
  sess.shutdown();

  let seq = lk(&a_versions).clone();
  let mut max_ver = 0_i64;
  for (meth, ver, txt) in &seq {
    assert!(
      *ver >= max_ver,
      "LSP version regression on a.rs: saw {meth} v{ver} ({txt:?}) after v{max_ver}; full sequence={seq:?}"
    );
    max_ver = *ver;
  }
  Ok(())
}
