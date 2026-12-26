#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, TrustPolicy, WorkspaceId, WorkspaceSession, path_to_file_uri,
  strip_windows_verbatim_prefix,
};
use kvor_graph::{CodeGraph, NodeKind, SymbolInput, now_unix_secs, save_snapshot, snapshot_path};
use kvor_json::{JsonValue, obj};
use kvor_mcp::dispatch_tool_call;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CHILD_ENV: &str = "KVOR_ADV6_MCP_CHILD";
const KVOR_HOME_ENV: &str = "KVOR_HOME";
const STATS_DIR_ENV: &str = "KVOR_STATS_DIR";

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adv6-mcp-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }
}

impl Drop for TmpDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn run_isolated(test_name: &str, body: impl FnOnce(&Path, &Path) -> TestResult) -> TestResult {
  if std::env::var_os(CHILD_ENV).as_deref() == Some(OsStr::new("1")) {
    let kh = PathBuf::from(std::env::var_os(KVOR_HOME_ENV).ok_or("missing KVOR_HOME")?);
    let sd = PathBuf::from(std::env::var_os(STATS_DIR_ENV).ok_or("missing KVOR_STATS_DIR")?);
    return body(&kh, &sd);
  }
  let tmp = TmpDir::new(test_name)?;
  let fake_home = tmp.0.join("home");
  let kh_raw = tmp.0.join("kvor_home");
  let sd_raw = tmp.0.join("kvor_stats");
  fs::create_dir_all(&fake_home)?;
  fs::create_dir_all(&kh_raw)?;
  fs::create_dir_all(&sd_raw)?;
  let kh = strip_windows_verbatim_prefix(&fs::canonicalize(&kh_raw)?);
  let sd = strip_windows_verbatim_prefix(&fs::canonicalize(&sd_raw)?);
  let out = Command::new(std::env::current_exe()?)
    .arg("--exact")
    .arg(test_name)
    .env(CHILD_ENV, "1")
    .env("HOME", &fake_home)
    .env("USERPROFILE", &fake_home)
    .env(KVOR_HOME_ENV, &kh)
    .env(STATS_DIR_ENV, &sd)
    .output()?;
  if !out.status.success() {
    return Err(
      format!(
        "isolated test `{test_name}` failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
      )
      .into(),
    );
  }
  Ok(())
}

fn sym(name: &str) -> SymbolInput {
  SymbolInput {
    kind: NodeKind::Function,
    name: name.to_owned(),
    container: None,
    start_line: 1,
    start_col: 1,
    end_line: 3,
    end_col: 1,
    lang: "rust".to_owned(),
  }
}

#[allow(clippy::too_many_lines)]
fn run_roots_race_body(kvor_home: &Path) -> TestResult {
  let tmp = TmpDir::new("roots-race")?;
  let first_raw = tmp.0.join("ws_first");
  let second_raw = tmp.0.join("ws_second");
  fs::create_dir_all(first_raw.join("src"))?;
  fs::create_dir_all(second_raw.join("src"))?;
  fs::write(first_raw.join("src/a.rs"), "// a\n")?;
  fs::write(second_raw.join("src/b.rs"), "// b\n")?;
  let ws_first = strip_windows_verbatim_prefix(&fs::canonicalize(&first_raw)?);
  let ws_second = strip_windows_verbatim_prefix(&fs::canonicalize(&second_raw)?);
  let id_first = WorkspaceId::from_canonical_dir(&ws_first);
  let id_second = WorkspaceId::from_canonical_dir(&ws_second);

  for (ws_id, sym_name) in [(&id_first, "alpha_only"), (&id_second, "beta_only")] {
    let mut g = CodeGraph::new();
    let f = g.add_file("src/a.rs", [1; 32], "rust", true)?;
    g.add_symbol(f, &sym(sym_name))?;
    save_snapshot(&snapshot_path(kvor_home, ws_id), ws_id, &mut g, now_unix_secs())?;
  }

  let uri_first = path_to_file_uri(&ws_first)?;
  let uri_second = path_to_file_uri(&ws_second)?;
  let session = Arc::new(
    WorkspaceSession::new(AllowedRoots::new([&ws_first, &ws_second])?, &ws_first)?
      .with_dynamic_roots(true)
      .with_trust_policy(TrustPolicy::untrusted())
      .with_memory_budget_bytes(64 * 1024 * 1024),
  );

  let (done_tx, done_rx) = mpsc::channel();
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(6));
  let mut handles = Vec::new();

  for t in 0..4u32 {
    let s = Arc::clone(&session);
    let b = Arc::clone(&barrier);
    let tx = done_tx.clone();
    let target = if t % 2 == 0 { ws_first.clone() } else { ws_second.clone() };
    let do_refresh = t >= 2;
    handles.push(thread::spawn(move || {
      b.wait();
      for _ in 0..40 {
        let _ = dispatch_tool_call(
          &s,
          Some(&obj([
            ("name", "explore_graph".into()),
            (
              "arguments",
              obj([
                ("mode", "hotspots".into()),
                ("workspace", target.to_string_lossy().as_ref().into()),
                ("refresh", do_refresh.into()),
                ("wait_ready_ms", 0u64.into()),
              ]),
            ),
          ])),
        );
      }
      let _ = tx.send(t);
    }));
  }

  for t in 4..6u32 {
    let s = Arc::clone(&session);
    let b = Arc::clone(&barrier);
    let tx = done_tx.clone();
    let u1 = uri_first.clone();
    let u2 = uri_second.clone();
    let st = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
      b.wait();
      for i in 0..60u32 {
        if st.load(Ordering::Relaxed) {
          break;
        }
        if (i + t) % 3 == 0 {
          let _ = s.update_roots_from_host(std::slice::from_ref(&u1));
        } else if (i + t) % 3 == 1 {
          let _ = s.update_roots_from_host(std::slice::from_ref(&u2));
        } else {
          let _ = s.update_roots_from_host(&[u1.clone(), u2.clone()]);
        }
      }
      let _ = tx.send(t);
    }));
  }
  drop(done_tx);

  for _ in 0..6 {
    done_rx
      .recv_timeout(Duration::from_secs(30))
      .map_err(|_| "DEADLOCK suspected: worker thread did not finish within 30s")?;
  }
  stop.store(true, Ordering::Relaxed);
  for h in handles {
    h.join().map_err(|_| "worker thread panicked")?;
  }

  assert_eq!(session.update_roots_from_host(&[uri_second]), 1);
  assert!(!session.allowed_roots().contains(&ws_first));
  assert!(session.allowed_roots().contains(&ws_second));
  let denied = dispatch_tool_call(
    &session,
    Some(&obj([
      ("name", "explore_graph".into()),
      (
        "arguments",
        obj([
          ("mode", "hotspots".into()),
          ("workspace", ws_first.to_string_lossy().as_ref().into()),
        ]),
      ),
    ])),
  )
  .map_err(|_| "invalid params")?;
  assert_eq!(denied.get("isError").and_then(JsonValue::as_bool), Some(true));
  session.shutdown();
  Ok(())
}

#[test]
fn concurrent_explore_graph_refresh_and_update_roots_no_deadlock_or_stale_reinsert() -> TestResult {
  run_isolated(
    "concurrent_explore_graph_refresh_and_update_roots_no_deadlock_or_stale_reinsert",
    |kvor_home, _| run_roots_race_body(kvor_home),
  )
}
