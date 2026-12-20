#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, FileEditRequest, HostResources, InspectSymbolOptions,
  KvorError, MAX_EDIT_HINT_BYTES, MAX_FIND_SYMBOL_QUERY_BYTES, MAX_FIND_SYMBOL_RESULTS,
  MAX_SAFE_FIX_PATHS, MAX_SNIPPET_BYTES, ResolvedTool, ToolFilter, ToolId, ToolScope, ToolSource,
  TrustPolicy, WorkspaceSession, apply_hunk_edits, compute_default_max_lsp_procs,
  detect_memory_pressure, filter_wsl_path_dirs, parse_cgroup_v1_limit, parse_cgroup_v2_max,
  parse_meminfo, parse_mountinfo_is_drvfs, parse_proc_status_vmrss_bytes,
  parse_proc_version_is_wsl, path_to_file_uri,
};
use kvor_core::vfs::HunkEdit;
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
use kvor_lsp::{LspError, LspPosition, LspServerHandle, LspSpawnConfig, OneBasedLine, norm_uri};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Barrier, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);
const ENV_SPAWN_CFG_CHILD: &str = "KVOR_QA_SLICE3_SPAWN_CFG_CHILD";

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-slice3-core-{tag}-{}-{nanos}-{seq}", std::process::id()));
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

#[derive(Clone)]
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

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rng(sl: u32, sc: u32, el: u32, ec: u32) -> JsonValue {
  obj([
    ("start", obj([("line", sl.into()), ("character", sc.into())])),
    ("end", obj([("line", el.into()), ("character", ec.into())])),
  ])
}

fn make_file_link(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    std::os::windows::fs::symlink_file(target, link).is_ok()
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

struct Xorshift64(u64);

impl Xorshift64 {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }
}

#[test]
#[allow(clippy::too_many_lines)]
fn resources_parsers_boundary_and_deterministic_fuzz() {
  const GIB: u64 = 1024 * 1024 * 1024;
  const MIB: u64 = 1024 * 1024;

  // cgroup v2 memory.max boundaries
  assert_eq!(parse_cgroup_v2_max("max"), None);
  assert_eq!(parse_cgroup_v2_max("  max \r\n"), None);
  assert_eq!(parse_cgroup_v2_max("0\n"), Some(0));
  assert_eq!(parse_cgroup_v2_max("18446744073709551615\n"), Some(u64::MAX));
  assert_eq!(parse_cgroup_v2_max("18446744073709551616\n"), None);
  assert_eq!(parse_cgroup_v2_max("-1\n"), None);
  assert_eq!(parse_cgroup_v2_max("1024 bytes"), None);
  assert_eq!(parse_cgroup_v2_max("1024\0"), None);
  assert_eq!(parse_cgroup_v2_max("   \t\n "), None);

  // cgroup v1 memory.limit_in_bytes sentinel & host_total cap
  assert_eq!(parse_cgroup_v1_limit("0\n", Some(8 * GIB)), Some(0));
  assert_eq!(parse_cgroup_v1_limit("9223372036854771712\n", Some(64 * GIB)), None);
  assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", 1_u64 << 60), None), None);
  assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", (1_u64 << 60) - 1), None), Some((1_u64 << 60) - 1));
  assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", 8 * GIB), Some(8 * GIB)), Some(8 * GIB));
  assert_eq!(parse_cgroup_v1_limit(&format!("{}\n", 8 * GIB + 1), Some(8 * GIB)), None);
  assert_eq!(parse_cgroup_v1_limit("4096\0", None), None);
  assert_eq!(parse_cgroup_v1_limit("-4096", None), None);

  // /proc/meminfo
  let mem = "MemFree: 10 kB\nMemAvailable:   4194304 kB\nMemTotal:  8388608 kB\nMemTotalExtra: 1 kB\n";
  assert_eq!(parse_meminfo(mem), (Some(8 * GIB), Some(4 * GIB)));
  assert_eq!(parse_meminfo("MemTotal: 18014398509481984 kB\nMemAvailable: 0 kB\n"), (None, Some(0)));
  assert_eq!(parse_meminfo("MemTotal: 1024 kB\nMemAvailable: 512 kB\0"), (None, None));
  assert_eq!(parse_meminfo("no colon here\nMemTotal: not_a_num kB\n"), (None, None));

  // /proc/<pid>/status VmRSS
  assert_eq!(parse_proc_status_vmrss_bytes("VmRSSFoo: 999 kB\nVmRSS:\t  0 kB\n"), Some(0));
  assert_eq!(parse_proc_status_vmrss_bytes("VmRSS:\t  1024 kB\n"), Some(MIB));
  assert_eq!(parse_proc_status_vmrss_bytes("VmRSS: 18014398509481984 kB\n"), None);
  assert_eq!(parse_proc_status_vmrss_bytes("VmRSS: 1024 kB\0"), None);
  assert_eq!(parse_proc_status_vmrss_bytes("VmSize: 1024 kB\n"), None);

  // /proc/self/mountinfo longest component-aligned prefix, escapes, stacked mounts
  let mountinfo = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
35 22 0:29 / /mnt/c rw,noatime - 9p drvfs rw\n\
36 35 8:2 / /mnt/c/linux_ext4 rw,relatime - ext4 /dev/sdb1 rw\n\
37 22 0:30 / /mnt/win\\040share\\011tab\\134dir rw - DRVFS E:\\ rw\n\
38 35 0:31 / /mnt/stacked rw - ext4 /dev/sdc1 rw\n\
39 38 0:32 / /mnt/stacked rw - 9P \\134\\040srv rw\n";
  assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/home/dev/project")));
  assert!(parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c/Users/dev/repo")));
  assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c_other/repo")));
  assert!(!parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/c/linux_ext4/repo")));
  assert!(parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/win share\ttab\\dir/src")));
  assert!(parse_mountinfo_is_drvfs(mountinfo, Path::new("/mnt/stacked/file")));
  assert!(!parse_mountinfo_is_drvfs("35 22 0:29 / /mnt/c rw - 9p drvfs\0", Path::new("/mnt/c/x")));

  // /proc/version & WSL PATH filtering
  assert!(parse_proc_version_is_wsl("Linux version 5.15.153.1-MiCrOsOfT-standard-WSL2"));
  assert!(parse_proc_version_is_wsl("Linux 6.6.0-wsl-custom"));
  assert!(!parse_proc_version_is_wsl("Linux version 6.8.0-generic #1 SMP PREEMPT_DYNAMIC"));
  assert!(!parse_proc_version_is_wsl(""));

  let dirs = vec![
    PathBuf::from("/usr/bin"),
    PathBuf::from("/mnt/c"),
    PathBuf::from("/mnt/c/Windows/System32"),
    PathBuf::from("/mnt/Z/tools"),
    PathBuf::from("/mnt/data/bin"),
    PathBuf::from("/mnt/1/bin"),
  ];
  assert_eq!(
    filter_wsl_path_dirs(dirs.clone(), true, false),
    vec![PathBuf::from("/usr/bin"), PathBuf::from("/mnt/data/bin"), PathBuf::from("/mnt/1/bin")]
  );
  assert_eq!(filter_wsl_path_dirs(dirs.clone(), true, true), dirs);
  assert_eq!(filter_wsl_path_dirs(dirs.clone(), false, false), dirs);

  // Pool sizing & memory pressure boundaries
  assert_eq!(compute_default_max_lsp_procs(0, None), 4);
  assert_eq!(compute_default_max_lsp_procs(1, Some(0)), 2);
  assert_eq!(compute_default_max_lsp_procs(64, None), 4);
  assert_eq!(compute_default_max_lsp_procs(64, Some(64 * GIB)), 12);
  assert_eq!(compute_default_max_lsp_procs(64, Some(2 * GIB)), 2);
  assert_eq!(compute_default_max_lsp_procs(64, Some(2 * GIB + 1)), 4);
  assert_eq!(compute_default_max_lsp_procs(64, Some(4 * GIB)), 4);
  assert_eq!(compute_default_max_lsp_procs(64, Some(8 * GIB)), 6);
  assert_eq!(compute_default_max_lsp_procs(64, Some(16 * GIB)), 8);
  assert_eq!(compute_default_max_lsp_procs(64, Some(16 * GIB + 1)), 12);

  let healthy = HostResources {
    logical_cores: 8,
    total_mem_bytes: Some(16 * GIB),
    avail_mem_bytes: Some(8 * GIB),
    cgroup_limit_bytes: Some(8 * GIB),
    cgroup_usage_bytes: Some(GIB),
  };
  assert_eq!(healthy.effective_mem_bytes(), Some(8 * GIB));
  assert_eq!(detect_memory_pressure(&healthy, 0, None), None);
  assert_eq!(detect_memory_pressure(&healthy, 200 * MIB, Some(200 * MIB)), None);
  assert_eq!(detect_memory_pressure(&healthy, 200 * MIB + 1, Some(200 * MIB)), Some((200 * MIB + 1, 200 * MIB)));
  assert!(detect_memory_pressure(&HostResources { cgroup_usage_bytes: Some(6_400 * MIB), ..healthy }, 100 * MIB, None).is_none());
  assert!(detect_memory_pressure(&HostResources { cgroup_usage_bytes: Some(6_554 * MIB), ..healthy }, 100 * MIB, None).is_some());

  // Deterministic PRNG fuzz across all pure-std parsers (must never panic)
  let alphabet = b"0123456789abcdefmaxkBVmRSSMemTotalMemAvailable: -\t\r\n\\040/mnt/c9pdrvfs\0\xff";
  let mut rng = Xorshift64(0x9E37_79B9_7F4A_7C15);
  for _ in 0..1_000 {
    let len = usize::try_from(rng.next() % 192).unwrap_or(64);
    let mut raw_bytes = Vec::with_capacity(len);
    for _ in 0..len {
      let idx = usize::try_from(rng.next()).unwrap_or(0) % alphabet.len();
      raw_bytes.push(alphabet[idx]);
    }
    let s = String::from_utf8_lossy(&raw_bytes);
    let _ = parse_cgroup_v2_max(&s);
    let _ = parse_cgroup_v1_limit(&s, Some(16 * GIB));
    let _ = parse_meminfo(&s);
    let _ = parse_proc_status_vmrss_bytes(&s);
    let _ = parse_proc_version_is_wsl(&s);
    let _ = parse_mountinfo_is_drvfs(&s, Path::new("/mnt/c/proj"));
  }
}

fn quiet_spawner(spawn_log: Arc<Mutex<Vec<ToolId>>>, shutdown_log: Arc<Mutex<Vec<ToolId>>>) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root| {
    lk(&spawn_log).push(tool);
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let sd_log = Arc::clone(&shutdown_log);
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
          "shutdown" => {
            lk(&sd_log).push(tool);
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
  })
}

#[test]
#[allow(clippy::too_many_lines)]
fn two_regime_session_eviction_slot_vs_memory_budget_and_active_protection() -> TestResult {
  let tmp = Tmp::new("evict")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"ev\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("go.mod"), "module example.com/ev\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
  fs::write(ws.join("main.go"), "package main\nfunc main() {}\n")?;
  fs::write(ws.join("cfg.json"), "{}\n")?;

  // Regime A: SlotPressure (max_lsp_procs=2, no memory budget).
  // Warm rust-analyzer (w=2) and tvek (w=1), then query gopls (w=2).
  // tvek (w=1) must be evicted even though rust-analyzer was idle longer.
  {
    let spawns = Arc::new(Mutex::new(Vec::new()));
    let shutdowns = Arc::new(Mutex::new(Vec::new()));
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, quiet_spawner(Arc::clone(&spawns), Arc::clone(&shutdowns)), 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
      .with_max_lsp_procs(2);

    let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
    let _ = sess.get_diagnostics(Some(Path::new("cfg.json")))?;
    let _ = sess.get_diagnostics(Some(Path::new("main.go")))?;

    assert!(lk(&shutdowns).contains(&ToolId::Tvek), "SlotPressure must evict weight-1 tvek before weight-2 rust-analyzer: {:?}", *lk(&shutdowns));
    assert!(!lk(&shutdowns).contains(&ToolId::RustAnalyzer), "rust-analyzer must stay warm under SlotPressure: {:?}", *lk(&shutdowns));

    // Confirm rust-analyzer is still warm (no respawn when queried again)
    let before = lk(&spawns).len();
    let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
    assert_eq!(lk(&spawns).len(), before, "warm rust-analyzer should not respawn");
    sess.shutdown();
  }

  // Regime B: MemoryPressure via explicit memory budget (600 MiB).
  // Proxy RSS: tvek = 256 MiB, rust-analyzer = 512 MiB => total 768 MiB > 600 MiB.
  // Hysteresis target = 600 * 85 / 100 = 510 MiB.
  // Acquiring gopls must evict rust-analyzer (512 MiB) and keep tvek (256 MiB <= 510 MiB).
  {
    let spawns = Arc::new(Mutex::new(Vec::new()));
    let shutdowns = Arc::new(Mutex::new(Vec::new()));
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, quiet_spawner(Arc::clone(&spawns), Arc::clone(&shutdowns)), 1 << 20)?
      .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
      .with_max_lsp_procs(4)
      .with_memory_budget_bytes(600 * 1024 * 1024);

    // Warm rust-analyzer first so it has both higher RSS (512 MiB vs 256 MiB) and >= idle age than tvek.
    let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
    let _ = sess.get_diagnostics(Some(Path::new("cfg.json")))?;
    let _ = sess.get_diagnostics(Some(Path::new("main.go")))?;

    assert!(lk(&shutdowns).contains(&ToolId::RustAnalyzer), "MemoryPressure must evict heavy rust-analyzer: {:?}", *lk(&shutdowns));
    assert!(!lk(&shutdowns).contains(&ToolId::Tvek), "lightweight tvek should remain within 85% hysteresis budget: {:?}", *lk(&shutdowns));
    sess.shutdown();
  }

  // Active-handle protection: concurrent in-flight inspect_symbol holding rust-analyzer must not be evicted.
  {
    let shutdowns = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let (ent_c, rel_c, sd_c) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&shutdowns));
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let (ent, rel, sd) = (Arc::clone(&ent_c), Arc::clone(&rel_c), Arc::clone(&sd_c));
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/hover" => {
              ent.wait();
              rel.wait();
              obj([("contents", "fn f()".into())])
            }
            "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
            "shutdown" => {
              lk(&sd).push(tool);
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
        .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
        .with_max_lsp_procs(1)
        .with_memory_budget_bytes(64 * 1024 * 1024),
    );
    let sess_bg = Arc::clone(&sess);
    let jh = thread::spawn(move || {
      sess_bg.inspect_symbol_options(
        Path::new("src/lib.rs"),
        OneBasedLine::new(1).ok_or("l1").map_err(|_| KvorError::EditConflict("l1".into()))?,
        Some("f"),
        0,
        None,
        InspectSymbolOptions { include_references: false, ..InspectSymbolOptions::default() },
        CallOptions::default(),
      )
    });
    entered.wait();
    // While rust-analyzer is actively serving hover (strong_count > 1), acquire tvek under tight cap & budget
    let _ = sess.get_diagnostics(Some(Path::new("cfg.json")))?;
    assert!(lk(&shutdowns).is_empty(), "in-flight rust-analyzer must not be evicted: {:?}", *lk(&shutdowns));
    release.wait();
    assert!(jh.join().map_err(|_| "panic")?.is_ok());
    sess.shutdown();
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cooperative_lsp_config_and_tiered_rpc_timeouts() -> TestResult {
  if std::env::var_os(ENV_SPAWN_CFG_CHILD).as_deref() == Some(std::ffi::OsStr::new("1")) {
    let cores = kvor_core::logical_cores();
    let expected_threads = (cores / 2).clamp(1, 8);
    let ws = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));

    // rust-analyzer default: numThreads + cargo.targetDir=true, heavy_rpc_timeout=15s
    let ra = ResolvedTool { tool: ToolId::RustAnalyzer, executable: PathBuf::from("/opt/ra"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    let ra_cfg = ra.spawn_config("file:///w".into(), ws.clone());
    assert_eq!(ra_cfg.rpc_timeout, Duration::from_secs(5));
    assert_eq!(ra_cfg.heavy_rpc_timeout, Duration::from_secs(15));
    let opts = ra_cfg.initialization_options.as_ref().ok_or("missing ra init opts")?;
    assert_eq!(opts.get("numThreads").and_then(JsonValue::as_u64), Some(expected_threads as u64));
    assert_eq!(opts.get("cargo").and_then(|c| c.get("targetDir")).and_then(JsonValue::as_bool), Some(true));

    // gopls when GOMAXPROCS is unset -> sets GOMAXPROCS, heavy_rpc_timeout=15s
    let go = ResolvedTool { tool: ToolId::Gopls, executable: PathBuf::from("/opt/gopls"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    let go_cfg = go.spawn_config("file:///w".into(), ws.clone());
    assert_eq!(go_cfg.heavy_rpc_timeout, Duration::from_secs(15));
    assert!(
      go_cfg.env_set.iter().any(|(k, v)| k == "GOMAXPROCS" && v == &expected_threads.to_string()),
      "expected GOMAXPROCS={expected_threads}, got {:?}", go_cfg.env_set
    );

    // weight-1 keeps 5s heavy_rpc_timeout
    let tv = ResolvedTool { tool: ToolId::Tvek, executable: PathBuf::from("/opt/tvek"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    assert_eq!(tv.spawn_config("file:///w".into(), ws).heavy_rpc_timeout, Duration::from_secs(5));
    return Ok(());
  }
  if std::env::var_os(ENV_SPAWN_CFG_CHILD).as_deref() == Some(std::ffi::OsStr::new("2")) {
    let ws = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let ra = ResolvedTool { tool: ToolId::RustAnalyzer, executable: PathBuf::from("/opt/ra"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    let opts = ra.spawn_config("file:///w".into(), ws.clone()).initialization_options.ok_or("missing opts")?;
    assert!(opts.get("numThreads").is_some());
    assert!(opts.get("cargo").is_none(), "KVOR_RA_SHARED_TARGET_DIR=1 must omit cargo.targetDir");

    let go = ResolvedTool { tool: ToolId::Gopls, executable: PathBuf::from("/opt/gopls"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    let go_cfg = go.spawn_config("file:///w".into(), ws);
    assert!(!go_cfg.env_set.iter().any(|(k, _)| k == "GOMAXPROCS"), "existing GOMAXPROCS must be respected");
    return Ok(());
  }

  let exe = std::env::current_exe()?;
  let st1 = Command::new(&exe)
    .arg("--exact")
    .arg("cooperative_lsp_config_and_tiered_rpc_timeouts")
    .env(ENV_SPAWN_CFG_CHILD, "1")
    .env_remove("KVOR_RA_SHARED_TARGET_DIR")
    .env_remove("GOMAXPROCS")
    .output()?;
  assert!(st1.status.success(), "child 1 failed: {}", String::from_utf8_lossy(&st1.stderr));

  let st2 = Command::new(&exe)
    .arg("--exact")
    .arg("cooperative_lsp_config_and_tiered_rpc_timeouts")
    .env(ENV_SPAWN_CFG_CHILD, "2")
    .env("KVOR_RA_SHARED_TARGET_DIR", "1")
    .env("GOMAXPROCS", "3")
    .output()?;
  assert!(st2.status.success(), "child 2 failed: {}", String::from_utf8_lossy(&st2.stderr));

  // Tiered rpc_timeout verification:
  // - Fast ops block on `fast_gate` until after all 4 fast calls return LspError::Timeout (40ms).
  // - Heavy ops wait 100ms (> 40ms fast rpc_timeout, < 800ms heavy_rpc_timeout) and must succeed.
  let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
  let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
  let fast_gate = Arc::new((Mutex::new(false), Condvar::new()));
  let fg_srv = Arc::clone(&fast_gate);
  let srv = thread::spawn(move || {
    let (mut wb, mut rb) = (Vec::new(), Vec::new());
    let heavy_cv = (Mutex::new(false), Condvar::new());
    while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
      let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
      let Some(id) = m.get("id").cloned() else { continue };
      if meth == "initialize" {
        let caps = parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true},"workspaceSymbolProvider":true,"hoverProvider":true,"definitionProvider":true,"implementationProvider":true,"typeDefinitionProvider":true,"referencesProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null);
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, caps), &mut wb);
        continue;
      }
      if meth == "shutdown" {
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
        break;
      }
      if matches!(
        meth.as_str(),
        "textDocument/references" | "workspace/symbol" | "workspace/diagnostic" | "callHierarchy/incomingCalls" | "callHierarchy/outgoingCalls"
      ) {
        let g = lk(&heavy_cv.0);
        let _ = heavy_cv.1.wait_timeout(g, Duration::from_millis(100));
      } else {
        let mut open = lk(&fg_srv.0);
        while !*open {
          open = fg_srv.1.wait(open).unwrap_or_else(PoisonError::into_inner);
        }
      }
      let res = match meth.as_str() {
        "textDocument/hover" => obj([("contents", "ok".into())]),
        "textDocument/implementation" | "textDocument/typeDefinition" | "textDocument/references" | "workspace/symbol" => {
          JsonValue::Array(Vec::new())
        }
        "workspace/diagnostic" => obj([("items", JsonValue::Array(Vec::new()))]),
        "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([
          ("name", "f".into()),
          ("kind", 12.into()),
          ("uri", "file:///w/a.rs".into()),
          ("range", rng(0, 0, 0, 1)),
          ("selectionRange", rng(0, 0, 0, 1)),
        ])]),
        "callHierarchy/incomingCalls" | "callHierarchy/outgoingCalls" => JsonValue::Array(Vec::new()),
        _ => JsonValue::Null,
      };
      let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
    }
  });

  let mut cfg = LspSpawnConfig::new("rust-analyzer", PathBuf::from("/mock"), Vec::new(), "file:///w", PathBuf::from("."))
    .with_heavy_rpc_timeout(Duration::from_millis(800));
  cfg.rpc_timeout = Duration::from_millis(40);
  let mut h = LspServerHandle::from_io(cfg, ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?;
  h.ensure_initialized()?;

  let pos = LspPosition { line: 0, character: 0 };
  assert!(matches!(h.hover("file:///w/a.rs", pos), Err(LspError::Timeout("textDocument/hover"))));
  assert!(matches!(h.goto_implementation("file:///w/a.rs", pos), Err(LspError::Timeout("textDocument/implementation"))));
  assert!(matches!(h.goto_type_definition("file:///w/a.rs", pos), Err(LspError::Timeout("textDocument/typeDefinition"))));
  assert!(matches!(h.prepare_call_hierarchy("file:///w/a.rs", pos), Err(LspError::Timeout("textDocument/prepareCallHierarchy"))));

  // Unblock fast gate and drain late responses, then verify heavy ops survive 100ms (> 40ms rpc_timeout).
  *lk(&fast_gate.0) = true;
  fast_gate.1.notify_all();
  h.wait_drained(Duration::from_secs(2));
  assert_eq!(h.references("file:///w/a.rs", pos)?.len(), 0);
  assert!(h.workspace_symbols("foo")?.is_some());
  assert!(h.workspace_diagnostics()?.is_some());
  let item = obj([
    ("name", "f".into()),
    ("kind", 12.into()),
    ("uri", "file:///w/a.rs".into()),
    ("range", rng(0, 0, 0, 1)),
    ("selectionRange", rng(0, 0, 0, 1)),
  ]);
  assert!(h.incoming_calls_for_item(item.clone())?.is_some());
  assert!(h.outgoing_calls_for_item(item)?.is_some());
  h.shutdown();
  let _ = srv.join();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn find_symbol_bounds_confinement_trust_and_profile_gating() -> TestResult {
  let tmp = Tmp::new("findsym")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside.rs");
  let secret_kvor = tmp.0.join("kvor_state");
  fs::create_dir_all(ws.join("src"))?;
  fs::create_dir_all(ws.join(".git"))?;
  fs::create_dir_all(ws.join(".ssh"))?;
  fs::create_dir_all(&secret_kvor)?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"fs\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/a.rs"), "pub fn Alpha() {}\npub struct AlphaBox {}\n")?;
  fs::write(ws.join("src/b.rs"), "pub fn alpha_helper() {}\npub fn BetaAlpha() {}\n")?;
  fs::write(ws.join(".env.local"), "API_KEY=1\n")?;
  fs::write(ws.join(".git/config"), "[core]\n")?;
  fs::write(ws.join(".ssh/id_rsa"), "key\n")?;
  fs::write(&outside, "pub fn AlphaOutside() {}\n")?;
  fs::write(secret_kvor.join("trust.json"), "{}\n")?;
  let link_in_ws = ws.join("src/escape_link.rs");
  let link_ok = make_file_link(&outside, &link_in_ws);

  let spawns = Arc::new(Mutex::new(Vec::<ToolId>::new()));
  let sp_log = Arc::clone(&spawns);
  let out_clone = outside.clone();
  let link_clone = link_in_ws.clone();
  let kvor_clone = secret_kvor.clone();

  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    lk(&sp_log).push(tool);
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (wsc, out_p, lnk_p, kv_p) = (subroot.to_path_buf(), out_clone.clone(), link_clone.clone(), kvor_clone.clone());
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let a_u = path_to_file_uri(&wsc.join("src/a.rs")).unwrap_or_default();
      let b_u = path_to_file_uri(&wsc.join("src/b.rs")).unwrap_or_default();
      let env_u = path_to_file_uri(&wsc.join(".env.local")).unwrap_or_default();
      let git_u = path_to_file_uri(&wsc.join(".git/config")).unwrap_or_default();
      let ssh_u = path_to_file_uri(&wsc.join(".ssh/id_rsa")).unwrap_or_default();
      let out_u = path_to_file_uri(&out_p).unwrap_or_default();
      let lnk_u = path_to_file_uri(&lnk_p).unwrap_or_default();
      let kv_u = path_to_file_uri(&kv_p.join("trust.json")).unwrap_or_default();

      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","workspaceSymbolProvider":true}}"#).unwrap_or(JsonValue::Null),
          "workspace/symbol" => {
            let mut items = vec![
              obj([("name", "BetaAlpha".into()), ("kind", 12.into()), ("location", obj([("uri", b_u.clone().into()), ("range", rng(1, 7, 1, 16))]))]),
              obj([("name", "alpha_helper".into()), ("kind", 12.into()), ("location", obj([("uri", b_u.clone().into()), ("range", rng(0, 7, 0, 19))]))]),
              obj([("name", "AlphaBox".into()), ("kind", 23.into()), ("location", obj([("uri", a_u.clone().into()), ("range", rng(1, 11, 1, 19))]))]),
              obj([("name", "Alpha".into()), ("kind", 12.into()), ("location", obj([("uri", a_u.clone().into()), ("range", rng(0, 7, 0, 12))]))]),
              // Duplicate Alpha at exact same location must deduplicate
              obj([("name", "Alpha".into()), ("kind", 12.into()), ("location", obj([("uri", a_u.clone().into()), ("range", rng(0, 7, 0, 12))]))]),
              // Control & bidi chars in symbol name must be sanitized
              obj([("name", "Alpha\x1b[31m\u{202E}Clean".into()), ("kind", 12.into()), ("containerName", "mod\u{202E}c".into()), ("location", obj([("uri", a_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
              // Forbidden URIs -> all must be silently dropped
              obj([("name", "AlphaEnv".into()), ("kind", 12.into()), ("location", obj([("uri", env_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
              obj([("name", "AlphaGit".into()), ("kind", 12.into()), ("location", obj([("uri", git_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
              obj([("name", "AlphaSsh".into()), ("kind", 12.into()), ("location", obj([("uri", ssh_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
              obj([("name", "AlphaOut".into()), ("kind", 12.into()), ("location", obj([("uri", out_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
              obj([("name", "AlphaPasswd".into()), ("kind", 12.into()), ("location", obj([("uri", "file:///etc/passwd".into()), ("range", rng(0, 0, 0, 1))]))]),
              obj([("name", "AlphaKvor".into()), ("kind", 12.into()), ("location", obj([("uri", kv_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]),
            ];
            if link_ok {
              items.push(obj([("name", "AlphaSymlink".into()), ("kind", 12.into()), ("location", obj([("uri", lnk_u.clone().into()), ("range", rng(0, 0, 0, 1))]))]));
            }
            JsonValue::Array(items)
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

  // Strict profile excluding rust -> 0 spawns!
  let strict_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
    .with_tool_filter(ToolFilter { scope: ToolScope::Strict, exclude_tools: [ToolId::RustAnalyzer].into_iter().collect(), ..ToolFilter::default() });
  let strict_rep = strict_sess.find_symbol_with("Alpha", None, 20, CallOptions::default())?;
  assert!(strict_rep.symbols.is_empty() && !strict_rep.workspace_symbol_supported && lk(&spawns).is_empty());
  strict_sess.shutdown();

  // Untrusted workspace -> 0 spawns + skipped_untrusted
  let ut_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
    .with_trust_policy(TrustPolicy::untrusted());
  let ut_rep = ut_sess.find_symbol_with("Alpha", None, 20, CallOptions::default())?;
  assert!(ut_rep.symbols.is_empty() && ut_rep.skipped_untrusted == vec!["rust-analyzer"] && lk(&spawns).is_empty());
  ut_sess.shutdown();

  // Trusted session: query bounds + security filtering + ranking + kind filter + max_results clamp
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  for bad_q in ["", "   \t ", "a\0b", "a\nb", "a\x1bb", "a\u{202E}b", "\u{200E}a", &"x".repeat(MAX_FIND_SYMBOL_QUERY_BYTES + 1)] {
    assert!(sess.find_symbol_with(bad_q, None, 20, CallOptions::default()).is_err(), "bad query should fail: {bad_q:?}");
  }

  let rep = sess.find_symbol_with("Alpha", None, 100, CallOptions::default())?;
  assert!(rep.workspace_symbol_supported);
  let names: Vec<&str> = rep.symbols.iter().map(|s| s.name.as_str()).collect();
  assert_eq!(names, vec!["Alpha", "Alpha[31mClean", "AlphaBox", "alpha_helper", "BetaAlpha"]);
  assert_eq!(rep.symbols[1].container.as_deref(), Some("modc"));
  assert_eq!(rep.total_symbols, 5);
  assert!(!rep.truncated);

  // Kind filter + max_results=1 truncation
  let structs = sess.find_symbol_with("Alpha", Some("struct"), 20, CallOptions::default())?;
  assert_eq!(structs.symbols.len(), 1);
  assert_eq!(structs.symbols[0].name, "AlphaBox");

  let top1 = sess.find_symbol_with("Alpha", None, 1, CallOptions::default())?;
  assert_eq!(top1.symbols.len(), 1);
  assert_eq!(top1.total_symbols, 5);
  assert!(top1.truncated);
  const { assert!(MAX_FIND_SYMBOL_RESULTS == 50); }

  sess.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn inspect_symbol_extensions_cold_snippets_and_conflict_hint_adversarial() -> TestResult {
  let tmp = Tmp::new("inspect")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside.rs");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"ins\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn entry() { target(); }\n")?;

  // Cold file > 256 KiB (300 KiB) so resolve_line_col_cached skips full TextBuffer load and SnippetReader takes cold path
  let mut big_src = String::with_capacity(320 * 1024);
  for i in 1..=200 {
    if i == 150 {
      let _ = writeln!(big_src, "    pub fn target() {{ let s = \"\x1b[31m\u{202E}{}\"; }}", "🦀".repeat(50));
    } else {
      big_src.push_str("// cold padding line 1234567890 abcdefghij klmnopqrst uvwxyz\n");
    }
  }
  while big_src.len() < 300 * 1024 {
    big_src.push_str("// tail padding 1234567890 abcdefghij klmnopqrst uvwxyz\n");
  }
  fs::write(ws.join("src/big.rs"), &big_src)?;
  fs::write(ws.join("src/bin_nul.rs"), b"pub fn nul_sym() {}\n\0\x01\x02")?;
  fs::write(&outside, "pub fn outside_fn() {}\n")?;
  let link_path = ws.join("src/sym_target.rs");
  let link_ok = make_file_link(&outside, &link_path);

  // Create 35 cold files (> 256 KiB each so resolve_line_col_cached skips TextBuffer load)
  // to test SnippetReader's MAX_COLD_SNIPPET_OPENS = 32 cap on cold disk opens.
  let cold_pad = "// cold file pad 1234567890 abcdefghij klmnopqrst uvwxyz\n".repeat(4800);
  for i in 0..35usize {
    fs::write(ws.join(format!("src/c_{i:02}.rs")), format!("pub fn ref_{i:02}() {{}}\n{cold_pad}"))?;
  }

  let opt_rpcs = Arc::new(Mutex::new(Vec::<String>::new()));
  let prep_calls = Arc::new(AtomicUsize::new(0));
  let (rpc_log, prep_cnt) = (Arc::clone(&opt_rpcs), Arc::clone(&prep_calls));
  let out_clone = outside.clone();
  let link_clone = link_path.clone();

  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (wsc, rlog, pc, out_p, lnk_p) = (subroot.to_path_buf(), Arc::clone(&rpc_log), Arc::clone(&prep_cnt), out_clone.clone(), link_clone.clone());
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      let lib_u = path_to_file_uri(&wsc.join("src/lib.rs")).unwrap_or_default();
      let big_u = path_to_file_uri(&wsc.join("src/big.rs")).unwrap_or_default();
      let nul_u = path_to_file_uri(&wsc.join("src/bin_nul.rs")).unwrap_or_default();
      let out_u = path_to_file_uri(&out_p).unwrap_or_default();
      let lnk_u = path_to_file_uri(&lnk_p).unwrap_or_default();

      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if matches!(meth.as_str(), "textDocument/implementation" | "textDocument/typeDefinition" | "textDocument/prepareCallHierarchy" | "callHierarchy/incomingCalls" | "callHierarchy/outgoingCalls") {
          lk(&rlog).push(meth.clone());
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"implementationProvider":true,"typeDefinitionProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/hover" => obj([("contents", "fn entry()".into())]),
          "textDocument/definition" => JsonValue::Array(vec![obj([("uri", lib_u.clone().into()), ("range", rng(0, 7, 0, 12))])]),
          "textDocument/implementation" => JsonValue::Array(vec![
            obj([("uri", big_u.clone().into()), ("range", rng(149, 4, 149, 10))]),
            obj([("uri", out_u.clone().into()), ("range", rng(0, 0, 0, 5))]),
          ]),
          "textDocument/typeDefinition" => {
            let mut v = vec![obj([("uri", nul_u.clone().into()), ("range", rng(0, 0, 0, 5))])];
            if link_ok {
              v.push(obj([("uri", lnk_u.clone().into()), ("range", rng(0, 0, 0, 5))]));
            }
            JsonValue::Array(v)
          }
          "textDocument/references" => {
            let mut refs = Vec::new();
            for i in 0..35usize {
              let u = path_to_file_uri(&wsc.join(format!("src/c_{i:02}.rs"))).unwrap_or_default();
              refs.push(obj([("uri", u.into()), ("range", rng(0, 7, 0, 13))]));
            }
            JsonValue::Array(refs)
          }
          "textDocument/prepareCallHierarchy" => {
            pc.fetch_add(1, Ordering::SeqCst);
            JsonValue::Array(vec![obj([("name", "entry".into()), ("kind", 12.into()), ("uri", lib_u.clone().into()), ("range", rng(0, 0, 0, 5)), ("selectionRange", rng(0, 7, 0, 12))])])
          }
          "callHierarchy/incomingCalls" => JsonValue::Array(vec![
            obj([("from", obj([("name", "caller_1".into()), ("kind", 12.into()), ("uri", big_u.clone().into()), ("range", rng(149, 0, 149, 10)), ("selectionRange", rng(149, 0, 149, 10))])), ("fromRanges", JsonValue::Array(vec![rng(149, 0, 149, 5)]))]),
          ]),
          "callHierarchy/outgoingCalls" => JsonValue::Array(vec![
            obj([("to", obj([("name", "target".into()), ("kind", 12.into()), ("uri", big_u.clone().into()), ("range", rng(149, 0, 149, 10)), ("selectionRange", rng(149, 0, 149, 10))])), ("fromRanges", JsonValue::Array(vec![rng(0, 17, 0, 23)]))]),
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

  // 1. Default opt-in flags false -> ZERO implementation/typeDefinition/callHierarchy RPCs
  let basic = sess.inspect_symbol_options(
    Path::new("src/lib.rs"),
    OneBasedLine::new(1).ok_or("l1")?,
    Some("entry"),
    0,
    None,
    InspectSymbolOptions { include_references: false, ..InspectSymbolOptions::default() },
    CallOptions::default(),
  )?;
  assert!(lk(&opt_rpcs).is_empty(), "opt-in RPCs must not fire when false: {:?}", *lk(&opt_rpcs));
  assert!(!basic.implementations_supported && !basic.type_definition_supported && !basic.callees_supported);
  assert!(basic.definitions[0].snippet.is_none());

  // 2. All opt-in flags true + include_snippets (without cold refs starving cold_opens)
  let full = sess.inspect_symbol_options(
    Path::new("src/lib.rs"),
    OneBasedLine::new(1).ok_or("l1")?,
    Some("entry"),
    0,
    None,
    InspectSymbolOptions {
      include_references: false,
      max_references: 50,
      cursor: None,
      include_callers: true,
      include_implementations: true,
      include_type_definition: true,
      include_callees: true,
      include_snippets: true,
    },
    CallOptions::default(),
  )?;
  assert_eq!(prep_calls.load(Ordering::SeqCst), 1);
  assert!(full.implementations_supported && full.implementations.len() == 1);
  let big_snip = full.implementations[0].snippet.as_deref().ok_or("expected cold snippet from 300 KiB file")?;
  assert!(big_snip.len() <= MAX_SNIPPET_BYTES && !big_snip.contains('\x1b') && !big_snip.contains('\u{202E}'));
  assert!(big_snip.starts_with("pub fn target()"));
  // Binary NUL file has snippet=None and escaped symlink was dropped
  assert!(full.type_definition_supported && full.type_definitions.len() == 1);
  assert_eq!(full.type_definitions[0].file, "src/bin_nul.rs");
  assert!(full.type_definitions[0].snippet.is_none(), "NUL-containing binary file must not yield snippet");
  assert!(full.callees_supported && full.callees.len() == 1 && full.callees[0].snippet.is_some());

  // 3. > 32 cold files in prod_references: MAX_COLD_SNIPPET_OPENS = 32 caps cold opens gracefully
  let refs_cap = sess.inspect_symbol_options(
    Path::new("src/lib.rs"),
    OneBasedLine::new(1).ok_or("l1")?,
    Some("entry"),
    0,
    None,
    InspectSymbolOptions {
      include_references: true,
      max_references: 50,
      include_snippets: true,
      ..InspectSymbolOptions::default()
    },
    CallOptions::default(),
  )?;
  let with_snip = refs_cap.prod_references.iter().filter(|r| r.snippet.is_some()).count();
  let without_snip = refs_cap.prod_references.iter().filter(|r| r.snippet.is_none()).count();
  assert_eq!((with_snip, without_snip), (32, 3), "expected 32 cold opens and 3 capped");

  // 3. EditConflict closest-match hint boundaries: UTF-8 safety, control/bidi strip, > 10_000 lines cap
  let dirty_src = format!("fn before() {{}}\nlet x = \"\x1b[31m\u{202E}{}\";\nfn after() {{}}\n", "🦀".repeat(80));
  match apply_hunk_edits(&dirty_src, &[HunkEdit { old_text: "let x = \"different\";".into(), new_text: "y".into(), occurrence: None }]) {
    Err(KvorError::EditConflictWithHint { closest_line, snippet, .. }) => {
      assert_eq!(closest_line, 2);
      assert!(snippet.len() <= MAX_EDIT_HINT_BYTES && !snippet.contains('\x1b') && !snippet.contains('\u{202E}'));
      assert!(snippet.ends_with("..."));
    }
    other => return Err(format!("expected EditConflictWithHint, got {other:?}").into()),
  }
  let mut long_src = String::new();
  for i in 1..=10_010 {
    let _ = writeln!(long_src, "fn filler_{i}() {{}}");
  }
  long_src.push_str("fn unique_target_beyond_10k() {}\n");
  assert!(
    matches!(
      apply_hunk_edits(&long_src, &[HunkEdit { old_text: "fn unique_target_beyond_10k() { x }".into(), new_text: "y".into(), occurrence: None }]),
      Err(KvorError::EditConflict(_))
    ),
    "scan must stop at 10,000 lines"
  );

  // Single-line ~1 MiB minified source miss must complete fast with bounded UTF-8 hint
  let minified = format!("function alpha_token_one() {{ return 1; }}{}", ";var x=1".repeat(130_000));
  let t0 = Instant::now();
  match apply_hunk_edits(&minified, &[HunkEdit { old_text: "function alpha_token_one() { return 999; }".into(), new_text: "y".into(), occurrence: None }]) {
    Err(KvorError::EditConflictWithHint { closest_line, snippet, .. }) => {
      assert_eq!(closest_line, 1);
      assert!(snippet.len() <= MAX_EDIT_HINT_BYTES);
      assert!(t0.elapsed() < Duration::from_millis(100), "minified hint took {:?}", t0.elapsed());
    }
    other => return Err(format!("expected EditConflictWithHint for minified line, got {other:?}").into()),
  }

  sess.shutdown();
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn batch_safe_fixes_and_validate_edit_safe_fixes_rollback_and_readonly() -> TestResult {
  let tmp = Tmp::new("fixes")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside.rs");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/a.rs"), "NEEDS_FIX_A\n")?;
  fs::write(ws.join("src/b.rs"), "NEEDS_FIX_B\n")?;
  fs::write(ws.join(".env"), "SECRET=1\n")?;
  fs::write(&outside, "pub fn out() {}\n")?;

  let fix_introduces_err = Arc::new(AtomicBool::new(false));
  let fe_flag = Arc::clone(&fix_introduces_err);

  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let fe = Arc::clone(&fe_flag);
    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params")
          && let Some(td) = p.get("textDocument")
          && let Some(u) = td.get("uri").and_then(JsonValue::as_str)
          && let Some(t) = td.get("text").or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text"))).and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        let Some(id) = m.get("id").cloned() else { continue };
        let uri = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = docs.get(&norm_uri(&uri)).cloned().unwrap_or_default();
        let res = match meth.as_str() {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/codeAction" => {
            if txt.contains("NEEDS_FIX") {
              let repl = if fe.load(Ordering::SeqCst) { "BAD_AFTER_FIX\n" } else { "FIXED_BY_CA\n" };
              JsonValue::Array(vec![obj([
                ("kind", "source.fixAll".into()),
                ("edit", obj([("changes", obj([(uri.as_str(), JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", repl.into())])]))]))])),
              ])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/formatting" => {
            if txt.contains("FIXED_BY_CA") {
              JsonValue::Array(vec![obj([("range", rng(0, 0, 1, 0)), ("newText", "FIXED_AND_FORMATTED\n".into())])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("USER_ERR") || txt.contains("BAD_AFTER_FIX") {
              items.push(obj([("range", rng(0, 0, 0, 3)), ("severity", 1.into()), ("code", "E1".into()), ("message", "err".into())]));
            }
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

  // Read-only session rejects batch apply_safe_fixes and validate_edit(write_if_clean: true, apply_safe_fixes: true)
  let ro = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?)
    .with_read_only(true);
  assert!(matches!(ro.apply_safe_fixes_batch_with(&[PathBuf::from("src/a.rs")], true, CallOptions::default()), Err(KvorError::ReadOnly)));
  assert!(matches!(
    ro.validate_edit_with_fixes(Path::new("src/a.rs"), None, Some("NEEDS_FIX_X\n"), true, false, true, CallOptions::default()),
    Err(KvorError::ReadOnly)
  ));
  assert!(matches!(
    ro.validate_edits_with_fixes(
      &[FileEditRequest { file: PathBuf::from("src/a.rs"), edits: None, full_content: Some("NEEDS_FIX_X\n".into()) }],
      true,
      false,
      true,
      CallOptions::default(),
    ),
    Err(KvorError::ReadOnly)
  ));
  assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "NEEDS_FIX_A\n");
  ro.shutdown();

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, spawner, 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  // Batch bounds & upfront atomic rejection before ANY write
  assert!(sess.apply_safe_fixes_batch_with(&[], true, CallOptions::default()).is_err());
  let too_many: Vec<PathBuf> = (0..=MAX_SAFE_FIX_PATHS).map(|_| PathBuf::from("src/a.rs")).collect();
  assert!(sess.apply_safe_fixes_batch_with(&too_many, true, CallOptions::default()).is_err());
  for bad in ["../outside.rs", ".env", "README.md"] {
    assert!(sess.apply_safe_fixes_batch_with(&[PathBuf::from("src/a.rs"), PathBuf::from(bad)], true, CallOptions::default()).is_err());
    assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "NEEDS_FIX_A\n", "batch must not mutate a.rs when {bad} fails upfront");
  }

  // Duplicate path deduplication + valid batch commit
  let batch = sess.apply_safe_fixes_batch_with(
    &[PathBuf::from("src/a.rs"), PathBuf::from("./src/a.rs"), PathBuf::from("src/b.rs")],
    true,
    CallOptions::default(),
  )?;
  assert_eq!(batch.results.len(), 2);
  assert_eq!(batch.changed_files, 2);
  assert_eq!(batch.total_edits_applied, 4);
  assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "FIXED_AND_FORMATTED\n");
  assert_eq!(fs::read_to_string(ws.join("src/b.rs"))?, "FIXED_AND_FORMATTED\n");

  // validate_edit(apply_safe_fixes: true, write_if_clean: false) -> error
  assert!(sess.validate_edit_with_fixes(Path::new("src/a.rs"), None, Some("ok\n"), false, false, true, CallOptions::default()).is_err());

  // validate_edit(apply_safe_fixes: true) when edit itself has USER_ERR -> clean=false, committed=false, safe_fixes_applied=false
  let dirty_ve = sess.validate_edit_with_fixes(Path::new("src/a.rs"), None, Some("USER_ERR NEEDS_FIX\n"), true, false, true, CallOptions::default())?;
  assert!(!dirty_ve.clean && !dirty_ve.committed && !dirty_ve.safe_fixes_applied);
  assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "FIXED_AND_FORMATTED\n");

  // Multi-file validate_edits_with_fixes(apply_safe_fixes: true): clean commit + fallback when fix introduces error
  let m_clean = sess.validate_edits_with_fixes(
    &[
      FileEditRequest { file: PathBuf::from("src/a.rs"), edits: None, full_content: Some("NEEDS_FIX_M1\n".into()) },
      FileEditRequest { file: PathBuf::from("src/b.rs"), edits: None, full_content: Some("NEEDS_FIX_M2\n".into()) },
    ],
    true,
    false,
    true,
    CallOptions::default(),
  )?;
  assert!(m_clean.clean && m_clean.committed && m_clean.safe_fixes_applied && m_clean.safe_fix_edits_applied == 4);
  assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "FIXED_AND_FORMATTED\n");
  assert_eq!(fs::read_to_string(ws.join("src/b.rs"))?, "FIXED_AND_FORMATTED\n");

  fix_introduces_err.store(true, Ordering::SeqCst);
  let m_fb = sess.validate_edits_with_fixes(
    &[
      FileEditRequest { file: PathBuf::from("src/a.rs"), edits: None, full_content: Some("NEEDS_FIX_FB1\n".into()) },
      FileEditRequest { file: PathBuf::from("src/b.rs"), edits: None, full_content: Some("NEEDS_FIX_FB2\n".into()) },
    ],
    true,
    false,
    true,
    CallOptions::default(),
  )?;
  assert!(m_fb.clean && m_fb.committed && !m_fb.safe_fixes_applied && m_fb.safe_fix_edits_applied == 0);
  assert_eq!(fs::read_to_string(ws.join("src/a.rs"))?, "NEEDS_FIX_FB1\n");
  assert_eq!(fs::read_to_string(ws.join("src/b.rs"))?, "NEEDS_FIX_FB2\n");

  sess.shutdown();
  Ok(())
}
