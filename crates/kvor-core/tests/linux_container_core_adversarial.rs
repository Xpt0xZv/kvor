#![forbid(unsafe_code)]

use kvor_core::state::{
  MAX_PROC_STATUS_BYTES, parse_proc_status_ids, resolve_kvor_dir_with_platform,
};
use kvor_core::trust::{MAX_CLI_TRUST_ROOTS, TrustPolicy, TrustRoot, TrustRootError};
#[cfg(unix)]
use kvor_core::trust::{load_store, write_store};
use kvor_core::path::is_secret_or_vcs_path;
use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, DoctorToolReport, KvorError, PathError, StatsStore,
  ToolHealth, ToolId, ToolSource, ValidatedWorkspacePath, WorkspaceSession, resolve_tool_in_dirs,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-lcs-core-{tag}-{}-{nanos}-{}",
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

fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, OsString> {
  pairs.iter().map(|(k, v)| ((*k).to_owned(), OsString::from(v))).collect()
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

#[test]
#[allow(clippy::too_many_lines)]
fn state_dir_adversarial_validation_and_precedence() -> TestResult {
  let tmp = Tmp::new("state")?;
  let home = tmp.0.join("home");
  let xdg_state = tmp.0.join("xdg_state");
  let xdg_data = tmp.0.join("xdg_data");
  let custom = tmp.0.join("custom");
  let regular_file = tmp.0.join("file_not_dir");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&xdg_state)?;
  fs::create_dir_all(&xdg_data)?;
  fs::write(&regular_file, b"x")?;

  let fs_root = tmp.0.ancestors().last().ok_or("root")?.to_str().ok_or("utf8")?;
  let h_s = home.to_str().ok_or("utf8")?;
  let s_s = xdg_state.to_str().ok_or("utf8")?;
  let d_s = xdg_data.to_str().ok_or("utf8")?;
  let c_s = custom.to_str().ok_or("utf8")?;
  let f_s = regular_file.to_str().ok_or("utf8")?;

  let canon_home = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&home)?);
  let canon_state = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&xdg_state)?);
  let canon_data = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&xdg_data)?);
  let canon_tmp = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&tmp.0)?);

  // Reject relative, whitespace, root, parent traversal, secret/VCS, devices, NUL, non-dir leaf.
  let ssh_path = tmp.0.join(".ssh").join("kvor");
  let git_path = tmp.0.join(".git").join("kvor");
  let env_path = tmp.0.join(".env");
  let pem_path = tmp.0.join("priv.pem");
  let dotdot = tmp.0.join("a").join("..").join("b");
  let curdir = tmp.0.join(".").join("kvor");
  let trailing_curdir = format!("{}/kvor/.", tmp.0.display());
  let backslash_curdir = format!(r"{}\.\kvor", tmp.0.display());
  let trailing_dot = format!("{}/kvor.", tmp.0.display());
  let trailing_space = format!("{}/kvor ", tmp.0.display());
  let nul_path = format!("{}/kvor\0bad", tmp.0.display());
  let con_path = tmp.0.join("CON").join("kvor");
  let tw_path = tmp.0.join("trusted-workspaces.json");
  let inst_path = tmp.0.join("installed.json");

  for bad in [
    " ",
    "   \t\n",
    "relative/kvor",
    "./kvor",
    "../kvor",
    "/",
    fs_root,
    dotdot.to_str().ok_or("utf8")?,
    curdir.to_str().ok_or("utf8")?,
    trailing_curdir.as_str(),
    backslash_curdir.as_str(),
    ssh_path.to_str().ok_or("utf8")?,
    git_path.to_str().ok_or("utf8")?,
    env_path.to_str().ok_or("utf8")?,
    pem_path.to_str().ok_or("utf8")?,
    tw_path.to_str().ok_or("utf8")?,
    inst_path.to_str().ok_or("utf8")?,
    trailing_dot.as_str(),
    trailing_space.as_str(),
    nul_path.as_str(),
    con_path.to_str().ok_or("utf8")?,
    f_s,
    r"\\192.0.2.9\share\kvor",
    r"/\192.0.2.9\share\kvor",
    r"\/192.0.2.9\share\kvor",
    r"\\?\UNC\192.0.2.9\share\kvor",
    r"\\.\pipe\evil",
    r"\\?\GLOBALROOT\Device\HarddiskVolume1",
    r"\??\pipe\evil",
  ] {
    let m = env_map(&[
      ("KVOR_HOME", bad),
      ("HOME", h_s),
      ("USERPROFILE", h_s),
      ("XDG_STATE_HOME", s_s),
      ("XDG_DATA_HOME", d_s),
    ]);
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), false).is_none(),
      "Unix must fail closed for KVOR_HOME={bad:?}"
    );
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), true).is_none(),
      "Windows must fail closed for KVOR_HOME={bad:?}"
    );
  }

  // Empty KVOR_HOME is treated as unset per ADR 0001 §2.2.
  let empty_kh = env_map(&[("KVOR_HOME", ""), ("HOME", h_s), ("USERPROFILE", h_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| empty_kh.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(canon_home.join(".kvor"))
  );

  // Exclusive KVOR_HOME override even with existing ~/.kvor and XDG vars.
  fs::create_dir_all(home.join(".kvor"))?;
  let ov = env_map(&[("KVOR_HOME", c_s), ("HOME", h_s), ("XDG_STATE_HOME", s_s), ("XDG_DATA_HOME", d_s)]);
  let res_ov = resolve_kvor_dir_with_platform(|k| ov.get(k).cloned(), false).ok_or("expected override")?;
  assert_eq!(res_ov.kvor_dir, canon_tmp.join("custom"));
  assert_eq!(res_ov.existing_ancestor, canon_tmp);

  // Existing ~/.kvor beats XDG_STATE_HOME / XDG_DATA_HOME.
  let exist_env = env_map(&[("HOME", h_s), ("XDG_STATE_HOME", s_s), ("XDG_DATA_HOME", d_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| exist_env.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(canon_home.join(".kvor"))
  );

  // Removing ~/.kvor restores Unix XDG_STATE_HOME -> XDG_DATA_HOME -> HOME/.kvor fallback.
  fs::remove_dir_all(home.join(".kvor"))?;
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| exist_env.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(canon_state.join("kvor"))
  );
  // Windows ignores XDG and uses USERPROFILE -> HOME.
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| exist_env.get(k).cloned(), true).map(|r| r.kvor_dir),
    Some(canon_home.join(".kvor"))
  );
  // Invalid XDG_STATE_HOME falls through to valid XDG_DATA_HOME.
  let bad_state = env_map(&[("HOME", fs_root), ("XDG_STATE_HOME", "relative/state"), ("XDG_DATA_HOME", d_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| bad_state.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(canon_data.join("kvor"))
  );
  // All unset -> None.
  let empty: HashMap<String, OsString> = HashMap::new();
  assert!(resolve_kvor_dir_with_platform(|k| empty.get(k).cloned(), false).is_none());
  assert!(resolve_kvor_dir_with_platform(|k| empty.get(k).cloned(), true).is_none());

  // Symlink/junction KVOR_HOME must fail closed.
  let real_decoy = tmp.0.join("decoy");
  let sym_kh = tmp.0.join("sym_kh");
  fs::create_dir_all(&real_decoy)?;
  if make_dir_link(&real_decoy, &sym_kh) {
    let m = env_map(&[("KVOR_HOME", sym_kh.to_str().ok_or("utf8")?), ("HOME", h_s)]);
    assert!(resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), false).is_none());
    assert!(resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), true).is_none());
  }

  Ok(())
}

#[test]
fn state_dir_rejects_control_chars_in_kvor_home() -> TestResult {
  let tmp = Tmp::new("state-ctrl")?;
  let home = tmp.0.join("home");
  let xdg_state = tmp.0.join("xdg_state");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&xdg_state)?;
  let h_s = home.to_str().ok_or("utf8")?;
  let s_s = xdg_state.to_str().ok_or("utf8")?;

  for ctrl_bad in [
    format!("{}/kvor\nbad", tmp.0.display()),
    format!("{}/kvor\rbad", tmp.0.display()),
    format!("{}/kvor\x1b[31m", tmp.0.display()),
    format!("{}/kvor\x7fbad", tmp.0.display()),
    format!("{}/kvor\u{0085}bad", tmp.0.display()),
    format!("{}/kvor\tbad", tmp.0.display()),
  ] {
    let m = env_map(&[("KVOR_HOME", ctrl_bad.as_str()), ("HOME", h_s), ("XDG_STATE_HOME", s_s)]);
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), false).is_none(),
      "Unix must reject control chars in KVOR_HOME={ctrl_bad:?}"
    );
    assert!(
      resolve_kvor_dir_with_platform(|k| m.get(k).cloned(), true).is_none(),
      "Windows must reject control chars in KVOR_HOME={ctrl_bad:?}"
    );
  }
  Ok(())
}

#[test]
fn proc_status_ids_adversarial_boundaries() {
  // Valid cases: real != effective != saved != fs (index 1 must be chosen).
  let valid = "Name:\tkvor\nUid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n";
  assert_eq!(parse_proc_status_ids(valid), Some((1001, 2001)));
  assert_eq!(
    parse_proc_status_ids("Uid:   0\t  4294967295\t0\t0\nGid:\t4294967295\t0\t0\t0\n"),
    Some((u32::MAX, 0))
  );
  assert_eq!(parse_proc_status_ids("Uid:\t0\t0\r\nGid:\t0\t10001\r\n"), Some((0, 10001)));
  // Extra leading/trailing lines and reversed Gid/Uid order still parse.
  assert_eq!(
    parse_proc_status_ids("Gid:\t10\t20\t30\t40\nThreads:\t1\nUid:\t50\t60\t70\t80\n"),
    Some((60, 20))
  );

  // Exact byte limit accepted, limit + 1 rejected.
  let prefix = "Uid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\n";
  let exact = format!("{prefix}{}", "a".repeat(MAX_PROC_STATUS_BYTES - prefix.len()));
  assert_eq!(exact.len(), MAX_PROC_STATUS_BYTES);
  assert_eq!(parse_proc_status_ids(&exact), Some((2, 6)));
  let over = format!("{exact}x");
  assert_eq!(parse_proc_status_ids(&over), None);

  // Invalid / truncated / overflow / duplicate / malformed inputs.
  for bad in [
    "",
    "Name:\tkvor\n",
    "Uid:\t1000\t1001\n",
    "Gid:\t2000\t2001\n",
    "Uid:\t1000\nGid:\t2000\t2001\n",
    "Uid:\t1000\t1001\nGid:\t2000\n",
    "Uid:\t4294967296\t1001\nGid:\t2000\t2001\n",
    "Uid:\t1000\t4294967296\nGid:\t2000\t2001\n",
    "Uid:\t1000\t1001\nGid:\t2000\t4294967296\n",
    "Uid:\t-1\t1001\nGid:\t2000\t2001\n",
    "Uid:\t1000\t-1\nGid:\t2000\t2001\n",
    "Uid:\t1000\t1001\nUid:\t1000\t1002\nGid:\t2000\t2001\n",
    "Uid:\t1000\t1001\nGid:\t2000\t2001\nGid:\t2000\t2002\n",
    "Uid:\t0x10\t1001\nGid:\t2000\t2001\n",
    "Uid:\t1000\t1_001\nGid:\t2000\t2001\n",
    "Uid:\t\u{202E}1000\t1001\nGid:\t2000\t2001\n",
    "Uid:\t1000\t\x001001\nGid:\t2000\t2001\n",
    " Uid:\t1000\t1001\nGid:\t2000\t2001\n",
    "Uid:\nGid:\n",
    "\x00\x01\x02\x03",
  ] {
    assert_eq!(parse_proc_status_ids(bad), None, "must reject proc status: {bad:?}");
  }
}

#[test]
fn resolve_tool_ignores_staging_dirs_and_doctor_json_reports_exec_failed() -> TestResult {
  let tmp = Tmp::new("staging-tc")?;
  let kvor_bin = tmp.0.join("bin");
  let staging = kvor_bin.join(".staging-12345-999-0").join("out");
  fs::create_dir_all(&staging)?;
  let exe = if cfg!(windows) { "ruff.exe" } else { "ruff" };
  let staged_exe = staging.join(exe);
  fs::write(&staged_exe, b"stub")?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&staged_exe, fs::Permissions::from_mode(0o755))?;
  }
  assert!(
    resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none(),
    "resolve_tool must ignore bin/.staging-*"
  );

  // Also ensure a file literally named .staging-ruff never resolves.
  fs::write(kvor_bin.join(".staging-ruff"), b"stub")?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none());

  let rep = DoctorToolReport {
    tool: ToolId::Ruff,
    installed: true,
    status: ToolHealth::ExecFailed,
    exec_error: Some("spawn failed: not found".into()),
    executable: Some(kvor_bin.join(exe)),
    source: Some(ToolSource::KvorBin),
    version: None,
    lsp_args: ToolId::Ruff.default_lsp_args().iter().map(|&a| a.to_owned()).collect(),
    languages: ToolId::Ruff.languages_label(),
    workspace_active: None,
  };
  let j = rep.to_json();
  assert_eq!(j.get("status").and_then(JsonValue::as_str), Some("exec_failed"));
  assert_eq!(j.get("installed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(j.get("version"), Some(&JsonValue::Null));
  assert_eq!(j.get("exec_error").and_then(JsonValue::as_str), Some("spawn failed: not found"));
  Ok(())
}

#[test]
fn trust_root_and_policy_adversarial_boundaries() -> TestResult {
  let tmp = Tmp::new("trust-adv")?;
  let ws_a = tmp.0.join("ws_a");
  let ws_a_evil = tmp.0.join("ws_a_evil");
  let dot_git = tmp.0.join(".git");
  let dot_ssh = tmp.0.join(".ssh");
  let regular = tmp.0.join("file.txt");
  for d in [&ws_a, &ws_a_evil, &dot_git, &dot_ssh] {
    fs::create_dir_all(d)?;
  }
  fs::write(&regular, b"x")?;

  let fs_root = tmp.0.ancestors().last().ok_or("root")?;
  assert!(matches!(TrustRoot::from_dir(fs_root), Err(TrustRootError::FilesystemRoot)));
  assert!(matches!(TrustRoot::from_dir(&dot_git), Err(TrustRootError::SecretOrVcsPath)));
  assert!(matches!(TrustRoot::from_dir(&dot_ssh), Err(TrustRootError::SecretOrVcsPath)));
  assert!(matches!(TrustRoot::from_dir(&regular), Err(TrustRootError::NotADirectory)));
  assert!(matches!(TrustRoot::from_dir(&tmp.0.join("nonexistent")), Err(TrustRootError::Io(_))));

  // Verify MAX_CLI_TRUST_ROOTS = 64 enforcement and dedup.
  let mut roots = Vec::with_capacity(MAX_CLI_TRUST_ROOTS + 5);
  for i in 0..(MAX_CLI_TRUST_ROOTS + 5) {
    let d = tmp.0.join(format!("r{i}"));
    fs::create_dir_all(&d)?;
    roots.push(TrustRoot::from_dir(&d)?);
  }
  let policy = TrustPolicy::untrusted().with_cli_trust_roots(roots.iter().cloned().chain(roots.iter().take(3).cloned()));
  assert_eq!(policy.cli_roots().len(), MAX_CLI_TRUST_ROOTS);
  assert!(policy.is_trusted(roots[0].as_path()));
  assert!(policy.is_trusted(roots[MAX_CLI_TRUST_ROOTS - 1].as_path()));
  assert!(!policy.is_trusted(roots[MAX_CLI_TRUST_ROOTS].as_path()));

  let ra = TrustRoot::from_dir(&ws_a)?;
  let p_a = TrustPolicy::untrusted().with_cli_trust_roots([ra]);
  assert!(p_a.is_trusted(&ws_a) && !p_a.is_trusted(&ws_a_evil));

  // UNC, mixed-slash UNC, and reserved device paths must be rejected pre-canonicalize (SecretOrVcsPath, not Io).
  for bad_pre in [
    r"\\192.0.2.9\share\repo",
    r"/\192.0.2.9\share\repo",
    r"\/192.0.2.9\share\repo",
    r"\\?\UNC\192.0.2.9\share\repo",
    r"\\.\pipe\evil",
    r"C:\CON",
  ] {
    assert!(
      matches!(TrustRoot::from_dir(Path::new(bad_pre)), Err(TrustRootError::SecretOrVcsPath)),
      "TrustRoot::from_dir must reject {bad_pre} before canonicalize"
    );
  }
  Ok(())
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if usize::try_from(self.1.position()).unwrap_or(usize::MAX) >= self.1.get_ref().len() {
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

fn clean_mock_spawner() -> Arc<CustomSpawner> {
  Arc::new(|tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match meth.as_str() {
          "initialize" => obj([(
            "capabilities",
            obj([("positionEncoding", "utf-8".into()), ("diagnosticProvider", true.into())]),
          )]),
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
  })
}

#[test]
fn atomic_write_symlink_rejection_cross_platform() -> TestResult {
  let tmp = Tmp::new("atomic")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside");
  fs::create_dir_all(&ws)?;
  fs::create_dir_all(&outside)?;
  let secret_target = outside.join("victim.json");
  fs::write(&secret_target, "{\"keep\": true}\n")?;
  let ws_link = ws.join("linked.json");
  let linked_dir = ws.join("linked_dir");

  let allowed = AllowedRoots::new([&ws])?;
  let session = WorkspaceSession::with_spawner(allowed, &ws, clean_mock_spawner(), 1 << 20)?
    .with_stats_store(StatsStore::new(tmp.0.join("stats"))?);

  if make_file_link(&secret_target, &ws_link) {
    let res = session.validate_edit(Path::new("linked.json"), None, Some("{\"pwn\": true}\n"), true, false);
    assert!(matches!(res, Err(KvorError::Path(_))));
    assert_eq!(fs::read_to_string(&secret_target)?, "{\"keep\": true}\n");
  }
  if make_dir_link(&outside, &linked_dir) {
    let res = session.validate_edit(Path::new("linked_dir/victim.json"), None, Some("{\"pwn\": true}\n"), true, false);
    assert!(matches!(res, Err(KvorError::Path(_))));
    assert_eq!(fs::read_to_string(&secret_target)?, "{\"keep\": true}\n");
  }
  let ok_file = ws.join("ok.json");
  fs::write(&ok_file, "{\"a\": 1}\n")?;
  let rep = session.validate_edit(Path::new("ok.json"), None, Some("{\"a\": 2}\n"), true, false)?;
  assert!(rep.committed);
  assert_eq!(fs::read_to_string(&ok_file)?, "{\"a\": 2}\n");
  Ok(())
}

#[cfg(unix)]
#[test]
fn unix_atomic_write_preserves_exec_mode_strips_special_bits_and_handles_symlinks() -> TestResult {
  use std::os::unix::fs::PermissionsExt;
  let tmp = Tmp::new("unix-atomic")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  let target = ws.join("script.json");
  fs::write(&target, "{\"a\": 1}\n")?;

  let allowed = AllowedRoots::new([&ws])?;
  let session = WorkspaceSession::with_spawner(allowed, &ws, clean_mock_spawner(), 1 << 20)?;

  for (initial_mode, expected_mode) in [
    (0o755, 0o755),
    (0o640, 0o640),
    (0o4755, 0o755),
    (0o2755, 0o755),
    (0o1755, 0o755),
    (0o6755, 0o755),
  ] {
    fs::set_permissions(&target, fs::Permissions::from_mode(initial_mode))?;
    let rep = session.validate_edit(Path::new("script.json"), None, Some("{\"a\": 2}\n"), true, false)?;
    assert!(rep.committed);
    let actual_mode = fs::metadata(&target)?.permissions().mode() & 0o7777;
    assert_eq!(
      actual_mode, expected_mode,
      "mode {initial_mode:#o} should become {expected_mode:#o}, got {actual_mode:#o}"
    );
  }
  // Ensure no leftover .kvor-tmp-* files exist.
  for entry in fs::read_dir(&ws)? {
    let name = entry?.file_name().to_string_lossy().into_owned();
    assert!(!name.starts_with(".kvor-tmp-"), "leaked temp file {name}");
  }

  // Symlinked $HOME works for trust store and StatsStore, while symlinked .kvor fails closed.
  let real_home = tmp.0.join("real_home");
  let sym_home = tmp.0.join("sym_home");
  fs::create_dir_all(real_home.join(".kvor"))?;
  std::os::unix::fs::symlink(&real_home, &sym_home)?;
  let env = env_map(&[("HOME", sym_home.to_str().ok_or("utf8")?)]);
  let resolved = resolve_kvor_dir_with_platform(|k| env.get(k).cloned(), false).ok_or("expected resolved")?;
  assert_eq!(resolved.kvor_dir, fs::canonicalize(real_home.join(".kvor"))?);
  write_store(&resolved.kvor_dir, &[])?;
  assert_eq!(load_store(&resolved.kvor_dir)?, Vec::<String>::new());

  let bad_home = tmp.0.join("bad_home");
  fs::create_dir_all(&bad_home)?;
  std::os::unix::fs::symlink(real_home.join(".kvor"), bad_home.join(".kvor"))?;
  assert!(load_store(&bad_home.join(".kvor")).is_err());
  assert!(StatsStore::new(bad_home.join(".kvor").join("stats")).is_err());

  // 0o775 and 0o664 still fail closed.
  fs::set_permissions(real_home.join(".kvor"), fs::Permissions::from_mode(0o775))?;
  assert!(load_store(&real_home.join(".kvor")).is_err());
  fs::set_permissions(real_home.join(".kvor"), fs::Permissions::from_mode(0o700))?;
  fs::set_permissions(real_home.join(".kvor").join("trusted-workspaces.json"), fs::Permissions::from_mode(0o664))?;
  assert!(load_store(&real_home.join(".kvor")).is_err());

  Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_euid_ownership_accepts_root_owned_parent_temp_dir() -> TestResult {
  let kvor_dir = std::env::temp_dir().join(format!(
    "qa-lcs-euid-{}-{}",
    std::process::id(),
    SEQ.fetch_add(1, Ordering::Relaxed)
  ));
  let _ = fs::remove_dir_all(&kvor_dir);
  write_store(&kvor_dir, &[])?;
  let loaded = load_store(&kvor_dir);
  let _ = fs::remove_dir_all(&kvor_dir);
  assert_eq!(loaded?, Vec::<String>::new());
  Ok(())
}

#[test]
fn secret_state_filenames_blocked_outside_dot_kvor() -> TestResult {
  let tmp = Tmp::new("sec-names")?;
  let ws = tmp.0.join("ws");
  let sub = ws.join("sub");
  fs::create_dir_all(&sub)?;
  for rel in [
    "trusted-workspaces.json",
    "installed.json",
    "sub/trusted-workspaces.json",
    "sub/installed.json",
    "TRUSTED-WORKSPACES.JSON",
    "sub/INSTALLED.JSON",
    "state/trusted-workspaces.json",
    "state/installed.json",
  ] {
    assert!(
      is_secret_or_vcs_path(Path::new(rel)),
      "is_secret_or_vcs_path must block {rel}"
    );
  }
  let allowed = AllowedRoots::new([&ws])?;
  for rel in ["trusted-workspaces.json", "installed.json", "sub/trusted-workspaces.json", "sub/installed.json"] {
    fs::write(ws.join(rel), "{}\n")?;
    let res = ValidatedWorkspacePath::resolve(&allowed, &ws, Path::new(rel));
    assert!(
      matches!(res, Err(PathError::DeniedSecretPath(_))),
      "ValidatedWorkspacePath must block {rel}, got {res:?}"
    );
  }
  Ok(())
}

#[test]
fn relocated_state_dir_blocked_across_session_ops_and_scanner() -> TestResult {
  let tmp = Tmp::new("reloc-all")?;
  let ws = tmp.0.join("ws");
  let state_dir = ws.join("state");
  let telemetry_dir = ws.join("stats_reloc");
  let sibling = ws.join("state2");
  fs::create_dir_all(&state_dir)?;
  fs::create_dir_all(&telemetry_dir)?;
  fs::create_dir_all(&sibling)?;
  fs::write(ws.join("ok.json"), "{\"ok\": true}\n")?;
  fs::write(state_dir.join("other.json"), "{\"secret\": true}\n")?;
  fs::write(state_dir.join("trusted-workspaces.json"), "{\"version\":1,\"roots\":[]}\n")?;
  fs::write(telemetry_dir.join("history.json"), "{}\n")?;
  fs::write(sibling.join("ok.json"), "{\"ok\": true}\n")?;

  let allowed = AllowedRoots::new([&ws])?;
  let sess = WorkspaceSession::new(allowed, &ws)?
    .with_trust_store_dir(state_dir.clone())
    .with_stats_store(StatsStore::new(telemetry_dir.clone())?);

  for blocked in ["state/other.json", "state/new.json", "state/trusted-workspaces.json", "stats_reloc/history.json", "stats_reloc/new.json"] {
    let p = Path::new(blocked);
    assert!(
      matches!(sess.validate_edit(p, None, Some("{}\n"), true, false), Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "validate_edit must block {blocked}"
    );
    assert!(
      matches!(sess.get_diagnostics(Some(p)), Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "get_diagnostics must block {blocked}"
    );
    assert!(
      matches!(sess.file_outline_with(p, 10, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "file_outline_with must block {blocked}"
    );
    assert!(
      matches!(sess.apply_safe_fixes(p, false), Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "apply_safe_fixes must block {blocked}"
    );
  }
  assert!(matches!(sess.set_workspace(&state_dir), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
  assert!(matches!(sess.set_workspace(&telemetry_dir), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));

  // Symlink inside workspace pointing to state/other.json must also be blocked.
  let link = ws.join("alias.json");
  if make_file_link(&state_dir.join("other.json"), &link) {
    assert!(matches!(
      sess.validate_edit(Path::new("alias.json"), None, Some("{}\n"), true, false),
      Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));
  }

  // Trigger scanner sweep cleanly; state_dir and stats_dir must be skipped without error.
  sess.scan_once();
  sess.shutdown();
  Ok(())
}

#[test]
fn validated_workspace_path_blocks_relocated_kvor_home_state_dir() -> TestResult {
  const CHILD_ENV: &str = "KVOR_QA_REEXEC_VWP_STATE";
  if let Some(ws_raw) = std::env::var_os(CHILD_ENV) {
    let ws = PathBuf::from(ws_raw);
    let allowed = AllowedRoots::new([&ws])?;
    let res = ValidatedWorkspacePath::resolve(&allowed, &ws, Path::new("state/other.json"));
    assert!(
      matches!(res, Err(PathError::DeniedSecretPath(_))),
      "ValidatedWorkspacePath::resolve must block KVOR_HOME=<ws>/state/other.json, got {res:?}"
    );
    return Ok(());
  }

  let tmp = Tmp::new("vwp-reexec")?;
  let ws = tmp.0.join("ws");
  let state_dir = ws.join("state");
  fs::create_dir_all(&state_dir)?;
  fs::write(state_dir.join("other.json"), "{\"secret\": true}\n")?;
  let me = std::env::current_exe()?;
  let out = std::process::Command::new(me)
    .env(CHILD_ENV, &ws)
    .env("KVOR_HOME", &state_dir)
    .args(["--exact", "validated_workspace_path_blocks_relocated_kvor_home_state_dir", "--nocapture"])
    .output()?;
  assert!(
    out.status.success(),
    "child failed stdout={} stderr={}",
    String::from_utf8_lossy(&out.stdout),
    String::from_utf8_lossy(&out.stderr)
  );
  Ok(())
}

#[test]
fn relative_kvor_stats_dir_inside_workspace_is_protected() -> TestResult {
  const CHILD_ENV: &str = "KVOR_QA_REEXEC_REL_STATS";
  if let Some(ws_raw) = std::env::var_os(CHILD_ENV) {
    let ws = PathBuf::from(ws_raw);
    let protected = kvor_core::state::protected_state_dirs(None, None);
    let target = ws.join("rel_stats").join("history.json");
    assert!(
      kvor_core::state::is_inside_protected_state_dir(&target, &protected),
      "protected_state_dirs must include relative KVOR_STATS_DIR: {protected:?}"
    );
    let allowed = AllowedRoots::new([&ws])?;
    let res = ValidatedWorkspacePath::resolve(&allowed, &ws, Path::new("rel_stats/history.json"));
    assert!(
      matches!(res, Err(PathError::DeniedSecretPath(_))),
      "ValidatedWorkspacePath::resolve must block relative KVOR_STATS_DIR, got {res:?}"
    );
    return Ok(());
  }

  let tmp = Tmp::new("rel-stats")?;
  let ws = tmp.0.join("ws");
  let rel_stats = ws.join("rel_stats");
  fs::create_dir_all(&rel_stats)?;
  fs::write(rel_stats.join("history.json"), "{}\n")?;
  let me = std::env::current_exe()?;
  let out = std::process::Command::new(me)
    .current_dir(&ws)
    .env(CHILD_ENV, &ws)
    .env("KVOR_STATS_DIR", "rel_stats")
    .args(["--exact", "relative_kvor_stats_dir_inside_workspace_is_protected", "--nocapture"])
    .output()?;
  assert!(
    out.status.success(),
    "child failed stdout={} stderr={}",
    String::from_utf8_lossy(&out.stdout),
    String::from_utf8_lossy(&out.stderr)
  );
  Ok(())
}

#[test]
fn session_rejects_initial_ws_and_explicit_ws_inside_state_dir() -> TestResult {
  const CHILD_ENV: &str = "KVOR_QA_REEXEC_INIT_WS";
  if let Some(state_raw) = std::env::var_os(CHILD_ENV) {
    let state_dir = PathBuf::from(state_raw);
    let sub = state_dir.join("sub");
    let allowed = AllowedRoots::new([&state_dir])?;
    let res = WorkspaceSession::new(allowed, &sub);
    assert!(
      matches!(res, Err(KvorError::Path(PathError::DeniedSecretPath(_)))),
      "WorkspaceSession::new must reject initial_ws inside KVOR_HOME"
    );
    return Ok(());
  }

  let tmp = Tmp::new("ws-in-state")?;
  let ws = tmp.0.join("ws");
  let state_dir = ws.join("state");
  let state_sub = state_dir.join("sub");
  fs::create_dir_all(&state_sub)?;

  let allowed = AllowedRoots::new([&ws])?;
  let sess = WorkspaceSession::new(allowed, &ws)?.with_trust_store_dir(state_dir.clone());
  assert!(matches!(
    sess.resolve_call_workspace(Some(&state_dir), &[]),
    Err(KvorError::Path(PathError::DeniedSecretPath(_)))
  ));
  assert!(matches!(
    sess.resolve_call_workspace(Some(&state_sub), &[]),
    Err(KvorError::Path(PathError::DeniedSecretPath(_)))
  ));
  assert!(matches!(
    sess.set_workspace(&state_dir.join("does_not_exist_yet")),
    Err(KvorError::Path(PathError::DeniedSecretPath(_)))
  ));
  sess.shutdown();

  let me = std::env::current_exe()?;
  let out = std::process::Command::new(me)
    .env(CHILD_ENV, &state_dir)
    .env("KVOR_HOME", &state_dir)
    .args(["--exact", "session_rejects_initial_ws_and_explicit_ws_inside_state_dir", "--nocapture"])
    .output()?;
  assert!(
    out.status.success(),
    "child failed stdout={} stderr={}",
    String::from_utf8_lossy(&out.stdout),
    String::from_utf8_lossy(&out.stderr)
  );
  Ok(())
}

#[cfg(unix)]
#[test]
fn unix_kvor_bin_rejects_writable_dir_writable_exe_and_symlink_exe() -> TestResult {
  use std::os::unix::fs::PermissionsExt;
  let tmp = Tmp::new("unix-kvor-bin")?;
  let kvor_bin = tmp.0.join("bin");
  let outside = tmp.0.join("outside");
  fs::create_dir_all(&kvor_bin)?;
  fs::create_dir_all(&outside)?;
  fs::set_permissions(&kvor_bin, fs::Permissions::from_mode(0o700))?;

  let real_exe = outside.join("ruff");
  fs::write(&real_exe, b"#!/bin/sh\necho ok\n")?;
  fs::set_permissions(&real_exe, fs::Permissions::from_mode(0o755))?;

  // Symlinked executable in kvor_bin must be rejected.
  let sym_exe = kvor_bin.join("ruff");
  std::os::unix::fs::symlink(&real_exe, &sym_exe)?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none());
  fs::remove_file(&sym_exe)?;

  // Regular 0o755 executable in 0o700 kvor_bin resolves; 0o775 executable fails closed.
  let bin_exe = kvor_bin.join("ruff");
  fs::write(&bin_exe, b"#!/bin/sh\necho ok\n")?;
  fs::set_permissions(&bin_exe, fs::Permissions::from_mode(0o755))?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_some());
  fs::set_permissions(&bin_exe, fs::Permissions::from_mode(0o775))?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none());

  // Group/world-writable kvor_bin directory fails closed even with 0o755 executable.
  fs::set_permissions(&bin_exe, fs::Permissions::from_mode(0o755))?;
  fs::set_permissions(&kvor_bin, fs::Permissions::from_mode(0o775))?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none());
  fs::set_permissions(&kvor_bin, fs::Permissions::from_mode(0o777))?;
  assert!(resolve_tool_in_dirs(ToolId::Ruff, Some(&kvor_bin), &[]).is_none());
  Ok(())
}
