#![forbid(unsafe_code)]

use kvor_core::{MAX_CLI_TRUST_ROOTS, TRUST_STORE_FILE_NAME, strip_windows_verbatim_prefix};
use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_request, to_json_string};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-lcs-cli-{tag}-{}-{nanos}-{}",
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

fn clean_env_cmd(bin: &str) -> Command {
  let mut cmd = Command::new(bin);
  for k in ["KVOR_HOME", "HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_DATA_HOME", "KVOR_STATS_DIR"] {
    cmd.env_remove(k);
  }
  cmd
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    Command::new("cmd")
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

fn compile_broken_stub(dir: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("broken_stub.rs");
  let exe = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() });
  let code = r#"
use std::io::Write;
fn main() {
  let mut err = std::io::stderr();
  let _ = err.write_all(b"\x1b[31m\xe2\x80\xaemissing ld-linux-x86-64.so.2\x1b[0m\n");
  let _ = err.flush();
  std::process::exit(127);
}
"#;
  fs::write(&src, code)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;
  }
  Ok(exe)
}

#[test]
fn cross_crate_state_dir_and_proc_status_parity_adversarial() -> TestResult {
  let tmp = Tmp::new("parity")?;
  let home = tmp.0.join("home");
  let xdg_state = tmp.0.join("xdg_state");
  let xdg_data = tmp.0.join("xdg_data");
  let custom = tmp.0.join("custom");
  let file_kh = tmp.0.join("file_kh");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&xdg_state)?;
  fs::create_dir_all(&xdg_data)?;
  fs::write(&file_kh, b"not-a-dir")?;
  let fs_root = tmp.0.ancestors().last().ok_or("root")?.to_str().ok_or("utf8")?;
  let h = home.to_str().ok_or("utf8")?;
  let st = xdg_state.to_str().ok_or("utf8")?;
  let dt = xdg_data.to_str().ok_or("utf8")?;
  let cu = custom.to_str().ok_or("utf8")?;
  let fk = file_kh.to_str().ok_or("utf8")?;
  let ssh = tmp.0.join(".ssh").join("kvor");
  let git = tmp.0.join(".git").join("kvor");
  let dotdot = tmp.0.join("a").join("..").join("b");
  let curdir = format!("{}/./kvor", tmp.0.display());
  let ctrl_nl = format!("{}/kvor\nbad", tmp.0.display());
  let ctrl_del = format!("{}/kvor\x7fbad", tmp.0.display());
  let ctrl_c1 = format!("{}/kvor\u{0085}bad", tmp.0.display());
  let ctrl_esc = format!("{}/kvor\x1b[31m", tmp.0.display());
  let trailing = format!("{}/kvor.", tmp.0.display());
  let tw_path = format!("{}/trusted-workspaces.json", tmp.0.display());
  let inst_path = format!("{}/installed.json", tmp.0.display());

  let cases: Vec<Vec<(&str, &str)>> = vec![
    vec![],
    vec![("KVOR_HOME", cu), ("HOME", h), ("XDG_STATE_HOME", st)],
    vec![("KVOR_HOME", "")],
    vec![("KVOR_HOME", "   \t"), ("HOME", h)],
    vec![("KVOR_HOME", "relative/kvor"), ("HOME", h), ("XDG_STATE_HOME", st)],
    vec![("KVOR_HOME", fs_root), ("HOME", h)],
    vec![("KVOR_HOME", "/"), ("HOME", h)],
    vec![("KVOR_HOME", ssh.to_str().ok_or("utf8")?), ("HOME", h)],
    vec![("KVOR_HOME", git.to_str().ok_or("utf8")?), ("HOME", h)],
    vec![("KVOR_HOME", dotdot.to_str().ok_or("utf8")?), ("HOME", h)],
    vec![("KVOR_HOME", curdir.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", ctrl_nl.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", ctrl_del.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", ctrl_c1.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", ctrl_esc.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", trailing.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", tw_path.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", inst_path.as_str()), ("HOME", h)],
    vec![("KVOR_HOME", r"\\192.0.2.9\share\kvor"), ("HOME", h)],
    vec![("KVOR_HOME", r"/\192.0.2.9\share\kvor"), ("HOME", h)],
    vec![("KVOR_HOME", r"\/192.0.2.9\share\kvor"), ("HOME", h)],
    vec![("KVOR_HOME", r"\\?\UNC\192.0.2.9\share\kvor"), ("HOME", h)],
    vec![("KVOR_HOME", fk), ("HOME", h)],
    vec![("HOME", h), ("XDG_STATE_HOME", st), ("XDG_DATA_HOME", dt)],
    vec![("HOME", fs_root), ("XDG_STATE_HOME", st), ("XDG_DATA_HOME", dt)],
    vec![("HOME", fs_root), ("XDG_DATA_HOME", dt)],
    vec![("HOME", "rel"), ("XDG_STATE_HOME", "rel"), ("XDG_DATA_HOME", dt)],
    vec![("USERPROFILE", h), ("HOME", dt), ("XDG_STATE_HOME", st)],
    vec![("KVOR_HOME", r"\\.\pipe\evil"), ("HOME", h)],
  ];

  for create_dot_kvor in [false, true] {
    if create_dot_kvor {
      fs::create_dir_all(home.join(".kvor"))?;
    }
    for vars in &cases {
      let map: HashMap<&str, OsString> = vars.iter().map(|(k, v)| (*k, OsString::from(v))).collect();
      for is_win in [false, true] {
        let core = kvor_core::state::resolve_kvor_dir_with_platform(|k| map.get(k).cloned(), is_win)
          .map(|r| (r.kvor_dir, r.existing_ancestor));
        let reg = kvor_registry::resolve_kvor_dir_with_platform(|k| map.get(k).cloned(), is_win)
          .map(|r| (r.kvor_dir, r.existing_ancestor));
        assert_eq!(core, reg, "parity mismatch create={create_dot_kvor} is_win={is_win} vars={vars:?}");
      }
    }
  }

  for sample in [
    "",
    "Uid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n",
    "Uid:\t0\t4294967295\nGid:\t4294967295\t0\n",
    "Uid:\t0\t4294967296\nGid:\t0\t0\n",
    "Uid:\t1\t2\nUid:\t1\t3\nGid:\t4\t5\n",
  ] {
    assert_eq!(kvor_core::parse_proc_status_ids(sample), kvor_registry::parse_proc_status_ids(sample));
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_graceful_degradation_when_home_unset_root_or_invalid_kvor_home() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("degrade")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("a.json"), "{\"ok\": true}\n")?;
  let fs_root = tmp.0.ancestors().last().ok_or("root")?;

  let bad_envs: [(&str, Vec<(&str, OsString)>); 3] = [
    ("all-unset", vec![]),
    ("home-root", vec![("HOME", fs_root.as_os_str().to_os_string()), ("USERPROFILE", fs_root.as_os_str().to_os_string())]),
    ("invalid-kvor-home", vec![("KVOR_HOME", OsString::from("relative/bad"))]),
  ];

  for (label, vars) in &bad_envs {
    // kvor mcp --read-only degrades cleanly with exit 0, valid JSON-RPC, empty stderr.
    let mut cmd = clean_env_cmd(bin);
    for (k, v) in vars {
      cmd.env(k, v);
    }
    let mut mcp = cmd
      .args(["mcp", "--workspace"])
      .arg(&ws)
      .arg("--read-only")
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()?;
    if let Some(mut si) = mcp.stdin.take() {
      for req in [
        rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
        rpc_request(2, "tools/list", obj(Vec::<(&str, JsonValue)>::new())),
      ] {
        si.write_all(to_json_string(&req).as_bytes())?;
        si.write_all(b"\n")?;
      }
      si.flush()?;
    }
    let out = mcp.wait_with_output()?;
    assert!(
      out.status.success() && out.stderr.is_empty(),
      "{label}: status={:?}, stderr={}",
      out.status.code(),
      String::from_utf8_lossy(&out.stderr)
    );
    let replies: Vec<JsonValue> = String::from_utf8(out.stdout)?
      .lines()
      .map(|l| parse_json_bytes(l.as_bytes()))
      .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), 2, "{label}: expected 2 replies");

    // kvor check never crashes with home_unavailable.
    let mut chk = clean_env_cmd(bin);
    for (k, v) in vars {
      chk.env(k, v);
    }
    let chk_out = chk.current_dir(&ws).args(["check", "a.json", "--json"]).output()?;
    assert!(
      matches!(chk_out.status.code(), Some(0 | 1 | 3)) || {
        let j = parse_json_bytes(&chk_out.stdout).ok();
        j.as_ref().and_then(|v| v.get("code")).and_then(JsonValue::as_str) == Some("tool_not_installed")
      },
      "{label}: unexpected check exit={:?} stdout={}",
      chk_out.status.code(),
      String::from_utf8_lossy(&chk_out.stdout)
    );

    // Registry and trust commands fail closed with exit 2 and home_unavailable.
    for args in [
      &["list", "--json"][..],
      &["install", "ruff", "--json"],
      &["update", "--json"],
      &["remove", "ruff", "--json"],
    ] {
      let mut rcmd = clean_env_cmd(bin);
      for (k, v) in vars {
        rcmd.env(k, v);
      }
      let rout = rcmd.args(args).output()?;
      assert_eq!(rout.status.code(), Some(2), "{label} {args:?}");
      let j = parse_json_bytes(&rout.stdout)?;
      assert_eq!(j.get("code").and_then(JsonValue::as_str), Some("home_unavailable"), "{label} {args:?}");
    }
    let mut tcmd = clean_env_cmd(bin);
    for (k, v) in vars {
      tcmd.env(k, v);
    }
    assert_eq!(tcmd.args(["trust", "--list"]).output()?.status.code(), Some(2));
  }

  // Unwritable/corrupt file at HOME/.kvor: kvor mcp STILL exits 0 and serves valid JSON-RPC (fail-closed warning on stderr).
  let bad_home = tmp.0.join("bad_home");
  fs::create_dir_all(&bad_home)?;
  fs::write(bad_home.join(".kvor"), b"not-a-dir")?;
  let mut mcp_bad = clean_env_cmd(bin)
    .env("HOME", &bad_home)
    .env("USERPROFILE", &bad_home)
    .args(["mcp", "--workspace"])
    .arg(&ws)
    .arg("--read-only")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut si) = mcp_bad.stdin.take() {
    let req = rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())]));
    si.write_all(to_json_string(&req).as_bytes())?;
    si.write_all(b"\n")?;
    si.flush()?;
  }
  let bad_out = mcp_bad.wait_with_output()?;
  assert!(bad_out.status.success(), "mcp must degrade cleanly when ~/.kvor is unreadable/invalid");
  assert!(parse_json_bytes(bad_out.stdout.trim_ascii())?.get("result").is_some());
  Ok(())
}

#[test]
fn cli_doctor_reports_broken_binary_and_ignores_staging_dirs() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("doctor-broken")?;
  let kvor_home = tmp.0.join("kvor_home");
  let bin_dir = kvor_home.join("bin");
  let staging_out = bin_dir.join(".staging-111-222-0").join("out");
  fs::create_dir_all(&staging_out)?;

  let ruff_stub = compile_broken_stub(&tmp.0, "ruff")?;
  let ruff_dst = bin_dir.join(if cfg!(windows) { "ruff.exe" } else { "ruff" });
  fs::copy(&ruff_stub, &ruff_dst)?;
  let ty_dst = staging_out.join(if cfg!(windows) { "ty.exe" } else { "ty" });
  fs::copy(&ruff_stub, &ty_dst)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&ruff_dst, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&ty_dst, fs::Permissions::from_mode(0o755))?;
  }

  // JSON output
  let dj = clean_env_cmd(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("PATH", "")
    .args(["doctor", "--json"])
    .output()?;
  assert_eq!(dj.status.code(), Some(0));
  let doc = parse_json_bytes(&dj.stdout)?;
  let tools = doc.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
  let ruff = tools.iter().find(|t| t.get("tool").and_then(JsonValue::as_str) == Some("ruff")).ok_or("ruff")?;
  assert_eq!(ruff.get("status").and_then(JsonValue::as_str), Some("exec_failed"));
  assert_eq!(ruff.get("installed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ruff.get("version"), Some(&JsonValue::Null));
  let err_msg = ruff.get("exec_error").and_then(JsonValue::as_str).ok_or("exec_error")?;
  assert!(err_msg.contains("missing ld-linux-x86-64.so.2"), "got {err_msg:?}");
  assert!(!err_msg.contains('\x1b') && !err_msg.contains('\u{202E}') && err_msg.len() <= 256);

  // Staged ty binary must be reported missing in both doctor and list.
  let ty = tools.iter().find(|t| t.get("tool").and_then(JsonValue::as_str) == Some("ty")).ok_or("ty")?;
  assert_eq!(ty.get("status").and_then(JsonValue::as_str), Some("missing"));
  let lj = clean_env_cmd(bin).env("KVOR_HOME", &kvor_home).args(["list", "--json"]).output()?;
  assert_eq!(lj.status.code(), Some(0));
  let list_doc = parse_json_bytes(&lj.stdout)?;
  let ty_list = list_doc
    .get("tools")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.iter().find(|t| t.get("tool").and_then(JsonValue::as_str) == Some("ty")))
    .ok_or("ty list")?;
  assert_eq!(ty_list.get("status").and_then(JsonValue::as_str), Some("missing"));

  // Human output
  let dh = clean_env_cmd(bin).env("KVOR_HOME", &kvor_home).env("PATH", "").arg("doctor").output()?;
  assert_eq!(dh.status.code(), Some(0));
  let human = String::from_utf8(dh.stdout)?;
  let ruff_line = human.lines().find(|l| l.contains("ruff")).ok_or("ruff human line")?;
  assert!(ruff_line.contains("[broken]") && ruff_line.contains("exec_failed"), "got {ruff_line:?}");
  assert!(!ruff_line.contains("[ok]") && !ruff_line.contains('\x1b') && !ruff_line.contains('\u{202E}'));
  Ok(())
}

#[test]
fn cli_install_target_musl_and_invalid_triples() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("target")?;
  let kvor_home = tmp.0.join("kvor_home");

  for (tool, musl) in [
    ("taplo", "x86_64-unknown-linux-musl"),
    ("taplo", "aarch64-unknown-linux-musl"),
    ("tvek", "aarch64-unknown-linux-musl"),
  ] {
    let out = clean_env_cmd(bin)
      .env("KVOR_HOME", &kvor_home)
      .args(["install", tool, "--target", musl, "--json"])
      .output()?;
    assert_eq!(out.status.code(), Some(2), "tool={tool} musl={musl}");
    let j = parse_json_bytes(&out.stdout)?;
    assert_eq!(j.get("code").and_then(JsonValue::as_str), Some("unsupported_target_libc"));
    let msg = j.get("message").and_then(JsonValue::as_str).unwrap_or("");
    assert!(msg.contains(musl) && msg.contains("--target"), "msg={msg:?}");
  }
  assert!(!kvor_home.exists(), "unsupported musl target must not create state dir");

  for bad_args in [
    &["install", "ruff", "--target", "evil-triple"][..],
    &["install", "ruff", "--target="],
    &["install", "ruff", "--target", "x86_64-unknown-linux-gnu", "--target", "x86_64-unknown-linux-musl"],
    &["install", "ruff", "--target", "https://evil.com/ruff.tar.gz"],
  ] {
    let out = clean_env_cmd(bin).env("KVOR_HOME", &kvor_home).args(bad_args).output()?;
    assert_eq!(out.status.code(), Some(2), "must reject {bad_args:?}");
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_repeatable_trust_root_enforcement_bounds_and_mcp_isolation() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("trust-root")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor_home");
  let bin_dir = tmp.0.join("bin");
  let allowed_dir = tmp.0.join("allowed");
  let ws_a = allowed_dir.join("ws_a");
  let ws_b = allowed_dir.join("ws_b");
  let ws_c = allowed_dir.join("ws_c");
  let outside = tmp.0.join("ws_a_evil");
  let dot_ssh = allowed_dir.join(".ssh");
  for d in [&home, &bin_dir, &ws_a, &ws_b, &ws_c, &outside, &dot_ssh] {
    fs::create_dir_all(d)?;
  }
  for ws in [&ws_a, &ws_b, &ws_c] {
    fs::create_dir_all(ws.join("src"))?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"qa\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
  }
  fs::copy(bin, bin_dir.join(if cfg!(windows) { "rust-analyzer.exe" } else { "rust-analyzer" }))?;
  let store_file = kvor_home.join(TRUST_STORE_FILE_NAME);

  // 1. Repeatable --trust-root (both space and `=` forms) trusts ws_a & ws_b, keeps ws_c untrusted, never persists.
  let mut mcp = clean_env_cmd(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .args(["mcp", "--workspace"])
    .arg(&ws_a)
    .arg("--allowed-root")
    .arg(&allowed_dir)
    .arg("--trust-root")
    .arg(&ws_a)
    .arg(format!("--trust-root={}", ws_b.display()))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut si) = mcp.stdin.take() {
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      // Attempt to smuggle trust_root / trust_roots via MCP JSON-RPC args (must be rejected or ignored, never trust ws_c).
      rpc_request(2, "tools/call", obj([("name", "set_workspace".into()), ("arguments", obj([("path", ws_c.display().to_string().into()), ("trust_root", ws_c.display().to_string().into()), ("trust_roots", JsonValue::Array(vec![ws_c.display().to_string().into()]))]))])),
      rpc_request(3, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "src/lib.rs".into()), ("workspace", ws_c.display().to_string().into()), ("trust_root", ws_c.display().to_string().into())]))])),
      rpc_request(4, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "src/lib.rs".into()), ("workspace", ws_c.display().to_string().into())]))])),
      rpc_request(5, "tools/call", obj([("name", "get_diagnostics".into()), ("arguments", obj([("path", "src/lib.rs".into()), ("workspace", ws_b.display().to_string().into())]))])),
    ] {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }
  let mcp_out = mcp.wait_with_output()?;
  assert!(mcp_out.status.success(), "stderr={}", String::from_utf8_lossy(&mcp_out.stderr));
  let replies: Vec<JsonValue> = String::from_utf8(mcp_out.stdout)?
    .lines()
    .map(|l| parse_json_bytes(l.as_bytes()))
    .collect::<Result<_, _>>()?;
  assert_eq!(replies.len(), 5);
  // Request 3 smuggling trust_root must fail with JSON-RPC -32602 (never accepted).
  assert_eq!(replies[2].get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602));
  let extract = |r: &JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
    let res = r.get("result").ok_or("no res")?;
    let txt = res.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("no txt")?;
    Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json_bytes(txt.as_bytes())?))
  };
  let (_, p_c) = extract(&replies[3])?;
  assert_eq!(p_c.get("skipped_files").and_then(JsonValue::as_u64), Some(1), "ws_c must stay untrusted");
  let (e_b, p_b) = extract(&replies[4])?;
  assert!(
    e_b && p_b.get("error").and_then(JsonValue::as_str) != Some("untrusted_skipped"),
    "trusted ws_b should attempt decoy spawn and fail handshake, got e={e_b} p={p_b:?}"
  );
  assert!(!store_file.exists(), "--trust-root must never persist");

  // 2. Reject outside --allowed-root (including sibling prefix), /, $HOME, .ssh, file, missing.
  let fs_root = tmp.0.ancestors().last().ok_or("root")?;
  let regular = tmp.0.join("file.txt");
  fs::write(&regular, b"x")?;
  for bad_root in [outside.as_path(), fs_root, home.as_path(), dot_ssh.as_path(), regular.as_path(), &tmp.0.join("missing")] {
    let out = clean_env_cmd(bin)
      .env("KVOR_HOME", &kvor_home)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .args(["mcp", "--workspace"])
      .arg(&ws_a)
      .arg("--allowed-root")
      .arg(&allowed_dir)
      .arg("--trust-root")
      .arg(bad_root)
      .output()?;
    assert_eq!(out.status.code(), Some(2), "must reject --trust-root {}", bad_root.display());
  }

  // Symlink/junction pointing outside --allowed-root must be rejected.
  let sym_out = allowed_dir.join("sym_outside");
  if make_dir_link(&outside, &sym_out) {
    let out = clean_env_cmd(bin)
      .env("KVOR_HOME", &kvor_home)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .args(["mcp", "--workspace"])
      .arg(&ws_a)
      .arg("--allowed-root")
      .arg(&allowed_dir)
      .arg("--trust-root")
      .arg(&sym_out)
      .output()?;
    assert_eq!(out.status.code(), Some(2), "symlink escaping --allowed-root must be rejected");
  }

  // Symlink/junction pointing to $HOME must be rejected.
  let sym_home = allowed_dir.join("sym_home");
  if make_dir_link(&home, &sym_home) {
    let out = clean_env_cmd(bin)
      .env("KVOR_HOME", &kvor_home)
      .env("HOME", &home)
      .env("USERPROFILE", &home)
      .args(["mcp", "--workspace"])
      .arg(&ws_a)
      .arg("--allowed-root")
      .arg(&allowed_dir)
      .arg("--trust-root")
      .arg(&sym_home)
      .output()?;
    assert_eq!(out.status.code(), Some(2), "symlink to $HOME must be rejected");
  }

  // 3. Cap enforcement: 64 distinct roots OK (with --trust-workspace counting toward cap), 65 rejected; 65 duplicates OK; 257 flags rejected.
  let mut pool = Vec::with_capacity(MAX_CLI_TRUST_ROOTS + 1);
  for i in 0..=MAX_CLI_TRUST_ROOTS {
    let d = allowed_dir.join(format!("pool_{i}"));
    fs::create_dir_all(&d)?;
    pool.push(strip_windows_verbatim_prefix(&fs::canonicalize(&d)?));
  }
  let mut cmd_64 = clean_env_cmd(bin);
  cmd_64.env("KVOR_HOME", &kvor_home).env("HOME", &home).env("USERPROFILE", &home)
    .args(["mcp", "--workspace"]).arg(&pool[0]).arg("--allowed-root").arg(&allowed_dir).arg("--trust-workspace");
  for r in &pool[1..MAX_CLI_TRUST_ROOTS] {
    cmd_64.arg("--trust-root").arg(r);
  }
  let mut child_64 = cmd_64.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
  drop(child_64.stdin.take());
  assert!(child_64.wait_with_output()?.status.success(), "64 total roots should succeed");

  let mut cmd_65 = clean_env_cmd(bin);
  cmd_65.env("KVOR_HOME", &kvor_home).env("HOME", &home).env("USERPROFILE", &home)
    .args(["mcp", "--workspace"]).arg(&pool[0]).arg("--allowed-root").arg(&allowed_dir).arg("--trust-workspace");
  for r in &pool[1..=MAX_CLI_TRUST_ROOTS] {
    cmd_65.arg("--trust-root").arg(r);
  }
  assert_eq!(cmd_65.output()?.status.code(), Some(2), "65 total roots must exit 2");

  let mut cmd_dup = clean_env_cmd(bin);
  cmd_dup.env("KVOR_HOME", &kvor_home).env("HOME", &home).env("USERPROFILE", &home)
    .args(["mcp", "--workspace"]).arg(&ws_a).arg("--allowed-root").arg(&allowed_dir);
  for _ in 0..=MAX_CLI_TRUST_ROOTS {
    cmd_dup.arg("--trust-root").arg(&ws_a);
  }
  let mut child_dup = cmd_dup.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
  drop(child_dup.stdin.take());
  assert!(child_dup.wait_with_output()?.status.success(), "65 duplicate roots deduplicate to 1");

  let mut cmd_257 = clean_env_cmd(bin);
  cmd_257.env("KVOR_HOME", &kvor_home).env("HOME", &home).env("USERPROFILE", &home)
    .args(["mcp", "--workspace"]).arg(&ws_a).arg("--allowed-root").arg(&allowed_dir);
  for _ in 0..257 {
    cmd_257.arg("--trust-root").arg(&ws_a);
  }
  assert_eq!(cmd_257.output()?.status.code(), Some(2), "257 --trust-root flags must exit 2");

  // 4. kvor check --trust-root accepts sibling root, rejects --yes on kvor trust.
  let chk = clean_env_cmd(bin)
    .current_dir(&ws_b)
    .env("KVOR_HOME", &kvor_home)
    .env("HOME", &home)
    .env("USERPROFILE", &home)
    .env("PATH", &bin_dir)
    .args(["check", "src/lib.rs", "--trust-root"])
    .arg(&ws_b)
    .arg("--json")
    .output()?;
  assert_eq!(chk.status.code(), Some(2));
  assert_eq!(parse_json_bytes(&chk.stdout)?.get("code").and_then(JsonValue::as_str), Some("check_error"));
  assert!(!store_file.exists());

  let yes_out = clean_env_cmd(bin).env("KVOR_HOME", &kvor_home).args(["trust", "--yes"]).arg(&ws_a).output()?;
  assert_eq!(yes_out.status.code(), Some(2));

  Ok(())
}

fn compile_verbose_version_stub(dir: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("verbose_stub.rs");
  let exe = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() });
  let code = r#"
use std::io::Write;
fn main() {
  let mut out = std::io::stdout();
  let _ = write!(out, "ruff 0.17.7 {}\n", "x".repeat(1500));
  let _ = out.flush();
}
"#;
  fs::write(&src, code)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;
  }
  Ok(exe)
}

#[test]
fn cli_doctor_accepts_over_1kib_version_output() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("doc-bigver")?;
  let kvor_home = tmp.0.join("kvor_home");
  let bin_dir = kvor_home.join("bin");
  fs::create_dir_all(&bin_dir)?;
  let stub = compile_verbose_version_stub(&tmp.0, "ruff")?;
  let dst = bin_dir.join(if cfg!(windows) { "ruff.exe" } else { "ruff" });
  fs::copy(&stub, &dst)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
  }

  let dj = clean_env_cmd(bin)
    .env("KVOR_HOME", &kvor_home)
    .env("PATH", "")
    .args(["doctor", "--json"])
    .output()?;
  assert_eq!(dj.status.code(), Some(0));
  let doc = parse_json_bytes(&dj.stdout)?;
  let ruff = doc
    .get("tools")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.iter().find(|t| t.get("tool").and_then(JsonValue::as_str) == Some("ruff")))
    .ok_or("ruff")?;
  assert_eq!(ruff.get("status").and_then(JsonValue::as_str), Some("ok"), "ruff={ruff:?}");
  assert_eq!(ruff.get("installed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(ruff.get("exec_error"), Some(&JsonValue::Null));
  let ver = ruff.get("version").and_then(JsonValue::as_str).ok_or("version")?;
  assert!(ver.starts_with("ruff 0.17.7 ") && ver.len() <= 256, "len={}", ver.len());
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_relocated_state_dirs_blocked_from_check_mcp_and_trust_root() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("reloc-rce")?;
  let ws = tmp.0.join("ws");
  let kvor_state = ws.join("state");
  let xdg_state = ws.join("xdg");
  let xdg_kvor = xdg_state.join("kvor");
  let stats_reloc = ws.join("stats_reloc");
  for d in [&kvor_state, &xdg_kvor, &stats_reloc] {
    fs::create_dir_all(d)?;
  }
  fs::write(ws.join("ok.json"), "{\"ok\": true}\n")?;
  fs::write(ws.join("trusted-workspaces.json"), "{\"version\":1,\"roots\":[]}\n")?;
  fs::write(ws.join("installed.json"), "{\"version\":1,\"tools\":{}}\n")?;
  fs::write(kvor_state.join("other.json"), "{\"secret\": true}\n")?;
  fs::write(xdg_kvor.join("other.json"), "{\"secret\": true}\n")?;
  fs::write(stats_reloc.join("other.json"), "{\"secret\": true}\n")?;

  // 1. KVOR_HOME=<ws>/state: trust-root on state dir rejected; trusting <ws> allowed while state/** & secret filenames blocked.
  let rej_state = clean_env_cmd(bin)
    .env("KVOR_HOME", &kvor_state)
    .args(["mcp", "--workspace"])
    .arg(&ws)
    .arg("--allowed-root")
    .arg(&ws)
    .arg("--trust-root")
    .arg(&kvor_state)
    .output()?;
  assert_eq!(rej_state.status.code(), Some(2), "must reject --trust-root on KVOR_HOME inside workspace");

  for target in ["state/other.json", "trusted-workspaces.json", "installed.json"] {
    let chk = clean_env_cmd(bin)
      .current_dir(&ws)
      .env("KVOR_HOME", &kvor_state)
      .args(["check", target, "--json"])
      .output()?;
    assert_eq!(chk.status.code(), Some(2), "check must reject {target}");
    assert_eq!(parse_json_bytes(&chk.stdout)?.get("code").and_then(JsonValue::as_str), Some("path_error"));
  }

  let mut mcp = clean_env_cmd(bin)
    .env("KVOR_HOME", &kvor_state)
    .args(["mcp", "--workspace"])
    .arg(&ws)
    .arg("--allowed-root")
    .arg(&ws)
    .arg("--trust-root")
    .arg(&ws)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut si) = mcp.stdin.take() {
    for (id, name, args) in [
      (1u64, "validate_edit", obj([("file", "state/other.json".into()), ("full_content", "{}\n".into()), ("write_if_clean", true.into())])),
      (2, "get_diagnostics", obj([("path", "state/other.json".into())])),
      (3, "file_outline", obj([("file", "state/other.json".into())])),
      (4, "validate_edit", obj([("file", "trusted-workspaces.json".into()), ("full_content", "{}\n".into()), ("write_if_clean", true.into())])),
      (5, "validate_edit", obj([("file", "installed.json".into()), ("full_content", "{}\n".into()), ("write_if_clean", true.into())])),
      (6, "set_workspace", obj([("path", kvor_state.display().to_string().into())])),
    ] {
      let req = rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]));
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }
  let out = mcp.wait_with_output()?;
  assert!(out.status.success(), "trusting <ws> must succeed while blocking <ws>/state/**; stderr={}", String::from_utf8_lossy(&out.stderr));
  let replies: Vec<JsonValue> = String::from_utf8(out.stdout)?
    .lines()
    .map(|l| parse_json_bytes(l.as_bytes()))
    .collect::<Result<_, _>>()?;
  assert_eq!(replies.len(), 6);
  for r in &replies {
    let res = r.get("result").ok_or("result")?;
    assert_eq!(res.get("isError").and_then(JsonValue::as_bool), Some(true), "expected error for {r:?}");
  }

  // 2. XDG_STATE_HOME=<ws>/xdg (Unix resolver path tested via unit/core; Windows ignores XDG, so gate check to Unix).
  #[cfg(unix)]
  {
    let rej_xdg = clean_env_cmd(bin)
      .env("XDG_STATE_HOME", &xdg_state)
      .args(["mcp", "--workspace"])
      .arg(&ws)
      .arg("--allowed-root")
      .arg(&ws)
      .arg("--trust-root")
      .arg(&xdg_kvor)
      .output()?;
    assert_eq!(rej_xdg.status.code(), Some(2), "must reject --trust-root on XDG_STATE_HOME/kvor");
    let chk_xdg = clean_env_cmd(bin)
      .current_dir(&ws)
      .env("XDG_STATE_HOME", &xdg_state)
      .args(["check", "xdg/kvor/other.json", "--json"])
      .output()?;
    assert_eq!(chk_xdg.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&chk_xdg.stdout)?.get("code").and_then(JsonValue::as_str), Some("path_error"));
  }

  // 3. KVOR_STATS_DIR=<ws>/stats_reloc: rejected by --trust-root and kvor check.
  let deny_stats = clean_env_cmd(bin)
    .env("KVOR_STATS_DIR", &stats_reloc)
    .args(["mcp", "--workspace"])
    .arg(&ws)
    .arg("--allowed-root")
    .arg(&ws)
    .arg("--trust-root")
    .arg(&stats_reloc)
    .output()?;
  assert_eq!(deny_stats.status.code(), Some(2), "must reject --trust-root on KVOR_STATS_DIR inside workspace");
  let chk_stats = clean_env_cmd(bin)
    .current_dir(&ws)
    .env("KVOR_STATS_DIR", &stats_reloc)
    .args(["check", "stats_reloc/other.json", "--json"])
    .output()?;
  assert_eq!(chk_stats.status.code(), Some(2));
  assert_eq!(parse_json_bytes(&chk_stats.stdout)?.get("code").and_then(JsonValue::as_str), Some("path_error"));

  Ok(())
}
