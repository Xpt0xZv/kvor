#![forbid(unsafe_code)]

use kvor_json::{JsonValue, parse_json_bytes};
use kvor_registry::{ManagedTool, lookup_current_artifact};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let raw = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-xplat-cli-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&raw);
    fs::create_dir_all(&raw)?;
    let canon = strip_verbatim(&fs::canonicalize(&raw)?);
    Ok(Self(canon))
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn strip_verbatim(p: &Path) -> PathBuf {
  p.to_str().map_or_else(|| p.to_path_buf(), |s| {
    let b = s.as_bytes();
    if b.len() >= 6 && &b[..4] == br"\\?\" && b[4].is_ascii_alphabetic() && b[5] == b':' {
      PathBuf::from(&s[4..])
    } else {
      PathBuf::from(s)
    }
  })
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

fn base_cmd(home: &Path, kvor_home: &Path) -> Command {
  let mut cmd = Command::new(env!("CARGO_BIN_EXE_kvor"));
  cmd
    .env("HOME", home)
    .env("USERPROFILE", home)
    .env("KVOR_HOME", kvor_home)
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .env("HTTP_PROXY", "http://127.0.0.1:9")
    .env("NO_PROXY", "")
    .env("PATH", "")
    .env_remove("SSL_CERT_FILE")
    .env_remove("CURL_CA_BUNDLE")
    .env_remove("SSL_CERT_DIR");
  cmd
}

fn snapshot_tree(root: &Path) -> io::Result<BTreeMap<PathBuf, Vec<u8>>> {
  fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) -> io::Result<()> {
    for entry in fs::read_dir(cur)? {
      let entry = entry?;
      let path = entry.path();
      let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
      let meta = fs::symlink_metadata(&path)?;
      if meta.is_dir() {
        out.insert(rel, Vec::new());
        walk(base, &path, out)?;
      } else {
        out.insert(rel, fs::read(&path)?);
      }
    }
    Ok(())
  }
  let mut out = BTreeMap::new();
  walk(root, root, &mut out)?;
  Ok(out)
}

fn run_with_stdin(cmd: &mut Command, input: &[u8]) -> io::Result<Output> {
  use std::io::Write;
  let mut child = cmd
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut stdin) = child.stdin.take() {
    let _ = stdin.write_all(input);
  }
  child.wait_with_output()
}

#[test]
#[allow(clippy::too_many_lines)]
fn init_all_clients_readonly_and_never_bypasses_trust_tty() -> TestResult {
  let tmp = Tmp::new("init")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("isolated_kvor");
  let rust_ws = tmp.0.join("rust_repo");
  let empty_ws = tmp.0.join("empty_repo");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(rust_ws.join("src"))?;
  fs::create_dir_all(&empty_ws)?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")?;
  fs::write(rust_ws.join("src/main.rs"), "fn main() {}\n")?;

  let before = snapshot_tree(&rust_ws)?;

  for (client, expected_root_key, expected_hint, expect_stdio_type) in [
    ("claude", "mcpServers", Some(".mcp.json"), false),
    ("antigravity", "mcpServers", None, false),
    ("cursor", "mcpServers", Some(".cursor/mcp.json"), false),
    ("vscode", "servers", Some(".vscode/mcp.json"), true),
  ] {
    let out = base_cmd(&home, &kvor_home)
      .args([
        "init",
        "--workspace",
        rust_ws.to_str().ok_or("utf8")?,
        "--no-install",
        "--client",
        client,
        "--json",
      ])
      .output()?;
    assert_eq!(out.status.code(), Some(0), "client={client} stderr={}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stderr, b"", "client={client} unexpected stderr");

    let doc = parse_json_bytes(&out.stdout)?;
    assert_eq!(doc.get("status").and_then(JsonValue::as_str), Some("ok"));
    assert_eq!(doc.get("client").and_then(JsonValue::as_str), Some(client));
    assert_eq!(doc.get("config_path_hint").and_then(JsonValue::as_str), expected_hint);
    assert_eq!(doc.get("trust_status").and_then(JsonValue::as_str), Some("untrusted_requires_tty"));
    assert!(doc.get("trust_hint").and_then(JsonValue::as_str).is_some_and(|h| h.contains("kvor trust")));

    let stacks = doc.get("detected_stacks").and_then(JsonValue::as_array).ok_or("missing detected_stacks")?;
    assert!(stacks.iter().any(|v| v.as_str() == Some("rust")));
    let planned = doc.get("planned_managed").and_then(JsonValue::as_array).ok_or("missing planned_managed")?;
    assert!(planned.iter().any(|v| v.as_str() == Some("taplo")));
    let installed = doc.get("installed").and_then(JsonValue::as_array).ok_or("missing installed")?;
    assert_eq!(installed, []);

    let raw_json = String::from_utf8(out.stdout)?;
    assert!(!raw_json.contains("--trust-workspace"), "init snippet must never emit --trust-workspace");

    let mcp_cfg = doc.get("mcp_config").ok_or("missing mcp_config")?;
    let server = mcp_cfg
      .get(expected_root_key)
      .and_then(|r| r.get("kvor"))
      .ok_or("missing expected client server shape")?;
    assert_eq!(server.get("command").and_then(JsonValue::as_str), Some("kvor"));
    if expect_stdio_type {
      assert_eq!(server.get("type").and_then(JsonValue::as_str), Some("stdio"));
    } else {
      assert!(server.get("type").is_none());
    }
    let args = server.get("args").and_then(JsonValue::as_array).ok_or("missing args")?;
    assert_eq!(args.len(), 3);
    assert_eq!(args[0].as_str(), Some("mcp"));
    assert_eq!(args[1].as_str(), Some("--workspace"));
    assert_eq!(args[2].as_str(), rust_ws.to_str());
  }

  // Non-TTY human mode with "yes\n" piped on stdin MUST NOT grant trust or create trusted-workspaces.json.
  let non_tty = run_with_stdin(
    base_cmd(&home, &kvor_home).args(["init", "--workspace", rust_ws.to_str().ok_or("utf8")?, "--no-install"]),
    b"yes\n",
  )?;
  assert_eq!(non_tty.status.code(), Some(0));
  let human_out = String::from_utf8(non_tty.stdout)?;
  assert!(human_out.contains("trust: untrusted_requires_tty"), "stdout={human_out}");
  assert!(!human_out.contains("--trust-workspace"));

  // Workspace tree and KVOR_HOME must remain completely untouched.
  assert_eq!(snapshot_tree(&rust_ws)?, before, "kvor init must not mutate workspace files");
  assert!(!kvor_home.exists(), "kvor init --no-install must not create KVOR_HOME or trusted-workspaces.json");
  assert!(!kvor_home.join("trusted-workspaces.json").exists());

  // --no-trust emits skipped without trust_hint.
  let skip_out = base_cmd(&home, &kvor_home)
    .args(["init", "--workspace", rust_ws.to_str().ok_or("utf8")?, "--no-install", "--no-trust", "--json"])
    .output()?;
  assert_eq!(skip_out.status.code(), Some(0));
  let skip_doc = parse_json_bytes(&skip_out.stdout)?;
  assert_eq!(skip_doc.get("trust_status").and_then(JsonValue::as_str), Some("skipped"));
  assert!(skip_doc.get("trust_hint").is_none());

  // Empty workspace emits not_required.
  let empty_out = base_cmd(&home, &kvor_home)
    .args(["init", "--workspace", empty_ws.to_str().ok_or("utf8")?, "--no-install", "--json"])
    .output()?;
  assert_eq!(empty_out.status.code(), Some(0));
  let empty_doc = parse_json_bytes(&empty_out.stdout)?;
  assert_eq!(empty_doc.get("trust_status").and_then(JsonValue::as_str), Some("not_required"));

  // Protected / secret workspace paths rejected.
  fs::create_dir_all(&kvor_home)?;
  let ssh_dir = tmp.0.join(".ssh");
  fs::create_dir_all(&ssh_dir)?;
  for bad_ws in [kvor_home.as_path(), ssh_dir.as_path(), tmp.0.join("missing").as_path()] {
    let err_out = base_cmd(&home, &kvor_home)
      .args(["init", "--workspace", bad_ws.to_str().ok_or("utf8")?, "--no-install", "--json"])
      .output()?;
    assert_eq!(err_out.status.code(), Some(2), "must reject workspace {bad_ws:?}");
    let err_doc = parse_json_bytes(&err_out.stdout)?;
    assert_eq!(err_doc.get("code").and_then(JsonValue::as_str), Some("path_error"));
  }

  // Flag bypasses rejected.
  for bad in [
    &["init", "--trust-workspace"][..],
    &["init", "--yes"],
    &["init", "--client=invalid"],
    &["init", "--client=claude", "--client=vscode"],
  ] {
    let out = base_cmd(&home, &kvor_home).args(bad).output()?;
    assert_eq!(out.status.code(), Some(2), "must reject {bad:?}");
  }
  Ok(())
}

#[test]
fn install_from_dir_cli_zero_network_rejects_bad_sha_missing_and_symlinks() -> TestResult {
  let Ok(spec) = lookup_current_artifact(ManagedTool::Tvek) else {
    return Ok(());
  };
  let filename = spec.url.rsplit_once('/').map(|(_, n)| n).ok_or("bad manifest url")?;

  let tmp = Tmp::new("from-dir")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor_state");
  let mirror = tmp.0.join("mirror");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&mirror)?;

  // 1. Missing archive -> fetch_error mentioning local directory (never network).
  let missing_out = base_cmd(&home, &kvor_home)
    .args(["install", "tvek", "--from-dir", mirror.to_str().ok_or("utf8")?, "--json"])
    .output()?;
  assert_eq!(missing_out.status.code(), Some(2));
  let missing_doc = parse_json_bytes(&missing_out.stdout)?;
  assert_eq!(missing_doc.get("code").and_then(JsonValue::as_str), Some("fetch_error"));
  assert!(
    missing_doc
      .get("message")
      .and_then(JsonValue::as_str)
      .is_some_and(|m| m.contains("not found in local directory")),
    "unexpected msg: {}",
    String::from_utf8_lossy(&missing_out.stdout)
  );

  // 2. Wrong SHA-256 -> digest_mismatch (proves local file read with zero network).
  let archive_path = mirror.join(filename);
  fs::write(&archive_path, b"corrupted-offline-archive-bytes")?;
  let bad_sha_out = base_cmd(&home, &kvor_home)
    .args(["install", "tvek", "--from-dir", mirror.to_str().ok_or("utf8")?, "--json"])
    .output()?;
  assert_eq!(bad_sha_out.status.code(), Some(2));
  let bad_sha_doc = parse_json_bytes(&bad_sha_out.stdout)?;
  assert_eq!(bad_sha_doc.get("code").and_then(JsonValue::as_str), Some("digest_mismatch"));
  assert!(!kvor_home.join("bin").exists(), "failed install must not leave bin dir");

  // 3. Symlinked / junctioned --from-dir -> unsafe_path.
  let sym_dir = tmp.0.join("sym_mirror");
  if make_dir_link(&mirror, &sym_dir) {
    let out = base_cmd(&home, &kvor_home)
      .args(["install", "tvek", "--from-dir", sym_dir.to_str().ok_or("utf8")?, "--json"])
      .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("unsafe_path"));
  }

  // 4. Symlinked archive file -> unsafe_path (Unix always; Windows when permitted).
  let sym_mirror = tmp.0.join("sym_file_mirror");
  fs::create_dir_all(&sym_mirror)?;
  let sym_archive = sym_mirror.join(filename);
  #[cfg(unix)]
  let sym_ok = std::os::unix::fs::symlink(&archive_path, &sym_archive).is_ok();
  #[cfg(windows)]
  let sym_ok = std::os::windows::fs::symlink_file(&archive_path, &sym_archive).is_ok();
  if sym_ok {
    let out = base_cmd(&home, &kvor_home)
      .args(["install", "tvek", "--from-dir", sym_mirror.to_str().ok_or("utf8")?, "--json"])
      .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("unsafe_path"));
  }

  // 5. Invalid --from-dir values rejected with unsafe_path.
  for bad_dir in [
    r"\\192.0.2.9\share",
    r"C:\CON",
    r"\\?\C:\mirror",
    &format!("{}/a/../mirror", tmp.0.display()),
  ] {
    let out = base_cmd(&home, &kvor_home)
      .args(["install", "tvek", "--from-dir", bad_dir, "--json"])
      .output()?;
    assert_eq!(out.status.code(), Some(2), "must reject --from-dir {bad_dir}");
    assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("unsafe_path"));
  }
  Ok(())
}

#[test]
fn kvor_home_outside_home_and_fail_closed_cli_behavior() -> TestResult {
  let tmp = Tmp::new("kh-cli")?;
  let home = tmp.0.join("home");
  let outside = tmp.0.join("standalone_kvor");
  fs::create_dir_all(&home)?;

  // Valid KVOR_HOME outside $HOME with HOME & USERPROFILE unset.
  let doc_out = Command::new(env!("CARGO_BIN_EXE_kvor"))
    .args(["doctor", "--json"])
    .env("KVOR_HOME", &outside)
    .env_remove("HOME")
    .env_remove("USERPROFILE")
    .env_remove("XDG_STATE_HOME")
    .env_remove("XDG_DATA_HOME")
    .env("PATH", "")
    .output()?;
  assert_eq!(doc_out.status.code(), Some(0));
  let doc = parse_json_bytes(&doc_out.stdout)?;
  assert_eq!(doc.get("kvor_home").and_then(JsonValue::as_str), outside.to_str());

  let list_out = Command::new(env!("CARGO_BIN_EXE_kvor"))
    .args(["list", "--json"])
    .env("KVOR_HOME", &outside)
    .env_remove("HOME")
    .env_remove("USERPROFILE")
    .env("PATH", "")
    .output()?;
  assert_eq!(list_out.status.code(), Some(0));

  // Invalid KVOR_HOME values never fall back to valid HOME.
  for bad_kh in [
    "relative/kvor",
    r"\\server\share\kvor",
    r"C:\CON",
    r"C:\NUL",
    r"\\?\C:\kvor",
    &format!("{}/a/../b", tmp.0.display()),
    &format!("{}/bad\nkvor", tmp.0.display()),
  ] {
    let lout = base_cmd(&home, Path::new(bad_kh)).args(["list", "--json"]).output()?;
    assert_eq!(lout.status.code(), Some(2), "must fail closed for KVOR_HOME={bad_kh:?}");
    assert_eq!(parse_json_bytes(&lout.stdout)?.get("code").and_then(JsonValue::as_str), Some("home_unavailable"));

    let dout = base_cmd(&home, Path::new(bad_kh)).args(["doctor", "--json"]).output()?;
    assert_eq!(dout.status.code(), Some(0));
    assert!(parse_json_bytes(&dout.stdout)?.get("kvor_home").is_some_and(JsonValue::is_null));
  }

  // Symlinked / junctioned KVOR_HOME fails closed without fallback.
  let decoy = tmp.0.join("decoy");
  let link_kh = tmp.0.join("link_kh");
  fs::create_dir_all(&decoy)?;
  if make_dir_link(&decoy, &link_kh) {
    let out = base_cmd(&home, &link_kh).args(["list", "--json"]).output()?;
    assert_eq!(out.status.code(), Some(2));
    let code = parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str).map(str::to_owned);
    assert!(matches!(code.as_deref(), Some("home_unavailable" | "unsafe_path")), "unexpected code: {code:?}");
  }
  Ok(())
}

#[test]
fn invalid_ca_env_vars_emit_sanitized_warnings_without_leaking_values() -> TestResult {
  let tmp = Tmp::new("ca-warn")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor");
  fs::create_dir_all(&home)?;

  let secret_cert = "SECRET_CERT_CANARY_8f42a1";
  let secret_bundle = "SECRET_BUNDLE_CANARY_9c31b2";
  let secret_dir = "SECRET_DIR_CANARY_7d19e3";
  let wrong_type_file = tmp.0.join(format!("{secret_dir}.pem"));
  fs::write(&wrong_type_file, b"not-a-dir")?;

  let bad_cert_val = format!("{}/{secret_cert}/../ca.pem", tmp.0.display());
  let bad_bundle_val = format!("relative/{secret_bundle}.pem");

  let out = base_cmd(&home, &kvor_home)
    .args(["install", "tvek", "--json"])
    .env("SSL_CERT_FILE", &bad_cert_val)
    .env("CURL_CA_BUNDLE", &bad_bundle_val)
    .env("SSL_CERT_DIR", &wrong_type_file)
    .output()?;
  assert_eq!(out.status.code(), Some(2));
  let doc = parse_json_bytes(&out.stdout)?;
  assert_eq!(doc.get("code").and_then(JsonValue::as_str), Some("fetch_error"));

  let stderr = String::from_utf8_lossy(&out.stderr);
  let stdout = String::from_utf8_lossy(&out.stdout);
  for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "SSL_CERT_DIR"] {
    assert!(stderr.contains(var), "expected warning for {var} in stderr={stderr}");
  }
  for canary in [secret_cert, secret_bundle, secret_dir] {
    assert!(!stderr.contains(canary), "secret leaked in stderr: {stderr}");
    assert!(!stdout.contains(canary), "secret leaked in stdout: {stdout}");
  }
  Ok(())
}

#[test]
fn doctor_json_includes_os_tool_probes_and_handles_missing_system_root() -> TestResult {
  let tmp = Tmp::new("doctor")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor");
  let ws = tmp.0.join("ws");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"d\"\nversion = \"0.1.0\"\n")?;

  // Global doctor --json.
  let out = base_cmd(&home, &kvor_home).args(["doctor", "--json"]).output()?;
  assert_eq!(out.status.code(), Some(0));
  let doc = parse_json_bytes(&out.stdout)?;
  assert_eq!(doc.get("kvor_home").and_then(JsonValue::as_str), kvor_home.to_str());
  let sys = doc.get("system_tools").ok_or("missing system_tools")?;
  for name in ["curl", "tar"] {
    let tool = sys.get(name).ok_or("missing tool probe")?;
    assert_eq!(tool.get("name").and_then(JsonValue::as_str), Some(name));
    let avail = tool.get("available").and_then(JsonValue::as_bool).ok_or("missing available")?;
    assert_eq!(avail, tool.get("path").is_some_and(|v| v.as_str().is_some()));
    assert_ne!(avail, tool.get("error").is_some_and(|v| v.as_str().is_some()));
    #[cfg(windows)]
    if avail {
      let path_str = tool.get("path").and_then(JsonValue::as_str).unwrap_or("");
      assert!(
        path_str.to_ascii_lowercase().contains(r"\system32\"),
        "expected System32 path on Windows, got {path_str}"
      );
    }
  }
  #[cfg(unix)]
  assert!(sys.get("gzip").is_some());
  #[cfg(not(unix))]
  assert!(sys.get("gzip").is_none());

  // Workspace-scoped doctor --json also includes kvor_home & system_tools.
  let ws_out = base_cmd(&home, &kvor_home)
    .args(["doctor", "--workspace", ws.to_str().ok_or("utf8")?, "--json"])
    .output()?;
  assert_eq!(ws_out.status.code(), Some(0));
  let ws_doc = parse_json_bytes(&ws_out.stdout)?;
  assert_eq!(ws_doc.get("kvor_home").and_then(JsonValue::as_str), kvor_home.to_str());
  assert!(ws_doc.get("system_tools").and_then(|s| s.get("curl")).is_some());
  assert!(ws_doc.get("system_tools").and_then(|s| s.get("tar")).is_some());

  // Missing/bogus SystemRoot on Windows reports unavailable without panicking.
  #[cfg(windows)]
  {
    let bogus_root = tmp.0.join("no_such_windows");
    let no_sr = base_cmd(&home, &kvor_home)
      .env("SystemRoot", &bogus_root)
      .args(["doctor", "--json"])
      .output()?;
    assert_eq!(no_sr.status.code(), Some(0));
    let no_sr_doc = parse_json_bytes(&no_sr.stdout)?;
    for name in ["curl", "tar"] {
      let tool = no_sr_doc.get("system_tools").and_then(|s| s.get(name)).ok_or("missing tool")?;
      assert_eq!(tool.get("available").and_then(JsonValue::as_bool), Some(false));
      assert!(tool.get("path").is_some_and(JsonValue::is_null));
      assert!(tool.get("error").and_then(JsonValue::as_str).is_some_and(|e| !e.is_empty()));
    }
  }
  Ok(())
}
