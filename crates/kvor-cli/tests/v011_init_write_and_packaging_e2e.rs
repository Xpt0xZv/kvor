#![forbid(unsafe_code)]

use kvor_core::{path_to_file_uri, strip_windows_verbatim_prefix};
use kvor_json::{JsonValue, obj, parse_json, to_json_string};
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-v011-cli-{tag}-{}-{nanos}-{}",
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

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_lf(path: &Path) -> io::Result<String> {
  Ok(fs::read_to_string(path)?.replace("\r\n", "\n"))
}

fn canon_clean(p: &Path) -> TestResult<PathBuf> {
  Ok(strip_windows_verbatim_prefix(&fs::canonicalize(p)?))
}

fn isolated_cmd(home: &Path, kvor_home: &Path, stats_dir: &Path) -> Command {
  let mut cmd = Command::new(env!("CARGO_BIN_EXE_kvor"));
  cmd
    .env("HOME", home)
    .env("USERPROFILE", home)
    .env("XDG_CONFIG_HOME", home.join(".config"))
    .env("KVOR_HOME", kvor_home)
    .env("KVOR_STATS_DIR", stats_dir);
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

fn tool_reply(resp: &JsonValue) -> TestResult<(bool, JsonValue)> {
  let res = resp.get("result").ok_or("missing result")?;
  let txt = res
    .get("content")
    .and_then(JsonValue::as_array)
    .and_then(|a| a.first())
    .and_then(|c| c.get("text"))
    .and_then(JsonValue::as_str)
    .ok_or("missing text")?;
  Ok((res.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(txt)?))
}

fn send_line(w: &mut impl std::io::Write, v: &JsonValue) -> TestResult {
  w.write_all(to_json_string(v).as_bytes())?;
  w.write_all(b"\n")?;
  w.flush()?;
  Ok(())
}

fn recv_line(r: &mut impl BufRead) -> TestResult<JsonValue> {
  let mut line = String::new();
  let n = r.read_line(&mut line)?;
  if n == 0 {
    return Err("unexpected EOF from kvor mcp subprocess".into());
  }
  Ok(parse_json(line.trim_end())?)
}

fn parse_workspace_field(cargo_toml: &str, key: &str) -> Option<String> {
  let mut in_section = false;
  for line in cargo_toml.lines() {
    let t = line.trim();
    if t.starts_with('[') {
      in_section = t == "[workspace.package]";
      continue;
    }
    if in_section && let Some(rest) = t.strip_prefix(key) {
      let rest = rest.trim_start();
      if let Some(val) = rest.strip_prefix('=') {
        let val = val.trim();
        if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
          return Some(inner.to_owned());
        }
      }
    }
  }
  None
}

#[test]
fn init_write_clients_and_antigravity_no_global_mutation() -> TestResult {
  let tmp = Tmp::new("init-clients")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor_home");
  // Never pre-create KVOR_STATS_DIR so kvor creates it with 0700 on Unix.
  let stats_dir = tmp.0.join("stats");
  let ws = tmp.0.join("repo");
  let gemini_cfg = home.join(".gemini").join("config").join("config.json");
  fs::create_dir_all(gemini_cfg.parent().ok_or("gemini parent")?)?;
  fs::create_dir_all(&ws)?;
  let sentinel = "{\"sentinel\":\"do-not-touch\"}\n";
  fs::write(&gemini_cfg, sentinel)?;

  // 1. VS Code: .vscode/mcp.json with "servers" + "type": "stdio" + ["mcp"].
  let vscode_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "vscode", "--write", "--no-install", "--no-trust", "--json"])
    .output()?;
  assert!(vscode_out.status.success(), "stderr={}", String::from_utf8_lossy(&vscode_out.stderr));
  let vscode_json = parse_json(&String::from_utf8(vscode_out.stdout)?)?;
  assert_eq!(vscode_json.get("config_written").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(vscode_json.get("config_path_hint").and_then(JsonValue::as_str), Some(".vscode/mcp.json"));
  let vscode_file = ws.join(".vscode").join("mcp.json");
  let vscode_cfg = parse_json(&fs::read_to_string(&vscode_file)?)?;
  let kvor_vscode = vscode_cfg
    .get("servers")
    .and_then(|s| s.get("kvor"))
    .ok_or("missing servers.kvor")?;
  assert_eq!(kvor_vscode.get("type").and_then(JsonValue::as_str), Some("stdio"));
  assert_eq!(kvor_vscode.get("command").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(
    kvor_vscode.get("args").and_then(JsonValue::as_array),
    Some(&[JsonValue::from("mcp")][..])
  );

  // 2. Cursor: .cursor/mcp.json with "mcpServers".
  let cursor_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "cursor", "--write", "--no-install", "--no-trust", "--json"])
    .output()?;
  assert!(cursor_out.status.success(), "stderr={}", String::from_utf8_lossy(&cursor_out.stderr));
  let cursor_cfg = parse_json(&fs::read_to_string(ws.join(".cursor").join("mcp.json"))?)?;
  let kvor_cursor = cursor_cfg
    .get("mcpServers")
    .and_then(|s| s.get("kvor"))
    .ok_or("missing cursor mcpServers.kvor")?;
  assert!(kvor_cursor.get("type").is_none());
  assert_eq!(kvor_cursor.get("command").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(
    kvor_cursor.get("args").and_then(JsonValue::as_array),
    Some(&[JsonValue::from("mcp")][..])
  );

  // 3. Claude: .mcp.json with "mcpServers".
  let claude_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "claude", "--write", "--no-install", "--no-trust", "--json"])
    .output()?;
  assert!(claude_out.status.success(), "stderr={}", String::from_utf8_lossy(&claude_out.stderr));
  let claude_cfg = parse_json(&fs::read_to_string(ws.join(".mcp.json"))?)?;
  let kvor_claude = claude_cfg
    .get("mcpServers")
    .and_then(|s| s.get("kvor"))
    .ok_or("missing claude mcpServers.kvor")?;
  assert_eq!(kvor_claude.get("command").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(
    kvor_claude.get("args").and_then(JsonValue::as_array),
    Some(&[JsonValue::from("mcp")][..])
  );

  // 4. Antigravity: --write never writes ~/.gemini/config/config.json or any project file.
  let ws_ag = tmp.0.join("repo_ag");
  fs::create_dir_all(&ws_ag)?;
  let ag_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws_ag)
    .args(["--client", "antigravity", "--write", "--no-install", "--no-trust", "--json"])
    .output()?;
  assert!(ag_out.status.success(), "stderr={}", String::from_utf8_lossy(&ag_out.stderr));
  let ag_json = parse_json(&String::from_utf8(ag_out.stdout)?)?;
  assert_eq!(ag_json.get("config_written").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(ag_json.get("config_path"), Some(&JsonValue::Null));
  assert_eq!(fs::read_to_string(&gemini_cfg)?, sentinel);
  assert!(!ws_ag.join(".mcp.json").exists());
  assert!(!ws_ag.join(".vscode").exists());
  assert!(!ws_ag.join(".cursor").exists());

  // Human mode for antigravity --write also leaves sentinel intact.
  let ag_human = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws_ag)
    .args(["--client", "antigravity", "--write", "--no-install", "--no-trust"])
    .output()?;
  assert!(ag_human.status.success());
  let ag_stdout = String::from_utf8(ag_human.stdout)?;
  assert!(ag_stdout.contains("packaging/plugin/"));
  assert_eq!(fs::read_to_string(&gemini_cfg)?, sentinel);

  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn init_write_safe_merge_fail_closed_and_symlink_rejection() -> TestResult {
  let tmp = Tmp::new("init-safe")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor_home");
  let stats_dir = tmp.0.join("stats");
  let ws = tmp.0.join("repo");
  let external = tmp.0.join("external");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(ws.join(".vscode"))?;
  fs::create_dir_all(&external)?;

  // 1. Safe merge preserves unrelated top-level keys & sibling servers while replacing stale kvor.
  let vscode_mcp = ws.join(".vscode").join("mcp.json");
  fs::write(
    &vscode_mcp,
    r#"{"inputs":[{"id":"tok"}],"servers":{"other":{"command":"other-bin","args":["serve"]},"kvor":{"command":"old","args":[]}}}"#,
  )?;
  let merge_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "vscode", "--write", "--no-install", "--no-trust"])
    .output()?;
  assert!(merge_out.status.success(), "stderr={}", String::from_utf8_lossy(&merge_out.stderr));
  let merged = parse_json(&fs::read_to_string(&vscode_mcp)?)?;
  assert!(merged.get("inputs").and_then(JsonValue::as_array).is_some_and(|a| a.len() == 1));
  assert_eq!(
    merged.get("servers").and_then(|s| s.get("other")).and_then(|o| o.get("command")).and_then(JsonValue::as_str),
    Some("other-bin")
  );
  assert_eq!(
    merged.get("servers").and_then(|s| s.get("kvor")).and_then(|o| o.get("type")).and_then(JsonValue::as_str),
    Some("stdio")
  );
  assert_eq!(
    merged.get("servers").and_then(|s| s.get("kvor")).and_then(|o| o.get("args")).and_then(JsonValue::as_array),
    Some(&[JsonValue::from("mcp")][..])
  );

  // 2. Fail closed on malformed/invalid JSON & oversized file, leaving bytes intact and zero tmp files.
  let claude_mcp = ws.join(".mcp.json");
  for bad in [
    "{not valid json",
    "[]",
    "null",
    r#"{"mcpServers":"not-object"}"#,
    r#"{"mcpServers":{},"mcpServers":{}}"#,
    r#"{"mcpServers":{"kvor":{},"kvor":{}}}"#,
  ] {
    fs::write(&claude_mcp, bad)?;
    let out = isolated_cmd(&home, &kvor_home, &stats_dir)
      .args(["init", "--workspace"])
      .arg(&ws)
      .args(["--client", "claude", "--write", "--no-install", "--no-trust", "--json"])
      .output()?;
    assert_eq!(out.status.code(), Some(2), "expected exit 2 for bad JSON: {bad}");
    assert_eq!(fs::read_to_string(&claude_mcp)?, bad);
    let has_tmp = fs::read_dir(&ws)?
      .flatten()
      .any(|e| e.file_name().to_string_lossy().starts_with(".kvor-init-"));
    assert!(!has_tmp, "leftover temp file after failure on {bad}");
  }

  let oversized = vec![b' '; 1_048_577];
  fs::write(&claude_mcp, &oversized)?;
  let big_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "claude", "--write", "--no-install", "--no-trust"])
    .output()?;
  assert_eq!(big_out.status.code(), Some(2));
  assert_eq!(fs::read(&claude_mcp)?.len(), 1_048_577);
  let _ = fs::remove_file(&claude_mcp);

  // 3. Reject non-directory parent (.cursor file) and directory target (.mcp.json dir).
  let bad_cursor_parent = ws.join(".cursor");
  fs::write(&bad_cursor_parent, "not-a-dir")?;
  let file_parent_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "cursor", "--write", "--no-install", "--no-trust"])
    .output()?;
  assert_eq!(file_parent_out.status.code(), Some(2));
  assert_eq!(fs::read_to_string(&bad_cursor_parent)?, "not-a-dir");

  fs::create_dir(&claude_mcp)?;
  let dir_target_out = isolated_cmd(&home, &kvor_home, &stats_dir)
    .args(["init", "--workspace"])
    .arg(&ws)
    .args(["--client", "claude", "--write", "--no-install", "--no-trust"])
    .output()?;
  assert_eq!(dir_target_out.status.code(), Some(2));
  assert!(claude_mcp.is_dir());

  // 4. Reject symlinked parent dir (.vscode link/junction) and symlinked target file (.mcp.json).
  let ws_sym = tmp.0.join("repo_sym");
  fs::create_dir_all(&ws_sym)?;
  let ext_target = external.join("victim.json");
  fs::write(&ext_target, "{}\n")?;
  if make_dir_link(&external, &ws_sym.join(".vscode")) {
    let sym_dir_out = isolated_cmd(&home, &kvor_home, &stats_dir)
      .args(["init", "--workspace"])
      .arg(&ws_sym)
      .args(["--client", "vscode", "--write", "--no-install", "--no-trust"])
      .output()?;
    assert_eq!(sym_dir_out.status.code(), Some(2));
    assert!(!external.join("mcp.json").exists());
  }
  if make_file_link(&ext_target, &ws_sym.join(".mcp.json")) {
    let sym_file_out = isolated_cmd(&home, &kvor_home, &stats_dir)
      .args(["init", "--workspace"])
      .arg(&ws_sym)
      .args(["--client", "claude", "--write", "--no-install", "--no-trust"])
      .output()?;
    assert_eq!(sym_file_out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&ext_target)?, "{}\n");
  }

  // 5. Reject unsupported --write flag shapes.
  for bad_args in [
    &["init", "--write=true"][..],
    &["mcp", "--write"][..],
  ] {
    let out = isolated_cmd(&home, &kvor_home, &stats_dir).args(bad_args).output()?;
    assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
  }

  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_mcp_dynamic_vs_static_roots_subprocess_e2e() -> TestResult {
  let tmp = Tmp::new("mcp-cli")?;
  let home = tmp.0.join("home");
  let kvor_home = tmp.0.join("kvor_home");
  let stats_dir = tmp.0.join("stats");
  let neutral = tmp.0.join("neutral");
  let host_ws = tmp.0.join("host_ws");
  fs::create_dir_all(&home)?;
  fs::create_dir_all(&neutral)?;
  fs::create_dir_all(&host_ws)?;
  let neutral_c = canon_clean(&neutral)?;
  let host_c = canon_clean(&host_ws)?;
  let host_uri = path_to_file_uri(&host_c)?;

  // Dynamic mode: no --workspace and no --allowed-root.
  let mut child = isolated_cmd(&home, &kvor_home, &stats_dir)
    .current_dir(&neutral)
    .args(["mcp"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  {
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    send_line(
      &mut stdin,
      &obj([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", "initialize".into()),
        ("params", obj([("protocolVersion", "2025-06-18".into()), ("capabilities", obj([("roots", obj([("listChanged", true.into())]))]))])),
      ]),
    )?;
    assert_eq!(recv_line(&mut stdout)?.get("id").and_then(JsonValue::as_i64), Some(1));
    send_line(&mut stdin, &obj([("jsonrpc", "2.0".into()), ("method", "notifications/initialized".into())]))?;
    let req = recv_line(&mut stdout)?;
    assert_eq!(req.get("id").and_then(JsonValue::as_str), Some("kvor-roots-1"));
    assert_eq!(req.get("method").and_then(JsonValue::as_str), Some("roots/list"));

    // Reply with host root and verify tools/call can switch into it while neutral CWD is dropped.
    send_line(
      &mut stdin,
      &obj([
        ("jsonrpc", "2.0".into()),
        ("id", "kvor-roots-1".into()),
        ("result", obj([("roots", JsonValue::Array(vec![obj([("uri", host_uri.as_str().into())])]))])),
      ]),
    )?;
    send_line(
      &mut stdin,
      &obj([
        ("jsonrpc", "2.0".into()),
        ("id", 2.into()),
        ("method", "tools/call".into()),
        ("params", obj([("name", "set_workspace".into()), ("arguments", obj([("path", host_c.display().to_string().into())]))])),
      ]),
    )?;
    let (err_host, _) = tool_reply(&recv_line(&mut stdout)?)?;
    assert!(!err_host);

    send_line(
      &mut stdin,
      &obj([
        ("jsonrpc", "2.0".into()),
        ("id", 3.into()),
        ("method", "tools/call".into()),
        ("params", obj([("name", "set_workspace".into()), ("arguments", obj([("path", neutral_c.display().to_string().into())]))])),
      ]),
    )?;
    let (err_old, body_old) = tool_reply(&recv_line(&mut stdout)?)?;
    assert!(err_old && body_old.get("error").and_then(JsonValue::as_str) == Some("path_error"));
    drop(stdin);
  }
  let out = child.wait_with_output()?;
  assert!(out.status.success());
  assert_eq!(out.stderr, Vec::<u8>::new());

  // Static modes: explicit --workspace OR explicit --allowed-root ignore host roots completely.
  for static_args in [
    vec!["mcp".to_owned(), "--workspace".to_owned(), neutral.display().to_string()],
    vec!["mcp".to_owned(), "--allowed-root".to_owned(), neutral.display().to_string()],
  ] {
    let mut s_child = isolated_cmd(&home, &kvor_home, &stats_dir)
      .current_dir(&neutral)
      .args(&static_args)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()?;
    if let Some(mut stdin) = s_child.stdin.take() {
      send_line(
        &mut stdin,
        &obj([
          ("jsonrpc", "2.0".into()),
          ("id", 1.into()),
          ("method", "initialize".into()),
          ("params", obj([("protocolVersion", "2025-06-18".into()), ("capabilities", obj([("roots", obj([("listChanged", true.into())]))]))])),
        ]),
      )?;
      send_line(&mut stdin, &obj([("jsonrpc", "2.0".into()), ("method", "notifications/initialized".into())]))?;
      send_line(&mut stdin, &obj([("jsonrpc", "2.0".into()), ("method", "notifications/roots/list_changed".into())]))?;
      send_line(
        &mut stdin,
        &obj([
          ("jsonrpc", "2.0".into()),
          ("id", "kvor-roots-1".into()),
          ("result", obj([("roots", JsonValue::Array(vec![obj([("uri", host_uri.as_str().into())])]))])),
        ]),
      )?;
      send_line(
        &mut stdin,
        &obj([
          ("jsonrpc", "2.0".into()),
          ("id", 2.into()),
          ("method", "tools/call".into()),
          ("params", obj([("name", "set_workspace".into()), ("arguments", obj([("path", host_c.display().to_string().into())]))])),
        ]),
      )?;
    }
    let s_out = s_child.wait_with_output()?;
    assert!(s_out.status.success());
    let replies: Vec<JsonValue> = String::from_utf8(s_out.stdout)?
      .lines()
      .map(parse_json)
      .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), 2, "static_args={static_args:?} replies={replies:?}");
    let (err_host, body_host) = tool_reply(&replies[1])?;
    assert!(err_host && body_host.get("error").and_then(JsonValue::as_str) == Some("path_error"));
  }
  Ok(())
}

#[test]
fn packaging_and_release_parity_v011() -> TestResult {
  let root = repo_root();

  // 1. Cargo.toml & Cargo.lock
  let cargo_toml = read_lf(&root.join("Cargo.toml"))?;
  assert_eq!(parse_workspace_field(&cargo_toml, "version").as_deref(), Some("0.1.1"));
  assert_eq!(parse_workspace_field(&cargo_toml, "rust-version").as_deref(), Some("1.88"));
  assert_eq!(parse_workspace_field(&cargo_toml, "edition").as_deref(), Some("2024"));
  let cargo_lock = read_lf(&root.join("Cargo.lock"))?;
  for line in cargo_lock.lines() {
    assert!(!line.trim_start().starts_with("source"), "external crate in Cargo.lock: {line}");
  }

  // 2. packaging/plugin/*
  let plugin = parse_json(&read_lf(&root.join("packaging/plugin/plugin.json"))?)?;
  assert_eq!(plugin.get("name").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(plugin.get("version").and_then(JsonValue::as_str), Some("0.1.1"));
  let plugin_mcp = parse_json(&read_lf(&root.join("packaging/plugin/mcp_config.json"))?)?;
  let pk = plugin_mcp.get("mcpServers").and_then(|s| s.get("kvor")).ok_or("plugin mcpServers.kvor")?;
  assert_eq!(pk.get("command").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(pk.get("args").and_then(JsonValue::as_array), Some(&[JsonValue::from("mcp")][..]));
  let skill = read_lf(&root.join("packaging/plugin/skills/kvor/SKILL.md"))?;
  assert!(skill.lines().count() < 100, "SKILL.md must stay under 100 lines");
  assert!(skill.starts_with("---\n") && skill.contains("\nname: kvor\n"));

  // 3. packaging/vscode-copilot/*
  let copilot_mcp = parse_json(&read_lf(&root.join("packaging/vscode-copilot/mcp.json"))?)?;
  let ck = copilot_mcp.get("servers").and_then(|s| s.get("kvor")).ok_or("copilot servers.kvor")?;
  assert_eq!(ck.get("type").and_then(JsonValue::as_str), Some("stdio"));
  assert_eq!(ck.get("command").and_then(JsonValue::as_str), Some("kvor"));
  assert_eq!(ck.get("args").and_then(JsonValue::as_array), Some(&[JsonValue::from("mcp")][..]));
  let instr = read_lf(&root.join("packaging/vscode-copilot/kvor.instructions.md"))?;
  assert!(instr.starts_with("---\napplyTo: \"**\"\n---"));

  // 4. Homebrew & Scoop templates at 0.1.1
  let hb = read_lf(&root.join("packaging/homebrew/kvor.rb"))?;
  assert!(hb.contains("version \"0.1.1\""));
  let scoop = parse_json(&read_lf(&root.join("packaging/scoop/kvor.json"))?)?;
  assert_eq!(scoop.get("version").and_then(JsonValue::as_str), Some("0.1.1"));

  // 5. release.yml rendering, placeholder guard, attestation, pinned runners & SHA-pinned checkout
  let rel = read_lf(&root.join(".github/workflows/release.yml"))?;
  assert!(rel.contains("os: macos-15"));
  assert!(rel.contains("os: windows-2022"));
  assert!(rel.contains("Render Homebrew and Scoop manifests"));
  assert!(rel.contains("dist/kvor.rb"));
  assert!(rel.contains("dist/kvor.json"));
  assert!(rel.contains("unreplaced SHA256 placeholder"));
  assert!(rel.contains("REPLACE_WITH_SHA256"));
  assert!(rel.contains("actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd"));
  assert!(rel.contains("actions/attest-build-provenance@"));
  assert!(rel.contains("gh release create"));

  // 6. scripts/install.sh sentinel newline & --max-filesize
  let install_sh = read_lf(&root.join("scripts/install.sh"))?;
  assert!(install_sh.contains("tr -dc '\\000-\\037\\177'; printf x"));
  assert!(install_sh.contains("[ \"${bad_ctrl}\" != \"x\" ]"));
  assert!(install_sh.contains("--max-filesize 262144000"));
  assert!(install_sh.contains("umask 077"));
  Ok(())
}
