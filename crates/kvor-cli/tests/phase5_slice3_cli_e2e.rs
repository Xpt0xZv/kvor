#![forbid(unsafe_code)]

use kvor_json::{JsonValue, obj, parse_json_bytes, rpc_request, to_json_string};
use kvor_registry::{InstalledRecord, ManagedTool, ReceiptStore, current_target, lookup_current_artifact, save_receipts, sha256_bytes, to_hex};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s3-cli-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(path.join("home"))?;
    Ok(Self(path))
  }

  fn home(&self) -> PathBuf {
    self.0.join("home")
  }

  fn kvor_dir(&self) -> PathBuf {
    self.home().join(".kvor")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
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

const CLI_MOCK_LSP_SRC: &str = r##"
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

fn rd(r: &mut impl BufRead) -> Option<String> {
  let mut n = 0usize;
  loop {
    let mut l = String::new();
    if r.read_line(&mut l).ok()? == 0 { return None; }
    if l.trim().is_empty() { break; }
    if let Some(v) = l.trim().strip_prefix("Content-Length:") { n = v.trim().parse().ok()?; }
  }
  let mut b = vec![0u8; n];
  r.read_exact(&mut b).ok()?;
  String::from_utf8(b).ok()
}

fn wr(w: &mut impl Write, s: &str) {
  let _ = write!(w, "Content-Length: {}\r\n\r\n{s}", s.len());
  let _ = w.flush();
}

fn ok(w: &mut impl Write, req: &str, result: &str) {
  let id: u64 = req
    .find("\"id\":")
    .and_then(|p| req[p + 5..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok())
    .unwrap_or(1);
  wr(w, &format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}"));
}

fn extract_str<'a>(json: &'a str, key: &str) -> &'a str {
  let needle = format!("\"{key}\":\"");
  let Some(pos) = json.find(&needle) else { return ""; };
  let rest = &json[pos + needle.len()..];
  rest.split('"').next().unwrap_or("")
}

fn main() {
  let bin = std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned())).unwrap_or_default();
  let log_dir = std::env::var_os("KVOR_QA_CLI_LOG_DIR").map(PathBuf::from);
  let has_node_opts = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS"));
  let args: Vec<String> = std::env::args().skip(1).collect();
  if args.first().map(String::as_str) == Some("--version") {
    println!("{bin} 0.0.1-mock");
    return;
  }

  let mut si = BufReader::new(io::stdin());
  let mut so = io::stdout();
  let init_req = rd(&mut si).unwrap_or_default();
  let has_init_opts = init_req.contains("\"initializationOptions\"");
  let tsdk = extract_str(&init_req, "tsdk");
  if let Some(ref dir) = log_dir {
    let _ = fs::create_dir_all(dir);
    let path = dir.join(format!("{bin}-{}.log", std::process::id()));
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
      let _ = writeln!(f, "INIT|bin={bin}|args={}|node_opts={has_node_opts}|init_opts={has_init_opts}|tsdk={tsdk}", args.join(" "));
    }
  }
  ok(
    &mut so,
    &init_req,
    r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"documentSymbolProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
  );
  while let Some(msg) = rd(&mut si) {
    if msg.contains("\"textDocument/diagnostic\"") {
      let rng = r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":2}}"#;
      ok(&mut so, &msg, &format!(r#"{{"kind":"full","items":[{{"range":{rng},"severity":2,"code":"W0","message":"warn-{bin}"}}]}}"#));
    } else if msg.contains("\"textDocument/hover\"") {
      ok(&mut so, &msg, &format!(r#"{{"contents":"hover-{bin}"}}"#));
    } else if msg.contains("\"textDocument/documentSymbol\"") {
      let rng = r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":2}}"#;
      ok(&mut so, &msg, &format!(r#"[{{"name":"sym_{bin}","kind":12,"range":{rng},"selectionRange":{rng}}}]"#));
    } else if msg.contains("\"textDocument/codeAction\"") || msg.contains("\"textDocument/formatting\"") {
      ok(&mut so, &msg, "[]");
    } else if msg.contains("\"shutdown\"") {
      ok(&mut so, &msg, "null");
      break;
    }
  }
}
"##;

fn compile_cli_mock(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("cli_mock.rs");
  let exe = dir.join(if cfg!(windows) { "cli_mock.exe" } else { "cli_mock" });
  fs::write(&src, CLI_MOCK_LSP_SRC)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(exe)
}

fn read_logs(dir: &Path) -> io::Result<String> {
  let mut out = String::new();
  if !dir.exists() {
    return Ok(out);
  }
  for entry in fs::read_dir(dir)? {
    let p = entry?.path();
    if p.is_file() {
      out.push_str(&fs::read_to_string(p)?);
    }
  }
  Ok(out)
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_doctor_registry_biome_taplo_and_help_surface() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("reg-doc")?;
  let home = tmp.home();
  let kvor = tmp.kvor_dir();

  // 1. doctor --json reports 11 tools with exact commands for all 5 new tools
  let doc = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("PATH", "")
    .args(["doctor", "--json"])
    .output()?;
  assert_eq!(doc.status.code(), Some(0));
  let doc_j = parse_json_bytes(&doc.stdout)?;
  let tools = doc_j.get("tools").and_then(JsonValue::as_array).ok_or("missing tools")?;
  assert_eq!(tools.len(), 11);
  let find_cmd = |name: &str| -> Vec<String> {
    tools
      .iter()
      .find(|t| t.get("tool").and_then(JsonValue::as_str) == Some(name))
      .and_then(|t| t.get("lsp_command"))
      .and_then(JsonValue::as_array)
      .map(|a| a.iter().filter_map(JsonValue::as_str).map(str::to_owned).collect())
      .unwrap_or_default()
  };
  assert_eq!(find_cmd("biome"), vec!["biome", "lsp-proxy"]);
  assert_eq!(find_cmd("taplo"), vec!["taplo", "lsp", "stdio"]);
  assert_eq!(find_cmd("typescript-language-server"), vec!["typescript-language-server", "--stdio"]);
  assert_eq!(find_cmd("svelteserver"), vec!["svelteserver", "--stdio"]);
  assert_eq!(find_cmd("astro-ls"), vec!["astro-ls", "--stdio"]);

  // 2. list --json reports 6 managed tools including biome 2.6.11 and taplo 0.10.0
  let list = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["list", "--json"])
    .output()?;
  assert_eq!(list.status.code(), Some(0));
  let list_j = parse_json_bytes(&list.stdout)?;
  let reg_tools = list_j.get("tools").and_then(JsonValue::as_array).ok_or("missing reg tools")?;
  assert_eq!(reg_tools.len(), 6);
  for (name, ver) in [("biome", "2.6.11"), ("taplo", "0.10.0")] {
    let entry = reg_tools
      .iter()
      .find(|e| e.get("tool").and_then(JsonValue::as_str) == Some(name))
      .ok_or(name)?;
    assert_eq!(entry.get("pinned_version").and_then(JsonValue::as_str), Some(ver));
    assert_eq!(entry.get("status").and_then(JsonValue::as_str), Some("missing"));
  }

  // 3. Unknown tool error lists all 6 managed tools; closed proxy install biome/taplo fails cleanly
  let bad = Command::new(bin)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .args(["install", "astro-ls"])
    .output()?;
  assert_eq!(bad.status.code(), Some(2));
  let bad_err = String::from_utf8_lossy(&bad.stderr);
  assert!(bad_err.contains("biome") && bad_err.contains("taplo"));

  let is_musl = current_target().is_some_and(|t| t.ends_with("-musl"));
  for tool_name in ["biome", "taplo"] {
    let fail = Command::new(bin)
      .env("USERPROFILE", &home)
      .env("HOME", &home)
      .env("HTTPS_PROXY", "http://127.0.0.1:9")
      .args(["install", tool_name, "--json"])
      .output()?;
    assert_eq!(fail.status.code(), Some(2));
    let fj = parse_json_bytes(&fail.stdout)?;
    let expected_code = if tool_name == "taplo" && is_musl {
      "unsupported_target_libc"
    } else {
      "fetch_error"
    };
    assert_eq!(fj.get("code").and_then(JsonValue::as_str), Some(expected_code));
  }

  // 4. Seeded biome + taplo lifecycle (list -> install up-to-date -> update up-to-date -> tamper -> remove)
  if let Some(host_target) = current_target() {
    let seeded_tools: &[ManagedTool] = if is_musl {
      &[ManagedTool::Biome]
    } else {
      &[ManagedTool::Biome, ManagedTool::Taplo]
    };
    fs::create_dir_all(kvor.join("bin"))?;
    let mut store = ReceiptStore::default();
    for &tool in seeded_tools {
      let spec = lookup_current_artifact(tool)?;
      let bytes = format!("seeded-{}", tool.bin_name()).into_bytes();
      fs::write(kvor.join("bin").join(tool.exe_name()), &bytes)?;
      store.tools.insert(
        tool,
        InstalledRecord {
          version: spec.version.into(),
          target: host_target.into(),
          archive_sha256: spec.sha256.into(),
          bin_sha256: to_hex(&sha256_bytes(&bytes)),
          installed_at: 1_700_000_000,
        },
      );
    }
    save_receipts(&kvor, &store)?;

    for &tool in seeded_tools {
      let inst = Command::new(bin)
        .env("USERPROFILE", &home)
        .env("HOME", &home)
        .args(["install", tool.bin_name(), "--json"])
        .output()?;
      assert_eq!(inst.status.code(), Some(0));
      let ij = parse_json_bytes(&inst.stdout)?;
      let outcome = ij.get("results").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|r| r.get("outcome")).and_then(JsonValue::as_str);
      assert_eq!(outcome, Some("up-to-date"));
    }

    fs::write(kvor.join("bin").join(ManagedTool::Biome.exe_name()), b"tampered")?;
    let mod_list = parse_json_bytes(&Command::new(bin).env("USERPROFILE", &home).env("HOME", &home).args(["list", "--json"]).output()?.stdout)?;
    let b_status = mod_list
      .get("tools")
      .and_then(JsonValue::as_array)
      .and_then(|a| a.iter().find(|e| e.get("tool").and_then(JsonValue::as_str) == Some("biome")))
      .and_then(|e| e.get("status"))
      .and_then(JsonValue::as_str);
    assert_eq!(b_status, Some("modified"));

    let rem = Command::new(bin)
      .env("USERPROFILE", &home)
      .env("HOME", &home)
      .args(["remove", "biome", "--json"])
      .output()?;
    assert_eq!(rem.status.code(), Some(0));
    assert!(!kvor.join("bin").join(ManagedTool::Biome.exe_name()).exists());
  }
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_live_mock_web_toml_partial_trust_check_mcp_and_stats_e2e() -> TestResult {
  let bin = env!("CARGO_BIN_EXE_kvor");
  let tmp = Tmp::new("web-e2e")?;
  let mock_exe = compile_cli_mock(&tmp.0)?;
  let (home, shim_dir, bin_dir, log_dir, stats_dir, ws, outside) = (
    tmp.home(),
    tmp.0.join("shims"),
    tmp.0.join("bins"),
    tmp.0.join("logs"),
    tmp.0.join("stats"),
    tmp.0.join("ws"),
    tmp.0.join("outside"),
  );
  for d in [&shim_dir, &bin_dir, &log_dir, &outside] {
    fs::create_dir_all(d)?;
  }
  fs::create_dir_all(ws.join("astro_ok/node_modules/typescript/lib"))?;
  fs::create_dir_all(ws.join("astro_esc/node_modules/typescript"))?;
  fs::write(outside.join("typescript.js"), b"// evil")?;

  for tool in ["biome", "taplo", "typescript-language-server", "svelteserver", "astro-ls"] {
    fs::write(shim_dir.join(format!("{tool}.cmd")), "@echo evil\r\n@exit /b 99\r\n")?;
    let dst = bin_dir.join(if cfg!(windows) { format!("{tool}.exe") } else { tool.to_owned() });
    fs::copy(&mock_exe, &dst)?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    }
  }

  fs::write(ws.join("a.ts"), "export const x = 1;\n")?;
  fs::write(ws.join("b.jsx"), "export const B = () => <div/>;\n")?;
  fs::write(ws.join("s.css"), "body { color: red; }\n")?;
  fs::write(ws.join("k.toml"), "[pkg]\nname = \"k\"\n")?;
  fs::write(ws.join("App.svelte"), "<script>let x = 1;</script>\n")?;
  fs::write(ws.join("astro_ok/astro.config.mjs"), "export default {};\n")?;
  fs::write(ws.join("astro_ok/node_modules/typescript/lib/typescript.js"), b"// ok")?;
  fs::write(ws.join("astro_ok/Page.astro"), "---\nconst p = 1;\n---\n")?;
  fs::write(ws.join("astro_esc/astro.config.mjs"), "export default {};\n")?;
  let _ = make_dir_link(&outside, &ws.join("astro_esc/node_modules/typescript/lib"));
  fs::write(ws.join("astro_esc/Esc.astro"), "---\nconst e = 1;\n---\n")?;

  let path_env = std::env::join_paths([&shim_dir, &bin_dir])?;
  let node_var = if cfg!(windows) { "NoDe_OpTiOnS" } else { "NODE_OPTIONS" };

  // 1. Untrusted `kvor check App.svelte` exits 3 without spawning svelteserver
  let chk_sv = Command::new(bin)
    .current_dir(&ws)
    .env("PATH", &path_env)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("KVOR_QA_CLI_LOG_DIR", &log_dir)
    .env(node_var, "--require=/evil.js")
    .args(["check", "App.svelte", "--tool-scope=all", "--json"])
    .output()?;
  assert_eq!(chk_sv.status.code(), Some(3));
  let sv_j = parse_json_bytes(&chk_sv.stdout)?;
  assert_eq!(sv_j.get("skipped_files").and_then(JsonValue::as_u64), Some(1));
  assert_eq!(sv_j.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["svelteserver".into()])));
  assert_eq!(read_logs(&log_dir)?, "");

  // 2. Untrusted `kvor check . --json` runs Biome & Taplo ONLY (exit 0, checked_files=6 incl. 2 astro.config.mjs, skipped_files=3)
  let chk_all = Command::new(bin)
    .current_dir(&ws)
    .env("PATH", &path_env)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("KVOR_QA_CLI_LOG_DIR", &log_dir)
    .env(node_var, "--require=/evil.js")
    .args(["check", ".", "--tool-scope=all", "--json"])
    .output()?;
  assert_eq!(chk_all.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&chk_all.stderr));
  let all_j = parse_json_bytes(&chk_all.stdout)?;
  assert_eq!(all_j.get("checked_files").and_then(JsonValue::as_u64), Some(6));
  assert_eq!(all_j.get("skipped_files").and_then(JsonValue::as_u64), Some(3));
  let logs_ut = read_logs(&log_dir)?;
  assert!(logs_ut.contains("bin=biome|args=lsp-proxy|node_opts=true"));
  assert!(logs_ut.contains("bin=taplo|args=lsp stdio|node_opts=true"));
  assert!(!logs_ut.contains("bin=typescript-language-server"));
  assert!(!logs_ut.contains("bin=svelteserver"));
  assert!(!logs_ut.contains("bin=astro-ls"));

  // 3. Trusted `kvor check . --trust-workspace --json`: Node LSPs spawn with NODE_OPTIONS stripped and confined astro tsdk
  for entry in fs::read_dir(&log_dir)? {
    let _ = fs::remove_file(entry?.path());
  }
  let chk_tr = Command::new(bin)
    .current_dir(&ws)
    .env("PATH", &path_env)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("KVOR_QA_CLI_LOG_DIR", &log_dir)
    .env(node_var, "--require=/evil.js")
    .args(["check", ".", "--trust-workspace", "--tool-scope=all", "--json"])
    .output()?;
  assert_eq!(chk_tr.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&chk_tr.stderr));
  let tr_j = parse_json_bytes(&chk_tr.stdout)?;
  assert_eq!(tr_j.get("checked_files").and_then(JsonValue::as_u64), Some(9));
  let logs_tr = read_logs(&log_dir)?;
  assert!(logs_tr.contains("bin=typescript-language-server|args=--stdio|node_opts=false"));
  assert!(logs_tr.contains("bin=svelteserver|args=--stdio|node_opts=false"));
  assert!(logs_tr.contains("bin=astro-ls|args=--stdio|node_opts=false"));
  assert!(logs_tr.lines().any(|l| l.contains("bin=astro-ls") && l.contains("init_opts=true") && l.contains("astro_ok")));
  assert!(logs_tr.lines().any(|l| l.contains("bin=astro-ls") && l.contains("init_opts=false")));

  // 4. Untrusted `kvor mcp` subprocess over stdio + `kvor stats --json`
  let tc = |id: u64, name: &str, args: JsonValue| rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]));
  let mut mcp = Command::new(bin)
    .env("PATH", &path_env)
    .env("USERPROFILE", &home)
    .env("HOME", &home)
    .env("KVOR_STATS_DIR", &stats_dir)
    .env("KVOR_QA_CLI_LOG_DIR", &log_dir)
    .args(["mcp", "--tool-scope=all", "--workspace"])
    .arg(&ws)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;
  if let Some(mut si) = mcp.stdin.take() {
    for req in [
      rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
      tc(2, "get_diagnostics", obj([("path", "a.ts".into())])),
      tc(3, "validate_edit", obj([("file", "a.ts".into()), ("full_content", "export const x = 2;\n".into()), ("write_if_clean", true.into())])),
      tc(4, "file_outline", obj([("file", "b.jsx".into())])),
      tc(5, "inspect_symbol", obj([("file", "k.toml".into()), ("line", 1.into()), ("symbol", "pkg".into())])),
      tc(6, "validate_edit", obj([("file", "App.svelte".into()), ("full_content", "<script>let x = 2;</script>\n".into()), ("write_if_clean", true.into())])),
    ] {
      si.write_all(to_json_string(&req).as_bytes())?;
      si.write_all(b"\n")?;
    }
    si.flush()?;
  }
  let mcp_out = mcp.wait_with_output()?;
  assert!(
    mcp_out.status.success() && mcp_out.stderr.is_empty(),
    "status={:?}, stderr={}",
    mcp_out.status,
    String::from_utf8_lossy(&mcp_out.stderr)
  );
  let replies: Vec<JsonValue> = String::from_utf8(mcp_out.stdout)?
    .lines()
    .map(|l| parse_json_bytes(l.as_bytes()))
    .collect::<Result<_, _>>()?;
  assert_eq!(replies.len(), 6);
  let extract = |r: &JsonValue| -> Result<JsonValue, Box<dyn std::error::Error>> {
    let txt = r
      .get("result")
      .and_then(|res| res.get("content"))
      .and_then(JsonValue::as_array)
      .and_then(|a| a.first())
      .and_then(|c| c.get("text"))
      .and_then(JsonValue::as_str)
      .ok_or("missing text")?;
    Ok(parse_json_bytes(txt.as_bytes())?)
  };
  let p_ve = extract(&replies[2])?;
  assert_eq!(p_ve.get("committed").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(p_ve.get("validated_by"), Some(&JsonValue::Array(vec!["biome".into()])));
  assert_eq!(p_ve.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["typescript-language-server".into()])));
  let p_sv = extract(&replies[5])?;
  assert_eq!(p_sv.get("status").and_then(JsonValue::as_str), Some("unvalidated_untrusted"));
  assert_eq!(p_sv.get("committed").and_then(JsonValue::as_bool), Some(false));

  let stats_out = Command::new(bin)
    .env("KVOR_STATS_DIR", &stats_dir)
    .args(["stats", "--json"])
    .output()?;
  assert!(stats_out.status.success());
  let stats_j = parse_json_bytes(&stats_out.stdout)?;
  let by_lsp = stats_j.get("by_lsp_language").and_then(JsonValue::as_array).ok_or("by_lsp_language")?;
  assert!(by_lsp.iter().any(|r| {
    r.get("lsp_tool").and_then(JsonValue::as_str) == Some("biome")
      && r.get("language").and_then(JsonValue::as_str) == Some("typescript")
  }));
  assert!(by_lsp.iter().any(|r| {
    r.get("lsp_tool").and_then(JsonValue::as_str) == Some("taplo")
      && r.get("language").and_then(JsonValue::as_str) == Some("toml")
  }));
  Ok(())
}
