#![forbid(unsafe_code)]

use kvor_core::{
  DoctorToolReport, MAX_CMD_SHIM_BYTES, ResolvedTool, ToolHealth, ToolId, ToolSource,
  parse_npm_cmd_shim,
};
#[cfg(windows)]
use kvor_core::resolve_tool_in_dirs;
use kvor_json::JsonValue;
#[cfg(windows)]
use std::fs;
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(windows)]
static SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
struct Tmp(PathBuf);

#[cfg(windows)]
impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adr0009-core-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

#[cfg(windows)]
impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

#[test]
#[allow(clippy::too_many_lines)]
fn parse_npm_cmd_shim_adversarial_matrix() {
  // Valid modern npm shim (LF and CRLF), classic IF/ELSE, pnpm .pnpm layout, scoped package, JS/MJS/CJS.
  let modern_npm_crlf = "\
@ECHO off\r\n\
GOTO start\r\n\
:find_dp0\r\n\
SET dp0=%~dp0\r\n\
EXIT /b\r\n\
:start\r\n\
SETLOCAL\r\n\
CALL :find_dp0\r\n\
IF EXIST \"%dp0%\\node.exe\" (\r\n\
  SET \"_prog=%dp0%\\node.exe\"\r\n\
) ELSE (\r\n\
  SET \"_prog=node\"\r\n\
  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
)\r\n\
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\typescript-language-server\\lib\\cli.mjs\" %*\r\n";
  assert_eq!(
    parse_npm_cmd_shim(modern_npm_crlf),
    Some(["node_modules", "typescript-language-server", "lib", "cli.mjs"].into_iter().collect())
  );
  assert_eq!(
    parse_npm_cmd_shim(&modern_npm_crlf.replace("\r\n", "\n")),
    Some(["node_modules", "typescript-language-server", "lib", "cli.mjs"].into_iter().collect())
  );

  let pnpm_shim = "\
@SETLOCAL\r\n\
@IF EXIST \"%~dp0\\node.exe\" (\r\n\
  \"%~dp0\\node.exe\" \"%~dp0\\node_modules\\.pnpm\\@astrojs+language-server@2.16.0\\node_modules\\@astrojs\\language-server\\bin\\nodeServer.cjs\" %*\r\n\
) ELSE (\r\n\
  @SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
  node \"%~dp0\\node_modules\\.pnpm\\@astrojs+language-server@2.16.0\\node_modules\\@astrojs\\language-server\\bin\\nodeServer.cjs\" %*\r\n\
)\r\n";
  assert_eq!(
    parse_npm_cmd_shim(pnpm_shim),
    Some([
      "node_modules",
      ".pnpm",
      "@astrojs+language-server@2.16.0",
      "node_modules",
      "@astrojs",
      "language-server",
      "bin",
      "nodeServer.cjs",
    ].into_iter().collect())
  );

  // Exact MAX_CMD_SHIM_BYTES boundary: 8192 B accepted, 8193 B rejected.
  let base = "node \"%dp0%\\node_modules\\svelte-language-server\\bin\\server.js\" %*\n";
  let exact_limit = format!("{base}{}", " ".repeat(MAX_CMD_SHIM_BYTES - base.len()));
  assert_eq!(exact_limit.len(), MAX_CMD_SHIM_BYTES);
  assert!(parse_npm_cmd_shim(&exact_limit).is_some(), "exact 8192 B shim must pass");

  let over_limit = format!("{exact_limit} ");
  assert_eq!(over_limit.len(), MAX_CMD_SHIM_BYTES + 1);
  assert!(parse_npm_cmd_shim(&over_limit).is_none(), "8193 B shim must be rejected");

  // Case-insensitive extensions and unquoted anchor.
  for ext in ["js", "mjs", "cjs", "JS", "MJS", "CJS"] {
    let shim = format!("node %~dp0\\node_modules\\pkg\\cli.{ext} %*");
    assert!(parse_npm_cmd_shim(&shim).is_some(), "must accept .{ext}");
  }

  // Adversarial rejections: traversal, absolute paths, metacharacters, control/NUL, non-JS targets, ambiguity.
  let rejected = [
    "",
    "   \r\n\t  ",
    // Traversal outside node_modules
    "node \"%dp0%\\..\\evil.js\" %*",
    "node \"%~dp0\\..\\node_modules\\pkg\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\..\\evil.js\" %*",
    "node \"%dp0%\\node_modules\\pkg\\..\\..\\evil.js\" %*",
    "node \"%dp0%\\node_modules/pkg/../cli.js\" %*",
    "node \"%dp0%\\node_modules\\.\\pkg\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\\\pkg\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js \" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js.\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\\\" %*",
    // Absolute path injection & wrong root
    "node \"C:\\npm\\node_modules\\pkg\\cli.js\" %*",
    "node \"D:/npm/node_modules/pkg/cli.js\" %*",
    "node \"\\\\server\\share\\node_modules\\pkg\\cli.js\" %*",
    "node \"/usr/local/lib/node_modules/pkg/cli.js\" %*",
    "node \"node_modules\\pkg\\cli.js\" %*",
    "node \"%dp0%\\other\\cli.js\" %*",
    "node \"%dp0%\\C:\\node_modules\\pkg\\cli.js\" %*",
    "node \"%dp0%/node_modules/pkg/cli.js\" %*",
    // Shell metacharacters in args, path, or sibling lines
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* & calc.exe",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* && calc.exe",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* | findstr x",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* > out.txt",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* ^& calc.exe",
    "node \"%dp0%\\node_modules\\pkg&x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg|x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg>x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg^x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg;x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg!x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg%VAR%\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg$x\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg`x`\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg(x)\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg'x'\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\nECHO & calc.exe\n",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\nECHO | calc.exe\n",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\nECHO > pwn.txt\n",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\nECHO ^& calc.exe\n",
    // Extra flags / unclosed quote / multiple %*
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" --require evil.js %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %* %*",
    // Control chars / NUL / bare CR
    "node \"%dp0%\\node_modules\\pkg\\cli.js\0\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\rnode \"%dp0%\\node_modules\\pkg\\cli.js\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\x1b[31m",
    "node \"%dp0%\\node_modules\\pkg\\cli.js\" %*\x7f",
    // Non-JS targets
    "node \"%dp0%\\node_modules\\pkg\\cli.exe\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.bat\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.cmd\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.ps1\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.json\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli\" %*",
    "node \"%dp0%\\node_modules\\pkg\\cli.js.exe\" %*",
    // Conflicting branches
    "\"%~dp0\\node.exe\" \"%~dp0\\node_modules\\pkg\\a.js\" %*\nnode \"%~dp0\\node_modules\\pkg\\b.js\" %*",
    "\"%~dp0\\node.exe\" \"%~dp0\\node_modules\\pkg\\a.js\" %*\nnode \"%~dp0\\node_modules\\pkg\\A.js\" %*",
    // Spoofed boilerplate prefix
    "\"endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\node_modules\\pkg\\a.js\" %*\"",
    "endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\node_modules\\pkg\\a.js\" %* & whoami",
  ];
  for bad in rejected {
    assert!(parse_npm_cmd_shim(bad).is_none(), "must reject adversarial shim: {bad:?}");
  }
}

#[test]
fn resolved_tool_prefix_args_ordering_and_node_options_scrubbing() {
  for (tool, expected_tail, expected_ver) in [
    (ToolId::TypeScriptLanguageServer, "--stdio", "--version"),
    (ToolId::SvelteServer, "--stdio", "--version"),
    (ToolId::AstroLs, "--stdio", "--version"),
  ] {
    assert!(tool.is_node_lsp());
    let entry = r"C:\npm\node_modules\pkg\cli.mjs".to_owned();
    let resolved = ResolvedTool {
      tool,
      executable: PathBuf::from(r"C:\nodejs\node.exe"),
      prefix_args: vec![entry.clone()],
      source: ToolSource::SystemPath,
    };
    assert_eq!(resolved.lsp_args(), vec![entry.clone(), expected_tail.to_owned()]);
    assert_eq!(resolved.version_args(), vec![entry.clone(), expected_ver.to_owned()]);

    let cfg = resolved.spawn_config("file:///w".into(), std::env::temp_dir());
    assert_eq!(cfg.args, vec![entry.clone(), expected_tail.to_owned()]);
    assert!(cfg.env_remove.contains(&"NODE_OPTIONS".to_owned()));

    let rep = DoctorToolReport {
      tool,
      installed: true,
      status: ToolHealth::Ok,
      exec_error: None,
      executable: Some(resolved.executable.clone()),
      source: Some(ToolSource::SystemPath),
      version: Some("1.0.0".into()),
      lsp_args: resolved.lsp_args(),
      languages: tool.languages_label(),
      workspace_active: Some(true),
    };
    let json = rep.to_json();
    assert_eq!(
      json.get("lsp_command").and_then(JsonValue::as_array),
      Some(
        &[
          JsonValue::from(r"C:\nodejs\node.exe"),
          JsonValue::from(entry),
          JsonValue::from("--stdio"),
        ][..]
      )
    );
  }

  for non_node in [
    ToolId::Tvek,
    ToolId::Svol,
    ToolId::Ruff,
    ToolId::Ty,
    ToolId::RustAnalyzer,
    ToolId::Gopls,
    ToolId::Biome,
    ToolId::Taplo,
  ] {
    assert!(!non_node.is_node_lsp(), "{non_node:?} must not be classified as Node LSP");
  }
}

#[cfg(windows)]
fn make_junction(target: &Path, link: &Path) -> bool {
  std::process::Command::new("cmd")
    .args(["/C", "mklink", "/J"])
    .arg(link)
    .arg(target)
    .output()
    .is_ok_and(|o| o.status.success())
}

#[cfg(windows)]
#[test]
#[allow(clippy::too_many_lines)]
fn windows_cmd_shim_resolution_confinement_and_concurrency() -> TestResult {
  let tmp = Tmp::new("win-shim")?;
  let npm_dir = tmp.0.join("npm");
  let pnpm_dir = tmp.0.join("pnpm");
  let node_dir = tmp.0.join("nodejs");
  let kvor_bin = tmp.0.join("kvor_bin");
  let outside = tmp.0.join("outside");
  let prefix_sibling = tmp.0.join("npm_sib").join("node_modules_evil");

  fs::create_dir_all(npm_dir.join("node_modules/typescript-language-server/lib"))?;
  fs::create_dir_all(npm_dir.join("node_modules/svelte-language-server/bin"))?;
  fs::create_dir_all(npm_dir.join("node_modules/@astrojs/language-server/bin"))?;
  fs::create_dir_all(pnpm_dir.join("node_modules/.pnpm/svelte-ls@1/node_modules/svelte-language-server/bin"))?;
  fs::create_dir_all(&node_dir)?;
  fs::create_dir_all(&kvor_bin)?;
  fs::create_dir_all(&outside)?;
  fs::create_dir_all(&prefix_sibling)?;

  let ts_entry = npm_dir.join("node_modules/typescript-language-server/lib/cli.mjs");
  let svelte_entry = npm_dir.join("node_modules/svelte-language-server/bin/server.js");
  let astro_entry = npm_dir.join("node_modules/@astrojs/language-server/bin/nodeServer.cjs");
  let pnpm_entry = pnpm_dir.join("node_modules/.pnpm/svelte-ls@1/node_modules/svelte-language-server/bin/server.js");
  fs::write(&ts_entry, b"// ts")?;
  fs::write(&svelte_entry, b"// svelte")?;
  fs::write(&astro_entry, b"// astro")?;
  fs::write(&pnpm_entry, b"// pnpm svelte")?;
  fs::write(outside.join("evil.js"), b"// evil")?;
  fs::write(prefix_sibling.join("evil.js"), b"// sibling")?;
  fs::write(npm_dir.join("node_modules/typescript-language-server/lib/cli.exe"), b"MZ")?;
  fs::write(npm_dir.join("node_modules/typescript-language-server/lib/cli.bat"), b"@echo bad")?;
  fs::write(node_dir.join("node.exe"), b"MZ")?;

  let ts_shim = "endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\node_modules\\typescript-language-server\\lib\\cli.mjs\" %*\r\n";
  let pnpm_shim = "\
@IF EXIST \"%~dp0\\node.exe\" (\r\n\
  \"%~dp0\\node.exe\" \"%~dp0\\node_modules\\.pnpm\\svelte-ls@1\\node_modules\\svelte-language-server\\bin\\server.js\" %*\r\n\
) ELSE (\r\n\
  node \"%~dp0\\node_modules\\.pnpm\\svelte-ls@1\\node_modules\\svelte-language-server\\bin\\server.js\" %*\r\n\
)\r\n";
  let astro_shim = "node \"%dp0%\\node_modules\\@astrojs\\language-server\\bin\\nodeServer.cjs\" %*\r\n";

  fs::write(npm_dir.join("typescript-language-server.cmd"), ts_shim)?;
  fs::write(pnpm_dir.join("svelteserver.cmd"), pnpm_shim)?;
  fs::write(npm_dir.join("astro-ls.cmd"), astro_shim)?;

  let canon_ts = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&ts_entry)?);
  let canon_pnpm = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&pnpm_entry)?);
  let canon_astro = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(&astro_entry)?);
  let canon_node = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(node_dir.join("node.exe"))?);

  // 1. Valid npm & pnpm .cmd shims resolve to node.exe + prefix_args=[canon_entry].
  for (tool, dir, expected_entry) in [
    (ToolId::TypeScriptLanguageServer, &npm_dir, &canon_ts),
    (ToolId::SvelteServer, &pnpm_dir, &canon_pnpm),
    (ToolId::AstroLs, &npm_dir, &canon_astro),
  ] {
    let resolved = resolve_tool_in_dirs(tool, None, &[dir.clone(), node_dir.clone()])
      .ok_or("expected valid .cmd shim resolution")?;
    assert_eq!(resolved.source, ToolSource::SystemPath);
    assert_eq!(resolved.executable, canon_node);
    assert_eq!(resolved.prefix_args, vec![expected_entry.to_string_lossy().into_owned()]);
    assert_eq!(resolved.lsp_args(), vec![expected_entry.to_string_lossy().into_owned(), "--stdio".to_owned()]);
    assert_eq!(resolved.version_args(), vec![expected_entry.to_string_lossy().into_owned(), "--version".to_owned()]);
  }

  // 2. node.exe inside shim_dir itself takes precedence over later $PATH dir.
  let local_node_dir = tmp.0.join("local_node");
  fs::create_dir_all(local_node_dir.join("node_modules/@astrojs/language-server/bin"))?;
  let local_astro = local_node_dir.join("node_modules/@astrojs/language-server/bin/nodeServer.cjs");
  fs::write(&local_astro, b"// local astro")?;
  fs::write(local_node_dir.join("node.exe"), b"MZ")?;
  fs::write(local_node_dir.join("astro-ls.cmd"), astro_shim)?;
  let canon_local_node = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(local_node_dir.join("node.exe"))?);
  let local_resolved = resolve_tool_in_dirs(ToolId::AstroLs, None, &[local_node_dir, node_dir.clone()])
    .ok_or("expected local node.exe resolution")?;
  assert_eq!(local_resolved.executable, canon_local_node);

  // 3. node.cmd (not node.exe) or directory named node.exe must NOT satisfy node.exe requirement.
  let fake_node_dir = tmp.0.join("fake_node");
  fs::create_dir_all(fake_node_dir.join("node.exe"))?;
  fs::write(fake_node_dir.join("node.cmd"), b"@echo fake")?;
  assert!(resolve_tool_in_dirs(ToolId::TypeScriptLanguageServer, None, &[npm_dir.clone(), fake_node_dir]).is_none());

  // 4. Non-Node tools (rust-analyzer, gopls, etc.) must ignore .cmd shims even with valid node_modules + node.exe.
  for non_node in [ToolId::RustAnalyzer, ToolId::Gopls, ToolId::Ruff, ToolId::Ty, ToolId::Biome, ToolId::Taplo, ToolId::Tvek, ToolId::Svol] {
    fs::write(npm_dir.join(format!("{}.cmd", non_node.bin_name())), ts_shim)?;
    assert!(
      resolve_tool_in_dirs(non_node, None, &[npm_dir.clone(), node_dir.clone()]).is_none(),
      "non-Node tool {non_node:?} must ignore .cmd shim"
    );
  }

  // 5. ~/.kvor/bin ignores .cmd shims for all Node LSPs.
  fs::create_dir_all(kvor_bin.join("node_modules/typescript-language-server/lib"))?;
  fs::write(kvor_bin.join("node_modules/typescript-language-server/lib/cli.mjs"), b"// kb")?;
  fs::write(kvor_bin.join("node.exe"), b"MZ")?;
  for node_tool in [ToolId::TypeScriptLanguageServer, ToolId::SvelteServer, ToolId::AstroLs] {
    fs::write(kvor_bin.join(format!("{}.cmd", node_tool.bin_name())), ts_shim)?;
    assert!(
      resolve_tool_in_dirs(node_tool, Some(&kvor_bin), &[]).is_none(),
      "~/.kvor/bin must ignore .cmd shim for {node_tool:?}"
    );
  }

  // 6. On-disk adversarial shims: oversized (>8 KiB), exact 8 KiB, invalid UTF-8, non-JS target, directory target.
  let adv_dir = tmp.0.join("adv");
  fs::create_dir_all(adv_dir.join("node_modules/pkg/dir.js"))?;
  fs::write(adv_dir.join("node_modules/pkg/ok.js"), b"// ok")?;
  fs::write(adv_dir.join("node_modules/pkg/bad.exe"), b"MZ")?;
  fs::write(adv_dir.join("node_modules/pkg/bad.bat"), b"@echo bad")?;

  let ok_base = "node \"%dp0%\\node_modules\\pkg\\ok.js\" %*\n";
  let exact_8k = format!("{ok_base}{}", " ".repeat(MAX_CMD_SHIM_BYTES - ok_base.len()));
  fs::write(adv_dir.join("svelteserver.cmd"), &exact_8k)?;
  assert!(resolve_tool_in_dirs(ToolId::SvelteServer, None, &[adv_dir.clone(), node_dir.clone()]).is_some());

  fs::write(adv_dir.join("svelteserver.cmd"), format!("{exact_8k} "))?;
  assert!(resolve_tool_in_dirs(ToolId::SvelteServer, None, &[adv_dir.clone(), node_dir.clone()]).is_none());

  fs::write(adv_dir.join("svelteserver.cmd"), [0xFFu8, 0xFE, b'a', b'b'])?;
  assert!(resolve_tool_in_dirs(ToolId::SvelteServer, None, &[adv_dir.clone(), node_dir.clone()]).is_none());

  for bad_shim in [
    "node \"%dp0%\\node_modules\\pkg\\bad.exe\" %*\r\n",
    "node \"%dp0%\\node_modules\\pkg\\bad.bat\" %*\r\n",
    "node \"%dp0%\\node_modules\\pkg\\dir.js\" %*\r\n",
    "node \"%dp0%\\..\\outside\\evil.js\" %*\r\n",
    "node \"%dp0%\\node_modules\\pkg\\ok.js\" & calc.exe\r\n",
  ] {
    fs::write(adv_dir.join("svelteserver.cmd"), bad_shim)?;
    assert!(
      resolve_tool_in_dirs(ToolId::SvelteServer, None, &[adv_dir.clone(), node_dir.clone()]).is_none(),
      "must reject on-disk shim: {bad_shim:?}"
    );
  }

  // 7. Junction escapes: inside node_modules -> outside, node_modules itself -> outside, sibling prefix node_modules_evil.
  let esc_pkg = tmp.0.join("esc_pkg");
  fs::create_dir_all(esc_pkg.join("node_modules"))?;
  fs::write(esc_pkg.join("astro-ls.cmd"), "node \"%dp0%\\node_modules\\evil-pkg\\evil.js\" %*\r\n")?;
  if make_junction(&outside, &esc_pkg.join("node_modules/evil-pkg")) {
    assert!(resolve_tool_in_dirs(ToolId::AstroLs, None, &[esc_pkg, node_dir.clone()]).is_none());
  }

  let esc_nm = tmp.0.join("esc_nm");
  fs::create_dir_all(&esc_nm)?;
  fs::write(esc_nm.join("astro-ls.cmd"), "node \"%dp0%\\node_modules\\evil.js\" %*\r\n")?;
  if make_junction(&outside, &esc_nm.join("node_modules")) {
    assert!(resolve_tool_in_dirs(ToolId::AstroLs, None, &[esc_nm, node_dir.clone()]).is_none());
  }

  let sib_dir = tmp.0.join("npm_sib");
  fs::create_dir_all(sib_dir.join("node_modules"))?;
  fs::write(sib_dir.join("astro-ls.cmd"), "node \"%dp0%\\node_modules\\link\\evil.js\" %*\r\n")?;
  if make_junction(&prefix_sibling, &sib_dir.join("node_modules/link")) {
    assert!(
      resolve_tool_in_dirs(ToolId::AstroLs, None, &[sib_dir, node_dir.clone()]).is_none(),
      "node_modules_evil sibling prefix must not bypass component-wise starts_with"
    );
  }

  // 8. Concurrent resolution determinism across 8 threads.
  let handles: Vec<_> = (0..8)
    .map(|_| {
      let npm = npm_dir.clone();
      let node = node_dir.clone();
      let expected = canon_ts.to_string_lossy().into_owned();
      thread::spawn(move || {
        for _ in 0..16 {
          let r = resolve_tool_in_dirs(ToolId::TypeScriptLanguageServer, None, &[npm.clone(), node.clone()]);
          assert_eq!(r.as_ref().map(|t| t.prefix_args.clone()), Some(vec![expected.clone()]));
        }
      })
    })
    .collect();
  for h in handles {
    h.join().map_err(|_| "concurrent shim resolution thread panicked")?;
  }

  // 9. <bin>.exe takes precedence over <bin>.cmd in the same $PATH dir.
  fs::write(npm_dir.join("typescript-language-server.exe"), b"MZ")?;
  let exe_resolved = resolve_tool_in_dirs(ToolId::TypeScriptLanguageServer, None, &[npm_dir, node_dir])
    .ok_or("expected .exe resolution")?;
  assert!(exe_resolved.executable.ends_with("typescript-language-server.exe"));
  assert_eq!(exe_resolved.prefix_args, Vec::<String>::new());
  Ok(())
}
