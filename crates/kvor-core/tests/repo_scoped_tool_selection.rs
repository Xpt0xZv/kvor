#![forbid(unsafe_code)]
//! Adversarial Slice 2 QA for repo-scoped tool selection, bounded BFS marker scanning,
//! subroot anchoring, `ToolScope` precedence, trust/read-only preservation, and scanner filtering.

use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, FileEditRequest, HunkEdit, KvorError, LangSpec,
  MAX_MARKER_SCAN_DIRS, MAX_MARKER_SCAN_ENTRIES, ServerState, ServerStatus, StackId,
  ToolActivation, ToolFilter, ToolId, ToolScope, TrustPolicy, WorkspaceSession,
  scan_workspace_profile, strip_windows_verbatim_prefix,
};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type SpawnLog = Arc<Mutex<Vec<(ToolId, PathBuf)>>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-s2-core-{tag}-{}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(Self(dir))
  }
}

impl Drop for TmpDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct ChR(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChR {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    if self.1.position() >= self.1.get_ref().len() as u64 {
      let Ok(chunk) = self.0.recv() else { return Ok(0) };
      self.1 = Cursor::new(chunk);
    }
    self.1.read(out)
  }
}

struct ChW(SyncSender<Vec<u8>>);

impl Write for ChW {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    let _ = self.0.send(data.to_vec());
    Ok(data.len())
  }
  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

fn serve_mock(tool: ToolId, rx: Receiver<Vec<u8>>, tx: SyncSender<Vec<u8>>) {
  let mut reader = BufReader::new(ChR(rx, Cursor::new(Vec::new())));
  let mut writer = BufWriter::new(ChW(tx));
  let (mut rb, mut wb) = (Vec::new(), Vec::new());
  while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut rb) {
    let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let Some(id) = msg.get("id").cloned() else { continue };
    let rng = obj([
      ("start", obj([("line", 0.into()), ("character", 0.into())])),
      ("end", obj([("line", 0.into()), ("character", 2.into())])),
    ]);
    let res = match method {
      "initialize" => parse_json(
        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"documentSymbolProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
      )
      .unwrap_or(JsonValue::Null),
      "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
      "workspace/diagnostic" => obj([("items", JsonValue::Array(Vec::new()))]),
      "textDocument/hover" => obj([("contents", format!("hover:{}", tool.bin_name()).into())]),
      "textDocument/documentSymbol" => JsonValue::Array(vec![obj([
        ("name", format!("sym_{}", tool.bin_name()).into()),
        ("kind", 12.into()),
        ("range", rng.clone()),
        ("selectionRange", rng),
      ])]),
      "textDocument/definition"
      | "textDocument/references"
      | "textDocument/codeAction"
      | "textDocument/formatting" => JsonValue::Array(Vec::new()),
      "shutdown" => {
        let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, JsonValue::Null), &mut wb);
        break;
      }
      _ => JsonValue::Null,
    };
    let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, res), &mut wb);
  }
}

fn recording_spawner(log: SpawnLog) -> Arc<CustomSpawner> {
  Arc::new(move |tool, subroot, root_uri| {
    lk(&log).push((tool, subroot.to_path_buf()));
    let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    thread::spawn(move || serve_mock(tool, c2s_rx, s2c_tx));
    Ok(LspServerHandle::from_io(
      LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock"), Vec::new(), root_uri, subroot.to_path_buf()),
      ChR(s2c_rx, Cursor::new(Vec::new())),
      ChW(c2s_tx),
    )?)
  })
}

fn make_file_symlink(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    std::os::windows::fs::symlink_file(target, link).is_ok()
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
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

#[test]
fn pure_rust_repo_with_stray_files_never_spawns_unrelated_lsps_and_preserves_untrusted() -> TestResult {
  let tmp = TmpDir::new("rust-stray")?;
  let ws = tmp.0.join("repo");
  fs::create_dir_all(ws.join("src"))?;
  fs::create_dir_all(ws.join("scripts"))?;
  fs::create_dir_all(ws.join("docs"))?;
  fs::create_dir_all(ws.join("web"))?;

  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"pure_rust\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")?;
  fs::write(ws.join("scripts/bench.py"), "def bench():\n    return 1\n")?;
  fs::write(ws.join("docs/logo.svg"), "<svg><rect/></svg>\n")?;
  fs::write(ws.join("docs/plain.xml"), "<doc/>\n")?;
  fs::write(ws.join("web/app.js"), "export const x = 1;\n")?;

  let log: SpawnLog = Arc::default();
  // Trusted session: only RustAnalyzer and Taplo may spawn; zero Python/XML/JS spawns.
  let trusted = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  let (dir_rep, is_dir) = trusted.get_diagnostics(None)?;
  assert!(is_dir);
  assert_eq!(dir_rep.checked_files, 2, "only src/lib.rs + Cargo.toml checked");
  assert_eq!(dir_rep.skipped_files, 0);
  assert_eq!(dir_rep.skipped_inactive_files, 4, "bench.py, logo.svg, plain.xml, app.js skipped cleanly");
  let inactive: BTreeSet<&str> = dir_rep.inactive_stacks.iter().copied().collect();
  assert_eq!(inactive, ["js_ts", "python", "xml"].into_iter().collect());

  let spawned_tools: BTreeSet<ToolId> = lk(&log).iter().map(|(t, _)| *t).collect();
  assert_eq!(spawned_tools, [ToolId::RustAnalyzer, ToolId::Taplo].into_iter().collect());
  assert!(
    !spawned_tools.iter().any(|t| matches!(t, ToolId::Ruff | ToolId::Ty | ToolId::Svol | ToolId::Biome | ToolId::TypeScriptLanguageServer)),
    "unexpected unrelated LSP spawn: {spawned_tools:?}"
  );

  // Single-file operations on stray bench.py return stack_inactive with 0 spawns and 0 disk writes.
  lk(&log).clear();
  let (py_diag, _) = trusted.get_diagnostics(Some(Path::new("scripts/bench.py")))?;
  assert!(py_diag.is_stack_inactive());
  assert_eq!(py_diag.server_status, vec![
    ServerStatus { tool: "ruff", state: ServerState::StackInactive },
    ServerStatus { tool: "ty", state: ServerState::StackInactive },
  ]);
  assert_eq!(py_diag.active_stacks, vec!["rust"]);

  let py_outline = trusted.file_outline_with(Path::new("scripts/bench.py"), 50, CallOptions::default())?;
  assert!(py_outline.symbols.is_empty() && !py_outline.outline_supported);
  assert_eq!(py_outline.inactive_stacks, vec!["python"]);

  let py_sym = trusted.inspect_symbol(Path::new("scripts/bench.py"), OneBasedLine::new(1).ok_or("l1")?, Some("bench"), 0, None, false, 5, None)?;
  assert!(py_sym.hover.is_none() && py_sym.definitions.is_empty());
  assert_eq!(py_sym.inactive_stacks, vec!["python"]);

  let before_py = fs::read_to_string(ws.join("scripts/bench.py"))?;
  let py_ve = trusted.validate_edit(Path::new("scripts/bench.py"), None, Some("mutated = True\n"), true, false)?;
  assert!(py_ve.is_stack_inactive() && !py_ve.clean && !py_ve.committed);
  assert_eq!(fs::read_to_string(ws.join("scripts/bench.py"))?, before_py);

  let py_fx = trusted.apply_safe_fixes(Path::new("scripts/bench.py"), true)?;
  assert!(!py_fx.changed && py_fx.edits_applied == 0 && py_fx.inactive_stacks == vec!["python"]);
  assert_eq!(fs::read_to_string(ws.join("scripts/bench.py"))?, before_py);

  // Mixed multi-file validate_edits_with (active lib.rs + inactive bench.py) aborts before spawns/writes.
  let before_rs = fs::read_to_string(ws.join("src/lib.rs"))?;
  let mve = trusted.validate_edits_with(
    &[
      FileEditRequest { file: PathBuf::from("src/lib.rs"), edits: None, full_content: Some("pub fn changed() {}\n".into()) },
      FileEditRequest { file: PathBuf::from("scripts/bench.py"), edits: None, full_content: Some("x = 2\n".into()) },
    ],
    true,
    false,
    CallOptions::default(),
  )?;
  assert!(mve.is_stack_inactive() && !mve.clean && !mve.committed);
  assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, before_rs);
  assert_eq!(fs::read_to_string(ws.join("scripts/bench.py"))?, before_py);
  assert!(lk(&log).is_empty(), "single-file & mixed inactive calls must trigger 0 spawns");
  trusted.shutdown();

  // Untrusted session: Rust file stays in skipped_files/skipped_untrusted, separate from skipped_inactive_files.
  let ut_log: SpawnLog = Arc::default();
  let untrusted = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&ut_log)), 1 << 20)?
    .with_trust_store_dir(tmp.0.join("empty_kvor"));
  let (ut_rep, _) = untrusted.get_diagnostics(None)?;
  assert_eq!(ut_rep.checked_files, 1, "only Cargo.toml (taplo) checked");
  assert_eq!(ut_rep.skipped_files, 1, "src/lib.rs trust-skipped");
  assert_eq!(ut_rep.skipped_untrusted, vec!["rust-analyzer"]);
  assert_eq!(ut_rep.skipped_inactive_files, 4, "stray files stay in skipped_inactive_files");
  assert!(!lk(&ut_log).iter().any(|(t, _)| *t == ToolId::RustAnalyzer));
  untrusted.shutdown();
  Ok(())
}

#[test]
fn pure_go_repo_and_polyglot_monorepo_subroot_isolation() -> TestResult {
  let tmp = TmpDir::new("go-poly")?;

  // 1. Pure Go repo + stray .py / .svg
  let go_ws = tmp.0.join("go_repo");
  fs::create_dir_all(go_ws.join("scripts"))?;
  fs::write(go_ws.join("go.mod"), "module example.com/purego\n\ngo 1.24\n")?;
  fs::write(go_ws.join("main.go"), "package main\nfunc main() {}\n")?;
  fs::write(go_ws.join("scripts/gen.py"), "print('hi')\n")?;
  fs::write(go_ws.join("logo.svg"), "<svg/>\n")?;

  let go_log: SpawnLog = Arc::default();
  let go_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&go_ws])?, &go_ws, recording_spawner(Arc::clone(&go_log)), 1 << 20)?;
  let (go_rep, _) = go_sess.get_diagnostics(None)?;
  assert_eq!(go_rep.checked_files, 1);
  assert_eq!(go_rep.skipped_inactive_files, 2);
  let go_tools: BTreeSet<ToolId> = lk(&go_log).iter().map(|(t, _)| *t).collect();
  assert_eq!(go_tools, [ToolId::Gopls].into_iter().collect());
  go_sess.shutdown();

  // 2. Polyglot monorepo: root Cargo.toml + ml/pyproject.toml + apps/sv/svelte.config.js + apps/react/package.json
  let mono = tmp.0.join("mono");
  fs::create_dir_all(mono.join("crates/foo"))?;
  fs::create_dir_all(mono.join("ml"))?;
  fs::create_dir_all(mono.join("apps/sv"))?;
  fs::create_dir_all(mono.join("apps/react"))?;

  fs::write(mono.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/foo\"]\n")?;
  fs::write(mono.join("crates/foo/Cargo.toml"), "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n")?;
  fs::write(mono.join("crates/foo/lib.rs"), "pub fn f() {}\n")?;
  fs::write(mono.join("crates/foo/tmp.py"), "x = 1\n")?;
  fs::write(mono.join("ml/pyproject.toml"), "[project]\nname = \"ml\"\n")?;
  fs::write(mono.join("ml/train.py"), "y = 2\n")?;
  fs::write(mono.join("apps/sv/svelte.config.js"), "export default {};\n")?;
  fs::write(mono.join("apps/sv/App.svelte"), "<script>let a = 1;</script>\n")?;
  fs::write(mono.join("apps/react/package.json"), "{}\n")?;
  fs::write(mono.join("apps/react/Stray.svelte"), "<script>let b = 2;</script>\n")?;

  let mono_log: SpawnLog = Arc::default();
  let mono_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&mono])?, &mono, recording_spawner(Arc::clone(&mono_log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&mono)?);

  // ml/train.py activates Python rooted at ml/
  let (ml_diag, _) = mono_sess.get_diagnostics(Some(Path::new("ml/train.py")))?;
  assert_eq!(ml_diag.checked_files, 1);
  let ml_canon = strip_windows_verbatim_prefix(&fs::canonicalize(mono.join("ml"))?);
  assert!(lk(&mono_log).iter().any(|(t, sr)| *t == ToolId::Ruff && *sr == ml_canon));
  assert!(lk(&mono_log).iter().any(|(t, sr)| *t == ToolId::Ty && *sr == ml_canon));

  // Unmarked crates/foo/tmp.py stays stack_inactive (0 spawns)
  lk(&mono_log).clear();
  let (stray_py, _) = mono_sess.get_diagnostics(Some(Path::new("crates/foo/tmp.py")))?;
  assert!(stray_py.is_stack_inactive());
  assert!(lk(&mono_log).is_empty());

  // apps/sv/App.svelte anchors to apps/sv/ while apps/react/Stray.svelte stays inactive!
  let (sv_ok, _) = mono_sess.get_diagnostics(Some(Path::new("apps/sv/App.svelte")))?;
  assert_eq!(sv_ok.checked_files, 1);
  let sv_canon = strip_windows_verbatim_prefix(&fs::canonicalize(mono.join("apps/sv"))?);
  assert!(lk(&mono_log).iter().any(|(t, sr)| *t == ToolId::SvelteServer && *sr == sv_canon));

  lk(&mono_log).clear();
  let (sv_stray, _) = mono_sess.get_diagnostics(Some(Path::new("apps/react/Stray.svelte")))?;
  assert!(sv_stray.is_stack_inactive());
  assert!(lk(&mono_log).is_empty());

  mono_sess.shutdown();
  Ok(())
}

#[test]
fn markerless_auto_strict_all_exclude_and_explicit_lang_precedence() -> TestResult {
  let tmp = TmpDir::new("scopes")?;
  let ws = tmp.0.join("markerless");
  fs::create_dir_all(&ws)?;
  fs::write(ws.join("script.py"), "x = 1\n")?;
  fs::write(ws.join("icon.svg"), "<svg/>\n")?;

  // 1. Auto falls back cleanly on markerless directory.
  let auto_log: SpawnLog = Arc::default();
  let auto_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&auto_log)), 1 << 20)?;
  let (auto_rep, _) = auto_sess.get_diagnostics(None)?;
  assert_eq!(auto_rep.checked_files, 2);
  assert!(auto_sess.active_workspace_profile().markerless_fallback);
  auto_sess.shutdown();

  // 2. Strict suppresses markerless standalone .py / .svg with 0 spawns.
  let strict_log: SpawnLog = Arc::default();
  let strict_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&strict_log)), 1 << 20)?
    .with_tool_filter(ToolFilter::strict());
  let (strict_py, _) = strict_sess.get_diagnostics(Some(Path::new("script.py")))?;
  assert!(strict_py.is_stack_inactive());
  let (strict_svg, _) = strict_sess.get_diagnostics(Some(Path::new("icon.svg")))?;
  assert!(strict_svg.is_stack_inactive());
  assert!(lk(&strict_log).is_empty());
  strict_sess.shutdown();

  // 3. All activates everything minus --exclude-tools (excluding ty leaves only ruff for .py).
  let all_log: SpawnLog = Arc::default();
  let all_filter = ToolFilter {
    scope: ToolScope::All,
    exclude_tools: [ToolId::Ty].into_iter().collect(),
    ..ToolFilter::default()
  };
  let all_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&all_log)), 1 << 20)?
    .with_tool_filter(all_filter);
  let (all_rep, _) = all_sess.get_diagnostics(Some(Path::new("script.py")))?;
  assert_eq!(all_rep.checked_files, 1);
  let all_tools: BTreeSet<ToolId> = lk(&all_log).iter().map(|(t, _)| *t).collect();
  assert_eq!(all_tools, [ToolId::Ruff].into_iter().collect());
  all_sess.shutdown();

  // 4. Overrides (--tool-scope all / --lang rust) NEVER bypass TrustPolicy or --read-only.
  let rust_ws = tmp.0.join("rust_ro");
  fs::create_dir_all(rust_ws.join("src"))?;
  fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"ro\"\nversion = \"0.1.0\"\n")?;
  fs::write(rust_ws.join("src/lib.rs"), "pub fn ro() {}\n")?;
  let ro_log: SpawnLog = Arc::default();
  let ro_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&rust_ws])?, &rust_ws, recording_spawner(Arc::clone(&ro_log)), 1 << 20)?
    .with_trust_store_dir(tmp.0.join("empty_trust"))
    .with_read_only(true)
    .with_tool_filter(ToolFilter {
      scope: ToolScope::All,
      langs: [LangSpec::Stack(StackId::Rust)].into_iter().collect(),
      ..ToolFilter::default()
    });
  let (ut_diag, _) = ro_sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
  assert_eq!((ut_diag.checked_files, ut_diag.skipped_files), (0, 1));
  assert_eq!(ut_diag.skipped_untrusted, vec!["rust-analyzer"]);
  assert!(lk(&ro_log).is_empty(), "override must never bypass trust gate");
  assert!(matches!(
    ro_sess.validate_edit(Path::new("src/lib.rs"), Some(&[HunkEdit { old_text: "ro".into(), new_text: "x".into(), occurrence: None }]), None, true, false),
    Err(KvorError::ReadOnly)
  ));
  assert!(matches!(ro_sess.apply_safe_fixes(Path::new("src/lib.rs"), true), Err(KvorError::ReadOnly)));
  ro_sess.shutdown();
  Ok(())
}

#[test]
fn bounded_bfs_marker_scan_respects_depth_entries_ignores_symlinks_and_relocated_kvor_home() -> TestResult {
  let tmp = TmpDir::new("bfs")?;
  let ws = tmp.0.join("ws");
  let outside = tmp.0.join("outside");
  fs::create_dir_all(ws.join("d1/d2/d3/d4/d5"))?;
  fs::create_dir_all(ws.join("git_ign"))?;
  fs::create_dir_all(ws.join("kvor_ign"))?;
  fs::create_dir_all(ws.join("kvor_state_inside/nested"))?;
  fs::create_dir_all(&outside)?;

  // Depth 4 marker IS detected, depth 5 marker is NOT detected.
  fs::write(ws.join("d1/d2/d3/d4/go.mod"), "module depth4\n")?;
  fs::write(ws.join("d1/d2/d3/d4/d5/astro.config.mjs"), "export default {};\n")?;

  // .gitignore and .kvorignore suppress markers inside ignored directories.
  fs::write(ws.join(".gitignore"), "git_ign/\n")?;
  fs::write(ws.join(".kvorignore"), "kvor_ign/\n")?;
  fs::write(ws.join("git_ign/pyproject.toml"), "[project]\n")?;
  fs::write(ws.join("kvor_ign/svelte.config.js"), "export default {};\n")?;

  // Symlinked file marker and symlinked dir marker pointing outside must be skipped.
  fs::write(outside.join("Cargo.toml"), "[package]\nname = \"evil\"\n")?;
  fs::write(outside.join("package.json"), "{}\n")?;
  let _ = make_file_symlink(&outside.join("Cargo.toml"), &ws.join("Cargo.toml"));
  let _ = make_dir_link(&outside, &ws.join("linked_dir"));

  // Relocated protected state dir (KVOR_HOME inside workspace) must be skipped.
  fs::write(ws.join("kvor_state_inside/taplo.toml"), "[formatting]\n")?;
  fs::write(ws.join("kvor_state_inside/nested/biome.json"), "{}\n")?;
  let protected_kvor = strip_windows_verbatim_prefix(&fs::canonicalize(ws.join("kvor_state_inside"))?);

  let prof = scan_workspace_profile(&ws, &ToolFilter::default(), &[protected_kvor]);
  assert_eq!(prof.detected_stacks, [StackId::Go].into_iter().collect());
  assert!(!prof.has_toml_marker, "relocated KVOR_HOME marker must be ignored");
  assert!(!prof.scan_truncated);
  assert_eq!(prof.active_tools.get(&ToolId::Gopls), Some(&ToolActivation::Required));

  // Entry budget (> 4096 entries in root) triggers scan_truncated without visiting deep markers past cap.
  let cap_ws = tmp.0.join("cap");
  fs::create_dir_all(cap_ws.join("z_late"))?;
  for i in 0..=MAX_MARKER_SCAN_ENTRIES {
    fs::write(cap_ws.join(format!("a_{i:04}.txt")), b"")?;
  }
  fs::write(cap_ws.join("z_late/Cargo.toml"), "[package]\nname = \"late\"\n")?;
  let cap_prof = scan_workspace_profile(&cap_ws, &ToolFilter::strict(), &[]);
  assert!(cap_prof.scan_truncated);
  assert!(cap_prof.detected_stacks.is_empty());
  Ok(())
}

#[test]
fn background_scanner_skips_inactive_files_when_rust_server_is_warm() -> TestResult {
  let tmp = TmpDir::new("scanner")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"sc\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn a() {}\n")?;
  fs::write(ws.join("stray.py"), "x = 1\n")?;
  fs::write(ws.join("logo.svg"), "<svg/>\n")?;

  let log: SpawnLog = Arc::default();
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);

  // Warm RustAnalyzer on src/lib.rs so scanner enters active walk.
  let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
  sess.scan_once();
  fs::write(ws.join("stray.py"), "x = 2\n")?;
  sess.scan_once();

  let tools: BTreeSet<ToolId> = lk(&log).iter().map(|(t, _)| *t).collect();
  assert_eq!(tools, [ToolId::RustAnalyzer].into_iter().collect());
  sess.shutdown();
  Ok(())
}

#[test]
fn marker_scan_dir_cap_and_scanner_budget_on_unanchored_py_tree() -> TestResult {
  let tmp = TmpDir::new("dir-cap")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("src"))?;
  fs::create_dir_all(ws.join("ml"))?;
  fs::write(ws.join("Cargo.toml"), "[package]\nname = \"dc\"\nversion = \"0.1.0\"\n")?;
  fs::write(ws.join("src/lib.rs"), "pub fn a() {}\n")?;
  fs::write(ws.join("ml/pyproject.toml"), "[project]\nname = \"ml\"\n")?;
  fs::write(ws.join("ml/train.py"), "x = 1\n")?;

  // > MAX_MARKER_SCAN_DIRS subdirs triggers scan_truncated while skipping late dirs cleanly.
  for i in 0..=(MAX_MARKER_SCAN_DIRS + 16) {
    let d = ws.join(format!("pkg_{i:04}"));
    fs::create_dir_all(&d)?;
    fs::write(d.join("stray.py"), "y = 1\n")?;
  }
  fs::write(ws.join("pkg_0520/go.mod"), "module late\n")?;

  let prof = scan_workspace_profile(&ws, &ToolFilter::default(), &[]);
  assert!(prof.scan_truncated, "expected scan_truncated when dirs > MAX_MARKER_SCAN_DIRS");
  assert!(prof.detected_stacks.contains(&StackId::Rust));
  assert!(prof.detected_stacks.contains(&StackId::Python));
  assert!(!prof.detected_stacks.contains(&StackId::Go), "dir past MAX_MARKER_SCAN_DIRS must not be scanned");

  // Warm RustAnalyzer on src/lib.rs and run scan_once over the unanchored .py tree:
  // scanner stays bounded (no Ruff/Ty spawns, completes cleanly).
  let log: SpawnLog = Arc::default();
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&log)), 1 << 20)?
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
  let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
  sess.scan_once();
  let tools: BTreeSet<ToolId> = lk(&log).iter().map(|(t, _)| *t).collect();
  assert_eq!(tools, [ToolId::RustAnalyzer].into_iter().collect());
  sess.shutdown();
  Ok(())
}
