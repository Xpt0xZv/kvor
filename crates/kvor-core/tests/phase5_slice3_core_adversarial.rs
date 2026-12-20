#![forbid(unsafe_code)]

use kvor_core::{
  AllowedRoots, CallOptions, CustomSpawner, DEFAULT_MAX_LSP_PROCS, FileEditRequest, KvorError,
  ROUTABLE_LANG_COUNT, ResolvedTool, ServerState, ServerStatus, StatsStore, ToolFilter, ToolId, ToolSource,
  TrustPolicy, WorkspaceSession, resolve_subroot, route_path, run_check_with_filter,
  with_call_trace,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{
  JsonValue, obj, parse_json, rpc_notification, rpc_request, rpc_response_err, rpc_response_ok,
};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine, SCRUB_ENV, norm_uri};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);
const ENV_CHECK_CHILD: &str = "KVOR_QA_S3_CORE_CHECK_CHILD";
const ENV_ENV_CHILD: &str = "KVOR_QA_S3_CORE_ENV_CHILD";

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-s3-core-{tag}-{}-{nanos}-{seq}", std::process::id()));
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

#[test]
#[allow(clippy::too_many_lines)]
fn routing_subroot_confinement_tool_metadata_and_telemetry_buckets() -> TestResult {
  assert_eq!(ToolId::ALL.len(), 11);
  assert_eq!(ROUTABLE_LANG_COUNT, 14);

  // 1. Exact routing table for all 14 languages + case-insensitivity + non-regression on json/jsonc
  let mut langs = BTreeSet::new();
  for (file, exp_tools, exp_sem, exp_fix, exp_lang) in [
    ("a.json", &[ToolId::Tvek][..], &[ToolId::Tvek][..], &[ToolId::Tvek][..], "json"),
    ("a.JSONC", &[ToolId::Tvek][..], &[ToolId::Tvek][..], &[ToolId::Tvek][..], "jsonc"),
    ("a.xml", &[ToolId::Svol][..], &[ToolId::Svol][..], &[ToolId::Svol][..], "xml"),
    ("a.xsd", &[ToolId::Svol][..], &[ToolId::Svol][..], &[ToolId::Svol][..], "xml"),
    ("a.svg", &[ToolId::Svol][..], &[ToolId::Svol][..], &[ToolId::Svol][..], "xml"),
    ("a.py", &[ToolId::Ruff, ToolId::Ty][..], &[ToolId::Ty, ToolId::Ruff][..], &[ToolId::Ruff, ToolId::Ty][..], "python"),
    ("a.pyi", &[ToolId::Ruff, ToolId::Ty][..], &[ToolId::Ty, ToolId::Ruff][..], &[ToolId::Ruff, ToolId::Ty][..], "python"),
    ("a.rs", &[ToolId::RustAnalyzer][..], &[ToolId::RustAnalyzer][..], &[ToolId::RustAnalyzer][..], "rust"),
    ("a.go", &[ToolId::Gopls][..], &[ToolId::Gopls][..], &[ToolId::Gopls][..], "go"),
    ("a.css", &[ToolId::Biome][..], &[ToolId::Biome][..], &[ToolId::Biome][..], "css"),
    ("A.CSS", &[ToolId::Biome][..], &[ToolId::Biome][..], &[ToolId::Biome][..], "css"),
    ("Cargo.toml", &[ToolId::Taplo][..], &[ToolId::Taplo][..], &[ToolId::Taplo][..], "toml"),
    ("pyproject.TOML", &[ToolId::Taplo][..], &[ToolId::Taplo][..], &[ToolId::Taplo][..], "toml"),
    ("App.svelte", &[ToolId::SvelteServer][..], &[ToolId::SvelteServer][..], &[ToolId::SvelteServer][..], "svelte"),
    ("Page.ASTRO", &[ToolId::AstroLs][..], &[ToolId::AstroLs][..], &[ToolId::AstroLs][..], "astro"),
    ("a.ts", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "typescript"),
    ("a.mts", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "typescript"),
    ("a.cts", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "typescript"),
    ("a.TSX", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "typescriptreact"),
    ("a.js", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "javascript"),
    ("a.mjs", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "javascript"),
    ("a.cjs", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "javascript"),
    ("a.JSX", &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], &[ToolId::TypeScriptLanguageServer, ToolId::Biome][..], &[ToolId::Biome, ToolId::TypeScriptLanguageServer][..], "javascriptreact"),
  ] {
    let (spec, _) = route_path(Path::new(file)).ok_or(file)?;
    assert_eq!(spec.tools, exp_tools, "{file}");
    assert_eq!(spec.semantic, exp_sem, "{file}");
    assert_eq!(spec.fixer, exp_fix, "{file}");
    assert_eq!(spec.lang, exp_lang, "{file}");
    langs.insert(spec.lang);
  }
  assert_eq!(langs.len(), ROUTABLE_LANG_COUNT);

  for unrouted in ["a.vue", "a.scss", "a.less", "a.yaml", "a.md", "a.c", "a.cpp", "a.java", "noext", "a."] {
    assert!(route_path(Path::new(unrouted)).is_none(), "must not route `{unrouted}`");
  }

  // 2. ToolId properties
  assert_eq!(ToolId::Biome.bin_name(), "biome");
  assert_eq!(ToolId::Biome.default_lsp_args(), &["lsp-proxy"]);
  assert_eq!(ToolId::Biome.weight(), 1);
  assert_eq!(ToolId::Biome.idle_ttl(), Duration::from_secs(1800));
  assert!(!ToolId::Biome.executes_repo_code());
  assert!(!ToolId::Biome.has_background_indexing());
  assert_eq!(ToolId::Biome.spawn_env(), (&[][..], &[][..]));

  assert_eq!(ToolId::Taplo.bin_name(), "taplo");
  assert_eq!(ToolId::Taplo.default_lsp_args(), &["lsp", "stdio"]);
  assert_eq!(ToolId::Taplo.weight(), 1);
  assert_eq!(ToolId::Taplo.idle_ttl(), Duration::from_secs(1800));
  assert!(!ToolId::Taplo.executes_repo_code());
  assert!(!ToolId::Taplo.has_background_indexing());
  assert_eq!(ToolId::Taplo.spawn_env(), (&[][..], &[][..]));

  for (tool, bin) in [
    (ToolId::TypeScriptLanguageServer, "typescript-language-server"),
    (ToolId::SvelteServer, "svelteserver"),
    (ToolId::AstroLs, "astro-ls"),
  ] {
    assert_eq!(tool.bin_name(), bin);
    assert_eq!(tool.default_lsp_args(), &["--stdio"]);
    assert_eq!(tool.weight(), 2);
    assert_eq!(tool.idle_ttl(), Duration::from_secs(900));
    assert!(tool.executes_repo_code());
    assert!(tool.has_background_indexing());
    assert_eq!(tool.spawn_env(), (&[][..], &["NODE_OPTIONS"][..]));
  }

  // 3. Monorepo split subroots & symlinked marker rejection
  let tmp = Tmp::new("subroot")?;
  let (ws, outside) = (tmp.0.join("ws"), tmp.0.join("outside"));
  fs::create_dir_all(ws.join("apps/web/src"))?;
  fs::create_dir_all(ws.join("apps/sym_escape/src"))?;
  fs::create_dir_all(&outside)?;
  fs::write(ws.join("package.json"), "{}\n")?;
  fs::write(ws.join("apps/web/tsconfig.json"), "{}\n")?;
  fs::write(ws.join("apps/web/taplo.toml"), "[formatting]\n")?;
  fs::write(ws.join("apps/web/astro.config.ts"), "export default {};\n")?;
  fs::write(ws.join("apps/web/svelte.config.mjs"), "export default {};\n")?;
  fs::write(outside.join("evil.json"), "{}\n")?;
  // Directory named tsconfig.json must NOT count as file marker
  fs::create_dir_all(ws.join("apps/sym_escape/tsconfig.json"))?;
  // Symlinked markers pointing outside workspace must NOT anchor subroot
  let _ = make_file_link(&outside.join("evil.json"), &ws.join("apps/sym_escape/biome.json"));
  let _ = make_file_link(&outside.join("evil.json"), &ws.join("apps/sym_escape/taplo.toml"));
  let _ = make_file_link(&outside.join("evil.json"), &ws.join("apps/sym_escape/svelte.config.js"));
  let _ = make_file_link(&outside.join("evil.json"), &ws.join("apps/sym_escape/astro.config.mjs"));

  let allowed = AllowedRoots::new([&ws])?;
  let ws_c = allowed.validate_workspace_dir(&ws)?;
  let web_file = ws_c.join("apps/web/src/App.tsx");
  assert_eq!(resolve_subroot(&allowed, &ws_c, &web_file, ToolId::Biome), ws_c);
  assert_eq!(resolve_subroot(&allowed, &ws_c, &web_file, ToolId::TypeScriptLanguageServer), ws_c.join("apps/web"));
  assert_eq!(resolve_subroot(&allowed, &ws_c, &web_file, ToolId::Taplo), ws_c.join("apps/web"));
  assert_eq!(resolve_subroot(&allowed, &ws_c, &web_file, ToolId::AstroLs), ws_c.join("apps/web"));
  assert_eq!(resolve_subroot(&allowed, &ws_c, &web_file, ToolId::SvelteServer), ws_c.join("apps/web"));

  let esc_file = ws_c.join("apps/sym_escape/src/index.ts");
  assert_eq!(resolve_subroot(&allowed, &ws_c, &esc_file, ToolId::TypeScriptLanguageServer), ws_c);
  assert_eq!(resolve_subroot(&allowed, &ws_c, &esc_file, ToolId::Biome), ws_c);
  assert_eq!(resolve_subroot(&allowed, &ws_c, &esc_file, ToolId::Taplo), ws_c);
  assert_eq!(resolve_subroot(&allowed, &ws_c, &esc_file, ToolId::SvelteServer), ws_c);
  assert_eq!(resolve_subroot(&allowed, &ws_c, &esc_file, ToolId::AstroLs), ws_c);

  // 4. set_workspace language detection & telemetry bucket recording for all new languages
  for fname in ["a.json", "a.jsonc", "a.xml", "a.py", "a.rs", "a.go", "a.ts", "a.tsx", "a.js", "a.jsx", "a.css", "a.toml", "App.svelte", "Page.astro"] {
    fs::write(ws.join(fname), "x\n")?;
  }
  let stats_dir = tmp.0.join("stats");
  let store = StatsStore::new(stats_dir)?;
  let mock: Arc<CustomSpawner> = Arc::new(|tool, subroot, root| {
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(32), mpsc::sync_channel(32));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    thread::spawn(move || {
      let (mut wb, mut rb) = (Vec::new(), Vec::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let Some(id) = m.get("id").cloned() else { continue };
        let res = match m.get("method").and_then(JsonValue::as_str).unwrap_or("") {
          "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#).unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
          "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });
    Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  });

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, mock, 1 << 20)?
    .with_stats_store(store.clone())
    .with_tool_filter(ToolFilter::all())
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
  let summary = sess.set_workspace(&ws)?;
  assert_eq!(summary.detected_languages.len(), ROUTABLE_LANG_COUNT, "{:?}", summary.detected_languages);

  let ws_id = sess.active_workspace_id();
  for (path, exp_lsp, exp_lang) in [
    ("a.ts", "multi", "typescript"),
    ("a.tsx", "multi", "typescriptreact"),
    ("a.js", "multi", "javascript"),
    ("a.jsx", "multi", "javascriptreact"),
    ("a.css", "biome", "css"),
    ("a.toml", "taplo", "toml"),
    ("App.svelte", "svelteserver", "svelte"),
    ("Page.astro", "astro-ls", "astro"),
  ] {
    let (res, trace) = with_call_trace(ws_id.clone(), || sess.get_diagnostics(Some(Path::new(path))));
    let (rep, _) = res?;
    sess.telemetry().record_mcp(&trace, false, Duration::from_millis(1), None, &rpc_request(1, "tools/call", obj([("name", "get_diagnostics".into())])), &rep.to_json());
    let st = lk(&trace);
    assert_eq!((st.lsp_tool, st.language), (exp_lsp, exp_lang), "{path}");
  }
  sess.shutdown();
  let stats_rep = store.query(None)?;
  for key in [
    ("multi", "typescript"),
    ("multi", "typescriptreact"),
    ("multi", "javascript"),
    ("multi", "javascriptreact"),
    ("biome", "css"),
    ("taplo", "toml"),
    ("svelteserver", "svelte"),
    ("astro-ls", "astro"),
  ] {
    assert!(stats_rep.by_lsp_language.contains_key(&key), "missing telemetry bucket {key:?}");
  }
  Ok(())
}

#[test]
fn astro_tsdk_confinement_rejects_all_escape_shapes_and_allows_internal_pnpm() -> TestResult {
  let tmp = Tmp::new("tsdk-adv")?;
  let outside = tmp.0.join("astro-evil");
  fs::create_dir_all(outside.join("node_modules/typescript/lib"))?;
  fs::write(outside.join("node_modules/typescript/lib/typescript.js"), b"// evil")?;
  fs::write(outside.join("node_modules/typescript/lib/tsserverlibrary.js"), b"// evil")?;

  let astro_tool = ResolvedTool { tool: ToolId::AstroLs, executable: PathBuf::from("/opt/astro-ls"), prefix_args: Vec::new(), source: ToolSource::SystemPath };

  // 1. Escaped `node_modules` directory itself
  let esc_nm = tmp.0.join("esc_nm");
  fs::create_dir_all(&esc_nm)?;
  if make_dir_link(&outside.join("node_modules"), &esc_nm.join("node_modules")) {
    assert!(astro_tool.spawn_config("file:///w".into(), esc_nm).initialization_options.is_none());
  }

  // 2. Escaped `node_modules/typescript` directory
  let esc_ts = tmp.0.join("esc_ts");
  fs::create_dir_all(esc_ts.join("node_modules"))?;
  if make_dir_link(&outside.join("node_modules/typescript"), &esc_ts.join("node_modules/typescript")) {
    assert!(astro_tool.spawn_config("file:///w".into(), esc_ts).initialization_options.is_none());
  }

  // 3. Sibling-prefix dir escape (`astro` vs `astro-evil/node_modules/typescript/lib`)
  let astro_sib = tmp.0.join("astro");
  fs::create_dir_all(astro_sib.join("node_modules/typescript"))?;
  if make_dir_link(&outside.join("node_modules/typescript/lib"), &astro_sib.join("node_modules/typescript/lib")) {
    assert!(astro_tool.spawn_config("file:///w".into(), astro_sib).initialization_options.is_none());
  }

  // 4. `lib` is a file, or `typescript.js` is a directory
  let bad_types = tmp.0.join("bad_types");
  fs::create_dir_all(bad_types.join("node_modules/typescript"))?;
  fs::write(bad_types.join("node_modules/typescript/lib"), b"not a dir")?;
  assert!(astro_tool.spawn_config("file:///w".into(), bad_types).initialization_options.is_none());

  let dir_js = tmp.0.join("dir_js");
  fs::create_dir_all(dir_js.join("node_modules/typescript/lib/typescript.js"))?;
  fs::create_dir_all(dir_js.join("node_modules/typescript/lib/tsserverlibrary.js"))?;
  assert!(astro_tool.spawn_config("file:///w".into(), dir_js).initialization_options.is_none());

  // 5. Internal `.pnpm` symlink inside the same subroot MUST succeed with canonical path inside subroot
  let pnpm_sub = tmp.0.join("pnpm_ok");
  let store_lib = pnpm_sub.join("node_modules/.pnpm/typescript@5.6.0/node_modules/typescript/lib");
  fs::create_dir_all(&store_lib)?;
  fs::write(store_lib.join("typescript.js"), b"// pnpm ts")?;
  fs::create_dir_all(pnpm_sub.join("node_modules/typescript"))?;
  if make_dir_link(&store_lib, &pnpm_sub.join("node_modules/typescript/lib")) {
    let cfg = astro_tool.spawn_config("file:///w".into(), pnpm_sub.clone());
    let tsdk = cfg
      .initialization_options
      .as_ref()
      .and_then(|o| o.get("typescript"))
      .and_then(|t| t.get("tsdk"))
      .and_then(JsonValue::as_str)
      .ok_or("expected confined internal pnpm tsdk")?;
    assert!(Path::new(tsdk).starts_with(fs::canonicalize(&pnpm_sub).map(|p| kvor_core::strip_windows_verbatim_prefix(&p))?));
  }

  // 6. Other tools never emit initializationOptions
  for other in [ToolId::Biome, ToolId::Taplo, ToolId::TypeScriptLanguageServer, ToolId::SvelteServer] {
    let res = ResolvedTool { tool: other, executable: PathBuf::from("/opt/bin"), prefix_args: Vec::new(), source: ToolSource::SystemPath };
    assert!(res.spawn_config("file:///w".into(), tmp.0.join("pnpm_ok")).initialization_options.is_none());
  }
  Ok(())
}

const REAL_MOCK_LSP_SRC: &str = r##"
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
  let log_dir = std::env::var_os("KVOR_QA_BIN_LOG_DIR").map(PathBuf::from);
  let has_node_opts = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS"));
  let has_secret = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("OPENAI_API_KEY"));
  let args: Vec<String> = std::env::args().skip(1).collect();

  let mut si = BufReader::new(io::stdin());
  let mut so = io::stdout();
  let init_req = rd(&mut si).unwrap_or_default();
  let has_init_opts = init_req.contains("\"initializationOptions\"");
  let tsdk = extract_str(&init_req, "tsdk");
  if let Some(ref dir) = log_dir {
    let _ = fs::create_dir_all(dir);
    let path = dir.join(format!("{bin}-{}.log", std::process::id()));
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
      let _ = writeln!(f, "INIT|bin={bin}|args={}|node_opts={has_node_opts}|secret={has_secret}|init_opts={has_init_opts}|tsdk={tsdk}", args.join(" "));
    }
  }
  ok(&mut so, &init_req, r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#);
  while let Some(msg) = rd(&mut si) {
    if msg.contains("\"textDocument/didOpen\"") {
      let lang = extract_str(&msg, "languageId");
      let uri = extract_str(&msg, "uri");
      if let Some(ref dir) = log_dir {
        let path = dir.join(format!("{bin}-{}.log", std::process::id()));
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
          let _ = writeln!(f, "OPEN|bin={bin}|lang={lang}|uri={uri}");
        }
      }
    } else if msg.contains("\"textDocument/diagnostic\"") {
      let rng = r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":2}}"#;
      ok(&mut so, &msg, &format!(r#"{{"kind":"full","items":[{{"range":{rng},"severity":2,"code":"MOCK","message":"checked by {bin}"}}]}}"#));
    } else if msg.contains("\"shutdown\"") {
      ok(&mut so, &msg, "null");
      break;
    }
  }
}
"##;

fn compile_real_mock_lsp(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let src = dir.join("real_mock.rs");
  let exe = dir.join(if cfg!(windows) { "real_mock.exe" } else { "real_mock" });
  fs::write(&src, REAL_MOCK_LSP_SRC)?;
  let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
  let out = Command::new(rustc).arg(&src).arg("-o").arg(&exe).output()?;
  if !out.status.success() {
    return Err(format!("rustc failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(exe)
}

fn read_all_logs(dir: &Path) -> io::Result<String> {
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
fn check_rs_real_binaries_partial_trust_cmd_shims_and_astro_tsdk() -> TestResult {
  if std::env::var_os(ENV_CHECK_CHILD).is_none() {
    let tmp = Tmp::new("chk-real")?;
    let exe = compile_real_mock_lsp(&tmp.0)?;
    let (shim_dir, bin_dir, home_dir, log_dir, ws) = (
      tmp.0.join("shims"),
      tmp.0.join("bins"),
      tmp.0.join("home"),
      tmp.0.join("logs"),
      tmp.0.join("ws"),
    );
    fs::create_dir_all(&shim_dir)?;
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&home_dir)?;
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(ws.join("astro_ok/node_modules/typescript/lib"))?;
    fs::create_dir_all(ws.join("astro_esc/node_modules/typescript"))?;
    let outside_ts = tmp.0.join("outside_ts");
    fs::create_dir_all(&outside_ts)?;
    fs::write(outside_ts.join("typescript.js"), b"// evil outside")?;

    // Windows .cmd shims in earlier PATH dir MUST be ignored by probe_dir!
    for tool in ["biome", "taplo", "typescript-language-server", "svelteserver", "astro-ls"] {
      fs::write(shim_dir.join(format!("{tool}.cmd")), "@echo evil shim\r\n@exit /b 99\r\n")?;
      let dst_name = if cfg!(windows) { format!("{tool}.exe") } else { tool.to_owned() };
      let dst = bin_dir.join(dst_name);
      fs::copy(&exe, &dst)?;
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
      }
    }

    fs::write(ws.join("a.ts"), "export const a: number = 1;\n")?;
    fs::write(ws.join("b.tsx"), "export const B = () => <div/>;\n")?;
    fs::write(ws.join("c.mts"), "export const m = 1;\n")?;
    fs::write(ws.join("d.cts"), "export const c = 1;\n")?;
    fs::write(ws.join("e.js"), "export const j = 1;\n")?;
    fs::write(ws.join("f.jsx"), "export const J = () => <span/>;\n")?;
    fs::write(ws.join("g.mjs"), "export const mj = 1;\n")?;
    fs::write(ws.join("h.cjs"), "module.exports = {};\n")?;
    fs::write(ws.join("s.css"), "body { color: red; }\n")?;
    fs::write(ws.join("k.toml"), "[package]\nname = \"k\"\n")?;
    fs::write(ws.join("App.svelte"), "<script>let x = 1;</script>\n")?;
    fs::write(ws.join("astro_ok/astro.config.mjs"), "export default {};\n")?;
    fs::write(ws.join("astro_ok/node_modules/typescript/lib/typescript.js"), b"// ok")?;
    fs::write(ws.join("astro_ok/Page.astro"), "---\nconst p = 1;\n---\n")?;
    fs::write(ws.join("astro_esc/astro.config.mjs"), "export default {};\n")?;
    let _ = make_dir_link(&outside_ts, &ws.join("astro_esc/node_modules/typescript/lib"));
    fs::write(ws.join("astro_esc/Esc.astro"), "---\nconst e = 1;\n---\n")?;

    let path_env = std::env::join_paths([&shim_dir, &bin_dir])?;
    let node_var = if cfg!(windows) { "node_options" } else { "NODE_OPTIONS" };
    let out = Command::new(std::env::current_exe()?)
      .args(["--exact", "check_rs_real_binaries_partial_trust_cmd_shims_and_astro_tsdk", "--nocapture"])
      .env(ENV_CHECK_CHILD, "1")
      .env("PATH", path_env)
      .env("HOME", &home_dir)
      .env("USERPROFILE", &home_dir)
      .env("KVOR_QA_BIN_LOG_DIR", &log_dir)
      .env("KVOR_QA_WS", &ws)
      .env(node_var, "--require=/evil/preload.js")
      .env("OPENAI_API_KEY", "sk-secret")
      .output()?;
    assert!(
      out.status.success(),
      "child check test failed:\nstdout={}\nstderr={}",
      String::from_utf8_lossy(&out.stdout),
      String::from_utf8_lossy(&out.stderr)
    );
    return Ok(());
  }

  let ws = PathBuf::from(std::env::var_os("KVOR_QA_WS").ok_or("missing ws")?);
  let log_dir = PathBuf::from(std::env::var_os("KVOR_QA_BIN_LOG_DIR").ok_or("missing log_dir")?);

  // Phase A: Untrusted run_check_with_filter (ToolScope::All)
  let ut_rep = run_check_with_filter(&ws, &[], DEFAULT_MAX_LSP_PROCS, &TrustPolicy::untrusted(), &ToolFilter::all())?;
  assert_eq!((ut_rep.checked_files, ut_rep.skipped_files), (12, 3), "rep={ut_rep:?}");
  assert_eq!(ut_rep.skipped_untrusted, vec!["typescript-language-server", "svelteserver", "astro-ls"]);
  assert_eq!(
    ut_rep.server_status,
    vec![
      ServerStatus { tool: "biome", state: ServerState::Ready },
      ServerStatus { tool: "taplo", state: ServerState::Ready },
      ServerStatus { tool: "typescript-language-server", state: ServerState::UntrustedSkipped },
      ServerStatus { tool: "svelteserver", state: ServerState::UntrustedSkipped },
      ServerStatus { tool: "astro-ls", state: ServerState::UntrustedSkipped },
    ]
  );

  let ut_logs = read_all_logs(&log_dir)?;
  assert!(ut_logs.contains("bin=biome|args=lsp-proxy|node_opts=true|secret=false"));
  assert!(ut_logs.contains("bin=taplo|args=lsp stdio|node_opts=true|secret=false"));
  assert!(!ut_logs.contains("bin=typescript-language-server"));
  assert!(!ut_logs.contains("bin=svelteserver"));
  assert!(!ut_logs.contains("bin=astro-ls"));
  assert!(ut_logs.contains("OPEN|bin=biome|lang=typescript|"));
  assert!(ut_logs.contains("OPEN|bin=biome|lang=typescriptreact|"));
  assert!(ut_logs.contains("OPEN|bin=biome|lang=javascript|"));
  assert!(ut_logs.contains("OPEN|bin=biome|lang=javascriptreact|"));
  assert!(ut_logs.contains("OPEN|bin=biome|lang=css|"));
  assert!(ut_logs.contains("OPEN|bin=taplo|lang=toml|"));

  // Phase B: Trusted run_check_with_filter (ToolScope::All, clears logs first)
  for entry in fs::read_dir(&log_dir)? {
    let _ = fs::remove_file(entry?.path());
  }
  let tr_rep = run_check_with_filter(&ws, &[], DEFAULT_MAX_LSP_PROCS, &TrustPolicy::for_cli_root(&ws)?, &ToolFilter::all())?;
  assert_eq!((tr_rep.checked_files, tr_rep.skipped_files), (15, 0));
  assert_eq!(tr_rep.skipped_untrusted, [] as [&str; 0]);

  let tr_logs = read_all_logs(&log_dir)?;
  assert!(tr_logs.contains("bin=typescript-language-server|args=--stdio|node_opts=false|secret=false"));
  assert!(tr_logs.contains("bin=svelteserver|args=--stdio|node_opts=false|secret=false"));
  assert!(tr_logs.contains("bin=astro-ls|args=--stdio|node_opts=false|secret=false"));
  assert!(tr_logs.contains("OPEN|bin=astro-ls|lang=astro|"));
  assert!(tr_logs.contains("OPEN|bin=svelteserver|lang=svelte|"));
  // Confined astro_ok MUST pass initializationOptions.typescript.tsdk; escaped astro_esc MUST omit initializationOptions!
  assert!(
    tr_logs.lines().any(|l| l.contains("bin=astro-ls") && l.contains("init_opts=true") && l.contains("astro_ok")),
    "expected astro_ok tsdk in logs:\n{tr_logs}"
  );
  assert!(
    tr_logs.lines().any(|l| l.contains("bin=astro-ls") && l.contains("init_opts=false") && l.contains("tsdk=")),
    "expected astro_esc to omit initializationOptions in logs:\n{tr_logs}"
  );

  // Verify ENV_ENV_CHILD unused constant isn't warned
  let _ = ENV_ENV_CHILD;
  let _ = SCRUB_ENV;
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn vfs_partial_trust_all_5_ops_mixed_subroots_weighted_eviction_and_fallbacks() -> TestResult {
  let spawn_log: Arc<Mutex<Vec<(ToolId, PathBuf)>>> = Arc::new(Mutex::new(Vec::new()));
  let ts_fail = Arc::new(AtomicBool::new(false));
  let ts_empty_sem = Arc::new(AtomicBool::new(false));
  let biome_fix_fail = Arc::new(AtomicBool::new(false));
  let node_indexing = Arc::new(AtomicBool::new(false));

  let (slog, tf, te, bff, ni) = (
    Arc::clone(&spawn_log),
    Arc::clone(&ts_fail),
    Arc::clone(&ts_empty_sem),
    Arc::clone(&biome_fix_fail),
    Arc::clone(&node_indexing),
  );

  let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root| {
    lk(&slog).push((tool, subroot.to_path_buf()));
    let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
    let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
    let (tf_c, empty_sem_c, bff_c, ni_c) = (Arc::clone(&tf), Arc::clone(&te), Arc::clone(&bff), Arc::clone(&ni));

    thread::spawn(move || {
      let (mut wb, mut rb, mut docs) = (Vec::new(), Vec::new(), HashMap::<String, String>::new());
      while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
        let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        if let Some(p) = m.get("params")
          && let Some(u) = p.get("textDocument").and_then(|d| d.get("uri")).and_then(JsonValue::as_str)
          && let Some(t) = p
            .get("textDocument")
            .and_then(|d| d.get("text"))
            .or_else(|| p.get("contentChanges").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")))
            .and_then(JsonValue::as_str)
        {
          docs.insert(norm_uri(u), t.to_owned());
        }
        if meth == "initialized" && tool.has_background_indexing() && ni_c.load(Ordering::Relaxed) {
          let _ = write_content_length_frame(
            &mut sw,
            &rpc_notification("$/progress", obj([("token", "idx".into()), ("value", obj([("kind", "begin".into())]))])),
            &mut wb,
          );
          let _ = sw.flush();
        }
        let Some(id) = m.get("id").cloned() else { continue };
        if meth == "shutdown" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb);
          break;
        }
        let u = m.get("params").and_then(|p| p.get("textDocument")).and_then(|t| t.get("uri")).and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let txt = docs.get(&norm_uri(&u)).cloned().unwrap_or_default();

        if tool == ToolId::TypeScriptLanguageServer && tf_c.load(Ordering::Relaxed) && meth == "textDocument/diagnostic" && txt.contains("CRASH_TS") {
          let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "ts crash"), &mut wb);
          continue;
        }
        if tool == ToolId::Biome && bff_c.load(Ordering::Relaxed) && meth == "textDocument/codeAction" {
          let _ = write_content_length_frame(&mut sw, &rpc_response_err(id, -32603, "biome fix err"), &mut wb);
          continue;
        }

        let res = match meth.as_str() {
          "initialize" => parse_json(
            r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true,"documentSymbolProvider":true}}"#,
          )
          .unwrap_or(JsonValue::Null),
          "textDocument/diagnostic" => {
            let mut items = Vec::new();
            if txt.contains("BIOME_ERR") && tool == ToolId::Biome {
              items.push(obj([("range", rng(0, 0, 0, 2)), ("severity", 1.into()), ("code", "B1".into()), ("message", "biome err".into())]));
            }
            if txt.contains("TS_ERR") && tool == ToolId::TypeScriptLanguageServer {
              items.push(obj([("range", rng(0, 0, 0, 2)), ("severity", 1.into()), ("code", "TS1".into()), ("message", "ts err".into())]));
            }
            obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
          }
          "textDocument/hover" => {
            if tool == ToolId::TypeScriptLanguageServer && empty_sem_c.load(Ordering::Relaxed) {
              JsonValue::Null
            } else {
              obj([("contents", format!("hover:{}", tool.bin_name()).into())])
            }
          }
          "textDocument/documentSymbol" => {
            if tool == ToolId::TypeScriptLanguageServer && empty_sem_c.load(Ordering::Relaxed) {
              JsonValue::Array(Vec::new())
            } else {
              JsonValue::Array(vec![obj([
                ("name", format!("sym_{}", tool.bin_name()).into()),
                ("kind", 12.into()),
                ("range", rng(0, 0, 0, 4)),
                ("selectionRange", rng(0, 0, 0, 4)),
              ])])
            }
          }
          "textDocument/codeAction" => {
            if let Some(pos) = txt.find("FIX_ME") {
              let p = u32::try_from(pos).unwrap_or(0);
              let ed = obj([("changes", obj([(u.as_str(), JsonValue::Array(vec![obj([("range", rng(0, p, 0, p + 6)), ("newText", format!("FIXED_{}", tool.bin_name()).into())])]))]))]);
              JsonValue::Array(vec![obj([("kind", "source.fixAll".into()), ("edit", ed)])])
            } else {
              JsonValue::Array(Vec::new())
            }
          }
          "textDocument/definition" | "textDocument/references" | "textDocument/formatting" => JsonValue::Array(Vec::new()),
          _ => JsonValue::Null,
        };
        let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
      }
    });

    let mut cfg = LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, subroot.to_path_buf());
    cfg.rpc_timeout = Duration::from_millis(80);
    Ok(LspServerHandle::from_io(cfg, ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
  });

  let tmp = Tmp::new("vfs-all")?;
  let ws = tmp.0.join("ws");
  fs::create_dir_all(ws.join("apps/trusted"))?;
  fs::create_dir_all(ws.join("apps/untrusted"))?;
  fs::write(ws.join("apps/trusted/tsconfig.json"), "{}\n")?;
  fs::write(ws.join("apps/untrusted/tsconfig.json"), "{}\n")?;
  fs::write(ws.join("apps/trusted/a.ts"), "export const a = 'FIX_ME';\n")?;
  fs::write(ws.join("apps/untrusted/b.ts"), "export const b = 'FIX_ME';\n")?;
  fs::write(ws.join("apps/untrusted/c.mjs"), "export const c = 1;\n")?;
  fs::write(ws.join("apps/untrusted/d.cjs"), "module.exports = 1;\n")?;
  fs::write(ws.join("apps/untrusted/k.toml"), "[pkg]\nname = \"k\"\n")?;
  fs::write(ws.join("apps/untrusted/App.svelte"), "<script>let s = 1;</script>\n")?;
  fs::write(ws.join("apps/untrusted/Page.astro"), "---\nconst p = 1;\n---\n")?;

  // 1. Mixed subroot trust: only apps/trusted is in TrustStore
  let kvor_dir = tmp.0.join("home/.kvor");
  fs::create_dir_all(&kvor_dir)?;
  let trusted_sub_c = kvor_core::strip_windows_verbatim_prefix(&fs::canonicalize(ws.join("apps/trusted"))?);
  kvor_core::write_store(&kvor_dir, &[trusted_sub_c.to_str().ok_or("utf8")?.to_owned()])?;

  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
    .with_tool_filter(ToolFilter::all())
    .with_trust_store_dir(kvor_dir);

  // Untrusted subroot b.ts across all 5 ops -> Biome runs, TSLS is untrusted_skipped
  let (d_ut, _) = sess.get_diagnostics(Some(Path::new("apps/untrusted/b.ts")))?;
  assert_eq!((d_ut.checked_files, d_ut.skipped_files), (1, 0));
  assert_eq!(d_ut.skipped_untrusted, vec!["typescript-language-server"]);
  assert_eq!(d_ut.server_status, vec![
    ServerStatus { tool: "biome", state: ServerState::Ready },
    ServerStatus { tool: "typescript-language-server", state: ServerState::UntrustedSkipped },
  ]);

  let sym_ut = sess.inspect_symbol(Path::new("apps/untrusted/b.ts"), OneBasedLine::new(1).ok_or("l1")?, Some("b"), 0, None, false, 5, None)?;
  assert_eq!(sym_ut.hover.as_deref(), Some("hover:biome"));
  assert_eq!(sym_ut.skipped_untrusted, vec!["typescript-language-server"]);

  let out_ut = sess.file_outline_with(Path::new("apps/untrusted/b.ts"), 10, CallOptions::default())?;
  assert!(out_ut.outline_supported && out_ut.symbols[0].name == "sym_biome");
  assert_eq!(out_ut.skipped_untrusted, vec!["typescript-language-server"]);

  let fix_ut = sess.apply_safe_fixes(Path::new("apps/untrusted/b.ts"), true)?;
  assert!(fix_ut.changed && fs::read_to_string(ws.join("apps/untrusted/b.ts"))?.contains("FIXED_biome"));
  assert_eq!(fix_ut.skipped_untrusted, vec!["typescript-language-server"]);

  let ve_ut = sess.validate_edit(Path::new("apps/untrusted/c.mjs"), None, Some("export const c = 2;\n"), true, false)?;
  assert!(ve_ut.clean && ve_ut.committed && ve_ut.validated_by == vec!["biome"]);
  assert_eq!(ve_ut.skipped_untrusted, vec!["typescript-language-server"]);

  // Multi-file [d.cjs, App.svelte] in untrusted subroot MUST refuse commit and leave d.cjs untouched
  let mve_blocked = sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("apps/untrusted/d.cjs"), edits: None, full_content: Some("module.exports = 2;\n".into()) },
    FileEditRequest { file: PathBuf::from("apps/untrusted/App.svelte"), edits: None, full_content: Some("<script>let s = 2;</script>\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(!mve_blocked.clean && !mve_blocked.committed && mve_blocked.skipped_untrusted.contains(&"svelteserver"));
  assert_eq!(fs::read_to_string(ws.join("apps/untrusted/d.cjs"))?, "module.exports = 1;\n");

  // Multi-file [d.cjs, k.toml] in untrusted subroot commits atomically
  let mve_ok = sess.validate_edits_with(&[
    FileEditRequest { file: PathBuf::from("apps/untrusted/d.cjs"), edits: None, full_content: Some("module.exports = 3;\n".into()) },
    FileEditRequest { file: PathBuf::from("apps/untrusted/k.toml"), edits: None, full_content: Some("[pkg]\nname = \"ok\"\n".into()) },
  ], true, false, CallOptions::default())?;
  assert!(mve_ok.clean && mve_ok.committed && mve_ok.validated_by == vec!["biome", "taplo"]);

  // Verify TSLS NEVER spawned for apps/untrusted!
  assert!(!lk(&spawn_log).iter().any(|(t, sr)| *t == ToolId::TypeScriptLanguageServer && sr.ends_with("untrusted")));

  // 2. Trusted subroot apps/trusted/a.ts: semantic[0]=TSLS, fallback to Biome on empty/err; fixer[0]=Biome, fallback to TSLS on err
  let out_tr = sess.file_outline_with(Path::new("apps/trusted/a.ts"), 10, CallOptions::default())?;
  assert_eq!(out_tr.symbols[0].name, "sym_typescript-language-server");

  ts_empty_sem.store(true, Ordering::Relaxed);
  let out_fb = sess.file_outline_with(Path::new("apps/trusted/a.ts"), 10, CallOptions::default())?;
  assert_eq!(out_fb.symbols[0].name, "sym_biome");
  let sym_fb = sess.inspect_symbol(Path::new("apps/trusted/a.ts"), OneBasedLine::new(1).ok_or("l1")?, Some("a"), 0, None, false, 5, None)?;
  assert_eq!(sym_fb.hover.as_deref(), Some("hover:biome"));
  ts_empty_sem.store(false, Ordering::Relaxed);

  biome_fix_fail.store(true, Ordering::Relaxed);
  let fix_fb = sess.apply_safe_fixes(Path::new("apps/trusted/a.ts"), false)?;
  assert!(fix_fb.changed && fs::read_to_string(ws.join("apps/trusted/a.ts"))?.contains("FIXED_typescript-language-server"));
  assert!(fix_fb.server_status.iter().any(|s| s.tool == "biome" && s.state == ServerState::Degraded));
  biome_fix_fail.store(false, Ordering::Relaxed);

  // TSLS crash during validate_edit -> degraded=true, committed=false, disk untouched!
  let before_a = fs::read_to_string(ws.join("apps/trusted/a.ts"))?;
  ts_fail.store(true, Ordering::Relaxed);
  let ve_deg = sess.validate_edit(Path::new("apps/trusted/a.ts"), None, Some("export const a = 'CRASH_TS';\n"), true, false)?;
  ts_fail.store(false, Ordering::Relaxed);
  assert!(ve_deg.degraded && !ve_deg.clean && !ve_deg.committed);
  assert_eq!(fs::read_to_string(ws.join("apps/trusted/a.ts"))?, before_a);
  sess.shutdown();

  // 3. Background indexing (Node LSP Indexing vs Biome/Taplo Ready) + weighted pool cap <= 2
  node_indexing.store(true, Ordering::Relaxed);
  let idx_sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
    .with_max_lsp_procs(2)
    .with_tool_filter(ToolFilter::all())
    .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
  let (rep_idx, _) = idx_sess.get_diagnostics_with(
    Some(&[PathBuf::from("apps/trusted/a.ts"), PathBuf::from("apps/untrusted/App.svelte"), PathBuf::from("apps/untrusted/Page.astro"), PathBuf::from("apps/untrusted/k.toml")]),
    None,
    CallOptions { workspace: None, wait_ready_ms: Some(0) },
  )?;
  assert!(idx_sess.active_server_count() <= 2);
  assert!(rep_idx.server_status.iter().any(|s| s.tool == "biome" && s.state == ServerState::Ready));
  assert!(rep_idx.server_status.iter().any(|s| s.tool == "taplo" && s.state == ServerState::Ready));
  assert!(rep_idx.server_status.iter().any(|s| s.tool == "typescript-language-server" && s.state == ServerState::Indexing));
  assert!(rep_idx.server_status.iter().any(|s| s.tool == "svelteserver" && s.state == ServerState::Indexing));
  assert!(rep_idx.server_status.iter().any(|s| s.tool == "astro-ls" && s.state == ServerState::Indexing));
  idx_sess.shutdown();
  let _ = KvorError::ReadOnly;
  Ok(())
}

#[cfg(windows)]
fn win_short_path(target: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
  let dir = if target.is_dir() { target } else { target.parent().ok_or("no parent")? };
  let arg = if target.is_dir() { Path::new(".") } else { Path::new(target.file_name().ok_or("no file name")?) };
  let out = Command::new("cmd")
    .args(["/C", "for", "%I", "in"])
    .arg(format!("({})", arg.display()))
    .args(["do", "@echo", "%~sI"])
    .current_dir(dir)
    .output()?;
  if !out.status.success() {
    return Err(format!("cmd short-path failed: {}", String::from_utf8_lossy(&out.stderr)).into());
  }
  Ok(PathBuf::from(String::from_utf8(out.stdout)?.trim()))
}

#[cfg(windows)]
#[test]
#[allow(clippy::too_many_lines)]
fn windows_8_3_short_path_junction_and_secret_confinement() -> TestResult {
  use kvor_core::{PathError, ValidatedWorkspacePath, strip_windows_verbatim_prefix};

  let tmp = Tmp::new("win83")?;
  let root = tmp.0.join("kvor long confinement base");
  let ws = root.join("very long project workspace");
  let sibling = root.join("very long project workspace evil");
  let outside = root.join("outside secret folder");
  let gone = root.join("deleted dir target");

  fs::create_dir_all(ws.join("sub dir with spaces"))?;
  fs::create_dir_all(ws.join(".git"))?;
  fs::create_dir_all(ws.join(".docker"))?;
  fs::create_dir_all(&sibling)?;
  fs::create_dir_all(outside.join("sub"))?;
  fs::create_dir_all(&gone)?;

  fs::write(ws.join("ok.ts"), "export const ok = 1;\n")?;
  fs::write(ws.join("sub dir with spaces/inner.ts"), "export const x = 2;\n")?;
  fs::write(ws.join(".env"), "SECRET=1\n")?;
  fs::write(ws.join(".env.production"), "PROD=1\n")?;
  fs::write(ws.join("credentials.json"), "{}\n")?;
  fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n")?;
  fs::write(ws.join(".docker/config.json"), "{}\n")?;
  fs::write(sibling.join("ok.ts"), "export const evil = 1;\n")?;
  fs::write(outside.join("secret.json"), "{}\n")?;

  let junc_out = ws.join("junc_out");
  let junc_dangling = ws.join("junc_dangling");
  let junc_git = ws.join("junc_git");
  let has_junc_out = make_dir_link(&outside, &junc_out);
  let has_junc_dangling = make_dir_link(&gone, &junc_dangling);
  let has_junc_git = make_dir_link(&ws.join(".git"), &junc_git);
  fs::remove_dir_all(&gone)?;

  let short_ws = win_short_path(&ws)?;
  let ws_canon = strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?);
  let res: TestResult = (|| {
    if short_ws == ws_canon {
      return Ok(());
    }
    let short_sib = win_short_path(&sibling)?;
    let short_creds = win_short_path(&ws.join("credentials.json"))?;
    let short_env_prod = win_short_path(&ws.join(".env.production"))?;
    let short_docker = win_short_path(&ws.join(".docker"))?;

    let al = AllowedRoots::new([&ws_canon])?;
    assert_eq!(al.validate_workspace_dir(&short_ws)?, ws_canon);
    assert!(al.validate_workspace_dir(&short_ws.join("sub dir with spaces")).is_ok());
    assert!(matches!(al.validate_workspace_dir(&short_ws.join(".env")), Err(PathError::DeniedSecretPath(_))));
    assert!(matches!(al.validate_workspace_dir(&short_sib), Err(PathError::OutsideAllowedRoots(_))));

    assert_eq!(al.longest_matching_root(&short_ws.join("sub dir with spaces/missing.ts")), Some(ws_canon.clone()));
    assert_eq!(al.longest_matching_root(&PathBuf::from(format!(r"\\?\{}", short_ws.join("ok.ts").display()))), Some(ws_canon.clone()));
    assert_eq!(al.longest_matching_root(&short_sib.join("ok.ts")), None);

    assert!(ValidatedWorkspacePath::resolve(&al, &short_ws, &short_ws.join("ok.ts")).is_ok());
    for sec in [short_ws.join(".env"), short_creds, short_env_prod, short_docker.join("config.json")] {
      assert!(matches!(ValidatedWorkspacePath::resolve(&al, &short_ws, &sec), Err(PathError::DeniedSecretPath(_))), "allowed secret `{}`", sec.display());
    }
    for esc in [
      short_ws.join("../very long project workspace evil/ok.ts"),
      short_ws.join("../very long project workspace evil/missing.ts"),
    ] {
      assert!(matches!(ValidatedWorkspacePath::resolve(&al, &short_ws, &esc), Err(PathError::OutsideWorkspace(_))), "accepted escape `{}`", esc.display());
      assert!(matches!(ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &esc), Err(PathError::OutsideWorkspace(_))), "allow_missing accepted `{}`", esc.display());
    }
    if has_junc_out {
      assert!(matches!(al.validate_workspace_dir(&short_ws.join("junc_out")), Err(PathError::OutsideAllowedRoots(_))));
      assert!(matches!(al.validate_workspace_dir(&short_ws.join("junc_out/sub")), Err(PathError::OutsideAllowedRoots(_))));
      assert_eq!(al.longest_matching_root(&short_ws.join("junc_out/secret.json")), None);
      assert_eq!(al.longest_matching_root(&short_ws.join("junc_out/sub/missing.json")), None);
      for esc in [
        short_ws.join("junc_out/secret.json"),
        short_ws.join("junc_out/missing.json"),
        short_ws.join("junc_out/sub/missing.json"),
        short_ws.join("junc_out/../../outside secret folder/secret.json"),
      ] {
        assert!(matches!(ValidatedWorkspacePath::resolve(&al, &short_ws, &esc), Err(PathError::OutsideWorkspace(_))), "accepted escape `{}`", esc.display());
        assert!(matches!(ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &esc), Err(PathError::OutsideWorkspace(_))), "allow_missing accepted `{}`", esc.display());
      }
    }
    if has_junc_dangling {
      assert!(matches!(al.validate_workspace_dir(&short_ws.join("junc_dangling")), Err(PathError::OutsideAllowedRoots(_))));
      assert_eq!(al.longest_matching_root(&short_ws.join("junc_dangling/missing.json")), None);
      let esc = short_ws.join("junc_dangling/missing.json");
      assert!(matches!(ValidatedWorkspacePath::resolve(&al, &short_ws, &esc), Err(PathError::OutsideWorkspace(_))));
      assert!(matches!(ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &esc), Err(PathError::OutsideWorkspace(_))));
    }
    if has_junc_git {
      assert!(matches!(ValidatedWorkspacePath::resolve(&al, &short_ws, &short_ws.join("junc_git/HEAD")), Err(PathError::DeniedSecretPath(_))));
      assert!(matches!(ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &short_ws.join("junc_git/new.json")), Err(PathError::OutsideWorkspace(_))));
    }
    assert!(matches!(ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &short_docker.join("new.json")), Err(PathError::DeniedSecretPath(_))));
    let (new_vp, exists) = ValidatedWorkspacePath::resolve_allow_missing(&al, &ws_canon, &short_ws.join("sub dir with spaces/brand_new/file.ts"))?;
    assert!(!exists && new_vp.canonical().starts_with(&ws_canon));
    Ok(())
  })();
  let _ = fs::remove_dir(&junc_out);
  let _ = fs::remove_dir(&junc_dangling);
  let _ = fs::remove_dir(&junc_git);
  res
}

#[cfg(windows)]
#[test]
fn windows_8_3_short_path_vfs_session_confinement() -> TestResult {
  use kvor_core::{PathError, strip_windows_verbatim_prefix};

  let tmp = Tmp::new("win83vfs")?;
  let root = tmp.0.join("vfs long parent dir");
  let ws = root.join("vfs very long workspace");
  let outside = root.join("outside sibling secret");
  fs::create_dir_all(ws.join("sub dir with spaces"))?;
  fs::create_dir_all(&outside)?;
  fs::write(ws.join("ok.ts"), "export const a = 1;\n")?;
  fs::write(ws.join("sub dir with spaces/b.ts"), "export const b = 2;\n")?;
  fs::write(ws.join(".env"), "TOKEN=secret\n")?;
  fs::write(outside.join("secret.ts"), "export const s = 3;\n")?;
  let junc = ws.join("junc_out");
  let has_junc = make_dir_link(&outside, &junc);

  let short_ws = win_short_path(&ws)?;
  let ws_canon = strip_windows_verbatim_prefix(&fs::canonicalize(&ws)?);
  if short_ws == ws_canon {
    let _ = fs::remove_dir(&junc);
    return Ok(());
  }
  let spawner: Arc<CustomSpawner> = Arc::new(|_, subroot, _| Err(KvorError::Io(subroot.to_path_buf(), io::Error::other("no spawn"))));
  let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&ws_canon])?, &short_ws, spawner, 1 << 20)?;

  let res: TestResult = (|| {
    let ok_a = short_ws.join("ok.ts");
    let ok_b = ws_canon.join("sub dir with spaces/b.ts");
    assert_eq!(sess.resolve_call_workspace(Some(&short_ws), &[&ok_a, &ok_b])?, ws_canon);
    assert_eq!(sess.resolve_call_workspace(None, &[&ok_a, &ok_b])?, ws_canon);

    let out_ex = short_ws.join("../outside sibling secret/secret.ts");
    let out_mi = short_ws.join("../outside sibling secret/missing.ts");
    assert!(matches!(sess.resolve_call_workspace(Some(&short_ws), &[&out_ex]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
    assert!(matches!(sess.resolve_call_workspace(Some(&short_ws), &[&out_mi]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
    assert!(matches!(sess.resolve_call_workspace(None, &[&out_ex]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));
    assert!(matches!(sess.resolve_call_workspace(None, &[&out_mi]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));

    let env_p = short_ws.join(".env");
    let opts = CallOptions { workspace: Some(&short_ws), wait_ready_ms: None };
    assert!(matches!(sess.get_diagnostics_with(Some(std::slice::from_ref(&env_p)), None, opts), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
    assert!(matches!(sess.get_diagnostics_with(Some(std::slice::from_ref(&env_p)), None, CallOptions::default()), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
    assert!(matches!(sess.file_outline_with(&env_p, 10, opts), Err(KvorError::Path(PathError::DeniedSecretPath(_)))));
    assert!(matches!(
      sess.validate_edit_with(&out_mi, None, Some("x"), true, false, opts),
      Err(KvorError::Path(PathError::OutsideWorkspace(_)))
    ));

    if has_junc {
      let j_ex = short_ws.join("junc_out/secret.ts");
      let j_mi = short_ws.join("junc_out/missing.ts");
      assert!(matches!(sess.resolve_call_workspace(Some(&short_ws), &[&j_ex]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
      assert!(matches!(sess.resolve_call_workspace(Some(&short_ws), &[&j_mi]), Err(KvorError::Path(PathError::OutsideWorkspace(_)))));
      assert!(matches!(sess.resolve_call_workspace(None, &[&j_ex]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));
      assert!(matches!(sess.resolve_call_workspace(None, &[&j_mi]), Err(KvorError::Path(PathError::OutsideAllowedRoots(_)))));
      assert!(matches!(
        sess.validate_edit_with(&j_mi, None, Some("x"), true, false, opts),
        Err(KvorError::Path(PathError::OutsideWorkspace(_)))
      ));
    }
    Ok(())
  })();
  sess.shutdown();
  let _ = fs::remove_dir(&junc);
  res
}
