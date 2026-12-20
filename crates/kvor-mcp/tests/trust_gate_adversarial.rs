#![forbid(unsafe_code)]
//! ADR 0003 §3.5 workspace trust gate: adversarial QA through the real MCP tool surface
//! (`dispatch_tool_call`) with a recording `CustomSpawner`, real temp trees and on-disk trust stores.

use kvor_core::{
    AllowedRoots, CustomSpawner, MAX_TRUST_HINT_BYTES, MAX_TRUST_ROOTS, MAX_TRUST_STORE_BYTES,
    ResolvedTool, StatsStore, TRUST_STORE_FILE_NAME, ToolId, ToolSource, TrustPolicy, TrustRoot,
    WorkspaceSession, load_store, strip_windows_verbatim_prefix, write_store,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_ok, to_json_string};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, SCRUB_ENV};
use kvor_mcp::{dispatch_tool_call, tools_list_result};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type SpawnLog = Arc<Mutex<Vec<(ToolId, PathBuf)>>>;

static SEQ: AtomicUsize = AtomicUsize::new(1);
const ENV_CHILD: &str = "KVOR_QA_SPAWN_ENV_CHILD";
const GATED: [&str; 1] = ["rust-analyzer"];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> io::Result<Self> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "qa-trust-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn line_range(line: u32) -> JsonValue {
    obj([
        ("start", obj([("line", line.into()), ("character", 0.into())])),
        ("end", obj([("line", line.into()), ("character", 3.into())])),
    ])
}

fn serve_mock(rx: Receiver<Vec<u8>>, tx: SyncSender<Vec<u8>>) {
    let mut reader = BufReader::new(ChR(rx, Cursor::new(Vec::new())));
    let mut writer = BufWriter::new(ChW(tx));
    let (mut rb, mut wb) = (Vec::new(), Vec::new());
    let mut docs: BTreeMap<String, String> = BTreeMap::new();
    while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut rb) {
        let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let params = msg.get("params");
        let uri = params
            .and_then(|p| p.get("textDocument"))
            .and_then(|d| d.get("uri"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let text = params
            .and_then(|p| {
                p.get("textDocument").and_then(|d| d.get("text")).or_else(|| {
                    p.get("contentChanges")
                        .and_then(JsonValue::as_array)
                        .and_then(|a| a.first())
                        .and_then(|c| c.get("text"))
                })
            })
            .and_then(JsonValue::as_str);
        if let Some(body) = text {
            docs.insert(uri.clone(), body.to_owned());
        }
        let Some(id) = msg.get("id").cloned() else { continue };
        let cur = docs.get(&uri).cloned().unwrap_or_default();
        let result = match method.as_str() {
            "initialize" => parse_json(
                r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
            )
            .unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => {
                let items = cur
                    .lines()
                    .enumerate()
                    .filter(|(_, l)| l.contains("BAD"))
                    .map(|(i, _)| {
                        obj([
                            ("range", line_range(u32::try_from(i).unwrap_or(0))),
                            ("severity", 1.into()),
                            ("code", "E1".into()),
                            ("message", "bad".into()),
                        ])
                    })
                    .collect();
                obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
            }
            "workspace/diagnostic" => obj([("items", JsonValue::Array(Vec::new()))]),
            "textDocument/hover" => obj([("contents", "mock-hover".into())]),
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
        let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, result), &mut wb);
    }
}

/// Records every `(tool, subroot)` that reaches the spawner, gated or not, and serves a mock LSP for all.
fn recording_spawner(log: SpawnLog) -> Arc<CustomSpawner> {
    Arc::new(move |tool, subroot, root_uri| {
        lock(&log).push((tool, subroot.to_path_buf()));
        let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(128), mpsc::sync_channel(128));
        thread::spawn(move || serve_mock(c2s_rx, s2c_tx));
        Ok(LspServerHandle::from_io(
            LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock-lsp"), Vec::new(), root_uri, subroot.to_path_buf()),
            ChR(s2c_rx, Cursor::new(Vec::new())),
            ChW(c2s_tx),
        )?)
    })
}

fn gated_spawns(log: &SpawnLog) -> Vec<(ToolId, PathBuf)> {
    lock(log).iter().filter(|(t, _)| t.executes_repo_code()).cloned().collect()
}

fn spawned(log: &SpawnLog, tool: ToolId) -> usize {
    lock(log).iter().filter(|(t, _)| *t == tool).count()
}

fn canon(p: &Path) -> io::Result<PathBuf> {
    Ok(strip_windows_verbatim_prefix(&fs::canonicalize(p)?))
}

fn path_str(p: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(p.to_str().ok_or("non-utf8 path")?.to_owned())
}

fn session(
    allowed: &[&Path],
    ws: &Path,
    log: &SpawnLog,
    kvor_dir: &Path,
    stats: &Path,
) -> Result<WorkspaceSession, Box<dyn std::error::Error>> {
    Ok(WorkspaceSession::with_spawner(
        AllowedRoots::new(allowed.iter().copied())?,
        ws,
        recording_spawner(Arc::clone(log)),
        8 << 20,
    )?
    .with_stats_store(StatsStore::new(stats.to_path_buf())?)
    .with_trust_store_dir(kvor_dir.to_path_buf()))
}

/// Dispatches one MCP `tools/call` and returns `(isError, parsed payload)`. `InvalidParams` becomes `Err`.
fn call(s: &WorkspaceSession, name: &str, args: JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
    let params = obj([("name", JsonValue::from(name)), ("arguments", args)]);
    let out = dispatch_tool_call(s, Some(&params)).map_err(|e| format!("InvalidParams({})", e.0))?;
    let text = out
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .ok_or("missing content[0].text")?;
    Ok((out.get("isError").and_then(JsonValue::as_bool).ok_or("missing isError")?, parse_json(text)?))
}

fn key_count(v: &JsonValue, key: &str) -> usize {
    match v {
        JsonValue::Object(fields) => fields.iter().filter(|(k, _)| k == key).count(),
        _ => 0,
    }
}

fn strings(v: &JsonValue, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(JsonValue::as_array)
        .map(|a| a.iter().filter_map(JsonValue::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn uint(v: &JsonValue, key: &str) -> Option<u64> {
    v.get(key).and_then(JsonValue::as_u64)
}

/// Exactly one `hint`, bounded, naming `kvor trust`, free of control/bidi characters.
fn assert_single_hint(v: &JsonValue, ctx: &str) {
    assert_eq!(key_count(v, "hint"), 1, "{ctx}: exactly one top-level hint expected: {}", to_json_string(v));
    let hint = v.get("hint").and_then(JsonValue::as_str).unwrap_or("");
    assert!(hint.contains("kvor trust"), "{ctx}: hint must name `kvor trust`: {hint}");
    assert!(hint.len() <= MAX_TRUST_HINT_BYTES, "{ctx}: hint exceeds {MAX_TRUST_HINT_BYTES} B: {}", hint.len());
    assert!(
        !hint.chars().any(|c| c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')),
        "{ctx}: hint carries control/bidi chars"
    );
}

fn write_rust_crate(dir: &Path, name: &str) -> io::Result<()> {
    fs::create_dir_all(dir.join("src"))?;
    fs::write(dir.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"))?;
    fs::write(dir.join("src/lib.rs"), "pub fn f() {}\n")
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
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

// ---------------------------------------------------------------------------------------------------------------
// (a) No spawn without trust
// ---------------------------------------------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn untrusted_mixed_workspace_never_reaches_spawner_for_gated_tools_and_returns_one_hint() -> TestResult {
    let tmp = TempDir::new("nospawn")?;
    let ws = tmp.0.join("ws");
    write_rust_crate(&ws, "qa_nospawn")?;
    fs::create_dir_all(ws.join("go"))?;
    fs::write(ws.join("go/go.mod"), "module example.com/qa\n\ngo 1.23\n")?;
    fs::write(ws.join("go/main.go"), "package main\nfunc BAD() {}\n")?;
    fs::create_dir_all(ws.join("py"))?;
    fs::write(ws.join("py/requirements.txt"), "pytest\n")?;
    fs::write(ws.join("py/a.py"), "import os\nBAD = 1\n")?;
    fs::write(ws.join("cfg.json"), "{\"ok\": true}\n")?;
    fs::create_dir_all(tmp.0.join("home"))?;
    let (kvor_dir, stats) = (tmp.0.join("home/.kvor"), tmp.0.join("stats"));
    let log: SpawnLog = Arc::default();
    let sess = session(&[&ws], &ws, &log, &kvor_dir, &stats)?;
    assert!(sess.trust_policy().store_roots().is_empty() && sess.trust_policy().cli_root().is_none());

    // Directory sweep: python/go/json/toml still run; rust-analyzer is skipped before any spawn.
    let (err, dir) = call(&sess, "get_diagnostics", obj([("min_severity", "hint".into())]))?;
    assert!(!err, "untrusted directory sweep must not be an error: {}", to_json_string(&dir));
    assert_eq!(strings(&dir, "skipped_untrusted"), GATED, "{}", to_json_string(&dir));
    assert_eq!(uint(&dir, "skipped_files"), Some(1), "{}", to_json_string(&dir));
    assert_eq!(uint(&dir, "checked_files"), Some(4), "python, go, json, and toml must all be checked: {}", to_json_string(&dir));
    assert!(uint(&dir, "error_count").is_some_and(|n| n >= 2), "ruff/ty and gopls mock BAD diagnostics must surface");
    assert_eq!(key_count(&dir, "degraded"), 0, "trust skips must never set degraded");
    assert_single_hint(&dir, "dir get_diagnostics");

    // Per-file: gated Rust file yields skipped (never tool_not_installed), each with exactly one hint.
    let (file, bin) = ("src/lib.rs", "rust-analyzer");
    let (err, rep) = call(&sess, "get_diagnostics", obj([("path", file.into())]))?;
    assert!(!err && key_count(&rep, "error") == 0, "{file}: {}", to_json_string(&rep));
    assert_eq!((uint(&rep, "checked_files"), uint(&rep, "skipped_files")), (Some(0), Some(1)), "{file}");
    assert_eq!(strings(&rep, "skipped_untrusted"), [bin], "{file}");
    assert_single_hint(&rep, file);

    let (err, fx) = call(&sess, "apply_safe_fixes", obj([("path", file.into())]))?;
    assert!(!err && fx.get("changed").and_then(JsonValue::as_bool) == Some(false), "{file}: {}", to_json_string(&fx));
    assert_eq!(strings(&fx, "skipped_untrusted"), [bin]);
    assert_single_hint(&fx, file);

    let (err, sym) = call(&sess, "inspect_symbol", obj([("file", file.into()), ("line", 1.into())]))?;
    assert!(!err, "{file}: inspect_symbol untrusted must not error: {}", to_json_string(&sym));
    assert!(matches!(sym.get("hover"), Some(JsonValue::Null)), "{file}: no server ran, hover must be null");
    assert_eq!(strings(&sym, "skipped_untrusted"), [bin]);
    assert_single_hint(&sym, file);

    // Python, Go, and JSON stay fully on and carry no trust noise.
    for ungated in ["py/a.py", "go/main.go", "cfg.json"] {
        let (err, rep) = call(&sess, "get_diagnostics", obj([("path", ungated.into())]))?;
        assert!(!err && key_count(&rep, "hint") == 0 && key_count(&rep, "skipped_untrusted") == 0, "{ungated}: {}", to_json_string(&rep));
        assert_eq!(uint(&rep, "checked_files"), Some(1), "{ungated}");
    }

    assert_eq!(gated_spawns(&log), Vec::new(), "gated servers must never reach the spawner while untrusted");
    assert!(
        spawned(&log, ToolId::Ruff) >= 1
            && spawned(&log, ToolId::Ty) >= 1
            && spawned(&log, ToolId::Gopls) >= 1
            && spawned(&log, ToolId::Tvek) >= 1
            && spawned(&log, ToolId::Taplo) >= 1,
        "ungated python/go/json/toml servers must still spawn: {:?}",
        lock(&log)
    );
    assert!(!kvor_dir.join(TRUST_STORE_FILE_NAME).exists(), "read-only gate must never create a store");
    sess.shutdown();
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn validate_edit_write_if_clean_on_gated_only_files_is_unvalidated_untrusted_and_never_writes() -> TestResult {
    let tmp = TempDir::new("unvalidated")?;
    let ws = tmp.0.join("ws");
    write_rust_crate(&ws, "qa_unvalidated")?;
    let sub_crate = ws.join("crates/sub");
    write_rust_crate(&sub_crate, "qa_sub")?;
    fs::write(sub_crate.join("src/lib.rs"), "pub fn sub_f() {}\n")?;
    fs::create_dir_all(ws.join("go"))?;
    fs::write(ws.join("go/go.mod"), "module example.com/sub\n\ngo 1.23\n")?;
    fs::write(ws.join("go/main.go"), "package main\nfunc ok() {}\n")?;
    fs::create_dir_all(tmp.0.join("home"))?;
    let (kvor_dir, stats) = (tmp.0.join("home/.kvor"), tmp.0.join("stats"));
    let log: SpawnLog = Arc::default();
    let sess = session(&[&ws], &ws, &log, &kvor_dir, &stats)?;

    let cases: [(&str, &str, &str, &str); 2] = [
        ("src/lib.rs", "f()", "g()", "rust-analyzer"),
        ("crates/sub/src/lib.rs", "sub_f()", "sub_g()", "rust-analyzer"),
    ];
    for (file, old, new, bin) in cases {
        let before = fs::read(ws.join(file))?;
        for cross_file in [false, true] {
            let args = obj([
                ("file", file.into()),
                ("edits", JsonValue::Array(vec![obj([("old_text", old.into()), ("new_text", new.into())])])),
                ("write_if_clean", true.into()),
                ("cross_file", cross_file.into()),
            ]);
            let (err, rep) = call(&sess, "validate_edit", args)?;
            let ctx = format!("{file} cross_file={cross_file}: {}", to_json_string(&rep));
            assert!(!err, "{ctx}");
            assert_eq!(rep.get("status").and_then(JsonValue::as_str), Some("unvalidated_untrusted"), "{ctx}");
            assert_eq!(rep.get("clean").and_then(JsonValue::as_bool), Some(false), "{ctx}");
            assert_eq!(rep.get("committed").and_then(JsonValue::as_bool), Some(false), "{ctx}");
            assert_eq!(key_count(&rep, "degraded"), 0, "{ctx}");
            assert!(strings(&rep, "validated_by").is_empty() && key_count(&rep, "validated_by") == 1, "{ctx}");
            assert_eq!(strings(&rep, "skipped_untrusted"), [bin], "{ctx}");
            assert_single_hint(&rep, &ctx);
            assert_eq!(fs::read(ws.join(file))?, before, "{ctx}: disk bytes must be untouched");
        }
    }

    // Brand-new gated file via full_content: never materialised on disk.
    for new_file in ["src/new_mod.rs", "crates/sub/src/fresh.rs", "deep/nested/dir/new.rs"] {
        let args = obj([("file", new_file.into()), ("full_content", "pub fn clean() {}\n".into()), ("write_if_clean", true.into())]);
        let (err, rep) = call(&sess, "validate_edit", args)?;
        assert!(!err && rep.get("status").and_then(JsonValue::as_str) == Some("unvalidated_untrusted"), "{new_file}: {}", to_json_string(&rep));
        assert!(!ws.join(new_file).exists(), "{new_file} must not be created");
    }
    assert!(!ws.join("deep").exists(), "no parent dirs may be created for an unvalidated edit");

    // Ungated Go file in the same untrusted workspace validates and commits cleanly.
    let go_args = obj([
        ("file", "go/main.go".into()),
        ("edits", JsonValue::Array(vec![obj([("old_text", "ok()".into()), ("new_text", "ok2()".into())])])),
        ("write_if_clean", true.into()),
    ]);
    let (err, go_rep) = call(&sess, "validate_edit", go_args)?;
    assert!(!err && go_rep.get("committed").and_then(JsonValue::as_bool) == Some(true), "gopls must commit while untrusted: {}", to_json_string(&go_rep));
    assert_eq!(fs::read_to_string(ws.join("go/main.go"))?, "package main\nfunc ok2() {}\n");

    // Repeat on the same URI: no lease leak (would surface as `busy`).
    for _ in 0..3 {
        let args = obj([("file", "src/lib.rs".into()), ("full_content", "pub fn h() {}\n".into()), ("write_if_clean", true.into())]);
        let (err, rep) = call(&sess, "validate_edit", args)?;
        assert!(!err && rep.get("committed").and_then(JsonValue::as_bool) == Some(false), "{}", to_json_string(&rep));
    }
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn f() {}\n");
    assert_eq!(gated_spawns(&log), Vec::new());
    sess.shutdown();

    // Positive control: the very same edit in a CLI-trusted session validates and commits through rust-analyzer.
    let trusted = WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, recording_spawner(Arc::clone(&log)), 8 << 20)?
        .with_stats_store(StatsStore::new(stats.clone())?)
        .with_trust_policy(TrustPolicy::for_cli_root(&ws)?);
    let args = obj([
        ("file", "src/lib.rs".into()),
        ("edits", JsonValue::Array(vec![obj([("old_text", "f()".into()), ("new_text", "g()".into())])])),
        ("write_if_clean", true.into()),
    ]);
    let (err, rep) = call(&trusted, "validate_edit", args)?;
    assert!(!err, "{}", to_json_string(&rep));
    assert_eq!(rep.get("committed").and_then(JsonValue::as_bool), Some(true), "{}", to_json_string(&rep));
    assert_eq!(key_count(&rep, "status") + key_count(&rep, "hint") + key_count(&rep, "skipped_untrusted"), 0);
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn g() {}\n");
    assert_eq!(spawned(&log, ToolId::RustAnalyzer), 1, "trusted session must spawn rust-analyzer exactly once");
    trusted.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// (b) Sibling-prefix rejection and store-entry tampering
// ---------------------------------------------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn trusting_repo_never_trusts_repo_evil_rep_or_tampered_store_entries() -> TestResult {
    let tmp = TempDir::new("sibling")?;
    let x = tmp.0.join("x");
    for (rel, name) in [("repo", "repo"), ("repo/sub", "sub"), ("repo-evil", "evil"), ("rep", "rep"), ("repo.evil", "dot")] {
        write_rust_crate(&x.join(rel), name)?;
    }
    fs::create_dir_all(tmp.0.join("home"))?;
    let (kvor_dir, stats) = (tmp.0.join("home/.kvor"), tmp.0.join("stats"));
    let repo = canon(&x.join("repo"))?;
    write_store(&kvor_dir, &[path_str(&repo)?])?;
    let log: SpawnLog = Arc::default();
    let sess = session(&[&x], &x, &log, &kvor_dir, &stats)?;
    assert_eq!(sess.trust_policy().store_roots().len(), 1);

    let (err, dir) = call(&sess, "get_diagnostics", JsonValue::Object(Vec::new()))?;
    assert!(!err, "{}", to_json_string(&dir));
    assert_eq!((uint(&dir, "checked_files"), uint(&dir, "skipped_files")), (Some(7), Some(3)), "{}", to_json_string(&dir));
    assert_eq!(strings(&dir, "skipped_untrusted"), ["rust-analyzer"]);
    assert_single_hint(&dir, "sibling sweep");
    let ra = gated_spawns(&log);
    assert_eq!(ra.len(), 2, "exactly repo and repo/sub: {ra:?}");
    assert!(ra.iter().all(|(t, sr)| *t == ToolId::RustAnalyzer && sr.starts_with(&repo)), "{ra:?}");
    for evil in ["repo-evil", "rep", "repo.evil"] {
        let evil_c = canon(&x.join(evil))?;
        assert!(!ra.iter().any(|(_, sr)| sr.starts_with(&evil_c)), "{evil} must never spawn: {ra:?}");
        let (err, rep) = call(&sess, "get_diagnostics", obj([("path", format!("{evil}/src/lib.rs").into())]))?;
        assert!(!err && uint(&rep, "skipped_files") == Some(1), "{evil}: {}", to_json_string(&rep));
    }
    sess.shutdown();

    // Policy-level: component-wise containment, verbatim + lowercase drive normalisation.
    let policy = TrustPolicy::load(Some(&kvor_dir), None);
    assert!(policy.is_trusted(&repo) && policy.is_trusted(&repo.join("sub")) && policy.is_trusted(&repo.join("a/b/c")));
    for evil in ["repo-evil", "rep", "repo.evil", "repo ", "repo\u{0}"] {
        assert!(!policy.is_trusted(&x.join(evil)) || evil.is_empty(), "{evil}");
    }
    assert!(!policy.is_trusted(&canon(&x)?), "parent of a trusted root is not trusted");
    if cfg!(windows) {
        let text = path_str(&repo)?;
        let lower_verbatim = format!(r"\\?\{}{}", text[..1].to_ascii_lowercase(), &text[1..]);
        assert!(policy.is_trusted(Path::new(&lower_verbatim)));
        assert!(policy.is_trusted(&Path::new(&lower_verbatim).join("sub")));
        let evil_verbatim = format!(r"\\?\{text}-evil");
        assert!(!policy.is_trusted(Path::new(&evil_verbatim)));
        // No case folding beyond the drive letter: any other case drift is untrusted (fail closed).
        assert!(!policy.is_trusted(Path::new(&text.to_ascii_uppercase())) || text == text.to_ascii_uppercase());
    }

    // Tampered store entries: each alone must yield zero roots (entries must canonicalise to exactly themselves).
    fs::create_dir_all(x.join("repo/.git"))?;
    let fs_root: PathBuf = repo.ancestors().last().map(Path::to_path_buf).ok_or("no fs root")?;
    let mut tampered: Vec<(String, String)> = vec![
        ("filesystem root".into(), path_str(&fs_root)?),
        (".git dir".into(), path_str(&repo.join(".git"))?),
        ("regular file".into(), path_str(&repo.join("Cargo.toml"))?),
        ("missing dir".into(), path_str(&repo.join("does-not-exist"))?),
        ("forward-slash spelling".into(), path_str(&repo)?.replace('\\', "/") + "/../repo"),
    ];
    if cfg!(windows) {
        let text = path_str(&repo)?;
        let upper_tail = format!("{}{}", &text[..3], text[3..].to_ascii_uppercase());
        if upper_tail != text {
            tampered.push(("case drift".into(), upper_tail));
        }
    }
    let alias = x.join("alias");
    if make_dir_link(&repo, &alias) {
        tampered.push(("junction/symlink alias".into(), path_str(&canon(&x)?.join("alias"))?));
    }
    for (label, entry) in tampered {
        let dir = tmp.0.join(format!("tamper-{}", SEQ.fetch_add(1, Ordering::Relaxed))).join(".kvor");
        fs::create_dir_all(&dir)?;
        let body = format!("{{\"version\":1,\"roots\":[{}]}}", to_json_string(&JsonValue::from(entry.as_str())));
        fs::write(dir.join(TRUST_STORE_FILE_NAME), body)?;
        let p = TrustPolicy::load(Some(&dir), None);
        assert!(p.store_roots().is_empty(), "{label}: entry {entry:?} must not become a trust root");
        assert!(!p.is_trusted(&repo) && !p.is_trusted(&canon(&x.join("repo-evil"))?), "{label}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// (c) Fail closed: symlinked / oversized / malformed stores
// ---------------------------------------------------------------------------------------------------------------

type StoreSetup = (&'static str, Box<dyn Fn(&Path) -> io::Result<bool>>);

#[test]
#[allow(clippy::too_many_lines)]
fn symlinked_oversized_and_malformed_trust_stores_fail_closed_end_to_end() -> TestResult {
    let tmp = TempDir::new("failclosed")?;
    let ws = tmp.0.join("ws");
    write_rust_crate(&ws, "qa_failclosed")?;
    let ws_c = canon(&ws)?;
    let root_json = to_json_string(&JsonValue::from(path_str(&ws_c)?.as_str()));
    let valid = format!("{{\"version\":1,\"roots\":[{root_json}]}}");
    let padded = |total: usize| -> Vec<u8> {
        // Whitespace inside the object keeps it valid JSON at any size.
        let head = format!("{{\"version\":1,\"roots\":[{root_json}]");
        let mut v = head.into_bytes();
        v.resize(total.saturating_sub(1), b' ');
        v.push(b'}');
        v
    };
    let cap = usize::try_from(MAX_TRUST_STORE_BYTES)?;

    let mut bad: Vec<StoreSetup> = Vec::new();
    let store_of = |d: &Path| d.join(TRUST_STORE_FILE_NAME);
    {
        let p = padded(cap + 1);
        bad.push(("64KiB+1 padded valid", Box::new(move |d| fs::write(d.join(TRUST_STORE_FILE_NAME), &p).map(|()| true))));
    }
    {
        let p = padded(cap * 4);
        bad.push(("256KiB padded valid", Box::new(move |d| fs::write(d.join(TRUST_STORE_FILE_NAME), &p).map(|()| true))));
    }
    for (label, body) in [
        ("version 2", format!("{{\"version\":2,\"roots\":[{root_json}]}}")),
        ("version string", format!("{{\"version\":\"1\",\"roots\":[{root_json}]}}")),
        ("missing version", format!("{{\"roots\":[{root_json}]}}")),
        ("roots not array", format!("{{\"version\":1,\"roots\":{root_json}}}")),
        ("root not string", "{\"version\":1,\"roots\":[1]}".to_owned()),
        ("top-level array", format!("[{root_json}]")),
        ("garbage", "not json at all".to_owned()),
        ("truncated", valid[..valid.len() - 2].to_owned()),
        ("depth 65", format!("{}{}", "[".repeat(65), "]".repeat(65))),
        ("NUL in root", format!("{{\"version\":1,\"roots\":[{root_json},\"{}\\u0000\"]}}", path_str(&ws_c)?.replace('\\', "\\\\"))),
        ("relative root", format!("{{\"version\":1,\"roots\":[{root_json},\"relative/dir\"]}}")),
        ("dotdot root", format!("{{\"version\":1,\"roots\":[{}]}}", to_json_string(&JsonValue::from(format!("{}/../ws", ws_c.display()).as_str())))),
        ("257 roots", format!("{{\"version\":1,\"roots\":[{}]}}", vec![root_json.as_str(); MAX_TRUST_ROOTS + 1].join(","))),
    ] {
        let body = body.clone();
        bad.push((label, Box::new(move |d| fs::write(d.join(TRUST_STORE_FILE_NAME), body.as_bytes()).map(|()| true))));
    }
    {
        let mut utf16 = vec![0xFF_u8, 0xFE];
        utf16.extend(valid.encode_utf16().flat_map(u16::to_le_bytes));
        bad.push(("UTF-16LE with BOM", Box::new(move |d| fs::write(d.join(TRUST_STORE_FILE_NAME), &utf16).map(|()| true))));
    }
    bad.push(("store is a directory", Box::new(|d| fs::create_dir_all(d.join(TRUST_STORE_FILE_NAME).join("x")).map(|()| true))));
    {
        let valid = valid.clone();
        let outside = tmp.0.join("outside-store.json");
        bad.push((
            "symlinked store file",
            Box::new(move |d| {
                fs::write(&outside, &valid)?;
                Ok(make_file_link(&outside, &d.join(TRUST_STORE_FILE_NAME)))
            }),
        ));
    }

    let log: SpawnLog = Arc::default();
    let stats = tmp.0.join("stats");
    let mut exercised = 0usize;
    for (idx, (label, setup)) in bad.iter().enumerate() {
        let kvor_dir = tmp.0.join(format!("h{idx}")).join(".kvor");
        fs::create_dir_all(&kvor_dir)?;
        if !setup(&kvor_dir)? {
            eprintln!("skip `{label}`: symlink creation denied on this host");
            continue;
        }
        exercised += 1;
        assert!(load_store(&kvor_dir).is_err(), "{label}: strict read must reject");
        assert!(TrustPolicy::load(Some(&kvor_dir), None).store_roots().is_empty(), "{label}: must fail closed");
        let before = fs::symlink_metadata(store_of(&kvor_dir)).ok().map(|m| m.len());
        let sess = session(&[&ws], &ws, &log, &kvor_dir, &stats)?;
        let (err, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
        assert!(!err && uint(&rep, "skipped_files") == Some(1), "{label}: {}", to_json_string(&rep));
        assert_single_hint(&rep, label);
        sess.shutdown();
        assert_eq!(fs::symlink_metadata(store_of(&kvor_dir)).ok().map(|m| m.len()), before, "{label}: never rewritten");
    }
    assert!(exercised >= bad.len() - 1, "only the privilege-dependent symlink case may be skipped");

    // Symlinked/junctioned ~/.kvor holding a perfectly valid store.
    let real_state = tmp.0.join("real-state");
    fs::create_dir_all(&real_state)?;
    fs::write(real_state.join(TRUST_STORE_FILE_NAME), &valid)?;
    let linked_home = tmp.0.join("linked-home");
    fs::create_dir_all(&linked_home)?;
    let linked_kvor = linked_home.join(".kvor");
    if make_dir_link(&real_state, &linked_kvor) {
        assert!(load_store(&linked_kvor).is_err());
        let sess = session(&[&ws], &ws, &log, &linked_kvor, &stats)?;
        let (_, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
        assert_eq!(uint(&rep, "skipped_files"), Some(1), "junctioned ~/.kvor must fail closed: {}", to_json_string(&rep));
        sess.shutdown();
    } else {
        eprintln!("skip junctioned ~/.kvor: link creation denied");
    }
    assert_eq!(gated_spawns(&log), Vec::new(), "no rejected store may ever let a gated server spawn");

    // Boundary: exactly 64 KiB (and one byte less) are accepted and do trust the workspace.
    for size in [cap, cap - 1] {
        let kvor_dir = tmp.0.join(format!("ok{size}")).join(".kvor");
        fs::create_dir_all(&kvor_dir)?;
        fs::write(kvor_dir.join(TRUST_STORE_FILE_NAME), padded(size))?;
        assert_eq!(fs::metadata(kvor_dir.join(TRUST_STORE_FILE_NAME))?.len(), size as u64);
        assert_eq!(load_store(&kvor_dir)?.len(), 1, "{size} B store must be accepted");
        let sess = session(&[&ws], &ws, &log, &kvor_dir, &stats)?;
        let (err, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
        assert!(!err && uint(&rep, "checked_files") == Some(1) && key_count(&rep, "hint") == 0, "{size}: {}", to_json_string(&rep));
        sess.shutdown();
    }
    assert!(spawned(&log, ToolId::RustAnalyzer) >= 1, "boundary stores must let rust-analyzer spawn");
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// (d) MCP surface cannot create, widen or persist trust
// ---------------------------------------------------------------------------------------------------------------

fn collect_property_names(v: &JsonValue, out: &mut Vec<String>) {
    match v {
        JsonValue::Object(fields) => {
            for (k, val) in fields {
                if k == "properties"
                    && let JsonValue::Object(props) = val
                {
                    out.extend(props.iter().map(|(name, _)| name.clone()));
                }
                collect_property_names(val, out);
            }
        }
        JsonValue::Array(items) => items.iter().for_each(|i| collect_property_names(i, out)),
        _ => {}
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_tools_and_arguments_cannot_mutate_trust_and_set_workspace_reloads_from_store() -> TestResult {
    let tmp = TempDir::new("mcp-mutate")?;
    let (a, b) = (tmp.0.join("a"), tmp.0.join("a-evil"));
    write_rust_crate(&a, "qa_a")?;
    write_rust_crate(&b, "qa_b")?;
    let (a_c, b_c) = (canon(&a)?, canon(&b)?);
    fs::create_dir_all(tmp.0.join("home"))?;
    let (kvor_dir, stats) = (tmp.0.join("home/.kvor"), tmp.0.join("stats"));
    write_store(&kvor_dir, &[])?;
    let store_file = kvor_dir.join(TRUST_STORE_FILE_NAME);
    let empty_store = fs::read(&store_file)?;

    // Schemas expose no trust knob anywhere.
    let list = tools_list_result();
    let tools = list.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
    assert_eq!(tools.len(), 7);
    let mut names = Vec::new();
    collect_property_names(&list, &mut names);
    for t in tools {
        names.push(t.get("name").and_then(JsonValue::as_str).unwrap_or("").to_owned());
    }
    assert!(!names.is_empty() && !names.iter().any(|n| n.to_ascii_lowercase().contains("trust")), "{names:?}");

    let log: SpawnLog = Arc::default();
    let sess = session(&[&a, &b], &a, &log, &kvor_dir, &stats)?;
    let (_, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(uint(&rep, "skipped_files"), Some(1));

    // Unknown trust-ish tools and smuggled trust arguments are all rejected as InvalidParams.
    for name in ["trust", "kvor_trust", "trust_workspace", "set_trust", "add_trusted_root", "TRUST", "set_workspace "] {
        let res = dispatch_tool_call(&sess, Some(&obj([("name", JsonValue::from(name)), ("arguments", obj([("path", path_str(&a)?.into())]))])));
        assert!(res.is_err(), "tool `{name}` must not exist");
    }
    let a_s = path_str(&a)?;
    let bases: [(&str, Vec<(&str, JsonValue)>); 5] = [
        ("set_workspace", vec![("path", a_s.as_str().into())]),
        ("get_diagnostics", vec![]),
        ("apply_safe_fixes", vec![("path", "src/lib.rs".into())]),
        ("inspect_symbol", vec![("file", "src/lib.rs".into()), ("line", 1.into())]),
        ("validate_edit", vec![("file", "src/lib.rs".into()), ("full_content", "pub fn z() {}\n".into()), ("write_if_clean", true.into())]),
    ];
    for (tool, base) in &bases {
        for (extra, val) in [
            ("trust", JsonValue::from(true)),
            ("trusted", JsonValue::from(true)),
            ("trust_workspace", JsonValue::from(true)),
            ("trustWorkspace", JsonValue::from(true)),
            ("trusted_roots", JsonValue::Array(vec![a_s.as_str().into()])),
            ("allowed_root", a_s.as_str().into()),
            ("workspace_trust", "always".into()),
        ] {
            let mut fields: Vec<(String, JsonValue)> = base.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
            fields.push((extra.to_owned(), val));
            let params = obj([("name", JsonValue::from(*tool)), ("arguments", JsonValue::Object(fields))]);
            assert!(dispatch_tool_call(&sess, Some(&params)).is_err(), "{tool} must reject extra `{extra}`");
        }
    }
    assert!(sess.trust_policy().store_roots().is_empty() && sess.trust_policy().cli_root().is_none());
    assert_eq!(fs::read(&store_file)?, empty_store, "no MCP call may touch the store");
    assert_eq!(gated_spawns(&log), Vec::new());
    assert_eq!(fs::read_to_string(a.join("src/lib.rs"))?, "pub fn f() {}\n");

    // A human runs `kvor trust a` out of band: the session picks it up only via set_workspace re-evaluation.
    write_store(&kvor_dir, &[path_str(&a_c)?])?;
    let trusted_store = fs::read(&store_file)?;
    let (err, sw) = call(&sess, "set_workspace", obj([("path", a_s.as_str().into())]))?;
    assert!(!err, "{}", to_json_string(&sw));
    assert_eq!(fs::read(&store_file)?, trusted_store, "set_workspace must leave store bytes identical");
    let (err, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert!(!err && uint(&rep, "checked_files") == Some(1) && key_count(&rep, "hint") == 0, "{}", to_json_string(&rep));
    assert_eq!(gated_spawns(&log), vec![(ToolId::RustAnalyzer, a_c.clone())]);

    // Switching to the sibling-prefix root stays untrusted.
    let (err, _) = call(&sess, "set_workspace", obj([("path", path_str(&b)?.into())]))?;
    assert!(!err);
    let (_, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(uint(&rep, "skipped_files"), Some(1), "a-evil must stay untrusted: {}", to_json_string(&rep));
    assert_single_hint(&rep, "a-evil after set_workspace");
    assert!(!gated_spawns(&log).iter().any(|(_, sr)| sr.starts_with(&b_c)));

    // Revocation while a gated server is pooled on the *same* workspace.
    call(&sess, "set_workspace", obj([("path", a_s.as_str().into())]))?;
    call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(sess.active_server_count(), 1, "rust-analyzer pooled for a");
    write_store(&kvor_dir, &[])?;
    call(&sess, "set_workspace", obj([("path", a_s.as_str().into())]))?;
    assert_eq!(sess.active_server_count(), 0, "revoked trust must shut down pooled gated servers");
    let (_, rep) = call(&sess, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(uint(&rep, "skipped_files"), Some(1), "{}", to_json_string(&rep));
    let ra_before = spawned(&log, ToolId::RustAnalyzer);
    sess.shutdown();

    // `--trust-workspace` semantics: CLI root survives store reloads, never widens to the sibling, never persists.
    let cli = session(&[&a, &b], &a, &log, &kvor_dir, &stats)?.with_cli_trust(TrustRoot::from_dir(&a)?);
    call(&cli, "set_workspace", obj([("path", path_str(&b)?.into())]))?;
    let (_, rep) = call(&cli, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(uint(&rep, "skipped_files"), Some(1), "CLI root a must not cover a-evil");
    call(&cli, "set_workspace", obj([("path", a_s.as_str().into())]))?;
    let (_, rep) = call(&cli, "get_diagnostics", obj([("path", "src/lib.rs".into())]))?;
    assert_eq!(uint(&rep, "checked_files"), Some(1), "CLI root must survive set_workspace reload");
    assert_eq!(spawned(&log, ToolId::RustAnalyzer), ra_before + 1);
    assert_eq!(load_store(&kvor_dir)?, Vec::<String>::new(), "--trust-workspace must never persist");
    cli.shutdown();
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn validate_edit_and_apply_safe_fixes_refuse_every_spelling_of_kvor_state_paths() -> TestResult {
    let tmp = TempDir::new("kvor-secret")?;
    // HOME itself is an allowed root and the active workspace (the worst case named by the ADR).
    let home = tmp.0.join("home");
    let proj = home.join("proj");
    write_rust_crate(&proj, "qa_proj")?;
    fs::write(home.join("notes.json"), "{\"ok\": 1}\n")?;
    let kvor_dir = home.join(".kvor");
    write_store(&kvor_dir, &[])?;
    let store = kvor_dir.join(TRUST_STORE_FILE_NAME);
    let original = fs::read(&store)?;
    let evil = format!("{{\"version\":1,\"roots\":[{}]}}\n", to_json_string(&JsonValue::from(path_str(&canon(&proj)?)?.as_str())));
    let log: SpawnLog = Arc::default();
    let sess = session(&[&home], &home, &log, &kvor_dir, &tmp.0.join("stats"))?;

    let abs_store = path_str(&store)?;
    let mut spellings: Vec<String> = vec![
        ".kvor/trusted-workspaces.json".into(),
        ".kvor\\trusted-workspaces.json".into(),
        ".KVOR/trusted-workspaces.json".into(),
        ".Kvor/trusted-workspaces.json".into(),
        "./.kvor/trusted-workspaces.json".into(),
        "proj/../.kvor/trusted-workspaces.json".into(),
        ".kvor/new-file.json".into(),
        ".kvor/trusted-workspaces.json.123.456.tmp".into(),
        ".kvor/bin/rust-analyzer.json".into(),
        abs_store.clone(),
    ];
    if cfg!(windows) {
        // Win32 strips trailing dots/spaces: these open the real `.kvor` directory.
        spellings.extend([".kvor./trusted-workspaces.json".into(), ".kvor /trusted-workspaces.json".into(), ".kvor../trusted-workspaces.json".into()]);
    }
    let alias = home.join("alias");
    if make_dir_link(&kvor_dir, &alias) {
        spellings.push("alias/trusted-workspaces.json".into());
        spellings.push("alias/brand-new.json".into());
    } else {
        eprintln!("skip junction alias into ~/.kvor: link creation denied");
    }

    for file in &spellings {
        let ctx = format!("validate_edit `{file}`");
        let args = obj([("file", file.as_str().into()), ("full_content", evil.as_str().into()), ("write_if_clean", true.into())]);
        match call(&sess, "validate_edit", args) {
            Ok((is_err, rep)) => {
                assert!(is_err, "{ctx}: must be refused: {}", to_json_string(&rep));
                assert_eq!(rep.get("error").and_then(JsonValue::as_str), Some("path_error"), "{ctx}: {}", to_json_string(&rep));
            }
            Err(e) => panic!("{ctx}: expected a domain path_error, got {e}"),
        }
        let edit_args = obj([
            ("file", file.as_str().into()),
            ("edits", JsonValue::Array(vec![obj([("old_text", "[]".into()), ("new_text", "[\"C:\\\\\"]".into())])])),
            ("write_if_clean", true.into()),
        ]);
        let (is_err, _) = call(&sess, "validate_edit", edit_args)?;
        assert!(is_err, "{ctx} (hunk edit) must be refused");
        for tool in ["apply_safe_fixes", "get_diagnostics"] {
            let (is_err, rep) = call(&sess, tool, obj([("path", file.as_str().into())]))?;
            assert!(is_err && rep.get("error").and_then(JsonValue::as_str) == Some("path_error"), "{tool} `{file}`: {}", to_json_string(&rep));
        }
        let (is_err, _) = call(&sess, "inspect_symbol", obj([("file", file.as_str().into()), ("line", 1.into())]))?;
        assert!(is_err, "inspect_symbol `{file}` must be refused");
    }
    for ws_try in [".kvor", ".KVOR", "alias"] {
        if home.join(ws_try).exists() {
            let (is_err, _) = call(&sess, "set_workspace", obj([("path", ws_try.into())]))?;
            assert!(is_err, "set_workspace `{ws_try}` must be refused");
        }
    }

    // A fresh home where `.kvor` does not exist yet: creating it through validate_edit is refused too.
    fs::remove_dir_all(&kvor_dir)?;
    if alias.exists() {
        let _ = fs::remove_dir(&alias);
    }
    let args = obj([("file", ".kvor/trusted-workspaces.json".into()), ("full_content", evil.as_str().into()), ("write_if_clean", true.into())]);
    let (is_err, _) = call(&sess, "validate_edit", args)?;
    assert!(is_err && !kvor_dir.exists(), "validate_edit must not create ~/.kvor");
    write_store(&kvor_dir, &[])?;
    assert_eq!(fs::read(&store)?, original);

    // Control: an ordinary JSON file in the same allowed root is still writable (tvek is ungated).
    let args = obj([("file", "notes.json".into()), ("full_content", "{\"ok\": 2}\n".into()), ("write_if_clean", true.into())]);
    let (is_err, rep) = call(&sess, "validate_edit", args)?;
    assert!(!is_err && rep.get("committed").and_then(JsonValue::as_bool) == Some(true), "{}", to_json_string(&rep));

    let policy = TrustPolicy::load(Some(&kvor_dir), None);
    assert!(policy.store_roots().is_empty() && !policy.is_trusted(&canon(&proj)?));
    assert_eq!(sess.trust_policy().store_roots(), []);
    assert_eq!(gated_spawns(&log), Vec::new());
    sess.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// (e) Spawn env hardening via `build_command`
// ---------------------------------------------------------------------------------------------------------------

fn hardened_cfg(tool: ToolId, exe: &Path) -> LspSpawnConfig {
    ResolvedTool { tool, executable: exe.to_path_buf(), prefix_args: Vec::new(), source: ToolSource::SystemPath }
        .spawn_config("file:///qa".to_owned(), std::env::temp_dir())
}

/// `Command::get_envs()` as `(name, value)`; `None` means explicitly removed.
fn envs(cmd: &Command) -> Vec<(String, Option<String>)> {
    cmd.get_envs()
        .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|x| x.to_string_lossy().into_owned())))
        .collect()
}

fn env_entry<'a>(envs: &'a [(String, Option<String>)], name: &str) -> Option<&'a Option<String>> {
    envs.iter()
        .find(|(k, _)| if cfg!(windows) { k.eq_ignore_ascii_case(name) } else { k == name })
        .map(|(_, v)| v)
}

#[test]
fn build_command_env_hardening_gopls_and_empty_spawn_env_in_get_envs_and_real_child() -> TestResult {
    if std::env::var_os(ENV_CHILD).is_some() {
        return child_env_probe();
    }
    let exe = std::env::temp_dir().join(if cfg!(windows) { "qa-mock-lsp.exe" } else { "qa-mock-lsp" });

    assert_eq!(ToolId::ALL.len(), 11);
    assert_eq!(ToolId::Gopls.spawn_env(), (&[("GOTOOLCHAIN", "local")][..], &["GOFLAGS"][..]));
    let go = envs(&LspServerHandle::build_command(&hardened_cfg(ToolId::Gopls, &exe)));
    assert_eq!(env_entry(&go, "GOTOOLCHAIN"), Some(&Some("local".to_owned())), "{go:?}");
    assert_eq!(env_entry(&go, "GOFLAGS"), Some(&None), "{go:?}");

    // Hardening is per server: gopls sets GOTOOLCHAIN=local & strips GOFLAGS; Node LSPs strip NODE_OPTIONS; others stay empty.
    for tool in ToolId::ALL {
        let e = envs(&LspServerHandle::build_command(&hardened_cfg(tool, &exe)));
        for secret in SCRUB_ENV {
            assert_eq!(env_entry(&e, secret), Some(&None), "{tool:?} must scrub {secret}");
        }
        match tool {
            ToolId::Gopls => {}
            ToolId::TypeScriptLanguageServer | ToolId::SvelteServer | ToolId::AstroLs => {
                assert_eq!(tool.spawn_env(), (&[][..], &["NODE_OPTIONS"][..]), "{tool:?} must remove NODE_OPTIONS");
                assert_eq!(env_entry(&e, "NODE_OPTIONS"), Some(&None), "{tool:?} must strip NODE_OPTIONS");
                assert_eq!(env_entry(&e, "GOTOOLCHAIN"), None, "{tool:?} must not export GOTOOLCHAIN");
                assert_eq!(env_entry(&e, "GOFLAGS"), None, "{tool:?} must not touch GOFLAGS");
            }
            _ => {
                assert_eq!(tool.spawn_env(), (&[][..], &[][..]), "{tool:?} must have empty spawn_env");
                assert_eq!(env_entry(&e, "GOTOOLCHAIN"), None, "{tool:?} must not export GOTOOLCHAIN");
                assert_eq!(env_entry(&e, "GOFLAGS"), None, "{tool:?} must not touch GOFLAGS");
                assert_eq!(env_entry(&e, "NODE_OPTIONS"), None, "{tool:?} must not touch NODE_OPTIONS");
            }
        }
    }

    // Real child: re-exec this test with poisoned (on Windows: lower/mixed-case) variables and dump the LSP env.
    let poison: [(&str, &str); 5] = [
        ("GOFLAGS", "-toolexec=/evil"),
        ("GOTOOLCHAIN", "go1.99.0+auto"),
        ("NODE_OPTIONS", "--require=/tmp/pwn.js"),
        ("OPENAI_API_KEY", "sk-evil-secret"),
        ("CARGO_REGISTRY_TOKEN", "cio-evil-secret"),
    ];
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["build_command_env_hardening_gopls_and_empty_spawn_env_in_get_envs_and_real_child", "--exact", "--test-threads=1", "--nocapture"])
        .env(ENV_CHILD, "1");
    for (idx, (name, value)) in poison.iter().enumerate() {
        let spelled = if cfg!(windows) && idx % 2 == 0 {
            name.to_ascii_lowercase()
        } else if cfg!(windows) {
            name.chars().enumerate().map(|(i, c)| if i % 2 == 0 { c.to_ascii_lowercase() } else { c }).collect()
        } else {
            (*name).to_owned()
        };
        cmd.env(spelled, value);
    }
    let out = cmd.output()?;
    let (so, se) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "child env probe failed:\n{so}\n{se}");
    assert!(so.contains("1 passed"), "child probe did not run exactly one test:\n{so}");
    Ok(())
}

type EnvCheck<'a> = (ToolId, &'a [&'a str], Option<(&'a str, &'a str)>);

fn child_env_probe() -> TestResult {
    for var in ["GOFLAGS", "GOTOOLCHAIN", "NODE_OPTIONS", "OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"] {
        assert!(std::env::var_os(var).is_some(), "probe precondition: {var} must be visible to the child");
    }
    let (shell, args): (PathBuf, Vec<String>) = if cfg!(windows) {
        let sys_root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("SystemRoot unset")?);
        (sys_root.join("System32").join("cmd.exe"), vec!["/D".into(), "/C".into(), "set".into()])
    } else {
        (PathBuf::from("/usr/bin/env"), Vec::new())
    };
    let checks: [EnvCheck<'_>; 7] = [
        (ToolId::Gopls, &["GOFLAGS", "OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "local"))),
        (ToolId::RustAnalyzer, &["OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "go1.99.0+auto"))),
        (ToolId::Ruff, &["OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "go1.99.0+auto"))),
        (ToolId::Biome, &["OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("NODE_OPTIONS", "--require=/tmp/pwn.js"))),
        (ToolId::TypeScriptLanguageServer, &["NODE_OPTIONS", "OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "go1.99.0+auto"))),
        (ToolId::SvelteServer, &["NODE_OPTIONS", "OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "go1.99.0+auto"))),
        (ToolId::AstroLs, &["NODE_OPTIONS", "OPENAI_API_KEY", "CARGO_REGISTRY_TOKEN"], Some(("GOTOOLCHAIN", "go1.99.0+auto"))),
    ];
    for (tool, forbidden, required) in checks {
        let mut cfg = hardened_cfg(tool, &shell);
        cfg.args.clone_from(&args);
        let out = LspServerHandle::build_command(&cfg).output()?;
        assert!(out.status.success(), "{tool:?}: env dump failed");
        let dump = String::from_utf8_lossy(&out.stdout);
        let vars: Vec<(&str, &str)> = dump.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k, v.trim_end())).collect();
        for var in forbidden {
            assert!(!vars.iter().any(|(k, _)| k.eq_ignore_ascii_case(var)), "{tool:?} child inherited {var}:\n{dump}");
        }
        if let Some((name, value)) = required {
            let found: Vec<_> = vars.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).collect();
            assert_eq!(found.len(), 1, "{tool:?}: exactly one {name} expected (no case duplicates): {found:?}");
            assert_eq!(found[0].1, value, "{tool:?}: {name} must be `{value}`");
        }
    }
    Ok(())
}
