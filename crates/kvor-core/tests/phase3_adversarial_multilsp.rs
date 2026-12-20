#![forbid(unsafe_code)]

use kvor_core::{
    AllowedRoots, CustomSpawner, DiagSeverity, HunkEdit, IgnoreStack, KvorError, PathError,
    StatsStore, ToolFilter, ToolId, TrustPolicy, WorkspaceSession, resolve_subroot, resolve_tool, run_check,
    with_call_trace,
};
use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, obj, parse_json, rpc_response_err, rpc_response_ok};
use kvor_lsp::{LspServerHandle, LspSpawnConfig, OneBasedLine};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Barrier, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn lock_guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(tag: &str) -> io::Result<Self> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "qa-p3-{tag}-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChanReader(Receiver<Vec<u8>>, Cursor<Vec<u8>>);

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.1.position() >= self.1.get_ref().len() as u64 {
            let Ok(chunk) = self.0.recv() else {
                return Ok(0);
            };
            self.1 = Cursor::new(chunk);
        }
        self.1.read(out)
    }
}

#[derive(Clone)]
struct ChanWriter(SyncSender<Vec<u8>>);

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let _ = self.0.send(data.to_vec());
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
            .is_ok_and(|out| out.status.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[derive(Clone, Debug)]
struct RecordedEvent {
    tool: ToolId,
    method: String,
    version: Option<i64>,
    uri: String,
    text: Option<String>,
}

struct EventBus {
    events: Mutex<Vec<RecordedEvent>>,
    cvar: Condvar,
}

impl EventBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            cvar: Condvar::new(),
        })
    }

    fn push(&self, ev: RecordedEvent) {
        lock_guard(&self.events).push(ev);
        self.cvar.notify_all();
    }

    fn clear(&self) {
        lock_guard(&self.events).clear();
    }

    fn snapshot(&self) -> Vec<RecordedEvent> {
        lock_guard(&self.events).clone()
    }

    fn wait_until(&self, timeout: Duration, pred: impl Fn(&[RecordedEvent]) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = lock_guard(&self.events);
        loop {
            if pred(&guard) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            guard = self
                .cvar
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

struct BlockGate {
    state: Mutex<(bool, bool)>, // (entered, released)
    cvar: Condvar,
}

impl BlockGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
        })
    }

    fn enter_and_wait(&self, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut guard = lock_guard(&self.state);
        guard.0 = true;
        self.cvar.notify_all();
        while !guard.1 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            guard = self
                .cvar
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn wait_entered(&self, max_wait: Duration) -> bool {
        let deadline = Instant::now() + max_wait;
        let mut guard = lock_guard(&self.state);
        while !guard.0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            guard = self
                .cvar
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    fn release(&self) {
        let mut guard = lock_guard(&self.state);
        guard.1 = true;
        self.cvar.notify_all();
    }
}

#[derive(Default)]
struct FaultConfig {
    ty_rpc_error_on_spec: AtomicBool,
    ruff_rpc_error_on_spec: AtomicBool,
    ty_timeout_on_spec: AtomicBool,
    panic_on_ty_spawn: AtomicBool,
    spec_barrier: Mutex<Option<Arc<Barrier>>>,
    diag_gate: Mutex<Option<(ToolId, Arc<BlockGate>)>>,
    extra_ws_diag_uris: Mutex<Vec<String>>,
}

fn line_range_json(line_idx: u32, start_col: u32, end_col: u32) -> JsonValue {
    obj([
        ("start", obj([("line", line_idx.into()), ("character", start_col.into())])),
        ("end", obj([("line", line_idx.into()), ("character", end_col.into())])),
    ])
}

fn scan_mock_diagnostics(tool: ToolId, text: &str) -> Vec<JsonValue> {
    let mut items = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_u32 = u32::try_from(idx).unwrap_or(0);
        let end_col = u32::try_from(line.len().max(1)).unwrap_or(1);
        if matches!(tool, ToolId::Ruff) && (line.contains("import sys") || line.contains("RUFF_ERR")) {
            items.push(obj([
                ("range", line_range_json(line_u32, 0, end_col)),
                ("severity", 2.into()),
                ("code", "F401".into()),
                ("source", "ruff".into()),
                ("message", "unused import".into()),
            ]));
        }
        if matches!(tool, ToolId::Ty) && line.contains("TY_ERR") {
            items.push(obj([
                ("range", line_range_json(line_u32, 0, end_col)),
                ("severity", 1.into()),
                ("code", "invalid-assignment".into()),
                ("source", "ty".into()),
                ("message", "Object of type `str` is not assignable to `int`".into()),
            ]));
        }
        if line.contains("SHARED_DUP") && matches!(tool, ToolId::Ruff | ToolId::Ty) {
            items.push(obj([
                ("range", line_range_json(line_u32, 0, end_col)),
                ("severity", 1.into()),
                ("code", "E999".into()),
                ("message", "syntax fault".into()),
            ]));
        }
    }
    items
}

#[allow(clippy::too_many_lines)]
fn build_mock_spawner(bus: Arc<EventBus>, faults: Arc<FaultConfig>) -> Arc<CustomSpawner> {
    Arc::new(move |tool, subroot, root_uri| {
        assert!(
            !(tool == ToolId::Ty && faults.panic_on_ty_spawn.load(Ordering::SeqCst)),
            "injected panic during Ty spawn"
        );
        let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(128), mpsc::sync_channel(128));
        let mut reader = BufReader::new(ChanReader(c2s_rx, Cursor::new(Vec::new())));
        let mut writer = BufWriter::new(ChanWriter(s2c_tx));
        let bus_bg = Arc::clone(&bus);
        let faults_bg = Arc::clone(&faults);

        thread::spawn(move || {
            let (mut read_buf, mut write_buf) = (Vec::new(), Vec::new());
            let mut docs: HashMap<String, (i64, String)> = HashMap::new();
            while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut read_buf) {
                let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
                if let Some(params) = msg.get("params") {
                    let td = params.get("textDocument");
                    let uri = td
                        .and_then(|d| d.get("uri"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let version = td.and_then(|d| d.get("version")).and_then(JsonValue::as_i64);
                    let extracted_text = td
                        .and_then(|d| d.get("text"))
                        .or_else(|| {
                            params
                                .get("contentChanges")
                                .and_then(JsonValue::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(|chg| chg.get("text"))
                        })
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned);
                    if let Some(ref body) = extracted_text {
                        docs.insert(uri.clone(), (version.unwrap_or(1), body.clone()));
                    } else if method == "textDocument/didClose" {
                        docs.remove(&uri);
                    }
                    if matches!(
                        method.as_str(),
                        "textDocument/didOpen"
                            | "textDocument/didChange"
                            | "textDocument/didClose"
                            | "textDocument/didSave"
                            | "workspace/didChangeWatchedFiles"
                    ) {
                        bus_bg.push(RecordedEvent {
                            tool,
                            method: method.clone(),
                            version,
                            uri,
                            text: extracted_text,
                        });
                    }
                }
                let Some(id) = msg.get("id").cloned() else {
                    continue;
                };
                let uri = msg
                    .get("params")
                    .and_then(|p| p.get("textDocument"))
                    .and_then(|d| d.get("uri"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let (_cur_ver, cur_text) = docs.get(&uri).cloned().unwrap_or((0, String::new()));

                if method == "textDocument/diagnostic" {
                    let gate_opt = lock_guard(&faults_bg.diag_gate).clone();
                    if let Some((gated_tool, gate)) = gate_opt
                        && gated_tool == tool
                    {
                        gate.enter_and_wait(Duration::from_secs(5));
                    }
                    let is_spec = cur_text.contains("SPEC_EDIT") || cur_text.contains("RUFF_ERR");
                    if is_spec {
                        let bar_opt = lock_guard(&faults_bg.spec_barrier).clone();
                        if let Some(bar) = bar_opt {
                            let _ = bar.wait();
                        }
                    }
                    if tool == ToolId::Ty
                        && is_spec
                        && faults_bg.ty_rpc_error_on_spec.load(Ordering::SeqCst)
                    {
                        let _ = write_content_length_frame(
                            &mut writer,
                            &rpc_response_err(id, -32603, "injected ty spec failure"),
                            &mut write_buf,
                        );
                        continue;
                    }
                    if tool == ToolId::Ruff
                        && is_spec
                        && faults_bg.ruff_rpc_error_on_spec.load(Ordering::SeqCst)
                    {
                        let _ = write_content_length_frame(
                            &mut writer,
                            &rpc_response_err(id, -32603, "injected ruff spec failure"),
                            &mut write_buf,
                        );
                        continue;
                    }
                    if tool == ToolId::Ty
                        && is_spec
                        && faults_bg.ty_timeout_on_spec.load(Ordering::SeqCst)
                    {
                        // Withhold response so actor `rpc_timeout` fires deterministically without sleeping past shutdown
                        continue;
                    }
                }

                let response_val = match method.as_str() {
                    "initialize" => parse_json(
                        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true},"hoverProvider":true,"definitionProvider":true,"referencesProvider":true,"codeActionProvider":true,"documentFormattingProvider":true}}"#,
                    )
                    .unwrap_or(JsonValue::Null),
                    "textDocument/diagnostic" => obj([
                        ("kind", "full".into()),
                        ("items", JsonValue::Array(scan_mock_diagnostics(tool, &cur_text))),
                    ]),
                    "workspace/diagnostic" => {
                        let mut ws_items = Vec::new();
                        if tool == ToolId::Ty && docs.values().any(|(_, t)| t.contains("TRIGGER_CROSS")) {
                            for raw_uri in lock_guard(&faults_bg.extra_ws_diag_uris).iter() {
                                ws_items.push(obj([
                                    ("kind", "full".into()),
                                    ("uri", raw_uri.as_str().into()),
                                    (
                                        "items",
                                        JsonValue::Array(vec![obj([
                                            ("range", line_range_json(0, 0, 5)),
                                            ("severity", 1.into()),
                                            ("code", "cross-err".into()),
                                            ("source", "ty".into()),
                                            ("message", "cross-file type mismatch".into()),
                                        ])]),
                                    ),
                                ]));
                            }
                        }
                        obj([("items", JsonValue::Array(ws_items))])
                    }
                    "textDocument/hover" => obj([("contents", format!("hover:{}", tool.bin_name()).into())]),
                    "textDocument/codeAction" if tool == ToolId::Ruff => {
                        let mut actions = Vec::new();
                        for (idx, line) in cur_text.lines().enumerate() {
                            if line == "import sys" {
                                let ln = u32::try_from(idx).unwrap_or(0);
                                actions.push(obj([
                                    ("kind", "source.fixAll.ruff".into()),
                                    (
                                        "edit",
                                        obj([(
                                            "changes",
                                            obj([(
                                                uri.as_str(),
                                                JsonValue::Array(vec![obj([
                                                    ("range", obj([("start", obj([("line", ln.into()), ("character", 0.into())])), ("end", obj([("line", (ln + 1).into()), ("character", 0.into())]))])),
                                                    ("newText", "".into()),
                                                ])]),
                                            )]),
                                        )]),
                                    ),
                                ]));
                            }
                        }
                        JsonValue::Array(actions)
                    }
                    "textDocument/definition"
                    | "textDocument/references"
                    | "textDocument/codeAction"
                    | "textDocument/formatting" => JsonValue::Array(Vec::new()),
                    "shutdown" => {
                        let _ = write_content_length_frame(
                            &mut writer,
                            &rpc_response_ok(id, JsonValue::Null),
                            &mut write_buf,
                        );
                        break;
                    }
                    _ => JsonValue::Null,
                };
                let _ = write_content_length_frame(
                    &mut writer,
                    &rpc_response_ok(id, response_val),
                    &mut write_buf,
                );
            }
        });

        let mut cfg = LspSpawnConfig::new(
            tool.bin_name(),
            PathBuf::from("/mock-lsp"),
            Vec::new(),
            root_uri,
            subroot.to_path_buf(),
        );
        cfg.rpc_timeout = Duration::from_millis(80);
        Ok(LspServerHandle::from_io(
            cfg,
            ChanReader(s2c_rx, Cursor::new(Vec::new())),
            ChanWriter(c2s_tx),
        )?)
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_python_ruff_ty_fanout_fixes_inspect_and_validate_edit() -> TestResult {
    if resolve_tool(ToolId::Ruff).is_none() || resolve_tool(ToolId::Ty).is_none() {
        return Ok(());
    }

    let tmp = TempWorkspace::new("live-py")?;
    let ws = tmp.0.join("repo");
    let stats_dir = tmp.0.join("stats");
    fs::create_dir_all(ws.join("tests"))?;
    fs::write(
        ws.join("pyproject.toml"),
        "[project]\nname = \"kvor-live-qa\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n",
    )?;
    fs::write(
        ws.join("b.py"),
        "def add_counts(left: int, right: int) -> int:\n    return left + right\n",
    )?;
    fs::write(
        ws.join("tests/test_b.py"),
        "from b import add_counts\n\n\ndef test_add_counts() -> None:\n    assert add_counts(1, 2) == 3\n",
    )?;
    fs::write(
        ws.join("a.py"),
        "import os\nfrom b import add_counts\n\nBAD_COUNT: int = \"not_an_int\"\n\n\ndef compute(val: int) -> int:\n    return add_counts(val, 1)\n",
    )?;

    let store = StatsStore::new(stats_dir)?;
    let sess = WorkspaceSession::new(AllowedRoots::new([&ws])?, &ws)?.with_stats_store(store.clone());

    // 1. Concurrent fan-out get_diagnostics across ruff + ty + telemetry "multi"
    let ws_id = sess.active_workspace_id();
    let (diag_res, trace) = with_call_trace(ws_id, || sess.get_diagnostics(Some(Path::new("a.py"))));
    let (rep, is_dir) = diag_res?;
    assert!(!is_dir && !rep.degraded && rep.checked_files == 1);
    {
        let trace_state = lock_guard(&trace);
        assert_eq!(trace_state.lsp_tool, "multi");
        assert_eq!(trace_state.language, "python");
    }
    sess.telemetry().record_mcp(
        &trace,
        false,
        Duration::from_millis(5),
        None,
        &kvor_json::rpc_request(1, "tools/call", obj([("name", "get_diagnostics".into())])),
        &rep.to_json(),
    );

    let has_ruff_unused = rep
        .diagnostics
        .iter()
        .any(|d| d.source.to_ascii_lowercase().contains("ruff") && d.code.as_deref() == Some("F401"));
    let has_ty_type_err = rep
        .diagnostics
        .iter()
        .any(|d| d.source.to_ascii_lowercase().contains("ty") && d.severity == DiagSeverity::Error);
    assert!(
        has_ruff_unused && has_ty_type_err,
        "expected merged ruff + ty diagnostics, got {:?}",
        rep.diagnostics
    );

    // 2. apply_safe_fixes removes `import os` via ruff, syncs ty, and preserves exact line offsets for remaining ty error
    let fix_rep = sess.apply_safe_fixes(Path::new("a.py"), true)?;
    assert!(fix_rep.changed && fix_rep.edits_applied >= 1);
    let disk_after_fix = fs::read_to_string(ws.join("a.py"))?;
    assert!(!disk_after_fix.contains("import os"), "unused import remained: {disk_after_fix}");
    let expected_bad_line = disk_after_fix
        .lines()
        .position(|line| line.contains("BAD_COUNT"))
        .map(|idx| u32::try_from(idx + 1).unwrap_or(1))
        .ok_or("BAD_COUNT missing after fix")?;
    let ty_rem = fix_rep
        .remaining_diagnostics
        .iter()
        .find(|d| d.source.contains("ty") && d.severity == DiagSeverity::Error)
        .ok_or("missing remaining ty error after apply_safe_fixes")?;
    assert_eq!(
        ty_rem.line, expected_bad_line,
        "stale ty diagnostic offset after ruff autofix: diag={ty_rem:?}, disk=\n{disk_after_fix}"
    );
    assert!(
        !fix_rep
            .remaining_diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("F401")),
        "F401 should be resolved after apply_safe_fixes"
    );

    // 3. inspect_symbol resolves hover, definition in b.py, and references via ty
    let call_line_num = disk_after_fix
        .lines()
        .position(|line| line.contains("add_counts(val, 1)"))
        .map(|idx| u32::try_from(idx + 1).unwrap_or(1))
        .ok_or("missing add_counts call line")?;
    let call_line = OneBasedLine::new(call_line_num).ok_or("invalid OneBasedLine")?;
    let sym = sess.inspect_symbol(Path::new("a.py"), call_line, Some("add_counts"), 0, None, true, 15, None)?;
    assert!(
        sym.hover.as_deref().is_some_and(|h| h.contains("add_counts") || h.contains("int")),
        "expected ty hover signature, got {:?}",
        sym.hover
    );
    assert!(
        sym.definitions.iter().any(|loc| loc.file == "b.py" && loc.line == 1),
        "expected definition in b.py:1, got {:?}",
        sym.definitions
    );
    assert!(
        !sym.prod_references.is_empty() || !sym.test_references.is_empty(),
        "expected references for add_counts"
    );

    // 4. validate_edit catches introduced cross-file call type error and rolls back without touching disk
    let bad_edit = [HunkEdit {
        old_text: "add_counts(val, 1)".into(),
        new_text: "add_counts(val, \"wrong_type\")".into(),
        occurrence: None,
    }];
    let rejected = sess.validate_edit(Path::new("a.py"), Some(&bad_edit), None, true, false)?;
    assert!(
        !rejected.clean
            && !rejected.committed
            && !rejected.degraded
            && rejected.introduced_error_count >= 1
            && rejected.pre_existing_count >= 1,
        "unexpected rejected report: {rejected:?}"
    );
    assert_eq!(fs::read_to_string(ws.join("a.py"))?, disk_after_fix);

    // Verify rollback left zero phantom introduced error on warm servers
    let (after_rb, _) = sess.get_diagnostics(Some(Path::new("a.py")))?;
    assert_eq!(after_rb.error_count, 1, "expected only the 1 pre-existing BAD_COUNT error, got {:?}", after_rb.diagnostics);

    // 5. validate_edit fixing BAD_COUNT commits cleanly to disk
    let fix_type_edit = [HunkEdit {
        old_text: "BAD_COUNT: int = \"not_an_int\"".into(),
        new_text: "BAD_COUNT: int = 7".into(),
        occurrence: None,
    }];
    let clean_commit = sess.validate_edit(Path::new("a.py"), Some(&fix_type_edit), None, true, false)?;
    assert!(
        clean_commit.clean
            && clean_commit.committed
            && !clean_commit.degraded
            && clean_commit.introduced_error_count == 0
            && clean_commit.resolved_count >= 1,
        "expected clean commit, got {clean_commit:?}"
    );
    assert!(fs::read_to_string(ws.join("a.py"))?.contains("BAD_COUNT: int = 7"));

    sess.shutdown();
    let stats = store.query(None)?;
    assert!(
        stats.by_lsp_language.contains_key(&("multi", "python")),
        "expected (multi, python) bucket in stats, got {:?}",
        stats.by_lsp_language
    );
    Ok(())
}

#[test]
fn adversarial_multilsp_rollback_on_rpc_error_timeout_and_panic() -> TestResult {
    let tmp = TempWorkspace::new("rollback")?;
    fs::write(tmp.0.join("mod.py"), "x: int = 1\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let spawner = build_mock_spawner(Arc::clone(&bus), Arc::clone(&faults));
    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, spawner, 1 << 20)?;

    // Warm both ruff and ty at v=1
    let (warm_rep, _) = sess.get_diagnostics(Some(Path::new("mod.py")))?;
    assert_eq!(warm_rep.error_count, 0);

    // Case 1: Synchronize via Barrier(2) so ruff definitely processed didChange(v=2) when ty fails with RPC -32603
    *lock_guard(&faults.spec_barrier) = Some(Arc::new(Barrier::new(2)));
    faults.ty_rpc_error_on_spec.store(true, Ordering::SeqCst);
    bus.clear();

    let edit = [HunkEdit {
        old_text: "1".into(),
        new_text: "'SPEC_EDIT'".into(),
        occurrence: None,
    }];
    let deg_rpc = sess.validate_edit(Path::new("mod.py"), Some(&edit), None, true, false)?;
    faults.ty_rpc_error_on_spec.store(false, Ordering::SeqCst);
    assert!(deg_rpc.degraded && !deg_rpc.clean && !deg_rpc.committed);
    assert_eq!(fs::read_to_string(tmp.0.join("mod.py"))?, "x: int = 1\n");

    assert!(
        bus.wait_until(Duration::from_millis(500), |evs| {
            evs.iter().any(|e| {
                e.tool == ToolId::Ruff
                    && e.method == "textDocument/didChange"
                    && e.version == Some(3)
                    && e.text.as_deref() == Some("x: int = 1\n")
            }) && evs.iter().any(|e| {
                e.tool == ToolId::Ty
                    && e.method == "textDocument/didChange"
                    && e.version == Some(3)
                    && e.text.as_deref() == Some("x: int = 1\n")
            })
        }),
        "both ruff and ty must receive v+2 (v=3) rollback; events={:?}",
        bus.snapshot()
    );

    // Case 2: Ty times out after both received didChange(v=4) -> degraded=true, write_if_clean blocked, both get v=5 rollback
    faults.ty_timeout_on_spec.store(true, Ordering::SeqCst);
    bus.clear();
    let deg_to = sess.validate_edit(Path::new("mod.py"), Some(&edit), None, true, false)?;
    faults.ty_timeout_on_spec.store(false, Ordering::SeqCst);
    *lock_guard(&faults.spec_barrier) = None;
    assert!(deg_to.degraded && !deg_to.clean && !deg_to.committed);
    assert_eq!(fs::read_to_string(tmp.0.join("mod.py"))?, "x: int = 1\n");
    assert!(
        bus.wait_until(Duration::from_millis(500), |evs| {
            evs.iter().any(|e| e.tool == ToolId::Ruff && e.version == Some(5) && e.text.as_deref() == Some("x: int = 1\n"))
                && evs.iter().any(|e| e.tool == ToolId::Ty && e.version == Some(5) && e.text.as_deref() == Some("x: int = 1\n"))
        }),
        "both ruff and ty must receive v=5 rollback on timeout; events={:?}",
        bus.snapshot()
    );

    // Case 3: Both servers fail on spec -> validate_edit returns Err, yet both still roll back to v=7 and UriLock is released
    faults.ruff_rpc_error_on_spec.store(true, Ordering::SeqCst);
    faults.ty_rpc_error_on_spec.store(true, Ordering::SeqCst);
    bus.clear();
    assert!(sess.validate_edit(Path::new("mod.py"), Some(&edit), None, true, false).is_err());
    faults.ruff_rpc_error_on_spec.store(false, Ordering::SeqCst);
    faults.ty_rpc_error_on_spec.store(false, Ordering::SeqCst);
    assert!(
        bus.wait_until(Duration::from_millis(500), |evs| {
            evs.iter().any(|e| e.tool == ToolId::Ruff && e.version == Some(7))
                && evs.iter().any(|e| e.tool == ToolId::Ty && e.version == Some(7))
        }),
        "total failure must still dispatch v=7 rollback to both servers"
    );

    // Case 4: Unwind panic during multi-LSP spawn must release UriLock and unpin overlay without poisoning
    sess.shutdown();
    let sess_panic = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(Arc::clone(&bus), Arc::clone(&faults)),
        1 << 20,
    )?;
    faults.panic_on_ty_spawn.store(true, Ordering::SeqCst);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        sess_panic.validate_edit(Path::new("mod.py"), Some(&edit), None, true, false)
    }));
    assert!(unwound.is_err());
    faults.panic_on_ty_spawn.store(false, Ordering::SeqCst);

    let t0 = Instant::now();
    let recovered = sess_panic.validate_edit(Path::new("mod.py"), Some(&edit), None, false, false)?;
    assert!(recovered.clean && t0.elapsed() < Duration::from_millis(500), "UriLock leaked after panic");
    sess_panic.shutdown();
    Ok(())
}

#[test]
fn adversarial_fingerprint_line_shift_and_cross_file_confinement() -> TestResult {
    let tmp = TempWorkspace::new("xfile")?;
    let ws_active = tmp.0.join("ws_active");
    let ws_sibling = tmp.0.join("ws_sibling");
    fs::create_dir_all(&ws_active)?;
    fs::create_dir_all(ws_active.join(".git"))?;
    fs::create_dir_all(&ws_sibling)?;

    fs::write(ws_active.join("target.py"), "header = 1\nbad: int = 'TY_ERR'\nfooter = 2\n")?;
    fs::write(ws_active.join("caller.py"), "import target\n")?;
    fs::write(ws_active.join(".env"), "SECRET_KEY=1\n")?;
    fs::write(ws_active.join(".git/config"), "[core]\n")?;
    fs::write(ws_sibling.join("sibling_secret.py"), "x = 1\n")?;
    let sym_escape = ws_active.join("sym_escape.py");
    let _ = make_file_symlink(&ws_sibling.join("sibling_secret.py"), &sym_escape);

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    {
        let mut uris = lock_guard(&faults.extra_ws_diag_uris);
        uris.push(kvor_core::path_to_file_uri(&ws_active.join("caller.py"))?);
        uris.push(kvor_core::path_to_file_uri(&ws_sibling.join("sibling_secret.py"))?);
        uris.push(kvor_core::path_to_file_uri(&ws_active.join(".env"))?);
        uris.push(kvor_core::path_to_file_uri(&ws_active.join(".git/config"))?);
        uris.push(kvor_core::path_to_file_uri(&sym_escape)?);
        uris.push("file:///etc/passwd".into());
        uris.push("file:///C:/Windows/System32/drivers/etc/hosts".into());
    }

    // Both ws_active and ws_sibling are in AllowedRoots, proving cross-file confinement restricts strictly to active `ws`!
    let allowed = AllowedRoots::new([&ws_active, &ws_sibling])?;
    let sess = WorkspaceSession::with_spawner(allowed, &ws_active, build_mock_spawner(bus, faults), 1 << 20)?;

    // 1. Line-shift stability: insert 5 lines above `bad: int = 'TY_ERR'` -> must classify as pre_existing, NOT introduced!
    let shift_edit = [HunkEdit {
        old_text: "header = 1".into(),
        new_text: "# l1\n# l2\n# l3\n# l4\n# l5\nheader = 1".into(),
        occurrence: None,
    }];
    let shifted = sess.validate_edit(Path::new("target.py"), Some(&shift_edit), None, false, false)?;
    assert_eq!(
        (shifted.clean, shifted.introduced_error_count, shifted.pre_existing_count, shifted.resolved_count),
        (true, 0, 1, 0),
        "line-shifted error falsely classified as introduced: {shifted:?}"
    );

    // 2. Cross-file workspace/diagnostic confinement: only `caller.py` inside active workspace may surface
    let cross_edit = [HunkEdit {
        old_text: "footer = 2".into(),
        new_text: "footer = 'TRIGGER_CROSS'".into(),
        occurrence: None,
    }];
    let cross_rep = sess.validate_edit(Path::new("target.py"), Some(&cross_edit), None, false, true)?;
    assert_eq!(cross_rep.introduced_error_count, 1, "expected only caller.py cross-file diagnostic: {cross_rep:?}");
    assert_eq!(cross_rep.introduced_diagnostics.len(), 1);
    assert_eq!(cross_rep.introduced_diagnostics[0].file, "caller.py");

    sess.shutdown();
    Ok(())
}

#[test]
fn adversarial_external_edit_inspect_then_safe_fixes_preserves_disk() -> TestResult {
    let tmp = TempWorkspace::new("coherence-fix")?;
    fs::write(tmp.0.join("coherence.py"), "import sys\nx: int = 1\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let sess = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(bus, faults),
        1 << 20,
    )?;

    // Warm both Ruff and Ty at v=1
    let _ = sess.get_diagnostics(Some(Path::new("coherence.py")))?;

    // External edit prepends a header line -> inspect_symbol (hits Ty only) -> apply_safe_fixes (hits Ruff)
    // Ruff MUST NOT apply stale v1 line-0 deletion to v2 DiskTruth and delete KEEP_IMPORTANT_HEADER!
    fs::write(
        tmp.0.join("coherence.py"),
        "KEEP_IMPORTANT_HEADER: int = 42\nimport sys\nx: int = 1\n",
    )?;
    let l3 = OneBasedLine::new(3).ok_or("line 3")?;
    let _ = sess.inspect_symbol(Path::new("coherence.py"), l3, Some("x"), 0, None, false, 5, None)?;

    let fix_rep = sess.apply_safe_fixes(Path::new("coherence.py"), false)?;
    let on_disk = fs::read_to_string(tmp.0.join("coherence.py"))?;
    sess.shutdown();
    assert!(
        fix_rep.changed && on_disk.contains("KEEP_IMPORTANT_HEADER: int = 42") && !on_disk.contains("import sys"),
        "stale Ruff buffer corrupted disk on apply_safe_fixes! on_disk={on_disk:?}"
    );
    Ok(())
}

#[test]
fn adversarial_external_edit_secondary_server_stale_diagnostics_and_baseline() -> TestResult {
    let tmp = TempWorkspace::new("coherence-dir")?;
    fs::write(tmp.0.join("dir_sync.py"), "y: int = 1\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let sess = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(bus, faults),
        1 << 20,
    )?;

    // Warm both Ruff and Ty at v=1
    let _ = sess.get_diagnostics(Some(Path::new("dir_sync.py")))?;

    // External edit introduces both Ruff (`import sys`) and Ty (`TY_ERR`) issues, followed by inspect_symbol (hits Ty)
    fs::write(tmp.0.join("dir_sync.py"), "import sys\ny: int = 'TY_ERR'\n")?;
    let l2 = OneBasedLine::new(2).ok_or("line 2")?;
    let _ = sess.inspect_symbol(Path::new("dir_sync.py"), l2, Some("y"), 0, None, false, 5, None)?;

    // Both per-file and workspace-wide get_diagnostics MUST report Ruff's F401 alongside Ty's error
    let (file_rep, _) = sess.get_diagnostics(Some(Path::new("dir_sync.py")))?;
    let (dir_rep, is_dir) = sess.get_diagnostics(None)?;
    sess.shutdown();
    assert!(is_dir);

    let file_saw_ruff = file_rep.diagnostics.iter().any(|d| d.source == "ruff");
    let file_saw_ty = file_rep.diagnostics.iter().any(|d| d.source == "ty");
    let dir_saw_ruff = dir_rep.diagnostics.iter().any(|d| d.file == "dir_sync.py" && d.source == "ruff");
    let dir_saw_ty = dir_rep.diagnostics.iter().any(|d| d.file == "dir_sync.py" && d.source == "ty");
    assert!(
        file_saw_ruff && file_saw_ty && dir_saw_ruff && dir_saw_ty,
        "secondary warm server missed external edit: file_diags={:?}, dir_diags={:?}",
        file_rep.diagnostics,
        dir_rep.diagnostics
    );
    Ok(())
}

#[test]
fn adversarial_ignore_globs_complexity_negation_and_symlink_confinement() -> TestResult {
    let tmp = TempWorkspace::new("ignore")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(ws.join(".git"))?;
    fs::create_dir_all(ws.join("target"))?;
    fs::create_dir_all(ws.join("node_modules/pkg"))?;
    fs::create_dir_all(ws.join(".venv/lib"))?;
    fs::create_dir_all(ws.join("sub/pkg"))?;

    // Pathological backtracking patterns (`<= 16` stars, `<= 256` bytes) + deep `**` chains
    fs::write(
        ws.join(".gitignore"),
        "a*a*a*a*a*a*a*b\na*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b\n**/**/**/**.gen\n**/a*/**/a*/**/a*b\nignored_dir/\n",
    )?;
    fs::write(
        ws.join(".kvorignore"),
        "!.env\n!.env.local\n!.git/config\n!.git/**\n!id_rsa\n!secret.pem\n!target/out.py\n!node_modules/pkg/index.js\n!.venv/lib/mod.py\n",
    )?;

    let stack = IgnoreStack::new(&ws);
    let long_seg = format!("{}c", "a".repeat(240));
    let mut deep = ws.clone();
    for idx in 0..20 {
        deep.push(format!("a_dir_{idx}"));
    }
    let non_matching_target = deep.join(&long_seg);
    let matching_target = deep.join("leaf.gen");
    let t0 = Instant::now();
    for _ in 0..32 {
        assert!(!stack.is_ignored(&non_matching_target, false));
        assert!(stack.is_ignored(&matching_target, false));
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "pathological glob evaluation exceeded 50ms budget: {elapsed:?}"
    );

    // Negation rules in .kvorignore MUST NEVER un-prune secrets, VCS, or hardcoded PRUNED dirs
    for must_deny in [
        ".env",
        ".env.local",
        ".git/config",
        "id_rsa",
        "secret.pem",
        "target/out.py",
        "node_modules/pkg/index.js",
        ".venv/lib/mod.py",
    ] {
        assert!(
            stack.is_ignored(&ws.join(must_deny), false),
            "`.kvorignore` negation un-pruned `{must_deny}`!"
        );
    }

    // Write real files in secret/pruned dirs + 1 clean file and verify directory walk prunes all denied paths
    fs::write(ws.join(".env"), "API_KEY=secret\n")?;
    fs::write(ws.join(".git/config"), "[core]\n")?;
    fs::write(ws.join("target/out.py"), "x: int = 'bad'\n")?;
    fs::write(ws.join("ok.json"), "{\"ok\": true}\n")?;
    if resolve_tool(ToolId::Tvek).is_some() {
        let rep = run_check(&ws, &[])?;
        assert_eq!(rep.checked_files, 1);
    }
    let allowed = AllowedRoots::new([&ws])?;
    let ws_canon = allowed.validate_workspace_dir(&ws)?;
    assert!(matches!(
        run_check(&ws, &[PathBuf::from(".env")]),
        Err(KvorError::Path(PathError::DeniedSecretPath(_)))
    ));

    // Symlinked .gitignore / .kvorignore and symlinked subproject markers (pyproject.toml / Cargo.toml / go.mod) must be rejected
    let outside_ig = tmp.0.join("outside_gitignore");
    let outside_marker = tmp.0.join("outside_marker.toml");
    let outside_go_marker = tmp.0.join("outside_go.mod");
    fs::write(&outside_ig, "*.py\n")?;
    fs::write(&outside_marker, "[project]\n")?;
    fs::write(&outside_go_marker, "module evil\n")?;

    let sym_ws = tmp.0.join("sym_ws");
    fs::create_dir_all(sym_ws.join("nested_py/src"))?;
    fs::create_dir_all(sym_ws.join("nested_rs/src"))?;
    fs::create_dir_all(sym_ws.join("nested_go/src"))?;
    if make_file_symlink(&outside_ig, &sym_ws.join(".gitignore")) {
        let sym_stack = IgnoreStack::new(&sym_ws);
        assert!(
            !sym_stack.is_ignored(&sym_ws.join("main.py"), false),
            "symlinked .gitignore should have been rejected"
        );
    }
    if make_file_symlink(&outside_ig, &sym_ws.join(".kvorignore")) {
        let sym_stack = IgnoreStack::new(&sym_ws);
        assert!(
            !sym_stack.is_ignored(&sym_ws.join("main.py"), false),
            "symlinked .kvorignore should have been rejected"
        );
    }

    let sym_allowed = AllowedRoots::new([&sym_ws])?;
    let sym_ws_canon = sym_allowed.validate_workspace_dir(&sym_ws)?;
    if make_file_symlink(&outside_marker, &sym_ws_canon.join("nested_py/pyproject.toml")) {
        assert_eq!(
            resolve_subroot(
                &sym_allowed,
                &sym_ws_canon,
                &sym_ws_canon.join("nested_py/src/app.py"),
                ToolId::Ty
            ),
            sym_ws_canon,
            "symlinked pyproject.toml must not become subproject root"
        );
    }
    if make_file_symlink(&outside_marker, &sym_ws_canon.join("nested_rs/Cargo.toml")) {
        assert_eq!(
            resolve_subroot(
                &sym_allowed,
                &sym_ws_canon,
                &sym_ws_canon.join("nested_rs/src/lib.rs"),
                ToolId::RustAnalyzer
            ),
            sym_ws_canon,
            "symlinked Cargo.toml must not become subproject root"
        );
    }
    if make_file_symlink(&outside_go_marker, &sym_ws_canon.join("nested_go/go.mod")) {
        assert_eq!(
            resolve_subroot(
                &sym_allowed,
                &sym_ws_canon,
                &sym_ws_canon.join("nested_go/src/main.go"),
                ToolId::Gopls
            ),
            sym_ws_canon,
            "symlinked go.mod must not become subproject root"
        );
    }
    let sub_link = ws_canon.join("sub/escaped_dir");
    let outside_dir = tmp.0.join("outside_dir");
    fs::create_dir_all(&outside_dir)?;
    fs::write(outside_dir.join("pyproject.toml"), "[project]\n")?;
    if make_dir_link(&outside_dir, &sub_link) {
        assert_eq!(
            resolve_subroot(&allowed, &ws_canon, &sub_link.join("mod.py"), ToolId::Ruff),
            ws_canon
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn weighted_lru_eviction_respawn_replay_and_scanner_lease_deferral() -> TestResult {
    let tmp = TempWorkspace::new("pool-scan")?;
    fs::create_dir_all(tmp.0.join("src"))?;
    fs::write(tmp.0.join("a.py"), "x = 1\n")?;
    fs::write(tmp.0.join("Cargo.toml"), "[package]\nname = \"lru\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    fs::write(tmp.0.join("src/lib.rs"), "pub fn one() {}\n")?;
    fs::write(tmp.0.join("src/other.rs"), "pub fn two() {}\n")?;
    fs::write(tmp.0.join("main.go"), "package main\n")?;
    fs::write(tmp.0.join("other.go"), "package main\nfunc helper() {}\n")?;
    fs::write(tmp.0.join("schema.xml"), "<root/>\n")?;
    fs::write(tmp.0.join("leased.json"), "{\"v\": 1}\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let sess = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(Arc::clone(&bus), Arc::clone(&faults)),
        1 << 20,
    )?
    .with_trust_policy(TrustPolicy::for_cli_root(&tmp.0)?)
    .with_tool_filter(ToolFilter::all())
    .with_max_lsp_procs(3);

    // 1a. Fill 3 slots with Ruff (weight 1), Ty (weight 1), and RustAnalyzer (weight 2).
    // Measure `delta >= last_used(RA) - last_used(Ruff/Ty)`, then wait `idle_ra >= delta + 15ms`
    // so `(idle_ra + 1) * 2 > (idle_py + 1) * 1` holds deterministically despite timer jitter.
    let t_py_start = Instant::now();
    let _ = sess.get_diagnostics(Some(Path::new("a.py")))?;
    thread::sleep(Duration::from_millis(5));
    let _ = sess.get_diagnostics(Some(Path::new("src/lib.rs")))?;
    let delta = t_py_start.elapsed();
    let t_ra_done = Instant::now();
    let wait_need = delta + Duration::from_millis(15);
    if let Some(rem) = wait_need.checked_sub(t_ra_done.elapsed()) {
        thread::sleep(rem);
    }
    assert_eq!(sess.active_server_count(), 3);

    // Spawning Gopls (weight 2) in a 3-slot pool must evict RustAnalyzer (weight 2) rather than Ruff/Ty (weight 1)!
    bus.clear();
    let _ = sess.get_diagnostics(Some(Path::new("main.go")))?;
    assert_eq!(sess.active_server_count(), 3);

    // Confirm Ruff & Ty stayed warm (no new didOpen on `a.py`), while RustAnalyzer was evicted and replays `src/lib.rs` on respawn!
    let _ = sess.get_diagnostics(Some(Path::new("a.py")))?;
    assert!(
        !bus.snapshot()
            .iter()
            .any(|e| matches!(e.tool, ToolId::Ruff | ToolId::Ty) && e.method == "textDocument/didOpen"),
        "lightweight Ruff/Ty (weight 1) should NOT have been evicted before RustAnalyzer (weight 2)"
    );

    bus.clear();
    let _ = sess.get_diagnostics(Some(Path::new("src/other.rs")))?;
    let lib_rs_uri = kvor_core::path_to_file_uri(
        &AllowedRoots::new([&tmp.0])?.validate_workspace_dir(&tmp.0)?.join("src/lib.rs"),
    )?;
    assert!(
        bus.wait_until(Duration::from_millis(500), |evs| {
            evs.iter().any(|e| {
                e.tool == ToolId::RustAnalyzer
                    && e.method == "textDocument/didOpen"
                    && kvor_lsp::norm_uri(&e.uri) == kvor_lsp::norm_uri(&lib_rs_uri)
            })
        }),
        "respawned RustAnalyzer must replay resident DiskTruth for src/lib.rs; events={:?}",
        bus.snapshot()
    );

    // 1b. Verify Gopls (weight 2) also evicts before Tvek (weight 1) when more recently used.
    let bus_w2 = EventBus::new();
    let sess_w2 = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(Arc::clone(&bus_w2), Arc::clone(&faults)),
        1 << 20,
    )?
    .with_tool_filter(ToolFilter::all())
    .with_max_lsp_procs(2);
    let t_tv_start = Instant::now();
    let _ = sess_w2.get_diagnostics(Some(Path::new("leased.json")))?;
    thread::sleep(Duration::from_millis(5));
    let _ = sess_w2.get_diagnostics(Some(Path::new("main.go")))?;
    let delta_go = t_tv_start.elapsed();
    let t_go_done = Instant::now();
    if let Some(rem) = (delta_go + Duration::from_millis(15)).checked_sub(t_go_done.elapsed()) {
        thread::sleep(rem);
    }
    assert_eq!(sess_w2.active_server_count(), 2);

    bus_w2.clear();
    let _ = sess_w2.get_diagnostics(Some(Path::new("schema.xml")))?;
    let _ = sess_w2.get_diagnostics(Some(Path::new("leased.json")))?;
    assert!(
        !bus_w2
            .snapshot()
            .iter()
            .any(|e| e.tool == ToolId::Tvek && e.method == "textDocument/didOpen"),
        "lightweight Tvek (weight 1) should NOT have been evicted before Gopls (weight 2)"
    );
    bus_w2.clear();
    let _ = sess_w2.get_diagnostics(Some(Path::new("other.go")))?;
    let main_go_uri = kvor_core::path_to_file_uri(
        &AllowedRoots::new([&tmp.0])?.validate_workspace_dir(&tmp.0)?.join("main.go"),
    )?;
    assert!(
        bus_w2.wait_until(Duration::from_millis(500), |evs| {
            evs.iter().any(|e| {
                e.tool == ToolId::Gopls
                    && e.method == "textDocument/didOpen"
                    && kvor_lsp::norm_uri(&e.uri) == kvor_lsp::norm_uri(&main_go_uri)
            })
        }),
        "respawned Gopls must replay resident DiskTruth for main.go; events={:?}",
        bus_w2.snapshot()
    );
    sess_w2.shutdown();

    // 2. Deterministic scanner lease deferral (Condvar gate, zero sleep)
    let _ = sess.get_diagnostics(Some(Path::new("leased.json")))?;
    sess.scan_once();
    bus.clear();

    let gate = BlockGate::new();
    *lock_guard(&faults.diag_gate) = Some((ToolId::Tvek, Arc::clone(&gate)));

    let leased_path = tmp.0.join("leased.json");
    thread::scope(|scope| -> TestResult {
        let worker = scope.spawn(|| {
            sess.validate_edit(
                Path::new("leased.json"),
                Some(&[HunkEdit {
                    old_text: "1".into(),
                    new_text: "2".into(),
                    occurrence: None,
                }]),
                None,
                false,
                false,
            )
        });
        assert!(gate.wait_entered(Duration::from_secs(2)), "validate_edit did not enter diagnostic gate");

        // External disk edit while URI is actively leased!
        fs::write(&leased_path, "{\"v\": 999}\n")?;
        sess.scan_once();
        assert!(
            !bus.snapshot()
                .iter()
                .any(|e| e.tool == ToolId::Tvek && e.method == "workspace/didChangeWatchedFiles"),
            "scanner must defer leased URI while SpeculativeLease is active"
        );

        gate.release();
        let rep = worker.join().map_err(|_| "worker panicked")??;
        assert!(rep.clean && !rep.committed);
        Ok(())
    })?;

    *lock_guard(&faults.diag_gate) = None;
    bus.clear();
    sess.scan_once();
    assert!(
        bus.wait_until(Duration::from_millis(500), |evs| {
            evs.iter()
                .any(|e| e.tool == ToolId::Tvek && e.method == "workspace/didChangeWatchedFiles")
                && evs.iter().any(|e| {
                    e.tool == ToolId::Tvek
                        && e.method == "textDocument/didChange"
                        && e.text.as_deref() == Some("{\"v\": 999}\n")
                })
        }),
        "post-lease scanner sweep must sync deferred external edit and emit didChangeWatchedFiles; events={:?}",
        bus.snapshot()
    );

    sess.shutdown();
    Ok(())
}

#[test]
fn max_lsp_procs_one_sequential_python_happy_path() -> TestResult {
    let tmp = TempWorkspace::new("max1-ok")?;
    fs::write(tmp.0.join("seq.py"), "import sys\nx: int = 1\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let sess = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(bus, faults),
        1 << 20,
    )?
    .with_max_lsp_procs(1);

    let (rep, _) = sess.get_diagnostics(Some(Path::new("seq.py")))?;
    assert!(!rep.degraded && rep.warning_count == 1 && sess.active_server_count() <= 1);

    let l2 = OneBasedLine::new(2).ok_or("line 2")?;
    let sym = sess.inspect_symbol(Path::new("seq.py"), l2, Some("x"), 0, None, false, 5, None)?;
    assert_eq!(sym.hover.as_deref(), Some("hover:ty"));
    assert!(sess.active_server_count() <= 1);

    let fx = sess.apply_safe_fixes(Path::new("seq.py"), true)?;
    assert!(fx.changed && sess.active_server_count() <= 1);
    assert_eq!(fs::read_to_string(tmp.0.join("seq.py"))?, "x: int = 1\n");

    let ve = sess.validate_edit(
        Path::new("seq.py"),
        Some(&[HunkEdit {
            old_text: "1".into(),
            new_text: "2".into(),
            occurrence: None,
        }]),
        None,
        true,
        false,
    )?;
    assert!(ve.clean && ve.committed && !ve.degraded && sess.active_server_count() <= 1);
    assert_eq!(fs::read_to_string(tmp.0.join("seq.py"))?, "x: int = 2\n");
    assert_eq!(sess.get_diagnostics(Some(Path::new("seq.py")))?.0.diagnostics.len(), 0);

    // Brand-new file under --max-lsp-procs 1: rejected edit leaves 0 disk files, clean edit commits atomically
    let new_bad = sess.validate_edit(
        Path::new("brand_new.py"),
        None,
        Some("bad: int = 'TY_ERR'\n"),
        true,
        false,
    )?;
    assert!(!new_bad.clean && !new_bad.committed && !tmp.0.join("brand_new.py").exists());
    assert!(sess.active_server_count() <= 1);

    let new_ok = sess.validate_edit(
        Path::new("brand_new.py"),
        None,
        Some("ok_val: int = 7\n"),
        true,
        false,
    )?;
    assert!(new_ok.clean && new_ok.committed && tmp.0.join("brand_new.py").exists());
    assert_eq!(fs::read_to_string(tmp.0.join("brand_new.py"))?, "ok_val: int = 7\n");
    assert_eq!(sess.get_diagnostics(Some(Path::new("brand_new.py")))?.0.error_count, 0);
    assert!(sess.active_server_count() <= 1);

    sess.shutdown();
    Ok(())
}

#[test]
fn max_lsp_procs_one_partial_failure_rollback_and_pool_cap() -> TestResult {
    let tmp = TempWorkspace::new("max1-deg")?;
    fs::write(tmp.0.join("seq.py"), "x: int = 1\n")?;

    let bus = EventBus::new();
    let faults = Arc::new(FaultConfig::default());
    let sess = WorkspaceSession::with_spawner(
        AllowedRoots::new([&tmp.0])?,
        &tmp.0,
        build_mock_spawner(Arc::clone(&bus), Arc::clone(&faults)),
        1 << 20,
    )?
    .with_max_lsp_procs(1);

    // Partial degradation under --max-lsp-procs 1: Ruff fails on speculative v+1 while Ty succeeds!
    // Must NOT exceed max_lsp_procs == 1 and must NOT leave Ruff holding speculative `'RUFF_ERR'` buffer!
    faults.ruff_rpc_error_on_spec.store(true, Ordering::SeqCst);
    let edit = [HunkEdit {
        old_text: "1".into(),
        new_text: "'RUFF_ERR'".into(),
        occurrence: None,
    }];
    let deg = sess.validate_edit(Path::new("seq.py"), Some(&edit), None, true, false)?;
    faults.ruff_rpc_error_on_spec.store(false, Ordering::SeqCst);

    assert!(deg.degraded && !deg.clean && !deg.committed);
    let live_after_deg = sess.active_server_count();
    assert_eq!(fs::read_to_string(tmp.0.join("seq.py"))?, "x: int = 1\n");

    let (post, _) = sess.get_diagnostics(Some(Path::new("seq.py")))?;
    sess.shutdown();
    assert!(
        live_after_deg <= 1 && post.diagnostics.is_empty(),
        "--max-lsp-procs 1 partial failure invariant broken: live_servers={live_after_deg} (expected <= 1), post_diags={:?} (expected [])",
        post.diagnostics
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn directory_get_diagnostics_five_subprojects_enforces_max_lsp_procs_two() -> TestResult {
    let tmp = TempWorkspace::new("five-subroots")?;
    fs::write(tmp.0.join(".gitignore"), "Cargo.toml\n")?;
    for idx in 0..5_usize {
        let crate_dir = tmp.0.join(format!("crate_{idx}"));
        fs::create_dir_all(crate_dir.join("src"))?;
        fs::write(
            crate_dir.join("Cargo.toml"),
            format!("[package]\nname = \"crate_{idx}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )?;
        fs::write(
            crate_dir.join("src/lib.rs"),
            format!("pub fn f_{idx}() {{ let _x: i32 = \"RA_SUBROOT_ERR_{idx}\"; }}\n"),
        )?;
    }

    let sess_slot: Arc<Mutex<Option<Weak<WorkspaceSession>>>> = Arc::new(Mutex::new(None));
    let peak_pool = Arc::new(AtomicUsize::new(0));
    let seen_subroots: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));

    let slot_sp = Arc::clone(&sess_slot);
    let peak_sp = Arc::clone(&peak_pool);
    let roots_sp = Arc::clone(&seen_subroots);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root_uri| {
        assert_eq!(tool, ToolId::RustAnalyzer);
        {
            let mut roots = lock_guard(&roots_sp);
            if !roots.contains(&subroot.to_path_buf()) {
                roots.push(subroot.to_path_buf());
            }
        }
        let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
        let mut reader = BufReader::new(ChanReader(c2s_rx, Cursor::new(Vec::new())));
        let mut writer = BufWriter::new(ChanWriter(s2c_tx));
        let slot_bg = Arc::clone(&slot_sp);
        let peak_bg = Arc::clone(&peak_sp);

        thread::spawn(move || {
            let (mut rb, mut wb) = (Vec::new(), Vec::new());
            let mut docs: HashMap<String, String> = HashMap::new();
            while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut rb) {
                if let Some(weak) = lock_guard(&slot_bg).as_ref()
                    && let Some(sess_arc) = weak.upgrade()
                {
                    peak_bg.fetch_max(sess_arc.active_server_count(), Ordering::SeqCst);
                }
                let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(params) = msg.get("params") {
                    let td = params.get("textDocument");
                    let uri = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
                    let body = td
                        .and_then(|d| d.get("text"))
                        .or_else(|| {
                            params
                                .get("contentChanges")
                                .and_then(JsonValue::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(|c| c.get("text"))
                        })
                        .and_then(JsonValue::as_str);
                    if let Some(text) = body {
                        docs.insert(uri.to_owned(), text.to_owned());
                    } else if method == "textDocument/didClose" {
                        docs.remove(uri);
                    }
                }
                let Some(id) = msg.get("id").cloned() else {
                    continue;
                };
                let uri = msg
                    .get("params")
                    .and_then(|p| p.get("textDocument"))
                    .and_then(|d| d.get("uri"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let cur_text = docs.get(uri).map_or("", String::as_str);
                let res = match method {
                    "initialize" => parse_json(
                        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#,
                    )
                    .unwrap_or(JsonValue::Null),
                    "textDocument/diagnostic" => {
                        let items = if cur_text.contains("RA_SUBROOT_ERR_") {
                            vec![obj([
                                ("range", line_range_json(0, 0, 12)),
                                ("severity", 1.into()),
                                ("code", "E0308".into()),
                                ("source", "rust-analyzer".into()),
                                ("message", "mismatched types".into()),
                            ])]
                        } else {
                            Vec::new()
                        };
                        obj([("kind", "full".into()), ("items", JsonValue::Array(items))])
                    }
                    "shutdown" => {
                        let _ = write_content_length_frame(
                            &mut writer,
                            &rpc_response_ok(id, JsonValue::Null),
                            &mut wb,
                        );
                        break;
                    }
                    _ => JsonValue::Null,
                };
                let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, res), &mut wb);
            }
        });

        Ok(LspServerHandle::from_io(
            LspSpawnConfig::new("rust-analyzer", PathBuf::from("/mock-ra"), Vec::new(), root_uri, subroot.to_path_buf()),
            ChanReader(s2c_rx, Cursor::new(Vec::new())),
            ChanWriter(c2s_tx),
        )?)
    });

    let sess = Arc::new(
        WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, spawner, 1 << 20)?
            .with_trust_policy(TrustPolicy::for_cli_root(&tmp.0)?)
            .with_max_lsp_procs(2),
    );
    *lock_guard(&sess_slot) = Some(Arc::downgrade(&sess));

    // Cold directory pass across G = 5 subprojects with max_lsp_procs = 2
    let (cold_rep, is_dir) = sess.get_diagnostics(None)?;
    assert!(is_dir && !cold_rep.degraded);
    assert_eq!((cold_rep.checked_files, cold_rep.error_count), (5, 5));
    assert_eq!(lock_guard(&seen_subroots).len(), 5, "all 5 Cargo subroots must be isolated");
    assert!(
        sess.active_server_count() <= 2 && peak_pool.load(Ordering::SeqCst) <= 2,
        "pool exceeded max_lsp_procs=2: active={}, peak={}",
        sess.active_server_count(),
        peak_pool.load(Ordering::SeqCst)
    );
    for idx in 0..5_usize {
        let expected_file = format!("crate_{idx}/src/lib.rs");
        assert!(
            cold_rep.diagnostics.iter().any(|d| d.file == expected_file),
            "missing diagnostic from {expected_file}: {:?}",
            cold_rep.diagnostics
        );
    }

    // Populate OverlayInner across all 5 subprojects, fix crate_3 on disk, and verify warm directory pass
    for idx in 0..5_usize {
        let rel = format!("crate_{idx}/src/lib.rs");
        let _ = sess.get_diagnostics(Some(Path::new(&rel)))?;
        assert!(sess.active_server_count() <= 2);
    }
    fs::write(tmp.0.join("crate_3/src/lib.rs"), "pub fn f_3() -> i32 { 42 }\n")?;

    let (warm_rep, warm_dir) = sess.get_diagnostics(None)?;
    assert!(warm_dir && !warm_rep.degraded);
    assert_eq!((warm_rep.checked_files, warm_rep.error_count), (5, 4));
    assert!(
        sess.active_server_count() <= 2 && peak_pool.load(Ordering::SeqCst) <= 2,
        "warm pass exceeded max_lsp_procs=2: active={}, peak={}",
        sess.active_server_count(),
        peak_pool.load(Ordering::SeqCst)
    );

    sess.shutdown();
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn validate_edit_cross_file_150_empty_items_preserves_extra_buffers_line_hash() -> TestResult {
    let tmp = TempWorkspace::new("xfile-151")?;
    fs::write(tmp.0.join("api.py"), "def entry(v: int) -> int:\n    return v\n")?;

    let mut clean_uris = Vec::with_capacity(150);
    for idx in 0..150_usize {
        let path = tmp.0.join(format!("clean_{idx:03}.py"));
        fs::write(&path, format!("CLEAN_{idx} = {idx}\n"))?;
        clean_uris.push(kvor_core::path_to_file_uri(
            &AllowedRoots::new([&tmp.0])?
                .validate_workspace_dir(&tmp.0)?
                .join(format!("clean_{idx:03}.py")),
        )?);
    }

    // File #151 has 3 distinct lines sharing the exact same (severity, source, code, message):
    // - Line 0: present in baseline & speculative -> pre_existing (1)
    // - Line 1: present in baseline only -> resolved (1)
    // - Line 2: present in speculative only -> introduced (1)
    // If the 150 empty items exhausted MAX_EXTRA_BUFFERS (128), all 3 lines would hash `""` and collide!
    fs::write(
        tmp.0.join("caller_151.py"),
        "keep_err = old_bad(0)\nfixed_err = was_bad(1)\nintro_err = now_bad(2)\n",
    )?;
    let caller_151_uri = kvor_core::path_to_file_uri(
        &AllowedRoots::new([&tmp.0])?
            .validate_workspace_dir(&tmp.0)?
            .join("caller_151.py"),
    )?;

    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, root_uri| {
        let ((c2s_tx, c2s_rx), (s2c_tx, s2c_rx)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
        let mut reader = BufReader::new(ChanReader(c2s_rx, Cursor::new(Vec::new())));
        let mut writer = BufWriter::new(ChanWriter(s2c_tx));
        let clean_list = clean_uris.clone();
        let target_151 = caller_151_uri.clone();

        thread::spawn(move || {
            let (mut rb, mut wb) = (Vec::new(), Vec::new());
            let mut docs: HashMap<String, String> = HashMap::new();
            while let Ok(Some(msg)) = read_content_length_frame(&mut reader, &mut rb) {
                let method = msg.get("method").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(params) = msg.get("params") {
                    let td = params.get("textDocument");
                    let uri = td.and_then(|d| d.get("uri")).and_then(JsonValue::as_str).unwrap_or("");
                    let body = td
                        .and_then(|d| d.get("text"))
                        .or_else(|| {
                            params
                                .get("contentChanges")
                                .and_then(JsonValue::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(|c| c.get("text"))
                        })
                        .and_then(JsonValue::as_str);
                    if let Some(text) = body {
                        docs.insert(uri.to_owned(), text.to_owned());
                    }
                }
                let Some(id) = msg.get("id").cloned() else {
                    continue;
                };
                let is_spec = docs.values().any(|body| body.contains("BREAKING_EDIT"));
                let mk_diag = |ln: u32| {
                    obj([
                        ("range", line_range_json(ln, 0, 18)),
                        ("severity", 1.into()),
                        ("code", "E_CALL".into()),
                        ("source", "ty".into()),
                        ("message", "incompatible argument".into()),
                    ])
                };
                let res = match method {
                    "initialize" => parse_json(if tool == ToolId::Ty {
                        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":{"workspaceDiagnostics":true}}}"#
                    } else {
                        r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true}}"#
                    })
                    .unwrap_or(JsonValue::Null),
                    "textDocument/diagnostic" => {
                        obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))])
                    }
                    "workspace/diagnostic" if tool == ToolId::Ty => {
                        let mut ws_items: Vec<JsonValue> = clean_list
                            .iter()
                            .map(|u| {
                                obj([
                                    ("kind", "full".into()),
                                    ("uri", u.as_str().into()),
                                    ("items", JsonValue::Array(Vec::new())),
                                ])
                            })
                            .collect();
                        let caller_diags = if is_spec {
                            vec![mk_diag(0), mk_diag(2)]
                        } else {
                            vec![mk_diag(0), mk_diag(1)]
                        };
                        ws_items.push(obj([
                            ("kind", "full".into()),
                            ("uri", target_151.as_str().into()),
                            ("items", JsonValue::Array(caller_diags)),
                        ]));
                        obj([("items", JsonValue::Array(ws_items))])
                    }
                    "shutdown" => {
                        let _ = write_content_length_frame(
                            &mut writer,
                            &rpc_response_ok(id, JsonValue::Null),
                            &mut wb,
                        );
                        break;
                    }
                    _ => JsonValue::Null,
                };
                let _ = write_content_length_frame(&mut writer, &rpc_response_ok(id, res), &mut wb);
            }
        });

        Ok(LspServerHandle::from_io(
            LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/mock-py"), Vec::new(), root_uri, subroot.to_path_buf()),
            ChanReader(s2c_rx, Cursor::new(Vec::new())),
            ChanWriter(c2s_tx),
        )?)
    });

    let sess = WorkspaceSession::with_spawner(AllowedRoots::new([&tmp.0])?, &tmp.0, spawner, 1 << 20)?;
    let report = sess.validate_edit(
        Path::new("api.py"),
        Some(&[HunkEdit {
            old_text: "return v".into(),
            new_text: "return v # BREAKING_EDIT".into(),
            occurrence: None,
        }]),
        None,
        true,
        true,
    )?;
    sess.shutdown();

    assert!(
        !report.clean && !report.committed && !report.degraded,
        "expected cross-file introduced error on file #151 to block commit: {report:?}"
    );
    assert_eq!(
        (report.introduced_error_count, report.resolved_count, report.pre_existing_count),
        (1, 1, 1),
        "MAX_EXTRA_BUFFERS line-hash classification failed for file #151: {report:?}"
    );
    assert_eq!(report.introduced_diagnostics.len(), 1);
    assert_eq!(
        (report.introduced_diagnostics[0].file.as_str(), report.introduced_diagnostics[0].line),
        ("caller_151.py", 3)
    );
    Ok(())
}
