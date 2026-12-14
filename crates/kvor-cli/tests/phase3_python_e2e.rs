#![forbid(unsafe_code)]

use kvor_core::{ToolId, resolve_tool};
use kvor_json::{JsonValue, obj, parse_json, parse_json_bytes, rpc_request, to_json_string};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static CLI_P3_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> io::Result<Self> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "qa-cli-p3-{tag}-{}-{}",
            std::process::id(),
            CLI_P3_SEQ.fetch_add(1, Ordering::Relaxed)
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

fn tool_call(id: u64, name: &str, args: JsonValue) -> JsonValue {
    rpc_request(id, "tools/call", obj([("name", name.into()), ("arguments", args)]))
}

fn extract_tool_payload(reply: &JsonValue) -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
    let result = reply.get("result").ok_or("missing rpc result")?;
    let is_error = result.get("isError").and_then(JsonValue::as_bool).ok_or("missing isError")?;
    let text = result
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .ok_or("missing content[0].text")?;
    Ok((is_error, parse_json(text)?))
}

#[test]
fn cli_max_lsp_procs_boundary_exit_codes() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_kvor");
    let tmp = TempDir::new("bounds")?;
    fs::write(tmp.0.join("ok.json"), "{\"ok\": true}\n")?;

    for bad in ["0", "33", "-1", "999999999999999999999", "NaN", "abc", ""] {
        let chk_space = Command::new(bin)
            .current_dir(&tmp.0)
            .args(["check", ".", "--max-lsp-procs", bad])
            .output()?;
        assert_eq!(
            chk_space.status.code(),
            Some(2),
            "`kvor check --max-lsp-procs {bad}` must exit 2, got {:?}",
            chk_space.status.code()
        );

        let chk_eq = Command::new(bin)
            .current_dir(&tmp.0)
            .arg("check")
            .arg(".")
            .arg(format!("--max-lsp-procs={bad}"))
            .output()?;
        assert_eq!(
            chk_eq.status.code(),
            Some(2),
            "`kvor check --max-lsp-procs={bad}` must exit 2"
        );

        let mcp_bad = Command::new(bin)
            .current_dir(&tmp.0)
            .args(["mcp", "--max-lsp-procs", bad])
            .stdin(Stdio::null())
            .output()?;
        assert_eq!(
            mcp_bad.status.code(),
            Some(2),
            "`kvor mcp --max-lsp-procs {bad}` must exit 2"
        );
    }

    let missing_val = Command::new(bin)
        .current_dir(&tmp.0)
        .args(["check", ".", "--max-lsp-procs"])
        .output()?;
    assert_eq!(missing_val.status.code(), Some(2));

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_live_python_check_mcp_multilsp_and_gitignore_e2e() -> TestResult {
    assert!(
        resolve_tool(ToolId::Ruff).is_some() && resolve_tool(ToolId::Ty).is_some(),
        "ruff and ty must both be installed on this host"
    );

    let bin = env!("CARGO_BIN_EXE_kvor");
    let tmp = TempDir::new("live-e2e")?;
    let ws = tmp.0.join("py_repo");
    let stats_dir = tmp.0.join("stats");
    fs::create_dir_all(ws.join(".git"))?;
    fs::create_dir_all(ws.join(".venv"))?;
    fs::create_dir_all(ws.join("generated"))?;

    fs::write(
        ws.join("pyproject.toml"),
        "[project]\nname = \"kvor-cli-py-e2e\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\n",
    )?;
    fs::write(ws.join(".gitignore"), "generated/\n*.skip.py\npyproject.toml\n")?;
    fs::write(ws.join(".kvorignore"), "!.env\n!.git/config\n!.venv/ignored.py\n")?;
    fs::write(ws.join(".env"), "TOKEN=secret\n")?;
    fs::write(ws.join(".git/config"), "[core]\n")?;
    fs::write(ws.join(".venv/ignored.py"), "BROKEN: int = 'ignored'\n")?;
    fs::write(ws.join("generated/gen.py"), "BROKEN_GEN: int = 'ignored'\n")?;
    fs::write(ws.join("bad.skip.py"), "BROKEN_SKIP: int = 'ignored'\n")?;

    // Symlinked .gitignore in subdir pointing outside workspace must be rejected
    let outside_ig = tmp.0.join("outside_ig");
    fs::write(&outside_ig, "*.py\n")?;
    fs::create_dir_all(ws.join("pkg"))?;
    let _ = make_file_symlink(&outside_ig, &ws.join("pkg/.gitignore"));

    fs::write(
        ws.join("pkg/b.py"),
        "def multiply(left: int, right: int) -> int:\n    return left * right\n",
    )?;
    fs::write(
        ws.join("a.py"),
        "import os\nfrom pkg.b import multiply\n\nWRONG_TYPE: int = \"bad\"\n\n\ndef run(v: int) -> int:\n    return multiply(v, 2)\n",
    )?;

    // 1. `kvor check . --max-lsp-procs 1 --json` exercises sequential ruff + ty + .gitignore/.kvorignore pruning
    let check_out = Command::new(bin)
        .current_dir(&ws)
        .args(["check", ".", "--max-lsp-procs", "1", "--json"])
        .output()?;
    assert_eq!(check_out.status.code(), Some(1), "stderr={}", String::from_utf8_lossy(&check_out.stderr));
    let check_json = parse_json_bytes(&check_out.stdout)?;
    assert_eq!(
        check_json.get("checked_files").and_then(JsonValue::as_u64),
        Some(2),
        "only a.py and pkg/b.py must be checked (symlinked pkg/.gitignore rejected, .gitignore/.kvorignore/secrets pruned): {check_json:?}"
    );
    let diags = check_json
        .get("diagnostics")
        .and_then(JsonValue::as_array)
        .ok_or("missing diagnostics")?;
    assert!(
        diags.iter().any(|d| d.get("source").and_then(JsonValue::as_str).is_some_and(|s| s.to_ascii_lowercase().contains("ruff")))
            && diags.iter().any(|d| d.get("source").and_then(JsonValue::as_str).is_some_and(|s| s.to_ascii_lowercase().contains("ty"))),
        "expected merged ruff + ty diagnostics from CLI check: {diags:?}"
    );

    // 2. Live `kvor mcp` subprocess over stdio -> `kvor stats --json` verifying `"multi"` telemetry
    let mut mcp = Command::new(bin)
        .env("KVOR_STATS_DIR", &stats_dir)
        .args(["mcp", "--workspace"])
        .arg(&ws)
        .args(["--max-lsp-procs", "4"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = mcp.stdin.take() {
        let requests = [
            rpc_request(1, "initialize", obj([("protocolVersion", "2025-06-18".into())])),
            tool_call(2, "get_diagnostics", obj([("path", "a.py".into())])),
            tool_call(3, "apply_safe_fixes", obj([("path", "a.py".into()), ("format", true.into())])),
            tool_call(
                4,
                "inspect_symbol",
                obj([("file", "a.py".into()), ("line", 7.into()), ("symbol", "multiply".into())]),
            ),
            tool_call(
                5,
                "validate_edit",
                obj([
                    ("file", "a.py".into()),
                    (
                        "edits",
                        JsonValue::Array(vec![obj([
                            ("old_text", "multiply(v, 2)".into()),
                            ("new_text", "multiply(v, \"oops\")".into()),
                        ])]),
                    ),
                    ("write_if_clean", true.into()),
                ]),
            ),
            tool_call(
                6,
                "validate_edit",
                obj([
                    ("file", "a.py".into()),
                    (
                        "edits",
                        JsonValue::Array(vec![obj([
                            ("old_text", "WRONG_TYPE: int = \"bad\"".into()),
                            ("new_text", "WRONG_TYPE: int = 10".into()),
                        ])]),
                    ),
                    ("write_if_clean", true.into()),
                ]),
            ),
        ];
        for req in requests {
            stdin.write_all(to_json_string(&req).as_bytes())?;
            stdin.write_all(b"\n")?;
        }
        stdin.flush()?;
    }

    let mcp_out = mcp.wait_with_output()?;
    assert!(
        mcp_out.status.success() && mcp_out.stderr.is_empty(),
        "mcp stderr={}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let replies: Vec<JsonValue> = String::from_utf8(mcp_out.stdout)?
        .lines()
        .map(|ln| parse_json_bytes(ln.as_bytes()))
        .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), 6);

    let (diag_err, diag_payload) = extract_tool_payload(&replies[1])?;
    assert!(!diag_err && diag_payload.get("error_count").and_then(JsonValue::as_u64).unwrap_or(0) >= 1);

    let (fix_err, fix_payload) = extract_tool_payload(&replies[2])?;
    assert!(!fix_err && fix_payload.get("changed").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!(fix_payload.get("remaining_error_count").and_then(JsonValue::as_u64), Some(1));

    let (sym_err, sym_payload) = extract_tool_payload(&replies[3])?;
    assert!(!sym_err);
    assert!(
        sym_payload
            .get("definitions")
            .and_then(JsonValue::as_array)
            .is_some_and(|defs| defs.iter().any(|d| d.get("file").and_then(JsonValue::as_str) == Some("pkg/b.py"))),
        "expected pkg/b.py definition in MCP inspect_symbol: {sym_payload:?}"
    );

    let (bad_ve_err, bad_ve_payload) = extract_tool_payload(&replies[4])?;
    assert!(!bad_ve_err && bad_ve_payload.get("committed").and_then(JsonValue::as_bool) == Some(false));

    let (ok_ve_err, ok_ve_payload) = extract_tool_payload(&replies[5])?;
    assert!(!ok_ve_err && ok_ve_payload.get("committed").and_then(JsonValue::as_bool) == Some(true));

    let final_a = fs::read_to_string(ws.join("a.py"))?;
    assert!(!final_a.contains("import os") && final_a.contains("WRONG_TYPE: int = 10") && final_a.contains("multiply(v, 2)"));

    let stats_out = Command::new(bin)
        .env("KVOR_STATS_DIR", &stats_dir)
        .args(["stats", "--json"])
        .output()?;
    assert!(stats_out.status.success());
    let stats_json = parse_json_bytes(&stats_out.stdout)?;
    let by_lsp = stats_json
        .get("by_lsp_language")
        .and_then(JsonValue::as_array)
        .ok_or("missing by_lsp_language")?;
    assert!(
        by_lsp.iter().any(|row| {
            row.get("lsp_tool").and_then(JsonValue::as_str) == Some("multi")
                && row.get("language").and_then(JsonValue::as_str) == Some("python")
                && row.get("calls").and_then(JsonValue::as_u64).unwrap_or(0) >= 3
        }),
        "expected multi/python telemetry bucket with >= 3 calls: {by_lsp:?}"
    );

    Ok(())
}
