# `kvor`

**Zero-dependency, pure-`std` Rust 2024 multi-LSP multiplexer, verified tool registry, and `stdio` MCP server.**

`kvor` compiles to a single static binary with **0 external crates** (`#![forbid(unsafe_code)]`, Rust `1.85+`), giving AI coding agents and CLI workflows warm, sub-second compiler/linter feedback across polyglot repositories without node/Python runtime bloat or supply-chain sprawl.

It combines three pure-`std` subsystems:

- **Multi-LSP Multiplexer (`kvor-core` + `kvor-lsp`)**: Supervises child language servers per `(ToolId, SubprojectRoot)`, fanning out polyglot files concurrently (e.g. `.py` to `ruff` + `ty`) with stat-on-access freshness, a `2s` `.gitignore`/`.kvorignore` scanner, and weighted LRU eviction.
- **Verified Tool Registry (`kvor-registry`)**: Deterministic, offline-by-default installer targeting `~/.kvor/bin` with compiled-in `github.com` release pins, in-tree FIPS 180-4 SHA-256 verification, and `tar -tvf` Zip-Slip preflight auditing.
- **`stdio` MCP Server (`kvor-mcp`)**: Token-budgeted JSON-RPC 2.0 MCP server (`stdin`/`stdout`, logs strictly to `stderr`) exposing a focused 5-tool surface with hunk-based speculative edit validation and RAII rollback.

---

## Supported Language Servers

| Server | Source | Languages / Extensions | Role & Notes |
| :--- | :--- | :--- | :--- |
| **`tvek`** (`0.1.6`) | `kvor install` or `$PATH` | JSON, JSONC (`.json`, `.jsonc`) | `tvek server` — syntax, formatting, diagnostics |
| **`svol`** (`0.1.0`) | `kvor install` or `$PATH` | XML, XSD, SVG (`.xml`, `.xsd`, `.svg`) | `svol server` — XML/schema validation & formatting |
| **`ruff`** (`0.17.7`) | `kvor install` or `$PATH` | Python (`.py`, `.pyi`) | `ruff server` — lint diagnostics, `source.fixAll`, formatting |
| **`ty`** (`1.4.0`) | `kvor install` or `$PATH` | Python (`.py`, `.pyi`) | `ty server` — type diagnostics, hover, definitions, references |
| **`rust-analyzer`** | `$PATH` only | Rust (`.rs`) | Gated by `kvor trust` (or `--trust-workspace`) |
| **`gopls`** | `$PATH` only | Go (`.go`) | `gopls serve` — spawned with `GOTOOLCHAIN=local` & `GOFLAGS` cleared |

- Managed binaries resolve from `~/.kvor/bin` first, then `$PATH`.
- Subproject roots resolve to the nearest ancestor containing `ruff.toml`/`.ruff.toml`/`pyproject.toml` (`ruff`), `ty.toml`/`pyproject.toml` (`ty`), `Cargo.toml` (`rust-analyzer`), or `go.mod`/`go.work` (`gopls`).
- Python `.py`/`.pyi` files fan out concurrently to both `ruff` and `ty`, deduplicating overlapping diagnostics and preferring `ty` for `inspect_symbol` and `ruff` for `apply_safe_fixes`.
- Compiled-in registry pins cover 6 targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, and `aarch64-pc-windows-msvc`.

---

## Quick Start

### 1. Build from Source

Requires Rust `1.85+` (2024 edition):

```sh
cargo build --release --locked
```

The static binary is emitted at `target/release/kvor` (or `target\release\kvor.exe` on Windows).

### 2. Install & Inspect Managed Language Servers

```sh
# Install all 4 registry-managed tools (tvek, svol, ruff, ty) into ~/.kvor/bin
kvor install --all

# Check installed versions, digests, and drift
kvor list

# Update all installed managed tools (or a single tool: `kvor update ruff`)
kvor update

# Remove a managed tool
kvor remove svol

# Probe all 6 supported language servers (~/.kvor/bin and $PATH)
kvor doctor
```

All registry commands (`install`, `update`, `list`, `remove`) and `doctor` also accept `--json`. `kvor install` accepts `<tool | --all> [--force] [--json]`.

### 3. Check a Workspace

```sh
kvor check src/
kvor check . --workspace /path/to/repo --max-lsp-procs 8 --json
```

Exit codes: `0` clean, `1` errors reported, `2` CLI/runtime/missing-tool error, `3` all checked files skipped because their server requires workspace trust.

### 4. Run as an MCP Server (`stdio`)

```sh
kvor mcp --workspace /path/to/repo
```

Optional flags: `--allowed-root <dir>` (repeatable; defaults to `--workspace` or CWD), `--max-lsp-procs <1..32>` (default `4`), `--trust-workspace`.

Example MCP client configuration (Claude Code / Antigravity; for VS Code `.vscode/mcp.json`, use `"servers"` as the top-level key):

```json
{
  "mcpServers": {
    "kvor": {
      "command": "kvor",
      "args": ["mcp", "--workspace", "/path/to/repo"]
    }
  }
}
```

### 5. Local Zero-Egress Telemetry & Workspace Trust

```sh
# View local aggregate call, latency, VFS hit rate, and token-savings metrics
kvor stats
kvor stats --workspace /path/to/repo --json
kvor stats --reset

# Opt in a Rust repository for rust-analyzer (interactive TTY y/N confirmation)
kvor trust /path/to/rust-repo
kvor trust --list
kvor trust --remove /path/to/rust-repo
```

- `kvor stats` reads local shards under `~/.kvor/stats/` (overridable via `KVOR_STATS_DIR`), stores only aggregate counters per `(workspace_key, mcp_tool, lsp_tool, language)` with zero file paths or code content, and emits zero extra bytes on the MCP wire.
- `kvor trust <dir>` requires an interactive terminal (`stdin` and `stderr` TTY) with no `--yes` bypass. For ephemeral sessions, pass `--trust-workspace` to `kvor check` or `kvor mcp`.

---

## MCP 5-Tool Surface

| Tool | Key Parameters | Purpose |
| :--- | :--- | :--- |
| **`set_workspace`** | `path` | Switch the active workspace within configured `--allowed-root` boundaries. |
| **`get_diagnostics`** | `path?`, `min_severity?`, `max_items?` | Query bounded LSP diagnostics (`error`/`warning`/`info`/`hint`; `1..100`, default `25`) for a file or workspace. |
| **`apply_safe_fixes`** | `path`, `format?` | Deterministically apply `source.fixAll` / `source.organizeImports` and formatting (`default: true`) atomically on disk. |
| **`inspect_symbol`** | `file`, `line`, `symbol?`, `occurrence?`, `col?`, `include_references?`, `max_references?`, `cursor?` | Resolve a 1-based line + symbol anchor (`±2` line window) to unified `hover`, `definition`, and paginated `references` (`1..50`, default `15`, partitioned into prod vs test). |
| **`validate_edit`** | `file`, `edits?`, `full_content?`, `write_if_clean?`, `cross_file?` | Speculatively apply hunk patches (`<= 128` `{old_text, new_text, occurrence?}`) or `full_content` (`<= 120` lines), compute net-new diagnostics, and either commit atomically (`write_if_clean: true` when clean and non-degraded) or roll back. |

---

## Security & Architecture Highlights

- **Zero External Crates & Safe Rust**: All 6 workspace crates (`kvor-json`, `kvor-lsp`, `kvor-registry`, `kvor-core`, `kvor-mcp`, `kvor-cli`) use only `std`, enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::print_stdout = "deny"` in library crates.
- **Explicit CLI-Only Network Egress**: `kvor mcp`, `kvor check`, `kvor doctor`, `kvor list`, `kvor remove`, `kvor stats`, and `kvor trust` perform zero network I/O. Only `kvor install` and `kvor update` fetch compiled-in `https://github.com/...` release archives via OS-pinned `curl` (`--proto =https --tlsv1.2 --max-filesize 262144000`).
- **Cryptographic & Archive Verification**: Downloaded archives are verified against compiled-in digests using an in-tree FIPS 180-4 `Sha256` implementation *before* extraction. `tar -tvf` output is audited to reject Zip-Slip (`..`), absolute paths, drive prefixes, symlinks, hardlinks, device nodes, `> 256` entries, or `> 500 MiB` uncompressed payloads, extracting only the single target binary into a `0o700` staging directory before atomic rename into `~/.kvor/bin`.
- **Workspace Confinement & Secret Denylist**: Paths are canonicalized and confined to `--allowed-root` (with Windows `\\?\` verbatim stripping and device-name rejection), capped at `10 MiB`, checked for binary NUL bytes, and blocked from reading/writing symlinks or secret paths (`.env*`, `*.pem`, `*.key`, `.git`, `.kvor`, etc.).
- **Subprocess Hardening & Trust Gate**: Child LSPs spawn directly without a shell, with API keys and credential env vars scrubbed. `gopls` is pinned to `GOTOOLCHAIN=local` with `GOFLAGS` removed; `rust-analyzer` is blocked on untrusted workspaces because Cargo build scripts and proc-macros execute repository code.
- **RAII Speculative Rollback**: `SpeculativeLease` tracks in-memory `didChange` overlays per URI under a `Condvar` lease; dry-runs, introduced errors, RPC timeouts, or thread panics deterministically dispatch `v+2` `DiskTruth` rollback to all routed child LSPs on `Drop`.

Further design details and trust boundaries are documented in [`docs/adr/`](docs/adr/):
- [ADR 0001: `kvor` Architecture](docs/adr/0001-kvor-architecture.md)
- [ADR 0002: Local Telemetry & Token Accounting](docs/adr/0002-local-telemetry-and-token-accounting.md)
- [ADR 0003: Multi-LSP Polyglot Multiplexing & Trust Gate](docs/adr/0003-phase3-multi-lsp-multiplexing.md)
- [ADR 0004: Verified Tool Registry](docs/adr/0004-phase4-verified-tool-registry.md)

---

## License

Dual-licensed under [`MIT OR Apache-2.0`](Cargo.toml).
