# `kvor`

**Zero-dependency, pure-`std` Rust 2024 multi-LSP multiplexer, verified tool registry, and `stdio` MCP server.**

`kvor` compiles to a single static binary with **0 external crates** (`#![forbid(unsafe_code)]`, Rust `1.85+`), giving AI coding agents and CLI workflows warm, sub-second compiler/linter feedback across polyglot repositories without node/Python runtime bloat or supply-chain sprawl.

It combines three pure-`std` subsystems:

- **Multi-LSP Multiplexer (`kvor-core` + `kvor-lsp`)**: Supervises 11 child language servers per `(ToolId, SubprojectRoot)`, fanning out polyglot files concurrently (`.py` to `ruff` + `ty`; `.js`/`.ts` to `biome` + `typescript-language-server`) with stat-on-access freshness, a `2s` `.gitignore`/`.kvorignore` scanner, and weighted LRU eviction.
- **Verified Tool Registry (`kvor-registry`)**: Deterministic, offline-by-default installer targeting `~/.kvor/bin` for 6 managed tools (`tvek`, `svol`, `ruff`, `ty`, `biome`, `taplo`) with compiled-in `github.com` release pins, in-tree FIPS 180-4 SHA-256 verification, `tar -tvf` Zip-Slip auditing, and bounded `gzip -dc` decompression.
- **`stdio` MCP Server (`kvor-mcp`)**: Token-budgeted JSON-RPC 2.0 MCP server (`stdin`/`stdout`, logs strictly to `stderr`) exposing a focused 6-tool surface (`set_workspace`, `get_diagnostics`, `apply_safe_fixes`, `inspect_symbol`, `validate_edit`, `file_outline`) with stateless `workspace?`, multi-file speculative validation, and `--read-only` enforcement.

---

## Supported Language Servers

| Server | Source | Languages / Extensions | Role & Notes |
| :--- | :--- | :--- | :--- |
| **`tvek`** (`0.1.6`) | `kvor install` or `$PATH` | JSON, JSONC (`.json`, `.jsonc`) | `tvek server` — syntax, formatting, diagnostics |
| **`svol`** (`0.1.0`) | `kvor install` or `$PATH` | XML, XSD, SVG (`.xml`, `.xsd`, `.svg`) | `svol server` — XML/schema validation & formatting |
| **`ruff`** (`0.17.7`) | `kvor install` or `$PATH` | Python (`.py`, `.pyi`) | `ruff server` — lint diagnostics, `source.fixAll`, formatting |
| **`ty`** (`1.4.0`) | `kvor install` or `$PATH` | Python (`.py`, `.pyi`) | `ty server` — type diagnostics, hover, definitions, references, call hierarchy |
| **`biome`** (`2.6.11`) | `kvor install` or `$PATH` | JS, TS, CSS (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.css`) | `biome lsp-proxy` — untrusted-safe lint, fix, formatting |
| **`taplo`** (`0.10.0`) | `kvor install` or `$PATH` | TOML (`.toml`) | `taplo lsp stdio` — TOML schema/syntax diagnostics & formatting |
| **`rust-analyzer`** | `$PATH` only | Rust (`.rs`) | Gated by `kvor trust` (or `--trust-workspace`) |
| **`gopls`** | `$PATH` only | Go (`.go`) | `gopls serve` — spawned with `GOTOOLCHAIN=local` & `GOFLAGS` cleared |
| **`typescript-language-server`** | `$PATH` only | TS, JS (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared; semantic partner to `biome` |
| **`svelteserver`** | `$PATH` only | Svelte (`.svelte`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared |
| **`astro-ls`** | `$PATH` only | Astro (`.astro`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared, confined `tsdk` probe |

- Managed binaries resolve from `~/.kvor/bin` first, then `$PATH`.
- Subproject roots resolve to the nearest ancestor matching each tool's marker files (`ruff.toml`/`.ruff.toml`/`pyproject.toml`, `ty.toml`/`pyproject.toml`, `biome.json`/`biome.jsonc`/`package.json`, `.taplo.toml`/`taplo.toml`, `Cargo.toml`, `go.mod`/`go.work`, `tsconfig.json`/`jsconfig.json`/`package.json`, `svelte.config.*`, `astro.config.*`).
- Python (`.py`/`.pyi`) fans out concurrently to `ruff` + `ty` (`ty` preferred for semantic queries, `ruff` for fixes). JS/TS fans out to `biome` + `typescript-language-server` (`typescript-language-server` preferred for semantic queries, `biome` for fixes); on untrusted workspaces `biome` still runs while `typescript-language-server` reports `untrusted_skipped`.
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
# Install all 6 registry-managed tools (tvek, svol, ruff, ty, biome, taplo) into ~/.kvor/bin
kvor install --all

# Check installed versions, digests, and drift
kvor list

# Update all installed managed tools (or a single tool: `kvor update biome`)
kvor update

# Remove a managed tool
kvor remove svol

# Probe all 11 supported language servers (~/.kvor/bin and $PATH)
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
kvor mcp --workspace /path/to/repo --read-only
```

Optional flags: `--allowed-root <dir>` (repeatable; defaults to `--workspace` or CWD), `--max-lsp-procs <1..32>` (default `4`), `--trust-workspace`, `--read-only` (hides `apply_safe_fixes` and blocks disk writes on `validate_edit`).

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

# Opt in a repository for trust-gated LSPs (rust-analyzer, typescript-language-server, svelteserver, astro-ls)
kvor trust /path/to/repo
kvor trust --list
kvor trust --remove /path/to/repo
```

- `kvor stats` reads local shards under `~/.kvor/stats/` (overridable via `KVOR_STATS_DIR`), stores only aggregate counters per `(workspace_key, mcp_tool, lsp_tool, language)` with zero file paths or code content, and emits zero extra bytes on the MCP wire.
- `kvor trust <dir>` requires an interactive terminal (`stdin` and `stderr` TTY) with no `--yes` bypass. For ephemeral sessions, pass `--trust-workspace` to `kvor check` or `kvor mcp`.

---

## MCP 6-Tool Surface

All LSP tools accept stateless `workspace?` (within `--allowed-root`), `wait_ready_ms?` (`0..=5000`), and emit `server_status` (`ready`, `indexing`, `untrusted_skipped`, `degraded`).

| Tool | Key Parameters | Purpose |
| :--- | :--- | :--- |
| **`set_workspace`** | `path` | Switch the active workspace within configured `--allowed-root` boundaries. |
| **`get_diagnostics`** | `path?`, `paths?`, `workspace?`, `min_severity?`, `max_items?`, `wait_ready_ms?` | Query bounded LSP diagnostics (`1..=100`, default `25`) for a file, `paths[]` (`1..=64`), or workspace, returning `counts` (`error`/`warning`/`info`/`hint`/`truncated`), `overflow_summary`, and `server_status`. |
| **`apply_safe_fixes`** | `path`, `workspace?`, `format?`, `wait_ready_ms?` | Deterministically apply `source.fixAll` / `source.organizeImports` and formatting (`default: true`) atomically on disk (disabled under `--read-only`). |
| **`inspect_symbol`** | `file`, `line`, `workspace?`, `symbol?`, `occurrence?`, `col?`, `include_references?`, `max_references?`, `cursor?`, `include_callers?`, `wait_ready_ms?` | Resolve a 1-based line + symbol anchor (`±2` line window) to unified `hover`, `definition`, paginated prod/test `references` (`1..=50`, default `15`), and optional incoming `callers` (`<= 15`). |
| **`validate_edit`** | `file` + `edits?`/`full_content?` or `changes[]`, `workspace?`, `write_if_clean?`, `cross_file?`, `wait_ready_ms?` | Speculatively validate single-file patches or multi-file `changes[]` (`1..=8` files, `<= 128` total hunks; `full_content <= 120` lines), compute net-new diagnostics, and either commit atomically (`write_if_clean: true` when clean and ready) or roll back. |
| **`file_outline`** | `file`, `workspace?`, `max_symbols?`, `wait_ready_ms?` | List a flat 1-based symbol outline (`1..=200`, default `100`) via LSP `documentSymbol` without reading the whole file. |

---

## Security & Architecture Highlights

- **Zero External Crates & Safe Rust**: All 6 workspace crates (`kvor-json`, `kvor-lsp`, `kvor-registry`, `kvor-core`, `kvor-mcp`, `kvor-cli`) use only `std`, enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::print_stdout = "deny"` in library crates.
- **Explicit CLI-Only Network Egress**: `kvor mcp`, `kvor check`, `kvor doctor`, `kvor list`, `kvor remove`, `kvor stats`, and `kvor trust` perform zero network I/O. Only `kvor install` and `kvor update` fetch compiled-in `https://github.com/...` release artifacts (allowing only exact `%40` for scoped tags, rejecting all other `%XX`, `.`, and `..` segments) via OS-pinned `curl` (`--proto =https --tlsv1.2 --max-filesize 262144000`).
- **Cryptographic & Archive Verification**: Downloaded artifacts (`.tar.gz`, `.zip`, `.gz`, or raw binaries) are verified against compiled-in digests using an in-tree FIPS 180-4 `Sha256` implementation *before* extraction or decompression. `tar -tvf` audits reject Zip-Slip (`..`), absolute paths, drive prefixes, symlinks, hardlinks, device nodes, `> 256` entries, or `> 500 MiB` uncompressed payloads; OS-pinned `gzip -dc` streams with a hard `200 MiB` cap and `child.kill()` on overflow into a `0o700` staging directory before atomic rename into `~/.kvor/bin`.
- **Workspace Confinement & Secret Denylist**: Paths are canonicalized and confined to `--allowed-root` (with Windows `\\?\` verbatim stripping and device-name rejection), capped at `10 MiB`, checked for binary NUL bytes, and blocked from reading/writing symlinks or secret paths (`.env*`, `*.pem`, `*.key`, `.git`, `.kvor`, etc.).
- **Subprocess Hardening & Trust Gate**: Child LSPs spawn directly without a shell, with API keys and credential env vars scrubbed. `gopls` sets `GOTOOLCHAIN=local` with `GOFLAGS` cleared; Node LSPs strip `NODE_OPTIONS`; `rust-analyzer`, `typescript-language-server`, `svelteserver`, and `astro-ls` are blocked on untrusted workspaces; `astro-ls` `tsdk` auto-probing is strictly confined within the canonical subroot.
- **RAII Speculative Rollback**: `SpeculativeLease` / `MultiSpeculativeLease` tracks in-memory `didChange` overlays per URI under deterministic `Condvar` leases; dry-runs, introduced errors, RPC timeouts, or thread panics deterministically dispatch `v+2` `DiskTruth` rollback to all routed child LSPs on `Drop`.

---

## License

Dual-licensed under [`MIT OR Apache-2.0`](Cargo.toml).
