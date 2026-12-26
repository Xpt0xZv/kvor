# `kvor`

**Zero-dependency, pure-`std` Rust 2024 multi-LSP multiplexer, verified tool registry, and `stdio` MCP server.**

`kvor` compiles to a single static binary with **0 external crates** (`#![forbid(unsafe_code)]`, Rust `1.88+`), giving AI coding agents and CLI workflows warm, sub-second compiler/linter feedback across polyglot repositories without node/Python runtime bloat or supply-chain sprawl.

It combines three pure-`std` subsystems:

- **Multi-LSP Multiplexer (`kvor-core` + `kvor-lsp`)**: Supervises 11 child language servers per `(ToolId, SubprojectRoot)`, fanning out polyglot files concurrently (`.py` to `ruff` + `ty`; `.js`/`.ts` to `biome` + `typescript-language-server`) with stat-on-access freshness, a `2s` `.gitignore`/`.kvorignore` scanner, and weighted LRU eviction.
- **Verified Tool Registry (`kvor-registry`)**: Deterministic, offline-by-default installer targeting `$KVOR_HOME/bin` (default `~/.kvor/bin`, Unix XDG fallback) for 6 managed tools (`tvek`, `svol`, `ruff`, `ty`, `biome`, `taplo`) with compiled-in `github.com` release pins, in-tree FIPS 180-4 SHA-256 verification, `tar -tvf` Zip-Slip auditing, and bounded `gzip -dc` decompression.
- **`stdio` MCP Server (`kvor-mcp`)**: Token-budgeted JSON-RPC 2.0 MCP server (`stdin`/`stdout`, logs strictly to `stderr`) exposing a focused 8-tool surface (`set_workspace`, `get_diagnostics`, `apply_safe_fixes`, `inspect_symbol`, `find_symbol`, `validate_edit`, `file_outline`, `explore_graph`) with stateless `workspace?`, multi-file speculative validation, and `--read-only` enforcement.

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
| **`rust-analyzer`** | `$PATH` only (`rustup component add rust-analyzer`) | Rust (`.rs`) | Gated by `kvor trust` (or `--trust-workspace`) |
| **`gopls`** | `$PATH` only (`go install golang.org/x/tools/gopls@latest`) | Go (`.go`) | `gopls serve` — spawned with `GOTOOLCHAIN=local` & `GOFLAGS` cleared |
| **`typescript-language-server`** | `$PATH` only (`npm install -g typescript typescript-language-server`) | TS, JS (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared; semantic partner to `biome` |
| **`svelteserver`** | `$PATH` only (`npm install -g svelte-language-server`) | Svelte (`.svelte`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared |
| **`astro-ls`** | `$PATH` only (`npm install -g @astrojs/language-server`) | Astro (`.astro`) | `--stdio` — trust-gated, `NODE_OPTIONS` cleared, confined `tsdk` probe |

- Managed binaries resolve from `$KVOR_HOME/bin` (default `~/.kvor/bin`) first, then `$PATH`.
- On Windows, global npm/pnpm `.cmd` shims on `$PATH` (never `$KVOR_HOME/bin`) for Node-based LSPs (`typescript-language-server`, `svelteserver`, `astro-ls`) are parsed in pure safe Rust without spawning `cmd.exe`, confined to `<shim_dir>/node_modules`, and launched directly via `node.exe` with `NODE_OPTIONS` cleared. When present, `<bin>.exe` takes precedence over `<bin>.cmd`.
- Set `KVOR_HOME` to an absolute, non-symlink directory to relocate state (`installed.json`, `bin/`, `trusted-workspaces.json`, `stats/`). Resolution precedence: `KVOR_HOME` (exclusive, fail-closed) -> existing `~/.kvor` -> Unix `XDG_STATE_HOME` / `XDG_DATA_HOME` -> `~/.kvor`.
- Subproject roots resolve to the nearest ancestor matching each tool's marker files (`ruff.toml`/`.ruff.toml`/`pyproject.toml`, `ty.toml`/`pyproject.toml`, `biome.json`/`biome.jsonc`/`package.json`, `.taplo.toml`/`taplo.toml`, `Cargo.toml`, `go.mod`/`go.work`, `tsconfig.json`/`jsconfig.json`/`package.json`, `svelte.config.*`, `astro.config.*`).
- Python (`.py`/`.pyi`) fans out concurrently to `ruff` + `ty` (`ty` preferred for semantic queries, `ruff` for fixes). JS/TS fans out to `biome` + `typescript-language-server` (`typescript-language-server` preferred for semantic queries, `biome` for fixes); on untrusted workspaces `biome` still runs while `typescript-language-server` reports `untrusted_skipped`.
- Compiled-in registry pins cover 6 core targets (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`) plus 9 verified Linux `musl` pins (`tvek` on `x86_64-unknown-linux-musl`; `svol`, `ruff`, `ty`, and `biome` on `x86_64` and `aarch64-unknown-linux-musl`).
- **Alpine / `musl` notes:** `(tvek, aarch64-unknown-linux-musl)` and `(taplo, *-unknown-linux-musl)` remain unpublished upstream. `kvor install` never silently falls back to `glibc`: single-tool installs exit `2` with `unsupported_target_libc`, while batch installs (`--all`, `--for-workspace`, `--lang`, `kvor init`) skip unpinned tools into `skipped` (exiting `0` on partial success, or `2` if every planned tool was skipped). Alpine's built-in BusyBox `tar`/`gzip` is supported out of the box; if `gcompat` is installed you can explicitly opt in with `--target <gnu-triple>`.

---

## Quick Start

### 1. Install `kvor`

**Prebuilt binaries (recommended — verifies `SHA256SUMS` before extraction):**

- **Linux / macOS (`scripts/install.sh`):**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/Xpt0xZv/kvor/main/scripts/install.sh | sh
  # Optional overrides: KVOR_VERSION=v0.2.0 KVOR_INSTALL_DIR=/usr/local/bin
  ```
- **Windows PowerShell (`scripts/install.ps1`):**
  ```powershell
  irm https://raw.githubusercontent.com/Xpt0xZv/kvor/main/scripts/install.ps1 | iex
  # Or download first and pass: -Version v0.2.0 -InstallDir C:\kvor\bin -AddToPath
  ```
- **Cargo Binstall:**
  ```sh
  cargo binstall kvor-cli
  ```
- **Docker (static `musl` binary on minimal Alpine with `curl`, CA certs, BusyBox `tar`/`gzip`, non-root `65532:65532`):**
  ```sh
  docker build -t kvor .
  docker run --rm -i -v "$PWD:/workspace" kvor mcp --workspace /workspace --read-only
  ```
- **Homebrew / Scoop manifests:**
  Release templates live at [`packaging/homebrew/kvor.rb`](packaging/homebrew/kvor.rb) and [`packaging/scoop/kvor.json`](packaging/scoop/kvor.json); tagged releases render concrete digests from `SHA256SUMS`, attest provenance, and upload ready-to-use `kvor.rb` and `kvor.json` assets.

**Install from Source (requires Rust `1.88+`, 2024 edition):**

```sh
cargo install --path crates/kvor-cli --locked
```

This installs `kvor` onto Cargo's bin path (`~/.cargo/bin`). To build in-tree without installing, run `cargo build --release --locked` (emits `target/release/kvor` or `target\release\kvor.exe` on Windows).

### 2. Guided Onboarding & Managed Language Servers

```sh
# Scan workspace, install needed managed tools, optional interactive trust prompt, and print or write project-local MCP config
kvor init --workspace /path/to/repo --client claude --write
kvor init --workspace /path/to/repo --client vscode --write
kvor init --workspace /path/to/repo --client cursor --write
kvor init --workspace /path/to/repo --client antigravity --no-install --no-trust

# Or install only what a workspace needs (dry-run supported)
kvor install --for-workspace /path/to/repo --dry-run
kvor install --for-workspace /path/to/repo

# Install all 6 registry-managed tools (tvek, svol, ruff, ty, biome, taplo) into $KVOR_HOME/bin (default ~/.kvor/bin)
kvor install --all

# Check installed versions, digests, and drift
kvor list

# Update all installed managed tools (or a single tool: `kvor update biome`)
kvor update

# Remove a managed tool
kvor remove svol

# Probe active kvor_home, OS tools (curl, tar, Unix gzip), and all 11 supported language servers
kvor doctor
```

All registry commands (`install`, `update`, `list`, `remove`), `init`, and `doctor` also accept `--json`. `kvor install` accepts `<tool | --all | --for-workspace [dir] | --lang <csv>> [--target <triple>] [--from-dir <dir>] [--force] [--dry-run] [--json]`. `kvor init` accepts `[--workspace <dir>] [--client <claude|antigravity|vscode|cursor>] [--write] [--no-install] [--no-trust] [--json]`: `--write` atomically merges `"kvor"` into project-local `.mcp.json`, `.cursor/mcp.json`, or `.vscode/mcp.json` (preserving unrelated keys/servers, rejecting symlinks and malformed JSON). `--client antigravity` never edits global `~/.gemini/config/config.json` and instead prints plugin installation guidance and a snippet.

### 3. Check a Workspace

```sh
kvor check src/
kvor check . --workspace /path/to/repo --max-lsp-procs 8 --json
```

Exit codes: `0` clean, `1` errors reported, `2` CLI/runtime/missing-tool error, `3` all checked files skipped because their server requires workspace trust.

```sh
# Build an incremental local code-graph snapshot and export views (mermaid | dot | json)
kvor graph build --workspace /path/to/repo
kvor graph export --format mermaid --mode coupling
kvor graph export --mode ego --symbol <name> --hops 2
```

`kvor graph build` accepts `[--scope <path>...] [--full] [--force] [--max-edge-symbols <1..=50000>] [--wait-ready-secs <1..=600>] [--json]`; `kvor graph export` accepts `[--format <mermaid|dot|json>] [--mode <coupling|hotspots|ego|impact>] [--symbol <name>] [--hops <1..=3>] [--max-nodes <1..=2000>] [--out <file>]`.

### 4. Run as an MCP Server (`stdio`)

```sh
# Zero-config: dynamically syncs open workspace roots via MCP roots/list & notifications/roots/list_changed
kvor mcp

# Static confinement: explicit --workspace or --allowed-root disables dynamic host roots
kvor mcp --workspace /path/to/repo
kvor mcp --workspace /path/to/repo --read-only
```

Optional flags: `--workspace <dir>`, `--allowed-root <dir>` (repeatable; passing either pins static confinement and disables host `roots/list`), `--max-lsp-procs <1..32>` (default `4`), `--trust-workspace`, `--read-only` (hides `apply_safe_fixes` and blocks disk writes on `validate_edit`).

Dynamic `roots/list` accepts only local `file://` URIs (empty or `localhost` authority), rejects UNC paths, traversal (`..`), control/bidi bytes, symlinks, filesystem roots (`/` or `X:\`), secret/VCS dirs, and protected state dirs (`~/.kvor`), caps roots at `32`, atomically swaps `AllowedRoots`, and **never** auto-grants LSP execution trust.

**Zero-config client setups:**

- **Claude Code (`.mcp.json`) / Cursor (`.cursor/mcp.json`)** (or run `kvor init --client claude|cursor --write`):
  ```json
  {
    "mcpServers": {
      "kvor": {
        "command": "kvor",
        "args": ["mcp"]
      }
    }
  }
  ```
- **VS Code & GitHub Copilot Enterprise (`.vscode/mcp.json` + `.github/instructions/kvor.instructions.md`)** (or run `kvor init --client vscode --write`):
  Copy [`packaging/vscode-copilot/mcp.json`](packaging/vscode-copilot/mcp.json) to `.vscode/mcp.json` (`"servers"` with `"type": "stdio"`):
  ```json
  {
    "servers": {
      "kvor": {
        "type": "stdio",
        "command": "kvor",
        "args": ["mcp"]
      }
    }
  }
  ```
  Copy [`packaging/vscode-copilot/kvor.instructions.md`](packaging/vscode-copilot/kvor.instructions.md) to `.github/instructions/kvor.instructions.md` (`applyTo: "**"`) so Copilot automatically uses `kvor` for navigation, diagnostics, and atomic edit validation.
- **Antigravity Plugin Bundle:**
  Copy [`packaging/plugin/`](packaging/plugin/) (`plugin.json`, `mcp_config.json`, `skills/kvor/SKILL.md`) into your Antigravity plugins directory.

> **Workspace trust:** Trust-gated LSPs (`rust-analyzer`, `typescript-language-server`, `svelteserver`, `astro-ls`) stay disabled until a human runs `kvor trust /path/to/repo` in an interactive terminal (`stdin` and `stderr` TTY; no `--yes` flag). Generated `kvor init` snippets never include `--trust-workspace`, and `kvor init --json` / non-TTY runs report `untrusted_requires_tty` instead of prompting.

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

## MCP 8-Tool Surface

All LSP tools accept stateless `workspace?` (within `--allowed-root`), `wait_ready_ms?` (`0..=5000`), and emit `server_status` (`ready`, `indexing`, `untrusted_skipped`, `degraded`).

| Tool | Key Parameters | Purpose |
| :--- | :--- | :--- |
| **`set_workspace`** | `path` | Switch the active workspace within configured `--allowed-root` boundaries. |
| **`get_diagnostics`** | `path?`, `paths?`, `workspace?`, `min_severity?`, `max_items?`, `wait_ready_ms?` | Query bounded LSP diagnostics (`1..=100`, default `25`) for a file, `paths[]` (`1..=64`), or workspace, returning `counts` (`error`/`warning`/`info`/`hint`/`truncated`), `overflow_summary`, and `server_status`. |
| **`apply_safe_fixes`** | `path?`, `paths?`, `workspace?`, `format?`, `wait_ready_ms?` | Deterministically apply `source.fixAll` / `source.organizeImports` and formatting (`default: true`) atomically on disk for a file or `paths[]` (`1..=32`) (disabled under `--read-only`). |
| **`inspect_symbol`** | `file`, `line`, `workspace?`, `symbol?`, `occurrence?`, `col?`, `include_references?`, `max_references?`, `cursor?`, `include_callers?`, `wait_ready_ms?` | Resolve a 1-based line + symbol anchor (`±2` line window) to unified `hover`, `definition`, paginated prod/test `references` (`1..=50`, default `15`), and optional incoming `callers` (`<= 15`). |
| **`find_symbol`** | `query`, `workspace?`, `kind?`, `max_results?`, `wait_ready_ms?` | Search workspace symbols (`1..=50`, default `20`; `query` `1..=128` bytes) across LSPs supporting `workspace/symbol` (`rust-analyzer`, `gopls`, `ty`, `typescript-language-server`, `svelteserver`, `astro-ls`). |
| **`validate_edit`** | `file` + `edits?`/`full_content?` or `changes[]`, `workspace?`, `write_if_clean?`, `cross_file?`, `wait_ready_ms?` | Speculatively validate single-file patches or multi-file `changes[]` (`1..=8` files, `<= 128` total hunks; `full_content <= 120` lines), compute net-new diagnostics, and either commit atomically (`write_if_clean: true` when clean and ready) or roll back. |
| **`file_outline`** | `file`, `workspace?`, `max_symbols?`, `wait_ready_ms?` | List a flat 1-based symbol outline (`1..=200`, default `100`) via LSP `documentSymbol` without reading the whole file. |
| **`explore_graph`** | `mode`, `symbol?`, `hops?`, `limit?`, `refresh?`, `workspace?`, `wait_ready_ms?` | Query cached code-graph views (`ego`, `impact`, `hotspots`, `file_coupling`; `hops` `1..=3`, `limit` `1..=50`), optionally refreshing stale snapshots (`refresh: true`, blocked under `--read-only`). |

---

## Security & Architecture Highlights

- **Zero External Crates & Safe Rust**: All 6 workspace crates (`kvor-json`, `kvor-lsp`, `kvor-registry`, `kvor-core`, `kvor-mcp`, `kvor-cli`) use only `std`, enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::print_stdout = "deny"` in library crates.
- **Explicit CLI-Only Network Egress**: `kvor mcp`, `kvor check`, `kvor doctor`, `kvor list`, `kvor remove`, `kvor stats`, `kvor trust`, and `kvor init --no-install` perform zero network I/O. Only `kvor install`, `kvor update`, and `kvor init` (when installing missing managed tools) fetch compiled-in `https://github.com/...` release artifacts (allowing only exact `%40` for scoped tags, rejecting all other `%XX`, `.`, and `..` segments) via OS-pinned `curl` (`--proto =https --tlsv1.2 --max-filesize 262144000`). Invalid `SSL_CERT_FILE` / `CURL_CA_BUNDLE` / `SSL_CERT_DIR` overrides emit a one-time sanitized warning (naming only the variable and reason, never its value) and fall back to the OS CA bundle.
- **Cryptographic & Archive Verification**: Downloaded artifacts (`.tar.gz`, `.zip`, `.gz`, or raw binaries) are verified against compiled-in digests using an in-tree FIPS 180-4 `Sha256` implementation *before* extraction or decompression. `tar -tvf` audits reject Zip-Slip (`..`), absolute paths, drive prefixes, symlinks, hardlinks, device nodes, `> 256` entries, or `> 500 MiB` uncompressed payloads; OS-pinned `gzip -dc` streams with a hard `200 MiB` cap and `child.kill()` on overflow into a `0o700` staging directory before atomic rename into `~/.kvor/bin`.
- **Workspace Confinement & Secret Denylist**: Paths are canonicalized and confined to `--allowed-root` (with Windows `\\?\` verbatim stripping and device-name rejection), capped at `10 MiB`, checked for binary NUL bytes, and blocked from reading/writing symlinks or secret paths (`.env*`, `*.pem`, `*.key`, `.git`, `.kvor`, etc.).
- **Subprocess Hardening & Trust Gate**: Child LSPs spawn directly without a shell, with API keys and credential env vars scrubbed. `gopls` sets `GOTOOLCHAIN=local` with `GOFLAGS` cleared; Node LSPs strip `NODE_OPTIONS`; `rust-analyzer`, `typescript-language-server`, `svelteserver`, and `astro-ls` are blocked on untrusted workspaces; `astro-ls` `tsdk` auto-probing is strictly confined within the canonical subroot.
- **RAII Speculative Rollback**: `SpeculativeLease` / `MultiSpeculativeLease` tracks in-memory `didChange` overlays per URI under deterministic `Condvar` leases; dry-runs, introduced errors, RPC timeouts, or thread panics deterministically dispatch `v+2` `DiskTruth` rollback to all routed child LSPs on `Drop`.

---

## License

Dual-licensed under [`MIT OR Apache-2.0`](Cargo.toml).
