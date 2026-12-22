---
name: kvor
description: >-
  Compiler-accurate multi-LSP intelligence via the kvor stdio MCP server.
  Use for symbol navigation, workspace diagnostics, safe fixes, and atomic
  speculative edit validation across Rust, Go, Python, JS/TS, Svelte, Astro,
  TOML, JSON, and XML.
---

# `kvor` MCP Playbook

`kvor mcp` runs zero-config over `stdio` and synchronizes workspace roots
automatically via MCP `roots/list` and `notifications/roots/list_changed`.

## Preferred Workflow

1. **Locate symbols without reading whole files**:
   - `find_symbol({query, max_results?})` for workspace-wide symbol search.
   - `file_outline({file, max_symbols?})` for a 1-based flat symbol outline.
2. **Understand definitions, references, and call graphs**:
   - `inspect_symbol({file, line, symbol?, include_callers?, include_callees?, include_implementations?, include_type_definition?, include_snippets?})`.
3. **Check diagnostics**:
   - `get_diagnostics({path? | paths?, min_severity?, max_items?, wait_ready_ms?})`.
   - Pass `paths` (1..=64) to batch files or omit for a directory sweep.
4. **Apply safe fixes & formatting**:
   - `apply_safe_fixes({path? | paths?, format?})` (disabled under `--read-only`).
5. **Validate edits atomically before or while writing**:
   - `validate_edit({file, edits?, full_content?, write_if_clean?})` or `changes[]` (up to 8 files).
   - Rolls back speculative LSP overlays cleanly when errors are introduced or dry-running.

## Handling `server_status`

- `indexing`: retry with `wait_ready_ms` up to `5000`.
- `untrusted_skipped`: trust-gated LSPs (`rust-analyzer`, `typescript-language-server`, `svelteserver`, `astro-ls`) require the user to run `kvor trust <dir>` interactively in a TTY; never bypass trust automatically.
- `stack_inactive`: use normal file tools for inactive stacks or unanchored files.
- `degraded`: inspect returned status and retry or surface the error.

## Safety Boundaries

- `kvor` never accesses symlinks, secret files (`.env*`, `*.pem`, `*.key`), VCS dirs (`.git`), or `~/.kvor`.
- Dynamic host roots reject non-`file://` URIs, UNC paths, traversal (`..`), filesystem roots, and secret/protected directories.
