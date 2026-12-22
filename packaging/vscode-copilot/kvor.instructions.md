---
applyTo: "**"
---

Use the `kvor` MCP server for compiler-accurate navigation, diagnostics, and atomic edit validation across supported stacks (Rust, Go, Python, JS/TS, Svelte, Astro, TOML, JSON, XML).

- Search and outline before full reads: call `find_symbol` for workspace symbols and `file_outline` for 1-based file outlines.
- Inspect definitions, references, and call hierarchy with `inspect_symbol` (`include_callers`, `include_callees`, `include_implementations`, `include_type_definition`, `include_snippets`).
- Validate edits atomically with `validate_edit` (single file or `changes[]` up to 8 files); use `write_if_clean: true` only when you intend to commit clean edits.
- Check diagnostics with `get_diagnostics` (`path`, `paths[]` up to 64, or omit for workspace/dir).
- When `server_status` reports `indexing`, retry with `wait_ready_ms` up to `5000`.
- When `server_status` reports `untrusted_skipped`, ask the user to run `kvor trust <dir>` in an interactive terminal; never bypass trust gates.
- When `server_status` reports `stack_inactive`, fall back to standard file tools.
