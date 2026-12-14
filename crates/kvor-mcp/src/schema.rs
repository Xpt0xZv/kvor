use kvor_json::{JsonValue, obj, parse_json};

const S: &str = r#"[
{"name":"set_workspace","description":"Switch active workspace within allowed roots.","inputSchema":{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string"}}}},
{"name":"get_diagnostics","description":"Get bounded LSP diagnostics for a file, path list, or workspace.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"paths":{"type":"array","minItems":1,"maxItems":64,"items":{"type":"string"}},"workspace":{"type":"string"},"min_severity":{"type":"string","enum":["error","warning","info","hint"]},"max_items":{"type":"integer","minimum":1,"maximum":100,"default":25},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"apply_safe_fixes","description":"Apply source.fixAll/organizeImports and formatting atomically.","inputSchema":{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string"},"workspace":{"type":"string"},"format":{"type":"boolean","default":true},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"inspect_symbol","description":"Resolve 1-based line symbol (+/-2) for hover, definition, split references, and optional callers.","inputSchema":{"type":"object","required":["file","line"],"additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"line":{"type":"integer","minimum":1},"symbol":{"type":"string"},"occurrence":{"type":"integer","minimum":0,"default":0},"col":{"type":"integer","minimum":1},"include_references":{"type":"boolean","default":true},"max_references":{"type":"integer","minimum":1,"maximum":50,"default":15},"cursor":{"type":"string"},"include_callers":{"type":"boolean","default":false},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"validate_edit","description":"Speculatively validate single-file or multi-file changes (hunks or full_content <=120 lines) with atomic commit or rollback.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"edits":{"type":"array","maxItems":128,"items":{"type":"object","required":["old_text","new_text"],"additionalProperties":false,"properties":{"old_text":{"type":"string"},"new_text":{"type":"string"},"occurrence":{"type":"integer","minimum":0}}}},"full_content":{"type":"string"},"changes":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","required":["file"],"additionalProperties":false,"properties":{"file":{"type":"string"},"edits":{"type":"array","maxItems":128,"items":{"type":"object","required":["old_text","new_text"],"additionalProperties":false,"properties":{"old_text":{"type":"string"},"new_text":{"type":"string"},"occurrence":{"type":"integer","minimum":0}}}},"full_content":{"type":"string"}}}},"write_if_clean":{"type":"boolean","default":false},"cross_file":{"type":"boolean","default":false},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"file_outline","description":"List flat 1-based symbol outline for a file via LSP documentSymbol without reading the whole file.","inputSchema":{"type":"object","required":["file"],"additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"max_symbols":{"type":"integer","minimum":1,"maximum":200,"default":100},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}}
]"#;

#[must_use]
pub fn tools_list_result() -> JsonValue {
  tools_list_result_with_read_only(false)
}

#[must_use]
pub fn tools_list_result_with_read_only(read_only: bool) -> JsonValue {
  let tools = match parse_json(S).unwrap_or_else(|_| JsonValue::Array(Vec::new())) {
    JsonValue::Array(arr) if read_only => JsonValue::Array(
      arr
        .into_iter()
        .filter(|t| t.get("name").and_then(JsonValue::as_str) != Some("apply_safe_fixes"))
        .collect(),
    ),
    other => other,
  };
  obj([("tools", tools)])
}
