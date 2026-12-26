use kvor_json::{JsonValue, obj, parse_json};

const EDITS: &str = r#"{"type":"array","maxItems":128,"items":{"type":"object","required":["old_text","new_text"],"additionalProperties":false,"properties":{"old_text":{"type":"string"},"new_text":{"type":"string"},"occurrence":{"type":"integer","minimum":0}}}}"#;

const S: &str = r#"[
{"name":"set_workspace","description":"Switch workspace.","inputSchema":{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string"}}}},
{"name":"get_diagnostics","description":"Get LSP diagnostics.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"paths":{"type":"array","minItems":1,"maxItems":64,"items":{"type":"string"}},"workspace":{"type":"string"},"min_severity":{"type":"string","enum":["error","warning","info","hint"]},"max_items":{"type":"integer","minimum":1,"maximum":100,"default":25},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"apply_safe_fixes","description":"Apply safe fixes and format atomically.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"paths":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string"}},"workspace":{"type":"string"},"format":{"type":"boolean","default":true},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"inspect_symbol","description":"Inspect 1-based symbol (+/-2 lines).","inputSchema":{"type":"object","required":["file","line"],"additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"line":{"type":"integer","minimum":1},"symbol":{"type":"string"},"occurrence":{"type":"integer","minimum":0},"col":{"type":"integer","minimum":1},"include_references":{"type":"boolean","default":true},"max_references":{"type":"integer","minimum":1,"maximum":50,"default":15},"cursor":{"type":"string"},"include_callers":{"type":"boolean"},"include_implementations":{"type":"boolean"},"include_type_definition":{"type":"boolean"},"include_callees":{"type":"boolean"},"include_snippets":{"type":"boolean"},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"validate_edit","description":"Validate 1..=8 file changes atomically.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"edits":$EDITS,"full_content":{"type":"string"},"changes":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","required":["file"],"additionalProperties":false,"properties":{"file":{"type":"string"},"edits":$EDITS,"full_content":{"type":"string"}}}},"write_if_clean":{"type":"boolean"},"cross_file":{"type":"boolean"},"apply_safe_fixes":{"type":"boolean"},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"file_outline","description":"List 1-based file symbol outline.","inputSchema":{"type":"object","required":["file"],"additionalProperties":false,"properties":{"file":{"type":"string"},"workspace":{"type":"string"},"max_symbols":{"type":"integer","minimum":1,"maximum":200,"default":100},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"find_symbol","description":"Search workspace symbols.","inputSchema":{"type":"object","required":["query"],"additionalProperties":false,"properties":{"query":{"type":"string","minLength":1,"maxLength":128},"workspace":{"type":"string"},"kind":{"type":"string","enum":["file","module","namespace","package","class","method","property","field","constructor","enum","interface","function","variable","constant","string","number","boolean","array","object","key","null","enum_member","struct","event","operator","type_parameter"]},"max_results":{"type":"integer","minimum":1,"maximum":50,"default":20},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}},
{"name":"explore_graph","description":"Query cached code graph.","inputSchema":{"type":"object","required":["mode"],"additionalProperties":false,"properties":{"mode":{"type":"string","enum":["ego","impact","hotspots","file_coupling"]},"symbol":{"type":"string","minLength":1,"maxLength":256},"hops":{"type":"integer","minimum":1,"maximum":3,"default":2},"limit":{"type":"integer","minimum":1,"maximum":50,"default":20},"refresh":{"type":"boolean","default":false},"workspace":{"type":"string"},"wait_ready_ms":{"type":"integer","minimum":0,"maximum":5000}}}}
]"#;

#[must_use]
pub fn tools_list_result() -> JsonValue {
  tools_list_result_with_read_only(false)
}

#[must_use]
pub fn tools_list_result_with_read_only(read_only: bool) -> JsonValue {
  let raw = S.replace("$EDITS", EDITS);
  let tools = match parse_json(&raw).unwrap_or_else(|_| JsonValue::Array(Vec::new())) {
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
