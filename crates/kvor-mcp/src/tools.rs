use kvor_core::{
  CallOptions, CallerLocation, DEFAULT_FIND_SYMBOL_RESULTS, DEFAULT_OUTLINE_SYMBOLS, DiagSeverity,
  FileEditRequest, FindSymbolItem, HunkEdit, InspectSymbolOptions, KvorError, MAX_DIAG_PATHS,
  MAX_FIND_SYMBOL_QUERY_BYTES, MAX_FIND_SYMBOL_RESULTS, MAX_HUNK_EDITS, MAX_MULTI_EDIT_FILES,
  MAX_OUTLINE_SYMBOLS, MAX_SAFE_FIX_PATHS, MAX_WAIT_READY_MS, NormalizedDiagnostic, OutlineSymbol,
  ServerStatus, SymbolLocation, WorkspaceSession, estimate_tokens, stack_inactive_hint,
  trace_base, untrusted_hint,
};
use kvor_json::{JsonValue, obj, to_json_string, write_json};
use kvor_lsp::{OneBasedLine, SymbolResolveError};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MAX_DIAG_PAYLOAD_BYTES: usize = 16_384;

#[derive(Debug)]
pub struct InvalidParams(pub &'static str);

enum CallErr { Params(&'static str), Domain(KvorError) }
impl From<InvalidParams> for CallErr { fn from(v: InvalidParams) -> Self { Self::Params(v.0) } }
impl From<KvorError> for CallErr { fn from(v: KvorError) -> Self { Self::Domain(v) } }

/// # Errors
/// Returns [`InvalidParams`] on malformed `params`, unknown tool name, or invalid argument types.
pub fn dispatch_tool_call(session: &WorkspaceSession, params: Option<&JsonValue>) -> Result<JsonValue, InvalidParams> {
  dispatch_tool_call_with_read_only(session, params, session.is_read_only())
}

/// # Errors
/// Returns [`InvalidParams`] on malformed `params`, unknown tool name, or invalid argument types.
pub fn dispatch_tool_call_with_read_only(session: &WorkspaceSession, params: Option<&JsonValue>, read_only: bool) -> Result<JsonValue, InvalidParams> {
  let Some(p) = params.filter(|v| matches!(v, JsonValue::Object(_))) else { return Err(InvalidParams("missing params")) };
  let Some(name) = p.get("name").and_then(JsonValue::as_str) else { return Err(InvalidParams("missing tool name")) };
  let empty = JsonValue::Object(Vec::new());
  let args = match p.get("arguments") {
    None | Some(JsonValue::Null) => &empty,
    Some(a @ JsonValue::Object(_)) => a,
    Some(_) => return Err(InvalidParams("arguments must be an object")),
  };
  let out = match name {
    "set_workspace" => set_ws(session, args),
    "get_diagnostics" => get_diags(session, args),
    "apply_safe_fixes" => {
      if read_only {
        Err(CallErr::Domain(KvorError::ReadOnly))
      } else {
        safe_fixes(session, args)
      }
    }
    "inspect_symbol" => inspect_sym(session, args),
    "validate_edit" => val_edit(session, args, read_only),
    "file_outline" => file_outline_call(session, args),
    "find_symbol" => find_sym(session, args),
    _ => return Err(InvalidParams("unknown tool")),
  };
  match out {
    Ok(v) => Ok(reply(&v, false)),
    Err(CallErr::Domain(e)) => Ok(reply(&err_json(&e), true)),
    Err(CallErr::Params(m)) => Err(InvalidParams(m)),
  }
}

fn reply(v: &JsonValue, err: bool) -> JsonValue {
  obj([("content", JsonValue::Array(vec![obj([("type", "text".into()), ("text", to_json_string(v).into())])])), ("isError", err.into())])
}
fn keys(a: &JsonValue, ok: &[&str]) -> Result<(), InvalidParams> {
  let JsonValue::Object(es) = a else { return Err(InvalidParams("expected object")) };
  if es.iter().all(|(k, _)| ok.contains(&k.as_str())) { Ok(()) } else { Err(InvalidParams("unexpected argument")) }
}
fn req_s<'a>(a: &'a JsonValue, k: &str) -> Result<&'a str, InvalidParams> { a.get(k).and_then(JsonValue::as_str).ok_or(InvalidParams("missing string")) }
fn opt_s<'a>(a: &'a JsonValue, k: &str) -> Result<Option<&'a str>, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(None), Some(v) => v.as_str().map(Some).ok_or(InvalidParams("expected string")) }
}
fn opt_b(a: &JsonValue, k: &str, d: bool) -> Result<bool, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(d), Some(v) => v.as_bool().ok_or(InvalidParams("expected boolean")) }
}
fn opt_u(a: &JsonValue, k: &str) -> Result<Option<u64>, InvalidParams> {
  match a.get(k) { None | Some(JsonValue::Null) => Ok(None), Some(v) => v.as_u64().map(Some).ok_or(InvalidParams("expected uint")) }
}
fn call_options(a: &JsonValue) -> Result<(Option<&Path>, Option<u64>), InvalidParams> {
  let ws = opt_s(a, "workspace")?.map(Path::new);
  let wait = match opt_u(a, "wait_ready_ms")? {
    None => None,
    Some(n) if n > MAX_WAIT_READY_MS => return Err(InvalidParams("wait_ready_ms must be 0..=5000")),
    Some(n) => Some(n),
  };
  Ok((ws, wait))
}

fn str_array(items: &[&str]) -> JsonValue { JsonValue::Array(items.iter().map(|&s| JsonValue::from(s)).collect()) }
fn server_status_json(status: &[ServerStatus]) -> JsonValue { JsonValue::Array(status.iter().map(ServerStatus::to_json).collect()) }

/// `skipped_untrusted` plus the single top-level `hint`, only when trust gating skipped a server.
fn untrusted_fields(ws: &Path, skipped: &[&str]) -> Vec<(String, JsonValue)> {
  let Some(hint) = untrusted_hint(skipped, ws) else { return Vec::new() };
  vec![("skipped_untrusted".into(), str_array(skipped)), ("hint".into(), hint.into())]
}

fn push_inactive_fields(
  fields: &mut Vec<(String, JsonValue)>,
  inactive_stacks: &[&str],
  active_stacks: &[&str],
  skipped_untrusted: &[&str],
) {
  if inactive_stacks.is_empty() {
    return;
  }
  fields.push(("inactive_stacks".into(), str_array(inactive_stacks)));
  fields.push(("active_stacks".into(), str_array(active_stacks)));
  if skipped_untrusted.is_empty() {
    fields.push(("hint".into(), stack_inactive_hint(inactive_stacks, active_stacks).into()));
  }
}

fn with_fields(mut value: JsonValue, extra: Vec<(String, JsonValue)>) -> JsonValue {
  if let JsonValue::Object(fields) = &mut value { fields.extend(extra); }
  value
}

fn set_ws(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path"])?;
  let w = s.set_workspace(Path::new(req_s(a, "path")?))?;
  Ok(obj([
    ("workspace", kvor_core::strip_control_and_bidi(&w.workspace.display().to_string()).into()),
    ("detected_languages", JsonValue::Array(w.detected_languages.into_iter().map(JsonValue::from).collect())),
    ("available_tools", JsonValue::Array(w.available_tools.into_iter().map(JsonValue::from).collect())),
    ("tool_scope", w.tool_scope.into()),
    ("detected_stacks", str_array(&w.detected_stacks)),
    ("active_tools", str_array(&w.active_tools)),
    ("missing_active_tools", str_array(&w.missing_active_tools)),
    ("untrusted_active_tools", str_array(&w.untrusted_active_tools)),
    ("inactive_languages", str_array(&w.inactive_languages)),
  ]))
}

fn get_diags(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "paths", "workspace", "min_severity", "max_items", "wait_ready_ms"])?;
  let path = opt_s(a, "path")?;
  let paths = match a.get("paths") {
    None | Some(JsonValue::Null) => None,
    Some(JsonValue::Array(arr)) => {
      if arr.is_empty() || arr.len() > MAX_DIAG_PATHS {
        return Err(InvalidParams("paths must have 1..=64 items").into());
      }
      let mut out = Vec::with_capacity(arr.len());
      for item in arr {
        out.push(PathBuf::from(item.as_str().ok_or(InvalidParams("paths items must be strings"))?));
      }
      Some(out)
    }
    Some(_) => return Err(InvalidParams("paths must be array").into()),
  };
  if path.is_some() && paths.is_some() {
    return Err(InvalidParams("pass either `path` or `paths`, not both").into());
  }
  let (ws_opt, wait_ms) = call_options(a)?;
  let sev = match opt_s(a, "min_severity")? {
    None => None, Some("error") => Some(DiagSeverity::Error), Some("warning") => Some(DiagSeverity::Warning),
    Some("info") => Some(DiagSeverity::Information), Some("hint") => Some(DiagSeverity::Hint),
    Some(_) => return Err(InvalidParams("invalid min_severity").into()),
  };
  let max_n = match opt_u(a, "max_items")? { None => 25, Some(0) => return Err(InvalidParams("max_items >= 1").into()), Some(n) => usize::try_from(n.min(100)).unwrap_or(100) };
  let (rep, is_dir) = s.get_diagnostics_with(paths.as_deref(), path.map(Path::new), CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  trace_base(estimate_diag_array_tokens(&rep.diagnostics));
  let min_s = sev.unwrap_or(if is_dir { DiagSeverity::Error } else { DiagSeverity::Warning });
  let stack_inactive = !is_dir && rep.is_stack_inactive();
  let flt: Vec<_> = rep.diagnostics.into_iter().filter(|d| d.severity <= min_s).map(cap_msg).collect();
  let mut extra = vec![("server_status".to_owned(), server_status_json(&rep.server_status))];
  if rep.skipped_files > 0 { extra.push(("skipped_files".to_owned(), rep.skipped_files.into())); }
  extra.extend(untrusted_fields(Path::new(&rep.workspace), &rep.skipped_untrusted));
  if rep.skipped_inactive_files > 0 {
    extra.push(("skipped_inactive_files".to_owned(), rep.skipped_inactive_files.into()));
    extra.push(("inactive_stacks".to_owned(), str_array(&rep.inactive_stacks)));
    if stack_inactive {
      extra.push(("active_stacks".to_owned(), str_array(&rep.active_stacks)));
      if rep.skipped_untrusted.is_empty() {
        extra.push(("hint".to_owned(), stack_inactive_hint(&rep.inactive_stacks, &rep.active_stacks).into()));
      }
    }
  }
  Ok(budget(rep.checked_files, rep.error_count, rep.warning_count, rep.info_count, rep.hint_count, rep.degraded, &flt, max_n, &extra))
}

fn safe_fixes(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "paths", "workspace", "format", "wait_ready_ms"])?;
  let path_opt = opt_s(a, "path")?;
  let paths_opt = match a.get("paths") {
    None | Some(JsonValue::Null) => None,
    Some(JsonValue::Array(arr)) => {
      if arr.is_empty() || arr.len() > MAX_SAFE_FIX_PATHS {
        return Err(InvalidParams("paths must have 1..=32 items").into());
      }
      let mut out = Vec::with_capacity(arr.len());
      for item in arr {
        out.push(PathBuf::from(item.as_str().ok_or(InvalidParams("paths items must be strings"))?));
      }
      Some(out)
    }
    Some(_) => return Err(InvalidParams("paths must be array").into()),
  };
  if path_opt.is_some() && paths_opt.is_some() {
    return Err(InvalidParams("pass either `path` or `paths`, not both").into());
  }
  let (ws_opt, wait_ms) = call_options(a)?;
  let fmt_flag = opt_b(a, "format", true)?;
  if let Some(paths) = paths_opt {
    let rep = s.apply_safe_fixes_batch_with(&paths, fmt_flag, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
    return Ok(format_batch_safe_fixes(&rep));
  }
  let path_str = path_opt.ok_or(InvalidParams("missing path or paths"))?;
  let fx = s.apply_safe_fixes_with(Path::new(path_str), fmt_flag, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let errs = fx.remaining_diagnostics.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  let mut extra = vec![("server_status".to_owned(), server_status_json(&fx.server_status))];
  extra.extend(untrusted_fields(&fx.workspace, &fx.skipped_untrusted));
  if !fx.inactive_stacks.is_empty() {
    extra.push(("inactive_stacks".to_owned(), str_array(&fx.inactive_stacks)));
    extra.push(("active_stacks".to_owned(), str_array(&fx.active_stacks)));
    if fx.skipped_untrusted.is_empty() {
      extra.push(("hint".to_owned(), stack_inactive_hint(&fx.inactive_stacks, &fx.active_stacks).into()));
    }
  }
  Ok(with_fields(
    obj([("path", fx.path.into()), ("changed", fx.changed.into()), ("edits_applied", fx.edits_applied.into()), ("remaining_error_count", errs.into()), ("diagnostics", JsonValue::Array(cap_list(&fx.remaining_diagnostics, 25)))]),
    extra,
  ))
}

fn format_batch_safe_fixes(rep: &kvor_core::BatchSafeFixesReport) -> JsonValue {
  let ws_str = kvor_core::strip_control_and_bidi(&rep.workspace.display().to_string());
  let mut item_vals: Vec<JsonValue> = rep
    .results
    .iter()
    .map(|it| {
      let mut fs = vec![
        ("path".to_owned(), it.path.as_str().into()),
        ("changed".to_owned(), it.changed.into()),
        ("edits_applied".to_owned(), it.edits_applied.into()),
        ("remaining_error_count".to_owned(), it.remaining_error_count.into()),
      ];
      if let Some(ref err) = it.error {
        let mut e = err.clone();
        trunc_s(&mut e, 200);
        fs.push(("error".to_owned(), e.into()));
      }
      JsonValue::Object(fs)
    })
    .collect();
  loop {
    let mut fields = vec![
      ("workspace".to_owned(), ws_str.as_str().into()),
      ("results".to_owned(), JsonValue::Array(item_vals.clone())),
      ("changed_files".to_owned(), rep.changed_files.into()),
      ("total_edits_applied".to_owned(), rep.total_edits_applied.into()),
      ("remaining_error_count".to_owned(), rep.remaining_error_count.into()),
      ("server_status".to_owned(), server_status_json(&rep.server_status)),
    ];
    fields.extend(untrusted_fields(&rep.workspace, &rep.skipped_untrusted));
    if !rep.inactive_stacks.is_empty() {
      fields.push(("inactive_stacks".to_owned(), str_array(&rep.inactive_stacks)));
      fields.push(("active_stacks".to_owned(), str_array(&rep.active_stacks)));
      if rep.skipped_untrusted.is_empty() {
        fields.push(("hint".to_owned(), stack_inactive_hint(&rep.inactive_stacks, &rep.active_stacks).into()));
      }
    }
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES || item_vals.is_empty() {
      return cand;
    }
    item_vals.pop();
  }
}

fn loc_json(l: &SymbolLocation) -> JsonValue {
  let mut fs = vec![
    ("file".to_owned(), l.file.as_str().into()),
    ("line".to_owned(), l.line.into()),
    ("column".to_owned(), l.column.into()),
  ];
  if let Some(ref snip) = l.snippet {
    fs.push(("snippet".to_owned(), snip.as_str().into()));
  }
  JsonValue::Object(fs)
}

fn caller_json(c: &CallerLocation) -> JsonValue {
  let mut fs = vec![
    ("name".to_owned(), c.name.as_str().into()),
    ("kind".to_owned(), c.kind.into()),
    ("file".to_owned(), c.file.as_str().into()),
    ("line".to_owned(), c.line.into()),
    ("col".to_owned(), c.col.into()),
    ("is_test".to_owned(), c.is_test.into()),
  ];
  if let Some(ref snip) = c.snippet {
    fs.push(("snippet".to_owned(), snip.as_str().into()));
  }
  JsonValue::Object(fs)
}

fn inspect_sym(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &[
    "file", "workspace", "line", "symbol", "occurrence", "col", "include_references",
    "max_references", "cursor", "include_callers", "include_implementations",
    "include_type_definition", "include_callees", "include_snippets", "wait_ready_ms",
  ])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let file = req_s(a, "file")?;
  let line = OneBasedLine::new(a.get("line").and_then(JsonValue::as_u32).ok_or(InvalidParams("invalid line"))?).ok_or(InvalidParams("line >= 1"))?;
  let (sym, occ) = (opt_s(a, "symbol")?, usize::try_from(opt_u(a, "occurrence")?.unwrap_or(0)).unwrap_or(usize::MAX));
  let col = match opt_u(a, "col")? { None => None, Some(0) => return Err(InvalidParams("col >= 1").into()), Some(c) => Some(u32::try_from(c).unwrap_or(u32::MAX)) };
  let (inc, cur) = (opt_b(a, "include_references", true)?, opt_s(a, "cursor")?);
  let inc_callers = opt_b(a, "include_callers", false)?;
  let inc_impl = opt_b(a, "include_implementations", false)?;
  let inc_tdef = opt_b(a, "include_type_definition", false)?;
  let with_callees = opt_b(a, "include_callees", false)?;
  let inc_snippets = opt_b(a, "include_snippets", false)?;
  let max_r = match opt_u(a, "max_references")? { None => 15, Some(0) => return Err(InvalidParams("max_references >= 1").into()), Some(n) => usize::try_from(n.min(50)).unwrap_or(50) };
  if cur.is_some_and(|c| !c.is_empty() && c.parse::<usize>().is_err()) { return Err(InvalidParams("invalid cursor").into()); }
  let r = s.inspect_symbol_options(
    Path::new(file),
    line,
    sym,
    occ,
    col,
    InspectSymbolOptions {
      include_references: inc,
      max_references: max_r,
      cursor: cur,
      include_callers: inc_callers,
      include_implementations: inc_impl,
      include_type_definition: inc_tdef,
      include_callees: with_callees,
      include_snippets: inc_snippets,
    },
    CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms },
  )?;
  let mut extra = vec![("server_status".to_owned(), server_status_json(&r.server_status))];
  if inc_callers {
    extra.push(("callers".to_owned(), JsonValue::Array(r.callers.iter().map(caller_json).collect())));
    extra.push(("callers_supported".to_owned(), r.callers_supported.into()));
    extra.push(("callers_truncated".to_owned(), r.callers_truncated.into()));
  }
  if inc_impl {
    extra.push(("implementations".to_owned(), JsonValue::Array(r.implementations.iter().map(loc_json).collect())));
    extra.push(("implementations_supported".to_owned(), r.implementations_supported.into()));
  }
  if inc_tdef {
    extra.push(("type_definitions".to_owned(), JsonValue::Array(r.type_definitions.iter().map(loc_json).collect())));
    extra.push(("type_definition_supported".to_owned(), r.type_definition_supported.into()));
  }
  if with_callees {
    extra.push(("callees".to_owned(), JsonValue::Array(r.callees.iter().map(caller_json).collect())));
    extra.push(("callees_supported".to_owned(), r.callees_supported.into()));
    extra.push(("callees_truncated".to_owned(), r.callees_truncated.into()));
  }
  extra.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if !r.inactive_stacks.is_empty() {
    extra.push(("inactive_stacks".to_owned(), str_array(&r.inactive_stacks)));
    extra.push(("active_stacks".to_owned(), str_array(&r.active_stacks)));
    if r.skipped_untrusted.is_empty() {
      extra.push(("hint".to_owned(), stack_inactive_hint(&r.inactive_stacks, &r.active_stacks).into()));
    }
  }
  Ok(with_fields(obj([
    ("file", r.file.into()), ("matched_line", r.matched_line.into()), ("hover", r.hover.map_or(JsonValue::Null, JsonValue::from)),
    ("definitions", JsonValue::Array(r.definitions.iter().map(loc_json).collect())),
    ("prod_references", JsonValue::Array(r.prod_references.iter().map(loc_json).collect())),
    ("test_references", JsonValue::Array(r.test_references.iter().map(loc_json).collect())),
    ("total_references", r.total_references.into()), ("next_cursor", r.next_cursor.map_or(JsonValue::Null, JsonValue::from)),
  ]), extra))
}

const VALID_SYMBOL_KINDS: &[&str] = &[
  "file", "module", "namespace", "package", "class", "method", "property", "field", "constructor",
  "enum", "interface", "function", "variable", "constant", "string", "number", "boolean", "array",
  "object", "key", "null", "enum_member", "struct", "event", "operator", "type_parameter",
];

fn find_sym(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["query", "workspace", "kind", "max_results", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let query = req_s(a, "query")?;
  if query.trim().is_empty()
    || query.len() > MAX_FIND_SYMBOL_QUERY_BYTES
    || kvor_core::has_control_or_bidi(query)
  {
    return Err(InvalidParams("query must be 1..=128 non-control non-bidi bytes").into());
  }
  let kind = opt_s(a, "kind")?;
  if let Some(k) = kind
    && !VALID_SYMBOL_KINDS.contains(&k)
  {
    return Err(InvalidParams("invalid symbol kind").into());
  }
  let max_results = match opt_u(a, "max_results")? {
    None => DEFAULT_FIND_SYMBOL_RESULTS,
    Some(0) => return Err(InvalidParams("max_results must be 1..=50").into()),
    Some(n) if n > MAX_FIND_SYMBOL_RESULTS as u64 => return Err(InvalidParams("max_results must be 1..=50").into()),
    Some(n) => usize::try_from(n).unwrap_or(MAX_FIND_SYMBOL_RESULTS),
  };
  let rep = s.find_symbol_with(query, kind, max_results, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let sym_json = |sym: &FindSymbolItem| {
    let mut fs = vec![
      ("name".to_owned(), sym.name.as_str().into()),
      ("kind".to_owned(), sym.kind.into()),
      ("file".to_owned(), sym.file.as_str().into()),
      ("line".to_owned(), sym.line.into()),
      ("col".to_owned(), sym.col.into()),
    ];
    if let Some(ref c) = sym.container {
      fs.push(("container".to_owned(), c.as_str().into()));
    }
    JsonValue::Object(fs)
  };
  let mut shown: Vec<JsonValue> = rep.symbols.iter().map(sym_json).collect();
  let mut truncated = rep.truncated;
  loop {
    let mut fields = vec![
      ("query".to_owned(), rep.query.as_str().into()),
      ("symbols".to_owned(), JsonValue::Array(shown.clone())),
      ("total_symbols".to_owned(), rep.total_symbols.into()),
      ("truncated".to_owned(), truncated.into()),
      ("workspace_symbol_supported".to_owned(), rep.workspace_symbol_supported.into()),
      ("server_status".to_owned(), server_status_json(&rep.server_status)),
    ];
    fields.extend(untrusted_fields(&rep.workspace, &rep.skipped_untrusted));
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES || shown.is_empty() {
      return Ok(cand);
    }
    shown.pop();
    truncated = true;
  }
}

fn file_outline_call(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "workspace", "max_symbols", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let file = req_s(a, "file")?;
  let max_symbols = match opt_u(a, "max_symbols")? {
    None => DEFAULT_OUTLINE_SYMBOLS,
    Some(0) => return Err(InvalidParams("max_symbols must be 1..=200").into()),
    Some(n) if n > MAX_OUTLINE_SYMBOLS as u64 => return Err(InvalidParams("max_symbols must be 1..=200").into()),
    Some(n) => usize::try_from(n).unwrap_or(MAX_OUTLINE_SYMBOLS),
  };
  let r = s.file_outline_with(Path::new(file), max_symbols, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let sym_json = |sym: &OutlineSymbol| {
    let mut fs = vec![
      ("name".to_owned(), sym.name.as_str().into()),
      ("kind".to_owned(), sym.kind.into()),
      ("start_line".to_owned(), sym.start_line.into()),
      ("end_line".to_owned(), sym.end_line.into()),
    ];
    if let Some(c) = &sym.container {
      fs.push(("container".to_owned(), c.as_str().into()));
    }
    JsonValue::Object(fs)
  };
  let mut fields = vec![
    ("file".to_owned(), r.file.into()),
    ("symbols".to_owned(), JsonValue::Array(r.symbols.iter().map(sym_json).collect())),
    ("total_symbols".to_owned(), r.total_symbols.into()),
    ("truncated".to_owned(), r.truncated.into()),
    ("outline_supported".to_owned(), r.outline_supported.into()),
    ("server_status".to_owned(), server_status_json(&r.server_status)),
  ];
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if !r.inactive_stacks.is_empty() {
    fields.push(("inactive_stacks".to_owned(), str_array(&r.inactive_stacks)));
    fields.push(("active_stacks".to_owned(), str_array(&r.active_stacks)));
    if r.skipped_untrusted.is_empty() {
      fields.push(("hint".to_owned(), stack_inactive_hint(&r.inactive_stacks, &r.active_stacks).into()));
    }
  }
  Ok(JsonValue::Object(fields))
}

fn parse_edits_opt(v: Option<&JsonValue>) -> Result<Option<Vec<HunkEdit>>, InvalidParams> {
  match v {
    None | Some(JsonValue::Null) => Ok(None),
    Some(JsonValue::Array(arr)) => {
      if arr.len() > MAX_HUNK_EDITS {
        return Err(InvalidParams("edits exceeds maxItems (128)"));
      }
      let mut out = Vec::with_capacity(arr.len());
      for it in arr {
        keys(it, &["old_text", "new_text", "occurrence"])?;
        out.push(HunkEdit {
          old_text: req_s(it, "old_text")?.to_owned(),
          new_text: req_s(it, "new_text")?.to_owned(),
          occurrence: opt_u(it, "occurrence")?.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        });
      }
      Ok(Some(out))
    }
    Some(_) => Err(InvalidParams("edits must be array")),
  }
}

fn val_edit(s: &WorkspaceSession, a: &JsonValue, read_only: bool) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "changes", "workspace", "edits", "full_content", "write_if_clean", "cross_file", "apply_safe_fixes", "wait_ready_ms"])?;
  let (ws_opt, wait_ms) = call_options(a)?;
  let wic = opt_b(a, "write_if_clean", false)?;
  let cf = opt_b(a, "cross_file", false)?;
  let apply_fixes = opt_b(a, "apply_safe_fixes", false)?;
  if apply_fixes && !wic {
    return Err(InvalidParams("apply_safe_fixes requires write_if_clean: true").into());
  }
  let present = |k: &str| a.get(k).is_some_and(|v| !v.is_null());

  if present("changes") {
    let mode = if wic { WriteMode::WriteIfClean { apply_safe_fixes: apply_fixes } } else { WriteMode::ValidateOnly };
    return val_edit_multi(s, a, read_only, mode, cf, ws_opt, wait_ms);
  }

  let (file, fc) = (req_s(a, "file")?, opt_s(a, "full_content")?);
  let edits = parse_edits_opt(a.get("edits"))?;
  if read_only && wic {
    return Err(CallErr::Domain(KvorError::ReadOnly));
  }
  let r = s.validate_edit_with_fixes(Path::new(file), edits.as_deref(), fc, wic, cf, apply_fixes, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let unvalidated_untrusted = r.is_unvalidated_untrusted();
  let stack_inactive = r.is_stack_inactive();
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("file".into(), r.file.into()),
    ("clean".into(), r.clean.into()),
    ("committed".into(), r.committed.into()),
  ];
  if r.degraded {
    fields.push(("degraded".into(), true.into()));
  }
  if apply_fixes {
    fields.push(("safe_fixes_applied".into(), r.safe_fixes_applied.into()));
    fields.push(("safe_fix_edits_applied".into(), r.safe_fix_edits_applied.into()));
  }
  if stack_inactive {
    fields.push(("status".into(), "stack_inactive".into()));
  } else if unvalidated_untrusted {
    fields.push(("status".into(), "unvalidated_untrusted".into()));
  }
  if stack_inactive || !r.skipped_untrusted.is_empty() {
    fields.push(("validated_by".into(), str_array(&r.validated_by)));
  }
  fields.extend([
    ("introduced_error_count".into(), r.introduced_error_count.into()),
    ("resolved_count".into(), r.resolved_count.into()),
    ("pre_existing_count".into(), r.pre_existing_count.into()),
    ("introduced_diagnostics".into(), JsonValue::Array(cap_list(&r.introduced_diagnostics, 25))),
    ("server_status".into(), server_status_json(&r.server_status)),
  ]);
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if stack_inactive {
    push_inactive_fields(&mut fields, &r.inactive_stacks, &r.active_stacks, &r.skipped_untrusted);
  }
  Ok(JsonValue::Object(fields))
}

#[derive(Clone, Copy)]
enum WriteMode {
  ValidateOnly,
  WriteIfClean { apply_safe_fixes: bool },
}

fn val_edit_multi(
  s: &WorkspaceSession,
  a: &JsonValue,
  read_only: bool,
  mode: WriteMode,
  cf: bool,
  ws_opt: Option<&Path>,
  wait_ms: Option<u64>,
) -> Result<JsonValue, CallErr> {
  let (wic, apply_fixes) = match mode {
    WriteMode::ValidateOnly => (false, false),
    WriteMode::WriteIfClean { apply_safe_fixes } => (true, apply_safe_fixes),
  };
  let has_single_args = ["file", "edits", "full_content"]
    .iter()
    .any(|k| a.get(k).is_some_and(|v| !v.is_null()));
  if has_single_args {
    return Err(InvalidParams("`changes` is mutually exclusive with `file`, `edits`, and `full_content`").into());
  }
  let Some(arr) = a.get("changes").and_then(JsonValue::as_array) else {
    return Err(InvalidParams("changes must be array").into());
  };
  if arr.is_empty() || arr.len() > MAX_MULTI_EDIT_FILES {
    return Err(InvalidParams("changes must have 1..=8 items").into());
  }
  let mut changes = Vec::with_capacity(arr.len());
  let mut total_hunks = 0usize;
  for it in arr {
    keys(it, &["file", "edits", "full_content"])?;
    let f = req_s(it, "file")?;
    let fc = opt_s(it, "full_content")?.map(str::to_owned);
    let ed = parse_edits_opt(it.get("edits"))?;
    if let Some(ref v) = ed {
      total_hunks = total_hunks.saturating_add(v.len());
      if total_hunks > MAX_HUNK_EDITS {
        return Err(InvalidParams("total edits across changes exceeds 128").into());
      }
    }
    changes.push(FileEditRequest { file: PathBuf::from(f), edits: ed, full_content: fc });
  }
  if read_only && wic {
    return Err(CallErr::Domain(KvorError::ReadOnly));
  }
  let r = s.validate_edits_with_fixes(&changes, wic, cf, apply_fixes, CallOptions { workspace: ws_opt, wait_ready_ms: wait_ms })?;
  let unvalidated_untrusted = r.is_unvalidated_untrusted();
  let stack_inactive = r.is_stack_inactive();
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("files".into(), JsonValue::Array(r.files.iter().map(|f| JsonValue::from(f.as_str())).collect())),
    ("clean".into(), r.clean.into()),
    ("committed".into(), r.committed.into()),
  ];
  if r.degraded {
    fields.push(("degraded".into(), true.into()));
  }
  if apply_fixes {
    fields.push(("safe_fixes_applied".into(), r.safe_fixes_applied.into()));
    fields.push(("safe_fix_edits_applied".into(), r.safe_fix_edits_applied.into()));
  }
  if stack_inactive {
    fields.push(("status".into(), "stack_inactive".into()));
  } else if unvalidated_untrusted {
    fields.push(("status".into(), "unvalidated_untrusted".into()));
  }
  fields.push(("validated_by".into(), str_array(&r.validated_by)));
  fields.extend([
    ("introduced_error_count".into(), r.introduced_error_count.into()),
    ("resolved_count".into(), r.resolved_count.into()),
    ("pre_existing_count".into(), r.pre_existing_count.into()),
    ("introduced_diagnostics".into(), JsonValue::Array(cap_list(&r.introduced_diagnostics, 25))),
    ("server_status".into(), server_status_json(&r.server_status)),
  ]);
  fields.extend(untrusted_fields(&r.workspace, &r.skipped_untrusted));
  if stack_inactive {
    push_inactive_fields(&mut fields, &r.inactive_stacks, &r.active_stacks, &r.skipped_untrusted);
  }
  Ok(JsonValue::Object(fields))
}

fn trunc_s(s: &mut String, max_b: usize) {
  if s.len() <= max_b { return; }
  let mut c = max_b.saturating_sub(3);
  while c > 0 && !s.is_char_boundary(c) { c -= 1; }
  s.truncate(c);
  if max_b >= 3 { s.push_str("..."); }
}

fn cap_msg(mut d: NormalizedDiagnostic) -> NormalizedDiagnostic {
  trunc_s(&mut d.message, 512);
  trunc_s(&mut d.source, 64);
  if let Some(ref mut c) = d.code { trunc_s(c, 128); }
  d
}
fn cap_list(ds: &[NormalizedDiagnostic], n: usize) -> Vec<JsonValue> {
  let mut o: Vec<_> = ds.iter().take(n).cloned().map(cap_msg).map(|d| d.to_json()).collect();
  while !o.is_empty() && to_json_string(&JsonValue::Array(o.clone())).len() > 12_000 { o.pop(); }
  o
}

fn ovf_key(d: &NormalizedDiagnostic) -> (&'static str, String, String) {
  let mut dr = d.file.rsplit_once('/').map_or(".", |(p, _)| p).to_owned();
  trunc_s(&mut dr, 128);
  (d.severity.as_str(), d.code.clone().unwrap_or_else(|| "-".into()), dr)
}

#[allow(clippy::too_many_arguments)]
fn budget(checked: usize, ec: usize, wc: usize, ic: usize, hc: usize, degraded: bool, flt: &[NormalizedDiagnostic], max_n: usize, extra: &[(String, JsonValue)]) -> JsonValue {
  let (mut keep, mut max_grp) = (flt.len().min(max_n), 16usize);
  let mut shown: Vec<JsonValue> = flt[..keep].iter().map(NormalizedDiagnostic::to_json).collect();
  let mut map: BTreeMap<(&'static str, String, String), usize> = BTreeMap::new();
  for d in &flt[keep..] { *map.entry(ovf_key(d)).or_insert(0) += 1; }
  loop {
    let mut gs: Vec<_> = map.iter().map(|(k, &c)| (k, c)).collect();
    gs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let grp = gs.into_iter().take(max_grp).map(|((sv, cd, dr), c)| obj([("severity", (*sv).into()), ("code", cd.as_str().into()), ("directory", dr.as_str().into()), ("count", c.into())])).collect();
    let truncated = flt.len() - keep;
    let counts = obj([
      ("error", ec.into()),
      ("warning", wc.into()),
      ("info", ic.into()),
      ("hint", hc.into()),
      ("truncated", truncated.into()),
    ]);
    let mut fields: Vec<(String, JsonValue)> = vec![
      ("checked_files".into(), checked.into()),
      ("error_count".into(), ec.into()),
      ("warning_count".into(), wc.into()),
      ("counts".into(), counts),
    ];
    if degraded {
      fields.push(("degraded".into(), true.into()));
    }
    fields.extend([
      ("total_matching".into(), flt.len().into()),
      ("truncated_count".into(), truncated.into()),
      ("diagnostics".into(), JsonValue::Array(shown.clone())),
      ("overflow_summary".into(), JsonValue::Array(grp)),
    ]);
    fields.extend(extra.iter().cloned());
    let cand = JsonValue::Object(fields);
    if to_json_string(&cand).len() <= MAX_DIAG_PAYLOAD_BYTES { return cand; }
    if keep > 0 {
      keep -= 1;
      shown.pop();
      *map.entry(ovf_key(&flt[keep])).or_insert(0) += 1;
    } else if max_grp > 0 {
      max_grp -= 1;
    } else {
      return cand;
    }
  }
}

fn estimate_diag_array_tokens(diags: &[NormalizedDiagnostic]) -> u64 {
  let mut total = if diags.is_empty() { 2 } else { 1_u64.saturating_add(diags.len() as u64) };
  let mut scratch = Vec::with_capacity(256);
  for d in diags {
    scratch.clear();
    write_json(&mut scratch, &d.to_json());
    total = total.saturating_add(estimate_tokens(&scratch));
  }
  total
}

fn err_json(e: &KvorError) -> JsonValue {
  if let KvorError::SymbolNotFound(SymbolResolveError::SymbolNotFoundOnLine { searched_line, symbol, snippet }) = e {
    return obj([("error", "symbol_not_found".into()), ("message", e.to_string().into()), ("searched_line", (*searched_line).into()), ("symbol", symbol.as_str().into()), ("snippet", snippet.as_str().into())]);
  }
  if let KvorError::EditConflictWithHint { message, closest_line, snippet } = e {
    return obj([("error", "edit_conflict".into()), ("message", message.as_str().into()), ("closest_line", (*closest_line).into()), ("snippet", snippet.as_str().into())]);
  }
  if let KvorError::PartialCommit { committed, rolled_back, failed, message } = e {
    let arr = |xs: &[String]| JsonValue::Array(xs.iter().map(|s| JsonValue::from(s.as_str())).collect());
    return obj([
      ("error", "partial_commit".into()),
      ("message", message.as_str().into()),
      ("committed", arr(committed)),
      ("rolled_back", arr(rolled_back)),
      ("failed", arr(failed)),
    ]);
  }
  let c = match e {
    KvorError::Path(_) => "path_error", KvorError::ToolNotInstalled { .. } => "tool_not_installed",
    KvorError::UnsupportedFileType(_) => "unsupported_file_type", KvorError::BinaryOrInvalidUtf8(_) => "binary_or_invalid_utf8",
    KvorError::Busy(_) => "busy", KvorError::EditConflict(_) | KvorError::EditConflictWithHint { .. } => "edit_conflict",
    KvorError::SymbolNotFound(_) => "symbol_not_found", KvorError::Lsp(_) => "lsp_error",
    KvorError::WalkLimitExceeded(_) => "walk_limit_exceeded", KvorError::Io(..) => "io_error",
    KvorError::Untrusted { .. } => "untrusted_workspace",
    KvorError::ReadOnly => "read_only",
    KvorError::PartialCommit { .. } => "partial_commit",
  };
  obj([("error", c.into()), ("message", e.to_string().into())])
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_lsp::ByteSpan;
  use std::fs;

  #[test]
  fn streaming_diag_token_sum_matches_full_json_array() {
    let sample = |file: &str, code: Option<&str>, msg: &str| NormalizedDiagnostic {
      file: file.into(),
      line: 12,
      column: 4,
      end_line: 12,
      end_column: 19,
      byte_span: ByteSpan { start: 10, end: 25 },
      severity: DiagSeverity::Error,
      source: "tvek".into(),
      code: code.map(Into::into),
      message: msg.into(),
    };
    let items = [
      sample("a.json", Some("E001"), "unexpected trailing comma"),
      sample("dir/b.json", None, "unicode 🦀 diagnostic payload"),
      sample("c.json", Some("LONG_CODE_IDENTIFIER"), &"word_token ".repeat(40)),
    ];
    for len in 0..=items.len() {
      let slice = &items[..len];
      let full = to_json_string(&JsonValue::Array(slice.iter().map(NormalizedDiagnostic::to_json).collect()));
      assert_eq!(estimate_diag_array_tokens(slice), estimate_tokens(full.as_bytes()), "len={len}");
    }
  }

  #[test]
  #[allow(clippy::too_many_lines)]
  fn phase5_slice2_mcp_schemas_dispatch_and_partial_commit_json() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{McpDispatcher, mcp_instructions, tools_list_result_with_read_only};
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::framing::{read_content_length_frame, write_content_length_frame};
    use kvor_json::{parse_json, rpc_request, rpc_response_ok};
    use kvor_lsp::{LspServerHandle, LspSpawnConfig};
    use std::fs;
    use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Tmp(PathBuf);
    impl Tmp {
      fn new(t: &str) -> io::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!("kv-mtools-{t}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
      }
    }
    impl Drop for Tmp {
      fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    struct ChR(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
    impl Read for ChR {
      fn read(&mut self, o: &mut [u8]) -> io::Result<usize> {
        if self.1.position() >= self.1.get_ref().len() as u64 {
          let Ok(v) = self.0.recv() else { return Ok(0) };
          self.1 = Cursor::new(v);
        }
        self.1.read(o)
      }
    }
    struct ChW(mpsc::SyncSender<Vec<u8>>);
    impl Write for ChW {
      fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        if d.is_empty() { return Ok(0); }
        self.0.send(d.to_vec()).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(d.len())
      }
      fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    // 1. Schemas & instructions contracts
    for ro in [false, true] {
      let instr = mcp_instructions(ro);
      assert!(instr.len() <= 900 && instr.contains("file_outline") && instr.contains("include_callers") && instr.contains("changes") && instr.contains("find_symbol"));
      let list = tools_list_result_with_read_only(ro);
      let tools = list.get("tools").and_then(JsonValue::as_array).ok_or("tools")?;
      assert_eq!(tools.len(), if ro { 6 } else { 7 });
      let fo = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("file_outline")).ok_or("file_outline")?;
      assert_eq!(fo.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("max_symbols")).and_then(|m| m.get("maximum")).and_then(JsonValue::as_u64), Some(200));
      let ve = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("validate_edit")).ok_or("validate_edit")?;
      assert!(ve.get("inputSchema").and_then(|s| s.get("required")).is_none());
      assert_eq!(ve.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("changes")).and_then(|c| c.get("maxItems")).and_then(JsonValue::as_u64), Some(8));
      let isym = tools.iter().find(|t| t.get("name").and_then(JsonValue::as_str) == Some("inspect_symbol")).ok_or("inspect_symbol")?;
      assert!(isym.get("inputSchema").and_then(|s| s.get("properties")).and_then(|p| p.get("include_callers")).is_some());
    }

    // 2. PartialCommit error JSON contract
    let pc_json = err_json(&KvorError::PartialCommit {
      committed: vec!["x.py".into()],
      rolled_back: vec!["a.py".into()],
      failed: vec!["b.py".into()],
      message: "rename failed".into(),
    });
    assert_eq!(pc_json.get("error").and_then(JsonValue::as_str), Some("partial_commit"));
    assert_eq!(pc_json.get("committed").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(pc_json.get("rolled_back").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));
    assert_eq!(pc_json.get("failed").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // 3. End-to-end dispatcher tests
    let spawns = Arc::new(AtomicUsize::new(0));
    let sp_cnt = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, ws, root| {
      sp_cnt.fetch_add(1, Ordering::SeqCst);
      let ((tx1, rx1), (tx2, rx2)) = (mpsc::sync_channel(64), mpsc::sync_channel(64));
      let (mut sr, mut sw) = (BufReader::new(ChR(rx1, Cursor::new(Vec::new()))), BufWriter::new(ChW(tx2)));
      let wsc = ws.to_path_buf();
      thread::spawn(move || {
        let (mut wb, mut rb) = (Vec::new(), Vec::new());
        while let Ok(Some(m)) = read_content_length_frame(&mut sr, &mut rb) {
          let meth = m.get("method").and_then(JsonValue::as_str).unwrap_or("").to_owned();
          let Some(id) = m.get("id").cloned() else { continue };
          let rng = |l: u32| obj([("start", obj([("line", l.into()), ("character", 0.into())])), ("end", obj([("line", l.into()), ("character", 3.into())]))]);
          let res = match meth.as_str() {
            "initialize" => parse_json(r#"{"capabilities":{"positionEncoding":"utf-8","diagnosticProvider":true,"hoverProvider":true,"documentSymbolProvider":true,"callHierarchyProvider":true}}"#).unwrap_or(JsonValue::Null),
            "textDocument/diagnostic" => obj([("kind", "full".into()), ("items", JsonValue::Array(Vec::new()))]),
            "textDocument/documentSymbol" => JsonValue::Array(vec![
              obj([("name", "Top".into()), ("kind", 12.into()), ("range", rng(0)), ("selectionRange", rng(0))]),
              obj([("name", "Nested".into()), ("kind", 6.into()), ("location", obj([("uri", kvor_core::path_to_file_uri(&wsc.join("a.py")).unwrap_or_default().into()), ("range", rng(1))])), ("containerName", "Top".into())]),
            ]),
            "textDocument/hover" => obj([("contents", "def Top()".into())]),
            "textDocument/prepareCallHierarchy" => JsonValue::Array(vec![obj([("name", "Top".into()), ("kind", 12.into()), ("uri", kvor_core::path_to_file_uri(&wsc.join("a.py")).unwrap_or_default().into()), ("range", rng(0)), ("selectionRange", rng(0))])]),
            "callHierarchy/incomingCalls" => JsonValue::Array(vec![
              obj([("from", obj([("name", "caller1".into()), ("kind", 12.into()), ("uri", kvor_core::path_to_file_uri(&wsc.join("b.py")).unwrap_or_default().into()), ("range", rng(0)), ("selectionRange", rng(0))])), ("fromRanges", JsonValue::Array(vec![rng(0)]))]),
            ]),
            "shutdown" => { let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, JsonValue::Null), &mut wb); break; }
            _ => JsonValue::Null,
          };
          let _ = write_content_length_frame(&mut sw, &rpc_response_ok(id, res), &mut wb);
        }
      });
      Ok(LspServerHandle::from_io(LspSpawnConfig::new(tool.bin_name(), PathBuf::from("/m"), Vec::new(), root, ws.to_path_buf()), ChR(rx2, Cursor::new(Vec::new())), ChW(tx1))?)
    });

    let tmp = Tmp::new("mcp")?;
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws)?;
    fs::write(ws.join("a.py"), "def Top(): pass\n")?;
    fs::write(ws.join("b.py"), "Top()\n")?;
    fs::write(ws.join("lib.rs"), "pub fn f() {}\n")?;

    let sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?
      .with_trust_policy(TrustPolicy::untrusted()));
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let tp = |rep: &JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
      let r = rep.get("result").ok_or("res")?;
      let txt = r.get("content").and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("txt")?;
      Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), parse_json(txt)?))
    };
    let tc = |name: &str, args: JsonValue| rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)]));

    // Invalid params -> -32602
    let h1 = obj([("old_text", "x".into()), ("new_text", "y".into())]);
    for (tool, args) in [
      ("validate_edit", obj([("file", "a.py".into()), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("edits", JsonValue::Array(vec![h1.clone()])), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("full_content", "x=1\n".into()), ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())])]))])),
      ("validate_edit", obj([("changes", JsonValue::Array(Vec::new()))])),
      ("validate_edit", obj([("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "x=1\n".into())]); 9]))])),
      ("validate_edit", obj([("changes", JsonValue::Array(vec![
        obj([("file", "a.py".into()), ("edits", JsonValue::Array(vec![h1.clone(); 65]))]),
        obj([("file", "b.py".into()), ("edits", JsonValue::Array(vec![h1; 64]))]),
      ]))])),
      ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 0.into())])),
      ("file_outline", obj([("file", "a.py".into()), ("max_symbols", 201.into())])),
      ("file_outline", obj([("file", "a.py".into()), ("wait_ready_ms", 5001.into())])),
    ] {
      let rep = disp.handle_value(&tc(tool, args)).ok_or("rep")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool}");
    }

    // Read-only rejects multi-file write_if_clean: true before spawning, allows file_outline & dry-run
    let ro_sess = Arc::new(WorkspaceSession::with_spawner(AllowedRoots::new([&ws])?, &ws, Arc::clone(&spawner), 1 << 20)?.with_read_only(true));
    let ro_disp = McpDispatcher::new(Arc::clone(&ro_sess));
    let spawns_before = spawns.load(Ordering::SeqCst);
    let (ro_err, ro_body) = tp(&ro_disp.handle_value(&tc("validate_edit", obj([
      ("changes", JsonValue::Array(vec![obj([("file", "a.py".into()), ("full_content", "def Top(): return 1\n".into())])])),
      ("write_if_clean", true.into()),
    ]))).ok_or("ro")?)?;
    assert!(ro_err && ro_body.get("error").and_then(JsonValue::as_str) == Some("read_only"));
    assert_eq!(spawns.load(Ordering::SeqCst), spawns_before);

    let (fo_err, fo_body) = tp(&ro_disp.handle_value(&tc("file_outline", obj([("file", "a.py".into()), ("max_symbols", 1.into())]))).ok_or("fo")?)?;
    assert!(!fo_err && fo_body.get("outline_supported").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!((fo_body.get("total_symbols").and_then(JsonValue::as_u64), fo_body.get("truncated").and_then(JsonValue::as_bool)), (Some(2), Some(true)));
    assert!(fo_body.get("symbols").and_then(JsonValue::as_array).is_some_and(|a| a.len() == 1 && a[0].get("container").is_none()));
    ro_sess.shutdown();

    // Untrusted file_outline -> outline_supported: false + skipped_untrusted + hint
    let (ut_err, ut_body) = tp(&disp.handle_value(&tc("file_outline", obj([("file", "lib.rs".into())]))).ok_or("ut")?)?;
    assert!(!ut_err && ut_body.get("outline_supported").and_then(JsonValue::as_bool) == Some(false));
    assert!(ut_body.get("skipped_untrusted").is_some() && ut_body.get("hint").is_some());

    // inspect_symbol: default omits callers*, include_callers: true includes callers*
    let (_, is_def) = tp(&disp.handle_value(&tc("inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "Top".into())]))).ok_or("is0")?)?;
    assert!(is_def.get("callers").is_none() && is_def.get("callers_supported").is_none() && is_def.get("callers_truncated").is_none());
    let (_, is_cal) = tp(&disp.handle_value(&tc("inspect_symbol", obj([("file", "a.py".into()), ("line", 1.into()), ("symbol", "Top".into()), ("include_callers", true.into())]))).ok_or("is1")?)?;
    assert_eq!(is_cal.get("callers_supported").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(is_cal.get("callers_truncated").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(is_cal.get("callers").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(1));

    // Multi-file validate_edit commit over MCP
    let (ve_err, ve_body) = tp(&disp.handle_value(&tc("validate_edit", obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "b.py".into()), ("full_content", "Top()\n# ok\n".into())]),
        obj([("file", "a.py".into()), ("full_content", "def Top(): return 2\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ]))).ok_or("ve")?)?;
    assert!(!ve_err && ve_body.get("clean").and_then(JsonValue::as_bool) == Some(true) && ve_body.get("committed").and_then(JsonValue::as_bool) == Some(true));
    assert_eq!(fs::read_to_string(ws.join("a.py"))?, "def Top(): return 2\n");
    assert_eq!(fs::read_to_string(ws.join("b.py"))?, "Top()\n# ok\n");
    sess.shutdown();
    Ok(())
  }

  #[test]
  fn stack_inactive_mcp_tools_and_set_workspace_additive_fields() -> Result<(), Box<dyn std::error::Error>> {
    use crate::McpDispatcher;
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::rpc_request;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("kv-mcp-si-{}-{nanos}", std::process::id()));
    let ws = tmp.join("rust_ws");
    let ws_go = tmp.join("go_ws");
    fs::create_dir_all(ws.join("src"))?;
    fs::create_dir_all(ws.join("scripts"))?;
    fs::create_dir_all(&ws_go)?;
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n")?;
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n")?;
    fs::write(ws.join("scripts/gen.py"), "x = 1\n")?;
    fs::write(ws_go.join("go.mod"), "module example.com/g\n")?;
    fs::write(ws_go.join("main.go"), "package main\nfunc main() {}\n")?;

    let spawns = Arc::new(AtomicUsize::new(0));
    let sp_bg = Arc::clone(&spawns);
    let spawner: Arc<CustomSpawner> = Arc::new(move |tool, subroot, _| {
      sp_bg.fetch_add(1, Ordering::SeqCst);
      Err(KvorError::Io(subroot.to_path_buf(), std::io::Error::other(format!("unexpected spawn {}", tool.bin_name()))))
    });
    let sess = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&ws, &ws_go])?, &ws, spawner, 1 << 20)?
        .with_trust_policy(TrustPolicy::for_cli_root(&ws)?),
    );
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let unwrap_call = |name: &str, args: JsonValue| -> Result<(bool, JsonValue), Box<dyn std::error::Error>> {
      let rep = disp
        .handle_value(&rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)])))
        .ok_or("missing reply")?;
      let r = rep.get("result").ok_or("missing result")?;
      let txt = r
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .ok_or("missing text")?;
      Ok((r.get("isError").and_then(JsonValue::as_bool).unwrap_or(false), kvor_json::parse_json(txt)?))
    };

    // Single-file stack_inactive across all 5 file tools: isError == false, 0 spawns, 0 disk writes
    let (e_gd, gd) = unwrap_call("get_diagnostics", obj([("path", "scripts/gen.py".into())]))?;
    assert!(!e_gd && gd.get("skipped_inactive_files").and_then(JsonValue::as_u64) == Some(1));
    assert!(gd.get("skipped_files").is_none() && gd.get("hint").is_some());

    let (e_fo, fo) = unwrap_call("file_outline", obj([("file", "scripts/gen.py".into())]))?;
    assert!(!e_fo && fo.get("outline_supported").and_then(JsonValue::as_bool) == Some(false) && fo.get("hint").is_some());

    let (e_is, isym) = unwrap_call("inspect_symbol", obj([("file", "scripts/gen.py".into()), ("line", 1.into())]))?;
    assert!(!e_is && isym.get("inactive_stacks").is_some() && isym.get("hint").is_some());

    let (fix_err, fx) = unwrap_call("apply_safe_fixes", obj([("path", "scripts/gen.py".into())]))?;
    assert!(!fix_err && fx.get("changed").and_then(JsonValue::as_bool) == Some(false) && fx.get("hint").is_some());

    let (e_ve, ve) = unwrap_call("validate_edit", obj([
      ("file", "scripts/gen.py".into()),
      ("full_content", "x = 2\n".into()),
      ("write_if_clean", true.into()),
    ]))?;
    assert!(!e_ve && ve.get("status").and_then(JsonValue::as_str) == Some("stack_inactive"));
    assert_eq!(ve.get("clean").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(ve.get("committed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(ve.get("validated_by").and_then(JsonValue::as_array).map(<[JsonValue]>::len), Some(0));

    let (multi_err, mve) = unwrap_call("validate_edit", obj([
      ("changes", JsonValue::Array(vec![
        obj([("file", "src/lib.rs".into()), ("full_content", "pub fn f() { let _ = 1; }\n".into())]),
        obj([("file", "scripts/gen.py".into()), ("full_content", "x = 2\n".into())]),
      ])),
      ("write_if_clean", true.into()),
    ]))?;
    assert!(!multi_err && mve.get("status").and_then(JsonValue::as_str) == Some("stack_inactive"));
    assert_eq!(mve.get("committed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(fs::read_to_string(ws.join("scripts/gen.py"))?, "x = 1\n");
    assert_eq!(fs::read_to_string(ws.join("src/lib.rs"))?, "pub fn f() {}\n");
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // set_workspace returns additive fields & refreshes profile
    let (e_sw, sw) = unwrap_call("set_workspace", obj([("path", ws_go.display().to_string().into())]))?;
    assert!(!e_sw);
    assert_eq!(sw.get("tool_scope").and_then(JsonValue::as_str), Some("auto"));
    assert_eq!(sw.get("detected_stacks"), Some(&JsonValue::Array(vec!["go".into()])));
    assert_eq!(sw.get("active_tools"), Some(&JsonValue::Array(vec!["gopls".into()])));
    assert!(sw.get("missing_active_tools").is_some());
    assert!(sw.get("untrusted_active_tools").is_some());
    assert!(sw.get("inactive_languages").is_some());
    assert!(sw.get("server_status").is_none());

    sess.shutdown();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
  }

  #[test]
  fn slice3_mcp_find_symbol_edit_conflict_hint_and_validation() -> Result<(), Box<dyn std::error::Error>> {
    use crate::McpDispatcher;
    use kvor_core::{AllowedRoots, CustomSpawner, TrustPolicy};
    use kvor_json::rpc_request;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("kv-mcp-s3-{}-{nanos}", std::process::id()));
    fs::create_dir_all(tmp.join("src"))?;
    fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"m3\"\nversion = \"0.1.0\"\n")?;
    fs::write(tmp.join("src/lib.rs"), "pub fn compute_sum(x: u32) -> u32 {\n    x + 1\n}\n")?;

    let spawner: Arc<CustomSpawner> = Arc::new(|tool, subroot, _| {
      Err(KvorError::Io(subroot.to_path_buf(), std::io::Error::other(format!("unexpected spawn {}", tool.bin_name()))))
    });
    let sess = Arc::new(
      WorkspaceSession::with_spawner(AllowedRoots::new([&tmp])?, &tmp, spawner, 1 << 20)?
        .with_trust_policy(TrustPolicy::untrusted()),
    );
    let disp = McpDispatcher::new(Arc::clone(&sess));
    let tc = |name: &str, args: JsonValue| rpc_request(1, "tools/call", obj([("name", name.into()), ("arguments", args)]));

    // Invalid params -> -32602
    for (tool, args) in [
      ("find_symbol", obj([("query", "   ".into())])),
      ("find_symbol", obj([("query", "a\n".into())])),
      ("find_symbol", obj([("query", "a\u{202E}".into())])),
      ("find_symbol", obj([("query", "x".repeat(129).into())])),
      ("find_symbol", obj([("query", "x".into()), ("kind", "bogus".into())])),
      ("find_symbol", obj([("query", "x".into()), ("max_results", 0.into())])),
      ("find_symbol", obj([("query", "x".into()), ("max_results", 51.into())])),
      ("validate_edit", obj([("file", "src/lib.rs".into()), ("full_content", "pub fn a() {}\n".into()), ("apply_safe_fixes", true.into())])),
      ("apply_safe_fixes", obj([("path", "src/lib.rs".into()), ("paths", JsonValue::Array(vec!["src/lib.rs".into()]))])),
      ("apply_safe_fixes", obj([("paths", JsonValue::Array(Vec::new()))])),
    ] {
      let rep = disp.handle_value(&tc(tool, args)).ok_or("rep")?;
      assert_eq!(rep.get("error").and_then(|e| e.get("code")).and_then(JsonValue::as_i64), Some(-32602), "{tool}");
    }

    // EditConflictWithHint JSON format
    let hint_json = err_json(&KvorError::EditConflictWithHint {
      message: "hunk #0 not found".into(),
      closest_line: 1,
      snippet: "   1 | pub fn compute_sum(x: u32) -> u32 {".into(),
    });
    assert_eq!(hint_json.get("error").and_then(JsonValue::as_str), Some("edit_conflict"));
    assert_eq!(hint_json.get("closest_line").and_then(JsonValue::as_u64), Some(1));
    assert!(hint_json.get("snippet").and_then(JsonValue::as_str).is_some_and(|s| s.contains("compute_sum")));

    // Untrusted find_symbol returns skipped_untrusted + hint without spawning
    let fs_rep = disp.handle_value(&tc("find_symbol", obj([("query", "compute".into())]))).ok_or("fs")?;
    let fs_txt = fs_rep.get("result").and_then(|r| r.get("content")).and_then(JsonValue::as_array).and_then(|a| a.first()).and_then(|c| c.get("text")).and_then(JsonValue::as_str).ok_or("txt")?;
    let fs_body = kvor_json::parse_json(fs_txt)?;
    assert_eq!(fs_body.get("skipped_untrusted"), Some(&JsonValue::Array(vec!["rust-analyzer".into()])));
    assert!(fs_body.get("hint").is_some());

    sess.shutdown();
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
  }
}
