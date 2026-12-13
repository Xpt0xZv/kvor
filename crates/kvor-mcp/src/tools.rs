use kvor_core::{DiagSeverity, HunkEdit, KvorError, MAX_HUNK_EDITS, NormalizedDiagnostic, SymbolLocation, WorkspaceSession, estimate_tokens, trace_base, untrusted_hint};
use kvor_json::{JsonValue, obj, to_json_string, write_json};
use kvor_lsp::{OneBasedLine, SymbolResolveError};
use std::collections::BTreeMap;
use std::path::Path;

pub const MAX_DIAG_PAYLOAD_BYTES: usize = 16_384;

#[derive(Debug)]
pub struct InvalidParams(pub &'static str);

enum CallErr { Params(&'static str), Domain(KvorError) }
impl From<InvalidParams> for CallErr { fn from(v: InvalidParams) -> Self { Self::Params(v.0) } }
impl From<KvorError> for CallErr { fn from(v: KvorError) -> Self { Self::Domain(v) } }

/// # Errors
/// Returns [`InvalidParams`] on malformed `params`, unknown tool name, or invalid argument types.
pub fn dispatch_tool_call(session: &WorkspaceSession, params: Option<&JsonValue>) -> Result<JsonValue, InvalidParams> {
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
    "apply_safe_fixes" => safe_fixes(session, args),
    "inspect_symbol" => inspect_sym(session, args),
    "validate_edit" => val_edit(session, args),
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

fn str_array(items: &[&str]) -> JsonValue { JsonValue::Array(items.iter().map(|&s| JsonValue::from(s)).collect()) }

/// `skipped_untrusted` plus the single top-level `hint`, only when trust gating skipped a server.
fn untrusted_fields(s: &WorkspaceSession, skipped: &[&str]) -> Vec<(String, JsonValue)> {
  let Some(hint) = untrusted_hint(skipped, &s.active_workspace()) else { return Vec::new() };
  vec![("skipped_untrusted".into(), str_array(skipped)), ("hint".into(), hint.into())]
}

fn with_fields(mut value: JsonValue, extra: Vec<(String, JsonValue)>) -> JsonValue {
  if let JsonValue::Object(fields) = &mut value { fields.extend(extra); }
  value
}

fn set_ws(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path"])?;
  let w = s.set_workspace(Path::new(req_s(a, "path")?))?;
  Ok(obj([
    ("workspace", w.workspace.display().to_string().into()),
    ("detected_languages", JsonValue::Array(w.detected_languages.into_iter().map(JsonValue::from).collect())),
    ("available_tools", JsonValue::Array(w.available_tools.into_iter().map(JsonValue::from).collect())),
  ]))
}

fn get_diags(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "min_severity", "max_items"])?;
  let path = opt_s(a, "path")?;
  let sev = match opt_s(a, "min_severity")? {
    None => None, Some("error") => Some(DiagSeverity::Error), Some("warning") => Some(DiagSeverity::Warning),
    Some("info") => Some(DiagSeverity::Information), Some("hint") => Some(DiagSeverity::Hint),
    Some(_) => return Err(InvalidParams("invalid min_severity").into()),
  };
  let max_n = match opt_u(a, "max_items")? { None => 25, Some(0) => return Err(InvalidParams("max_items >= 1").into()), Some(n) => usize::try_from(n.min(100)).unwrap_or(100) };
  let (rep, is_dir) = s.get_diagnostics(path.map(Path::new))?;
  trace_base(estimate_diag_array_tokens(&rep.diagnostics));
  let min_s = sev.unwrap_or(if is_dir { DiagSeverity::Error } else { DiagSeverity::Warning });
  let flt: Vec<_> = rep.diagnostics.into_iter().filter(|d| d.severity <= min_s).map(cap_msg).collect();
  let mut extra = Vec::new();
  if rep.skipped_files > 0 { extra.push(("skipped_files".to_owned(), rep.skipped_files.into())); }
  extra.extend(untrusted_fields(s, &rep.skipped_untrusted));
  Ok(budget(rep.checked_files, rep.error_count, rep.warning_count, rep.degraded, &flt, max_n, &extra))
}

fn safe_fixes(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["path", "format"])?;
  let fx = s.apply_safe_fixes(Path::new(req_s(a, "path")?), opt_b(a, "format", true)?)?;
  let errs = fx.remaining_diagnostics.iter().filter(|d| d.severity == DiagSeverity::Error).count();
  Ok(with_fields(
    obj([("path", fx.path.into()), ("changed", fx.changed.into()), ("edits_applied", fx.edits_applied.into()), ("remaining_error_count", errs.into()), ("diagnostics", JsonValue::Array(cap_list(&fx.remaining_diagnostics, 25)))]),
    untrusted_fields(s, &fx.skipped_untrusted),
  ))
}

fn inspect_sym(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "line", "symbol", "occurrence", "col", "include_references", "max_references", "cursor"])?;
  let file = req_s(a, "file")?;
  let line = OneBasedLine::new(a.get("line").and_then(JsonValue::as_u32).ok_or(InvalidParams("invalid line"))?).ok_or(InvalidParams("line >= 1"))?;
  let (sym, occ) = (opt_s(a, "symbol")?, usize::try_from(opt_u(a, "occurrence")?.unwrap_or(0)).unwrap_or(usize::MAX));
  let col = match opt_u(a, "col")? { None => None, Some(0) => return Err(InvalidParams("col >= 1").into()), Some(c) => Some(u32::try_from(c).unwrap_or(u32::MAX)) };
  let (inc, cur) = (opt_b(a, "include_references", true)?, opt_s(a, "cursor")?);
  let max_r = match opt_u(a, "max_references")? { None => 15, Some(0) => return Err(InvalidParams("max_references >= 1").into()), Some(n) => usize::try_from(n.min(50)).unwrap_or(50) };
  if cur.is_some_and(|c| !c.is_empty() && c.parse::<usize>().is_err()) { return Err(InvalidParams("invalid cursor").into()); }
  let r = s.inspect_symbol(Path::new(file), line, sym, occ, col, inc, max_r, cur)?;
  let lj = |l: &SymbolLocation| obj([("file", l.file.as_str().into()), ("line", l.line.into()), ("column", l.column.into())]);
  let skipped = untrusted_fields(s, &r.skipped_untrusted);
  Ok(with_fields(obj([
    ("file", r.file.into()), ("matched_line", r.matched_line.into()), ("hover", r.hover.map_or(JsonValue::Null, JsonValue::from)),
    ("definitions", JsonValue::Array(r.definitions.iter().map(lj).collect())),
    ("prod_references", JsonValue::Array(r.prod_references.iter().map(lj).collect())),
    ("test_references", JsonValue::Array(r.test_references.iter().map(lj).collect())),
    ("total_references", r.total_references.into()), ("next_cursor", r.next_cursor.map_or(JsonValue::Null, JsonValue::from)),
  ]), skipped))
}

fn val_edit(s: &WorkspaceSession, a: &JsonValue) -> Result<JsonValue, CallErr> {
  keys(a, &["file", "edits", "full_content", "write_if_clean", "cross_file"])?;
  let (file, fc, wic, cf) = (req_s(a, "file")?, opt_s(a, "full_content")?, opt_b(a, "write_if_clean", false)?, opt_b(a, "cross_file", false)?);
  let edits = match a.get("edits") {
    None | Some(JsonValue::Null) => None,
    Some(JsonValue::Array(arr)) => {
      if arr.len() > MAX_HUNK_EDITS { return Err(InvalidParams("edits exceeds maxItems (128)").into()); }
      let mut out = Vec::with_capacity(arr.len());
      for it in arr {
        keys(it, &["old_text", "new_text", "occurrence"])?;
        out.push(HunkEdit { old_text: req_s(it, "old_text")?.to_owned(), new_text: req_s(it, "new_text")?.to_owned(), occurrence: opt_u(it, "occurrence")?.map(|n| usize::try_from(n).unwrap_or(usize::MAX)) });
      }
      Some(out)
    }
    Some(_) => return Err(InvalidParams("edits must be array").into()),
  };
  let r = s.validate_edit(Path::new(file), edits.as_deref(), fc, wic, cf)?;
  let unvalidated_untrusted = r.is_unvalidated_untrusted();
  let mut fields: Vec<(String, JsonValue)> = vec![
    ("file".into(), r.file.into()),
    ("clean".into(), r.clean.into()),
    ("committed".into(), r.committed.into()),
  ];
  if r.degraded {
    fields.push(("degraded".into(), true.into()));
  }
  if unvalidated_untrusted {
    fields.push(("status".into(), "unvalidated_untrusted".into()));
  }
  if !r.skipped_untrusted.is_empty() {
    fields.push(("validated_by".into(), str_array(&r.validated_by)));
  }
  fields.extend([
    ("introduced_error_count".into(), r.introduced_error_count.into()),
    ("resolved_count".into(), r.resolved_count.into()),
    ("pre_existing_count".into(), r.pre_existing_count.into()),
    ("introduced_diagnostics".into(), JsonValue::Array(cap_list(&r.introduced_diagnostics, 25))),
  ]);
  fields.extend(untrusted_fields(s, &r.skipped_untrusted));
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

fn budget(checked: usize, ec: usize, wc: usize, degraded: bool, flt: &[NormalizedDiagnostic], max_n: usize, extra: &[(String, JsonValue)]) -> JsonValue {
  let (mut keep, mut max_grp) = (flt.len().min(max_n), 16usize);
  let mut shown: Vec<JsonValue> = flt[..keep].iter().map(NormalizedDiagnostic::to_json).collect();
  let mut map: BTreeMap<(&'static str, String, String), usize> = BTreeMap::new();
  for d in &flt[keep..] { *map.entry(ovf_key(d)).or_insert(0) += 1; }
  loop {
    let mut gs: Vec<_> = map.iter().map(|(k, &c)| (k, c)).collect();
    gs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let grp = gs.into_iter().take(max_grp).map(|((sv, cd, dr), c)| obj([("severity", (*sv).into()), ("code", cd.as_str().into()), ("directory", dr.as_str().into()), ("count", c.into())])).collect();
    let mut fields: Vec<(String, JsonValue)> = vec![
      ("checked_files".into(), checked.into()),
      ("error_count".into(), ec.into()),
      ("warning_count".into(), wc.into()),
    ];
    if degraded {
      fields.push(("degraded".into(), true.into()));
    }
    fields.extend([
      ("total_matching".into(), flt.len().into()),
      ("truncated_count".into(), (flt.len() - keep).into()),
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
  let c = match e {
    KvorError::Path(_) => "path_error", KvorError::ToolNotInstalled { .. } => "tool_not_installed",
    KvorError::UnsupportedFileType(_) => "unsupported_file_type", KvorError::BinaryOrInvalidUtf8(_) => "binary_or_invalid_utf8",
    KvorError::Busy(_) => "busy", KvorError::EditConflict(_) => "edit_conflict",
    KvorError::SymbolNotFound(_) => "symbol_not_found", KvorError::Lsp(_) => "lsp_error",
    KvorError::WalkLimitExceeded(_) => "walk_limit_exceeded", KvorError::Io(..) => "io_error",
    KvorError::Untrusted { .. } => "untrusted_workspace",
  };
  obj([("error", c.into()), ("message", e.to_string().into())])
}

#[cfg(test)]
mod tests {
  use super::*;
  use kvor_lsp::ByteSpan;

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
}
