use crate::check::{DiagSeverity, NormalizedDiagnostic};
use kvor_lsp::{ByteSpan, TextBuffer};
use std::collections::HashMap;

pub const MAX_MERGED_SOURCE_BYTES: usize = 64;
pub type DiagnosticKey = (String, ByteSpan, DiagSeverity, Option<String>, String);
pub type DiagFingerprint = (String, DiagSeverity, String, Option<String>, String, u64);

#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
  bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |acc, &b| (acc ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

#[must_use]
pub fn diagnostic_key(diag: &NormalizedDiagnostic) -> DiagnosticKey {
  (diag.file.clone(), diag.byte_span, diag.severity, diag.code.clone(), diag.message.trim().to_owned())
}

pub fn merge_source_label(existing: &mut String, incoming: &str) {
  let trimmed = incoming.trim();
  if trimmed.is_empty() || existing.split('+').any(|part| part == trimmed) { return; }
  let combined = if existing.is_empty() { trimmed.to_owned() } else { format!("{existing}+{trimmed}") };
  *existing = truncate_utf8_bytes(&combined, MAX_MERGED_SOURCE_BYTES);
}

#[must_use]
pub fn merge_and_dedup_diagnostics(items: impl IntoIterator<Item = NormalizedDiagnostic>) -> Vec<NormalizedDiagnostic> {
  let (mut index_by_key, mut merged) = (HashMap::<DiagnosticKey, usize>::new(), Vec::<NormalizedDiagnostic>::new());
  for mut diag in items {
    diag.source = truncate_utf8_bytes(diag.source.trim(), MAX_MERGED_SOURCE_BYTES);
    let key = diagnostic_key(&diag);
    if let Some(&idx) = index_by_key.get(&key) {
      merge_source_label(&mut merged[idx].source, &diag.source);
    } else {
      index_by_key.insert(key, merged.len());
      merged.push(diag);
    }
  }
  merged.sort_by(|a, b| {
    a.file.cmp(&b.file).then(a.line.cmp(&b.line)).then(a.column.cmp(&b.column)).then(a.severity.cmp(&b.severity))
      .then(a.source.cmp(&b.source)).then(a.code.cmp(&b.code)).then(a.message.cmp(&b.message))
  });
  merged
}

#[must_use]
pub fn diagnostic_fingerprint(buf: Option<&TextBuffer>, diag: &NormalizedDiagnostic) -> DiagFingerprint {
  let trimmed = buf
    .and_then(|b| diag.line.checked_sub(1).and_then(|ln| b.line_bounds(ln as usize)).map(|(s, e)| b.as_str()[s..e].trim()))
    .unwrap_or("");
  (diag.file.clone(), diag.severity, diag.source.clone(), diag.code.clone(), diag.message.clone(), fnv1a_64(trimmed.as_bytes()))
}

#[must_use]
pub fn classify_diagnostic_delta<S: ::std::hash::BuildHasher>(
  target_file: &str,
  base_target_buf: Option<&TextBuffer>,
  baseline: &[NormalizedDiagnostic],
  spec_target_buf: &TextBuffer,
  speculative: &[NormalizedDiagnostic],
  extra_buffers: &HashMap<String, TextBuffer, S>,
) -> (Vec<NormalizedDiagnostic>, usize, usize) {
  let mut bag: HashMap<DiagFingerprint, usize> = HashMap::new();
  for diag in baseline {
    if diag.file == target_file && base_target_buf.is_none() { continue; }
    let buf = if diag.file == target_file { base_target_buf } else { extra_buffers.get(&diag.file) };
    *bag.entry(diagnostic_fingerprint(buf, diag)).or_insert(0) += 1;
  }
  let (mut introduced, mut pre_existing_count) = (Vec::new(), 0usize);
  for diag in speculative {
    let buf = if diag.file == target_file { Some(spec_target_buf) } else { extra_buffers.get(&diag.file) };
    if let Some(rem) = bag.get_mut(&diagnostic_fingerprint(buf, diag)).filter(|c| **c > 0) {
      *rem -= 1;
      pre_existing_count += 1;
    } else {
      introduced.push(diag.clone());
    }
  }
  (introduced, bag.values().sum(), pre_existing_count)
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
  if raw.len() <= max_bytes { return raw.to_owned(); }
  let mut cut = max_bytes;
  while cut > 0 && !raw.is_char_boundary(cut) { cut -= 1; }
  raw[..cut].to_owned()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn mk_diag(file: &str, line: u32, s: usize, e: usize, src: &str, code: Option<&str>, msg: &str) -> NormalizedDiagnostic {
    NormalizedDiagnostic {
      file: file.into(), line, column: 1, end_line: line, end_column: 5, byte_span: ByteSpan { start: s, end: e },
      severity: DiagSeverity::Error, source: src.into(), code: code.map(str::to_owned), message: msg.into(),
    }
  }

  #[test]
  fn merge_sources_and_cross_file_line_shift_deltas() {
    let merged = merge_and_dedup_diagnostics([
      mk_diag("src/a.py", 1, 0, 4, "ruff", Some("F401"), "unused import "),
      mk_diag("src/a.py", 1, 0, 4, "ty", Some("F401"), "unused import"),
      mk_diag("src/a.py", 1, 0, 4, "ruff", Some("F401"), "unused import"),
    ]);
    assert_eq!((merged.len(), merged[0].source.as_str()), (1, "ruff+ty"));
    let mut long_src = String::from("ruff");
    merge_source_label(&mut long_src, &"very_long_engine_name_".repeat(5));
    assert!(long_src.len() <= MAX_MERGED_SOURCE_BYTES);

    let (base_a, spec_a) = (TextBuffer::new("x = bad_call()\n"), TextBuffer::new("# hdr\n# cmt\nx = bad_call()\ny = new_err()\n"));
    let extras = HashMap::from([("src/b.py".to_owned(), TextBuffer::new("z = bad_call()\n"))]);
    let base_ds = vec![mk_diag("src/a.py", 1, 4, 14, "ty", Some("E1"), "unknown"), mk_diag("src/b.py", 1, 4, 14, "ty", Some("E2"), "broken_import")];
    let spec_ds = vec![
      mk_diag("src/a.py", 3, 23, 33, "ty", Some("E1"), "unknown"),
      mk_diag("src/a.py", 4, 38, 47, "ty", Some("E3"), "new_err"),
      mk_diag("src/b.py", 1, 4, 14, "ty", Some("E1"), "unknown"),
    ];
    let (intro, resolved, pre) = classify_diagnostic_delta("src/a.py", Some(&base_a), &base_ds, &spec_a, &spec_ds, &extras);
    assert_eq!((intro.len(), resolved, pre, intro[0].file.as_str(), intro[1].file.as_str()), (2, 1, 1, "src/a.py", "src/b.py"));
  }
}
