use crate::check::KvorError;
use crate::telemetry::{estimate_tokens_bytes, trace_base};
use crate::vfs::{RollbackMode, SpeculativeLease, WorkspaceSession, apply_lsp_text_edits, atomic_write_file, map_diags, stat_stamp};
use kvor_lsp::{LspPosition, LspRange, TextBuffer};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeFixReport { pub path: String, pub changed: bool, pub edits_applied: usize, pub remaining_diagnostics: Vec<crate::check::NormalizedDiagnostic> }

impl WorkspaceSession {
  /// # Errors
  /// Returns [`KvorError`] on confinement, lease contention, edit conflicts, I/O, or LSP failure.
  pub fn apply_safe_fixes(&self, candidate: &Path, format: bool) -> Result<SafeFixReport, KvorError> {
    let ws = self.active_workspace();
    let vp = self.res_file(&ws, candidate)?;
    let guard = self.lock_uri(vp.file_uri())?;
    let mut lease = SpeculativeLease {
      sess: self, ws: ws.clone(), uri: vp.file_uri().to_owned(),
      h: None, lang: "", rb: RollbackMode::Unarmed, pinned: false, committed: false, _guard: guard,
    };
    let (tool, lang, mut ver, dt, h) = self.ensure_fresh(&ws, &vp)?;
    lease.pinned = true;
    lease.h = Some(Arc::clone(&h));
    lease.lang = lang;
    let enc = h.ensure_initialized()?.position_encoding;
    let (mut cur, mut n_ed, mut dirty) = (dt.clone(), 0usize, false);
    let ca = h.code_action_edits(&lease.uri, LspRange { start: LspPosition { line: 0, character: 0 }, end: cur.byte_offset_to_lsp(cur.as_str().len(), enc) })?;
    if !ca.is_empty() {
      let next = apply_lsp_text_edits(&cur, enc, &ca)?;
      if next != cur.as_str() {
        n_ed += ca.len(); cur = TextBuffer::from_string(next); ver = ver.next();
        lease.rb = RollbackMode::Restore { truth: dt.clone(), ver: ver.next() };
        h.sync_document(&lease.uri, lang, ver, cur.as_str())?;
      }
    }
    if format {
      let fm = h.formatting_edits(&lease.uri)?;
      if !fm.is_empty() {
        let next = apply_lsp_text_edits(&cur, enc, &fm)?;
        if next != cur.as_str() { n_ed += fm.len(); cur = TextBuffer::from_string(next); ver = ver.next(); dirty = true; }
      }
    }
    let changed = cur.as_str() != dt.as_str();
    let (dc, raw) = if changed {
      trace_base(estimate_tokens_bytes(cur.as_str().as_bytes()));
      atomic_write_file(vp.canonical(), cur.as_str().as_bytes())?;
      let st = stat_stamp(vp.canonical())?;
      if dirty { h.sync_document(&lease.uri, lang, ver, cur.as_str())?; }
      let _ = h.did_save(&lease.uri);
      let res = h.diagnostics_for_open(&lease.uri, lang, ver, &cur)?;
      let cb = cur.clone();
      let was_pinned = lease.pinned;
      lease.pinned = false;
      lease.committed = true;
      self.mut_ov(&ws, |ov| {
        ov.upsert(vp.file_uri().to_owned(), tool, cb, st, ver, false);
        if was_pinned { ov.unpin(&lease.uri, None); }
      });
      res
    } else if matches!(lease.rb, RollbackMode::Unarmed) {
      let res = h.diagnostics_for_open(&lease.uri, lang, ver, &cur)?;
      if lease.pinned {
        lease.pinned = false;
        self.unpin_uris(&ws, std::slice::from_ref(&lease.uri));
      }
      lease.committed = true;
      res
    } else {
      drop(lease);
      let (_, _, rv, rcur, rh) = self.ensure_fresh(&ws, &vp)?;
      let res = rh.diagnostics_for_open(vp.file_uri(), lang, rv, &rcur);
      self.unpin_uris(&ws, &[vp.file_uri().to_owned()]);
      res?
    };
    Ok(SafeFixReport { path: vp.rel_slash().to_owned(), changed, edits_applied: n_ed, remaining_diagnostics: map_diags(&vp, tool, &cur, dc.position_encoding, raw) })
  }
}
