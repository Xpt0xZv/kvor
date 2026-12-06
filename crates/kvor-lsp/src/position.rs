use std::fmt::{self, Write as _};
use std::num::{NonZeroI32, NonZeroU32};
use std::sync::Arc;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OneBasedLine(NonZeroU32);
impl OneBasedLine {
  pub const MIN: Self = Self(NonZeroU32::MIN);
  #[must_use] pub const fn new(l: u32) -> Option<Self> { match NonZeroU32::new(l) { Some(n) => Some(Self(n)), None => None } }
  #[must_use] pub const fn get(self) -> u32 { self.0.get() }
  #[must_use] pub const fn zero_based(self) -> usize { (self.0.get() - 1) as usize }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocVersion(NonZeroI32);
impl DocVersion {
  pub const INITIAL: Self = match NonZeroI32::new(1) { Some(n) => Self(n), None => Self(NonZeroI32::MAX) };
  #[must_use] pub const fn get(self) -> i32 { self.0.get() }
  #[must_use] pub const fn next(self) -> Self { match NonZeroI32::new(self.0.get().saturating_add(1)) { Some(n) => Self(n), None => self } }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub enum PositionEncoding { Utf8, Utf16 }
#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct LspPosition { pub line: u32, pub character: u32 }
#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct LspRange { pub start: LspPosition, pub end: LspPosition }
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct ByteSpan { pub start: usize, pub end: usize }

const CHECKPOINT_STRIDE: usize = 4096;

#[derive(Copy, Clone, Debug)]
struct LineCheckpoint { line_idx: u32, byte_in_line: u32, utf16_col: u32, char_col: u32 }

#[derive(Debug)]
struct TextBufferInner { text: String, starts: Vec<u32>, all_ascii: bool, checkpoints: Vec<LineCheckpoint> }

#[derive(Clone, Debug)]
pub struct TextBuffer(Arc<TextBufferInner>);

impl TextBuffer {
  #[must_use]
  pub fn from_string(text: String) -> Self {
    let all_ascii = text.is_ascii();
    let mut starts = Vec::with_capacity((text.len() / 40).saturating_add(2));
    starts.push(0);
    for (i, &b) in text.as_bytes().iter().enumerate() {
      if b == b'\n' { starts.push(u32::try_from(i + 1).unwrap_or(u32::MAX)); }
    }
    let mut checkpoints = Vec::new();
    if !all_ascii {
      let bytes = text.as_bytes();
      for (l, &s_u32) in starts.iter().enumerate() {
        let s = s_u32 as usize;
        let mut e = starts.get(l + 1).map_or(bytes.len(), |&n| n as usize);
        if e > s && bytes[e - 1] == b'\n' { e -= 1; }
        if e > s && bytes[e - 1] == b'\r' { e -= 1; }
        if e.saturating_sub(s) <= CHECKPOINT_STRIDE { continue; }
        let l_u32 = u32::try_from(l).unwrap_or(u32::MAX);
        let (mut u16_c, mut ch_c, mut next_cp) = (0usize, 0usize, CHECKPOINT_STRIDE);
        for (bi, ch) in text[s..e].char_indices() {
          if bi >= next_cp {
            if let (Ok(bb), Ok(uu), Ok(cc)) = (u32::try_from(bi), u32::try_from(u16_c), u32::try_from(ch_c)) {
              checkpoints.push(LineCheckpoint { line_idx: l_u32, byte_in_line: bb, utf16_col: uu, char_col: cc });
            }
            next_cp = bi + CHECKPOINT_STRIDE;
          }
          u16_c += ch.len_utf16();
          ch_c += 1;
        }
      }
    }
    Self(Arc::new(TextBufferInner { text, starts, all_ascii, checkpoints }))
  }

  #[must_use]
  pub fn new(text: impl Into<String>) -> Self { Self::from_string(text.into()) }

  #[must_use] pub fn as_str(&self) -> &str { &self.0.text }
  #[must_use] pub fn line_count(&self) -> usize { self.0.starts.len() }
  #[must_use]
  pub fn resident_bytes(&self) -> usize {
    self.0.text.len()
      .saturating_add(self.0.starts.len().saturating_mul(std::mem::size_of::<u32>()))
      .saturating_add(self.0.checkpoints.len().saturating_mul(std::mem::size_of::<LineCheckpoint>()))
  }

  #[must_use]
  pub fn line_bounds(&self, l: usize) -> Option<(usize, usize)> {
    let s = *self.0.starts.get(l)? as usize;
    let mut e = self.0.starts.get(l + 1).map_or(self.0.text.len(), |&n| n as usize);
    let b = self.0.text.as_bytes();
    if e > s && b[e - 1] == b'\n' { e -= 1; }
    if e > s && b[e - 1] == b'\r' { e -= 1; }
    Some((s, e))
  }

  fn line_checkpoints(&self, l: u32) -> &[LineCheckpoint] {
    if self.0.checkpoints.is_empty() { return &[]; }
    let a = self.0.checkpoints.partition_point(|cp| cp.line_idx < l);
    let b = self.0.checkpoints[a..].partition_point(|cp| cp.line_idx <= l);
    &self.0.checkpoints[a..a + b]
  }

  #[must_use]
  pub fn lsp_to_byte_offset(&self, pos: LspPosition, enc: PositionEncoding) -> usize {
    let Some((s, e)) = self.line_bounds(pos.line as usize) else { return self.0.text.len(); };
    let tgt = pos.character as usize;
    if self.0.all_ascii { return s + tgt.min(e - s); }
    let ls = &self.0.text[s..e];
    match enc {
      PositionEncoding::Utf8 => {
        let mut c = tgt.min(ls.len());
        while c > 0 && !ls.is_char_boundary(c) { c -= 1; }
        s + c
      }
      PositionEncoding::Utf16 => {
        let (mut base_b, mut u) = (0usize, 0usize);
        if ls.len() > CHECKPOINT_STRIDE {
          let cps = self.line_checkpoints(pos.line);
          let idx = cps.partition_point(|cp| (cp.utf16_col as usize) <= tgt);
          if let Some(cp) = idx.checked_sub(1).and_then(|k| cps.get(k)) {
            base_b = cp.byte_in_line as usize;
            u = cp.utf16_col as usize;
          }
        }
        for (bi, ch) in ls[base_b..].char_indices() {
          if u >= tgt || u + ch.len_utf16() > tgt { return s + base_b + bi; }
          u += ch.len_utf16();
        }
        e
      }
    }
  }

  #[must_use]
  pub fn byte_offset_to_lsp(&self, bo: usize, enc: PositionEncoding) -> LspPosition {
    let mut c = bo.min(self.0.text.len());
    if !self.0.all_ascii {
      while c > 0 && !self.0.text.is_char_boundary(c) { c -= 1; }
    }
    let l = self.0.starts.partition_point(|&s| (s as usize) <= c).saturating_sub(1);
    let (s, e) = self.line_bounds(l).unwrap_or((0, 0));
    let rel_c = c.clamp(s, e) - s;
    let l_u32 = u32::try_from(l).unwrap_or(u32::MAX);
    let col = if self.0.all_ascii || enc == PositionEncoding::Utf8 {
      rel_c
    } else {
      let ls = &self.0.text[s..e];
      let (mut base_b, mut base_u) = (0usize, 0usize);
      if rel_c > CHECKPOINT_STRIDE {
        let cps = self.line_checkpoints(l_u32);
        let idx = cps.partition_point(|cp| (cp.byte_in_line as usize) <= rel_c);
        if let Some(cp) = idx.checked_sub(1).and_then(|k| cps.get(k)) {
          base_b = cp.byte_in_line as usize;
          base_u = cp.utf16_col as usize;
        }
      }
      base_u + ls[base_b..rel_c].chars().map(char::len_utf16).sum::<usize>()
    };
    LspPosition { line: l_u32, character: u32::try_from(col).unwrap_or(u32::MAX) }
  }

  #[must_use]
  pub fn lsp_to_human_line_col(&self, pos: LspPosition, enc: PositionEncoding) -> (u32, u32, usize) {
    let mx = self.line_count().saturating_sub(1);
    let l = (pos.line as usize).min(mx);
    let l_u32 = u32::try_from(l).unwrap_or(u32::MAX);
    let (s, e) = self.line_bounds(l).unwrap_or((0, 0));
    if pos.line as usize >= self.line_count() {
      let bo = self.0.text.len();
      let cc = if self.0.all_ascii {
        bo.saturating_sub(s)
      } else {
        let (mut base_b, mut base_c) = (0usize, 0usize);
        if e.saturating_sub(s) > CHECKPOINT_STRIDE {
          if let Some(cp) = self.line_checkpoints(l_u32).last() {
            base_b = cp.byte_in_line as usize;
            base_c = cp.char_col as usize;
          }
        }
        base_c + self.0.text[(s + base_b)..bo.max(s + base_b)].chars().count()
      };
      return (l_u32 + 1, u32::try_from(cc).unwrap_or(u32::MAX) + 1, bo);
    }
    let tgt = pos.character as usize;
    if self.0.all_ascii {
      let rel = tgt.min(e - s);
      return (l_u32 + 1, u32::try_from(rel).unwrap_or(u32::MAX) + 1, s + rel);
    }
    let ls = &self.0.text[s..e];
    let (cc, bo) = match enc {
      PositionEncoding::Utf8 => {
        let mut c = tgt.min(ls.len());
        while c > 0 && !ls.is_char_boundary(c) { c -= 1; }
        let (mut base_b, mut base_c) = (0usize, 0usize);
        if c > CHECKPOINT_STRIDE {
          let cps = self.line_checkpoints(l_u32);
          let idx = cps.partition_point(|cp| (cp.byte_in_line as usize) <= c);
          if let Some(cp) = idx.checked_sub(1).and_then(|k| cps.get(k)) {
            base_b = cp.byte_in_line as usize;
            base_c = cp.char_col as usize;
          }
        }
        (base_c + ls[base_b..c].chars().count(), s + c)
      }
      PositionEncoding::Utf16 => {
        let (mut base_b, mut u, mut ch_idx) = (0usize, 0usize, 0usize);
        if ls.len() > CHECKPOINT_STRIDE {
          let cps = self.line_checkpoints(l_u32);
          let idx = cps.partition_point(|cp| (cp.utf16_col as usize) <= tgt);
          if let Some(cp) = idx.checked_sub(1).and_then(|k| cps.get(k)) {
            base_b = cp.byte_in_line as usize;
            u = cp.utf16_col as usize;
            ch_idx = cp.char_col as usize;
          }
        }
        let mut hit = e;
        for (bi, ch) in ls[base_b..].char_indices() {
          if u >= tgt || u + ch.len_utf16() > tgt { hit = s + base_b + bi; break; }
          u += ch.len_utf16();
          ch_idx += 1;
        }
        (ch_idx, hit)
      }
    };
    (l_u32 + 1, u32::try_from(cc).unwrap_or(u32::MAX) + 1, bo)
  }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAnchor { pub lsp_pos: LspPosition, pub byte_offset: usize, pub matched_line: OneBasedLine }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolResolveError { SymbolNotFoundOnLine { searched_line: u32, symbol: String, snippet: String } }
impl fmt::Display for SymbolResolveError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::SymbolNotFoundOnLine { searched_line, .. } => write!(f, "symbol anchor not found near line {searched_line}"),
    }
  }
}
impl std::error::Error for SymbolResolveError {}

#[derive(Clone, Debug)]
pub struct SymbolAnchor<'a> { pub line: OneBasedLine, pub symbol: Option<&'a str>, pub occurrence: usize, pub col_hint: Option<u32> }

impl SymbolAnchor<'_> {
  /// # Errors
  /// Returns [`SymbolResolveError::SymbolNotFoundOnLine`] if `symbol` is absent in `[line - 2, line + 2]`.
  pub fn resolve(&self, buf: &TextBuffer, enc: PositionEncoding) -> Result<ResolvedAnchor, SymbolResolveError> {
    let mx = buf.line_count().saturating_sub(1);
    let tgt = self.line.zero_based().min(mx);
    let Some(sym) = self.symbol.filter(|s| !s.is_empty()) else {
      let bo = buf.lsp_to_byte_offset(LspPosition { line: u32::try_from(tgt).unwrap_or(0), character: self.col_hint.unwrap_or(0) }, enc);
      let lp = buf.byte_offset_to_lsp(bo, enc);
      return Ok(ResolvedAnchor { lsp_pos: lp, byte_offset: bo, matched_line: OneBasedLine::new(lp.line + 1).unwrap_or(OneBasedLine::MIN) });
    };
    for d in [0isize, -1, 1, -2, 2] {
      let Some(ci) = tgt.checked_add_signed(d).filter(|&i| i <= mx) else { continue };
      let Some((ls, le)) = buf.line_bounds(ci) else { continue };
      let max_hits = if self.occurrence == 0 && self.col_hint.is_some() { usize::MAX } else { self.occurrence.saturating_add(1) };
      let hits = ident_hits(&buf.0.text[ls..le], sym, max_hits);
      if hits.is_empty() { continue; }
      let rel = if self.occurrence > 0 {
        let Some(&m) = hits.get(self.occurrence) else { continue };
        m
      } else if let Some(h) = self.col_hint {
        let h_rel = buf.lsp_to_byte_offset(LspPosition { line: u32::try_from(ci).unwrap_or(0), character: h }, enc).saturating_sub(ls);
        let idx = hits.partition_point(|&r| r < h_rel);
        match (idx.checked_sub(1).and_then(|k| hits.get(k)), hits.get(idx)) {
          (Some(&l), Some(&r)) => if h_rel.abs_diff(l) <= h_rel.abs_diff(r) { l } else { r },
          (Some(&l), None) => l,
          (None, Some(&r)) => r,
          (None, None) => hits[0],
        }
      } else { hits[0] };
      let bo = ls + rel;
      let lp = buf.byte_offset_to_lsp(bo, enc);
      return Ok(ResolvedAnchor { lsp_pos: lp, byte_offset: bo, matched_line: OneBasedLine::new(u32::try_from(ci).unwrap_or(0) + 1).unwrap_or(OneBasedLine::MIN) });
    }
    let mut snip = String::new();
    for i in tgt.saturating_sub(2)..=(tgt + 2).min(mx) {
      let (s, e) = buf.line_bounds(i).unwrap_or((0, 0));
      let ln = &buf.0.text[s..e];
      if !snip.is_empty() { snip.push('\n'); }
      let mut lb = String::new();
      let _ = write!(lb, "{:>4} | ", i + 1);
      let cap = 256usize.saturating_sub(lb.len());
      if ln.len() > cap {
        let mut c = cap.saturating_sub(3);
        while c > 0 && !ln.is_char_boundary(c) { c -= 1; }
        lb.push_str(&ln[..c]);
        lb.push_str("...");
      } else {
        lb.push_str(ln);
      }
      snip.push_str(&lb);
    }
    Err(SymbolResolveError::SymbolNotFoundOnLine { searched_line: self.line.get(), symbol: sym.to_owned(), snippet: snip })
  }
}

fn ic(c: char) -> bool { c.is_alphanumeric() || c == '_' || c == '$' }
fn ident_hits(line: &str, id: &str, max_hits: usize) -> Vec<usize> {
  if max_hits == 0 { return Vec::new(); }
  let (mut hits, mut f, cl, cr) = (Vec::new(), 0, id.chars().next().is_some_and(ic), id.chars().next_back().is_some_and(ic));
  while let Some(r) = line[f..].find(id) {
    let (s, e) = (f + r, f + r + id.len());
    if (!cl || line[..s].chars().next_back().is_none_or(|c| !ic(c))) && (!cr || line[e..].chars().next().is_none_or(|c| !ic(c))) {
      hits.push(s);
      if hits.len() >= max_hits { break; }
    }
    f = s + line[s..].chars().next().map_or(1, char::len_utf8);
  }
  hits
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn offsets_and_anchor() -> Result<(), Box<dyn std::error::Error>> {
    let b = TextBuffer::from_string(String::from("fn main() {\r\nlet 🦀 = \"東京\";\r\n}\n"));
    let qb = 13 + "let 🦀 = ".len();
    assert_eq!(b.byte_offset_to_lsp(qb, PositionEncoding::Utf16), LspPosition { line: 1, character: 9 });
    assert_eq!(b.lsp_to_byte_offset(LspPosition { line: 1, character: 9 }, PositionEncoding::Utf16), qb);
    assert_eq!(b.byte_offset_to_lsp(qb, PositionEncoding::Utf8), LspPosition { line: 1, character: 11 });
    let sb = TextBuffer::new("let foobar = 1;\nlet bar_foo = 2;\nfn t(foo: i32, foo: i32) {}\n");
    let r = (SymbolAnchor { line: OneBasedLine::new(1).ok_or("l")?, symbol: Some("foo"), occurrence: 1, col_hint: None }).resolve(&sb, PositionEncoding::Utf16)?;
    assert_eq!((r.matched_line.get(), r.lsp_pos.character), (3, 15));
    assert!((SymbolAnchor { line: OneBasedLine::new(2).ok_or("l")?, symbol: Some("x"), occurrence: 0, col_hint: None }).resolve(&sb, PositionEncoding::Utf8).is_err());

    let mut long_ln = "a".repeat(4094);
    long_ln.push('🦀');
    long_ln.push_str(&"東b".repeat(3000));
    let lb = TextBuffer::from_string(long_ln.clone());
    assert!(!lb.0.all_ascii && lb.0.checkpoints.len() >= 3);
    assert_eq!(lb.lsp_to_byte_offset(LspPosition { line: 0, character: 4095 }, PositionEncoding::Utf16), 4094);
    let tail_bo = 4098 + "東b".len() * 2500;
    let p16 = lb.byte_offset_to_lsp(tail_bo, PositionEncoding::Utf16);
    assert_eq!(lb.lsp_to_byte_offset(p16, PositionEncoding::Utf16), tail_bo);
    assert_eq!(lb.lsp_to_human_line_col(p16, PositionEncoding::Utf16), (1, 4095 + 5000 + 1, tail_bo));
    let p8 = lb.byte_offset_to_lsp(tail_bo, PositionEncoding::Utf8);
    assert_eq!(lb.lsp_to_human_line_col(p8, PositionEncoding::Utf8), (1, 4095 + 5000 + 1, tail_bo));
    let miss = (SymbolAnchor { line: OneBasedLine::MIN, symbol: Some("absent"), occurrence: 0, col_hint: None }).resolve(&lb, PositionEncoding::Utf16).expect_err("miss");
    assert!(!miss.to_string().contains("aaaa"));
    let SymbolResolveError::SymbolNotFoundOnLine { snippet, .. } = miss;
    assert!(snippet.len() <= 256 && snippet.ends_with("..."));
    Ok(())
  }
}
