#![forbid(unsafe_code)]
use kvor_lsp::{LspPosition, OneBasedLine, PositionEncoding, SymbolAnchor, SymbolResolveError, TextBuffer};
use std::time::{Duration, Instant};

#[test]
fn astral_emoji_cjk_crlf_roundtrip_and_fuzz() {
  let b = TextBuffer::new("// 🦀🚀\r\nlet 東京 = \"🦀x東\";\r\n");
  assert_eq!((b.line_count(), b.line_bounds(0)), (3, Some((0, 11))));
  let xb = 13 + "let 東京 = \"🦀".len();
  assert_eq!((b.byte_offset_to_lsp(xb, PositionEncoding::Utf8), b.byte_offset_to_lsp(xb, PositionEncoding::Utf16)), (LspPosition { line: 1, character: 18 }, LspPosition { line: 1, character: 12 }));
  assert_eq!((b.lsp_to_byte_offset(LspPosition { line: 1, character: 12 }, PositionEncoding::Utf16), b.lsp_to_human_line_col(LspPosition { line: 1, character: 12 }, PositionEncoding::Utf16)), (xb, (2, 12, xb)));
  assert_eq!(b.lsp_to_byte_offset(LspPosition { line: 1, character: 11 }, PositionEncoding::Utf16), 13 + "let 東京 = \"".len());
  let toks = ["a", "_", "é", "東", "京", "🦀", "🚀", "\n", "\r\n"];
  let mut s0 = 0x5EED_2026_u64;
  for _ in 0..150 {
    s0 = s0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    let mut s = String::new();
    for _ in 0..usize::try_from(s0 % 28).unwrap_or(0) { s0 = s0.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9); s.push_str(toks[usize::try_from(s0).unwrap_or(0) % toks.len()]); }
    let tb = TextBuffer::new(s.as_str());
    for enc in [PositionEncoding::Utf8, PositionEncoding::Utf16] {
      for li in 0..tb.line_count() {
        let Some((ls, le)) = tb.line_bounds(li) else { continue };
        for (r, _) in s[ls..le].char_indices() { assert_eq!(tb.lsp_to_byte_offset(tb.byte_offset_to_lsp(ls + r, enc), enc), ls + r); }
        assert_eq!(tb.lsp_to_byte_offset(tb.byte_offset_to_lsp(le, enc), enc), le);
      }
      for c in [0u32, 1, 2, 5, u32::MAX] { assert!(s.is_char_boundary(tb.lsp_to_byte_offset(LspPosition { line: 0, character: c }, enc))); }
    }
  }
}

#[test]
fn single_line_2mib_checkpoint_boundaries_and_latency() -> Result<(), Box<dyn std::error::Error>> {
  let mut s = String::with_capacity(2 * 1024 * 1024 + 64);
  s.push_str(&"a".repeat(4094));
  s.push('🦀');
  while s.len() < 8190 { s.push_str("東x"); }
  s.push_str("🦀東京z");
  let seg = "ab🦀東京cd";
  while s.len() < 2 * 1024 * 1024 { s.push_str(seg); }

  let tb = TextBuffer::from_string(s);
  let raw = tb.as_str();
  for win in [4095usize..=4110, 8190..=8205] {
    for bo in win {
      let mut cb = bo;
      while cb > 0 && !raw.is_char_boundary(cb) { cb -= 1; }
      let exp_u16: usize = raw[..cb].chars().map(char::len_utf16).sum();
      let exp_cc = raw[..cb].chars().count();
      let p8 = tb.byte_offset_to_lsp(bo, PositionEncoding::Utf8);
      let p16 = tb.byte_offset_to_lsp(bo, PositionEncoding::Utf16);
      assert_eq!((p8.character as usize, p16.character as usize), (cb, exp_u16));
      assert_eq!(tb.lsp_to_byte_offset(p8, PositionEncoding::Utf8), cb);
      assert_eq!(tb.lsp_to_byte_offset(p16, PositionEncoding::Utf16), cb);
      let human_loc = (1, u32::try_from(exp_cc)? + 1, cb);
      assert_eq!(tb.lsp_to_human_line_col(p8, PositionEncoding::Utf8), human_loc);
      assert_eq!(tb.lsp_to_human_line_col(p16, PositionEncoding::Utf16), human_loc);
    }
  }

  let max_u16 = tb.byte_offset_to_lsp(raw.len(), PositionEncoding::Utf16).character;
  let t0 = Instant::now();
  let mut acc = 0usize;
  for i in 0..5_000u32 {
    let u_col = u32::try_from((u64::from(i) * 7919) % u64::from(max_u16))?;
    let pos = LspPosition { line: 0, character: u_col };
    let (_, c1, bo1) = tb.lsp_to_human_line_col(pos, PositionEncoding::Utf16);
    let bo2 = tb.lsp_to_byte_offset(pos, PositionEncoding::Utf16);
    assert_eq!(bo1, bo2);
    acc = acc.wrapping_add(bo2).wrapping_add(c1 as usize);
  }
  let elapsed = t0.elapsed();
  let max_ms = if cfg!(debug_assertions) { 1500 } else { 500 };
  assert!(acc > 0 && elapsed < Duration::from_millis(max_ms), "5000 queries took {elapsed:?} (budget {max_ms}ms)");
  Ok(())
}

#[test]
fn symbol_anchor_boundaries_radial_and_clamping() -> Result<(), Box<dyn std::error::Error>> {
  let (l1, l3, l4, l6) = (OneBasedLine::new(1).ok_or("1")?, OneBasedLine::new(3).ok_or("3")?, OneBasedLine::new(4).ok_or("4")?, OneBasedLine::new(6).ok_or("6")?);
  let buf = TextBuffer::new("let user_id = idx + $id + id_2 + 東京id;\r\nlet ok = id + 1;\r\n");
  let hit = SymbolAnchor { line: l1, symbol: Some("id"), occurrence: 0, col_hint: None }.resolve(&buf, PositionEncoding::Utf16)?;
  assert_eq!((hit.matched_line.get(), &buf.as_str()[hit.byte_offset..hit.byte_offset + 2]), (2, "id"));
  let w = TextBuffer::new("a\nb\ntgt\nd\ntgt\nf\ng\n");
  assert_eq!(SymbolAnchor { line: l4, symbol: Some("tgt"), occurrence: 0, col_hint: None }.resolve(&w, PositionEncoding::Utf8)?.matched_line.get(), 3);
  assert_eq!(SymbolAnchor { line: l3, symbol: Some("tgt"), occurrence: 0, col_hint: None }.resolve(&TextBuffer::new("tgt\nb\nc\nd\ntgt\nf\n"), PositionEncoding::Utf8)?.matched_line.get(), 1);
  assert!(matches!(SymbolAnchor { line: l6, symbol: Some("far"), occurrence: 0, col_hint: None }.resolve(&TextBuffer::new("far\n2\n3\n4\n5\n6\n"), PositionEncoding::Utf8), Err(SymbolResolveError::SymbolNotFoundOnLine { searched_line: 6, .. })));
  let m = TextBuffer::new("let 🦀 = foo(1) + foo(2);\n");
  assert_eq!(SymbolAnchor { line: l1, symbol: Some("foo"), occurrence: 1, col_hint: None }.resolve(&m, PositionEncoding::Utf16)?.byte_offset, SymbolAnchor { line: l1, symbol: Some("foo"), occurrence: 0, col_hint: Some(18) }.resolve(&m, PositionEncoding::Utf16)?.byte_offset);
  assert_eq!(SymbolAnchor { line: OneBasedLine::new(u32::MAX).ok_or("m")?, symbol: None, occurrence: 0, col_hint: Some(99) }.resolve(&w, PositionEncoding::Utf16)?.matched_line.get(), 8);
  assert!(SymbolAnchor { line: l1, symbol: Some("x"), occurrence: 0, col_hint: None }.resolve(&TextBuffer::new(""), PositionEncoding::Utf16).is_err());
  Ok(())
}
