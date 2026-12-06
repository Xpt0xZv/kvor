#![forbid(unsafe_code)]
use kvor_json::framing::{FrameError, MAX_FRAME_BYTES, MAX_HEADER_BYTES, read_content_length_frame, write_content_length_frame};
use kvor_json::{JsonValue, MAX_DEPTH, obj, parse_json, parse_json_bytes, to_json_string};
use std::io::{self, BufReader, Cursor, Read};

struct Inf(usize);
impl Read for Inf { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { b.fill(b'X'); self.0 += b.len(); Ok(b.len()) } }
struct C1<'a>(&'a [u8], usize);
impl Read for C1<'_> {
  fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
    if self.1 >= self.0.len() || b.is_empty() { return Ok(0); }
    b[0] = self.0[self.1]; self.1 += 1; Ok(1)
  }
}

#[test]
fn framing_dos_and_header_boundaries() {
  let mut sc = Vec::new();
  for raw in ["Content-Length: 99999999999\r\n\r\n{}".as_bytes(), b"Content-Length: 999999999999999999999999999999\r\n\r\n{}", format!("Content-Length: {}\r\n\r\n{{}}", MAX_FRAME_BYTES + 1).as_bytes()] {
    let mut r = BufReader::with_capacity(64, Cursor::new(raw));
    assert!(matches!(read_content_length_frame(&mut r, &mut sc), Err(FrameError::PayloadTooLarge(_))) && sc.capacity() <= 65_536);
  }
  for bad in [&b"Content-Length: -1\r\n\r\n{}"[..], &b"Content-Length: +2\r\n\r\n{}"[..], &b"Content-Length: \r\n\r\n{}"[..], "Content-Length: １２\r\n\r\n{}".as_bytes(), &b"Content-Length: \xff\r\n\r\n{}"[..], &b"X: 1\r\n\r\n{}"[..], &b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}"[..], &b"NoColon\r\n\r\n{}"[..]] {
    assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new(bad)), &mut sc), Err(FrameError::InvalidHeader)));
  }
  let mut inf = BufReader::with_capacity(64, Inf(0));
  assert!(matches!(read_content_length_frame(&mut inf, &mut sc), Err(FrameError::HeaderTooLarge)) && inf.get_ref().0 <= MAX_HEADER_BYTES + 128);
  assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new("X: 01234567890123456789\r\n".repeat(200).as_bytes())), &mut sc), Err(FrameError::HeaderTooLarge)));
  assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new(&b"Content-Length: 9\r\n\r\n{}"[..])), &mut sc), Err(FrameError::UnexpectedEof)));
}

#[test]
fn framing_truncated_mid_header_reports_unexpected_eof() {
  let mut sc = Vec::new();
  assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new(&b"Content-Length: 2"[..])), &mut sc), Err(FrameError::UnexpectedEof)));
}

#[test]
fn one_byte_chunked_and_parser_adversarial() -> Result<(), Box<dyn std::error::Error>> {
  let (m1, m2, mut wire, mut sc) = (obj([("e", "🚀🦀".into()), ("k", "東京".into())]), obj([("ok", true.into())]), Vec::new(), Vec::new());
  write_content_length_frame(&mut wire, &m1, &mut sc)?; write_content_length_frame(&mut wire, &m2, &mut sc)?;
  let mut br = BufReader::with_capacity(1, C1(&wire, 0));
  assert_eq!((read_content_length_frame(&mut br, &mut sc)?, read_content_length_frame(&mut br, &mut sc)?, read_content_length_frame(&mut br, &mut sc)?), (Some(m1), Some(m2), None));
  assert!(parse_json(&format!("{}{}{}", "[".repeat(MAX_DEPTH), "1", "]".repeat(MAX_DEPTH))).is_ok());
  assert_eq!(parse_json(&format!("{}{}{}", "[".repeat(MAX_DEPTH + 1), "1", "]".repeat(MAX_DEPTH + 1))).err().map(|e| e.0), Some("depth"));
  assert_eq!(parse_json(r#""\uD83D\uDE80""#)?.as_str(), Some("🚀"));
  for s in [r#""\uD800""#, r#""\uDC00""#, r#""\uD800\u0041""#, r#""\uD800\uD800""#, "\"\\u12🦀\"", "\"\\🦀\""] { assert!(parse_json(s).is_err()); }
  for c in 0u8..=0x1Fu8 {
    assert_eq!(parse_json_bytes(&[b'"', c, b'"']).err().map(|e| e.0), Some("ctrl"));
    let s = String::from(char::from(c));
    assert_eq!(parse_json(&to_json_string(&JsonValue::Str(s.clone())))?.as_str(), Some(s.as_str()));
  }
  for bad in ["", "{} 1", "[1,]", "{\"a\":1,}", "01", "[01]", "1.", ".5", "+1", "-", "1e", "1e+", "1e999", "NaN"] { assert!(parse_json(bad).is_err()); }
  let JsonValue::Num(nz) = parse_json("-0")? else { return Err("nz".into()) };
  assert_eq!(nz.to_bits(), (-0.0_f64).to_bits());
  assert_eq!((parse_json("9007199254740992")?.as_i64(), parse_json("9007199254740994")?.as_i64()), (Some(9_007_199_254_740_992), None));
  let mut st = 0xCAFE_BABE_1234_5678u64;
  for _ in 0..200 {
    st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    let mut v = Vec::new();
    for _ in 0..usize::try_from(st % 64).unwrap_or(0) { st = st.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15); v.push((st & 0xFF) as u8); }
    let _ = parse_json_bytes(&v);
  }
  Ok(())
}
