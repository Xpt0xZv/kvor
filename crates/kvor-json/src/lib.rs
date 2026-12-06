#![forbid(unsafe_code)]
//! Zero-dependency RFC 8259 JSON codec and bounded JSON-RPC 2.0 framing.

use std::fmt;
use std::io::Write as _;

pub const MAX_DEPTH: usize = 64;
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue { Null, Bool(bool), Num(f64), Str(String), Array(Vec<Self>), Object(Vec<(String, Self)>) }

#[must_use]
pub fn obj(entries: impl IntoIterator<Item = (impl Into<String>, JsonValue)>) -> JsonValue {
  JsonValue::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

impl JsonValue {
  #[must_use] pub const fn is_null(&self) -> bool { matches!(self, Self::Null) }
  #[must_use] pub const fn as_bool(&self) -> Option<bool> { if let Self::Bool(b) = self { Some(*b) } else { None } }
  #[must_use]
  #[allow(clippy::cast_possible_truncation)]
  pub fn as_i64(&self) -> Option<i64> {
    let Self::Num(v) = *self else { return None };
    (v.is_finite() && v.fract() == 0.0 && v.abs() <= 9_007_199_254_740_992.0).then_some(v as i64)
  }
  #[must_use] pub fn as_u64(&self) -> Option<u64> { self.as_i64().and_then(|v| u64::try_from(v).ok()) }
  #[must_use] pub fn as_u32(&self) -> Option<u32> { self.as_i64().and_then(|v| u32::try_from(v).ok()) }
  #[must_use] pub fn as_str(&self) -> Option<&str> { if let Self::Str(s) = self { Some(s.as_str()) } else { None } }
  #[must_use] pub fn as_array(&self) -> Option<&[Self]> { if let Self::Array(a) = self { Some(a.as_slice()) } else { None } }
  #[must_use]
  pub fn get(&self, k: &str) -> Option<&Self> {
    let Self::Object(e) = self else { return None };
    e.iter().rev().find(|(ek, _)| ek == k).map(|(_, v)| v)
  }
}

impl From<bool> for JsonValue { fn from(v: bool) -> Self { Self::Bool(v) } }
impl From<&str> for JsonValue { fn from(v: &str) -> Self { Self::Str(v.to_owned()) } }
impl From<String> for JsonValue { fn from(v: String) -> Self { Self::Str(v) } }
impl From<i32> for JsonValue { fn from(v: i32) -> Self { Self::Num(f64::from(v)) } }
impl From<u32> for JsonValue { fn from(v: u32) -> Self { Self::Num(f64::from(v)) } }
macro_rules! impl_num { ($($t:ty),*) => { $( #[allow(clippy::cast_precision_loss)] impl From<$t> for JsonValue { fn from(v: $t) -> Self { Self::Num(v as f64) } } )* }; }
impl_num!(i64, u64, usize);

#[must_use] pub fn rpc_request(id: u64, m: &str, p: JsonValue) -> JsonValue { obj([("jsonrpc", "2.0".into()), ("id", id.into()), ("method", m.into()), ("params", p)]) }
#[must_use] pub fn rpc_notification(m: &str, p: JsonValue) -> JsonValue { obj([("jsonrpc", "2.0".into()), ("method", m.into()), ("params", p)]) }
#[must_use] pub fn rpc_response_ok(id: JsonValue, r: JsonValue) -> JsonValue { obj([("jsonrpc", "2.0".into()), ("id", id), ("result", r)]) }
#[must_use] pub fn rpc_response_err(id: JsonValue, c: i64, m: &str) -> JsonValue { obj([("jsonrpc", "2.0".into()), ("id", id), ("error", obj([("code", c.into()), ("message", m.into())]))]) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError(pub &'static str, pub usize);
impl fmt::Display for JsonError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{} at {}", self.0, self.1) } }
impl std::error::Error for JsonError {}

/// # Errors
/// Returns [`JsonError`] on invalid UTF-8 or RFC 8259 violations.
pub fn parse_json_bytes(b: &[u8]) -> Result<JsonValue, JsonError> { parse_json(std::str::from_utf8(b).map_err(|_| JsonError("utf8", 0))?) }

/// # Errors
/// Returns [`JsonError`] on malformed syntax, depth > [`MAX_DEPTH`], or trailing tokens.
pub fn parse_json(s: &str) -> Result<JsonValue, JsonError> {
  let mut p = P { s, b: s.as_bytes(), i: 0 };
  p.ws(); let v = p.val(0)?; p.ws();
  if p.i < p.b.len() { Err(JsonError("trailing", p.i)) } else { Ok(v) }
}

struct P<'a> { s: &'a str, b: &'a [u8], i: usize }
impl P<'_> {
  fn ws(&mut self) { while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') { self.i += 1; } }
  fn pk(&self) -> Result<u8, JsonError> { self.b.get(self.i).copied().ok_or(JsonError("eof", self.i)) }
  fn lit(&mut self, e: &[u8], o: JsonValue) -> Result<JsonValue, JsonError> {
    if self.b.get(self.i..self.i + e.len()) != Some(e) { return Err(JsonError("lit", self.i)); }
    self.i += e.len(); Ok(o)
  }
  fn val(&mut self, d: usize) -> Result<JsonValue, JsonError> {
    match self.pk()? {
      b'n' => self.lit(b"null", JsonValue::Null),
      b't' => self.lit(b"true", JsonValue::Bool(true)),
      b'f' => self.lit(b"false", JsonValue::Bool(false)),
      b'"' => self.str_v().map(JsonValue::Str),
      b'[' | b'{' => {
        if d + 1 > MAX_DEPTH { return Err(JsonError("depth", self.i)); }
        let arr = self.b[self.i] == b'[';
        let end = if arr { b']' } else { b'}' };
        self.i += 1; self.ws();
        if self.pk()? == end { self.i += 1; return Ok(if arr { JsonValue::Array(Vec::new()) } else { JsonValue::Object(Vec::new()) }); }
        let (mut a, mut m) = (Vec::new(), Vec::new());
        loop {
          if arr { a.push(self.val(d + 1)?); } else {
            if self.pk()? != b'"' { return Err(JsonError("key", self.i)); }
            let k = self.str_v()?; self.ws();
            if self.pk()? != b':' { return Err(JsonError("colon", self.i)); }
            self.i += 1; self.ws(); m.push((k, self.val(d + 1)?));
          }
          self.ws();
          match self.pk()? {
            b',' => { self.i += 1; self.ws(); }
            c if c == end => { self.i += 1; return Ok(if arr { JsonValue::Array(a) } else { JsonValue::Object(m) }); }
            _ => return Err(JsonError("delim", self.i)),
          }
        }
      }
      b'-' | b'0'..=b'9' => self.num(),
      _ => Err(JsonError("token", self.i)),
    }
  }
  fn str_v(&mut self) -> Result<String, JsonError> {
    self.i += 1; let (mut o, mut st) = (String::new(), self.i);
    while self.i < self.b.len() {
      match self.b[self.i] {
        b'"' => { o.push_str(&self.s[st..self.i]); self.i += 1; return Ok(o); }
        0..=0x1F => return Err(JsonError("ctrl", self.i)),
        b'\\' => {
          o.push_str(&self.s[st..self.i]); let at = self.i; self.i += 1;
          let esc = self.pk()?; self.i += 1;
          let ch = match esc {
            b'"' => '"', b'\\' => '\\', b'/' => '/', b'b' => '\u{08}', b'f' => '\u{0C}',
            b'n' => '\n', b'r' => '\r', b't' => '\t', b'u' => self.uesc(at)?,
            _ => return Err(JsonError("esc", at)),
          };
          o.push(ch); st = self.i;
        }
        _ => self.i += 1,
      }
    }
    Err(JsonError("eof", self.i))
  }
  fn hex4(&mut self, at: usize) -> Result<u16, JsonError> {
    let h = self.s.get(self.i..self.i + 4).filter(|x| x.bytes().all(|b| b.is_ascii_hexdigit())).ok_or(JsonError("hex", at))?;
    self.i += 4; u16::from_str_radix(h, 16).map_err(|_| JsonError("hex", at))
  }
  fn uesc(&mut self, at: usize) -> Result<char, JsonError> {
    let hi = self.hex4(at)?;
    match hi {
      0xDC00..=0xDFFF => Err(JsonError("surrogate", at)),
      0xD800..=0xDBFF => {
        if self.b.get(self.i..self.i + 2) != Some(b"\\u") { return Err(JsonError("surrogate", at)); }
        self.i += 2; let lo = self.hex4(at)?;
        if !(0xDC00..=0xDFFF).contains(&lo) { return Err(JsonError("surrogate", at)); }
        char::from_u32(0x1_0000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(lo) - 0xDC00))).ok_or(JsonError("surrogate", at))
      }
      _ => char::from_u32(u32::from(hi)).ok_or(JsonError("surrogate", at)),
    }
  }
  fn num(&mut self) -> Result<JsonValue, JsonError> {
    let st = self.i;
    if self.b[self.i] == b'-' { self.i += 1; }
    match self.b.get(self.i).copied() {
      Some(b'0') => self.i += 1,
      Some(b'1'..=b'9') => { self.i += 1; while self.i < self.b.len() && self.b[self.i].is_ascii_digit() { self.i += 1; } }
      _ => return Err(JsonError("num", st)),
    }
    for lead in *b".e" {
      if self.i < self.b.len() && (self.b[self.i] == lead || (lead == b'e' && self.b[self.i] == b'E')) {
        self.i += 1;
        if lead == b'e' && self.i < self.b.len() && matches!(self.b[self.i], b'+' | b'-') { self.i += 1; }
        let p = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() { self.i += 1; }
        if self.i == p { return Err(JsonError("num", st)); }
      }
    }
    let f = self.s[st..self.i].parse::<f64>().map_err(|_| JsonError("num", st))?;
    f.is_finite().then_some(JsonValue::Num(f)).ok_or(JsonError("num", st))
  }
}

pub fn write_json(out: &mut Vec<u8>, val: &JsonValue) {
  match val {
    JsonValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    JsonValue::Num(v) if v.is_finite() => { let _ = write!(out, "{v}"); }
    JsonValue::Null | JsonValue::Num(_) => out.extend_from_slice(b"null"),
    JsonValue::Str(s) => write_str(out, s),
    JsonValue::Array(a) => { out.push(b'['); for (i, v) in a.iter().enumerate() { if i > 0 { out.push(b','); } write_json(out, v); } out.push(b']'); }
    JsonValue::Object(o) => { out.push(b'{'); for (i, (k, v)) in o.iter().enumerate() { if i > 0 { out.push(b','); } write_str(out, k); out.push(b':'); write_json(out, v); } out.push(b'}'); }
  }
}

#[must_use]
pub fn to_json_string(v: &JsonValue) -> String { let mut b = Vec::with_capacity(128); write_json(&mut b, v); String::from_utf8(b).unwrap_or_default() }

fn write_str(out: &mut Vec<u8>, s: &str) {
  out.push(b'"'); let (bytes, mut st) = (s.as_bytes(), 0);
  for (i, &b) in bytes.iter().enumerate() {
    let esc: &[u8] = match b {
      b'"' => b"\\\"", b'\\' => b"\\\\", 0x08 => b"\\b", 0x0C => b"\\f", b'\n' => b"\\n", b'\r' => b"\\r", b'\t' => b"\\t",
      0..=0x1F => {
        if st < i { out.extend_from_slice(&bytes[st..i]); }
        out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0F)]]);
        st = i + 1; continue;
      }
      _ => continue,
    };
    if st < i { out.extend_from_slice(&bytes[st..i]); }
    out.extend_from_slice(esc); st = i + 1;
  }
  if st < bytes.len() { out.extend_from_slice(&bytes[st..]); }
  out.push(b'"');
}

pub mod framing {
  use crate::{JsonError, JsonValue, parse_json_bytes, write_json};
  use std::fmt;
  use std::io::{self, BufRead, Read, Write};

  pub const MAX_HEADER_BYTES: usize = 4096;
  pub const MAX_FRAME_BYTES: usize = 33_554_432;

  #[derive(Debug)]
  pub enum FrameError { Io(io::Error), HeaderTooLarge, InvalidHeader, PayloadTooLarge(usize), UnexpectedEof, Json(JsonError) }
  impl fmt::Display for FrameError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
  impl std::error::Error for FrameError {}
  impl From<io::Error> for FrameError { fn from(v: io::Error) -> Self { Self::Io(v) } }
  impl From<JsonError> for FrameError { fn from(v: JsonError) -> Self { Self::Json(v) } }

  /// # Errors
  /// Returns [`FrameError`] on oversized headers, payloads > [`MAX_FRAME_BYTES`], EOF, or invalid JSON.
  pub fn read_content_length_frame<R: BufRead>(r: &mut R, sc: &mut Vec<u8>) -> Result<Option<JsonValue>, FrameError> {
    let (mut used, mut cl, mut line) = (0usize, None::<usize>, Vec::with_capacity(128));
    loop {
      line.clear();
      let n = r.by_ref().take((MAX_HEADER_BYTES.saturating_sub(used) as u64) + 1).read_until(b'\n', &mut line)?;
      if n == 0 { return if used == 0 { Ok(None) } else { Err(FrameError::UnexpectedEof) }; }
      used += n;
      if used > MAX_HEADER_BYTES { return Err(FrameError::HeaderTooLarge); }
      if !line.ends_with(b"\n") { return Err(FrameError::UnexpectedEof); }
      let tr = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n")).unwrap_or(&line);
      if tr.is_empty() { break; }
      let col = tr.iter().position(|&b| b == b':').ok_or(FrameError::InvalidHeader)?;
      let k = std::str::from_utf8(&tr[..col]).map_err(|_| FrameError::InvalidHeader)?.trim();
      let v = std::str::from_utf8(&tr[col + 1..]).map_err(|_| FrameError::InvalidHeader)?.trim();
      if k.eq_ignore_ascii_case("content-length") {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return Err(FrameError::InvalidHeader); }
        let len = v.parse::<usize>().unwrap_or(usize::MAX);
        if len > MAX_FRAME_BYTES { return Err(FrameError::PayloadTooLarge(len)); }
        if cl.is_some_and(|p| p != len) { return Err(FrameError::InvalidHeader); }
        cl = Some(len);
      }
    }
    let len = cl.ok_or(FrameError::InvalidHeader)?;
    sc.clear(); sc.reserve(len.min(64 * 1024));
    if r.by_ref().take(len as u64).read_to_end(sc)? != len { return Err(FrameError::UnexpectedEof); }
    parse_json_bytes(sc).map(Some).map_err(FrameError::from)
  }

  /// # Errors
  /// Returns [`FrameError`] if serialized payload > [`MAX_FRAME_BYTES`] or write fails.
  pub fn write_content_length_frame<W: Write>(w: &mut W, v: &JsonValue, sc: &mut Vec<u8>) -> Result<(), FrameError> {
    sc.clear(); write_json(sc, v);
    if sc.len() > MAX_FRAME_BYTES { return Err(FrameError::PayloadTooLarge(sc.len())); }
    write!(w, "Content-Length: {}\r\n\r\n", sc.len())?;
    w.write_all(sc)?; w.flush().map_err(FrameError::from)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::framing::{FrameError, MAX_FRAME_BYTES, MAX_HEADER_BYTES, read_content_length_frame, write_content_length_frame};
  use std::io::{BufReader, Cursor};

  #[test]
  fn json_and_framing() -> Result<(), Box<dyn std::error::Error>> {
    let v = parse_json(r#"{"k":"\uD83E\uDD80","c":"\u0007\n\"\\","n":[0,-9,3.5e2,0.25],"b":true,"z":null}"#)?;
    assert_eq!(v.get("k").and_then(JsonValue::as_str), Some("🦀"));
    let s = to_json_string(&v);
    assert!(s.contains(r#"\u0007\n\"\\"#) && v == parse_json(&s)?);
    for bad in [r#""\uD83E""#, r#""\uDC00""#, "\"a\x1f\"", "{} 1", "01", "1.", "1e+"] { assert!(parse_json(bad).is_err()); }
    assert!(parse_json(&format!("{}{}{}", "[".repeat(MAX_DEPTH), "0", "]".repeat(MAX_DEPTH))).is_ok());
    assert!(parse_json(&format!("{}{}{}", "[".repeat(MAX_DEPTH + 1), "0", "]".repeat(MAX_DEPTH + 1))).is_err());
    let (mut w, mut sc, msg) = (Vec::new(), Vec::new(), rpc_request(1, "ping", JsonValue::Null));
    write_content_length_frame(&mut w, &msg, &mut sc)?;
    let mut r = BufReader::new(Cursor::new(w));
    assert_eq!(read_content_length_frame(&mut r, &mut sc)?, Some(msg));
    assert_eq!(read_content_length_frame(&mut r, &mut sc)?, None);
    assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new(vec![b'X'; MAX_HEADER_BYTES + 4])), &mut sc), Err(FrameError::HeaderTooLarge)));
    let big = format!("Content-Length: {}\r\n\r\n{{}}", MAX_FRAME_BYTES + 1).into_bytes();
    assert!(matches!(read_content_length_frame(&mut BufReader::new(Cursor::new(big)), &mut sc), Err(FrameError::PayloadTooLarge(_))));
    Ok(())
  }
}
