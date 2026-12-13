#![forbid(unsafe_code)]
//! FIPS 180-4 streaming SHA-256 digest, lowercase hex encoding, and constant-time comparison.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const READ_BUF_BYTES: usize = 64 * 1024;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const H0: [u32; 8] = [
  0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
  0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

const K: [u32; 64] = [
  0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
  0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
  0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
  0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
  0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
  0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
  0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
  0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone, Debug)]
pub struct Sha256 {
  state: [u32; 8],
  buf: [u8; 64],
  buf_len: usize,
  total_bits: u64,
}

impl Default for Sha256 {
  fn default() -> Self { Self::new() }
}

impl Sha256 {
  /// Creates a new SHA-256 hasher initialized to the FIPS 180-4 IV.
  #[must_use]
  pub const fn new() -> Self {
    Self { state: H0, buf: [0u8; 64], buf_len: 0, total_bits: 0 }
  }

  /// Feeds `data` into the SHA-256 state.
  pub fn update(&mut self, mut data: &[u8]) {
    let bit_inc = u64::try_from(data.len()).unwrap_or(u64::MAX).wrapping_mul(8);
    self.total_bits = self.total_bits.wrapping_add(bit_inc);

    if self.buf_len > 0 {
      let need = 64 - self.buf_len;
      if data.len() < need {
        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
        self.buf_len += data.len();
        return;
      }
      self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
      compress(&mut self.state, &self.buf);
      self.buf_len = 0;
      data = &data[need..];
    }

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
      let mut block = [0u8; 64];
      block.copy_from_slice(chunk);
      compress(&mut self.state, &block);
    }

    let rem = chunks.remainder();
    if !rem.is_empty() {
      self.buf[..rem.len()].copy_from_slice(rem);
      self.buf_len = rem.len();
    }
  }

  /// Applies FIPS 180-4 padding and returns the 32-byte digest.
  #[must_use]
  pub fn finalize(mut self) -> [u8; 32] {
    self.buf[self.buf_len] = 0x80;
    self.buf_len += 1;

    if self.buf_len > 56 {
      self.buf[self.buf_len..64].fill(0);
      compress(&mut self.state, &self.buf);
      self.buf_len = 0;
    }

    self.buf[self.buf_len..56].fill(0);
    self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
    compress(&mut self.state, &self.buf);

    let mut out = [0u8; 32];
    for (word, slot) in self.state.iter().zip(out.chunks_exact_mut(4)) {
      slot.copy_from_slice(&word.to_be_bytes());
    }
    out
  }
}

#[allow(clippy::many_single_char_names)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
  let mut w = [0u32; 64];
  for (i, chunk) in block.chunks_exact(4).enumerate() {
    w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
  }
  for i in 16..64 {
    let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
    let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
  }

  let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
  for i in 0..64 {
    let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch = (e & f) ^ ((!e) & g);
    let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
    let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj = (a & b) ^ (a & c) ^ (b & c);
    let temp2 = s0.wrapping_add(maj);

    h = g;
    g = f;
    f = e;
    e = d.wrapping_add(temp1);
    d = c;
    c = b;
    b = a;
    a = temp1.wrapping_add(temp2);
  }

  let locals = [a, b, c, d, e, f, g, h];
  for (s, v) in state.iter_mut().zip(locals) {
    *s = s.wrapping_add(v);
  }
}

/// Computes the SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  let mut hasher = Sha256::new();
  hasher.update(data);
  hasher.finalize()
}

/// Streams a file through SHA-256 using a fixed 64 KiB buffer.
///
/// # Errors
/// Returns `io::Error` if opening or reading `path` fails.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
  let mut file = File::open(path)?;
  let mut buf = vec![0u8; READ_BUF_BYTES];
  let mut hasher = Sha256::new();
  loop {
    match file.read(&mut buf) {
      Ok(0) => break,
      Ok(n) => hasher.update(&buf[..n]),
      Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
      Err(e) => return Err(e),
    }
  }
  Ok(hasher.finalize())
}

/// Encodes a 32-byte digest as 64 lowercase ASCII hex characters.
#[must_use]
pub fn to_hex(digest: &[u8; 32]) -> String {
  let mut out = String::with_capacity(64);
  for &byte in digest {
    out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
    out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]));
  }
  out
}

/// Constant-time comparison of two 64-character SHA-256 hex strings.
#[must_use]
pub fn ct_eq_hex(a: &str, b: &str) -> bool {
  let ab = a.as_bytes();
  let bb = b.as_bytes();
  if ab.len() != 64 || bb.len() != 64 {
    return false;
  }
  let mut diff = 0u8;
  for (&x, &y) in ab.iter().zip(bb.iter()) {
    diff |= std::hint::black_box(x ^ y);
  }
  std::hint::black_box(diff) == 0
}

pub(crate) fn is_sha256_hex(s: &str) -> bool {
  s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;
  use std::time::{SystemTime, UNIX_EPOCH};

  #[test]
  fn nist_cavp_vectors() {
    let cases: [(&[u8], &str); 4] = [
      (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
      (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
      (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
      ),
      (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
      ),
    ];
    for (input, expected) in cases {
      assert_eq!(to_hex(&sha256_bytes(input)), expected);
    }

    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
      to_hex(&sha256_bytes(&million_a)),
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
  }

  #[test]
  fn streaming_splits_and_block_boundaries() {
    for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1025] {
      let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect();
      let oneshot = sha256_bytes(&data);

      for step in [1usize, 3, 7, 13, 64] {
        let mut h = Sha256::new();
        for chunk in data.chunks(step) {
          h.update(chunk);
        }
        assert_eq!(h.finalize(), oneshot, "len={len} step={step}");
      }
    }
  }

  #[test]
  fn sha256_file_multi_buffer() -> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = std::env::temp_dir().join(format!("kvor-sha-test-{}-{nanos}.bin", std::process::id()));
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| u8::try_from((i * 17) % 256).unwrap_or(0)).collect();
    fs::write(&path, &payload)?;
    let got = sha256_file(&path);
    let _ = fs::remove_file(&path);
    assert_eq!(got?, sha256_bytes(&payload));
    Ok(())
  }

  #[test]
  fn ct_eq_hex_cases() {
    let a = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let first_diff = "f3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let last_diff = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b856";
    assert!(ct_eq_hex(a, a));
    assert!(!ct_eq_hex(a, first_diff));
    assert!(!ct_eq_hex(a, last_diff));
    assert!(!ct_eq_hex("", ""));
    assert!(!ct_eq_hex(&a[..63], &a[..63]));
    assert!(!ct_eq_hex(&format!("{a}0"), &format!("{a}0")));
  }
}
