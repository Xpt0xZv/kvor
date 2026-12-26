#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TmpDir(PathBuf);

impl TmpDir {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adv6-hash-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path)?;
    Ok(Self(path))
  }
}

impl Drop for TmpDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

#[test]
fn registry_sha256_reexport_matches_kvor_hash_full_surface() -> TestResult {
  // Confirm module-path and crate-root re-exports expose identical types & behavior.
  let payloads: &[&[u8]] = &[
    b"",
    b"abc",
    b"\x00\xff\x80unicode-\xF0\x9F\x94\x92",
    b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  ];
  for &data in payloads {
    let d_hash = kvor_hash::sha256_bytes(data);
    let d_reg_mod = kvor_registry::sha256::sha256_bytes(data);
    let d_reg_root = kvor_registry::sha256_bytes(data);
    assert_eq!(d_hash, d_reg_mod);
    assert_eq!(d_hash, d_reg_root);

    let hex_hash = kvor_hash::to_hex(&d_hash);
    assert_eq!(hex_hash, kvor_registry::sha256::to_hex(&d_reg_mod));
    assert_eq!(hex_hash, kvor_registry::to_hex(&d_reg_root));
    assert!(kvor_hash::is_sha256_hex(&hex_hash));
    assert!(kvor_registry::sha256::is_sha256_hex(&hex_hash));
    assert!(kvor_registry::sha256::ct_eq_hex(&hex_hash, &hex_hash));
    assert!(kvor_registry::ct_eq_hex(&hex_hash, &hex_hash));
    assert!(!kvor_registry::sha256::ct_eq_hex(&hex_hash, &hex_hash.to_ascii_uppercase()));
    assert!(!kvor_registry::sha256::is_sha256_hex(&hex_hash.to_ascii_uppercase()));
    assert!(!kvor_registry::sha256::is_sha256_hex(&hex_hash[..63]));
    assert!(!kvor_registry::sha256::is_sha256_hex(""));

    // Streaming Sha256 type identity: pass kvor_hash::Sha256 where kvor_registry::sha256::Sha256 is expected.
    let mut h1: kvor_registry::sha256::Sha256 = kvor_hash::Sha256::new();
    let mut h2: kvor_registry::Sha256 = kvor_registry::sha256::Sha256::default();
    for chunk in data.chunks(3) {
      h1.update(chunk);
      h2.update(chunk);
    }
    assert_eq!(h1.finalize(), d_hash);
    assert_eq!(h2.finalize(), d_hash);
  }

  let tmp = TmpDir::new("file")?;
  let p = tmp.0.join("payload.bin");
  let big: Vec<u8> = (0..(131 * 1024 + 19))
    .map(|i| u8::try_from((i * 31 + 7) % 256).unwrap_or(0))
    .collect();
  fs::write(&p, &big)?;
  let f_hash = kvor_hash::sha256_file(&p)?;
  let f_reg_mod = kvor_registry::sha256::sha256_file(&p)?;
  let f_reg_root = kvor_registry::sha256_file(&p)?;
  assert_eq!(f_hash, kvor_hash::sha256_bytes(&big));
  assert_eq!(f_hash, f_reg_mod);
  assert_eq!(f_hash, f_reg_root);
  Ok(())
}
