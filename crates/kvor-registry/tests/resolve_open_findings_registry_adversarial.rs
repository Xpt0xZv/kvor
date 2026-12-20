#![forbid(unsafe_code)]

use kvor_registry::{LinuxLibc, TargetTriple, detect_linux_libc, parse_elf64_interp};

fn build_elf64(
  is_le: bool,
  e_phentsize: usize,
  phdrs: &[(u32, u64, u64)],
  interp: &[u8],
) -> Vec<u8> {
  const HDR_LEN: usize = 64;
  let interp_off = HDR_LEN + phdrs.len() * e_phentsize;
  let mut img = vec![0u8; interp_off + interp.len()];
  img[0..4].copy_from_slice(b"\x7fELF");
  img[4] = 2; // ELFCLASS64
  img[5] = if is_le { 1 } else { 2 };
  let write_u16 = |buf: &mut [u8], off: usize, v: u16| {
    let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
    buf[off..off + 2].copy_from_slice(&b);
  };
  let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
    let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
    buf[off..off + 4].copy_from_slice(&b);
  };
  let write_u64 = |buf: &mut [u8], off: usize, v: u64| {
    let b = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
    buf[off..off + 8].copy_from_slice(&b);
  };
  write_u64(&mut img, 32, HDR_LEN as u64);
  write_u16(&mut img, 54, u16::try_from(e_phentsize).unwrap_or(0));
  write_u16(&mut img, 56, u16::try_from(phdrs.len()).unwrap_or(0));
  for (i, &(p_type, p_off, p_filesz)) in phdrs.iter().enumerate() {
    let base = HDR_LEN + i * e_phentsize;
    write_u32(&mut img, base, p_type);
    write_u64(&mut img, base + 8, p_off);
    write_u64(&mut img, base + 32, p_filesz);
  }
  img[interp_off..].copy_from_slice(interp);
  img
}

#[test]
fn elf64_phdr_sequential_exact_56_padded_64_large_320_and_big_endian() {
  let interp = b"/lib64/ld-linux-x86-64.so.2\0";
  let musl = b"/lib/ld-musl-aarch64.so.1\0";

  // 1. Exact e_phentsize == 56, PT_INTERP as 1st and as 4th phdr
  let off_56_first = (64 + 56) as u64;
  let img_56_first = build_elf64(true, 56, &[(3, off_56_first, interp.len() as u64)], interp);
  assert_eq!(parse_elf64_interp(&img_56_first).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));

  let off_56_fourth = (64 + 4 * 56) as u64;
  let img_56_fourth = build_elf64(
    true,
    56,
    &[
      (1, 0, 0),
      (6, 0, 0),
      (2, 0, 0),
      (3, off_56_fourth, musl.len() as u64),
    ],
    musl,
  );
  assert_eq!(parse_elf64_interp(&img_56_fourth).as_deref(), Some("/lib/ld-musl-aarch64.so.1"));

  // 2. Padded e_phentsize == 64 (8 trailing bytes per phdr skipped sequentially)
  let off_64 = (64 + 5 * 64) as u64;
  let img_64 = build_elf64(
    true,
    64,
    &[
      (1, 0, 0),
      (1, 0, 0),
      (1, 0, 0),
      (3, off_64, interp.len() as u64),
      (1, 0, 0),
    ],
    interp,
  );
  assert_eq!(parse_elf64_interp(&img_64).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));

  // 3. Large padded e_phentsize == 320 (extra == 264 > 256-byte internal discard buffer)
  let off_320 = (64 + 3 * 320) as u64;
  let img_320 = build_elf64(
    true,
    320,
    &[(1, 0, 0), (1, 0, 0), (3, off_320, musl.len() as u64)],
    musl,
  );
  assert_eq!(parse_elf64_interp(&img_320).as_deref(), Some("/lib/ld-musl-aarch64.so.1"));

  // 4. Big-endian ELF64 with e_phentsize == 64
  let off_be = (64 + 3 * 64) as u64;
  let img_be = build_elf64(
    false,
    64,
    &[(1, 0, 0), (3, off_be, interp.len() as u64), (1, 0, 0)],
    interp,
  );
  assert_eq!(parse_elf64_interp(&img_be).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));

  // Sanity: libc detection still matches host behavior without panicking
  let _ = detect_linux_libc();
  let _ = (LinuxLibc::Glibc, TargetTriple::X86_64UnknownLinuxGnu);
}

#[test]
fn elf64_phdr_adversarial_bounds_and_truncation_rejected() {
  let interp = b"/lib64/ld-linux-x86-64.so.2\0";

  // e_phentsize < 56 and > 4096 rejected
  for bad_sz in [0usize, 55, 4097, u16::MAX as usize] {
    let mut img = vec![0u8; 256];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[54..56].copy_from_slice(&(u16::try_from(bad_sz).unwrap_or(0)).to_le_bytes());
    img[56..58].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(parse_elf64_interp(&img), None, "must reject e_phentsize={bad_sz}");
  }

  // e_phoff + table_len overflow rejected
  let mut overflow = vec![0u8; 256];
  overflow[0..4].copy_from_slice(b"\x7fELF");
  overflow[4] = 2;
  overflow[5] = 1;
  overflow[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
  overflow[54..56].copy_from_slice(&64u16.to_le_bytes());
  overflow[56..58].copy_from_slice(&2u16.to_le_bytes());
  assert_eq!(parse_elf64_interp(&overflow), None);

  // Truncated padding between phdrs rejected cleanly
  let off_64 = (64 + 2 * 64) as u64;
  let mut img = build_elf64(true, 64, &[(1, 0, 0), (3, off_64, interp.len() as u64)], interp);
  img.truncate(64 + 58); // stops mid-padding after phdr[0]
  assert_eq!(parse_elf64_interp(&img), None);

  // PT_INTERP past 128 phdr cap ignored cleanly (returns None)
  let mut phdrs = vec![(1u32, 0u64, 0u64); 129];
  let off_129 = (64 + 129 * 64) as u64;
  phdrs[128] = (3, off_129, interp.len() as u64);
  let img_129 = build_elf64(true, 64, &phdrs, interp);
  assert_eq!(parse_elf64_interp(&img_129), None);

  // Control byte inside interp string rejected
  let bad_ctrl = b"/lib64/ld\x1b-linux.so.2\0";
  let off_ctrl = (64 + 64) as u64;
  let img_ctrl = build_elf64(true, 64, &[(3, off_ctrl, bad_ctrl.len() as u64)], bad_ctrl);
  assert_eq!(parse_elf64_interp(&img_ctrl), None);

  // Empty interp string rejected
  let empty = b"\0";
  let img_empty = build_elf64(true, 64, &[(3, off_ctrl, empty.len() as u64)], empty);
  assert_eq!(parse_elf64_interp(&img_empty), None);

  // Missing NUL terminator rejected
  let no_nul = b"/lib64/ld-linux-x86-64.so.2";
  let img_no_nul = build_elf64(true, 64, &[(3, off_ctrl, no_nul.len() as u64)], no_nul);
  assert_eq!(parse_elf64_interp(&img_no_nul), None);
}
