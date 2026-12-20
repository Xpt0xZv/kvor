#![forbid(unsafe_code)]

use kvor_registry::{
  ArchiveFormat, ArtifactSpec, CaEnvRejection, Fetcher, LocalDirFetcher, MAX_ARCHIVE_BYTES,
  MAX_TAR_ENTRIES, ManagedTool, ReceiptStore, RegistryError, TargetTriple, current_target,
  install_spec, list_tools, load_receipts, probe_os_tools, resolve_kvor_dir_with_platform,
  save_receipts, sha256_bytes, to_hex, validate_ca_env_path,
};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let raw = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-xplat-reg-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&raw);
    fs::create_dir_all(raw.join("home"))?;
    let canon = strip_verbatim(&fs::canonicalize(&raw)?);
    Ok(Self(canon))
  }

  fn home(&self) -> PathBuf {
    self.0.join("home")
  }

  fn kvor_dir(&self) -> PathBuf {
    self.home().join(".kvor")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn strip_verbatim(p: &Path) -> PathBuf {
  p.to_str().map_or_else(|| p.to_path_buf(), |s| {
    let b = s.as_bytes();
    if b.len() >= 6 && &b[..4] == br"\\?\" && b[4].is_ascii_alphabetic() && b[5] == b':' {
      PathBuf::from(&s[4..])
    } else {
      PathBuf::from(s)
    }
  })
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
  #[cfg(windows)]
  {
    Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(link)
      .arg(target)
      .output()
      .is_ok_and(|o| o.status.success())
  }
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(target, link).is_ok()
  }
}

fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, OsString> {
  pairs.iter().map(|(k, v)| ((*k).to_owned(), OsString::from(v))).collect()
}

fn tar_append_entry(archive: &mut Vec<u8>, name: &str, typeflag: u8, linkname: &str, data: &[u8]) {
  let mut hdr = [0u8; 512];
  let nb = name.as_bytes();
  hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
  hdr[100..108].copy_from_slice(b"0000755\0");
  hdr[108..116].copy_from_slice(b"0000000\0");
  hdr[116..124].copy_from_slice(b"0000000\0");
  let size_oct = format!("{:011o}\0", data.len());
  hdr[124..136].copy_from_slice(size_oct.as_bytes());
  hdr[136..148].copy_from_slice(b"14700000000\0");
  hdr[148..156].copy_from_slice(b"        ");
  hdr[156] = typeflag;
  let lb = linkname.as_bytes();
  hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
  hdr[257..263].copy_from_slice(b"ustar\0");
  hdr[263..265].copy_from_slice(b"00");
  hdr[265..269].copy_from_slice(b"root");
  hdr[297..301].copy_from_slice(b"root");
  let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
  let chk_oct = format!("{chksum:06o}\0 ");
  hdr[148..156].copy_from_slice(chk_oct.as_bytes());
  archive.extend_from_slice(&hdr);
  if !data.is_empty() {
    archive.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
      archive.resize(archive.len() + (512 - rem), 0);
    }
  }
}

fn finish_tar(mut archive: Vec<u8>) -> Vec<u8> {
  archive.resize(archive.len() + 1024, 0);
  archive
}

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("..")
    .join("..")
}

fn sha_static(bytes: &[u8]) -> &'static str {
  to_hex(&sha256_bytes(bytes)).leak()
}

#[test]
#[allow(clippy::too_many_lines)]
fn kvor_home_rejects_adversarial_inputs_and_handles_fallback_without_leaking() -> TestResult {
  let tmp = Tmp::new("kvor-home")?;
  let home = tmp.home();
  let xdg_state = tmp.0.join("xdg_state");
  let xdg_data = tmp.0.join("xdg_data");
  let outside = tmp.0.join("outside_kvor");
  let file_kh = tmp.0.join("regular_file");
  let ssh_kh = tmp.0.join(".ssh").join("kvor");
  let git_kh = tmp.0.join(".git").join("kvor");
  fs::create_dir_all(&xdg_state)?;
  fs::create_dir_all(&xdg_data)?;
  fs::write(&file_kh, b"not-a-dir")?;

  let fs_root = tmp.0.ancestors().last().ok_or("no root")?.to_str().ok_or("utf8")?;
  let home_s = home.to_str().ok_or("utf8")?;
  let state_s = xdg_state.to_str().ok_or("utf8")?;
  let data_s = xdg_data.to_str().ok_or("utf8")?;
  let outside_s = outside.to_str().ok_or("utf8")?;
  let file_s = file_kh.to_str().ok_or("utf8")?;
  let ssh_s = ssh_kh.to_str().ok_or("utf8")?;
  let git_s = git_kh.to_str().ok_or("utf8")?;

  let dotdot_unix = format!("{}/a/../b", tmp.0.display());
  let dotdot_win = format!(r"{}\a\..\b", tmp.0.display());
  let dot_mid = format!("{}/./kvor", tmp.0.display());
  let dot_end = format!("{}/kvor/.", tmp.0.display());
  let ctrl_nul = format!("{}/kvor\0x", tmp.0.display());
  let ctrl_newline = format!("{}/kvor\nx", tmp.0.display());
  let ctrl_carriage = format!("{}/kvor\rx", tmp.0.display());
  let ctrl_esc = format!("{}/kvor\x1b[31m", tmp.0.display());
  let ctrl_del = format!("{}/kvor\x7fx", tmp.0.display());
  let ctrl_next_line = format!("{}/kvor\u{0085}x", tmp.0.display());
  let trailing_space = format!("{}/kvor ", tmp.0.display());
  let trailing_dot = format!("{}/kvor.", tmp.0.display());

  let rejected_cases = [
    "relative/kvor",
    "./kvor",
    "../kvor",
    ".",
    "..",
    fs_root,
    "/",
    "\\",
    dotdot_unix.as_str(),
    dotdot_win.as_str(),
    dot_mid.as_str(),
    dot_end.as_str(),
    ctrl_nul.as_str(),
    ctrl_newline.as_str(),
    ctrl_carriage.as_str(),
    ctrl_esc.as_str(),
    ctrl_del.as_str(),
    ctrl_next_line.as_str(),
    trailing_space.as_str(),
    trailing_dot.as_str(),
    file_s,
    ssh_s,
    git_s,
    r"\\server\share\kvor",
    r"//server/share/kvor",
    r"/\server\share\kvor",
    r"\/server\share\kvor",
    r"\\?\C:\kvor",
    r"\\?\UNC\server\share\kvor",
    r"\\.\pipe\kvor",
    r"\??\C:\kvor",
    r"\??",
    r"C:\CON",
    r"C:\NUL",
    r"C:\PRN\kvor",
    r"C:\AUX\kvor",
    r"C:\COM1\kvor",
    r"C:\LPT9\kvor",
    "C:\\COM\u{00B9}\\kvor",
    r"C:\CON.txt\kvor",
    r"C:\tmp\kvor:ads",
  ];

  for bad in rejected_cases {
    let vars = env_map(&[
      ("KVOR_HOME", bad),
      ("HOME", home_s),
      ("USERPROFILE", home_s),
      ("XDG_STATE_HOME", state_s),
      ("XDG_DATA_HOME", data_s),
    ]);
    for is_windows in [false, true] {
      assert!(
        resolve_kvor_dir_with_platform(|k| vars.get(k).cloned(), is_windows).is_none(),
        "must reject KVOR_HOME={bad:?} (is_windows={is_windows})"
      );
    }
  }

  // Fallback when KVOR_HOME is unset or empty.
  let unset_unix = env_map(&[("HOME", home_s), ("XDG_STATE_HOME", state_s), ("XDG_DATA_HOME", data_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| unset_unix.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(xdg_state.join("kvor"))
  );
  let empty_kh_win = env_map(&[("KVOR_HOME", ""), ("USERPROFILE", home_s), ("XDG_STATE_HOME", state_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| empty_kh_win.get(k).cloned(), true).map(|r| r.kvor_dir),
    Some(home.join(".kvor"))
  );
  let no_env = env_map(&[]);
  assert!(resolve_kvor_dir_with_platform(|k| no_env.get(k).cloned(), false).is_none());
  assert!(resolve_kvor_dir_with_platform(|k| no_env.get(k).cloned(), true).is_none());

  // Valid KVOR_HOME outside $HOME succeeds with $HOME and XDG completely unset.
  let kh_only = env_map(&[("KVOR_HOME", outside_s)]);
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| kh_only.get(k).cloned(), false).map(|r| r.kvor_dir),
    Some(outside.clone())
  );
  assert_eq!(
    resolve_kvor_dir_with_platform(|k| kh_only.get(k).cloned(), true).map(|r| r.kvor_dir),
    Some(outside.clone())
  );

  // Symlinked / junctioned KVOR_HOME leaf fails closed without falling back.
  let decoy = tmp.0.join("decoy_kvor");
  let link_kh = tmp.0.join("link_kvor");
  fs::create_dir_all(&decoy)?;
  if make_dir_link(&decoy, &link_kh) {
    let vars = env_map(&[
      ("KVOR_HOME", link_kh.to_str().ok_or("utf8")?),
      ("HOME", home_s),
      ("USERPROFILE", home_s),
      ("XDG_STATE_HOME", state_s),
    ]);
    assert!(resolve_kvor_dir_with_platform(|k| vars.get(k).cloned(), false).is_none());
    assert!(resolve_kvor_dir_with_platform(|k| vars.get(k).cloned(), true).is_none());
    assert!(matches!(save_receipts(&link_kh, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
    let err = load_receipts(&link_kh).expect_err("link_kh must fail");
    assert!(err.to_string().contains("kvor state dir"), "expected generic label, got: {err}");
    assert!(!err.to_string().contains("~/.kvor"), "must not hardcode ~/.kvor: {err}");
  }

  // Symlinked intermediate dir resolves to canonical real path in resolve_kvor_dir, while direct save_receipts rejects uncanonicalized creation.
  let real_parent = tmp.0.join("real_parent");
  let link_parent = tmp.0.join("link_parent");
  fs::create_dir_all(&real_parent)?;
  if make_dir_link(&real_parent, &link_parent) {
    let nested = link_parent.join("created_kvor");
    let vars = env_map(&[("KVOR_HOME", nested.to_str().ok_or("utf8")?)]);
    let resolved = resolve_kvor_dir_with_platform(|k| vars.get(k).cloned(), cfg!(windows))
      .ok_or("expected canonicalized target")?;
    assert_eq!(resolved.kvor_dir, real_parent.join("created_kvor"));
    assert!(matches!(save_receipts(&nested, &ReceiptStore::default()), Err(RegistryError::UnsafePath(_))));
  }

  // Receipt store works on valid KVOR_HOME outside $HOME.
  save_receipts(&outside, &ReceiptStore::default())?;
  assert_eq!(load_receipts(&outside)?, ReceiptStore::default());
  // Filesystem root rejected cleanly.
  assert!(matches!(load_receipts(Path::new(fs_root)), Err(RegistryError::HomeUnavailable)));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn local_dir_fetcher_offline_install_and_all_rejection_paths() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = Tmp::new("local-dir")?;
  let kvor = tmp.kvor_dir();
  let mirror = tmp.0.join("mirror");
  fs::create_dir_all(&mirror)?;

  let tool = ManagedTool::Tvek;
  let exe = tool.exe_name();
  let bin_payload = b"offline-tvek-binary-payload-v016";

  // Build valid uncompressed ustar archive under `tvek-0.1.6/<exe>` (accepted by `ArchiveFormat::Zip` via `tar -tvf`).
  let mut good_tar = Vec::new();
  tar_append_entry(&mut good_tar, "tvek-0.1.6/", b'5', "", &[]);
  tar_append_entry(&mut good_tar, &format!("tvek-0.1.6/{exe}"), b'0', "", bin_payload);
  let good_tar = finish_tar(good_tar);
  let archive_name = "tvek-offline-test.zip";
  let archive_path = mirror.join(archive_name);
  fs::write(&archive_path, &good_tar)?;

  let good_spec = ArtifactSpec {
    tool,
    version: tool.pinned_version(),
    target: host_target,
    format: ArchiveFormat::Zip,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-offline-test.zip",
    sha256: sha_static(&good_tar),
  };

  let fetcher = LocalDirFetcher::new(&mirror)?;
  assert_eq!(fetcher.dir(), mirror.as_path());

  // 1. Valid offline install + receipt verification.
  let res = install_spec(&kvor, &good_spec, false, &fetcher)?;
  assert_eq!(res.outcome, kvor_registry::InstallOutcome::Installed);
  assert_eq!(fs::read(&res.executable)?, bin_payload);
  let listed = list_tools(&kvor)?;
  let tvek_entry = listed.iter().find(|e| e.tool == tool).ok_or("missing tvek")?;
  assert_eq!(tvek_entry.status, kvor_registry::ToolStatus::Installed);
  assert_eq!(tvek_entry.bin_sha256.as_deref(), Some(res.bin_sha256.as_str()));

  // 2. Idempotent reinstall.
  let res2 = install_spec(&kvor, &good_spec, false, &fetcher)?;
  assert_eq!(res2.outcome, kvor_registry::InstallOutcome::UpToDate);

  // 3. Wrong SHA-256 fails closed before extraction and leaves installed binary intact.
  let bad_sha_spec = ArtifactSpec {
    sha256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ..good_spec
  };
  assert!(matches!(
    install_spec(&kvor, &bad_sha_spec, true, &fetcher),
    Err(RegistryError::DigestMismatch { .. })
  ));
  assert_eq!(fs::read(&res.executable)?, bin_payload);

  // 4. Missing archive fails closed.
  let missing_spec = ArtifactSpec {
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/missing.zip",
    ..good_spec
  };
  assert!(matches!(install_spec(&kvor, &missing_spec, true, &fetcher), Err(RegistryError::Fetch(_))));

  // 5. Subdirectory named like the archive file is rejected.
  fs::create_dir_all(mirror.join("isdir.zip"))?;
  let dir_url = "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/isdir.zip";
  assert!(matches!(fetcher.fetch(dir_url, &tmp.0.join("isdir.out")), Err(RegistryError::UnsafePath(_))));

  // 6. Existing destination file is refused (create_new).
  let existing_dest = tmp.0.join("existing.out");
  fs::write(&existing_dest, b"keep")?;
  assert!(fetcher.fetch(good_spec.url, &existing_dest).is_err());
  assert_eq!(fs::read(&existing_dest)?, b"keep");

  // 7. Oversized archive rejected before copy.
  let big_file = mirror.join("too-big.zip");
  fs::File::create(&big_file)?.set_len(MAX_ARCHIVE_BYTES + 1)?;
  let big_url = "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/too-big.zip";
  let big_dest = tmp.0.join("big.out");
  assert!(matches!(fetcher.fetch(big_url, &big_dest), Err(RegistryError::Fetch(_))));
  assert!(!big_dest.exists());

  // 8. Symlinked / junctioned --from-dir rejected.
  let sym_dir = tmp.0.join("sym_mirror");
  if make_dir_link(&mirror, &sym_dir) {
    assert!(matches!(LocalDirFetcher::new(&sym_dir), Err(RegistryError::UnsafePath(_))));
  }

  // 9. Symlinked archive file rejected (Unix always; Windows when permitted).
  let sym_archive = mirror.join("sym-file.zip");
  #[cfg(unix)]
  let sym_ok = std::os::unix::fs::symlink(&archive_path, &sym_archive).is_ok();
  #[cfg(windows)]
  let sym_ok = std::os::windows::fs::symlink_file(&archive_path, &sym_archive).is_ok();
  if sym_ok {
    let sym_url = "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/sym-file.zip";
    assert!(matches!(fetcher.fetch(sym_url, &tmp.0.join("sym.out")), Err(RegistryError::UnsafePath(_))));
  }

  // 10. Invalid --from-dir inputs rejected.
  let secret_ssh = tmp.0.join(".ssh");
  let secret_git = tmp.0.join(".git");
  fs::create_dir_all(&secret_ssh)?;
  fs::create_dir_all(&secret_git)?;
  let ctrl_dir = format!("{}/bad\ndir", tmp.0.display());
  let del_dir = format!("{}/bad\x7fdir", tmp.0.display());
  let c1_dir = format!("{}/bad\u{0085}dir", tmp.0.display());
  for bad_dir in [
    Path::new(""),
    tmp.0.join("nonexistent").as_path(),
    archive_path.as_path(),
    secret_ssh.as_path(),
    secret_git.as_path(),
    kvor.as_path(),
    tmp.0.join("a").join("..").join("mirror").as_path(),
    Path::new(&ctrl_dir),
    Path::new(&del_dir),
    Path::new(&c1_dir),
    Path::new(r"\\192.0.2.9\share"),
    Path::new(r"//192.0.2.9/share"),
    Path::new(r"\\?\UNC\192.0.2.9\share"),
    Path::new(r"\\.\pipe\mirror"),
    Path::new(r"\??\C:\mirror"),
    Path::new(r"C:\CON"),
    Path::new(r"C:\NUL"),
  ] {
    assert!(
      matches!(LocalDirFetcher::new(bad_dir), Err(RegistryError::UnsafePath(_))),
      "LocalDirFetcher must reject {bad_dir:?}"
    );
  }

  // 11. Malicious URLs rejected by LocalDirFetcher::fetch.
  for bad_url in [
    "http://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-offline-test.zip",
    "https://evil.example/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-offline-test.zip",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-offline-test.zip?raw=1",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-offline-test.zip#frag",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/%2e%2e/evil.zip",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/..",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/.",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/CON.zip",
    "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/foo:bar.zip",
  ] {
    assert!(fetcher.fetch(bad_url, &tmp.0.join("badurl.out")).is_err(), "must reject URL {bad_url}");
  }

  // Ensure zero leftover staging dirs.
  for entry in fs::read_dir(kvor.join("bin"))? {
    let name = entry?.file_name().to_string_lossy().into_owned();
    assert!(!name.starts_with(".staging-"), "leaked staging dir {name}");
  }
  Ok(())
}

#[test]
fn local_dir_fetcher_blocks_zip_slip_links_devices_and_tests_entry_cap_boundary() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = Tmp::new("tar-adv")?;
  let kvor = tmp.kvor_dir();
  let mirror = tmp.0.join("mirror");
  fs::create_dir_all(&mirror)?;

  let tool = ManagedTool::Ruff;
  let exe = tool.exe_name();
  let fetcher = LocalDirFetcher::new(&mirror)?;

  let run_tar_case = |label: &str, bytes: &[u8]| -> Result<kvor_registry::InstallResult, RegistryError> {
    let fname = format!("{label}.zip");
    fs::write(mirror.join(&fname), bytes).map_err(RegistryError::Io)?;
    let url: &'static str = format!("https://github.com/astral-sh/ruff/releases/download/0.17.7/{fname}").leak();
    let spec = ArtifactSpec {
      tool,
      version: tool.pinned_version(),
      target: host_target,
      format: ArchiveFormat::Zip,
      url,
      sha256: sha_static(bytes),
    };
    install_spec(&kvor, &spec, true, &fetcher)
  };

  // Exact boundary: MAX_TAR_ENTRIES (256) entries succeeds; MAX_TAR_ENTRIES + 1 (257) fails!
  let mut exact_256 = Vec::new();
  for i in 0..(MAX_TAR_ENTRIES - 1) {
    tar_append_entry(&mut exact_256, &format!("f{i}.txt"), b'0', "", b"x");
  }
  tar_append_entry(&mut exact_256, exe, b'0', "", b"ok-256");
  let exact_256 = finish_tar(exact_256);
  let ok_res = run_tar_case("exact-256", &exact_256)?;
  assert_eq!(fs::read(&ok_res.executable)?, b"ok-256");

  let mut over_257 = Vec::new();
  for i in 0..MAX_TAR_ENTRIES {
    tar_append_entry(&mut over_257, &format!("f{i}.txt"), b'0', "", b"x");
  }
  tar_append_entry(&mut over_257, exe, b'0', "", b"boom-257");
  let over_257 = finish_tar(over_257);
  assert!(matches!(run_tar_case("over-257", &over_257), Err(RegistryError::ArchiveAudit(_))));

  // Adversarial archives with VALID matching SHA-256 (proving digest verification does not bypass audit).
  let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

  let mut slip = Vec::new();
  tar_append_entry(&mut slip, "../evil.txt", b'0', "", b"x");
  tar_append_entry(&mut slip, exe, b'0', "", b"bin");
  cases.push(("zip-slip", finish_tar(slip)));

  let mut nested_slip = Vec::new();
  tar_append_entry(&mut nested_slip, "sub/../../evil.txt", b'0', "", b"x");
  tar_append_entry(&mut nested_slip, exe, b'0', "", b"bin");
  cases.push(("nested-slip", finish_tar(nested_slip)));

  let mut win_slip = Vec::new();
  tar_append_entry(&mut win_slip, r"sub\..\evil.txt", b'0', "", b"x");
  tar_append_entry(&mut win_slip, exe, b'0', "", b"bin");
  cases.push(("win-slip", finish_tar(win_slip)));

  let mut abs_posix = Vec::new();
  tar_append_entry(&mut abs_posix, "/etc/passwd", b'0', "", b"x");
  tar_append_entry(&mut abs_posix, exe, b'0', "", b"bin");
  cases.push(("abs-posix", finish_tar(abs_posix)));

  let mut symlink_t = Vec::new();
  tar_append_entry(&mut symlink_t, "sym", b'2', "/etc/passwd", &[]);
  tar_append_entry(&mut symlink_t, exe, b'0', "", b"bin");
  cases.push(("symlink", finish_tar(symlink_t)));

  let mut hardlink_t = Vec::new();
  tar_append_entry(&mut hardlink_t, exe, b'0', "", b"bin");
  tar_append_entry(&mut hardlink_t, "hard", b'1', exe, &[]);
  cases.push(("hardlink", finish_tar(hardlink_t)));

  let mut chardev = Vec::new();
  tar_append_entry(&mut chardev, "chr", b'3', "", &[]);
  tar_append_entry(&mut chardev, exe, b'0', "", b"bin");
  cases.push(("chardev", finish_tar(chardev)));

  let mut blockdev = Vec::new();
  tar_append_entry(&mut blockdev, "blk", b'4', "", &[]);
  tar_append_entry(&mut blockdev, exe, b'0', "", b"bin");
  cases.push(("blockdev", finish_tar(blockdev)));

  let mut fifo = Vec::new();
  tar_append_entry(&mut fifo, "pipe", b'6', "", &[]);
  tar_append_entry(&mut fifo, exe, b'0', "", b"bin");
  cases.push(("fifo", finish_tar(fifo)));

  let mut deep = Vec::new();
  tar_append_entry(&mut deep, &format!("a/b/{exe}"), b'0', "", b"bin");
  cases.push(("depth-3", finish_tar(deep)));

  let mut dup = Vec::new();
  tar_append_entry(&mut dup, exe, b'0', "", b"bin1");
  tar_append_entry(&mut dup, &format!("sub/{exe}"), b'0', "", b"bin2");
  cases.push(("duplicate-bin", finish_tar(dup)));

  let mut tab_name = Vec::new();
  tar_append_entry(&mut tab_name, "bad\tname.txt", b'0', "", b"x");
  tar_append_entry(&mut tab_name, exe, b'0', "", b"bin");
  cases.push(("tab-in-name", finish_tar(tab_name)));

  let mut dev_name = Vec::new();
  tar_append_entry(&mut dev_name, "CON.txt", b'0', "", b"x");
  tar_append_entry(&mut dev_name, exe, b'0', "", b"bin");
  cases.push(("reserved-con", finish_tar(dev_name)));

  for (label, bytes) in cases {
    let res = run_tar_case(label, &bytes);
    assert!(
      matches!(res, Err(RegistryError::ArchiveAudit(_))),
      "{label} must fail ArchiveAudit even with valid SHA-256, got {res:?}"
    );
  }
  assert_eq!(fs::read(&ok_res.executable)?, b"ok-256", "failed installs must preserve previous binary");
  Ok(())
}

#[test]
fn ca_env_validation_and_os_tool_probe_boundaries() -> TestResult {
  let tmp = Tmp::new("ca-probe")?;
  let ca_file = tmp.0.join("ca.pem");
  let ca_dir = tmp.0.join("certs");
  fs::write(&ca_file, b"-----BEGIN CERTIFICATE-----\n")?;
  fs::create_dir_all(&ca_dir)?;

  // Valid cases.
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", ca_file.as_os_str(), false), Ok(true));
  assert_eq!(validate_ca_env_path("CURL_CA_BUNDLE", ca_file.as_os_str(), false), Ok(true));
  assert_eq!(validate_ca_env_path("SSL_CERT_DIR", ca_dir.as_os_str(), false), Ok(true));
  assert_eq!(validate_ca_env_path("ssl_cert_file", ca_file.as_os_str(), true), Ok(true));
  // Case sensitivity on Unix + unrelated variable.
  assert_eq!(validate_ca_env_path("ssl_cert_file", ca_file.as_os_str(), false), Ok(false));
  assert_eq!(validate_ca_env_path("UNRELATED_VAR", OsStr::new("whatever"), true), Ok(false));

  // Length boundary: 4096 bytes does not hit TooLong; 4097 bytes returns TooLong.
  let len_4096 = "a".repeat(4096);
  let len_4097 = "a".repeat(4097);
  assert_ne!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(&len_4096), false), Err(CaEnvRejection::TooLong));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(&len_4097), false), Err(CaEnvRejection::TooLong));

  // Exact rejection enum variants.
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(""), false), Err(CaEnvRejection::Empty));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new("C:\\ca\n.pem"), false), Err(CaEnvRejection::ControlChars));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new("C:\\ca\x7f.pem"), false), Err(CaEnvRejection::ControlChars));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new("C:\\ca\u{0085}.pem"), false), Err(CaEnvRejection::ControlChars));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(r"\\192.0.2.9\share\ca.pem"), true), Err(CaEnvRejection::UncOrDeviceName));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(r"\\?\C:\ca.pem"), true), Err(CaEnvRejection::UncOrDeviceName));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new(r"C:\NUL.pem"), true), Err(CaEnvRejection::UncOrDeviceName));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", OsStr::new("rel/ca.pem"), false), Err(CaEnvRejection::RelativeOrTraversal));
  assert_eq!(validate_ca_env_path("SSL_CERT_FILE", ca_dir.as_os_str(), false), Err(CaEnvRejection::WrongFileType));
  assert_eq!(validate_ca_env_path("SSL_CERT_DIR", ca_file.as_os_str(), false), Err(CaEnvRejection::WrongFileType));
  assert_eq!(validate_ca_env_path("CURL_CA_BUNDLE", tmp.0.join("missing.pem").as_os_str(), false), Err(CaEnvRejection::NotFound));

  // Rejection descriptions never include format placeholders.
  for reason in [
    CaEnvRejection::Empty,
    CaEnvRejection::TooLong,
    CaEnvRejection::ControlChars,
    CaEnvRejection::UncOrDeviceName,
    CaEnvRejection::RelativeOrTraversal,
    CaEnvRejection::NotFound,
    CaEnvRejection::WrongFileType,
  ] {
    assert_ne!(reason.as_str(), "");
    assert!(!reason.as_str().contains('{'));
  }

  // OS tool probe matches read-only contract.
  let report = probe_os_tools();
  assert_eq!(report.curl.name, "curl");
  assert_eq!(report.tar.name, "tar");
  for probe in [&report.curl, &report.tar] {
    assert_eq!(probe.available, probe.path.is_some());
    assert_ne!(probe.available, probe.error.is_some());
  }
  #[cfg(windows)]
  assert!(report.gzip.is_none());
  #[cfg(unix)]
  assert!(report.gzip.is_some());
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn cross_artifact_distribution_parity_and_workflow_hardening() -> TestResult {
  let root = repo_root();
  let ws_toml = fs::read_to_string(root.join("Cargo.toml"))?;
  let cli_toml = fs::read_to_string(root.join("crates/kvor-cli/Cargo.toml"))?;
  let workflow = fs::read_to_string(root.join(".github/workflows/release.yml"))?.replace("\r\n", "\n");
  let install_sh = fs::read_to_string(root.join("scripts/install.sh"))?.replace("\r\n", "\n");
  let install_ps1 = fs::read_to_string(root.join("scripts/install.ps1"))?.replace("\r\n", "\n");

  // 0. License files exist at repo root and are non-empty.
  for lic in ["LICENSE-MIT", "LICENSE-APACHE"] {
    let lic_meta = fs::metadata(root.join(lic))?;
    assert!(lic_meta.is_file() && lic_meta.len() > 0, "missing or empty {lic} at repo root");
  }

  // 1. Cargo.toml & crates/kvor-cli/Cargo.toml parity.
  let repo_url = "https://github.com/Xpt0xZv/kvor";
  assert!(ws_toml.contains(&format!("repository = \"{repo_url}\"")));
  assert!(cli_toml.contains("[package.metadata.binstall]"));
  assert!(cli_toml.contains("pkg-url = \"{ repo }/releases/download/v{ version }/kvor-v{ version }-{ target }.tar.gz\""));
  assert!(cli_toml.contains("bin-dir = \"kvor-v{ version }-{ target }/{ bin }{ binary-ext }\""));
  assert!(cli_toml.contains("pkg-fmt = \"tgz\""));
  for win_target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
    assert!(cli_toml.contains(&format!("[package.metadata.binstall.overrides.{win_target}]")));
  }
  assert_eq!(
    cli_toml.matches("pkg-url = \"{ repo }/releases/download/v{ version }/kvor-v{ version }-{ target }.zip\"").count(),
    2
  );
  assert_eq!(cli_toml.matches("pkg-fmt = \"zip\"").count(), 2);

  // 2. .github/workflows/release.yml security + 8-target matrix + naming + licenses + SHA256SUMS parity.
  assert!(workflow.contains("\npermissions: {}\n"));
  let all_targets = [
    ("x86_64-unknown-linux-gnu", "tar.gz"),
    ("aarch64-unknown-linux-gnu", "tar.gz"),
    ("x86_64-unknown-linux-musl", "tar.gz"),
    ("aarch64-unknown-linux-musl", "tar.gz"),
    ("aarch64-apple-darwin", "tar.gz"),
    ("x86_64-apple-darwin", "tar.gz"),
    ("x86_64-pc-windows-msvc", "zip"),
    ("aarch64-pc-windows-msvc", "zip"),
  ];
  for (target, ext) in all_targets {
    assert!(workflow.contains(&format!("target: {target}")), "missing target {target} in release.yml");
    assert!(
      workflow.contains(&format!("\"kvor-${{RELEASE_TAG}}-{target}.{ext}\"")),
      "missing expected SHA256SUMS filename for {target}.{ext}"
    );
  }
  assert!(workflow.contains("STAGE_NAME=\"kvor-${RELEASE_TAG}-${TARGET}\""));
  assert!(workflow.contains("ARCHIVE_PATH=\"dist/${STAGE_NAME}.tar.gz\""));
  assert!(workflow.contains("cp LICENSE-MIT LICENSE-APACHE \"${STAGE_DIR}/\""));
  assert!(workflow.contains("$stageName = \"kvor-$($env:RELEASE_TAG)-$($env:TARGET)\""));
  assert!(workflow.contains("Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE-MIT') -Destination (Join-Path $stageDir 'LICENSE-MIT')"));
  assert!(workflow.contains("Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE-APACHE') -Destination (Join-Path $stageDir 'LICENSE-APACHE')"));
  assert!(workflow.contains("foreach ($fileName in @('kvor.exe', 'LICENSE-MIT', 'LICENSE-APACHE'))"));
  assert!(workflow.contains("$entryName = \"$stageName/$fileName\""));
  assert!(workflow.contains("LC_ALL=C sha256sum \"${EXPECTED_FILES[@]}\" > SHA256SUMS"));
  assert!(workflow.contains("actions/attest-build-provenance@"));
  assert!(workflow.contains("gh release create"));

  // Every `uses:` must be pinned to a full 40-hex commit SHA.
  let mut uses_count = 0usize;
  for line in workflow.lines() {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("uses:") {
      uses_count += 1;
      let spec = rest.trim().split('#').next().unwrap_or("").trim();
      let (_, rev) = spec.split_once('@').ok_or("uses entry missing @sha")?;
      assert!(
        rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()),
        "action not pinned to 40-hex SHA: {trimmed}"
      );
    }
  }
  assert!(uses_count >= 5, "expected at least 5 pinned actions, found {uses_count}");

  // Zero `${{ ... }}` interpolation inside any `run:` block.
  let mut in_run = false;
  let mut run_indent = 0usize;
  for (idx, line) in workflow.lines().enumerate() {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }
    if in_run {
      if indent <= run_indent {
        in_run = false;
      } else {
        assert!(!line.contains("${{"), "release.yml:{} interpolates expression inside run: {trimmed}", idx + 1);
      }
    }
    if !in_run && let Some(after) = trimmed.strip_prefix("run:") {
      let after = after.trim();
      if after == "|" || after == ">" || after == "|-" || after == ">-" {
        in_run = true;
        run_indent = indent;
      } else {
        assert!(!after.contains("${{"), "release.yml:{} inline run interpolates expression: {trimmed}", idx + 1);
      }
    }
  }

  // 3. scripts/install.sh parity & hardening.
  assert!(install_sh.starts_with("#!/bin/sh\n"));
  assert!(install_sh.contains("set -eu"));
  assert!(install_sh.contains("umask 077"));
  assert!(install_sh.contains("REPO=\"Xpt0xZv/kvor\""));
  assert!(install_sh.contains("ARCHIVE=\"kvor-${TAG}-${TARGET}.tar.gz\""));
  assert!(install_sh.contains("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$"));
  assert!(install_sh.contains("--proto '=https' --tlsv1.2 --proto-redir '=https'"));
  assert!(install_sh.contains("SHA256SUMS"));
  assert!(install_sh.contains("trap cleanup EXIT HUP INT TERM"));
  assert!(install_sh.contains("tar -tvzf \"${archive}\" > \"${verbose_listing}\""));
  assert!(install_sh.contains("[ \"${v_count}\" = \"${l_count}\" ]"));
  assert!(install_sh.contains("-*|d*) ;;"));
  assert!(install_sh.contains("*\" -> \"*|*\" link to \"*)"));
  assert!(install_sh.contains("INSTALL_DIR_CLEAN=\"${INSTALL_DIR%/}\""));
  assert!(install_sh.contains("if [ -L \"${DEST}\" ]; then"));
  assert!(install_sh.contains("STAGED=\"$(mktemp \"${INSTALL_DIR_CLEAN}/.kvor.tmp.XXXXXX\")\""));
  assert!(!install_sh.contains("eval "));
  let sh_verify = install_sh.find("SHA-256 verification failed").ok_or("missing sh sha check")?;
  let sh_audit = install_sh.find("audit_archive_entries \"${ARCHIVE_PATH}\"").ok_or("missing sh audit")?;
  let sh_extract = install_sh.find("tar -xzf \"${ARCHIVE_PATH}\"").ok_or("missing sh extract")?;
  assert!(sh_verify < sh_audit && sh_audit < sh_extract, "install.sh must verify SHA-256 then audit before extracting");
  assert!(install_sh.contains("\"${EXTRACT_DIR}\"/*/kvor"));

  // 4. scripts/install.ps1 parity & hardening.
  assert!(install_ps1.contains("Set-StrictMode -Version Latest"));
  assert!(install_ps1.contains("$ErrorActionPreference = 'Stop'"));
  assert!(install_ps1.contains("[Net.SecurityProtocolType]::Tls12"));
  assert!(install_ps1.contains("$Repo = 'Xpt0xZv/kvor'"));
  assert!(install_ps1.contains("$Archive = \"kvor-$Tag-$Target.zip\""));
  assert!(install_ps1.contains("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$"));
  assert!(install_ps1.contains("$PathValue -notmatch '^[A-Za-z]:\\\\'"));
  assert!(install_ps1.contains("$ProgressPreference = 'SilentlyContinue'"));
  assert!(install_ps1.contains("$ProgressPreference = $prevProgress"));
  assert!(install_ps1.contains("$req.AllowAutoRedirect = $false"));
  assert!(install_ps1.contains("$maxRedirects = 5"));
  assert!(install_ps1.contains("$maxBytes = 262144000L"));
  assert!(install_ps1.contains("if ($nextUri.Scheme -ne 'https')"));
  assert!(install_ps1.contains("[System.IO.FileMode]::CreateNew"));
  assert!(!install_ps1.contains("Invoke-WebRequest"));
  assert!(install_ps1.contains("Assert-NotReparsePoint -PathValue $Dest"));
  assert!(install_ps1.contains("[System.Guid]::NewGuid().ToString('N')"));
  assert!(install_ps1.contains("[switch]$AddToPath"));
  assert!(install_ps1.contains("SHA256SUMS"));
  assert!(!install_ps1.contains("Invoke-Expression"));
  assert!(!install_ps1.contains("iex "));
  let ps_verify = install_ps1.find("SHA-256 verification failed").ok_or("missing ps1 sha check")?;
  let ps_extract = install_ps1.find("ExtractToFile(").ok_or("missing ps1 extract")?;
  assert!(ps_verify < ps_extract, "install.ps1 must verify SHA-256 before extracting");
  assert!(install_ps1.contains("if ($depth -gt 2)"));
  assert!(install_ps1.contains("$leaf -eq 'kvor.exe'"));

  // 5. Verify scripts/install.ps1 parses cleanly under Windows PowerShell and Test-CleanInstallDir enforces drive-letter root.
  #[cfg(windows)]
  {
    let script_path = root.join("scripts/install.ps1");
    let escaped = script_path.display().to_string().replace('\'', "''");
    let parse_cmd = format!(
      "$tokens = $null; $errors = $null; $ast = [System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$tokens, [ref]$errors); if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}; $fn = $ast.Find({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CleanInstallDir' }}, $true); if ($null -eq $fn) {{ Write-Error 'missing Test-CleanInstallDir'; exit 1 }}; . ([ScriptBlock]::Create($fn.Extent.Text)); Test-CleanInstallDir -PathValue 'C:\\kvor\\bin'; foreach ($bad in @('', 'C:rel', 'relative\\bin', '\\\\server\\share\\bin', '//server/share/bin', 'C:\\a\\..\\b', 'C:\\a\\.\\b', \"C:\\bad`nbin\")) {{ $threw = $false; try {{ Test-CleanInstallDir -PathValue $bad }} catch {{ $threw = $true }}; if (-not $threw) {{ Write-Error \"accepted bad InstallDir: $bad\"; exit 1 }} }}"
    );
    let out = Command::new("powershell")
      .args(["-NoProfile", "-NonInteractive", "-Command", &parse_cmd])
      .output()?;
    assert!(
      out.status.success(),
      "scripts/install.ps1 failed PowerShell parse/validation: stderr={}",
      String::from_utf8_lossy(&out.stderr)
    );
  }
  Ok(())
}

#[test]
fn target_triple_includes_musl_and_all_release_targets() {
  for s in [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
  ] {
    assert!(TargetTriple::parse(s).is_some(), "TargetTriple must parse {s}");
  }
}
