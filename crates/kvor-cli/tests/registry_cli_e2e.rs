#![forbid(unsafe_code)]

use kvor_json::{JsonValue, parse_json_bytes};
use kvor_registry::{
  InstalledRecord, ManagedTool, RECEIPT_FILE_NAME, ReceiptStore, current_target,
  lookup_current_artifact, save_receipts, sha256_bytes, to_hex,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static CLI_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempHome(PathBuf);

impl TempHome {
  fn new(tag: &str) -> io::Result<Self> {
    let seq = CLI_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
      .join(format!("qa-cli-reg-{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(path.join("home"))?;
    Ok(Self(path))
  }

  fn home_dir(&self) -> PathBuf {
    self.0.join("home")
  }

  fn kvor_dir(&self) -> PathBuf {
    self.home_dir().join(".kvor")
  }
}

impl Drop for TempHome {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn run_kvor(home: &Path, args: &[&str]) -> io::Result<Output> {
  Command::new(env!("CARGO_BIN_EXE_kvor"))
    .args(args)
    .env("USERPROFILE", home)
    .env("HOME", home)
    .env("HTTPS_PROXY", "http://127.0.0.1:9")
    .env("HTTP_PROXY", "http://127.0.0.1:9")
    .env("PATH", "")
    .output()
}

fn make_dir_junction_or_symlink(target: &Path, link: &Path) -> bool {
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

#[test]
fn cli_list_empty_home_json_and_human_zero_network() -> TestResult {
  let tmp = TempHome::new("list-empty")?;
  let home = tmp.home_dir();

  let json_out = run_kvor(&home, &["list", "--json"])?;
  assert_eq!(json_out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&json_out.stderr));
  assert_eq!(json_out.stderr, b"");
  let doc = parse_json_bytes(&json_out.stdout)?;
  assert_eq!(doc.get("status").and_then(JsonValue::as_str), Some("ok"));
  let tools = doc.get("tools").and_then(JsonValue::as_array).ok_or("missing tools array")?;
  assert_eq!(tools.len(), ManagedTool::ALL.len());

  for (item, expected_tool) in tools.iter().zip(ManagedTool::ALL) {
    assert_eq!(item.get("tool").and_then(JsonValue::as_str), Some(expected_tool.bin_name()));
    assert_eq!(item.get("status").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(
      item.get("pinned_version").and_then(JsonValue::as_str),
      Some(expected_tool.pinned_version())
    );
    assert!(item.get("installed_version").is_some_and(JsonValue::is_null));
    assert!(item.get("target").is_some_and(JsonValue::is_null));
    assert!(item.get("executable").is_some_and(JsonValue::is_null));
    assert!(item.get("bin_sha256").is_some_and(JsonValue::is_null));
  }
  assert!(!tmp.kvor_dir().exists(), "`kvor list` must not create ~/.kvor");

  let human_out = run_kvor(&home, &["list"])?;
  assert_eq!(human_out.status.code(), Some(0));
  let human_txt = String::from_utf8(human_out.stdout)?;
  for tool in ManagedTool::ALL {
    assert!(human_txt.contains(tool.bin_name()), "missing {} in `{human_txt}`", tool.bin_name());
    assert!(human_txt.contains(tool.pinned_version()));
  }
  assert!(human_txt.contains("[missing"));

  let bad_out = run_kvor(&home, &["list", "ruff"])?;
  assert_eq!(bad_out.status.code(), Some(2));
  Ok(())
}

#[test]
fn cli_install_validation_exit_2_and_closed_proxy_fail_cleanly() -> TestResult {
  let tmp = TempHome::new("install-val")?;
  let home = tmp.home_dir();

  for bad_args in [
    &["install", "unknown-tool"][..],
    &["install", "rust-analyzer"],
    &["install", "gopls"],
    &["install"],
    &["install", "--all", "ruff"],
    &["install", "ruff", "ty"],
    &["install", "--bogus-flag"],
  ] {
    let out = run_kvor(&home, bad_args)?;
    assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:") && stderr.contains("USAGE:"), "stderr={stderr}");
    assert!(!tmp.kvor_dir().exists(), "{bad_args:?} must not create ~/.kvor");
  }

  // `kvor install tvek --json` against closed local HTTPS_PROXY fails cleanly without leaving staging/bin artifacts
  let fail_out = run_kvor(&home, &["install", "tvek", "--json"])?;
  assert_eq!(fail_out.status.code(), Some(2));
  let doc = parse_json_bytes(&fail_out.stdout)?;
  assert_eq!(doc.get("status").and_then(JsonValue::as_str), Some("error"));
  assert_eq!(doc.get("code").and_then(JsonValue::as_str), Some("fetch_error"));
  if tmp.kvor_dir().exists() {
    for entry in fs::read_dir(tmp.kvor_dir())? {
      let name = entry?.file_name();
      let name_s = name.to_string_lossy();
      assert!(!name_s.starts_with(".staging-"), "leaked staging dir: {name_s}");
    }
    assert!(!tmp.kvor_dir().join("bin").exists());
  }
  Ok(())
}

#[test]
fn cli_remove_when_not_installed_and_invalid_args() -> TestResult {
  let tmp = TempHome::new("remove-missing")?;
  let home = tmp.home_dir();

  let out = run_kvor(&home, &["remove", "tvek"])?;
  assert_eq!(out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&out.stderr));
  assert_eq!(String::from_utf8(out.stdout)?.trim(), "not installed: tvek");
  assert!(!tmp.kvor_dir().exists(), "`kvor remove` when absent must not create ~/.kvor");

  let json_out = run_kvor(&home, &["remove", "tvek", "--json"])?;
  assert_eq!(json_out.status.code(), Some(0));
  let doc = parse_json_bytes(&json_out.stdout)?;
  assert_eq!(doc.get("status").and_then(JsonValue::as_str), Some("ok"));
  assert_eq!(doc.get("tool").and_then(JsonValue::as_str), Some("tvek"));
  assert_eq!(doc.get("removed_binary").and_then(JsonValue::as_bool), Some(false));
  assert_eq!(doc.get("removed_receipt").and_then(JsonValue::as_bool), Some(false));
  assert!(!tmp.kvor_dir().exists());

  for bad_args in [&["remove"][..], &["remove", "unknown-tool"], &["remove", "--all"], &["remove", "ruff", "ty"]] {
    let bad = run_kvor(&home, bad_args)?;
    assert_eq!(bad.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
  }
  Ok(())
}

#[test]
fn cli_update_empty_home_zero_network_and_not_installed_error() -> TestResult {
  let tmp = TempHome::new("update-empty")?;
  let home = tmp.home_dir();

  let json_out = run_kvor(&home, &["update", "--json"])?;
  assert_eq!(json_out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&json_out.stderr));
  let doc = parse_json_bytes(&json_out.stdout)?;
  assert_eq!(doc.get("status").and_then(JsonValue::as_str), Some("ok"));
  let results = doc.get("results").and_then(JsonValue::as_array).ok_or("missing results")?;
  assert_eq!(results.len(), 0);
  assert!(!tmp.kvor_dir().exists());

  let human_out = run_kvor(&home, &["update"])?;
  assert_eq!(human_out.status.code(), Some(0));
  assert_eq!(String::from_utf8(human_out.stdout)?.trim(), "no managed tools installed");

  let one_out = run_kvor(&home, &["update", "tvek", "--json"])?;
  assert_eq!(one_out.status.code(), Some(2));
  let one_doc = parse_json_bytes(&one_out.stdout)?;
  assert_eq!(one_doc.get("status").and_then(JsonValue::as_str), Some("error"));
  assert_eq!(one_doc.get("code").and_then(JsonValue::as_str), Some("not_installed"));

  for bad_args in [&["update", "unknown-tool"][..], &["update", "gopls"], &["update", "ruff", "ty"]] {
    let bad = run_kvor(&home, bad_args)?;
    assert_eq!(bad.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
  }
  Ok(())
}

#[test]
fn cli_seeded_idempotent_install_update_remove_list_zero_network() -> TestResult {
  let Some(host_target) = current_target() else {
    return Ok(());
  };
  let tmp = TempHome::new("seeded-roundtrip")?;
  let home = tmp.home_dir();
  let kvor = tmp.kvor_dir();
  let tool = ManagedTool::Tvek;
  let spec = lookup_current_artifact(tool)?;

  let bin_dir = kvor.join("bin");
  fs::create_dir_all(&bin_dir)?;
  let bin_path = bin_dir.join(tool.exe_name());
  let bin_bytes = b"seeded-tvek-cli-e2e-payload";
  fs::write(&bin_path, bin_bytes)?;
  let bin_sha = to_hex(&sha256_bytes(bin_bytes));

  let mut store = ReceiptStore::default();
  store.tools.insert(
    tool,
    InstalledRecord {
      version: spec.version.into(),
      target: host_target.into(),
      archive_sha256: spec.sha256.into(),
      bin_sha256: bin_sha.clone(),
      installed_at: 1_700_000_000,
    },
  );
  save_receipts(&kvor, &store)?;

  // 1. list -> tvek installed
  let list1 = run_kvor(&home, &["list", "--json"])?;
  assert_eq!(list1.status.code(), Some(0));
  let list1_doc = parse_json_bytes(&list1.stdout)?;
  let tvek_entry = list1_doc
    .get("tools")
    .and_then(JsonValue::as_array)
    .and_then(|arr| arr.iter().find(|e| e.get("tool").and_then(JsonValue::as_str) == Some("tvek")))
    .ok_or("missing tvek in list")?;
  assert_eq!(tvek_entry.get("status").and_then(JsonValue::as_str), Some("installed"));
  assert_eq!(tvek_entry.get("bin_sha256").and_then(JsonValue::as_str), Some(bin_sha.as_str()));

  // 2. install tvek (without --force) -> idempotent up-to-date skip with zero network
  let inst = run_kvor(&home, &["install", "tvek", "--json"])?;
  assert_eq!(inst.status.code(), Some(0));
  let inst_doc = parse_json_bytes(&inst.stdout)?;
  let inst_res = inst_doc.get("results").and_then(JsonValue::as_array).ok_or("missing results")?;
  assert_eq!(inst_res.len(), 1);
  assert_eq!(inst_res[0].get("outcome").and_then(JsonValue::as_str), Some("up-to-date"));

  // 3. update -> updates only installed tools (tvek) -> up-to-date with zero network
  let upd = run_kvor(&home, &["update", "--json"])?;
  assert_eq!(upd.status.code(), Some(0));
  let upd_doc = parse_json_bytes(&upd.stdout)?;
  let upd_res = upd_doc.get("results").and_then(JsonValue::as_array).ok_or("missing results")?;
  assert_eq!(upd_res.len(), 1);
  assert_eq!(upd_res[0].get("tool").and_then(JsonValue::as_str), Some("tvek"));
  assert_eq!(upd_res[0].get("outcome").and_then(JsonValue::as_str), Some("up-to-date"));

  // 4. tamper binary -> list reports modified
  fs::write(&bin_path, b"tampered")?;
  let list_mod = parse_json_bytes(&run_kvor(&home, &["list", "--json"])?.stdout)?;
  let mod_status = list_mod
    .get("tools")
    .and_then(JsonValue::as_array)
    .and_then(|arr| arr.iter().find(|e| e.get("tool").and_then(JsonValue::as_str) == Some("tvek")))
    .and_then(|e| e.get("status"))
    .and_then(JsonValue::as_str);
  assert_eq!(mod_status, Some("modified"));

  // 5. remove tvek -> removed_binary & removed_receipt, list reports missing, update reports not_installed
  let rem = run_kvor(&home, &["remove", "tvek", "--json"])?;
  assert_eq!(rem.status.code(), Some(0));
  let rem_doc = parse_json_bytes(&rem.stdout)?;
  assert_eq!(rem_doc.get("removed_binary").and_then(JsonValue::as_bool), Some(true));
  assert_eq!(rem_doc.get("removed_receipt").and_then(JsonValue::as_bool), Some(true));
  assert!(!bin_path.exists());

  let list2 = parse_json_bytes(&run_kvor(&home, &["list", "--json"])?.stdout)?;
  let final_status = list2
    .get("tools")
    .and_then(JsonValue::as_array)
    .and_then(|arr| arr.iter().find(|e| e.get("tool").and_then(JsonValue::as_str) == Some("tvek")))
    .and_then(|e| e.get("status"))
    .and_then(JsonValue::as_str);
  assert_eq!(final_status, Some("missing"));

  let upd_after = run_kvor(&home, &["update", "tvek", "--json"])?;
  assert_eq!(upd_after.status.code(), Some(2));
  assert_eq!(parse_json_bytes(&upd_after.stdout)?.get("code").and_then(JsonValue::as_str), Some("not_installed"));
  Ok(())
}

#[test]
fn cli_fail_closed_on_corrupt_store_relative_home_and_symlink_dir() -> TestResult {
  let tmp = TempHome::new("fail-closed")?;
  let home = tmp.home_dir();
  let kvor = tmp.kvor_dir();

  // 1. Relative USERPROFILE/HOME -> home_unavailable
  let rel = Path::new("relative_home");
  for args in [&["list", "--json"][..], &["update", "--json"], &["remove", "tvek", "--json"], &["install", "tvek", "--json"]] {
    let out = run_kvor(rel, args)?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("home_unavailable"));
  }

  // 2. Corrupt installed.json -> store_error & bytes untouched
  fs::create_dir_all(&kvor)?;
  let receipt = kvor.join(RECEIPT_FILE_NAME);
  let bad_bytes = br#"{"version":2,"tools":{}}"#;
  fs::write(&receipt, bad_bytes)?;
  for args in [&["list", "--json"][..], &["update", "--json"], &["remove", "tvek", "--json"], &["install", "tvek", "--json"]] {
    let out = run_kvor(&home, args)?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("store_error"));
    assert_eq!(fs::read(&receipt)?, bad_bytes);
  }
  fs::remove_dir_all(&kvor)?;

  // 3. Symlinked / junctioned ~/.kvor -> unsafe_path
  let decoy = tmp.0.join("decoy");
  fs::create_dir_all(&decoy)?;
  if make_dir_junction_or_symlink(&decoy, &kvor) {
    for args in [&["list", "--json"][..], &["update", "--json"], &["remove", "tvek", "--json"], &["install", "tvek", "--json"]] {
      let out = run_kvor(&home, args)?;
      assert_eq!(out.status.code(), Some(2));
      assert_eq!(parse_json_bytes(&out.stdout)?.get("code").and_then(JsonValue::as_str), Some("unsafe_path"));
    }
  }
  Ok(())
}
