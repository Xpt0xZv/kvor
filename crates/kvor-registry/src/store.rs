#![forbid(unsafe_code)]
//! Fail-closed `~/.kvor/installed.json` receipt store and directory/file permission hardening.

use crate::RegistryError;
use crate::manifest::ManagedTool;
use crate::sha256::is_sha256_hex;
use kvor_json::{JsonValue, obj, parse_json_bytes, to_json_string};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Receipt file name inside `~/.kvor`.
pub const RECEIPT_FILE_NAME: &str = "installed.json";
/// Hard cap on `installed.json` size (`64 KiB`).
pub const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
/// Supported receipt schema version.
pub const RECEIPT_STORE_VERSION: u32 = 1;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Recorded installation state for a single managed tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledRecord {
  pub version: String,
  pub target: String,
  pub archive_sha256: String,
  pub bin_sha256: String,
  pub installed_at: u64,
}

/// Receipt store persisted at `~/.kvor/installed.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptStore {
  pub version: u32,
  pub tools: BTreeMap<ManagedTool, InstalledRecord>,
}

impl Default for ReceiptStore {
  fn default() -> Self {
    Self { version: RECEIPT_STORE_VERSION, tools: BTreeMap::new() }
  }
}

/// Returns `~/.kvor` when `USERPROFILE`/`HOME` is a clean absolute path.
#[must_use]
pub fn default_kvor_dir() -> Option<PathBuf> {
  let home = if cfg!(windows) {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
  } else {
    std::env::var_os("HOME")
  }?;
  let path = PathBuf::from(home);
  if path.as_os_str().is_empty()
    || !path.is_absolute()
    || path.components().any(|c| matches!(c, Component::CurDir | Component::ParentDir))
  {
    return None;
  }
  Some(path.join(".kvor"))
}

/// Loads and strictly validates `~/.kvor/installed.json`. Missing `~/.kvor` or `installed.json` yields an empty store.
///
/// # Errors
/// Returns [`RegistryError`] on symlinked directories/files, unsafe Unix permissions or ownership,
/// oversized files (`> 64 KiB`), or malformed/invalid receipt schemas.
pub fn load_receipts(kvor_dir: &Path) -> Result<ReceiptStore, RegistryError> {
  let home = home_parent(kvor_dir)?;
  if !verify_dir_hardened(kvor_dir, home, "~/.kvor")? {
    return Ok(ReceiptStore::default());
  }
  let _ = verify_dir_hardened(&kvor_dir.join("bin"), home, "~/.kvor/bin")?;

  let receipt_path = kvor_dir.join(RECEIPT_FILE_NAME);
  let link_meta = match fs::symlink_metadata(&receipt_path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ReceiptStore::default()),
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => {
      return Err(RegistryError::UnsafePath("installed.json is a symlink".into()));
    }
    Ok(m) if !m.is_file() => {
      return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
    }
    Ok(m) => m,
  };

  let file = File::open(&receipt_path)?;
  let open_meta = file.metadata()?;
  if !open_meta.is_file() {
    return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
  }
  verify_opened_file_hardened(home, &link_meta, &open_meta)?;

  let mut raw = Vec::new();
  file.take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut raw)?;
  if (raw.len() as u64) > MAX_RECEIPT_BYTES {
    return Err(RegistryError::Store(format!("installed.json exceeds {MAX_RECEIPT_BYTES} bytes")));
  }

  parse_receipts(&raw)
}

/// Atomically writes `store` to `~/.kvor/installed.json` (`0o700` dir, `0o600` temp + `sync_all` + `rename`).
///
/// # Errors
/// Returns [`RegistryError`] when `store` fails validation, directory hardening fails, or I/O fails.
pub fn save_receipts(kvor_dir: &Path, store: &ReceiptStore) -> Result<(), RegistryError> {
  validate_store(store)?;
  let body = serialize_receipts(store);
  if (body.len() + 1) as u64 > MAX_RECEIPT_BYTES {
    return Err(RegistryError::Store(format!("serialized installed.json exceeds {MAX_RECEIPT_BYTES} bytes")));
  }

  let home = home_parent(kvor_dir)?;
  ensure_private_dir(kvor_dir, home, "~/.kvor")?;

  let receipt_path = kvor_dir.join(RECEIPT_FILE_NAME);
  match fs::symlink_metadata(&receipt_path) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => return Err(e.into()),
    Ok(m) if m.file_type().is_symlink() => {
      return Err(RegistryError::UnsafePath("installed.json is a symlink".into()));
    }
    Ok(m) if !m.is_file() => {
      return Err(RegistryError::UnsafePath("installed.json is not a regular file".into()));
    }
    Ok(_) => {}
  }

  let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
  let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let temp_path = kvor_dir.join(format!("{RECEIPT_FILE_NAME}.{}.{nanos}.{seq}.tmp", std::process::id()));

  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }

  let write_res = opts.open(&temp_path).and_then(|mut file| {
    file.write_all(body.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
  });

  if let Err(err) = write_res.and_then(|()| rename_with_retry(&temp_path, &receipt_path)) {
    let _ = fs::remove_file(&temp_path);
    return Err(err.into());
  }

  Ok(())
}

pub(crate) fn home_parent(kvor_dir: &Path) -> Result<&Path, RegistryError> {
  if kvor_dir.as_os_str().is_empty() {
    return Err(RegistryError::HomeUnavailable);
  }
  kvor_dir.parent().ok_or(RegistryError::HomeUnavailable)
}

pub(crate) fn verify_dir_hardened(dir: &Path, home_dir: &Path, label: &str) -> Result<bool, RegistryError> {
  let meta = match fs::symlink_metadata(dir) {
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
    Err(e) => return Err(e.into()),
    Ok(m) => m,
  };
  if meta.file_type().is_symlink() {
    return Err(RegistryError::UnsafePath(format!("{label} is a symlink")));
  }
  if !meta.is_dir() {
    return Err(RegistryError::UnsafePath(format!("{label} is not a directory")));
  }
  verify_dir_unix(home_dir, &meta, label)?;
  Ok(true)
}

pub(crate) fn ensure_private_dir(dir: &Path, home_dir: &Path, label: &str) -> Result<(), RegistryError> {
  if !verify_dir_hardened(dir, home_dir, label)? {
    match create_private_dir(dir) {
      Ok(()) => {}
      Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
      Err(e) => return Err(e.into()),
    }
    if !verify_dir_hardened(dir, home_dir, label)? {
      return Err(RegistryError::UnsafePath(format!("{label} vanished after creation")));
    }
  }
  Ok(())
}

#[cfg(unix)]
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
  use std::os::unix::fs::DirBuilderExt;
  fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
  fs::DirBuilder::new().create(dir)
}

#[cfg(unix)]
fn verify_dir_unix(home_dir: &Path, dir_meta: &fs::Metadata, label: &str) -> Result<(), RegistryError> {
  use std::os::unix::fs::MetadataExt;
  if dir_meta.mode() & 0o022 != 0 {
    return Err(RegistryError::UnsafePath(format!("{label} is group/world-writable")));
  }
  let home_uid = fs::metadata(home_dir)?.uid();
  if dir_meta.uid() != home_uid {
    return Err(RegistryError::UnsafePath(format!("{label} is not owned by the home directory owner")));
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_dir_unix(_home_dir: &Path, _dir_meta: &fs::Metadata, _label: &str) -> Result<(), RegistryError> {
  Ok(())
}

#[cfg(unix)]
fn verify_opened_file_hardened(
  home_dir: &Path,
  link_meta: &fs::Metadata,
  open_meta: &fs::Metadata,
) -> Result<(), RegistryError> {
  use std::os::unix::fs::MetadataExt;
  if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
    return Err(RegistryError::UnsafePath("installed.json changed while opening".into()));
  }
  if open_meta.mode() & 0o022 != 0 {
    return Err(RegistryError::UnsafePath("installed.json is group/world-writable".into()));
  }
  let home_uid = fs::metadata(home_dir)?.uid();
  if open_meta.uid() != home_uid {
    return Err(RegistryError::UnsafePath("installed.json is not owned by the home directory owner".into()));
  }
  Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn verify_opened_file_hardened(
  _home_dir: &Path,
  _link_meta: &fs::Metadata,
  _open_meta: &fs::Metadata,
) -> Result<(), RegistryError> {
  Ok(())
}

pub(crate) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
  for attempt in 0..=5u8 {
    match fs::rename(from, to) {
      Ok(()) => return Ok(()),
      Err(e) if cfg!(windows) && attempt < 5 && is_windows_sharing_error(&e) => {
        thread::sleep(Duration::from_millis(15));
      }
      Err(e) => return Err(e),
    }
  }
  unreachable!("loop returns on final attempt")
}

fn is_windows_sharing_error(err: &io::Error) -> bool {
  matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

fn parse_receipts(raw: &[u8]) -> Result<ReceiptStore, RegistryError> {
  let doc = parse_json_bytes(raw).map_err(|_| RegistryError::Store("installed.json is not valid JSON".into()))?;
  let JsonValue::Object(top_fields) = &doc else {
    return Err(RegistryError::Store("installed.json top level must be an object".into()));
  };

  let mut version = None;
  let mut tools_val = None;
  for (key, val) in top_fields {
    match key.as_str() {
      "version" => {
        if version.is_some() {
          return Err(RegistryError::Store("duplicate `version` key".into()));
        }
        let v = val.as_u64().ok_or_else(|| RegistryError::Store("`version` must be an integer".into()))?;
        if v != u64::from(RECEIPT_STORE_VERSION) {
          return Err(RegistryError::Store(format!("unsupported receipt schema version {v}")));
        }
        version = Some(RECEIPT_STORE_VERSION);
      }
      "tools" => {
        if tools_val.is_some() {
          return Err(RegistryError::Store("duplicate `tools` key".into()));
        }
        tools_val = Some(val);
      }
      other => {
        return Err(RegistryError::Store(format!("unexpected top-level key `{other}`")));
      }
    }
  }

  let version = version.ok_or_else(|| RegistryError::Store("missing `version`".into()))?;
  let Some(JsonValue::Object(entries)) = tools_val else {
    return Err(RegistryError::Store("`tools` must be an object".into()));
  };

  let mut tools = BTreeMap::new();
  for (tool_name, entry_val) in entries {
    let tool = ManagedTool::parse(tool_name)
      .ok_or_else(|| RegistryError::Store(format!("unknown managed tool `{tool_name}`")))?;
    if tools.contains_key(&tool) {
      return Err(RegistryError::Store(format!("duplicate tool entry `{tool_name}`")));
    }
    let rec = parse_record(entry_val)?;
    tools.insert(tool, rec);
  }

  Ok(ReceiptStore { version, tools })
}

fn parse_record(val: &JsonValue) -> Result<InstalledRecord, RegistryError> {
  let JsonValue::Object(fields) = val else {
    return Err(RegistryError::Store("tool receipt must be an object".into()));
  };

  let mut version = None;
  let mut target = None;
  let mut archive_sha256 = None;
  let mut bin_sha256 = None;
  let mut installed_at = None;

  for (k, v) in fields {
    match k.as_str() {
      "version" => {
        if version.is_some() {
          return Err(RegistryError::Store("duplicate `version` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`version` must be a string".into()))?;
        validate_token_field(s, "version")?;
        version = Some(s.to_owned());
      }
      "target" => {
        if target.is_some() {
          return Err(RegistryError::Store("duplicate `target` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`target` must be a string".into()))?;
        validate_token_field(s, "target")?;
        target = Some(s.to_owned());
      }
      "archive_sha256" => {
        if archive_sha256.is_some() {
          return Err(RegistryError::Store("duplicate `archive_sha256` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`archive_sha256` must be a string".into()))?;
        if !is_sha256_hex(s) {
          return Err(RegistryError::Store("invalid `archive_sha256` hex digest".into()));
        }
        archive_sha256 = Some(s.to_owned());
      }
      "bin_sha256" => {
        if bin_sha256.is_some() {
          return Err(RegistryError::Store("duplicate `bin_sha256` field".into()));
        }
        let s = v.as_str().ok_or_else(|| RegistryError::Store("`bin_sha256` must be a string".into()))?;
        if !is_sha256_hex(s) {
          return Err(RegistryError::Store("invalid `bin_sha256` hex digest".into()));
        }
        bin_sha256 = Some(s.to_owned());
      }
      "installed_at" => {
        if installed_at.is_some() {
          return Err(RegistryError::Store("duplicate `installed_at` field".into()));
        }
        let ts = v.as_u64().ok_or_else(|| RegistryError::Store("`installed_at` must be an unsigned integer".into()))?;
        installed_at = Some(ts);
      }
      other => return Err(RegistryError::Store(format!("unexpected receipt field `{other}`"))),
    }
  }

  Ok(InstalledRecord {
    version: version.ok_or_else(|| RegistryError::Store("missing `version`".into()))?,
    target: target.ok_or_else(|| RegistryError::Store("missing `target`".into()))?,
    archive_sha256: archive_sha256.ok_or_else(|| RegistryError::Store("missing `archive_sha256`".into()))?,
    bin_sha256: bin_sha256.ok_or_else(|| RegistryError::Store("missing `bin_sha256`".into()))?,
    installed_at: installed_at.ok_or_else(|| RegistryError::Store("missing `installed_at`".into()))?,
  })
}

fn validate_store(store: &ReceiptStore) -> Result<(), RegistryError> {
  if store.version != RECEIPT_STORE_VERSION {
    return Err(RegistryError::Store(format!("unsupported receipt schema version {}", store.version)));
  }
  for rec in store.tools.values() {
    validate_token_field(&rec.version, "version")?;
    validate_token_field(&rec.target, "target")?;
    if !is_sha256_hex(&rec.archive_sha256) {
      return Err(RegistryError::Store("invalid `archive_sha256` hex digest".into()));
    }
    if !is_sha256_hex(&rec.bin_sha256) {
      return Err(RegistryError::Store("invalid `bin_sha256` hex digest".into()));
    }
  }
  Ok(())
}

fn validate_token_field(s: &str, name: &str) -> Result<(), RegistryError> {
  if s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_graphic()) {
    return Err(RegistryError::Store(format!("invalid `{name}` field")));
  }
  Ok(())
}

fn serialize_receipts(store: &ReceiptStore) -> String {
  let tool_entries = store.tools.iter().map(|(tool, rec)| {
    (
      tool.bin_name(),
      obj([
        ("version", rec.version.as_str().into()),
        ("target", rec.target.as_str().into()),
        ("archive_sha256", rec.archive_sha256.as_str().into()),
        ("bin_sha256", rec.bin_sha256.as_str().into()),
        ("installed_at", JsonValue::from(rec.installed_at)),
      ]),
    )
  });

  to_json_string(&obj([
    ("version", JsonValue::from(store.version)),
    ("tools", obj(tool_entries)),
  ]))
}

#[cfg(test)]
mod tests {
  use super::*;

  struct TempHome(PathBuf);
  impl TempHome {
    fn new(tag: &str) -> io::Result<Self> {
      let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
      let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
      let root = std::env::temp_dir().join(format!("kvor-reg-store-{tag}-{}-{nanos}-{seq}", std::process::id()));
      fs::create_dir_all(root.join("home"))?;
      Ok(Self(root))
    }
    fn kvor_dir(&self) -> PathBuf {
      self.0.join("home").join(".kvor")
    }
  }
  impl Drop for TempHome {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  #[test]
  fn missing_store_loads_empty_and_roundtrips_atomically() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("roundtrip")?;
    let kvor = tmp.kvor_dir();
    assert_eq!(load_receipts(&kvor)?, ReceiptStore::default());

    let mut store = ReceiptStore::default();
    store.tools.insert(
      ManagedTool::Ruff,
      InstalledRecord {
        version: "0.17.7".into(),
        target: "x86_64-unknown-linux-gnu".into(),
        archive_sha256: "1dedddb9cf7cf14b1e15192a5b8fc916a0fcab9517ada3a1a861f9cbcdd3a3cf".into(),
        bin_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        installed_at: 1_700_000_000,
      },
    );
    save_receipts(&kvor, &store)?;
    let loaded = load_receipts(&kvor)?;
    assert_eq!(loaded, store);
    Ok(())
  }

  #[test]
  fn malformed_unknown_oversized_and_bad_version_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("failclosed")?;
    let kvor = tmp.kvor_dir();
    fs::create_dir_all(&kvor)?;
    let receipt = kvor.join(RECEIPT_FILE_NAME);

    for bad in [
      br"{not json".as_slice(),
      br#"{"version":2,"tools":{}}"#.as_slice(),
      br#"{"version":1,"version":1,"tools":{}}"#.as_slice(),
      br#"{"version":1,"tools":{},"extra":1}"#.as_slice(),
      br#"{"version":1,"tools":{"evil":{"version":"1.0","target":"x","archive_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","installed_at":1}}}"#.as_slice(),
      br#"{"version":1,"tools":{"ruff":{"version":"1.0","target":"x","archive_sha256":"badhex","bin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","installed_at":1}}}"#.as_slice(),
    ] {
      fs::write(&receipt, bad)?;
      assert!(load_receipts(&kvor).is_err());
    }

    fs::write(&receipt, vec![b' '; usize::try_from(MAX_RECEIPT_BYTES).unwrap_or(0) + 1])?;
    assert!(load_receipts(&kvor).is_err());
    Ok(())
  }

  #[cfg(windows)]
  #[test]
  fn windows_directory_junction_on_kvor_or_bin_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempHome::new("win-junction")?;
    let decoy = tmp.0.join("decoy");
    fs::create_dir_all(&decoy)?;
    let kvor = tmp.kvor_dir();

    let ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&kvor)
      .arg(&decoy)
      .output()
      .is_ok_and(|o| o.status.success());
    if ok {
      assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));
      let _ = fs::remove_dir(&kvor);
    }

    fs::create_dir_all(&kvor)?;
    let bin = kvor.join("bin");
    let bin_ok = std::process::Command::new("cmd")
      .args(["/C", "mklink", "/J"])
      .arg(&bin)
      .arg(&decoy)
      .output()
      .is_ok_and(|o| o.status.success());
    if bin_ok {
      assert!(matches!(load_receipts(&kvor), Err(RegistryError::UnsafePath(_))));
    }
    Ok(())
  }

  #[cfg(unix)]
  #[test]
  fn unix_symlink_and_world_writable_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempHome::new("unix-perms")?;
    let kvor = tmp.kvor_dir();
    save_receipts(&kvor, &ReceiptStore::default())?;

    let receipt = kvor.join(RECEIPT_FILE_NAME);
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o666))?;
    assert!(load_receipts(&kvor).is_err());
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600))?;

    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o777))?;
    assert!(load_receipts(&kvor).is_err());
    fs::set_permissions(&kvor, fs::Permissions::from_mode(0o700))?;

    let target = tmp.0.join("decoy");
    fs::write(&target, b"{}")?;
    fs::remove_file(&receipt)?;
    std::os::unix::fs::symlink(&target, &receipt)?;
    assert!(load_receipts(&kvor).is_err());
    Ok(())
  }
}
