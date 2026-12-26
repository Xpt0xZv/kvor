#![forbid(unsafe_code)]
//! Phase 4 verified binary bootstrapper (`~/.kvor/bin`).

pub mod installer;
pub mod manifest;
pub mod store;
pub use kvor_hash as sha256;

pub use installer::{
  BatchInstallReport, CaEnvRejection, Fetcher, InstallOutcome, InstallResult, LocalDirFetcher,
  MAX_ARCHIVE_BYTES, MAX_BIN_BYTES, MAX_TAR_ENTRIES, MAX_TAR_LIST_BYTES,
  MAX_TAR_UNCOMPRESSED_BYTES, OsCurlFetcher, OsToolProbe, OsToolsReport, RemoveResult,
  SkippedArtifact, ToolEntry, ToolStatus, install_all, install_all_for_target, install_spec,
  install_tool, install_tool_for_target, list_tools, probe_os_tools, remove_tool, update_all,
  update_spec, update_tool, validate_ca_env_path,
};
pub use manifest::{
  ArchiveFormat, ArtifactSpec, LinuxLibc, MANIFEST, ManagedTool, TargetTriple, current_target,
  detect_linux_libc, lookup_artifact, lookup_artifact_for_target, lookup_current_artifact,
  parse_elf64_interp, validate_pinned_url,
};
pub use sha256::{Sha256, ct_eq_hex, sha256_bytes, sha256_file, to_hex};
pub use store::{
  InstalledRecord, KVOR_XDG_DIR, MAX_PROC_STATUS_BYTES, MAX_RECEIPT_BYTES, RECEIPT_FILE_NAME,
  RECEIPT_STORE_VERSION, ReceiptStore, ResolvedStateDir, default_kvor_dir, load_receipts,
  parse_proc_status_ids, resolve_kvor_dir, resolve_kvor_dir_with, resolve_kvor_dir_with_platform,
  save_receipts,
};

use std::fmt;
use std::io;

/// Unified error type for `kvor-registry` operations.
#[derive(Debug)]
pub enum RegistryError {
  HomeUnavailable,
  UnsupportedTarget,
  UnsupportedTargetLibc { tool: ManagedTool, target: &'static str },
  NotInstalled(ManagedTool),
  InvalidUrl(String),
  Store(String),
  Fetch(String),
  DigestMismatch { expected: String, actual: String },
  ArchiveAudit(String),
  UnsafePath(String),
  Io(io::Error),
}

impl fmt::Display for RegistryError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::HomeUnavailable => f.write_str("KVOR_HOME/HOME/USERPROFILE is unset or not a clean absolute path"),
      Self::UnsupportedTarget => f.write_str("unsupported host target for managed tool installation"),
      Self::UnsupportedTargetLibc { tool, target } => write!(
        f,
        "no verified `{target}` artifact pin for `{}` yet; install it via your system package manager on $PATH or pass `--target <triple>` if glibc compat (e.g. gcompat) is present",
        tool.bin_name()
      ),
      Self::NotInstalled(tool) => write!(f, "tool `{}` is not installed", tool.bin_name()),
      Self::InvalidUrl(msg) => write!(f, "invalid artifact URL: {msg}"),
      Self::Store(msg) => write!(f, "registry store error: {msg}"),
      Self::Fetch(msg) => write!(f, "download error: {msg}"),
      Self::DigestMismatch { expected, actual } => {
        write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
      }
      Self::ArchiveAudit(msg) => write!(f, "archive security audit failed: {msg}"),
      Self::UnsafePath(msg) => write!(f, "unsafe path rejected: {msg}"),
      Self::Io(err) => write!(f, "I/O error: {}", err.kind()),
    }
  }
}

impl std::error::Error for RegistryError {}

impl From<io::Error> for RegistryError {
  fn from(err: io::Error) -> Self {
    Self::Io(err)
  }
}

pub(crate) fn clean_term(s: &str) -> String {
  s.chars()
    .filter(|&c| {
      !matches!(
        c,
        '\x00'..='\x1F'
          | '\x7F'
          | '\u{0080}'..='\u{009F}'
          | '\u{202A}'..='\u{202E}'
          | '\u{2066}'..='\u{2069}'
          | '\u{200E}'
          | '\u{200F}'
          | '\u{061C}'
      )
    })
    .collect()
}
