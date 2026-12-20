#![forbid(unsafe_code)]

use kvor_json::{JsonValue, parse_json};
use kvor_registry::{
  ArchiveFormat, Fetcher, InstallOutcome, InstalledRecord, MANIFEST, ManagedTool, ReceiptStore,
  RegistryError, SkippedArtifact, TargetTriple, install_all_for_target, install_spec,
  install_tool_for_target, lookup_artifact, lookup_artifact_for_target, save_receipts,
  sha256_bytes, to_hex, validate_pinned_url,
};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Tmp(PathBuf);

impl Tmp {
  fn new(tag: &str) -> io::Result<Self> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
      "qa-adr0009-reg-{tag}-{}-{nanos}-{}",
      std::process::id(),
      SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("home"))?;
    Ok(Self(dir))
  }

  fn kvor_dir(&self) -> PathBuf {
    self.0.join("home").join(".kvor")
  }
}

impl Drop for Tmp {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

fn repo_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_lf(path: &Path) -> Result<String, io::Error> {
  Ok(fs::read_to_string(path)?.replace("\r\n", "\n"))
}

fn is_64_lower_hex(s: &str) -> bool {
  s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn extract_sha256_digest(image_ref: &str) -> Option<&str> {
  let (_, digest) = image_ref.split_once("@sha256:")?;
  is_64_lower_hex(digest).then_some(digest)
}

fn parse_workspace_version(cargo_toml: &str) -> Option<String> {
  let mut in_section = false;
  for line in cargo_toml.lines() {
    let t = line.trim();
    if t.starts_with('[') {
      in_section = t == "[workspace.package]";
      continue;
    }
    if in_section && let Some(rest) = t.strip_prefix("version") {
      let rest = rest.trim_start();
      if let Some(val) = rest.strip_prefix('=') {
        let val = val.trim();
        if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
          return Some(inner.to_owned());
        }
      }
    }
  }
  None
}

struct CountingFetcher {
  calls: Cell<usize>,
  payload: Option<Vec<u8>>,
}

impl CountingFetcher {
  fn fail() -> Self {
    Self { calls: Cell::new(0), payload: None }
  }

  fn with_payload(bytes: Vec<u8>) -> Self {
    Self { calls: Cell::new(0), payload: Some(bytes) }
  }
}

impl Fetcher for CountingFetcher {
  fn fetch(&self, _url: &str, dest: &Path) -> Result<(), RegistryError> {
    self.calls.set(self.calls.get() + 1);
    match &self.payload {
      Some(bytes) => {
        fs::write(dest, bytes)?;
        Ok(())
      }
      None => Err(RegistryError::Fetch("offline test fetcher invoked".into())),
    }
  }
}

fn seed_verified_tool(kvor_dir: &Path, store: &mut ReceiptStore, tool: ManagedTool, target: TargetTriple) -> TestResult {
  let spec = lookup_artifact_for_target(tool, target)?;
  let bin_dir = kvor_dir.join("bin");
  fs::create_dir_all(&bin_dir)?;
  let payload = format!("stub-{}-{}", tool.bin_name(), target.as_str());
  fs::write(bin_dir.join(tool.exe_name()), payload.as_bytes())?;
  store.tools.insert(
    tool,
    InstalledRecord {
      version: spec.version.to_owned(),
      target: spec.target.to_owned(),
      archive_sha256: spec.sha256.to_owned(),
      bin_sha256: to_hex(&sha256_bytes(payload.as_bytes())),
      installed_at: 1_700_000_000,
    },
  );
  Ok(())
}

#[test]
fn manifest_45_entries_and_9_musl_pins_invariants() -> TestResult {
  assert_eq!(MANIFEST.len(), 45, "expected 36 core + 9 musl manifest entries");

  let mut seen_pairs = BTreeSet::new();
  let mut musl_pairs = BTreeSet::new();
  for spec in &MANIFEST {
    assert!(
      seen_pairs.insert((spec.tool.bin_name(), spec.target)),
      "duplicate manifest entry for ({:?}, {})",
      spec.tool,
      spec.target
    );
    assert_eq!(spec.version, spec.tool.pinned_version(), "version drift for {:?}", spec.tool);
    validate_pinned_url(spec.url)?;
    assert!(is_64_lower_hex(spec.sha256), "non-64-lower-hex sha256 for {:?}/{}: {}", spec.tool, spec.target, spec.sha256);
    assert!(spec.url.starts_with("https://github.com/"), "non-github URL: {}", spec.url);
    assert!(TargetTriple::parse(spec.target).is_some(), "unrecognized target: {}", spec.target);
    if spec.target.ends_with("-musl") {
      musl_pairs.insert((spec.tool, spec.target));
    }
  }

  let expected_musl: [(ManagedTool, TargetTriple, ArchiveFormat); 9] = [
    (ManagedTool::Tvek, TargetTriple::X86_64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Svol, TargetTriple::X86_64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Svol, TargetTriple::Aarch64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Ruff, TargetTriple::X86_64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Ruff, TargetTriple::Aarch64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Ty, TargetTriple::X86_64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Ty, TargetTriple::Aarch64UnknownLinuxMusl, ArchiveFormat::TarGz),
    (ManagedTool::Biome, TargetTriple::X86_64UnknownLinuxMusl, ArchiveFormat::RawBinary),
    (ManagedTool::Biome, TargetTriple::Aarch64UnknownLinuxMusl, ArchiveFormat::RawBinary),
  ];
  assert_eq!(musl_pairs.len(), 9, "expected exactly 9 musl pins");
  for (tool, target, expected_fmt) in expected_musl {
    let spec = lookup_artifact_for_target(tool, target)?;
    assert_eq!(spec.format, expected_fmt, "unexpected format for ({tool:?}, {target:?})");
    assert!(musl_pairs.contains(&(tool, target.as_str())));
  }

  // Unpinned musl targets must never fall back to glibc or appear in MANIFEST.
  for (tool, target) in [
    (ManagedTool::Tvek, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::Aarch64UnknownLinuxMusl),
  ] {
    assert!(lookup_artifact(tool, target.as_str()).is_none(), "must remain unpinned: ({tool:?}, {target:?})");
    assert!(matches!(
      lookup_artifact_for_target(tool, target),
      Err(RegistryError::UnsupportedTargetLibc { tool: err_tool, target: err_target })
        if err_tool == tool && err_target == target.as_str()
    ));
  }
  Ok(())
}

#[test]
fn musl_single_install_fails_closed_and_batch_install_handles_partial_skips() -> TestResult {
  let tmp = Tmp::new("batch")?;
  let fetcher = CountingFetcher::fail();

  // 1. Single-tool install fails closed with UnsupportedTargetLibc and zero network fetches.
  for (tool, target) in [
    (ManagedTool::Tvek, TargetTriple::Aarch64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::X86_64UnknownLinuxMusl),
    (ManagedTool::Taplo, TargetTriple::Aarch64UnknownLinuxMusl),
  ] {
    let err = install_tool_for_target(&tmp.kvor_dir(), tool, target, false, &fetcher);
    assert!(matches!(
      err,
      Err(RegistryError::UnsupportedTargetLibc { tool: t, target: tgt })
        if t == tool && tgt == target.as_str()
    ));
    assert_eq!(fetcher.calls.get(), 0, "unpinned musl tool must never invoke fetcher");
  }

  // 2. aarch64-unknown-linux-musl batch: 4 pinned tools installed/verified (UpToDate), 2 skipped (tvek, taplo).
  let kvor_arm = tmp.0.join("arm").join(".kvor");
  let mut arm_store = ReceiptStore::default();
  for tool in [ManagedTool::Svol, ManagedTool::Ruff, ManagedTool::Ty, ManagedTool::Biome] {
    seed_verified_tool(&kvor_arm, &mut arm_store, tool, TargetTriple::Aarch64UnknownLinuxMusl)?;
  }
  save_receipts(&kvor_arm, &arm_store)?;

  let arm_report = install_all_for_target(&kvor_arm, TargetTriple::Aarch64UnknownLinuxMusl, false, &fetcher)?;
  assert_eq!(fetcher.calls.get(), 0);
  assert_eq!(
    arm_report.results.iter().map(|r| r.tool).collect::<Vec<_>>(),
    vec![ManagedTool::Svol, ManagedTool::Ruff, ManagedTool::Ty, ManagedTool::Biome]
  );
  for res in &arm_report.results {
    assert_eq!(res.outcome, InstallOutcome::UpToDate);
    assert_eq!(res.target, "aarch64-unknown-linux-musl");
    assert!(is_64_lower_hex(res.archive_sha256));
    assert!(is_64_lower_hex(&res.bin_sha256));
  }
  assert_eq!(
    arm_report.skipped,
    vec![
      SkippedArtifact {
        tool: ManagedTool::Tvek,
        target: "aarch64-unknown-linux-musl",
        reason: "unsupported_target_libc",
      },
      SkippedArtifact {
        tool: ManagedTool::Taplo,
        target: "aarch64-unknown-linux-musl",
        reason: "unsupported_target_libc",
      },
    ]
  );

  // 3. x86_64-unknown-linux-musl batch: 5 pinned tools verified, 1 skipped (taplo).
  let kvor_x64 = tmp.0.join("x64").join(".kvor");
  let mut x64_store = ReceiptStore::default();
  for tool in [ManagedTool::Tvek, ManagedTool::Svol, ManagedTool::Ruff, ManagedTool::Ty, ManagedTool::Biome] {
    seed_verified_tool(&kvor_x64, &mut x64_store, tool, TargetTriple::X86_64UnknownLinuxMusl)?;
  }
  save_receipts(&kvor_x64, &x64_store)?;

  let x64_report = install_all_for_target(&kvor_x64, TargetTriple::X86_64UnknownLinuxMusl, false, &fetcher)?;
  assert_eq!(fetcher.calls.get(), 0);
  assert_eq!(x64_report.results.len(), 5);
  assert_eq!(
    x64_report.skipped,
    vec![SkippedArtifact {
      tool: ManagedTool::Taplo,
      target: "x86_64-unknown-linux-musl",
      reason: "unsupported_target_libc",
    }]
  );

  // 4. Non-UnsupportedTargetLibc errors (fetch failure, digest mismatch, force=true) must NOT be skipped.
  let force_fetcher = CountingFetcher::fail();
  let force_err = install_all_for_target(&kvor_arm, TargetTriple::Aarch64UnknownLinuxMusl, true, &force_fetcher);
  assert!(matches!(force_err, Err(RegistryError::Fetch(_))));
  assert_eq!(force_fetcher.calls.get(), 1, "tvek skipped first, svol fetch fails closed immediately");

  let tampered_kvor = tmp.0.join("tampered").join(".kvor");
  let mut tampered_store = ReceiptStore::default();
  seed_verified_tool(&tampered_kvor, &mut tampered_store, ManagedTool::Svol, TargetTriple::Aarch64UnknownLinuxMusl)?;
  save_receipts(&tampered_kvor, &tampered_store)?;
  fs::write(tampered_kvor.join("bin").join(ManagedTool::Svol.exe_name()), b"tampered-bytes")?;
  let mismatch_fetcher = CountingFetcher::with_payload(b"wrong-archive".to_vec());
  let mismatch_err = install_all_for_target(&tampered_kvor, TargetTriple::Aarch64UnknownLinuxMusl, false, &mismatch_fetcher);
  assert!(matches!(mismatch_err, Err(RegistryError::DigestMismatch { .. })));
  assert_eq!(mismatch_fetcher.calls.get(), 1);

  // 5. Synthetic invalid musl spec still fails closed in install_spec.
  let bad_spec = kvor_registry::ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/v2.6.11/biome-linux-x64-musl",
    sha256: "not-a-valid-sha256",
  };
  assert!(matches!(
    install_spec(&tmp.kvor_dir(), &bad_spec, false, &fetcher),
    Err(RegistryError::Store(_))
  ));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn packaging_homebrew_and_scoop_match_release_workflow() -> TestResult {
  let root = repo_root();
  let cargo_toml = read_lf(&root.join("Cargo.toml"))?;
  let ws_ver = parse_workspace_version(&cargo_toml).ok_or("missing workspace.package.version")?;
  let release_yml = read_lf(&root.join(".github/workflows/release.yml"))?;
  let homebrew = read_lf(&root.join("packaging/homebrew/kvor.rb"))?;
  let scoop_raw = read_lf(&root.join("packaging/scoop/kvor.json"))?;

  // 1. Homebrew formula parity with release.yml archives.
  assert!(homebrew.contains(&format!("version \"{ws_ver}\"")));
  assert!(homebrew.contains("homepage \"https://github.com/Xpt0xZv/kvor\""));
  assert!(homebrew.contains("license any_of: [\"MIT\", \"Apache-2.0\"]"));
  assert!(homebrew.contains("bin.install \"kvor\""));
  assert!(homebrew.contains("test do"));
  for target in [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
  ] {
    let url = format!(
      "url \"https://github.com/Xpt0xZv/kvor/releases/download/v#{{version}}/kvor-v#{{version}}-{target}.tar.gz\""
    );
    assert!(homebrew.contains(&url), "homebrew missing aligned URL for {target}");
    assert!(
      homebrew.contains(&format!("REPLACE_WITH_SHA256_{}", target.to_ascii_uppercase().replace('-', "_"))),
      "homebrew missing SHA-256 placeholder for {target}"
    );
    assert!(
      release_yml.contains(&format!("\"kvor-${{RELEASE_TAG}}-{target}.tar.gz\"")),
      "release.yml missing {target}.tar.gz"
    );
  }

  // 2. Scoop manifest is valid RFC 8259 JSON and matches release.yml zip naming & extract_dir.
  let scoop = parse_json(&scoop_raw)?;
  assert_eq!(scoop.get("version").and_then(JsonValue::as_str), Some(ws_ver.as_str()));
  assert_eq!(scoop.get("homepage").and_then(JsonValue::as_str), Some("https://github.com/Xpt0xZv/kvor"));
  assert_eq!(scoop.get("license").and_then(JsonValue::as_str), Some("MIT|Apache-2.0"));
  assert_eq!(scoop.get("bin").and_then(JsonValue::as_str), Some("kvor.exe"));

  let arch = scoop.get("architecture").ok_or("scoop missing architecture")?;
  let autoupdate_arch = scoop
    .get("autoupdate")
    .and_then(|a| a.get("architecture"))
    .ok_or("scoop missing autoupdate.architecture")?;
  for (scoop_key, target) in [
    ("64bit", "x86_64-pc-windows-msvc"),
    ("arm64", "aarch64-pc-windows-msvc"),
  ] {
    let entry = arch.get(scoop_key).ok_or("scoop missing arch entry")?;
    let expected_stage = format!("kvor-v{ws_ver}-{target}");
    let expected_url = format!("https://github.com/Xpt0xZv/kvor/releases/download/v{ws_ver}/{expected_stage}.zip");
    assert_eq!(entry.get("url").and_then(JsonValue::as_str), Some(expected_url.as_str()));
    assert_eq!(entry.get("extract_dir").and_then(JsonValue::as_str), Some(expected_stage.as_str()));
    let placeholder = format!("REPLACE_WITH_SHA256_{}", target.to_ascii_uppercase().replace('-', "_"));
    assert_eq!(entry.get("hash").and_then(JsonValue::as_str), Some(placeholder.as_str()));

    let auto_entry = autoupdate_arch.get(scoop_key).ok_or("scoop missing autoupdate arch")?;
    assert_eq!(
      auto_entry.get("url").and_then(JsonValue::as_str),
      Some(format!("https://github.com/Xpt0xZv/kvor/releases/download/v$version/kvor-v$version-{target}.zip").as_str())
    );
    assert_eq!(
      auto_entry.get("extract_dir").and_then(JsonValue::as_str),
      Some(format!("kvor-v$version-{target}").as_str())
    );
    assert!(
      release_yml.contains(&format!("\"kvor-${{RELEASE_TAG}}-{target}.zip\"")),
      "release.yml missing {target}.zip"
    );
  }
  assert_eq!(
    scoop.get("autoupdate").and_then(|a| a.get("hash")).and_then(|h| h.get("url")).and_then(JsonValue::as_str),
    Some("https://github.com/Xpt0xZv/kvor/releases/download/v$version/SHA256SUMS")
  );
  assert!(release_yml.contains("STAGE_NAME=\"kvor-${RELEASE_TAG}-${TARGET}\""));
  assert!(release_yml.contains("$stageName = \"kvor-$($env:RELEASE_TAG)-$($env:TARGET)\""));
  Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn dockerfile_dockerignore_and_alpine_ci_hardening_parity() -> TestResult {
  let root = repo_root();
  let dockerfile = read_lf(&root.join("Dockerfile"))?;
  let dockerignore = read_lf(&root.join(".dockerignore"))?;
  let ci_yml = read_lf(&root.join(".github/workflows/ci.yml"))?;
  let cargo_lock = read_lf(&root.join("Cargo.lock"))?;

  // 0. Zero external crates in Cargo.lock.
  for line in cargo_lock.lines() {
    assert!(!line.trim_start().starts_with("source"), "external crate detected in Cargo.lock: {line}");
  }

  // 1. Dockerfile: multi-stage static musl build, digest-pinned FROMs, non-root USER, ENTRYPOINT, licenses.
  let from_lines: Vec<&str> = dockerfile.lines().map(str::trim).filter(|l| l.starts_with("FROM ")).collect();
  assert!(from_lines.len() >= 2, "Dockerfile must be multi-stage");
  let mut builder_digest: Option<&str> = None;
  for from in &from_lines {
    let image = from.split_whitespace().nth(1).ok_or("FROM missing image")?;
    let digest = extract_sha256_digest(image).ok_or("FROM image must be pinned to @sha256:<64-lower-hex>")?;
    if from.contains("AS builder") {
      assert!(image.contains("rust:") && image.contains("-alpine"), "builder must use rust alpine image");
      builder_digest = Some(digest);
    }
    if from.contains("AS runtime") {
      assert!(image.starts_with("alpine:"), "runtime must use alpine image");
    }
  }
  let builder_digest = builder_digest.ok_or("Dockerfile missing AS builder stage")?;

  assert!(dockerfile.contains("musl-dev"));
  assert!(dockerfile.contains("target-feature=+crt-static"));
  assert!(dockerfile.contains("--locked --offline"));
  assert!(dockerfile.contains("dynamically linked"));
  assert!(dockerfile.contains("LICENSE-MIT"));
  assert!(dockerfile.contains("LICENSE-APACHE"));
  assert!(dockerfile.contains("COPY --chown=root:root --chmod=0644 LICENSE-MIT LICENSE-APACHE /usr/share/licenses/kvor/"));
  assert!(dockerfile.contains("ENV HOME=/home/kvor"));
  assert!(dockerfile.contains("ENTRYPOINT [\"kvor\"]"));

  let user_lines: Vec<&str> = dockerfile.lines().map(str::trim).filter(|l| l.starts_with("USER ")).collect();
  assert_eq!(user_lines, vec!["USER 65532:65532"], "Dockerfile must run strictly as non-root 65532:65532");

  // Runtime apk add must NOT install GNU tar/gzip.
  let runtime_section = dockerfile.split("AS runtime").nth(1).ok_or("missing runtime stage")?;
  assert!(runtime_section.contains("apk add --no-cache ca-certificates curl;"));
  assert!(runtime_section.contains("*/busybox"));
  assert!(!runtime_section.contains("apk add --no-cache tar") && !runtime_section.contains("gzip;"));

  // .dockerignore: default deny + secret exclusions.
  assert!(dockerignore.lines().any(|l| l.trim() == "**"));
  for required in ["!Cargo.toml", "!Cargo.lock", "!LICENSE-MIT", "!LICENSE-APACHE", ".git", ".github", ".env", "**/*.pem", "**/*.key"] {
    assert!(dockerignore.lines().any(|l| l.trim() == required), ".dockerignore missing {required}");
  }

  // 2. ci.yml alpine-musl job: digest-pinned image matching Dockerfile, non-root, BusyBox tar, no GNU tar, SHA-pinned actions.
  assert!(ci_yml.contains("\npermissions: {}\n"));
  let alpine_section = ci_yml.split("\n  alpine-musl:\n").nth(1).ok_or("ci.yml missing alpine-musl job")?;
  assert!(alpine_section.contains("contents: read"));
  assert!(alpine_section.contains("persist-credentials: false"));
  let image_line = alpine_section
    .lines()
    .map(str::trim)
    .find(|l| l.starts_with("ALPINE_RUST_IMAGE:"))
    .ok_or("alpine-musl missing ALPINE_RUST_IMAGE")?;
  let ci_image = image_line.strip_prefix("ALPINE_RUST_IMAGE:").map(str::trim).ok_or("bad ALPINE_RUST_IMAGE")?;
  let ci_digest = extract_sha256_digest(ci_image).ok_or("ALPINE_RUST_IMAGE must be digest-pinned")?;
  assert_eq!(ci_digest, builder_digest, "ci.yml alpine-musl image digest must match Dockerfile builder digest");

  let apk_line = alpine_section
    .lines()
    .map(str::trim)
    .find(|l| l.starts_with("apk add "))
    .ok_or("alpine-musl missing apk add step")?;
  assert!(!apk_line.split_whitespace().any(|tok| tok == "tar" || tok == "gzip"), "alpine-musl must not install GNU tar/gzip: {apk_line}");
  assert!(alpine_section.contains("*/busybox"));
  assert!(alpine_section.contains("adduser -u 65532"));
  assert!(alpine_section.contains("su -s /bin/sh ci -c /tmp/run-tests.sh"));
  assert!(alpine_section.contains("cargo test --workspace --locked --offline"));

  // Every `uses:` in ci.yml must be pinned to 40-hex commit SHA, and no `${{` inside any `run:` block.
  for line in ci_yml.lines() {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("uses:") {
      let spec = rest.trim().split('#').next().unwrap_or("").trim();
      let (_, rev) = spec.split_once('@').ok_or("ci.yml uses missing @sha")?;
      assert!(rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()), "ci.yml action not SHA-pinned: {trimmed}");
    }
  }
  let mut in_run = false;
  let mut run_indent = 0usize;
  for (idx, line) in ci_yml.lines().enumerate() {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }
    if in_run {
      if indent <= run_indent {
        in_run = false;
      } else {
        assert!(!line.contains("${{"), "ci.yml:{} interpolates expression inside run: {trimmed}", idx + 1);
      }
    }
    if !in_run && let Some(after) = trimmed.strip_prefix("run:") {
      let after = after.trim();
      if matches!(after, "|" | ">" | "|-" | ">-") {
        in_run = true;
        run_indent = indent;
      } else {
        assert!(!after.contains("${{"), "ci.yml:{} inline run interpolates expression: {trimmed}", idx + 1);
      }
    }
  }
  Ok(())
}
