#![forbid(unsafe_code)]
//! Compiled-in pinned tool manifest, target detection, and strict HTTPS URL validation.

use crate::RegistryError;
use crate::sha256::is_sha256_hex;

/// Closed set of tools managed by `kvor install` / `kvor update`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManagedTool {
  Tvek,
  Svol,
  Ruff,
  Ty,
  Biome,
  Taplo,
}

impl ManagedTool {
  /// All managed tools in canonical display order.
  pub const ALL: [Self; 6] = [Self::Tvek, Self::Svol, Self::Ruff, Self::Ty, Self::Biome, Self::Taplo];

  /// Parses a canonical tool name (`tvek`, `svol`, `ruff`, `ty`, `biome`, `taplo`).
  #[must_use]
  pub fn parse(name: &str) -> Option<Self> {
    match name {
      "tvek" => Some(Self::Tvek),
      "svol" => Some(Self::Svol),
      "ruff" => Some(Self::Ruff),
      "ty" => Some(Self::Ty),
      "biome" => Some(Self::Biome),
      "taplo" => Some(Self::Taplo),
      _ => None,
    }
  }

  /// Canonical tool binary name without platform executable suffix.
  #[must_use]
  pub const fn bin_name(self) -> &'static str {
    match self {
      Self::Tvek => "tvek",
      Self::Svol => "svol",
      Self::Ruff => "ruff",
      Self::Ty => "ty",
      Self::Biome => "biome",
      Self::Taplo => "taplo",
    }
  }

  /// Platform executable file name (appends `.exe` on Windows).
  #[must_use]
  pub const fn exe_name(self) -> &'static str {
    if cfg!(windows) {
      match self {
        Self::Tvek => "tvek.exe",
        Self::Svol => "svol.exe",
        Self::Ruff => "ruff.exe",
        Self::Ty => "ty.exe",
        Self::Biome => "biome.exe",
        Self::Taplo => "taplo.exe",
      }
    } else {
      self.bin_name()
    }
  }

  /// Pinned upstream version compiled into this build.
  #[must_use]
  pub const fn pinned_version(self) -> &'static str {
    match self {
      Self::Tvek => "0.1.6",
      Self::Svol => "0.1.0",
      Self::Ruff => "0.17.7",
      Self::Ty => "1.4.0",
      Self::Biome => "2.6.11",
      Self::Taplo => "0.10.0",
    }
  }
}

/// Supported release archive container formats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
  TarGz,
  Zip,
  RawBinary,
  Gzip,
}

/// Exact pinned artifact coordinates and cryptographic digest.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArtifactSpec {
  pub tool: ManagedTool,
  pub version: &'static str,
  pub target: &'static str,
  pub format: ArchiveFormat,
  pub url: &'static str,
  pub sha256: &'static str,
}

/// Compiled-in pinned manifest for all 6 managed tools across 6 targets.
pub const MANIFEST: [ArtifactSpec; 36] = [
  // tvek 0.1.6
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-aarch64-apple-darwin.tar.gz",
    sha256: "9e2b9f9c065602beccda0261973c840a7d47e95dd6ae188620631883769d2f19",
  },
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-x86_64-apple-darwin.tar.gz",
    sha256: "8ef687c342f11ddefd54a19a48dbd35f1c1cfc3710580069caa07911a33ab573",
  },
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-aarch64-unknown-linux-gnu.tar.gz",
    sha256: "2a96c68a6f0067ab0628d175320173cc0b13fb5fb098d0127d31ebdf3f4e89c6",
  },
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-x86_64-unknown-linux-gnu.tar.gz",
    sha256: "1af1067e7a2e61e492248b4274798e34b6acb334575b5e48147351bcb96becd4",
  },
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-x86_64-pc-windows-msvc.zip",
    sha256: "e48c62cb62376cc9c60e645fef915c12d2f775a3dd37d0a65d131e11e5a200ce",
  },
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-aarch64-pc-windows-msvc.zip",
    sha256: "a7941ffdd625309150316fcd931116d2a96387896700afb97ee323f7aafd4c8d",
  },
  // svol 0.1.0
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-aarch64-apple-darwin.tar.gz",
    sha256: "d0fee1123f29d5f03528f1f2e605d0b457147b76bbfdf0694f075879309bd2a2",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-x86_64-apple-darwin.tar.gz",
    sha256: "aeb69b003b039f5e803acf505acf4f81408c8801633a6b5686136f3d72edd8d7",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-aarch64-unknown-linux-gnu.tar.gz",
    sha256: "f0f15f03cc74ec7ca886a97371d11a7450575c7c273fb6d3eda3563b6a974864",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-x86_64-unknown-linux-gnu.tar.gz",
    sha256: "8f3f7ba17c9905788ee575f4f8ad023b705fe1db40d0ab4fcfffb3d31d6a8f70",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-x86_64-pc-windows-msvc.zip",
    sha256: "fa801f3d619e17cdb6c28832d8d2af101a4b16d39bd9904c85f35a6a4a2be9d5",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-aarch64-pc-windows-msvc.zip",
    sha256: "e537c817bc2f9b1ab9ff8a832ca663bd6c41f5cd7e0411a0ab5b9b93478ddbbc",
  },
  // ruff 0.17.7
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-aarch64-apple-darwin.tar.gz",
    sha256: "85eeaf4bebec0a151e030f923096612a2a4eb6b55c676a8842f407ad2fac5ccf",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-apple-darwin.tar.gz",
    sha256: "bc02f80afc48d0ff3d07c1eab066901f5119283eda815a315ac0c6cfbfb604a3",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-aarch64-unknown-linux-gnu.tar.gz",
    sha256: "e89128ab7eee13d3d641b40098146ad7d4171f70bbb11a358838dc019a9dede3",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-unknown-linux-gnu.tar.gz",
    sha256: "1dedddb9cf7cf14b1e15192a5b8fc916a0fcab9517ada3a1a861f9cbcdd3a3cf",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-pc-windows-msvc.zip",
    sha256: "e19951c2aaa3df1a94259d2f56e02e3e7eeffa4d275c094b559d1adf9dd0d7a1",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-aarch64-pc-windows-msvc.zip",
    sha256: "291b2b6f17d5e539e105bf617e9aa19a232b4df2eed7e0d9365a67a02bf3864f",
  },
  // ty 1.4.0
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-aarch64-apple-darwin.tar.gz",
    sha256: "da95ca55f223889a881a1626369d627649fb89295bef5e9116ee866011f7e316",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-x86_64-apple-darwin.tar.gz",
    sha256: "39d5c84b3e09f443fa3af7b2a5440d53169c40e13252fdbfd8fe8920031aad6b",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-aarch64-unknown-linux-gnu.tar.gz",
    sha256: "b2185a4dff24defd8e21841d9767ccf6692649afcaaa5cc363c363cf7912de17",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-x86_64-unknown-linux-gnu.tar.gz",
    sha256: "73f8cb4e670ea6467568dc3d2314b8180794b32fe8cfa61e983465df8598dc15",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-x86_64-pc-windows-msvc.zip",
    sha256: "978f7b9323fca20230151fd412d38a385222dc17c7c643552f6c8be4a583359f",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-aarch64-pc-windows-msvc.zip",
    sha256: "99171d1e1176c5ccca7e35e54f8af5697b8a8b9e38da467ab6bb5b09fef60a0e",
  },
  // biome 2.6.11
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-darwin-arm64",
    sha256: "d8242c51befc5685867cf6d103455e67a54a3de203f2287887806a95352f3f2b",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-darwin-x64",
    sha256: "5f0719892639cbc60736db80f904a17dfbe678ac8828400c2aa6f568cae2f8ed",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-arm64",
    sha256: "d79702c12ec362865d8865a0ab4932797bb337bf3ab71377180bd7a174a0057e",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64",
    sha256: "c94c3ec02725db5bbeef2904990238f0321e8ba7c6a9f98b94f294719b0d3173",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-win32-arm64.exe",
    sha256: "ff540c335813319ad8e1b6f060b29aada0868199ba3f2d4ccc8a0f348289a186",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-win32-x64.exe",
    sha256: "e9d5bfdb7fbcad553b1b3633b2001c6bba7d0c231c59618aaca8e749d3b7eb07",
  },
  // taplo 0.10.0
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "aarch64-apple-darwin",
    format: ArchiveFormat::Gzip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-darwin-aarch64.gz",
    sha256: "713734314c3e71894b9e77513c5349835eefbd52908445a0d73b0c7dc469347d",
  },
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "x86_64-apple-darwin",
    format: ArchiveFormat::Gzip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-darwin-x86_64.gz",
    sha256: "898122cde3a0b1cd1cbc2d52d3624f23338218c91b5ddb71518236a4c2c10ef2",
  },
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "aarch64-unknown-linux-gnu",
    format: ArchiveFormat::Gzip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-aarch64.gz",
    sha256: "033681d01eec8376c3fd38fa3703c79316f5e14bb013d859943b60a07bccdcc3",
  },
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "x86_64-unknown-linux-gnu",
    format: ArchiveFormat::Gzip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
    sha256: "8fe196b894ccf9072f98d4e1013a180306e17d244830b03986ee5e8eabeb6156",
  },
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "aarch64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-windows-aarch64.zip",
    sha256: "65a50c5d3b78f6014e6bc6d64eb6dc1d4992bc236589c9bb29e5609fc3454674",
  },
  ArtifactSpec {
    tool: ManagedTool::Taplo,
    version: "0.10.0",
    target: "x86_64-pc-windows-msvc",
    format: ArchiveFormat::Zip,
    url: "https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-windows-x86_64.zip",
    sha256: "1615eed140039bd58e7089109883b1c434de5d6de8f64a993e6e8c80ca57bdf9",
  },
];

/// Returns the supported host target triple for the current build, or `None` if unsupported.
#[must_use]
pub const fn current_target() -> Option<&'static str> {
  if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
    Some("aarch64-apple-darwin")
  } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
    Some("x86_64-apple-darwin")
  } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
    Some("aarch64-unknown-linux-gnu")
  } else if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
    Some("x86_64-unknown-linux-gnu")
  } else if cfg!(all(target_arch = "x86_64", target_os = "windows")) {
    Some("x86_64-pc-windows-msvc")
  } else if cfg!(all(target_arch = "aarch64", target_os = "windows")) {
    Some("aarch64-pc-windows-msvc")
  } else {
    None
  }
}

/// Looks up the pinned artifact for `(tool, target)`.
#[must_use]
pub fn lookup_artifact(tool: ManagedTool, target: &str) -> Option<&'static ArtifactSpec> {
  MANIFEST.iter().find(|spec| spec.tool == tool && spec.target == target)
}

/// Looks up the pinned artifact for `tool` on the current host target and validates its URL.
///
/// # Errors
/// Returns [`RegistryError::UnsupportedTarget`] on unsupported hosts or [`RegistryError::InvalidUrl`] on bad manifest URLs.
pub fn lookup_current_artifact(tool: ManagedTool) -> Result<&'static ArtifactSpec, RegistryError> {
  let target = current_target().ok_or(RegistryError::UnsupportedTarget)?;
  let spec = lookup_artifact(tool, target).ok_or(RegistryError::UnsupportedTarget)?;
  validate_pinned_url(spec.url)?;
  if !is_sha256_hex(spec.sha256) {
    return Err(RegistryError::Store("manifest entry has invalid sha256".into()));
  }
  Ok(spec)
}

/// Validates that `url` is a clean `https://github.com/...` artifact URL with no smuggling or traversal.
///
/// # Errors
/// Returns [`RegistryError::InvalidUrl`] if scheme, host, characters, query, fragment, or path segments are unsafe.
pub fn validate_pinned_url(url: &str) -> Result<(), RegistryError> {
  let Some(rest) = url.strip_prefix("https://") else {
    return Err(RegistryError::InvalidUrl("URL must use https://".into()));
  };
  if !url.bytes().all(|b| b.is_ascii_graphic()) {
    return Err(RegistryError::InvalidUrl("URL contains whitespace, control, or non-ASCII bytes".into()));
  }
  if url.contains('?') || url.contains('#') || url.contains('\\') {
    return Err(RegistryError::InvalidUrl("URL must not contain query, fragment, or backslash".into()));
  }
  let Some((authority, path)) = rest.split_once('/') else {
    return Err(RegistryError::InvalidUrl("URL must include an artifact path".into()));
  };
  if authority.contains('@') || authority.contains(':') || authority.contains('%') {
    return Err(RegistryError::InvalidUrl("URL must not contain userinfo, port override, or percent-encoding in authority".into()));
  }
  if !authority.eq_ignore_ascii_case("github.com") {
    return Err(RegistryError::InvalidUrl("URL host must strictly be github.com".into()));
  }
  if path.is_empty() || path.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
    return Err(RegistryError::InvalidUrl("URL contains empty, `.`, or `..` path segment".into()));
  }
  let bytes = path.as_bytes();
  let mut idx = 0usize;
  while idx < bytes.len() {
    if bytes[idx] == b'%' {
      if bytes.get(idx..idx + 3) != Some(b"%40") {
        return Err(RegistryError::InvalidUrl("URL contains disallowed percent-encoding".into()));
      }
      idx += 3;
      continue;
    }
    idx += 1;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn all_manifest_entries_are_valid_and_complete() -> Result<(), Box<dyn std::error::Error>> {
    let targets = [
      "aarch64-apple-darwin",
      "x86_64-apple-darwin",
      "aarch64-unknown-linux-gnu",
      "x86_64-unknown-linux-gnu",
      "x86_64-pc-windows-msvc",
      "aarch64-pc-windows-msvc",
    ];
    for tool in ManagedTool::ALL {
      for target in targets {
        let spec = lookup_artifact(tool, target).ok_or("missing manifest entry")?;
        assert!(validate_pinned_url(spec.url).is_ok(), "bad url: {}", spec.url);
        assert!(is_sha256_hex(spec.sha256), "bad sha256: {}", spec.sha256);
        assert_eq!(spec.version, tool.pinned_version());
      }
    }
    Ok(())
  }

  #[test]
  fn url_validator_rejects_smuggling_and_disallowed_hosts() {
    let bad_urls = [
      "http://github.com/org/repo/releases/download/v1/tool.tar.gz",
      "HTTPS://github.com/org/repo/releases/download/v1/tool.tar.gz",
      "https://evil.com/org/repo/releases/download/v1/tool.tar.gz",
      "https://github.com.evil.com/org/repo/releases/download/v1/tool.tar.gz",
      "https://raw.githubusercontent.com/org/repo/main/tool.tar.gz",
      "https://user@github.com/org/repo/releases/download/v1/tool.tar.gz",
      "https://user%40github.com/org/repo/releases/download/v1/tool.tar.gz",
      "https://github.com:443/org/repo/releases/download/v1/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/tool.tar.gz?x=1",
      "https://github.com/org/repo/releases/download/v1/tool.tar.gz#frag",
      "https://github.com/org/repo/../../evil.tar.gz",
      "https://github.com/org/repo/./evil.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%2e%2e/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%2f/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%2F/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%5c/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%00/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/%2540/tool.tar.gz",
      "https://github.com/org/repo/releases/download/v1/tool%4",
      "https://github.com/org/repo/releases/download/v1/tool%",
      "https://github.com/org/repo/releases/download/v1/tool.tar.gz ",
      "https://github.com/org/repo/releases/download/v1/tool\x00.tar.gz",
      "https://github.com/org/repo/releases/download/v1/tool\n.tar.gz",
      "https://github.com",
      "https://github.com/",
      "https://github.com/org//tool.tar.gz",
    ];
    for url in bad_urls {
      assert!(validate_pinned_url(url).is_err(), "accepted unsafe url: {url}");
    }
    assert!(validate_pinned_url("https://GitHub.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-unknown-linux-gnu.tar.gz").is_ok());
    assert!(validate_pinned_url("https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64").is_ok());
  }
}
