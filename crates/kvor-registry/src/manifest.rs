#![forbid(unsafe_code)]
//! Compiled-in pinned tool manifest, target detection, and strict HTTPS URL validation.

use crate::RegistryError;
use crate::sha256::is_sha256_hex;
use std::io::{Cursor, Read, Seek, SeekFrom};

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

/// Compiled-in pinned manifest for all 6 managed tools across 6 core targets plus 9 verified musl targets.
pub const MANIFEST: [ArtifactSpec; 45] = [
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
  ArtifactSpec {
    tool: ManagedTool::Tvek,
    version: "0.1.6",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/tvek/releases/download/v0.1.6/tvek-x86_64-unknown-linux-musl.tar.gz",
    sha256: "477afc0bdac03941a4a0f5b9db840075eb6bcfe2ca3079dc0cc7f3174854e7a4",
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
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "aarch64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-aarch64-unknown-linux-musl.tar.gz",
    sha256: "674d2c6887e63ae3ca03a67b987242d65ea81b957473fc4242bdd341c03df111",
  },
  ArtifactSpec {
    tool: ManagedTool::Svol,
    version: "0.1.0",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/Xpt0xZv/svol/releases/download/v0.1.0/svol-v0.1.0-x86_64-unknown-linux-musl.tar.gz",
    sha256: "a2359c3d868386c2d13fabb3ee0f6ed802dba91af2d08377e7e99910ca1ac7d1",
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
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "aarch64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-aarch64-unknown-linux-musl.tar.gz",
    sha256: "884bfa9e9b31a667ae92354a9ed8726db026202dd7e4acc8796c705c288793e9",
  },
  ArtifactSpec {
    tool: ManagedTool::Ruff,
    version: "0.17.7",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-unknown-linux-musl.tar.gz",
    sha256: "f1be1196d663ca7cb4809fdb9fa1739987e6b4bde5a34b3b699d489199cdc212",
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
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "aarch64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-aarch64-unknown-linux-musl.tar.gz",
    sha256: "ed89cfcc99dad10d147f4c5213232ceff1a8a4add2186dbde65ff560a16f27ac",
  },
  ArtifactSpec {
    tool: ManagedTool::Ty,
    version: "1.4.0",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::TarGz,
    url: "https://github.com/astral-sh/ty/releases/download/1.4.0/ty-x86_64-unknown-linux-musl.tar.gz",
    sha256: "80ec879076c2c97f33c19f22600ea3a60bc9bf631703beb4d17bfbb8fea7cb01",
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
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "aarch64-unknown-linux-musl",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-arm64-musl",
    sha256: "05e787e03ae6fab32f20da72cecfd46f9791ae5794358e7aafd2c3af8c21a770",
  },
  ArtifactSpec {
    tool: ManagedTool::Biome,
    version: "2.6.11",
    target: "x86_64-unknown-linux-musl",
    format: ArchiveFormat::RawBinary,
    url: "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.11/biome-linux-x64-musl",
    sha256: "79a2aa4263eaea099f36d54718476eb419aea23baffc3b9bbcad157497c8a893",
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

/// Detected Linux C library ABI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxLibc {
  Glibc,
  Musl,
  Unknown,
}

/// Closed set of recognized platform target triples.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TargetTriple {
  Aarch64AppleDarwin,
  X86_64AppleDarwin,
  Aarch64UnknownLinuxGnu,
  X86_64UnknownLinuxGnu,
  Aarch64UnknownLinuxMusl,
  X86_64UnknownLinuxMusl,
  X86_64PcWindowsMsvc,
  Aarch64PcWindowsMsvc,
}

impl TargetTriple {
  /// All recognized target triples.
  pub const ALL: [Self; 8] = [
    Self::Aarch64AppleDarwin,
    Self::X86_64AppleDarwin,
    Self::Aarch64UnknownLinuxGnu,
    Self::X86_64UnknownLinuxGnu,
    Self::Aarch64UnknownLinuxMusl,
    Self::X86_64UnknownLinuxMusl,
    Self::X86_64PcWindowsMsvc,
    Self::Aarch64PcWindowsMsvc,
  ];

  /// Parses an exact known target triple string.
  #[must_use]
  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "aarch64-apple-darwin" => Some(Self::Aarch64AppleDarwin),
      "x86_64-apple-darwin" => Some(Self::X86_64AppleDarwin),
      "aarch64-unknown-linux-gnu" => Some(Self::Aarch64UnknownLinuxGnu),
      "x86_64-unknown-linux-gnu" => Some(Self::X86_64UnknownLinuxGnu),
      "aarch64-unknown-linux-musl" => Some(Self::Aarch64UnknownLinuxMusl),
      "x86_64-unknown-linux-musl" => Some(Self::X86_64UnknownLinuxMusl),
      "x86_64-pc-windows-msvc" => Some(Self::X86_64PcWindowsMsvc),
      "aarch64-pc-windows-msvc" => Some(Self::Aarch64PcWindowsMsvc),
      _ => None,
    }
  }

  /// Canonical Rust target triple string.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Aarch64AppleDarwin => "aarch64-apple-darwin",
      Self::X86_64AppleDarwin => "x86_64-apple-darwin",
      Self::Aarch64UnknownLinuxGnu => "aarch64-unknown-linux-gnu",
      Self::X86_64UnknownLinuxGnu => "x86_64-unknown-linux-gnu",
      Self::Aarch64UnknownLinuxMusl => "aarch64-unknown-linux-musl",
      Self::X86_64UnknownLinuxMusl => "x86_64-unknown-linux-musl",
      Self::X86_64PcWindowsMsvc => "x86_64-pc-windows-msvc",
      Self::Aarch64PcWindowsMsvc => "aarch64-pc-windows-msvc",
    }
  }

  /// Returns `true` for Linux musl target triples.
  #[must_use]
  pub const fn is_musl(self) -> bool {
    matches!(self, Self::Aarch64UnknownLinuxMusl | Self::X86_64UnknownLinuxMusl)
  }
}

const ELF64_HEADER_LEN: usize = 64;
const ELF64_PHDR_MIN_LEN: usize = 56;
const ELF64_MAX_PHDR_LEN: usize = 4096;
const ELF64_MAX_PHDRS: usize = 128;
const ELF64_MAX_INTERP_BYTES: usize = 256;
const PT_INTERP: u32 = 3;

/// Parses the `PT_INTERP` dynamic loader string from an ELF64 byte slice using pure safe Rust and bounded reads.
#[must_use]
pub fn parse_elf64_interp(bytes: &[u8]) -> Option<String> {
  read_elf64_interp(Cursor::new(bytes))
}

fn read_elf64_interp<R: Read + Seek>(mut reader: R) -> Option<String> {
  let mut hdr = [0u8; ELF64_HEADER_LEN];
  reader.read_exact(&mut hdr).ok()?;
  if hdr.get(0..4) != Some(b"\x7fELF") || hdr[4] != 2 {
    return None;
  }
  let is_le = match hdr[5] {
    1 => true,
    2 => false,
    _ => return None,
  };
  let e_phoff = read_u64(&hdr, 32, is_le)?;
  let e_phentsize = usize::from(read_u16(&hdr, 54, is_le)?);
  let e_phnum = usize::from(read_u16(&hdr, 56, is_le)?);
  if !(ELF64_PHDR_MIN_LEN..=ELF64_MAX_PHDR_LEN).contains(&e_phentsize) || e_phnum == 0 {
    return None;
  }
  let phnum = e_phnum.min(ELF64_MAX_PHDRS);
  let extra = e_phentsize - ELF64_PHDR_MIN_LEN;
  let table_len = u64::try_from(phnum.checked_mul(e_phentsize)?).ok()?;
  let _ = e_phoff.checked_add(table_len)?;
  reader.seek(SeekFrom::Start(e_phoff)).ok()?;
  let mut phdr = [0u8; ELF64_PHDR_MIN_LEN];
  let mut discard = [0u8; 256];
  for idx in 0..phnum {
    reader.read_exact(&mut phdr).ok()?;
    if read_u32(&phdr, 0, is_le)? == PT_INTERP {
      let p_offset = read_u64(&phdr, 8, is_le)?;
      let p_filesz = usize::try_from(read_u64(&phdr, 32, is_le)?).ok()?;
      if p_filesz == 0 || p_filesz > ELF64_MAX_INTERP_BYTES {
        return None;
      }
      // Validate offset + size does not overflow u64 before seeking.
      let _ = p_offset.checked_add(u64::try_from(p_filesz).ok()?)?;
      reader.seek(SeekFrom::Start(p_offset)).ok()?;
      let mut raw = [0u8; ELF64_MAX_INTERP_BYTES];
      let slice = raw.get_mut(..p_filesz)?;
      reader.read_exact(slice).ok()?;
      let nul_pos = slice.iter().position(|&b| b == 0)?;
      let trimmed = &slice[..nul_pos];
      if trimmed.is_empty() || trimmed.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return None;
      }
      return std::str::from_utf8(trimmed).ok().map(str::to_owned);
    }
    if extra > 0 && idx + 1 < phnum {
      let mut rem = extra;
      while rem > 0 {
        let take = rem.min(discard.len());
        reader.read_exact(&mut discard[..take]).ok()?;
        rem -= take;
      }
    }
  }
  None
}

fn read_u16(buf: &[u8], off: usize, is_le: bool) -> Option<u16> {
  let bytes: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
  Some(if is_le { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
}

fn read_u32(buf: &[u8], off: usize, is_le: bool) -> Option<u32> {
  let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
  Some(if is_le { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
}

fn read_u64(buf: &[u8], off: usize, is_le: bool) -> Option<u64> {
  let bytes: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
  Some(if is_le { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
}

#[cfg(any(target_os = "linux", test))]
fn classify_libc_from_interp(interp: &str) -> Option<LinuxLibc> {
  if interp.contains("ld-musl") {
    Some(LinuxLibc::Musl)
  } else if interp.contains("ld-linux") {
    Some(LinuxLibc::Glibc)
  } else {
    None
  }
}

/// Detects the active Linux C library (`glibc` vs `musl`) via `/proc/self/exe` ELF64 `PT_INTERP` and host loader probing.
#[must_use]
pub fn detect_linux_libc() -> LinuxLibc {
  #[cfg(not(target_os = "linux"))]
  {
    LinuxLibc::Unknown
  }
  #[cfg(target_os = "linux")]
  {
    if let Ok(file) = std::fs::File::open("/proc/self/exe")
      && let Some(interp) = read_elf64_interp(std::io::BufReader::with_capacity(4096, file))
      && let Some(libc) = classify_libc_from_interp(&interp)
    {
      return libc;
    }
    #[cfg(target_arch = "x86_64")]
    let glibc_loaders: &[&str] = &[
      "/lib64/ld-linux-x86-64.so.2",
      "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    ];
    #[cfg(target_arch = "aarch64")]
    let glibc_loaders: &[&str] = &[
      "/lib/ld-linux-aarch64.so.1",
      "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    ];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let glibc_loaders: &[&str] = &[];
    if glibc_loaders.iter().any(|p| std::fs::metadata(p).is_ok()) {
      return LinuxLibc::Glibc;
    }
    #[cfg(target_arch = "x86_64")]
    let musl_loaders: &[&str] = &["/lib/ld-musl-x86_64.so.1"];
    #[cfg(target_arch = "aarch64")]
    let musl_loaders: &[&str] = &["/lib/ld-musl-aarch64.so.1"];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let musl_loaders: &[&str] = &[];
    if musl_loaders.iter().any(|p| std::fs::metadata(p).is_ok()) {
      return LinuxLibc::Musl;
    }
    if cfg!(target_env = "musl") {
      LinuxLibc::Musl
    } else {
      LinuxLibc::Unknown
    }
  }
}

/// Returns the recognized host [`TargetTriple`] for the current platform and detected Linux libc.
#[must_use]
pub fn current_target_triple() -> Option<TargetTriple> {
  if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
    Some(TargetTriple::Aarch64AppleDarwin)
  } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
    Some(TargetTriple::X86_64AppleDarwin)
  } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
    if detect_linux_libc() == LinuxLibc::Musl {
      Some(TargetTriple::Aarch64UnknownLinuxMusl)
    } else {
      Some(TargetTriple::Aarch64UnknownLinuxGnu)
    }
  } else if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
    if detect_linux_libc() == LinuxLibc::Musl {
      Some(TargetTriple::X86_64UnknownLinuxMusl)
    } else {
      Some(TargetTriple::X86_64UnknownLinuxGnu)
    }
  } else if cfg!(all(target_arch = "x86_64", target_os = "windows")) {
    Some(TargetTriple::X86_64PcWindowsMsvc)
  } else if cfg!(all(target_arch = "aarch64", target_os = "windows")) {
    Some(TargetTriple::Aarch64PcWindowsMsvc)
  } else {
    None
  }
}

/// Returns the supported host target triple for the current build, or `None` if unsupported.
#[must_use]
pub fn current_target() -> Option<&'static str> {
  current_target_triple().map(TargetTriple::as_str)
}

/// Looks up the pinned artifact for `(tool, target)`.
#[must_use]
pub fn lookup_artifact(tool: ManagedTool, target: &str) -> Option<&'static ArtifactSpec> {
  MANIFEST.iter().find(|spec| spec.tool == tool && spec.target == target)
}

/// Looks up and validates the pinned artifact for `(tool, target)`.
///
/// # Errors
/// Returns [`RegistryError::UnsupportedTargetLibc`] when `target` is a musl triple with no verified pin yet,
/// [`RegistryError::UnsupportedTarget`] on other unsupported targets, or [`RegistryError::InvalidUrl`] on bad manifest URLs.
pub fn lookup_artifact_for_target(
  tool: ManagedTool,
  target: TargetTriple,
) -> Result<&'static ArtifactSpec, RegistryError> {
  let triple = target.as_str();
  let Some(spec) = lookup_artifact(tool, triple) else {
    if target.is_musl() {
      return Err(RegistryError::UnsupportedTargetLibc { tool, target: triple });
    }
    return Err(RegistryError::UnsupportedTarget);
  };
  validate_pinned_url(spec.url)?;
  if !is_sha256_hex(spec.sha256) {
    return Err(RegistryError::Store("manifest entry has invalid sha256".into()));
  }
  Ok(spec)
}

/// Looks up the pinned artifact for `tool` on the current host target and validates its URL.
///
/// # Errors
/// Returns [`RegistryError::UnsupportedTargetLibc`] on musl hosts without verified pins,
/// [`RegistryError::UnsupportedTarget`] on unsupported hosts, or [`RegistryError::InvalidUrl`] on bad manifest URLs.
pub fn lookup_current_artifact(tool: ManagedTool) -> Result<&'static ArtifactSpec, RegistryError> {
  let target = current_target_triple().ok_or(RegistryError::UnsupportedTarget)?;
  lookup_artifact_for_target(tool, target)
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

  fn build_elf64_with_interp(is_le: bool, interp: Option<&[u8]>) -> Vec<u8> {
    let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
      let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
      buf[off..off + 2].copy_from_slice(&bytes);
    };
    let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
      let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
      buf[off..off + 4].copy_from_slice(&bytes);
    };
    let put_u64 = |buf: &mut [u8], off: usize, v: u64| {
      let bytes = if is_le { v.to_le_bytes() } else { v.to_be_bytes() };
      buf[off..off + 8].copy_from_slice(&bytes);
    };
    let mut img = vec![0u8; ELF64_HEADER_LEN + ELF64_PHDR_MIN_LEN + interp.map_or(0, <[u8]>::len)];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = if is_le { 1 } else { 2 };
    put_u64(&mut img, 32, ELF64_HEADER_LEN as u64); // e_phoff
    put_u16(&mut img, 54, u16::try_from(ELF64_PHDR_MIN_LEN).unwrap_or(56)); // e_phentsize
    put_u16(&mut img, 56, 1); // e_phnum
    let ph_off = ELF64_HEADER_LEN;
    if let Some(interp_bytes) = interp {
      put_u32(&mut img, ph_off, PT_INTERP);
      put_u64(&mut img, ph_off + 8, (ELF64_HEADER_LEN + ELF64_PHDR_MIN_LEN) as u64);
      put_u64(&mut img, ph_off + 32, interp_bytes.len() as u64);
      img[ELF64_HEADER_LEN + ELF64_PHDR_MIN_LEN..].copy_from_slice(interp_bytes);
    } else {
      put_u32(&mut img, ph_off, 1); // PT_LOAD
    }
    img
  }

  #[test]
  fn elf64_interp_parser_handles_le_be_static_and_malformed_inputs() {
    let musl_le = build_elf64_with_interp(true, Some(b"/lib/ld-musl-x86_64.so.1\0"));
    assert_eq!(parse_elf64_interp(&musl_le).as_deref(), Some("/lib/ld-musl-x86_64.so.1"));
    assert_eq!(classify_libc_from_interp("/lib/ld-musl-x86_64.so.1"), Some(LinuxLibc::Musl));

    let glibc_be = build_elf64_with_interp(false, Some(b"/lib64/ld-linux-x86-64.so.2\0"));
    assert_eq!(parse_elf64_interp(&glibc_be).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
    assert_eq!(classify_libc_from_interp("/lib64/ld-linux-x86-64.so.2"), Some(LinuxLibc::Glibc));

    let static_elf = build_elf64_with_interp(true, None);
    assert_eq!(parse_elf64_interp(&static_elf), None);

    // Truncated / bad magic / ELF32 / overflowing e_phoff / overflowing p_offset / oversized interp
    assert_eq!(parse_elf64_interp(&[]), None);
    assert_eq!(parse_elf64_interp(b"\x7fELF"), None);
    let mut bad_magic = musl_le.clone();
    bad_magic[0] = b'X';
    assert_eq!(parse_elf64_interp(&bad_magic), None);
    let mut elf32 = musl_le.clone();
    elf32[4] = 1;
    assert_eq!(parse_elf64_interp(&elf32), None);
    let mut bad_phdr_off = musl_le.clone();
    bad_phdr_off[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(parse_elf64_interp(&bad_phdr_off), None);
    let mut bad_interp_off = musl_le.clone();
    bad_interp_off[ELF64_HEADER_LEN + 8..ELF64_HEADER_LEN + 16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(parse_elf64_interp(&bad_interp_off), None);
    let mut huge_interp = build_elf64_with_interp(true, Some(&[b'a'; 257]));
    huge_interp[ELF64_HEADER_LEN + 32..ELF64_HEADER_LEN + 40].copy_from_slice(&257u64.to_le_bytes());
    assert_eq!(parse_elf64_interp(&huge_interp), None);
    let no_nul = build_elf64_with_interp(true, Some(b"/lib/ld-musl-x86_64.so.1"));
    assert_eq!(parse_elf64_interp(&no_nul), None);
  }

  #[test]
  fn elf64_interp_reads_phdrs_sequentially_with_single_table_seek() {
    struct CountingCursor<'a> {
      inner: Cursor<&'a [u8]>,
      seeks: usize,
    }
    impl Read for CountingCursor<'_> {
      fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
      }
    }
    impl Seek for CountingCursor<'_> {
      fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.seeks += 1;
        self.inner.seek(pos)
      }
    }

    let phentsize = 88usize; // 56 + 32 extra bytes
    let phnum = 4usize;
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    let interp_off = ELF64_HEADER_LEN + phnum * phentsize;
    let mut img = vec![0u8; interp_off + interp.len()];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[32..40].copy_from_slice(&(ELF64_HEADER_LEN as u64).to_le_bytes());
    img[54..56].copy_from_slice(&(u16::try_from(phentsize).unwrap_or(88)).to_le_bytes());
    img[56..58].copy_from_slice(&(u16::try_from(phnum).unwrap_or(4)).to_le_bytes());
    // First 3 phdrs are PT_LOAD (1), 4th is PT_INTERP (3)
    for i in 0..3 {
      let off = ELF64_HEADER_LEN + i * phentsize;
      img[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
    }
    let last_off = ELF64_HEADER_LEN + 3 * phentsize;
    img[last_off..last_off + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
    img[last_off + 8..last_off + 16].copy_from_slice(&(interp_off as u64).to_le_bytes());
    img[last_off + 32..last_off + 40].copy_from_slice(&(interp.len() as u64).to_le_bytes());
    img[interp_off..].copy_from_slice(interp);

    let mut cur = CountingCursor { inner: Cursor::new(&img), seeks: 0 };
    assert_eq!(read_elf64_interp(&mut cur).as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
    assert_eq!(cur.seeks, 2, "expected 1 seek to e_phoff + 1 seek to p_offset");
  }

  #[test]
  fn target_triple_parse_and_musl_lookup_fail_closed() {
    for triple in TargetTriple::ALL {
      assert_eq!(TargetTriple::parse(triple.as_str()), Some(triple));
    }
    assert_eq!(TargetTriple::parse("x86_64-unknown-evil"), None);
    let pinned_musl = [
      (ManagedTool::Tvek, TargetTriple::X86_64UnknownLinuxMusl),
      (ManagedTool::Svol, TargetTriple::Aarch64UnknownLinuxMusl),
      (ManagedTool::Svol, TargetTriple::X86_64UnknownLinuxMusl),
      (ManagedTool::Ruff, TargetTriple::Aarch64UnknownLinuxMusl),
      (ManagedTool::Ruff, TargetTriple::X86_64UnknownLinuxMusl),
      (ManagedTool::Ty, TargetTriple::Aarch64UnknownLinuxMusl),
      (ManagedTool::Ty, TargetTriple::X86_64UnknownLinuxMusl),
      (ManagedTool::Biome, TargetTriple::Aarch64UnknownLinuxMusl),
      (ManagedTool::Biome, TargetTriple::X86_64UnknownLinuxMusl),
    ];
    for (tool, target) in pinned_musl {
      let spec = lookup_artifact_for_target(tool, target);
      assert!(spec.is_ok(), "expected verified musl pin for ({tool:?}, {target:?})");
    }
    assert!(matches!(
      lookup_artifact_for_target(ManagedTool::Tvek, TargetTriple::Aarch64UnknownLinuxMusl),
      Err(RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Tvek, target: "aarch64-unknown-linux-musl" })
    ));
    assert!(matches!(
      lookup_artifact_for_target(ManagedTool::Taplo, TargetTriple::X86_64UnknownLinuxMusl),
      Err(RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Taplo, target: "x86_64-unknown-linux-musl" })
    ));
    assert!(matches!(
      lookup_artifact_for_target(ManagedTool::Taplo, TargetTriple::Aarch64UnknownLinuxMusl),
      Err(RegistryError::UnsupportedTargetLibc { tool: ManagedTool::Taplo, target: "aarch64-unknown-linux-musl" })
    ));
    assert!(lookup_artifact_for_target(ManagedTool::Ruff, TargetTriple::X86_64UnknownLinuxGnu).is_ok());
  }
}
