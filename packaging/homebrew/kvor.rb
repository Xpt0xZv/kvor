# Homebrew formula template for kvor.
# Replace REPLACE_WITH_SHA256_* with exact digests from the GitHub Release SHA256SUMS asset.
class Kvor < Formula
  desc "Zero-dependency multi-LSP multiplexer, verified tool registry, and stdio MCP server"
  homepage "https://github.com/Xpt0xZv/kvor"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/Xpt0xZv/kvor/releases/download/v#{version}/kvor-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/Xpt0xZv/kvor/releases/download/v#{version}/kvor-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Xpt0xZv/kvor/releases/download/v#{version}/kvor-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/Xpt0xZv/kvor/releases/download/v#{version}/kvor-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "kvor"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/kvor --version")
  end
end
