# Homebrew formula for bsi — this is the one published in the tap.
#
# It installs a prebuilt binary from the GitHub release, so `brew install` is
# instant and pulls in no dependencies at all. Building from source instead
# would drag in Homebrew's `rust`, which itself drags in `llvm` (~1.9 GB),
# purely to compile a 3 MB binary that links against nothing but system
# libraries.
#
# `brew install --HEAD bsi` still builds from source off main for anyone who
# wants that; only then is a Rust toolchain required.
#
# For a homebrew-core submission use bsi-from-source.rb instead — core does not
# accept binary-only formulae, it builds everything itself.
#
# On each release: refresh all four url/sha256 pairs from the .sha256 files
# attached to the release. Homebrew scans the version out of the URL, so
# there is deliberately no `version` line to forget to bump.

class Bsi < Formula
  desc "Review and verify install scripts instead of piping them into a shell"
  homepage "https://github.com/DawidAdamski/bullshitinstallation"
  license any_of: ["MIT", "Apache-2.0"]

  head do
    url "https://github.com/DawidAdamski/bullshitinstallation.git", branch: "main"
    depends_on "rust" => :build
  end

  on_macos do
    on_arm do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.2/bsi-aarch64-apple-darwin.tar.gz"
      sha256 "75e53d19263427c294d9e0deea62b0bb38de87ac614ee0237e83c3fd7286f204"
    end
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.2/bsi-x86_64-apple-darwin.tar.gz"
      sha256 "50acb46ac0a5783aa5e1c3b6564473ffbbc250762abf94689b09d41a22541245"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.2/bsi-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b16e5e0e124c1ebbdb2e747c603b7c76f4624bb6ae8fbe5142ceac6c911ea97c"
    end
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.2/bsi-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4e1ffc31d61a2678e0d1b3f9c80f87035749f3512227e70f5bc0a34b88edb5bb"
    end
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      bin.install "bsi"
    end
  end

  test do
    assert_match "bsi #{version}", shell_output("#{bin}/bsi --version")

    # Every assertion below is deliberately offline: Homebrew's test sandbox
    # has no network, and a formula test that needs one is a flaky formula.

    # A one-liner with no URL in it is rejected rather than guessed at.
    output = shell_output("#{bin}/bsi run 'make install' 2>&1", 1)
    assert_match "no http(s) URL found", output

    # Cleartext transport is refused before any request is made.
    output = shell_output("#{bin}/bsi audit --url http://example.com/i.sh 2>&1", 1)
    assert_match "refusing to fetch over plain http", output

    # An obfuscated command line is refused outright.
    output = shell_output("#{bin}/bsi audit 'powershell -enc aQBlAHgA' 2>&1", 1)
    assert_match "EncodedCommand", output

    # The trust store resolves somewhere writable and is honoured via BSI_HOME.
    ENV["BSI_HOME"] = testpath/"store"
    assert_match "trust.toml", shell_output("#{bin}/bsi trust path")
  end
end
