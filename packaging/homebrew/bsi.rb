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
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.1/bsi-aarch64-apple-darwin.tar.gz"
      sha256 "b685456bcdf7a3c27a688ec1ec8501407a6d334e1173c13569da1b573ab1da93"
    end
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.1/bsi-x86_64-apple-darwin.tar.gz"
      sha256 "c38bddd0cbb6ca86352b3be4c04b777d643af164a21c264b0e17bd1bb8395e0c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.1/bsi-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "794a74d2fb40e34e88df8698f5ae0b48f64e179d44e6908e08696520e05b91d8"
    end
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.1/bsi-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4acc143051d44507c2c5c6ea0ca0149acc3637e0c4575e0f3e8a2829ef500ddd"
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
