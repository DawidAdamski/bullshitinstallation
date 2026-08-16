# Publishing `bsi` to Homebrew

Two routes. Route A works today and is entirely under your control — it is the
one to use.

- **A — your own tap.** Users run `brew install DawidAdamski/bsi/bsi`. No
  approval, no waiting.
- **B — homebrew-core.** Users run `brew install bsi`. Requires the project to
  be *notable*: maintainers look for roughly 30+ stars, 30 forks, or 75
  watchers, plus a stable tagged release and a maintained history. Revisit once
  the project has traction.

The name `bsi` is currently free in homebrew-core (checked with `brew info bsi`
— no such formula), so it is worth claiming eventually.

Two repos are involved, and it is easy to confuse them:

| Repo | Purpose |
| --- | --- |
| `DawidAdamski/bullshitinstallation` | The source. Already exists. |
| `DawidAdamski/homebrew-bsi` | The tap. Holds `Formula/bsi.rb`. Create in step 3. |

The tap repo name must start with `homebrew-`; Homebrew strips that prefix, so
`homebrew-bsi` is addressed as `DawidAdamski/bsi`.

---

## Step 1 — tag a release

Homebrew installs from an immutable tarball, so it needs a tag. Source is
already pushed to `main`.

```sh
cd path/to/bullshitinstallation
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

GitHub then serves the source tarball at a stable URL:

```
https://github.com/DawidAdamski/bullshitinstallation/archive/refs/tags/v0.1.0.tar.gz
```

## Step 2 — get the tarball checksum

The formula pins the tarball by SHA-256 — the same discipline `bsi` itself
argues for. You can use `bsi` to do it:

```sh
bsi fetch --url https://github.com/DawidAdamski/bullshitinstallation/archive/refs/tags/v0.1.0.tar.gz \
          -o /tmp/bsi-0.1.0.tar.gz
# prints:  sha256   <digest>
```

Or conventionally:

```sh
curl -fsSL https://github.com/DawidAdamski/bullshitinstallation/archive/refs/tags/v0.1.0.tar.gz \
  | shasum -a 256
```

> GitHub's auto-generated archive tarballs have historically been regenerated
> with different bytes. If that worries you, upload your own `.tar.gz` as a
> release asset and point `url` at that instead — a release asset is a fixed
> object. The `Release` workflow already produces per-platform assets on tag
> push.

## Step 3 — create the tap

```sh
gh repo create homebrew-bsi --public --clone
cd homebrew-bsi
mkdir -p Formula
cp ../bullshitinstallation/packaging/homebrew/bsi.rb Formula/bsi.rb
```

Edit `Formula/bsi.rb` and replace `REPLACE_WITH_TARBALL_SHA256` with the digest
from step 2. Everything else is already filled in.

```sh
git add Formula/bsi.rb
git commit -m "bsi 0.1.0"
git push
```

## Step 4 — test the formula before telling anyone

```sh
brew tap DawidAdamski/bsi
brew install --build-from-source --verbose bsi
brew test bsi                      # runs the test do block
brew audit --strict --online bsi
```

`brew audit` is the same linter homebrew-core uses. Getting it clean now makes
route B much easier later.

Users then install with:

```sh
brew install DawidAdamski/bsi/bsi
```

## Step 5 — every subsequent release

```sh
# bump `version` in Cargo.toml, commit, then:
git tag -a v0.2.0 -m "v0.2.0" && git push origin v0.2.0
# in the tap: update url + sha256, commit, push
```

---

## Optional: skip the Rust build with prebuilt binaries

The formula above compiles from source, so users need the `rust` build
dependency and wait a minute or two. To make `brew install` instant, use the
per-platform assets that `.github/workflows/release.yml` attaches to each tag,
with a binary formula instead:

```ruby
class Bsi < Formula
  desc "Review and verify install scripts instead of piping them into a shell"
  homepage "https://github.com/DawidAdamski/bullshitinstallation"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.0/bsi-aarch64-apple-darwin.tar.gz"
      sha256 "..."
    end
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.0/bsi-x86_64-apple-darwin.tar.gz"
      sha256 "..."
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/DawidAdamski/bullshitinstallation/releases/download/v0.1.0/bsi-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "..."
    end
  end

  def install
    bin.install "bsi"
  end

  # ... same test do block
end
```

The release workflow writes a `.sha256` next to every asset, so the digests are
there for the copying. Note that homebrew-core does *not* accept binary-only
formulae — it builds from source and produces its own bottles — so keep the
source formula if route B is the goal.

## Other platforms

`bsi` targets Windows too, where Homebrew is not the distribution channel:

- **Scoop** — a JSON manifest in a bucket repo, pointing at the same release assets.
- **WinGet** — a YAML manifest PR'd to `microsoft/winget-pkgs`.
- **`cargo install bsi`** — works on all three platforms today, once the crate
  name is claimed on crates.io.
