# Releasing `bsi`

The tap is live at [DawidAdamski/homebrew-bsi](https://github.com/DawidAdamski/homebrew-bsi):

```sh
brew install DawidAdamski/bsi/bsi
```

Two repos are involved, and it is easy to confuse them:

| Repo | Purpose |
| --- | --- |
| `DawidAdamski/bullshitinstallation` | The source, and the GitHub Releases the formula downloads from. |
| `DawidAdamski/homebrew-bsi` | The tap. Holds `Formula/bsi.rb`. |

The tap repo name must start with `homebrew-`; Homebrew strips that prefix, so
`homebrew-bsi` is addressed as `DawidAdamski/bsi`.

## Why the tap ships binaries, not source

A source-building formula needs `depends_on "rust" => :build`, and Homebrew's
`rust` pulls in `llvm` — about **1.9 GB of build dependencies to compile a
3 MB binary** that links against nothing but system libraries. So the tap
installs the prebuilt release assets instead: `brew install` takes seconds and
pulls in nothing.

`brew install --HEAD bsi` still builds from source off `main`, and only that
path requires a Rust toolchain.

| File | Used by |
| --- | --- |
| `packaging/homebrew/bsi.rb` | The tap. Binary formula. **This is the live one.** |
| `packaging/homebrew/bsi-from-source.rb` | A future homebrew-core submission, which does not accept binary-only formulae. |

---

# Cutting a release

## Step 1 — tag

Run `scripts/check-macos.sh` first: it catches macOS failures before the tag
exists, without waiting for a GitHub runner.

```sh
cd path/to/bullshitinstallation
# bump `version` in Cargo.toml first if this is not the initial release
git tag -a v0.2.0 -m "v0.2.0"
git push origin v0.2.0
```

The `Release` workflow fires on the tag and builds five targets (macOS
arm64/x64, Linux arm64/x64, Windows x64), attaching each as a `.tar.gz`/`.zip`
plus a `.sha256`.

```sh
gh run watch --exit-status          # wait for it
gh release view v0.2.0              # confirm 10 assets
```

**Do not wait for GitHub's macOS runners.** They are often unavailable, and each
attempt takes 15 minutes to be cancelled. Cancel the run, so that it cannot
replace the file later, and build the missing asset on an Apple Silicon Mac:

```sh
gh run cancel <run-id>
scripts/build-macos-release.sh v0.2.0       # add x86_64-apple-darwin for Intel
gh release upload v0.2.0 target/release-assets/bsi-aarch64-apple-darwin.tar.gz*
```

Say in the release notes which files were built outside CI. Do not continue
until all 10 assets are there: the formula needs both macOS binaries.

## Step 2 — collect the digests

```sh
gh release download v0.2.0 --repo DawidAdamski/bullshitinstallation --pattern '*.sha256'
cat *.sha256
```

Worth verifying rather than trusting: the `.sha256` files are produced by the
same CI job as the binaries, so on their own they only prove the upload was not
corrupted. To check a digest end-to-end, download the asset and recompute:

```sh
gh release download v0.2.0 --pattern 'bsi-aarch64-apple-darwin.tar.gz'
shasum -a 256 -c bsi-aarch64-apple-darwin.tar.gz.sha256
```

## Step 3 — update the formula

Edit `packaging/homebrew/bsi.rb`: bump the four `url` tags and their four
`sha256` values. There is deliberately no `version` line — Homebrew scans the
version out of the URL, so there is nothing to forget to bump.

Copy it into the tap (the tap copy differs only in its header comment):

```sh
cp packaging/homebrew/bsi.rb ../homebrew-bsi/Formula/bsi.rb
cd ../homebrew-bsi
git commit -am "bsi 0.2.0" && git push
```

## Step 4 — verify before announcing

```sh
brew uninstall bsi; brew untap DawidAdamski/bsi
brew install DawidAdamski/bsi/bsi
brew test bsi
brew audit --strict --online DawidAdamski/bsi/bsi   # must print nothing
brew deps --installed bsi                           # must print nothing
```

`brew audit --strict` is the same linter homebrew-core uses; keeping it silent
now makes a core submission later much easier.

---

# Later: homebrew-core

`brew install bsi`, with no tap. Requires the project to be *notable* —
maintainers look for roughly 30+ stars, 30 forks, or 75 watchers, plus a stable
tagged release and a maintained history. The name `bsi` is currently free in
homebrew-core, so it is worth claiming eventually.

Submit `packaging/homebrew/bsi-from-source.rb`, not the binary formula: core
builds everything itself and produces its own bottles, so users would get
prebuilt binaries anyway — built by Homebrew rather than by us.

# Other platforms

`bsi` targets Windows too, where Homebrew is not the distribution channel. All
of these can point at the same release assets:

- **Scoop** — a JSON manifest in a bucket repo.
- **WinGet** — a YAML manifest PR'd to `microsoft/winget-pkgs`.
- **`cargo install bsi`** — works on all three platforms today, once the crate
  name is claimed on crates.io.
