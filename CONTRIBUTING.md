# Contributing to `bsi`

## Build

```sh
git clone https://github.com/DawidAdamski/bullshitinstallation
cd bullshitinstallation
cargo build --release      # binary at target/release/bsi
```

`brew install --HEAD DawidAdamski/bsi/bsi` also builds from source.

## Test

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

CI runs the test suite on Linux and Windows, plus `fmt` and `clippy`. It does not
test macOS, because GitHub rarely has a runner free for it.

On an Apple Silicon Mac, `scripts/check-macos.sh` tests and builds both macOS
targets locally, the Intel one under Rosetta. Run it before every release, and
when a change could behave differently on macOS.

`cargo test` also runs the evals, which compare the verdicts on known attacks with
a recorded baseline. If your change moves one, see [`evals/README.md`](evals/README.md).

Found an install command that `bsi` gets wrong? You do not need to write code:
report it as an issue, or add it to the
[bullshit collection](evals/bullshit/README.md).

The website is built by GitHub Pages from `MANIFESTO.md`, `PACKAGING.md`, `record/` and the other
Markdown files. Its design is in `_layouts/` and `assets/`.

## Code layout

| Path | What's in it |
| --- | --- |
| `src/parse.rs` | One-liner tokenizer and recipe extraction |
| `src/fetch.rs` | HTTPS download, redirect chain, cloaking check |
| `src/scan/rules.rs` | The pattern rules |
| `src/scan/mod.rs` | Scan engine: runs the rules and builds the report |
| `src/scan/comments.rs` | Which lines are really comments, and safe to skip |
| `src/scan/commands.rs` | Joins split commands and removes disguises before the rules run |
| `src/scan/variables.rs` | Fills in variables with a fixed value |
| `src/scan/structural.rs` | Checks on the shape of the file: escapes, blobs, hosts |
| `src/assess.rs` | Findings → verdict |
| `src/report.rs` | Terminal rendering, diffs, script view |
| `src/review.rs` | The prompt |
| `src/exec.rs` | Running the approved file |
| `src/trust.rs` | Pinning and the trust store |
| `src/evals/` | Detection and false-alarm evals, test builds only |

## Adding a rule

Adding a rule is one entry in `src/scan/rules.rs` — an id, a severity, a
category, a plain-language reason, and a regex:

```rust
r(
    "SH999", High, Shell, Persistence,
    "Short title shown in the report",
    "Why this matters, in words the reader can act on.",
    r"your\s+regex",
),
```

`scan::tests::all_rules_compile` fails the build if a pattern is malformed, and
`rule_ids_are_unique` catches copy-paste collisions. Please add a test
demonstrating the rule fires — and, if it could plausibly fire on a legitimate
installer, one demonstrating that it doesn't.

## Releasing

Tagging, the Homebrew tap and other package managers are covered in
[`packaging/RELEASING.md`](packaging/RELEASING.md).

## Licensing and credit

Unless you explicitly state otherwise, any contribution you intentionally submit
for inclusion shall be dual-licensed under [Apache-2.0](LICENSE-APACHE) and
[MIT](LICENSE-MIT), without any additional terms or conditions.

Contributions are credited in the commit history and release notes.
