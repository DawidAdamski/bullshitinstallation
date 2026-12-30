<div align="center" markdown="1">

# bsi

**Stop pasting `curl … | sh` into your terminal.**

Download it, hash it, pin it, read it — *then* run it.

[The manifesto](MANIFESTO.md) · [How to package it](PACKAGING.md) · [The Bullshit Record](record/README.md) · [Nominate an installer](https://github.com/DawidAdamski/bullshitinstallation/issues/new?template=roast.yml)

[![CI](https://github.com/DawidAdamski/bullshitinstallation/actions/workflows/ci.yml/badge.svg)](https://github.com/DawidAdamski/bullshitinstallation/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](https://www.rust-lang.org)
![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-lightgrey.svg)

</div>

---

Projects hand you a one-liner and tell you to paste it into a shell:

```sh
curl -fsSL https://herdr.dev/install.sh | sh
curl -LsSf https://astral.sh/uv/install.sh | sh
wget -qO- https://astral.sh/uv/install.sh | sh
powershell -ExecutionPolicy Bypass -c "irm https://herdr.dev/install.ps1 | iex"
```

The scripts themselves are usually fine. The **pipe** is the problem: it removes
every checkpoint at once.

| What the pipe takes away | What `bsi` gives back |
| --- | --- |
| You never see the code | Downloads first, then shows you what the script changes |
| You can't check a published digest | `--sha256` / `--sha256-url`; a mismatch is fatal |
| You can't tell if it changed since last week | Trust-on-first-use pinning, with a diff when it changes |
| The server can serve *you* something different | Refetches with a browser `User-Agent` and compares |
| A truncated download runs half a script | Runs a complete file from disk, never a stream |

`bsi` takes the same one-liner, restores all of that, and then runs the same
script.

```sh
bsi run 'curl -fsSL https://herdr.dev/install.sh | sh'
```

## It should not be needed

We would like `bsi` to become useless. Software should come in packages, or with
scripts that say what they do and check what they download.

- **[Ship it properly](MANIFESTO.md)**: the manifesto. Give your program to the
  system's package manager. If you cannot, write an install script that checks what
  it downloads, says what it will change and asks. It is also a
  [website](https://dawidadamski.github.io/bullshitinstallation/) that you can send
  to an author.
- **[How to package it](PACKAGING.md)**: guides for apt, dnf, WinGet, MSI, Homebrew
  and others, in one table per system.
- **[The Bullshit Record](record/README.md)**: real installers, read line by line.
  What Ollama, Bun, WinUtil, Hermes Agent and Homebrew do, what is dangerous about
  it, and how to fix it.
- **[Nominate an installer](https://github.com/DawidAdamski/bullshitinstallation/issues/new?template=roast.yml)**
  for a roast. The command and a link are enough. If `bsi` was wrong about a script,
  [report that](evals/bullshit/README.md) instead.

## Install

**Homebrew** (macOS / Linux)

```sh
brew install DawidAdamski/bsi/bsi
```

**Cargo** (all platforms)

```sh
cargo install --git https://github.com/DawidAdamski/bullshitinstallation
```

The Homebrew package is a prebuilt binary with no dependencies. To build from a
clone, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Usage

```sh
# Review, then ask before running
bsi run 'curl -fsSL https://herdr.dev/install.sh | sh'

# Just look. Never runs anything. Good for CI.
bsi audit 'curl -LsSf https://astral.sh/uv/install.sh | sh'

# Refuse to run unless the bytes match a digest you already verified
bsi run 'wget -qO- https://astral.sh/uv/install.sh | sh' --sha256 504511fb…

# Windows one-liners work the same way
bsi run 'powershell -ExecutionPolicy Bypass -c "irm https://herdr.dev/install.ps1 | iex"'

# Print a pinned command to commit to your repo or Dockerfile
bsi pin 'curl -LsSf https://astral.sh/uv/install.sh | sh'

# What changed at this URL since I approved it?
bsi diff 'curl -LsSf https://astral.sh/uv/install.sh | sh'

# What have I approved?
bsi trust list
```

Quote the one-liner, or your shell will interpret the pipe before `bsi` ever
sees it. If a shape isn't recognised, skip the parser entirely:

```sh
bsi run --url https://example.com/install.sh --interpreter bash
```

Run `bsi --help` for the commands, or see the
[reference](docs/reference.md) for every flag, exit code and accepted
one-liner shape.

## What you get

Before anything runs, `bsi` shows what the script changes and ends with a
verdict. Abridged output from a real installer:

```
what the script does ──────────────────────────────────────────────────────────
  language         shell · 146 lines · #!/bin/sh
  writes to        ${HERDR_INSTALL_DIR:-$HOME/.local/bin}
  contacts         herdr.dev (2×)

verdict ───────────────────────────────────────────────────────────────────────
    REVIEW NEEDED    Normal installer behaviour, but read what it changes before approving.
  3 medium

  [y] run it   [v] view the script   [f] all findings   [s] save, don't run   [n] abort
```

| Verdict | Meaning | Behaviour |
| --- | --- | --- |
| `BLOCKED` | A critical finding is present | Won't run without `--force` |
| `DANGEROUS` | 3+ high findings, or any high while piping to root | Must type `run it` |
| `REVIEW NEEDED` | Normal installer behaviour worth reading | Ordinary prompt |
| `NOTHING ALARMING` | Nothing matched | Ordinary prompt |

How the checks work and where approved digests are stored is in the
[reference](docs/reference.md).

## What this does *not* do

A security tool that oversells itself is worse than none, so, plainly:

- **Static analysis is not proof.** A script can be malicious in ways no pattern
  matches. `bsi` raises the floor; it certifies nothing.
- **Trust-on-first-use detects change, not badness.** If the first version you
  approve is already backdoored, pinning faithfully preserves the backdoor. Pair
  it with a digest the publisher published out of band.
- **It doesn't verify what the script downloads.** Most installers fetch a
  binary, and *that* is the code that actually runs. `bsi` flags this (`GEN016`)
  when the script has no checksum or signature check of its own.
- **`--sandbox` is a guardrail, not a boundary.** It stops an installer
  wandering into `/etc`; it won't contain a determined attacker.
- **Approving still runs their code as you.** The point is that you decided to,
  with the evidence in front of you.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building, testing and adding a rule.

## Credits

Built by **Dawid Adamski** — [@DawidAdamski](https://github.com/DawidAdamski).

Both licences below require the copyright notice to travel with the code, so
attribution survives any fork, repackaging or redistribution. If `bsi` is useful
to you, a star or a link back is always welcome.

## License

Free and permissive: use it commercially, fork it, vendor it into your CI, ship
it inside a product. The only obligation is keeping the copyright notice.

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
