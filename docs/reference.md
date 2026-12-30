# `bsi` reference

- [Commands and flags](#commands-and-flags)
- [Recognised one-liner shapes](#recognised-one-liner-shapes)
- [What it checks](#what-it-checks)
- [Example report](#example-report)
- [Verdicts](#verdicts)
- [Running the script](#running-the-script)
- [Where checksums are stored](#where-checksums-are-stored)
- [Exit codes](#exit-codes)

## Commands and flags

| Command | Purpose |
| --- | --- |
| `bsi run <one-liner>` | Review, prompt, then execute |
| `bsi audit <one-liner>` | Review only — never executes |
| `bsi fetch <one-liner> -o FILE` | Download + verify + write to disk |
| `bsi pin <one-liner>` | Print the digest and a pinned command |
| `bsi diff <one-liner>` | Diff against the version you approved |
| `bsi trust list \| forget <url> \| clear \| path` | Manage the trust store |

| Flag | Effect |
| --- | --- |
| `--sha256 <hex>` | Expected digest; mismatch is fatal |
| `--sha256-url <url>` | Take the digest from a `SHA256SUMS`-style file |
| `--url <url>` / `--interpreter <name>` | Bypass one-liner parsing |
| `-y, --yes` | Skip the prompt (not for `DANGEROUS`/`BLOCKED`) |
| `--force` | Run despite a critical finding |
| `--sandbox` | Run under bubblewrap, read-only FS (Linux) |
| `--allow-http` | Permit cleartext transport |
| `--no-cloaking-check` | Skip the differential refetch |
| `--ignore-pin` | Ignore the stored digest for this URL |
| `--json` | Machine-readable output |
| `--fail-on <sev>` | *(audit)* exit 3 at this severity or above |
| `--arg <arg>` | Pass an argument through to the script |
| `--header 'N: v'`, `--timeout`, `--max-size`, `-v`, `--no-color` | |

## Recognised one-liner shapes

```
curl -fsSL URL | sh                     wget -qO- URL | sh
curl -LsSf URL | sh                     curl -sSf URL | sudo bash -s -- --flag
sh -c "$(curl -fsSL URL)"               bash <(curl -s URL)
powershell -ExecutionPolicy Bypass -c "irm URL | iex"
iwr -useb URL | iex
```

Flags in the one-liner aren't discarded — `-k`, `--insecure`,
`-ExecutionPolicy Bypass`, `-WindowStyle Hidden` and piping into `sudo` each
become findings of their own, because they're part of what makes the
instruction unsafe. A `-EncodedCommand` one-liner is refused outright: `bsi`
won't execute a command line that exists to be unreadable.

## What it checks

**Transport.** HTTPS enforced (`--allow-http` to override), redirect chain
recorded, https→http downgrades refused, cross-host redirects flagged.

**Cloaking.** Each URL is fetched three times — twice as `curl`, once as a
browser. Identical bytes every time is the expected result. If the two `curl`
fetches differ, the endpoint is nondeterministic and *no* checksum can pin it.
If the browser fetch differs, the server is showing reviewers one script and
victims another. That's critical, and `bsi` won't run it.

**Integrity.** SHA-256 of every download, checked against `--sha256`, against a
`SHA256SUMS` manifest via `--sha256-url`, and against your own pin from last
time. A changed pin produces a diff, not just a different hash.

**Contents.** 65 pattern rules across shell, PowerShell and Python, plus
structural checks no grep would catch:

- terminal escape sequences — a script that rewrites your terminal so `cat` lies
- bidirectional / invisible Unicode (the "Trojan Source" technique)
- large base64 blobs, extremely long lines, code hidden after 30+ blank lines
- an HTML page served where a script was expected
- commands posing as comments: a `#` line inside a multi-line string still runs
- credential-file access *combined with* an upload primitive
- every host the script contacts, and which of them are third parties

Untrusted script content is escaped before it ever reaches your terminal, so a
hostile script can't forge `bsi`'s own output.

**Report.** Findings are grouped into behaviour categories — privilege,
persistence, exfiltration, destruction, obfuscation, security tampering,
credentials, backdoor, supply chain, anti-forensics — alongside the paths it
writes to and the hosts it contacts, so you can judge a 2,000-line installer
without reading all 2,000 lines. Every finding says *why* it matters, not just
what matched.

## Example report

Real output against a real installer (`bsi audit 'curl -fsSL https://herdr.dev/install.sh | sh'`):

```
what this command actually does ───────────────────────────────────────────────
  you pasted       curl -fsSL https://herdr.dev/install.sh | sh
  downloads        https://herdr.dev/install.sh  (via curl)
  then runs it in  sh
  instead, bsi will download it, hash it, read it, show you what it changes, and only then ask

transfer ──────────────────────────────────────────────────────────────────────
  final URL        https://herdr.dev/install.sh
  size             4.5 KiB (4568 bytes)
  content-type     text/plain
  server           cloudflare
  consistency      identical across repeat fetches and across User-Agents

integrity ─────────────────────────────────────────────────────────────────────
  sha256           3db3af8375006e193a393b5e3129feb237f30bc6f053fffbe1dc75da1f3d9ac4
  expected         none supplied — pass --sha256 <digest> to pin it
  your pin         first time seen — approving will pin this digest

what the script does ──────────────────────────────────────────────────────────
  language         shell · 146 lines · #!/bin/sh
  behaviour        ● destruction        1 finding(s)
                   ● install            1 finding(s)
                   ● supply chain       1 finding(s)
  writes to        ${HERDR_INSTALL_DIR:-$HOME/.local/bin}
  contacts         herdr.dev (2×)

findings ──────────────────────────────────────────────────────────────────────

   MEDIUM    Downloads a binary and makes it executable [SH032 · supply chain]
      The reviewed script is not the code that ends up running — the fetched
      binary is, and it is not reviewable here.
      line 110   chmod +x "${INSTALL_DIR}/${BIN}"

verdict ───────────────────────────────────────────────────────────────────────
    REVIEW NEEDED    Normal installer behaviour, but read what it changes before approving.
  3 medium

  [y] run it   [v] view the script   [f] all findings   [s] save, don't run   [n] abort
  ›
```

## Verdicts

| Verdict | Meaning | Behaviour |
| --- | --- | --- |
| `BLOCKED` | A critical finding is present | Won't run without `--force` |
| `DANGEROUS` | 3+ high findings, or any high while piping to root | Must type `run it` |
| `REVIEW NEEDED` | Normal installer behaviour worth reading | Ordinary prompt |
| `NOTHING ALARMING` | Nothing matched | Ordinary prompt |

Severity is deliberately calibrated so a real installer — adding to `PATH`,
cleaning a temp directory, fetching a release binary — lands on
`REVIEW NEEDED`, not on the loudest banner. A tool that cries wolf at `uv`
teaches you to click past the warning that mattered. There's a test
(`routine_installer_is_not_dangerous`) that fails the build if that regresses.

`--yes` skips the prompt up to `REVIEW NEEDED`. It deliberately does **not**
cover `DANGEROUS` or `BLOCKED` — those need `--force`, so approving something
serious is always a separate, deliberate act.

## Running the script

The approved script runs from a file you've read, not from a stream:

```
sh ~/Library/Application Support/bsi/scripts/504511fb….sh
```

Two things follow from that. The script keeps its stdin, so interactive
installers can actually prompt you — under a pipe they can't. And the exact
bytes that executed are still on disk afterwards.

On Linux, `--sandbox` runs it under bubblewrap with the filesystem read-only
except `$HOME` and `/tmp`. On macOS and Windows the flag errors out rather than
silently doing nothing.

## Where checksums are stored

Approving registers the digest in a trust store — one directory, everything
mode `0600`:

| Platform | Location |
| --- | --- |
| macOS | `~/Library/Application Support/bsi/` |
| Linux | `~/.local/share/bsi/` |
| Windows | `%APPDATA%\bsi\` |

Override with `BSI_HOME`; print the resolved path with `bsi trust path`.

- **`trust.toml`** — one `[[entry]]` per URL: the digest, the URL it resolved to
  after redirects, when you first saw it, when you last approved it, and how
  many times. Re-approving updates in place rather than appending.
- **`scripts/<sha256>.sh`** — the exact approved bytes, content-addressed. This
  is what lets `bsi diff` show changed *lines* instead of just a changed hash,
  and it's the file that actually executes.

```toml
[[entry]]
url = "https://astral.sh/uv/install.sh"
sha256 = "504511fbbbd811aeaba6738abc79408956b6c7da0ca35437b3dcc24a41efc111"
final_url = "https://releases.astral.sh/installers/uv/latest/uv-installer.sh"
interpreter = "sh"
first_seen = "2026-08-16T22:26:21Z"
last_approved = "2026-08-16T22:26:21Z"
approvals = 1
script_file = "504511fb….sh"
```

Only `bsi run` writes here, and only on approval — `audit`, `fetch`, `pin` and
`diff` never touch it.

Don't confuse this with `--sha256` / `--sha256-url`: those are digests *you*
supply, checked against the download and never stored. The trust store detects
**change**; a supplied digest detects **wrongness**. `bsi pin` bridges them by
printing a `--sha256` line to commit, so CI fails independently of any local
store.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Ran fine (or the script's own exit code) |
| `1` | `bsi` error — network, parse, bad arguments |
| `2` | You aborted |
| `3` | Blocked by policy, or `audit --fail-on` threshold met |

In CI:

```sh
bsi audit 'curl -LsSf https://astral.sh/uv/install.sh | sh' --fail-on high --json
```
