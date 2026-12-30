# The Bullshit Record

Popular install scripts, read line by line so that you do not have to, and
roasted a little. This is the evidence behind the [manifesto](../MANIFESTO.md).

None of these projects is malware. That is the point: good software keeps
teaching people to paste code they have not read. Every entry says what the
script does, why that is dangerous, and what the authors could do instead.

| Project | The short version | Version checked | `bsi` says |
| --- | --- | --- | --- |
| [WinUtil](winutil.md) | Starts over plain HTTP, then downloads itself again as administrator | `26.12.13` on 30 December 2026 | `BLOCKED` |
| [Ollama](ollama.md) | Publishes checksums, never looks at them, and may bring a kernel driver | `2b95a20` on 30 December 2026 | `DANGEROUS` |
| [Hermes Agent](hermes.md) | "No curl\|sh", says the script you pipe into bash | `a725997` on 30 December 2026 | `DANGEROUS` |
| [Bun](bun.md) | Signs its checksums, then ignores them. No `https://` on Windows | `9749a87` on 30 December 2026 | `REVIEW NEEDED` |
| [Homebrew](brew.md) | The one to copy from. Still a script from `HEAD` | `d17e742` on 30 December 2026 | `REVIEW NEEDED` |

## The rules

- **Only real scripts.** Nothing here is made up. Invented examples are for
  testing the scanner, and they stay in [`evals/`](../evals/README.md).
- **Facts first.** Every entry quotes the script. The script is pinned to a
  version, and `scripts/check-record.py` checks each quote against it.
- **Say what was checked, and when.** Scripts change. An entry is about the
  version and the day on its label, not about what is served today.
- **Roast the script, not the people.** Nobody is called stupid or evil here.
- **Say what is good.** If the script does something well, it gets credit.
- **Always offer a way out.** A roast without a fix is just noise.
- **Entries expire.** When a project fixes its script, the entry says so, with
  thanks.

Are you one of the authors, and we got something wrong? Open an issue, and we
will correct it.

## Nominate one

Do you know an installer that deserves an entry? [Nominate it](https://github.com/DawidAdamski/bullshitinstallation/issues/new?template=roast.yml).
The command and a link to the page are enough. We read the script, and if it is
fine, we say so.

## Adding an entry

A script starts as an eval: it is added to `evals/installers.toml`, and the
verdict of `bsi` is recorded. If reading it shows a real problem, it gets an entry
here. If `bsi` was wrong, the scanner is fixed instead.

Claude Code can draft an entry with the `bullshit-record` skill in this
repository. A person reads and approves every one before it is published.
