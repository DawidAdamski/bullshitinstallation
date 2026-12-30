# The Bullshit Record

Popular install scripts, read line by line so that you do not have to, and
roasted a little.

None of these projects is malware. That is the point: good software keeps
teaching people to pipe strangers into a root shell. Every entry says what the
script does, why that is dangerous, and what the authors could do instead.

| Project | The short version |
| --- | --- |
| [Ollama](ollama.md) | Publishes checksums, never looks at them, and may bring a kernel driver |

## The rules

- **Facts first.** Every claim quotes a line of the script. The script is pinned
  to a commit, and `scripts/check-record.py` checks each quote against it.
- **Roast the script, not the people.** Nobody is called stupid or evil here.
- **Say what is good.** If the script does something well, it gets credit.
- **Always offer a way out.** A roast without a fix is just noise.
- **Entries expire.** When a project fixes its script, the entry says so, with
  thanks.

Are you one of the authors, and we got something wrong? Open an issue, and we
will correct it.

## Adding an entry

Claude Code can draft one with the `bullshit-record` skill in this repository.
A person reads and approves every entry before it is published.
