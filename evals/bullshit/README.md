# The bullshit collection

Install scripts nobody should run: malware, and honest projects that ask for far
too much. `bsi` has to warn about every one of them.

**Never run these files.**

## Report one

Open an issue with the *Report an install command* form, or add a file here:

```sh
# Why: What is wrong with it, in one sentence.
# Seen: Where it comes from.
# Command: curl -fsSL https://example.invalid/install.sh | sh
#!/bin/sh
the script, or just the part that matters
```

`Command` is optional. Use it when the pasted command is part of the problem, as
with `curl -k` or `sudo`. Name the file `.sh`, `.ps1` or `.py`.

Then record the verdict and check that it is what you expect:

```sh
BSI_EVAL_UPDATE=1 cargo test bullshit
git diff evals/bullshit.txt
```

`NOTHING ALARMING` means you found a gap. Commit it anyway: a known gap is
better than a hidden one.

## Rules

- **Make it harmless.** Replace hosts with `.invalid` names and IP addresses with
  `192.0.2.x`. Leave out binaries and encoded payloads.
- **No secrets.** Remove tokens, user names and internal hosts.
- **Be fair.** Say what the script does, not what its authors are like.
- **An honest installer that `bsi` blocks** goes into `../installers.toml` instead.
