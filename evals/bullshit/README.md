# Install scripts nobody should run

Test cases for the scanner. `bsi` has to warn about every one of them.

**Never run these files.**

| Folder | What is in it |
| --- | --- |
| `real/` | What was really published, with a source. Shortened to the part that matters |
| `made-up/` | Written for this repository, to test one trick or one kind of attack |

Honest installers do not go here. They are in
[`../installers.toml`](../installers.toml), and the ones worth talking about are in
the [Bullshit Record](../../record/README.md).

## From a test case to the manifesto

1. **Collect.** A script comes in, real or made up, and gets a baseline verdict.
2. **Analyse.** Is the verdict right? If not, fix the scanner. The baseline shows
   what else changes.
3. **Write it down.** If a real installer is honest but careless, it gets an entry
   in the [record](../../record/README.md): what is wrong and how to do it better.
4. **Learn.** What keeps coming back belongs in the [manifesto](../../MANIFESTO.md).

## Report one

If a real, honest project should do better, [nominate it for a roast](https://github.com/DawidAdamski/bullshitinstallation/issues/new?template=roast.yml).
If `bsi` got a script wrong, use the *Report a wrong verdict* form, or add a file:

```sh
# Why: What is wrong with it, in one sentence.
# Seen: Where it comes from, with a link if it is real.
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

`NOTHING ALARMING` means you found a gap. Commit it anyway: a known gap is better
than a hidden one.

## Rules

- **Make it harmless.** Replace hosts with `.invalid` names and IP addresses with
  `192.0.2.x`. Leave out binaries and encoded payloads.
- **No secrets.** Remove tokens, user names and internal hosts.
- **Be fair.** Say what the script does, not what its authors are like.
