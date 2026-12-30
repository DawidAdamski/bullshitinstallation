# Evals

Unit tests check that a rule works. These check whether `bsi` reaches the right
verdict: does it catch attacks, and does it leave honest installers alone?

| Eval | Question | Fails when |
| --- | --- | --- |
| `attacks.txt` | Is a known-bad command caught when it is hidden? | Any result differs from the file |
| `bullshit.txt` | Does `bsi` warn about scripts that people reported? | Any result differs from the file |
| `installers.txt` | Which verdict do real installers get? | Any result differs from the file |
| Shell oracle | Does a real shell run something `bsi` did not warn about? | It finds one such script |

These files record current results, **including the wrong
ones**. An attack marked `NOTHING ALARMING` is a known gap, and an installer
marked `BLOCKED` is a known false alarm. Fixing one changes the file, and the
diff shows exactly what improved or got worse.

## Running

```sh
cargo test evals -- --nocapture             # attacks and shell oracle

scripts/fetch-eval-installers.py            # once; needs Python 3.11
cargo test installers -- --ignored --nocapture
```

After an intended change, record the new results and review the diff:

```sh
BSI_EVAL_UPDATE=1 cargo test evals -- --include-ignored
git diff evals
```

The oracle generates the same scripts every time. To search further, for example
before a release:

```sh
BSI_ORACLE_SEED=42 BSI_ORACLE_SCRIPTS=20000 cargo test nothing_a_shell -- --nocapture
```

`BSI_ORACLE_VERBOSE=1` also prints scripts that were noticed but not blocked.

## Adding cases

- **A script nobody should run:** see [`bullshit/README.md`](bullshit/README.md).
- **A hiding technique:** add it to `src/evals/attacks.rs`. Shell techniques are
  run in every installed shell, so one that does not work fails the test.
- **An installer:** add it to `installers.toml` with a URL pinned to a commit.
- **An oracle fragment:** add it to `src/evals/oracle.rs`. Generated scripts are
  really executed, so a fragment must not write files, loop, or call a program.

The installers are downloaded, never executed, and not stored in this repository.
