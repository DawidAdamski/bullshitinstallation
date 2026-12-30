#!/usr/bin/env python3
"""Check every quote in record/ against the script it is taken from.

A quote is a code block that opens with its line number: ```sh 162. The entry
record/NAME.md quotes the installer NAME.sh or NAME.ps1 in evals/installers.toml,
which scripts/fetch-eval-installers.py downloads.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUOTE = re.compile(r"^```\w+ (\d+)\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def check(entry: Path, installers: dict[str, dict[str, str]]) -> list[str]:
    """Return what is wrong with one entry."""
    installer = installers.get(entry.stem)
    if installer is None:
        return [f"{entry.name}: no such installer in evals/installers.toml"]
    text = entry.read_text(encoding="utf-8")
    errors = []
    commit = installer["url"].split("/")[5]
    if commit not in text:
        errors.append(f"{entry.name}: does not link to the pinned commit {commit}")
    script = ROOT / "target" / "eval-installers" / installer["sha256"]
    lines = script.read_text(encoding="utf-8").splitlines()
    quotes = QUOTE.findall(text)
    if not quotes:
        errors.append(f"{entry.name}: quotes nothing")
    for number, quote in quotes:
        first = int(number) - 1
        quoted = quote.splitlines()
        if lines[first : first + len(quoted)] != quoted:
            errors.append(f"{entry.name}: line {number} of the script is different")
    return errors


def main() -> int:
    manifest = (ROOT / "evals" / "installers.toml").read_text(encoding="utf-8")
    installers = {
        Path(installer["name"]).stem: installer
        for installer in tomllib.loads(manifest)["installer"]
    }
    entries = [p for p in sorted((ROOT / "record").glob("*.md")) if p.stem != "README"]
    errors = [error for entry in entries for error in check(entry, installers)]
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    print(f"{len(entries)} entries checked, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
