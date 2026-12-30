#!/usr/bin/env python3
"""Check every quote in record/ against the script it is taken from.

A quote is a code block that opens with a language and a line number: ```sh 162.
In record/NAME.md that is line 162 of the installer NAME.sh in
evals/installers.toml, which scripts/fetch-eval-installers.py downloads.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUOTE = re.compile(r"^```(\w+) (\d+)\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def script_lines(installer: dict[str, str]) -> list[str]:
    script = ROOT / "target" / "eval-installers" / installer["sha256"]
    return script.read_text(encoding="utf-8-sig").splitlines()


def pinned_version(url: str) -> str:
    """The commit or the release tag in a GitHub download URL."""
    parts = url.split("/")
    return parts[7] if "releases" in parts else parts[5]


def check(entry: Path, installers: dict[str, dict[str, str]]) -> list[str]:
    """Return what is wrong with one entry."""
    text = entry.read_text(encoding="utf-8")
    quotes = QUOTE.findall(text)
    errors = [] if quotes else [f"{entry.name}: quotes nothing"]
    for language, number, quote in quotes:
        installer = installers.get(f"{entry.stem}.{language}")
        if installer is None:
            errors.append(f"{entry.name}: no {entry.stem}.{language} in the evals")
            continue
        if pinned_version(installer["url"]) not in text:
            errors.append(f"{entry.name}: does not link to {installer['url']}")
        first = int(number) - 1
        quoted = quote.splitlines()
        if script_lines(installer)[first : first + len(quoted)] != quoted:
            errors.append(f"{entry.name}: line {number} of the script is different")
    return errors


def main() -> int:
    manifest = (ROOT / "evals" / "installers.toml").read_text(encoding="utf-8")
    installers = {
        installer["name"]: installer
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
