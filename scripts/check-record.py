#!/usr/bin/env python3
"""Check every quote in record/ against the script it is taken from.

A quote is a code block after a line that says "Line 162:", where "Line 162" may
link to the source. In record/NAME.md, a quote marked sh is from NAME.sh in
evals/installers.toml, which scripts/fetch-eval-installers.py downloads.

The list under the title says which version was checked, when, and the verdict.
The website turns it into the label of the entry. It must agree with the evals and
with the table in record/README.md.
"""

import re
import sys
import tomllib
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUOTE = re.compile(
    r"^\[?Line (\d+)(?:\]\(\S+#L\1\))?:\n\n```(\w+)\n(.*?)^```$",
    re.MULTILINE | re.DOTALL,
)

FACT = re.compile(r"^- \*\*([^*]+):\*\* (.+(?:\n  .+)*)", re.MULTILINE)
DAY = re.compile(r"\d{1,2} [A-Z][a-z]+ \d{4}")
# From harmless to worst: an entry about two scripts shows the worse verdict.
VERDICTS = ["NOTHING ALARMING", "REVIEW NEEDED", "DANGEROUS", "BLOCKED"]


def script_lines(installer: dict[str, str]) -> list[str]:
    script = ROOT / "target" / "eval-installers" / installer["sha256"]
    return script.read_text(encoding="utf-8-sig").splitlines()


def pinned_version(url: str) -> str:
    """The commit or the release tag in a GitHub download URL."""
    parts = url.split("/")
    return parts[7] if "releases" in parts else parts[5]


def short_version(url: str) -> str:
    """The version as people write it: a tag, or the start of a commit."""
    version = pinned_version(url)
    return version[:7] if re.fullmatch(r"[0-9a-f]{40}", version) else version


def recorded_verdict(names: list[str]) -> str:
    """The worst verdict that evals/installers.txt has for these scripts."""
    lines = (ROOT / "evals" / "installers.txt").read_text(encoding="utf-8")
    rows = [line.split(" | ") for line in lines.splitlines()]
    return max((row[1] for row in rows if row[0] in names), key=VERDICTS.index)


def check_day(checked: str) -> str | None:
    """Return the day an entry was checked, or None if that cannot be right."""
    match = DAY.match(checked)
    if match is None:
        return None
    try:
        day = datetime.strptime(match[0], "%d %B %Y").date()
    except ValueError:
        return None
    return match[0] if day <= date.today() else None


def check_row(entry: Path, facts: list[str]) -> list[str]:
    """Return the facts that the table in record/README.md does not have."""
    table = (ROOT / "record" / "README.md").read_text(encoding="utf-8")
    row = next((r for r in table.splitlines() if f"({entry.name})" in r), None)
    if row is None:
        return [f"README.md: no row for {entry.name}"]
    return [
        f"README.md: the row of {entry.name} does not say {fact}"
        for fact in facts
        if fact not in row
    ]


def check_label(entry: Path, installers: dict[str, dict[str, str]]) -> list[str]:
    """Return what is wrong with the list of facts under the title."""
    header = entry.read_text(encoding="utf-8").split("\n## ")[0]
    facts = dict(FACT.findall(header))
    missing = {"Version", "Checked", "bsi says"} - facts.keys()
    names = [name for name in installers if name.rsplit(".", 1)[0] == entry.stem]
    if missing or not names:
        return [f"{entry.name}: no {fact}" for fact in sorted(missing) or ["eval"]]

    errors = []
    versions = {short_version(installers[name]["url"]) for name in names}
    for version in sorted(versions):
        # A link address contains the version too, but nobody reads that.
        if version not in re.sub(r"\]\(\S+\)", "]", facts["Version"]):
            errors.append(f"{entry.name}: Version does not say {version}")
    day = check_day(facts["Checked"])
    if day is None:
        errors.append(f"{entry.name}: Checked must start with a past day")
    verdict = f"`{recorded_verdict(names)}`"
    if not re.match(rf"{verdict} \(bsi [^)]*\d+\.\d+\.\d+\)", facts["bsi says"]):
        errors.append(f"{entry.name}: bsi says must be {verdict} (bsi VERSION)")
    return errors + check_row(entry, [*sorted(versions), day or "", verdict])


def check_quotes(entry: Path, installers: dict[str, dict[str, str]]) -> list[str]:
    """Return what is wrong with the quotes of one entry."""
    text = entry.read_text(encoding="utf-8")
    quotes = QUOTE.findall(text)
    errors = [] if quotes else [f"{entry.name}: quotes nothing"]
    for number, language, quote in quotes:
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
    errors = [
        error
        for entry in entries
        for check in (check_label, check_quotes)
        for error in check(entry, installers)
    ]
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    print(f"{len(entries)} entries checked, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
