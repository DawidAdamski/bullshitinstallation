#!/usr/bin/env python3
"""Download the installers listed in evals/installers.toml.

They are other projects' files, so they are fetched rather than committed here.
Each URL is pinned to a commit and each file is checked against its digest.
Nothing is executed.
"""

import hashlib
import sys
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "evals" / "installers.toml"
CACHE = ROOT / "target" / "eval-installers"


def fetch(installer: dict[str, str]) -> str | None:
    """Download one installer unless it is cached. Return an error or None."""
    target = CACHE / installer["sha256"]
    if target.exists():
        return None
    try:
        with urllib.request.urlopen(installer["url"], timeout=30) as response:
            content = response.read()
    except OSError as error:
        return f"{installer['name']}: {error}"
    digest = hashlib.sha256(content).hexdigest()
    if digest != installer["sha256"]:
        return f"{installer['name']}: expected {installer['sha256']}, got {digest}"
    target.write_bytes(content)
    return None


def main() -> int:
    installers = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["installer"]
    CACHE.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        errors = [error for error in pool.map(fetch, installers) if error]
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    print(f"{len(installers) - len(errors)} of {len(installers)} installers ready")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
