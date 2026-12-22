#!/usr/bin/env python3
"""Checks that harness/requirements.txt follows harness/overrides.txt.

aider-chat pins vulnerable versions of its dependencies, and overrides.txt
sets the lowest patched ones. A lock compiled without it, by Dependabot or by
hand, brings the vulnerable versions back.

  python3 .github/scripts/check-harness-lock.py
"""

import re
import sys
from pathlib import Path

# pip carries `packaging`: nothing to install on the runner.
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name

HARNESS = Path(__file__).resolve().parents[2] / "harness"

# The Python of the harness image (Dockerfile, `harness`).
PYTHON = {"python_version": "3.12", "python_full_version": "3.12.0"}


def check(overrides: str, lock: str) -> list[str]:
    locked = {
        canonicalize_name(name): version
        for name, version in re.findall(r"^([A-Za-z0-9._-]+)==([^\s;]+)", lock, re.MULTILINE)
    }
    errors = []
    for line in overrides.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        wanted = Requirement(line)
        version = locked.get(canonicalize_name(wanted.name))
        if wanted.marker and not wanted.marker.evaluate(PYTHON):
            if version:
                errors.append(f"{wanted.name} {version} is locked, and overrides.txt leaves it out")
        elif version and not wanted.specifier.contains(version, prereleases=True):
            errors.append(f"{wanted.name} {version} is locked, and overrides.txt asks for {wanted.specifier}")
    return errors


def main() -> int:
    overrides = (HARNESS / "overrides.txt").read_text(encoding="utf-8")
    lock = (HARNESS / "requirements.txt").read_text(encoding="utf-8")
    errors = check(overrides, lock)
    for error in errors:
        print(f"::error file=harness/requirements.txt::{error}")
    if errors:
        print("Compile it again with the command in harness/requirements.in.")
        return 1
    print("harness/requirements.txt follows harness/overrides.txt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
