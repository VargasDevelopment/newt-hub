#!/usr/bin/env python3
"""Validate a pull request title from PR_TITLE with pinned Commitizen.

Reads the title exclusively from the PR_TITLE environment variable so CI never
interpolates untrusted pull request titles into a shell command.
"""

from collections.abc import Mapping
import os
from pathlib import Path
import subprocess
import sys
import unicodedata

ROOT = Path(__file__).resolve().parents[1]
LOCKFILE = Path(__file__).resolve().with_name("commitizen-requirements.txt")
ENV_VAR = "PR_TITLE"
COMMITIZEN_NAME = "cz_conventional_commits"

_DISALLOWED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def check_title_shape(title: str) -> None:
    """Reject empty, multiline, control/format-character, or padded PR titles.

    Pinned Commitizen accepts multi-line commit bodies (`subject\\n\\nbody`) and
    strips leading/trailing whitespace, so this single-line guard is load-bearing.
    """
    if not title.strip():
        raise ValueError("pull request title must not be empty")
    if any(unicodedata.category(ch) in _DISALLOWED_CATEGORIES for ch in title):
        raise ValueError("pull request title must be a single line without control or format characters")
    if title != title.strip():
        raise ValueError("pull request title must not have leading or trailing whitespace")


def build_check_command(title: str) -> list[str]:
    """Build the argv list for Commitizen check without shell or option ambiguity."""
    return [
        sys.executable,
        "-I",
        "-B",
        "-m",
        "commitizen",
        "-n",
        COMMITIZEN_NAME,
        "check",
        # Empty --allowed-prefixes disables default Merge/Revert/fixup!/squash! exemptions.
        "--allowed-prefixes",
        # Using `--message=` prevents titles like `--help` from being parsed as flags.
        f"--message={title}",
    ]


def main(env: Mapping[str, str] | None = None) -> int:
    title = (os.environ if env is None else env).get(ENV_VAR)
    try:
        if title is None:
            raise ValueError(f"{ENV_VAR} environment variable is not set")
        check_title_shape(title)
    except ValueError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1

    result = subprocess.run(
        build_check_command(title),
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode != 0:
        return 1
    print("PASS: pull request title is a valid Conventional Commit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
