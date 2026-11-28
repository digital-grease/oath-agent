#!/usr/bin/env python3
"""Keep the design suite's citations out of every tracked file.

The design documents are kept outside the repository, so nothing the
repository holds may point into them: no section sign, no design document
by its number or file name, no decision identifier, no milestone, criterion
or review finding by its number, and no note of who decided what. A comment
says what the code does and why, in its own words. This script reads every
file `git ls-files` lists and fails, naming each line, where one of those
shapes appears.

What it allows is listed below with why: a file that holds the shapes as
data (the help text guard's test cases, the vendored public suffix list,
the licence texts), and words that look like an identifier and are not one
(`SHA-256`).

    python3 scripts/check_citations.py              # check the tracked files
    python3 scripts/check_citations.py --self-test  # check the checker
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files whose content is someone else's text or holds the shapes as data.
ALLOWED_FILES = {
    # The help text guard's own cases of what a citation looks like.
    "apps/cli/src/help_text.rs",
    # This file.
    "scripts/check_citations.py",
    # Vendored and generated text, not this project's prose.
    "Cargo.lock",
    "crates/core/src/public_suffix/public_suffix_list.dat",
}
ALLOWED_PREFIXES = ("scripts/licence-texts/",)

SHAPES = [
    ("a section sign", re.compile("§")),
    ("a design document's number", re.compile(r"`\d{2}`")),
    ("a design document's file name", re.compile(r"\b(?:[A-Z]+-){2,}[A-Z0-9-]*\d+\.md\b|\b\d{2}-[a-z]+(?:-[a-z]+)+\.md\b")),
    ("a decision identifier", re.compile(r"\b(?:PA-)?[A-Z]{2,5}-\d{3}\b(?<!SHA-256)")),
    ("a memo", re.compile(r"\b[Mm]emo\s+\d")),
    ("a milestone by its number", re.compile(r"\bMilestones?\s+\d")),
    ("a criterion by its number", re.compile(r"\b[Cc]riteri(?:on|a)\s+\d|\bcriteri(?:on|a)_\d")),
    ("a review's finding", re.compile(r"\bsweep['’]s\s+(?:finding|[a-z]+-\d)")),
    ("who decided", re.compile(r"\b[Tt]he owner['’]s\s+(?:choice|ask|decision|answer|review|ruling)s?\b")),
]


def findings(path: str, text: str) -> list[str]:
    """Each line of `text` holding a shape, as `path:line: what`."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        # In a table's row a backticked number is a value: an exit code, a
        # default.
        row = re.match(r"^\s*(?:(?://[/!]?|#)\s*)?\|", line) is not None
        for what, rx in SHAPES:
            if row and what == "a design document's number":
                continue
            if rx.search(line):
                found.append(f"{path}:{number}: {what}: {line.strip()[:120]}")
                break
    return found


def tracked() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout
    return [p.decode() for p in listed.split(b"\0") if p]


def check() -> int:
    problems = []
    for path in tracked():
        if path in ALLOWED_FILES or path.startswith(ALLOWED_PREFIXES):
            continue
        full = ROOT / path
        if not full.is_file() or full.is_symlink():
            continue
        data = full.read_bytes()
        if b"\0" in data[:8000]:
            continue
        problems.extend(findings(path, data.decode("utf-8", "replace")))
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} line(s) cite what the repository does not hold", file=sys.stderr)
        return 1
    print(f"no citations in {len(tracked())} tracked files")
    return 0


def self_test() -> int:
    cited = [
        "see §3.2",
        "the renderer (`53`) says",
        "DESIGN-NOTES-BEFORE-RELEASE-2.md",
        "17-sandbox-and-processes.md",
        "as `INV-004` says",
        "a prior-art requirement, PA-UX-025",
        "memo 23 holds it",
        "since Milestone 21",
        "criterion 7 holds",
        "Criteria 3 and 4: the agent",
        "fn criterion_7_the_install",
        "the sweep's finding 5",
        "the sweep's images-1",
        "the owner's choice of a theme",
        "the role it plays (`53`)",
    ]
    plain = [
        "its SHA-256 and its version",
        "the memory of a session",
        "the memos of a meeting",
        "a milestone of the project",
        "the criteria a person sets",
        "the grant sweep's rule",
        "the owner's read and write bits",
        "a file's owner",
        "port 8080, a list of 16 items",
        "README.md and guide/shell.md",
        "`oath` 0.1.0",
        "RUSTSEC-2026-0429",
        "| `10` | the model declined to answer |",
        "| `[python] idle_minutes` | `30` | a kernel unused |",
    ]
    failed = 0
    for line in cited:
        if not findings("t", line):
            print(f"not caught: {line!r}")
            failed += 1
    for line in plain:
        if findings("t", line):
            print(f"caught wrongly: {line!r}: {findings('t', line)}")
            failed += 1
    print(f"self-test: {len(cited) + len(plain) - failed} of {len(cited) + len(plain)} cases hold")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else check())
