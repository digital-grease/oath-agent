#!/usr/bin/env python3
"""Keep every marked exception in the tracked tree on a list, with its reason.

A marked exception is a place the code says a rule does not apply to it: a
lint allowed or expected away (`#[allow(...)]`, `#![allow(...)]`,
`#[expect(...)]`, the same inside `cfg_attr`), an ignored test
(`#[ignore]`), an `unsafe` block or item, a Python `# noqa` or
`# type: ignore`, a `# shellcheck disable=`. Each is fine where its reason
holds, and a precedent where it is copied without one. This script reads
every file `git ls-files` lists and fails where a marker is not on
`scripts/marked_exceptions.toml`, or where the list names one the tree no
longer holds, so a new exception is in the diff a reviewer reads, with its
reason beside it, and the list shrinks when one goes.

An entry is a file, the marker as written (an attribute over several lines
joined by single spaces), how many times the file holds it, and why. Line
numbers are not kept: they move with every edit above them.

    python3 scripts/check_marked_exceptions.py              # check the tree
    python3 scripts/check_marked_exceptions.py --missing    # print entries to fill in
    python3 scripts/check_marked_exceptions.py --self-test  # check the checker
"""

from __future__ import annotations

import collections
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST = "scripts/marked_exceptions.toml"
READ = (".rs", ".py", ".pyi", ".sh", ".toml", ".yml", ".yaml")
# These hold the markers as data: this file, in its patterns and its self-test,
# and the list, which writes each one out.
SKIPPED = {"scripts/check_marked_exceptions.py", LIST}

ATTRIBUTE = re.compile(r"^\s*#!?\[")
LINT = re.compile(r"\b(?:allow|expect)\s*\(")
IGNORE = re.compile(r"^\s*#\[ignore\b")
UNSAFE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|extern\b|trait\b)")
HASH_MARKS = re.compile(r"#\s*(?:noqa\b|type:\s*ignore\b|shellcheck\s+disable=)")


def code_of(line: str) -> str:
    """A Rust line without its `//` comment and with its string literals
    emptied, for finding `unsafe` in code alone."""
    out, i, quoted = [], 0, False
    while i < len(line):
        ch = line[i]
        if quoted:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            out.append(ch)
        elif line.startswith("//", i):
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def attribute_at(lines: list[str], i: int) -> tuple[str, int]:
    """The attribute starting on line `i`, joined to one line, and the line
    after it."""
    text, depth, j = "", 0, i
    while j < len(lines):
        part = lines[j].strip()
        text = f"{text} {part}" if text else part
        depth += part.count("[") - part.count("]")
        j += 1
        if depth <= 0:
            break
    return re.sub(r"\s+", " ", text).replace("( ", "(").replace(" )", ")"), j


def markers(path: str, text: str) -> list[str]:
    """Each marker `text` holds, as the list writes it."""
    found = []
    lines = text.split("\n")
    rust = path.endswith(".rs")
    i = 0
    while i < len(lines):
        line = lines[i]
        if rust and ATTRIBUTE.match(line):
            attribute, after = attribute_at(lines, i)
            body = attribute.split("//")[0]
            if LINT.search(body) or IGNORE.match(attribute):
                found.append(attribute)
            i = after
            continue
        if rust and UNSAFE.search(code_of(line)):
            found.append(line.strip())
        elif not rust and HASH_MARKS.search(line):
            found.append(line.strip())
        i += 1
    return found


def tracked() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout
    return [p.decode() for p in listed.split(b"\0") if p]


def scan(files: dict[str, str]) -> collections.Counter:
    found: collections.Counter = collections.Counter()
    for path, text in files.items():
        if path in SKIPPED or not path.endswith(READ):
            continue
        for marker in markers(path, text):
            found[(path, marker)] += 1
    return found


def listed(entries: list[dict]) -> tuple[collections.Counter, list[str]]:
    counts: collections.Counter = collections.Counter()
    problems = []
    for entry in entries:
        key = (entry.get("file", ""), entry.get("marker", ""))
        if not str(entry.get("reason", "")).strip():
            problems.append(f"{key[0]}: {key[1]}: the list gives no reason")
        if key in counts:
            problems.append(f"{key[0]}: {key[1]}: listed twice")
        counts[key] += int(entry.get("count", 1))
    return counts, problems


def compare(found: collections.Counter, entries: list[dict]) -> list[str]:
    want, problems = listed(entries)
    for key in sorted(set(found) | set(want)):
        have, listed_n = found.get(key, 0), want.get(key, 0)
        if have > listed_n:
            problems.append(
                f"{key[0]}: {key[1]}: {have} in the file, {listed_n} listed: "
                f"add it to {LIST} with its reason"
            )
        elif have < listed_n:
            problems.append(
                f"{key[0]}: {key[1]}: {listed_n} listed, {have} in the file: "
                f"take it off {LIST}"
            )
    return problems


def read_tree() -> dict[str, str]:
    files = {}
    for path in tracked():
        full = ROOT / path
        if not path.endswith(READ) or not full.is_file() or full.is_symlink():
            continue
        try:
            files[path] = full.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
    return files


def check() -> int:
    entries = tomllib.loads((ROOT / LIST).read_text(encoding="utf-8")).get("exception", [])
    found = scan(read_tree())
    problems = compare(found, entries)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} marked exception(s) differ from {LIST}", file=sys.stderr)
        return 1
    print(f"{sum(found.values())} marked exceptions, each listed with its reason")
    return 0


def missing() -> int:
    entries = tomllib.loads((ROOT / LIST).read_text(encoding="utf-8")).get("exception", [])
    want, _ = listed(entries)
    found = scan(read_tree())
    for (path, marker), n in sorted(found.items()):
        if n > want.get((path, marker), 0):
            quoted = marker.replace("\\", "\\\\").replace('"', '\\"')
            print(f'[[exception]]\nfile = "{path}"\nmarker = "{quoted}"\ncount = {n}\nreason = ""\n')
    return 0


def self_test() -> int:
    tree = {
        "a.rs": (
            "#[allow(clippy::too_many_arguments)]\nfn f() {}\n"
            "#[expect(\n    clippy::print_stdout,\n    reason = \"its output is its job\"\n)]\nfn g() {}\n"
            "#[cfg_attr(not(test), allow(dead_code))]\nfn h() {}\n"
            "#[ignore = \"needs a key\"]\n#[test]\nfn live() {}\n"
            "let fd = unsafe { borrow(3) };\n"
            "// an unsafe { block } named in a comment\n"
            "let s = \"unsafe { in a string }\";\n"
            "#[derive(Debug)]\nstruct S;\n"
        ),
        "b.py": "import x  # noqa: E402\ny = 1  # type: ignore[attr]\n# noqa is named here too\n",
        "c.yml": "run: |\n  # shellcheck disable=SC2016\n  echo '$x'\n",
        "d.md": "#[allow(dead_code)] in prose is not code\n",
        LIST: '[[exception]]\nmarker = "import x  # noqa: E402"\n',
    }
    want = [
        ("a.rs", "#[allow(clippy::too_many_arguments)]"),
        ("a.rs", '#[expect(clippy::print_stdout, reason = "its output is its job")]'),
        ("a.rs", "#[cfg_attr(not(test), allow(dead_code))]"),
        ("a.rs", '#[ignore = "needs a key"]'),
        ("a.rs", "let fd = unsafe { borrow(3) };"),
        ("b.py", "import x  # noqa: E402"),
        ("b.py", "y = 1  # type: ignore[attr]"),
        ("b.py", "# noqa is named here too"),
        ("c.yml", "# shellcheck disable=SC2016"),
    ]
    failed = 0
    found = scan(tree)
    if sorted(found) != sorted(want):
        print(f"scan found {sorted(found)}, wanted {sorted(want)}")
        failed += 1
    entries = [{"file": f, "marker": m, "count": 1, "reason": "why"} for f, m in want]
    if compare(found, entries):
        print(f"a complete list was refused: {compare(found, entries)}")
        failed += 1
    cases = [
        ("an unlisted marker", entries[1:], "add it"),
        ("a marker gone from the tree", entries + [{"file": "a.rs", "marker": "#[allow(x)]", "count": 1, "reason": "why"}], "take it off"),
        ("a second marker in the same file", entries, "add it"),
        ("an entry with no reason", [dict(e, reason=" ") if i == 0 else e for i, e in enumerate(entries)], "no reason"),
    ]
    for name, case_entries, expect in cases:
        case_found = found.copy()
        if name == "a second marker in the same file":
            case_found[("a.rs", "#[allow(clippy::too_many_arguments)]")] += 1
        problems = compare(case_found, case_entries)
        if not any(expect in p for p in problems):
            print(f"not caught: {name}: {problems}")
            failed += 1
    total = 2 + len(cases)
    print(f"self-test: {total - failed} of {total} cases hold")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:] == ["--missing"]:
        sys.exit(missing())
    sys.exit(check())
