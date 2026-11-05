#!/usr/bin/env python3
"""Refresh the vendored public suffix list, or check it against its record.

`oath-core` embeds the public suffix list, both its ICANN and its private
sections, to refuse a wildcard network destination on a public suffix
(`crates/core/src/public_suffix/`). The list is refreshed by hand, never at run
time:

    python3 scripts/refresh_public_suffix_list.py           # or: just public-suffix-list
    python3 scripts/refresh_public_suffix_list.py --check   # or: just public-suffix-check
    python3 scripts/refresh_public_suffix_list.py --self-test

With no argument it fetches the list from the one URL its maintainers ask it
be pulled from, checks that it is the list (its licence header, its version
and commit, both its sections, its rules), and rewrites the file and its
record: the source, the day fetched, the version and commit, the SHA-256 and
the licence. Nothing is written unless the whole of it passes. Review the
diff before committing it: a rule removed from the list makes a wildcard on
that domain acceptable again.

With `--check` it fetches nothing, and fails if the file is not what its
record says, or is not the list. `--self-test` shows `--check` refusing
each way the file or its record can be wrong, in a temporary directory.
"""
import contextlib
import datetime
import hashlib
import io
import os
import pathlib
import re
import sys
import tempfile
import urllib.request

SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"
ROOT = pathlib.Path(__file__).resolve().parent.parent
DIRECTORY = ROOT / "crates/core/src/public_suffix"
LIST = DIRECTORY / "public_suffix_list.dat"
RECORD = DIRECTORY / "public_suffix_list.toml"

# The list is about a third of a mebibyte; anything past this is not it.
# **Provisional**: sixteen times today's size.
MAX_BYTES = 6 * 1024 * 1024
# The list has over ten thousand rules; far fewer means a truncated fetch.
# **Provisional**: about two thirds of today's count.
MIN_RULES = 7000

LICENCE_HEADER = (
    "// This Source Code Form is subject to the terms of the Mozilla Public\n"
    "// License, v. 2.0. If a copy of the MPL was not distributed with this\n"
    "// file, You can obtain one at https://mozilla.org/MPL/2.0/.\n"
)
MARKERS = [
    "// ===BEGIN ICANN DOMAINS===",
    "// ===END ICANN DOMAINS===",
    "// ===BEGIN PRIVATE DOMAINS===",
    "// ===END PRIVATE DOMAINS===",
]

HEADER_COMMENT = """\
# The public suffix list vendored beside this file, `public_suffix_list.dat`,
# as fetched, both its ICANN and its private sections, unchanged.
#
# Rewritten, with the file, by `just public-suffix-list`, which runs
# `python3 scripts/refresh_public_suffix_list.py`: by hand, never at run
# time. `python3 scripts/refresh_public_suffix_list.py --check` checks this
# record against the file: its SHA-256, and its version and commit as the
# file's own header names them.
#
# The list is under the Mozilla Public License, v. 2.0, a file-level
# licence the file keeps in its header, and this project's code is not; the
# licence's text is at `licence_text`.
"""


def judge(data: bytes) -> dict:
    """What the file says of itself, or why it is not the list."""
    if len(data) > MAX_BYTES:
        raise ValueError(f"{len(data)} bytes, more than the list could be")
    text = data.decode("utf-8")
    if not text.startswith(LICENCE_HEADER):
        raise ValueError("it does not begin with the MPL-2.0 licence header")
    if "\r" in text:
        raise ValueError("it holds a carriage return")
    header = text[: text.index(MARKERS[0])] if MARKERS[0] in text else ""
    version = re.search(r"^// VERSION: (\S+)$", header, re.M)
    commit = re.search(r"^// COMMIT: ([0-9a-f]{40})$", header, re.M)
    if not version or not commit:
        raise ValueError("its header names no VERSION or no COMMIT")
    at = [text.find(marker) for marker in MARKERS]
    if -1 in at or at != sorted(at):
        raise ValueError("it does not hold its ICANN and private sections, in order")
    rules = 0
    for line in text.splitlines():
        words = line.split()
        if not words or words[0].startswith("//"):
            continue
        rule = words[0].removeprefix("!")
        labels = rule.split(".")
        if any(label == "" for label in labels) or any(
            "*" in label and label != "*" for label in labels
        ):
            raise ValueError(f"a rule the matcher cannot read: {rule!r}")
        rules += 1
    if rules < MIN_RULES:
        raise ValueError(f"only {rules} rules, fewer than the list holds")
    return {
        "version": version.group(1),
        "commit": commit.group(1),
        "sha256": hashlib.sha256(data).hexdigest(),
        "rules": rules,
    }


def read_record(path: pathlib.Path) -> dict:
    record = {}
    for line in path.read_text().splitlines():
        m = re.match(r'^([a-z_0-9]+) = "([^"]*)"$', line)
        if m:
            record[m.group(1)] = m.group(2)
    return record


def check(listed: pathlib.Path = LIST, recorded: pathlib.Path = RECORD) -> int:
    """0 when `listed` is the list and `recorded` describes it, else 1."""
    try:
        said = judge(listed.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError) as error:
        print(f"{listed.name} is not the public suffix list: {error}")
        return 1
    try:
        record = read_record(recorded)
    except OSError as error:
        print(f"{recorded.name} cannot be read: {error}")
        return 1
    wrong = [
        f"{key}: the record says {record.get(key)!r}, the file {value!r}"
        for key, value in [
            ("source", SOURCE),
            ("version", said["version"]),
            ("commit", said["commit"]),
            ("sha256", said["sha256"]),
            ("licence", "MPL-2.0"),
        ]
        if record.get(key) != value
    ]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", record.get("fetched", "")):
        wrong.append(f"fetched: {record.get('fetched')!r} is not a date")
    if wrong:
        print(f"{recorded.name} does not describe the vendored list:")
        for line in wrong:
            print("  -", line)
        return 1
    print(
        f"  ok  public suffix list {said['version']}, {said['rules']} rules, "
        f"sha256 {said['sha256'][:12]}, as recorded"
    )
    return 0


def write_atomically(path: pathlib.Path, data: bytes) -> None:
    """`data` at `path` whole or not at all, with the mode the file had, or
    0644 for a new one: a temporary is made 0600."""
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def refresh() -> int:
    request = urllib.request.Request(SOURCE, headers={"User-Agent": "oath-agent refresh"})
    with urllib.request.urlopen(request, timeout=60) as response:
        if response.status != 200:
            print(f"{SOURCE} answered {response.status}")
            return 1
        data = response.read(MAX_BYTES + 1)
    try:
        said = judge(data)
    except (ValueError, UnicodeDecodeError) as error:
        print(f"what {SOURCE} returned is not the public suffix list: {error}; nothing written")
        return 1
    fetched = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    record = HEADER_COMMENT + "".join(
        f'{key} = "{value}"\n'
        for key, value in [
            ("source", SOURCE),
            ("fetched", fetched),
            ("version", said["version"]),
            ("commit", said["commit"]),
            ("sha256", said["sha256"]),
            ("licence", "MPL-2.0"),
            ("licence_text", "https://mozilla.org/MPL/2.0/"),
        ]
    )
    write_atomically(LIST, data)
    write_atomically(RECORD, record.encode())
    print(
        f"wrote the public suffix list {said['version']} (commit {said['commit'][:12]}), "
        f"{said['rules']} rules, fetched {fetched}; review the diff before committing it"
    )
    return check()


def self_test() -> int:
    """`check` against the vendored list and its record, each changed in one
    way it must refuse, in a temporary directory: offline, writing nothing
    here."""
    good = LIST.read_bytes()
    record = RECORD.read_text()
    said = judge(good)
    text = good.decode()

    def described(listed: bytes) -> str:
        """The record, its SHA-256 that of `listed`: a file only the list's
        own checks can refuse."""
        return record.replace(said["sha256"], hashlib.sha256(listed).hexdigest())

    headless = good[len(LICENCE_HEADER):]
    private = text.replace(MARKERS[2], "// private").replace(MARKERS[3], "// end").encode()
    truncated = text[: len(text) // 4].encode() + "\n".join(MARKERS[1:]).encode() + b"\n"
    cases = [
        ("as vendored", good, record, 0),
        ("a byte changed", good.replace(b"\nco.uk\n", b"\nco.ux\n", 1), record, 1),
        ("no licence header", headless, described(headless), 1),
        ("no private section", private, described(private), 1),
        ("a truncated list", truncated, described(truncated), 1),
        ("another sha256", good, record.replace(said["sha256"], "0" * 64), 1),
        ("another version", good, record.replace(said["version"], "2000-01-01_00-00-00_UTC"), 1),
        ("another commit", good, record.replace(said["commit"], "f" * 40), 1),
        ("another source", good, record.replace(SOURCE, "https://example.com/list.dat"), 1),
        ("another licence", good, record.replace('licence = "MPL-2.0"', 'licence = "MIT"'), 1),
        ("no fetched date", good, re.sub(r'fetched = "[^"]*"', 'fetched = "today"', record), 1),
    ]
    failed = []
    with tempfile.TemporaryDirectory() as directory:
        for name, listed, recorded, expected in cases:
            list_path = pathlib.Path(directory) / "public_suffix_list.dat"
            record_path = pathlib.Path(directory) / "public_suffix_list.toml"
            list_path.write_bytes(listed)
            record_path.write_text(recorded)
            with contextlib.redirect_stdout(io.StringIO()):
                got = check(list_path, record_path)
            if got != expected:
                failed.append(f"{name}: check gave {got}, not {expected}")
    if failed:
        print("SELF-TEST FAILED:")
        for line in failed:
            print("  -", line)
        return 1
    print(f"  ok  self-test, {len(cases)} cases")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        sys.exit(check())
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:]:
        print(__doc__)
        sys.exit(2)
    sys.exit(refresh())
