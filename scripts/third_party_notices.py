#!/usr/bin/env python3
"""Generate the third-party notices a release of `oath` carries, or check them.

`oath` is built with several hundred crates, each under its own licence, and
most of those licences ask that a binary's distribution carry their text and
the crate's copyright notice: MIT's "in all copies or substantial portions",
BSD-3-Clause's second clause, Apache-2.0's section 4. A release archive
carries them as `THIRD-PARTY-NOTICES.txt`, beside the project's own
LICENSE-MIT and LICENSE-APACHE, generated from the lockfile by this script:

    python3 scripts/third_party_notices.py --out <path>   # write the file
    python3 scripts/third_party_notices.py --check        # or: just notices
    python3 scripts/third_party_notices.py --self-test

It reads `cargo metadata --locked --offline` for the release's one target and
walks the resolved graph from `oath-cli` along normal dependency edges, which
is what is compiled into the binary (`linked` says what else it keeps and
leaves out, and why). For each crate it collects its name, version and
declared licence expression, and every licence and notice file its package
ships: `LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`, `COPYRIGHT*`,
`UNLICENSE`, the files of a directory so named (a `LICENSES/`), and its
manifest's `license-file`, at the package's root and below it, since a crate
that vendors code (a C library, Unicode's tables) ships that code's licence
beside it. A crate whose package ships none is given the standard text of
each licence in its expression that `deny.toml` allows and
`scripts/licence-texts/` keeps (every licence of an AND, at least one choice
of an OR), beside the authors its manifest names; that directory records
each text's source and SHA-256.

It fails, naming the crate, where a crate's declared licence is not one
`deny.toml` allows, or where its package ships no licence file and no
standard text is kept for its licence. `--check` does everything `--out`
does, in memory, writing nothing, and also holds the release workflow, CI
and the justfile to running this script. CI runs `--check` and
`--self-test`; `--self-test` runs on fixtures in a temporary directory.
Nothing here makes a network request: packages are read from cargo's local
registry, which `cargo fetch --locked` fills.

The same lockfile gives the same bytes: crates in name order, each crate's
files in path order, line endings and trailing spaces made uniform, and
nothing of the machine (a path, a time) written.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

if sys.version_info < (3, 11):
    sys.exit("third_party_notices.py needs Python 3.11 or later, for tomllib")

import tomllib  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
DENY = ROOT / "deny.toml"
TEXTS = ROOT / "scripts/licence-texts"
# The colour palettes the full-screen client's built-in themes port: each theme,
# where its palette comes from, and its licence's text, kept beside the theme as
# its source ships it.
PALETTES = ROOT / "apps/tui/src/theme/builtin/licences"
PALETTE_SOURCES = [
    ("catppuccin", "Catppuccin Mocha", "https://github.com/catppuccin/palette"),
    ("dracula", "Dracula", "https://github.com/dracula/dracula-theme"),
    ("nord", "Nord", "https://github.com/nordtheme/nord"),
    ("tokyo-night", "Tokyo Night", "https://github.com/enkia/tokyo-night-vscode-theme"),
]
RELEASE = ROOT / ".github/workflows/release.yml"
CI = ROOT / ".github/workflows/ci.yml"
JUSTFILE = ROOT / "justfile"

# The one target a release is built for, and the crate of its binary
# (`.github/workflows/release.yml`).
TARGET = "x86_64-unknown-linux-gnu"
BINARY_CRATE = "oath-cli"
OUTPUT = "THIRD-PARTY-NOTICES.txt"

# Build dependencies run while `oath` is built, and their own code is not
# compiled into it. A crate reached only as one is left out when it is named
# here, with the reason its output holds none of its own code; any other is
# given its notice as a linked crate is, since a build script that writes
# code of its own into the build (a parser generator's tables, say) puts that
# code in the binary. What `cc` compiles into the binary is the C source the
# crate using it ships, whose notice that crate's package carries.
BUILD_ONLY = {
    "autocfg": "probes the compiler for what it supports",
    "cc": "runs the C compiler over the sources the crate using it ships",
    "cfg_aliases": "names cfg conditions for a build script",
    "find-msvc-tools": "finds Windows' C compiler, for cc",
    "jobserver": "shares cargo's job slots with cc",
    "pkg-config": "asks pkg-config where a system library is",
    "rustc_version": "reads the compiler's version",
    "semver": "parses that version, for rustc_version",
    "shlex": "splits compiler flags, for cc",
    "vcpkg": "finds a library vcpkg installed",
    "version_check": "reads the compiler's version",
}

# A licence or notice file, by its name or a directory's it lies in.
NAMED = re.compile(r"(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICEN[CS]E)", re.IGNORECASE)
# A file so named that is code, not a text: `src/license.rs`.
CODE = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".py", ".js", ".ts", ".go", ".java",
    ".sh", ".toml", ".json", ".yml", ".yaml", ".html", ".xml", ".in", ".cmake",
    ".pl", ".rb", ".s", ".asm",
}
# **Provisional**: a licence file's largest size. GPL-3.0, the longest text
# in common use, is about 35 KiB; a file thirty times that is not a licence,
# and is refused, naming its crate, rather than grow the archive unseen.
MAX_TEXT_BYTES = 1024 * 1024

# A line that names a copyright holder: "Copyright 2018 ...", "Copyright (c)
# ...", "(c) 2020 ...", "© ...". "COPYRIGHT HOLDERS BE LIABLE" begins a
# disclaimer's line, and is not one.
HOLDER = re.compile(
    r"^[\s#*/;!-]*(?:Copyright\b|COPYRIGHT\s*(?:\(C\)|©|\d)|©|\([cC]\)\s*\d)"
)
# "(C) zune-image developers", a holder with no year, is one only at a
# text's head, where a notice sits: deep in Apache-2.0, "(c) You must
# retain" is the licence's own clause.
HEAD_HOLDER = re.compile(r"^[\s#*/;!-]*\([cC]\)\s+\S")
# **Provisional**: a text's head is its first five lines, where a crate's
# own notice sits (zune's is its first); below it, (c) and a name is a
# licence's clause, not a holder.
HEAD_LINES = 5
# A template's placeholder in place of a holder: `[yyyy]`, `<year>`.
PLACEHOLDER = re.compile(
    r"[\[<{](?:yyyy|year|fullname|name of copyright owner|copyright holders?)[\]>}]",
    re.IGNORECASE,
)

RULE = "=" * 72
HEADER = """\
THIRD-PARTY NOTICES

The oath program beside this file is this project's own code, under the
MIT licence or the Apache License, Version 2.0, at your option: see
LICENSE-MIT and LICENSE-APACHE. It is built with the Rust crates listed
below, each under its own licence, most of which ask that their notices
go with the program.

Each crate's section gives its name, its version and the licence its
manifest declares, then each licence and notice file its package ships.
Where a crate offers a choice of licences, the files its package ships
for each are given. A crate whose package ships no such file is given
the standard text of its licence and the authors its manifest names. A
text that several crates ship word for word, naming no copyright holder,
is given once, under "Shared texts" at the end, and each of them names
it; a text that names a holder is given whole in its crate's section.

One part of oath is not a crate: the public suffix list, under the
Mozilla Public License, v. 2.0. The "Licence" section of README.md says
where it comes from and where its source form is. The colour palettes
four of the full-screen client's built-in themes port are given after
the crates, each with its licence.

This file is generated from the project's Cargo.lock by
scripts/third_party_notices.py.
"""


class Refused(Exception):
    """A crate whose notices cannot be given, and why."""


# `cargo metadata` for the release's target, from the lockfile as it is,
# offline.
METADATA = [
    "cargo", "metadata", "--format-version", "1", "--locked", "--offline",
    "--filter-platform", TARGET, "--manifest-path", str(ROOT / "Cargo.toml"),
]


def metadata() -> dict:
    command = METADATA
    try:
        run = subprocess.run(command, capture_output=True, text=True, timeout=600, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Refused(f"cargo metadata could not run: {error}") from error
    if run.returncode != 0:
        raise Refused(
            "cargo metadata failed (run `cargo fetch --locked` first, so the "
            f"crates are in cargo's registry):\n{run.stderr.strip()}"
        )
    return json.loads(run.stdout)


def version_key(version: str) -> tuple:
    release, _, pre = version.partition("+")[0].partition("-")
    numbers = tuple(int(part) if part.isdigit() else -1 for part in release.split("."))
    return (numbers, pre == "", pre)


def order(package: dict) -> tuple:
    name, version = package["name"], package["version"]
    return (name.lower(), name, version_key(version), version, package["id"])


def linked(meta: dict) -> list[dict]:
    """The packages compiled into the binary, in name order, this workspace's
    own left out: their licence is the project's.

    From `oath-cli`, every normal dependency edge, transitively; a dev
    dependency builds only tests. A procedural macro is on a normal edge and
    is kept, with what it depends on: it runs while the binary is built, but
    the code it writes is compiled in. A crate reached only through a build
    dependency is kept unless `BUILD_ONLY` names it. Cargo resolves features
    for the whole workspace at once, so a crate that only another member's
    feature brings in may be listed though `oath-cli` alone would not enable
    it: a notice too many costs a page, and one too few breaks a licence."""
    packages = {package["id"]: package for package in meta["packages"]}
    nodes = {node["id"]: node for node in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])
    roots = [i for i in members if packages[i]["name"] == BINARY_CRATE]
    if len(roots) != 1:
        raise Refused(f"the workspace holds {len(roots)} crates named {BINARY_CRATE}, not one")

    def walk(starts: set[str], kinds: set[str | None]) -> set[str]:
        seen: set[str] = set()
        stack = sorted(starts)
        while stack:
            at = stack.pop()
            if at in seen:
                continue
            seen.add(at)
            for dependency in nodes[at]["deps"]:
                if not dependency.get("dep_kinds"):
                    # An edge whose kind cargo does not say could be a
                    # linked one: refused, never guessed.
                    raise Refused(f"{packages[at]['name']}'s edge to {dependency['pkg']} has no kind")
                if any(kind["kind"] in kinds for kind in dependency["dep_kinds"]):
                    stack.append(dependency["pkg"])
        return seen

    compiled = walk(set(roots), {None})
    built_with = walk(compiled, {None, "build"}) - compiled
    given = compiled | {i for i in built_with if packages[i]["name"] not in BUILD_ONLY}
    return sorted((packages[i] for i in given - members), key=order)


def allowed_licences(text: str) -> set[str]:
    """`deny.toml`'s `[licenses] allow`. Its exceptions and clarifications
    are not read: a crate one of them would admit is refused here until this
    script reads it too."""
    licences = tomllib.loads(text).get("licenses", {}).get("allow", [])
    if not licences or not all(isinstance(licence, str) for licence in licences):
        raise Refused("deny.toml allows no licence")
    return set(licences)


def parse(expression: str):
    """An SPDX licence expression as a tree: ("id", "MIT"), ("or", [...]),
    ("and", [...]). `/` is read as OR, as cargo reads an old manifest's
    `MIT/Apache-2.0`. Anything else unexpected is refused."""
    tokens = re.findall(r"\(|\)|/|[^\s()/]+", expression)
    at = 0

    def peek() -> str | None:
        return tokens[at] if at < len(tokens) else None

    def take() -> str | None:
        nonlocal at
        token = peek()
        at += 1
        return token

    def either():
        items = [both()]
        while peek() in ("OR", "/"):
            take()
            items.append(both())
        return items[0] if len(items) == 1 else ("or", items)

    def both():
        items = [one()]
        while peek() == "AND":
            take()
            items.append(one())
        return items[0] if len(items) == 1 else ("and", items)

    def one():
        token = take()
        if token == "(":
            inner = either()
            if take() != ")":
                raise ValueError("an unclosed parenthesis")
            return inner
        if token is None or token in ("OR", "AND", "WITH", ")", "/"):
            raise ValueError(f"{token or 'its end'} where a licence belongs")
        if peek() == "WITH":
            take()
            exception = take()
            if exception is None or exception in ("OR", "AND", "WITH", "(", ")", "/"):
                raise ValueError("WITH and no exception")
            return ("id", f"{token} WITH {exception}")
        return ("id", token)

    tree = either()
    if at != len(tokens):
        raise ValueError(f"{tokens[at]!r} after the expression's end")
    return tree


def allows(tree, allowed: set[str]) -> bool:
    kind, value = tree
    if kind == "id":
        return value in allowed
    if kind == "or":
        return any(allows(item, allowed) for item in value)
    return all(allows(item, allowed) for item in value)


def standard_texts(tree, allowed: set[str], kept: dict[str, str]) -> set[str] | None:
    """The licences whose kept standard texts stand for a crate that ships
    none: every allowed choice that can be given, at least one; None where
    none can."""
    kind, value = tree
    if kind == "id":
        return {value} if value in allowed and value in kept else None
    found = [standard_texts(item, allowed, kept) for item in value]
    if kind == "and":
        return None if None in found else set().union(*found)
    found = [licences for licences in found if licences is not None]
    return set().union(*found) if found else None


def uniform(data: bytes) -> str:
    """A text's lines as it gives them, its line endings, trailing spaces and
    blank first and last lines made uniform, so a file is given the same
    wherever its package was unpacked."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def names_a_holder(text: str) -> bool:
    """Whether the text names a copyright holder, so is its crate's own. A
    holder missed only shares the text, which is still given whole."""
    lines = [line for line in text.splitlines() if line.strip()]
    return any(
        (HOLDER.match(line) or (at < HEAD_LINES and HEAD_HOLDER.match(line)))
        and not PLACEHOLDER.search(line)
        for at, line in enumerate(lines)
    )


def read_text(package: dict, directory: pathlib.Path, relative: str) -> str:
    path = directory / relative
    where = f"{package['name']} {package['version']}"
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise Refused(f"{where}: its {relative} cannot be read: {error}") from error
    if not resolved.is_relative_to(directory.resolve()):
        raise Refused(f"{where}: its {relative} leads outside its package")
    if not resolved.is_file():
        raise Refused(f"{where}: its {relative} is not a file")
    if resolved.stat().st_size > MAX_TEXT_BYTES:
        raise Refused(f"{where}: its {relative} is past {MAX_TEXT_BYTES} bytes, more than a licence")
    return uniform(resolved.read_bytes())


def licence_files(package: dict) -> list[tuple[str, str]]:
    """Each licence and notice file the package ships, by its path in the
    package, in path order; an empty one is no text."""
    directory = pathlib.Path(package["manifest_path"]).parent
    found: dict[str, str] = {}
    for here, directories, files in os.walk(directory):
        # A hidden directory (`.github`) is the repository's, not the code's.
        directories[:] = sorted(d for d in directories if not d.startswith("."))
        within = pathlib.PurePosixPath(pathlib.Path(here).relative_to(directory).as_posix())
        under_named = any(NAMED.match(part) for part in within.parts)
        for name in sorted(files):
            if pathlib.PurePath(name).suffix.lower() in CODE or name.startswith("."):
                continue
            if under_named or NAMED.match(name):
                relative = (within / name).as_posix()
                found[relative] = read_text(package, directory, relative)
    declared = package.get("license_file")
    if declared:
        relative = pathlib.PurePosixPath(declared.replace(os.sep, "/")).as_posix()
        if relative not in found:
            found[relative] = read_text(package, directory, relative)
    return sorted((relative, text) for relative, text in found.items() if text)


def authors(package: dict) -> str:
    """The authors a manifest names, without their addresses."""
    names = [re.sub(r"\s*<[^>]*>", "", author).strip() for author in package.get("authors") or []]
    return ", ".join(name for name in names if name)


def read_kept(directory: pathlib.Path = TEXTS) -> dict[str, str]:
    """The standard texts kept, by licence, each held to its recorded
    SHA-256; every file in the directory recorded and every record's file
    there."""
    record_path = directory / "sources.toml"
    try:
        record = tomllib.loads(record_path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise Refused(f"{record_path.name} cannot be read: {error}") from error
    kept: dict[str, str] = {}
    files: set[str] = set()
    for entry in record.get("text", []):
        missing = {"licence", "file", "source", "taken", "sha256"} - set(entry)
        if missing:
            raise Refused(f"{record_path.name}: a text without {sorted(missing)}")
        licence, file = entry["licence"], entry["file"]
        if licence in kept or file in files or "/" in file:
            raise Refused(f"{record_path.name}: {licence} or {file} recorded twice, or not a name")
        try:
            data = (directory / file).read_bytes()
        except OSError as error:
            raise Refused(f"{record_path.name}: {file} cannot be read: {error}") from error
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise Refused(f"{file} is not the text {record_path.name} records")
        if names_a_holder(uniform(data)):
            raise Refused(f"{file} names a holder: a standard text names none")
        kept[licence] = uniform(data)
        files.add(file)
    there = {path.name for path in directory.iterdir() if path.name != record_path.name}
    if there != files:
        raise Refused(f"{record_path.name} does not record {sorted(there - files)}")
    return kept


def generate(meta: dict, allowed: set[str], kept: dict[str, str]) -> tuple[str, list[str], dict]:
    """The notices, every problem found (each naming its crate), and counts."""
    problems: list[str] = []
    sections: list[tuple[dict, list[tuple[str, str]], list[str]]] = []
    for package in linked(meta):
        where = f"{package['name']} {package['version']}"
        expression = package.get("license")
        if not expression:
            problems.append(f"{where}: it declares no licence expression")
            continue
        try:
            tree = parse(expression)
        except ValueError as error:
            problems.append(f"{where}: its licence {expression!r} cannot be read: {error}")
            continue
        if not allows(tree, allowed):
            problems.append(f"{where}: its licence {expression} is not one deny.toml allows")
            continue
        try:
            files = licence_files(package)
        except Refused as error:
            problems.append(str(error))
            continue
        standard: list[str] = []
        if not files:
            licences = standard_texts(tree, allowed, kept)
            if licences is None:
                problems.append(
                    f"{where}: its package ships no licence file, and "
                    f"scripts/licence-texts keeps no standard text of {expression}"
                )
                continue
            standard = sorted(licences)
        sections.append((package, files, standard))

    # A text naming no holder, given by two crates or more, is shared, each
    # numbered by its first use.
    users: dict[str, set[str]] = {}
    for package, files, standard in sections:
        texts = [text for _, text in files] + [kept[licence] for licence in standard]
        for text in texts:
            if not names_a_holder(text):
                users.setdefault(text, set()).add(package["id"])
    shared: dict[str, int] = {}

    def given(text: str) -> str | None:
        if len(users.get(text, ())) < 2:
            return None
        return f"shared text {shared.setdefault(text, len(shared) + 1)}"

    out = [HEADER, f"{len(sections)} crates.\n"]
    for package, files, standard in sections:
        out.append(f"{RULE}\n{package['name']} {package['version']}\nLicence: {package['license']}\n")
        if standard:
            names = authors(package)
            out.append("Its package ships no licence file.")
            if names:
                out.append(f"Its authors, as its manifest names them: {names}.")
            if package.get("repository"):
                out.append(f"Its repository: {package['repository']}")
            out.append("")
        entries = [(relative, text) for relative, text in files]
        entries += [(f"The standard text of {licence}", kept[licence]) for licence in standard]
        first: dict[str, str] = {}
        for label, text in entries:
            if text in first:
                out.append(f"---- {label}: the same as {first[text]}, above\n")
                continue
            first[text] = label
            reference = given(text)
            if reference:
                out.append(f"---- {label}: {reference}, under \"Shared texts\" below\n")
            else:
                out.append(f"---- {label}\n\n{text}\n")
    out.append(f"{RULE}\nCOLOUR PALETTES\n{RULE}\n")
    for theme, name, source in PALETTE_SOURCES:
        path = PALETTES / f"{theme}.txt"
        try:
            text = uniform(path.read_bytes())
        except OSError as error:
            problems.append(f"the {theme} theme: its palette's licence cannot be read: {error}")
            continue
        out.append(
            f"---- {name}, the {theme} theme's palette, from {source}\n\n{text}\n"
        )
    out.append(f"{RULE}\nSHARED TEXTS\n{RULE}\n")
    for text, number in sorted(shared.items(), key=lambda item: item[1]):
        out.append(f"---- Shared text {number}\n\n{text}\n")
    notices = "\n".join(out)
    counts = {
        "crates": len(sections),
        "standard": sum(1 for _, _, standard in sections if standard),
        "shared": len(shared),
        "bytes": len(notices.encode()),
    }
    return notices, problems, counts


# What runs this script: the release's Package step writes the file into the
# archive, beside the licences and before the archive is made, the crates
# fetched first, on a Python that has tomllib; CI runs both checks, the
# crates fetched first; `just check` runs `just notices`. The workflows pin
# each action to a commit, its version in a comment Renovate keeps current,
# so setup-python's line is matched at whichever commit it names.
RELEASE_PYTHON = re.compile(r"- uses: actions/setup-python@\S+(?: # .*)?")
RELEASE_PYTHON_SAYS = "- uses: actions/setup-python@<a commit or version>"
RELEASE_LINES = [
    'cp README.md LICENSE-MIT LICENSE-APACHE "dist/${name}/"',
    "cargo fetch --locked",
    f'python3 scripts/third_party_notices.py --out "dist/${{name}}/{OUTPUT}"',
    'tar -C dist -czf "dist/${name}.tar.gz" "${name}"',
]
CHECKS = [
    "cargo fetch --locked",
    "python3 scripts/third_party_notices.py --self-test",
    "python3 scripts/third_party_notices.py --check",
]


def is_line(line: str, wanted: "str | re.Pattern[str]") -> bool:
    """`line`, stripped, is `wanted`: equal to it, or matching it whole."""
    if isinstance(wanted, re.Pattern):
        return wanted.fullmatch(line) is not None
    return line == wanted


def positions(text: str, wanted: list) -> list[int]:
    lines = [line.strip() for line in text.splitlines()]
    return [next((i for i, line in enumerate(lines) if is_line(line, w)), -1) for w in wanted]


def wiring_problems(release: str, ci: str, justfile: str) -> list[str]:
    problems: list[str] = []
    at = positions(release, [RELEASE_PYTHON, *RELEASE_LINES])
    if -1 in at or at != sorted(at) or at[-1] - at[1] != len(RELEASE_LINES) - 1:
        problems.append(
            f"release.yml does not set up Python with {RELEASE_PYTHON_SAYS!r} and then, "
            f"in its Package step, run these together and in order: {RELEASE_LINES}"
        )
    at = positions(ci, CHECKS)
    if -1 in at or at != sorted(at):
        problems.append(f"ci.yml does not run, in order: {CHECKS}")
    recipe = re.search(r"^notices:\n((?:    .*\n?)*)", justfile, re.M)
    if not recipe or [line.strip() for line in recipe.group(1).splitlines()] != CHECKS[1:]:
        problems.append(f"the justfile's notices recipe is not {CHECKS[1:]}")
    check = re.search(r"^check:(.*)$", justfile, re.M)
    if not check or "notices" not in check.group(1).split():
        problems.append("`just check` does not run `just notices`")
    return problems


def build(meta: dict | None = None) -> tuple[str, list[str], dict]:
    try:
        allowed = allowed_licences(DENY.read_text())
        kept = read_kept()
        notices, problems, counts = generate(meta if meta is not None else metadata(), allowed, kept)
    except Refused as error:
        return "", [str(error)], {}
    return notices, problems, counts


def report(problems: list[str]) -> int:
    print("THE THIRD-PARTY NOTICES CANNOT BE GIVEN:")
    for line in problems:
        print("  -", line)
    return 1


def summary(counts: dict) -> str:
    return (
        f"{counts['crates']} crates, {counts['standard']} given a kept standard text, "
        f"{counts['shared']} shared texts, {counts['bytes']} bytes"
    )


def check(meta: dict | None = None, wiring: tuple[str, str, str] | None = None) -> int:
    """`--check`: the notices of `meta` (cargo's, unless given) and the
    wiring of `wiring` (this repository's, unless given)."""
    notices, problems, counts = build(meta)
    release, ci, justfile = wiring or (RELEASE.read_text(), CI.read_text(), JUSTFILE.read_text())
    problems += wiring_problems(release, ci, justfile)
    if problems:
        return report(problems)
    print(f"  ok  third-party notices: {summary(counts)}")
    return 0


def write_atomically(path: pathlib.Path, data: bytes) -> None:
    """`data` at `path` whole or not at all, 0644."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def write(path: pathlib.Path, meta: dict | None = None) -> int:
    """`--out`: the notices written to `path`, or nothing written where any
    crate's cannot be given."""
    notices, problems, counts = build(meta)
    if problems:
        return report(problems)
    write_atomically(path, notices.encode())
    print(f"wrote {path}: {summary(counts)}")
    return 0


MIT_BODY = (
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software, subject to the following conditions: the above notice.\n"
)
APACHE_BODY = (
    "                              Apache License\n"
    "                        Version 2.0, January 2004\n\n"
    "TERMS AND CONDITIONS\n\n1. Definitions.\n\n4. Redistribution.\n\n"
    "   (a) You must give\n   (c) You must retain, in the Source form\n\n"
    "   Copyright [yyyy] [name of copyright owner]\n"
)
ZUNE = "zlib License\n\n(C) Zune's developers\n\nThis software is provided 'as-is'\n"
FIXTURE_ALLOWED = {"MIT", "Apache-2.0", "BSD-3-Clause", "Zlib"}


class Fixture:
    """A workspace's graph and its packages' files in a temporary directory:
    `oath-cli` and `oath-core` its members; alpha, beta, gamma, epsilon,
    zeta and eta linked to `oath-cli`, and delta to `oath-core`; devonly a dev
    dependency; cc, which `BUILD_ONLY` names, and generator, which it does
    not, build dependencies."""

    def __init__(self, base: pathlib.Path):
        self.registry = base / "registry"
        shutil.rmtree(self.registry, ignore_errors=True)
        self.packages = {}
        self.add("oath-cli", "MIT OR Apache-2.0", {})
        self.add("oath-core", "MIT OR Apache-2.0", {})
        self.add("alpha", "MIT OR Apache-2.0", {
            "LICENSE-MIT": "Copyright (c) 2020 Alpha's authors\n\n" + MIT_BODY,
            "LICENSE-APACHE": APACHE_BODY,
        })
        self.add("beta", "Apache-2.0", {
            "LICENSE-APACHE": "\ufeff" + APACHE_BODY.replace("\n", "  \r\n") + "\r\n\r\n",
            "vendor/zlib/LICENSE": "Copyright (C) 1995 Zlib's authors\n",
            "LICENSES/BSD.txt": "Copyright 2001 Beta's vendored code\n",
            ".github/COPYRIGHT": "Copyright 2024 the repository, not the code\n",
            "src/license.rs": "// code, not a text\n",
        })
        self.add("delta", "BSD-3-Clause", {
            "COPYING": "Copyright 2019 Delta\nRedistributions\n",
            "LICENSE": "Copyright 2019 Delta\nRedistributions\n",
        })
        self.add("epsilon", "Zlib", {"LICENSE-ZLIB": ZUNE})
        self.add("zeta", "Zlib", {"LICENSE-ZLIB": ZUNE.replace("\n", "\r")})
        self.add("gamma", "MIT", {}, authors=["Gamma Person <gamma@example.com>"],
                 repository="https://example.com/gamma")
        self.add("devonly", "Proprietary", {})
        self.add("cc", "Proprietary", {})
        self.add("generator", "MIT", {"LICENSE": "Copyright 2022 Generator\n" + MIT_BODY})
        self.add("eta", "MIT", {"LICENSE": "Copyright 2022 Generator\n" + MIT_BODY})
        self.edges = {
            "oath-cli": [("oath-core", None), ("alpha", None), ("beta", None), ("gamma", None),
                         ("epsilon", None), ("zeta", None), ("eta", None),
                         ("devonly", "dev"), ("cc", "build"), ("generator", "build")],
            "oath-core": [("delta", None)],
        }

    def add(self, name: str, licence: str | None, files: dict[str, str], **extra) -> None:
        directory = self.registry / f"{name}-1.0.0"
        directory.mkdir(parents=True)
        for relative, text in files.items():
            (directory / relative).parent.mkdir(parents=True, exist_ok=True)
            (directory / relative).write_bytes(text.encode())
        self.packages[name] = {
            "id": f"registry#{name}@1.0.0", "name": name, "version": "1.0.0",
            "license": licence, "license_file": None, "authors": [], "repository": None,
            "manifest_path": str(directory / "Cargo.toml"), **extra,
        }

    def directory(self, name: str) -> pathlib.Path:
        return pathlib.Path(self.packages[name]["manifest_path"]).parent

    def ship(self, name: str, relative: str, text: str) -> None:
        path = self.directory(name) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def meta(self) -> dict:
        def edge(name: str, kind: str | None) -> dict:
            return {"pkg": self.packages[name]["id"], "dep_kinds": [{"kind": kind, "target": None}]}

        return {
            "packages": list(self.packages.values()),
            "workspace_members": [self.packages["oath-cli"]["id"], self.packages["oath-core"]["id"]],
            "resolve": {"nodes": [
                {"id": package["id"], "deps": [edge(*e) for e in self.edges.get(name, [])]}
                for name, package in self.packages.items()
            ]},
        }


def self_test() -> int:
    """`generate`, `read_kept` and `wiring_problems` on fixtures, each
    changed in one way that must be refused or must change the notices:
    offline, in a temporary directory, writing nothing here."""
    failed: list[str] = []
    ran = 0

    def hold(name: str, held: bool) -> None:
        nonlocal ran
        ran += 1
        if not held:
            failed.append(name)

    with tempfile.TemporaryDirectory() as scratch:
        base = pathlib.Path(scratch)
        texts = base / "texts"
        texts.mkdir()
        standard_mit = "MIT License\n\nCopyright (c) <year> <copyright holders>\n\n" + MIT_BODY

        def keep(text: str) -> None:
            (texts / "MIT.txt").write_text(text)
            digest = hashlib.sha256(text.encode()).hexdigest()
            (texts / "sources.toml").write_text(
                '[[text]]\nlicence = "MIT"\nfile = "MIT.txt"\nsource = "s"\ntaken = "t"\n'
                f'sha256 = "{digest}"\n'
            )

        keep(standard_mit)
        kept = read_kept(texts)

        def fixture_meta(change=None, alter=None) -> dict:
            fixture = Fixture(base)
            if change:
                change(fixture)
            meta = fixture.meta()
            if alter:
                alter(meta)
            return meta

        def given(change=None, alter=None, allowed=FIXTURE_ALLOWED) -> tuple[str, list[str], dict]:
            return generate(fixture_meta(change, alter), allowed, kept)

        notices, problems, counts = given()
        sections = re.findall(r"^=+\n(\S+) 1\.0\.0$", notices, re.M)
        for name, held in [
            ("given with no problem", not problems),
            ("the linked crates alone, in name order: this workspace's, a dev "
             "dependency and a build tool BUILD_ONLY names left out, another build "
             "dependency kept",
             sections == ["alpha", "beta", "delta", "epsilon", "eta", "gamma", "generator", "zeta"]),
            ("a text naming a holder given whole in its crate's section",
             "---- LICENSE-MIT\n\nCopyright (c) 2020 Alpha's authors\n" in notices),
            ("a text two crates ship naming no holder given once and named by each, "
             "a clause's (c) deep in it naming none",
             notices.count("Copyright [yyyy] [name of copyright owner]") == 1
             and notices.count("---- LICENSE-APACHE: shared text 1,") == 2),
            ("a text two crates ship naming a holder at its head, one with a lone "
             "carriage return for its line ending, given whole in each",
             notices.count("---- LICENSE-ZLIB\n\nzlib License\n\n(C) Zune's developers\n") == 2),
            ("a text two crates ship naming a holder by its Copyright line, given whole in each",
             notices.count("---- LICENSE\n\nCopyright 2022 Generator\n") == 2),
            ("a crate's second file of the same text named by its first",
             "---- COPYING\n\nCopyright 2019 Delta\n" in notices
             and "---- LICENSE: the same as COPYING, above\n" in notices),
            ("a vendored text and a LICENSES directory's given",
             "---- vendor/zlib/LICENSE\n" in notices and "---- LICENSES/BSD.txt\n" in notices),
            ("a hidden directory's file and code not given",
             "not the code" not in notices and "license.rs" not in notices),
            ("line endings, a byte order mark and trailing spaces made uniform",
             "\r" not in notices and "\ufeff" not in notices
             and not re.search(r"[ \t]+$", notices, re.M)),
            ("a crate shipping no file given the kept text and its authors, no address",
             "---- The standard text of MIT\n\nMIT License\n" in notices
             and "Its authors, as its manifest names them: Gamma Person." in notices
             and "example.com/gamma" in notices and "gamma@example.com" not in notices),
            ("the counts", (counts["crates"], counts["standard"], counts["shared"]) == (8, 1, 1)),
        ]:
            hold(f"the fixture: {name}", held)

        def reordered(meta: dict) -> None:
            meta["packages"].reverse()
            meta["resolve"]["nodes"].reverse()
            for node in meta["resolve"]["nodes"]:
                node["deps"].reverse()

        hold("the same graph in another order gives the same bytes",
             given(alter=reordered)[0] == notices)

        def licence(name: str, expression: str | None):
            return lambda fixture: fixture.packages[name].update(license=expression)

        def declared(name: str, relative: str, text: str | None = None):
            def change(fixture: Fixture) -> None:
                if text is not None:
                    fixture.ship(name, relative, text)
                fixture.packages[name]["license_file"] = relative
            return change

        def outside(fixture: Fixture) -> None:
            (base / "outside").write_text("Copyright 2000 someone else\n")
            (fixture.directory("alpha") / "NOTICE").symlink_to(base / "outside")

        cases = [
            ("a licence deny.toml does not allow", licence("delta", "GPL-3.0"), "delta"),
            ("an OR with one allowed choice", licence("delta", "GPL-3.0 OR BSD-3-Clause"), None),
            ("an AND with a licence not allowed", licence("delta", "GPL-3.0 AND BSD-3-Clause"), "delta"),
            ("an old manifest's slash", licence("alpha", "MIT/Apache-2.0"), None),
            ("a WITH not allowed as a whole", licence("delta", "Apache-2.0 WITH LLVM-exception"), "delta"),
            ("no licence expression", licence("delta", None), "delta"),
            ("an expression that cannot be read", licence("delta", "MIT OR"), "delta", "cannot be read"),
            ("an operator where a licence belongs", licence("delta", "BSD-3-Clause OR OR"), "delta"),
            ("an unclosed parenthesis", licence("delta", "(MIT OR Zlib"), "delta", "cannot be read"),
            ("no file and no kept text of its licence", licence("gamma", "Zlib"), "gamma"),
            ("no file, and a kept text of one choice", licence("gamma", "Zlib OR MIT"), None),
            ("no file, and AND a licence of no kept text", licence("gamma", "MIT AND Zlib"), "gamma"),
            ("a license-file that is not there", declared("beta", "TERMS.txt"), "beta"),
            ("a licence file leading outside its package", outside, "alpha"),
            ("a licence file past its bound",
             lambda fixture: fixture.ship("delta", "NOTICE", "x" * (MAX_TEXT_BYTES + 1)), "delta"),
            ("a dev dependency's licence, not judged", licence("devonly", "GPL-3.0"), None),
            ("a build tool BUILD_ONLY names, not judged", licence("cc", "GPL-3.0"), None),
            ("another build dependency, judged", licence("generator", "GPL-3.0"), "generator"),
            ("WITH and no exception", licence("delta", "Apache-2.0 WITH"), "delta", "cannot be read"),
            ("WITH and an operator", licence("delta", "Apache-2.0 WITH OR"), "delta", "cannot be read"),
            ("a licence after the expression's end", licence("delta", "BSD-3-Clause GPL-3.0"), "delta"),
            ("a license-file that is a directory", declared("beta", "vendor"), "beta"),
        ]
        for name, change, crate, *words in cases:
            _, problems, _ = given(change)
            if crate is None:
                hold(f"{name}: given, refused {problems}", not problems)
            else:
                hold(f"{name}: refused naming {crate} {words}, refused {problems}",
                     any(p.startswith(f"{crate} 1.0.0: ") and all(w in p for w in words)
                         for p in problems))

        hold("an empty licence file is no text: the standard text given",
             "---- The standard text of MIT\n" in given(
                 lambda fixture: fixture.ship("gamma", "LICENSE", "  \n"))[0])
        _, problems, _ = given(licence("gamma", "Zlib OR MIT"), allowed=FIXTURE_ALLOWED - {"MIT"})
        hold("a kept text of a choice deny.toml does not allow, not given",
             any(p.startswith("gamma 1.0.0: ") for p in problems))
        hold("a manifest's license-file given", "---- docs/TERMS.txt\n\nBeta's own terms\n" in given(
            declared("beta", "docs/TERMS.txt", "Beta's own terms\n")
        )[0])

        def kindless(meta: dict) -> None:
            meta["resolve"]["nodes"][0]["deps"][1]["dep_kinds"] = []

        def rootless(meta: dict) -> None:
            meta["packages"][0]["name"] = "oath-other"

        for name, alter in [("an edge of no kind", kindless), ("no oath-cli", rootless)]:
            try:
                given(alter=alter)
                hold(f"{name} refused", False)
            except Refused:
                hold(f"{name} refused", True)

        # deny.toml's list, read as cargo-deny reads it.
        for name, text, held in [
            ("this repository's deny.toml", DENY.read_text(), lambda got: {"MIT", "Apache-2.0"} <= got),
            ("an empty list", "[licenses]\nallow = []\n", None),
            ("no list", "[licenses]\n", None),
        ]:
            try:
                got = allowed_licences(text)
                hold(f"{name}: read", held is not None and held(got))
            except Refused:
                hold(f"{name}: refused", held is None)

        # The two modes, on the fixture and this repository's deny.toml and
        # kept texts: nothing written where a crate is refused, and the
        # wiring held by --check.
        out = base / OUTPUT
        with contextlib.redirect_stdout(io.StringIO()):
            refused = write(out, fixture_meta(licence("delta", "GPL-3.0")))
        hold("--out writes nothing where a crate is refused", refused == 1 and not out.exists())
        with contextlib.redirect_stdout(io.StringIO()):
            written = write(out, fixture_meta())
        hold("--out writes the notices", written == 0 and out.read_text().startswith(HEADER))
        wiring = (RELEASE.read_text(), "", JUSTFILE.read_text())
        with contextlib.redirect_stdout(io.StringIO()):
            checked = (check(fixture_meta()), check(fixture_meta(), wiring),
                       check(fixture_meta(licence("delta", "GPL-3.0"))))
        hold(f"--check passes, then refuses unwired, then a crate: {checked}", checked == (0, 1, 1))

        # The kept texts against their record.
        for name, change in [
            ("a kept text changed", lambda: (texts / "MIT.txt").write_text("MIT License\n")),
            ("a kept text not recorded", lambda: (texts / "Zlib.txt").write_text("zlib\n")),
            ("a recorded text not there", lambda: (texts / "MIT.txt").unlink()),
            ("a kept text naming a holder", lambda: keep("Copyright 2020 Someone\n\n" + MIT_BODY)),
            ("a record without its digest", lambda: (texts / "sources.toml").write_text(
                (texts / "sources.toml").read_text().split("sha256")[0])),
            ("a text recorded twice", lambda: (texts / "sources.toml").write_text(
                (texts / "sources.toml").read_text() * 2)),
        ]:
            change()
            try:
                read_kept(texts)
                hold(f"{name}: refused", False)
            except Refused:
                hold(f"{name}: refused", True)
            (texts / "Zlib.txt").unlink(missing_ok=True)
            keep(standard_mit)

    # What runs this script, from this repository's own files.
    release, ci, justfile = RELEASE.read_text(), CI.read_text(), JUSTFILE.read_text()

    def without(text: str, line) -> str:
        return "\n".join(each for each in text.splitlines() if not is_line(each.strip(), line))

    found = wiring_problems(release, ci, justfile)
    hold(f"this repository's wiring, found {found}", not found)
    for line in [RELEASE_PYTHON, *RELEASE_LINES]:
        said = RELEASE_PYTHON_SAYS if line is RELEASE_PYTHON else line
        hold(f"release.yml without {said!r} refused",
             bool(wiring_problems(without(release, line), ci, justfile)))
    for form in ["- uses: actions/setup-python@v5",
                 "- uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0"]:
        hold(f"setup-python as {form!r} accepted", RELEASE_PYTHON.fullmatch(form) is not None)
    for form in ["- uses: actions/setup-node@v4", "- uses: actions/setup-python", "# - uses: actions/setup-python@v5"]:
        hold(f"{form!r} not taken for setup-python", RELEASE_PYTHON.fullmatch(form) is None)
    late = without(release, RELEASE_LINES[2]).replace(
        RELEASE_LINES[3], f"{RELEASE_LINES[3]}\n{RELEASE_LINES[2]}"
    )
    hold("release.yml writing the notices after the archive is made refused",
         bool(wiring_problems(late, ci, justfile)))
    apart = release.replace(RELEASE_LINES[2], f"{RELEASE_LINES[2]}\nrm -f \"dist/${{name}}/{OUTPUT}\"")
    hold("release.yml doing anything between the notices and the archive refused",
         bool(wiring_problems(apart, ci, justfile)))
    unfetched = without(ci, CHECKS[0]).replace(CHECKS[2], f"{CHECKS[2]}\n{CHECKS[0]}")
    hold("ci.yml fetching after the check refused", bool(wiring_problems(release, unfetched, justfile)))
    hold("cargo metadata read from the lockfile as it is, offline, for the release's target",
         {"--locked", "--offline", "--filter-platform", TARGET} <= set(METADATA))
    for line in CHECKS:
        hold(f"ci.yml without {line!r} refused", bool(wiring_problems(release, without(ci, line), justfile)))
    for line in CHECKS[1:]:
        hold(f"the justfile without {line!r} refused",
             bool(wiring_problems(release, ci, without(justfile, line))))
    unchecked = re.sub(r"^(check:.*) notices", r"\1", justfile, flags=re.M)
    hold("`just check` without `notices` refused", bool(wiring_problems(release, ci, unchecked)))

    if failed:
        print("SELF-TEST FAILED:")
        for line in failed:
            print("  -", line)
        return 1
    print(f"  ok  self-test, {ran} cases")
    return 0


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if arguments == ["--check"]:
        sys.exit(check())
    if arguments == ["--self-test"]:
        sys.exit(self_test())
    if len(arguments) == 2 and arguments[0] == "--out":
        sys.exit(write(pathlib.Path(arguments[1])))
    print(__doc__)
    sys.exit(2)
