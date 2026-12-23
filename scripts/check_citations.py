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

# Released migrations, whose comments a store's recorded checksum covers:
# rewording one would leave every store that applied it unopenable. Each
# directory's migrations up to the last released are held as they are; one
# added after them is checked as any other file is.
RELEASED_MIGRATIONS = {
    "crates/store/src/migrations/": 50,
    "crates/store/src/migrations/eval/": 12,
}


def released_migration(path: str) -> bool:
    directory, _, name = path.rpartition("/")
    last = RELEASED_MIGRATIONS.get(directory + "/")
    number = re.match(r"(\d{4})_", name)
    return last is not None and number is not None and int(number.group(1)) <= last

SHAPES = [
    ("a section sign", re.compile("§")),
    ("a design document's number", re.compile(r"`\d{2}`")),
    ("a design document's file name", re.compile(r"\b(?:[A-Z]+-){2,}[A-Z0-9-]*\d+\.md\b|\b\d{2}-[a-z]+(?:-[a-z]+)+\.md\b")),
    ("a decision identifier", re.compile(r"\b(?:PA-)?[A-Z]{2,5}-\d{3}\b(?<!SHA-256)")),
    ("a memo", re.compile(r"\b[Mm]emo\s+\d|_memos?_|\bMEMO_")),
    ("a design document's number as its owner", re.compile(r"(?<![Ss]tep )(?<![Rr]ow )(?<![Rr]ows )(?<![\w.:-])\d{2}['’]s\b")),
    ("a design document's number in a name", re.compile(r"_(?:as|by|per)_\d{2}_[a-z]|_\d{2}_section_\d")),
    ("a milestone by its number", re.compile(r"\bMilestones?[\s-]+\d|\(M\d{1,2}\)")),
    ("a milestone in a name", re.compile(r"milestone_\d")),
    ("a milestone without its number", re.compile(r"\b[Mm]ilestone['’]s\b|\b[Tt]he milestones? (?:that|which)\b")),
    ("a criterion by its place", re.compile(r"(?i)\b(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|last)\s+(?:acceptance\s+)?criteri(?:on|a)\b|criterion_N")),
    ("a work unit", re.compile(r"\bunits['’]|\ba unit['’]s\b|\(\d{1,2}[a-z]\)")),
    ("a possessive whose owner was cut", re.compile(r"(?:^\s*(?://[/!]?|#|--)\s*|[\s(])['’]s\b(?!['’])")),
    ("who decided, and when", re.compile(r"\bowner, 20\d\d|\bsweep findings?\b|\bfindings? R\d+-\d+|\btwo sweeps\b|\bquestions of the sweep\b")),
    ("a dated note", re.compile(r"(?i)\b(?:decided|until|since|as of)\s+20(?:25|26)-\d\d-\d\d\b|\bon 20(?:25|26)-\d\d-\d\d\b")),
    ("a work unit by its place", re.compile(r"(?i)\b(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|eleventh|twelfth)\s+unit(?:['’]s|s)?\b(?!\s+of\b)")),
    ("a review's label", re.compile(r"\(S\d{1,2}\)|\b[Jj]udgment call \d+")),
    ("a design judgment", re.compile(r"\*\*Judgment[*:]|(?i:\(\s*(?:a\s+)?\**judgment\**\s*\)|\*\*judgment\*\*)|\*\*\[Q\d+\]\*\*")),
    ("the roadmap", re.compile(r"\bRoadmap\b")),
    ("a review by its name", re.compile(r"['’]s adversarial (?:suite|sweep)")),
    ("a criterion by its number", re.compile(r"\b[Cc]riteri(?:on|a)\s+\d|\bcriteri(?:on|a)_\d")),
    ("a review's finding", re.compile(r"\bsweep['’]s\s+(?:finding|[a-z]+-\d)")),
    ("who decided", re.compile(r"\b[Tt]he owner['’]s\s+(?:choice|ask|decision|answer|review|ruling)s?\b")),
    ("a design document's number opening a comment", re.compile(r"^\s*(?://[/!]?|#)\s*\d{2}:\s")),
    ("a design document's path", re.compile(r"`(?:[a-z-]+/\d{2}|adr/[^`]*)`")),
    ("a review item by its number", re.compile(r"\([Ii]tems? \d|\b(?:design|review)\s+items?\s+\d|^\s*(?://[/!]?|#)\s*Item \d+\b")),
    ("an invariant by its number", re.compile(r"\b[Ii]nvariants?\s+\d+\b")),
    ("a decision's status", re.compile(r"`LOCKED`|\(`(?:DEFAULT|OPEN)`\)")),
    ("a design identifier in a name", re.compile(r"_(?:open|inv|imp|evt|adr)_0\d\d(?:_|\b)")),
    ("a memo's answer", re.compile(r"\b\d+\.\d+\s+[A-F]\b(?=\s*[,)])")),
    ("the design suite's version", re.compile(r"\bv0\.4\.\d+\b")),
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
        if path in ALLOWED_FILES or path.startswith(ALLOWED_PREFIXES) or released_migration(path):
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
        "the pre-Milestone-3 reconciliation",
        "fn a_demand_written_before_milestone_20_reads_back() {",
        "present from the milestone's",
        "the milestone that adds approvals",
        "Retried at most once (M21).",
        "// 85: sealed replay and live reenactment differ",
        "//! Memory policy (`cognition/10`).",
        "(`LOCKED`, amended by `adr/ -ledger-cursor.md`)",
        "derived indexes rebuilt (item 9).",
        "The design items 3 and 14 hold",
        "// Item 3: a range",
        "never authorized nor sent (invariant 12).",
        "// Invariant 13: a repository's file installs nothing",
        "Context priority class (`LOCKED`).",
        "fn digest_carries_its_algorithm_so_open_008_stays_open() {",
        "on 2026-10-29 (2.1 A, 2.2 C, 2.3 B).",
        "the system's policy (as v0.4.9 amends it)",
        "a hold recorded before the milestone's",
        "Roadmap, second criterion: Python is not authoritative",
        "Each test here is named `criterion_N_<what it protects>`",
        "**Judgment** ('s note): the walk counts characters",
        "a call it was refused (Judgment).",
        "**[Q3]**, and the defect found",
        "from the fifth unit's walk",
        "'s adversarial suite, a child's view",
        "the host's listing ('s acceptance), and the name",
        "// 's test: a daemon killed while a turn runs",
        "(owner, 2026-10-01), sweep findings R3-3 and R5-5: a cancel",
        "accepted as it stands (judgment). One with",
        "are a **judgment** open to correction",
        "Until 2026-11-12 a command whose test named no",
        "through the clients a person uses (on 2026-11-01 and 2026-11-02).",
        "(third acceptance criterion).",
        "where it crosses a boundary the units' tests",
        "Its tenth's second half (10b) runs the notifier",
        "// (S12): a file the program names is digested",
        "// (judgment call 8): a join from code",
        "so that when 91's loader lands it has something to produce",
        "fn every_class_the_memo_names_is_refused() {",
        "fn each_vocabulary_is_spelled_as_02_closes_it() {",
        "fn the_worked_example_of_31_section_5_is_a_denial() {",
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
        "a milestone of the project",
        "the milestones a roadmap names",
        "// 10 seconds: long enough for a slow disk",
        "the item it names, and the items after it",
        "a loop invariant the code holds",
        "the `OPEN` state and the `DEFAULT` profile",
        "version 0.4.9 of a dependency",
        "a ratio of 2.5 to 1",
        "an `extensions/` folder",
        "a judgment a reviewer makes",
        "the first unit of work a scheduler runs",
        "a roadmap of its own",
        "an adversarial test of the sandbox",
        "chords: &[&[Chord::plain(KeyCode::Char('s'))]],",
        "let (owner, _owner_events) = harness.client().await;",
        "a grant its death leaves to the sweep",
        "the acceptance criteria a person sets",
        "a token issued at 2026-11-12T10:00:00Z",
        "a unit test of the parser",
        "the session's owner and the host's",
        "once step 12's expiry has run",
        "row 11's rollback",
        "fn a_memory_is_recalled_by_its_words() {",
        "fn a_list_of_16_items_is_cut() {",
    ]
    failed = 0
    for path, held in [
        ("crates/store/src/migrations/0036_stand_in_injection.sql", True),
        ("crates/store/src/migrations/0050_invocation_billing.sql", True),
        ("crates/store/src/migrations/0051_next.sql", False),
        ("crates/store/src/migrations/eval/0012_x.sql", True),
        ("crates/store/src/migrations/eval/0013_x.sql", False),
        ("crates/store/src/lib.rs", False),
    ]:
        if released_migration(path) != held:
            print(f"released migration wrongly judged: {path}")
            failed += 1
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
