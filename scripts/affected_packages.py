#!/usr/bin/env python3
"""The workspace packages a change touches, and every package depending on one.

The fastest tier of testing, for work in progress: `just test-affected` runs
these packages' tests rather than the whole workspace's. It is a shortcut while
a change is made, never a gate: `just test` runs everything before a commit,
runs it all twice.

A changed file belongs to the workspace package whose directory holds it. A
package is affected where it holds a changed file, or depends on an affected
package as a normal, build or development dependency, since a package's tests
are built with its development dependencies. A changed file no package holds
is mapped by `PATHS`, the top-level directories this workspace's tests read
by path, each to the packages whose tests read it; a file under `NO_TESTS`
affects no package; and any other, the workspace's `Cargo.toml`, `Cargo.lock`,
the nextest configuration or the toolchain among them, affects every package.

The change is the working tree against `--base` (default `HEAD`): staged and
unstaged edits, deletions, and files Git does not track and does not ignore.

    python3 scripts/affected_packages.py                 # the packages, a line each
    python3 scripts/affected_packages.py --base main     # since `main`
    python3 scripts/affected_packages.py --run [-- ...]  # and run their tests
    python3 scripts/affected_packages.py --self-test
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import deque
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# The top-level directories that are no package's but that tests read by
# path, each to the packages whose tests read it. Found by searching the
# tests for paths built into each directory (2026-11-13). Heuristic: a test
# that comes to read one of them from another package is missed here until
# this is extended, and found by `just test` before its commit.
PATHS: dict[str, set[str]] = {
    "examples": {"oath-cli", "oath-extensions"},
    "guide": {"oath-cli", "oath-tui"},
    "python": {"oath-cli", "oath-execution", "oath-runtime", "oath-store"},
    "schemas": {"oath-cli", "oath-extensions", "oath-protocol", "oath-runtime"},
    "scripts": {"oath-extensions", "oath-runtime"},
    "sdk": {"oath-execution"},
    "tests/evals": {"oath-cli", "oath-runtime"},
}

# What no test reads: CI's workflows, which actionlint checks, and the
# design suite, which Git does not track and the conformance script reads.
NO_TESTS: set[str] = {".github", "docs"}

EVERYTHING = "*"


def owner(path: str, packages: dict[str, str]) -> set[str]:
    """The packages a change to `path`, relative to the workspace, affects
    directly: `packages` maps each package's name to its directory, relative
    to the workspace. `{EVERYTHING}` for a file that affects every package.
    """
    parts = Path(path).parts
    held = [
        (len(Path(directory).parts), name)
        for name, directory in packages.items()
        if directory and parts[: len(Path(directory).parts)] == Path(directory).parts
    ]
    if held:
        return {max(held)[1]}
    for directory, readers in PATHS.items():
        if parts[: len(Path(directory).parts)] == Path(directory).parts:
            return set(readers)
    if parts and parts[0] in NO_TESTS:
        return set()
    return {EVERYTHING}


def closure(direct: set[str], dependents: dict[str, set[str]]) -> set[str]:
    """`direct`, and every package depending on one of them, directly or
    through others: `dependents` maps a package to those depending on it."""
    seen = set(direct)
    queue = deque(direct)
    while queue:
        for dependent in dependents.get(queue.popleft(), ()):
            if dependent not in seen:
                seen.add(dependent)
                queue.append(dependent)
    return seen


def affected(
    changed: list[str], packages: dict[str, str], dependents: dict[str, set[str]]
) -> set[str]:
    """The packages `changed` affects: every package where a file affects
    them all."""
    direct: set[str] = set()
    for path in changed:
        direct |= owner(path, packages)
    if EVERYTHING in direct:
        return set(packages)
    return closure(direct, dependents)


def changed_files(base: str) -> list[str]:
    def git(*arguments: str) -> list[str]:
        out = subprocess.run(
            ["git", *arguments], cwd=REPO, check=True, capture_output=True, text=True
        ).stdout
        return [line for line in out.splitlines() if line]

    return sorted(
        set(git("diff", "--name-only", "--no-renames", base))
        | set(git("ls-files", "--others", "--exclude-standard"))
    )


def workspace() -> tuple[dict[str, str], dict[str, set[str]]]:
    """Each workspace package's directory, and the workspace packages
    depending on each, from `cargo metadata`, which builds nothing."""
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=REPO,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    members = set(metadata["workspace_members"])
    root = Path(metadata["workspace_root"])
    names = {p["id"]: p["name"] for p in metadata["packages"] if p["id"] in members}
    packages = {
        p["name"]: Path(p["manifest_path"]).parent.relative_to(root).as_posix()
        for p in metadata["packages"]
        if p["id"] in members
    }
    dependents: dict[str, set[str]] = {name: set() for name in packages}
    for node in metadata["resolve"]["nodes"]:
        if node["id"] not in members:
            continue
        for dep in node["deps"]:
            if dep["pkg"] in members:
                dependents[names[dep["pkg"]]].add(names[node["id"]])
    return packages, dependents


def main(arguments: list[str]) -> int:
    passed: list[str] = []
    if "--" in arguments:
        at = arguments.index("--")
        arguments, passed = arguments[:at], arguments[at + 1 :]
    base = "HEAD"
    if "--base" in arguments:
        base = arguments[arguments.index("--base") + 1]
    packages, dependents = workspace()
    changed = changed_files(base)
    found = affected(changed, packages, dependents)
    widest = [path for path in changed if EVERYTHING in owner(path, packages)]
    if widest:
        print(
            f"every package is affected: {', '.join(widest[:3])}"
            f"{' and more' if len(widest) > 3 else ''} belong(s) to none",
            file=sys.stderr,
        )
    if not found:
        print(
            f"no package is affected by the {len(changed)} file(s) changed since {base}",
            file=sys.stderr,
        )
        return 0
    if "--run" not in arguments:
        for name in sorted(found):
            print(name)
        return 0
    if found == set(packages):
        selection = ["--workspace"]
    else:
        selection = [flag for name in sorted(found) for flag in ("-p", name)]
    command = ["cargo", "nextest", "run", "--profile", "ci", *selection, *passed]
    print(
        f"{len(found)} of {len(packages)} package(s) affected by "
        f"{len(changed)} file(s) changed since {base}: {' '.join(command)}",
        file=sys.stderr,
    )
    return subprocess.run(command, cwd=REPO, check=False).returncode


def self_test() -> int:
    packages = {
        "core": "crates/core",
        "store": "crates/store",
        "runtime": "crates/runtime",
        "cli": "apps/cli",
        "contracts": "tests/contracts",
        "oath-cli": "apps/oath-cli",
        "oath-runtime": "crates/oath-runtime",
        "oath-tui": "apps/oath-tui",
    }
    dependents = {
        "core": {"store", "runtime"},
        "store": {"runtime"},
        "runtime": {"cli", "contracts"},
        "cli": set(),
        "contracts": set(),
    }
    cases: list[tuple[list[str], set[str]]] = [
        # A package's own file: it and what depends on it, transitively.
        (["crates/store/src/lib.rs"], {"store", "runtime", "cli", "contracts"}),
        # The innermost package wins; a sibling directory is not a package.
        (["apps/cli/tests/scratch.rs"], {"cli"}),
        (["tests/contracts/src/lib.rs"], {"contracts"}),
        # A directory tests read, to its readers; a name that only begins
        # with a package's is not that package's.
        (["tests/evals/search/case.toml"], {"oath-cli", "oath-runtime"}),
        (["guide/shell.md"], {"oath-cli", "oath-tui"}),
        (["crates/storeroom/x.rs"], set(packages)),
        # What no test reads.
        ([".github/workflows/ci.yml", "docs/x.md"], set()),
        # A workspace file affects everything.
        (["Cargo.lock"], set(packages)),
        (["crates/core/src/lib.rs", ".config/nextest.toml"], set(packages)),
    ]
    failures = 0
    for changed, expected in cases:
        got = affected(changed, packages, dependents)
        if got != expected:
            failures += 1
            print(
                f"{changed}: expected {sorted(expected)}, got {sorted(got)}",
                file=sys.stderr,
            )
    if failures:
        print(f"{failures} case(s) wrong", file=sys.stderr)
        return 1
    print("self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    raise SystemExit(main(sys.argv[1:]))
