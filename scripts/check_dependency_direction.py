#!/usr/bin/env python3
"""Enforce the workspace's dependency direction.

The design fixes the intended graph, makes it non-negotiable:

    Core domain types MUST remain independent from provider APIs, SQLite, UI
    libraries, sandbox backends, and interoperability protocols.

A dependency edge is cheap to add and expensive to remove once code leans on it,
so the graph is checked rather than documented. This script reads the declared
path dependencies in each crate's Cargo.toml; it does not need cargo metadata,
so it runs before anything is built.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Which internal crates each crate may depend on. Absent from a list means the
# edge is forbidden; an empty list means the crate depends on nothing internal.
#
# Derived:
#
#     core
#      |
#      +-- store, cognition, inference, execution, telemetry, extensions
#                                                      |
#                                                    runtime
#                                                      |
#                                             daemon / cli / tui
ALLOWED: dict[str, set[str]] = {
    "oath-core": set(),
    "oath-store": {"oath-core"},
    "oath-telemetry": {"oath-core"},
    "oath-cognition": {"oath-core", "oath-store"},
    "oath-inference": {"oath-core", "oath-telemetry"},
    "oath-execution": {"oath-core", "oath-store", "oath-telemetry"},
    "oath-extensions": {"oath-core", "oath-store", "oath-execution", "oath-telemetry"},
    "oath-protocol": {"oath-core"},
    "oath-runtime": {
        "oath-core",
        "oath-store",
        "oath-cognition",
        "oath-inference",
        "oath-execution",
        "oath-extensions",
        "oath-telemetry",
    },
    "oath-daemon": {
        "oath-core",
        "oath-store",
        "oath-cognition",
        "oath-inference",
        "oath-execution",
        "oath-extensions",
        "oath-runtime",
        "oath-protocol",
        "oath-telemetry",
    },
    "oath-cli": {
        "oath-core",
        "oath-store",
        "oath-runtime",
        "oath-protocol",
        "oath-telemetry",
        "oath-daemon",
        "oath-tui",
        "oath-acp",
    },
    "oath-tui": {"oath-core", "oath-protocol", "oath-telemetry"},
    # The editor adapter: a client of the client protocol, held to what the
    # shell is held to, and no further.
    "oath-acp": {"oath-core", "oath-protocol"},
    # The provider contract suite: the adapters and the domain they speak, and
    # nothing of the host's.
    "oath-contracts": {"oath-core", "oath-inference"},
    # The runtime benchmarks: the host's own parts, the daemon included,
    # measured from outside them; never the installed binary, and never a
    # dependency of anything.
    "oath-benchmarks": {
        "oath-core",
        "oath-store",
        "oath-cognition",
        "oath-inference",
        "oath-execution",
        "oath-runtime",
        "oath-protocol",
        "oath-daemon",
    },
}

# External crates `core` must never pull in, by category, with the decision that
# forbids each. Checked by name because that is what a reviewer would look for.
FORBIDDEN_IN_CORE: dict[str, str] = {
    "rusqlite": "SQLite: core stays storage independent",
    "libsqlite3-sys": "SQLite",
    "sqlx": "a database driver",
    "reqwest": "an HTTP client; providers live behind oath-inference",
    "hyper": "an HTTP stack",
    "ratatui": "a UI library",
    "crossterm": "a terminal library",
    "tokio": "an async runtime; core is pure domain semantics",
    "async-trait": "an async runtime concern",
    "zstd": "a storage encoding; artifacts are stored by oath-store",
    "blake3": "a storage digest; artifacts are stored by oath-store",
    "image": "an image codec; images are decoded and scaled by oath-inference",
}


# Dependencies that must never be declared with their default features, and why.
#
# A feature flag is not a style choice when the defaults change what the code is
# allowed to reach. `jsonschema`'s defaults include `resolve-http`,
# `resolve-file` and `reqwest`: with them on, validating a schema can fetch a URL
# or read a path chosen by whoever wrote the schema, from inside the host, at
# validation time. The design forbids that, and a schema crossing a provider
# boundary is untrusted input, so the flag is the difference between a validator
# and a request-forgery primitive. Checked here because `cargo add` restores
# defaults silently.
NO_DEFAULT_FEATURES: dict[str, str] = {
    'jsonschema': 'default features add HTTP and filesystem $ref resolution',
    'image': 'default features add rayon and a decoder for every format, not the four a model is shown',
}

# The features a dependency declared without its defaults may name, exactly:
# the image codec decodes the four formats a model is shown and no other, so
# no decoder the host never needs is in the build.
EXACT_FEATURES: dict[str, set[str]] = {
    'image': {'png', 'jpeg', 'gif', 'webp'},
}


def exact_feature_problems(manifest: object, text: str) -> list[str]:
    """What `text`, a manifest's, declares of `EXACT_FEATURES`' crates
    with other features than theirs: a workspace re-export adding none is
    the root's declaration, checked when the root is."""
    problems = []
    for line in text.splitlines():
        stripped = line.strip()
        for name, allowed in EXACT_FEATURES.items():
            if not (stripped.startswith(f'{name} ') or stripped.startswith(f'{name}=')):
                continue
            if 'workspace = true' in stripped and 'features' not in stripped:
                continue
            found = re.search(r'features\s*=\s*\[([^\]]*)\]', stripped)
            named = set(re.findall(r'"([^"]+)"', found.group(1))) if found else set()
            if named != allowed:
                problems.append(
                    f'{manifest}: `{name}` must name exactly the features '
                    f'{sorted(allowed)}, not {sorted(named)}'
                )
    return problems


def check_exact_features(problems: list[str]) -> None:
    for manifest in [REPO / 'Cargo.toml', *crate_manifests()]:
        problems.extend(exact_feature_problems(manifest, manifest.read_text()))


def default_feature_problems(manifest: object, text: str) -> list[str]:
    """What `text`, a manifest's, declares of `NO_DEFAULT_FEATURES`' crates
    with their defaults on."""
    problems = []
    for name, why in NO_DEFAULT_FEATURES.items():
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith(f'{name} ') and not stripped.startswith(f'{name}='):
                continue
            if '=' not in stripped:
                continue
            # A workspace re-export carries the setting at the workspace root,
            # which this same loop checks when it reaches the root manifest.
            if 'workspace = true' in stripped:
                continue
            if 'default-features = false' not in stripped:
                problems.append(
                    f'{manifest}: `{name}` must be declared with '
                    f'default-features = false ({why})'
                )
    return problems


def check_no_default_features(problems: list[str]) -> None:
    # The workspace root included: that is where a workspace dependency is
    # actually declared, and it is the manifest `crate_manifests()` leaves out.
    for manifest in [REPO / 'Cargo.toml', *crate_manifests()]:
        problems.extend(default_feature_problems(manifest, manifest.read_text()))


def crate_manifests() -> list[Path]:
    return sorted(
        [
            *(REPO / "crates").glob("*/Cargo.toml"),
            *(REPO / "apps").glob("*/Cargo.toml"),
            *(REPO / "tests").glob("*/Cargo.toml"),
        ]
    )


SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def _resolve(key: str, spec: object) -> str:
    """The real package name behind a dependency entry.

    A Cargo key is the *rename*, not the package: `sneaky = { package =
    "rusqlite" }` declares a dependency on rusqlite under another name. Checking
    the key would miss it, and a rename is the ordinary way to depend on two
    versions of a crate rather than an exotic manoeuvre.
    """
    if isinstance(spec, dict):
        return spec.get("package", key)
    return key


def declared_dependencies(manifest: dict) -> set[str]:
    """Every package this crate depends on, however the entry is spelled.

    Walks the target-conditional tables as well as the top-level ones, because
    `[target.'cfg(unix)'.dependencies]` is a dependency like any other and a
    platform backend is exactly where a forbidden edge would be introduced.
    """
    names: set[str] = set()

    def collect(table: dict) -> None:
        for section in SECTIONS:
            for key, spec in table.get(section, {}).items():
                names.add(_resolve(key, spec))

    collect(manifest)
    for target_table in manifest.get("target", {}).values():
        if isinstance(target_table, dict):
            collect(target_table)
    return names


def main() -> int:
    problems: list[str] = []
    seen: set[str] = set()

    for path in crate_manifests():
        with path.open("rb") as handle:
            manifest = tomllib.load(handle)
        name = manifest["package"]["name"]
        seen.add(name)

        if name not in ALLOWED:
            problems.append(
                f"{name}: not listed in the dependency policy; add it to "
                f"{Path(__file__).name} with the edges it may have"
            )
            continue

        dependencies = declared_dependencies(manifest)
        internal = {d for d in dependencies if d.startswith("oath-")}
        # A crate's own tests may turn on a feature of the crate itself by
        # naming it among its dev-dependencies, as oath-execution does for
        # the egress gateway's test seam. That is no edge between crates; naming
        # itself anywhere else would be.
        if name in internal and name in manifest.get("dev-dependencies", {}) and not any(
            name in manifest.get(section, {}) for section in ("dependencies", "build-dependencies")
        ):
            internal.discard(name)
        for edge in sorted(internal - ALLOWED[name]):
            problems.append(
                f"{name} -> {edge}: forbidden dependency direction "
                f"(the layers point one way)"
            )

        if name == "oath-core":
            for dependency in sorted(dependencies):
                if dependency in FORBIDDEN_IN_CORE:
                    problems.append(
                        f"oath-core -> {dependency}: core must not depend on "
                        f"{FORBIDDEN_IN_CORE[dependency]}"
                    )

    for missing in sorted(set(ALLOWED) - seen):
        problems.append(f"{missing}: named in the dependency policy but no crate was found")

    check_no_default_features(problems)
    check_exact_features(problems)

    if problems:
        print("dependency direction violations:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1

    print(f"dependency direction ok ({len(seen)} crates)")
    return 0


def self_test() -> int:
    """Prove the checker catches the forms that used to evade it.

    A checker nobody has tried to fool is a checker nobody knows the limits of.
    Each fixture is a manifest shape that passed before the resolution and
    target-table fixes above.
    """
    cases = [
        (
            "a renamed internal edge",
            {
                "package": {"name": "oath-core"},
                "dependencies": {"innocuous": {"package": "oath-store", "path": "../store"}},
            },
        ),
        (
            "a renamed forbidden external",
            {
                "package": {"name": "oath-core"},
                "dependencies": {"db": {"package": "rusqlite", "version": "0"}},
            },
        ),
        (
            "a forbidden edge behind a target table",
            {
                "package": {"name": "oath-core"},
                "target": {
                    "cfg(unix)": {"dependencies": {"rusqlite": {"version": "0"}}}
                },
            },
        ),
        (
            "a forbidden edge in dev-dependencies",
            {
                "package": {"name": "oath-core"},
                "dev-dependencies": {"tokio": {"version": "1"}},
            },
        ),
        (
            "an image codec in core",
            {
                "package": {"name": "oath-core"},
                "dependencies": {"image": {"version": "0.25"}},
            },
        ),
    ]

    failures = 0
    for description, manifest in cases:
        name = manifest["package"]["name"]
        dependencies = declared_dependencies(manifest)
        caught = any(d in FORBIDDEN_IN_CORE for d in dependencies) or bool(
            {d for d in dependencies if d.startswith("oath-")} - ALLOWED[name]
        )
        status = "caught" if caught else "MISSED"
        if not caught:
            failures += 1
        print(f"  {status}: {description}")

    # The codec with its defaults, with a feature past its four, or a re-export
    # adding one, is refused; the four alone are not.
    four = '"png", "jpeg", "gif", "webp"'
    for description, line, refused in (
        ("the codec with its defaults", f'image = {{ version = "0.25", features = [{four}] }}', True),
        ("a fifth format", f'image = {{ version = "0.25", default-features = false, '
         f'features = [{four}, "avif"] }}', True),
        ("a format short", 'image = { version = "0.25", default-features = false, '
         'features = ["png", "jpeg", "gif"] }', True),
        ("a re-export adding rayon", 'image = { workspace = true, features = ["rayon"] }', True),
        ("the four alone", f'image = {{ version = "0.25", default-features = false, '
         f'features = [{four}] }}', False),
        ("a plain re-export", 'image = { workspace = true }', False),
    ):
        caught = bool(default_feature_problems("fixture", line) + exact_feature_problems("fixture", line))
        if caught != refused:
            failures += 1
        print(f"  {'caught' if caught else 'passed'}: {description}"
              f"{'' if caught == refused else ' (WRONG)'}")

    if failures:
        print(f"{failures} evasion(s) not caught", file=sys.stderr)
        return 1
    print("self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    raise SystemExit(main())
