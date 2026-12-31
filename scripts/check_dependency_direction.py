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
    # What reads a stranger's file: only the domain it answers in, and only the
    # installed binary may link it, whose hidden subcommand it is. No crate of the
    # host's has a parser of such a file beside its state.
    "oath-look": {"oath-core"},
    # What works a browser over its own protocol: the domain, and nothing of the
    # host's, which starts the browser and hands it the pipe.
    "oath-browser": {"oath-core"},
    "oath-cognition": {"oath-core", "oath-store"},
    "oath-inference": {"oath-core", "oath-telemetry"},
    "oath-execution": {"oath-core", "oath-store", "oath-telemetry"},
    "oath-extensions": {"oath-core", "oath-store", "oath-execution", "oath-telemetry"},
    "oath-protocol": {"oath-core"},
    # The page a person watches an agent's browser on: a client of the client protocol, which
    # each of the clients serves.
    "oath-watching": {"oath-core", "oath-protocol"},
    "oath-runtime": {
        "oath-core",
        "oath-browser",
        "oath-store",
        "oath-cognition",
        "oath-inference",
        "oath-execution",
        "oath-extensions",
        "oath-telemetry",
    },
    "oath-daemon": {
        "oath-core",
        # What a person does by hand in an agent's browser, as it is done.
        "oath-browser",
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
        "oath-look",
        "oath-watching",
    },
    "oath-tui": {"oath-core", "oath-protocol", "oath-telemetry", "oath-watching"},
    # The editor adapter: a client of the client protocol, held to what the
    # shell is held to, and no further.
    "oath-acp": {"oath-core", "oath-protocol", "oath-watching"},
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

# Edges a crate's own tests alone may have, among its dev-dependencies and nowhere
# else: never part of what is built to be run.
TESTS_ONLY: dict[str, set[str]] = {
    # The sandbox a stranger's file is read in, driven with the installed binary; and
    # what speaks to a browser, working the page a person watches one on as they would.
    "oath-cli": {"oath-execution", "oath-browser"},
    # What speaks to a browser, driving one in the sandbox it is started in.
    "oath-execution": {"oath-browser"},
    # What reads such a file, called as it is where a library's test has no binary.
    "oath-runtime": {"oath-look"},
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


def dependency_entries(manifest: dict) -> list[tuple[str, object]]:
    """Every dependency a manifest declares, as (package, spec) pairs.

    Read from the parsed manifest, not its lines, because Cargo spells one
    entry several ways: an inline table, a `[dependencies.image]` table,
    dotted keys, or a rename under a key of its own. A line matcher sees the
    first and misses the rest. Walks the workspace root's
    `[workspace.dependencies]`, where a workspace dependency is actually
    declared, and the target-conditional tables, for the reason
    `declared_dependencies` does.
    """
    entries: list[tuple[str, object]] = []

    def collect(table: dict, sections: tuple[str, ...]) -> None:
        for section in sections:
            for key, spec in table.get(section, {}).items():
                entries.append((_resolve(key, spec), spec))

    collect(manifest.get("workspace", {}), ("dependencies",))
    collect(manifest, SECTIONS)
    for target_table in manifest.get("target", {}).values():
        if isinstance(target_table, dict):
            collect(target_table, SECTIONS)
    return entries


def _is_reexport(spec: object) -> bool:
    """Whether an entry is `{ workspace = true }`, the root's declaration."""
    return isinstance(spec, dict) and spec.get("workspace") is True


def exact_feature_problems(path: object, manifest: dict) -> list[str]:
    """What `manifest`, parsed from `path`, declares of `EXACT_FEATURES`'
    crates with other features than theirs: a workspace re-export adding
    none is the root's declaration, checked when the root is."""
    problems = []
    for name, spec in dependency_entries(manifest):
        allowed = EXACT_FEATURES.get(name)
        if allowed is None:
            continue
        # A bare version string names no features, so it is refused too.
        named = set(spec.get("features", [])) if isinstance(spec, dict) else set()
        if _is_reexport(spec):
            # A re-export may add features to the root's, never take any
            # away, so one naming any changes what the root declared.
            if named:
                problems.append(
                    f'{path}: `{name}` re-exported from the workspace must add '
                    f'no features, not {sorted(named)}'
                )
            continue
        if named != allowed:
            problems.append(
                f'{path}: `{name}` must name exactly the features '
                f'{sorted(allowed)}, not {sorted(named)}'
            )
    return problems


def check_exact_features(problems: list[str], manifests: list[tuple[object, dict]]) -> None:
    for path, manifest in manifests:
        problems.extend(exact_feature_problems(path, manifest))


def default_feature_problems(path: object, manifest: dict) -> list[str]:
    """What `manifest`, parsed from `path`, declares of
    `NO_DEFAULT_FEATURES`' crates with their defaults on."""
    problems = []
    for name, spec in dependency_entries(manifest):
        why = NO_DEFAULT_FEATURES.get(name)
        if why is None:
            continue
        # A workspace re-export carries the setting at the workspace root,
        # which this same rule checks when it reaches the root manifest.
        if _is_reexport(spec):
            continue
        # A bare version string is a table with its defaults on.
        # `default_features` is the spelling Cargo accepted before 2024.
        if isinstance(spec, dict):
            defaults = spec.get("default-features", spec.get("default_features", True))
        else:
            defaults = True
        if defaults is not False:
            problems.append(
                f'{path}: `{name}` must be declared with '
                f'default-features = false ({why})'
            )
    return problems


def check_no_default_features(problems: list[str], manifests: list[tuple[object, dict]]) -> None:
    for path, manifest in manifests:
        problems.extend(default_feature_problems(path, manifest))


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


def workspace_problems(
    root: tuple[object, dict], crates: list[tuple[object, dict]]
) -> tuple[list[str], set[str]]:
    """Every problem in a workspace, from its parsed manifests, and the crates seen.

    Kept apart from `main`, which only reads the files, so the self-test can
    drive the whole check, the wiring included, over a workspace that exists
    only in memory.
    """
    problems: list[str] = []
    seen: set[str] = set()

    for _path, manifest in crates:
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
        built = declared_dependencies(
            {
                key: (
                    {
                        platform: {k: v for k, v in table.items() if k != "dev-dependencies"}
                        for platform, table in value.items()
                    }
                    if key == "target"
                    else value
                )
                for key, value in manifest.items()
                if key != "dev-dependencies"
            }
        )
        tests_only = TESTS_ONLY.get(name, set()) - built
        for edge in sorted(internal - ALLOWED[name] - tests_only):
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

    # The workspace root included: that is where a workspace dependency is
    # actually declared, and it is the manifest `crate_manifests()` leaves out.
    manifests = [root, *crates]
    check_no_default_features(problems, manifests)
    check_exact_features(problems, manifests)
    return problems, seen


def _load(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def main() -> int:
    root = REPO / "Cargo.toml"
    problems, seen = workspace_problems(
        (root, _load(root)), [(path, _load(path)) for path in crate_manifests()]
    )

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
    # adding one, is refused; the four alone are not. Each fixture is manifest
    # text, parsed as the check parses the real ones, and names which of the two
    # rules must refuse it: the defaults rule, then the exact-features rule. The
    # table, rename, dotted and target forms passed both rules while they read
    # the manifest's lines.
    four = '"png", "jpeg", "gif", "webp"'
    for description, text, defaults_refused, exact_refused in (
        ("the codec with its defaults",
         f'[dependencies]\nimage = {{ version = "0.25", features = [{four}] }}', True, False),
        ("a fifth format",
         f'[dependencies]\nimage = {{ version = "0.25", default-features = false, '
         f'features = [{four}, "avif"] }}', False, True),
        ("a format short",
         '[dependencies]\nimage = { version = "0.25", default-features = false, '
         'features = ["png", "jpeg", "gif"] }', False, True),
        ("a re-export adding rayon",
         '[dependencies]\nimage = { workspace = true, features = ["rayon"] }', False, True),
        ("a re-export adding avif",
         '[dependencies]\nimage = { workspace = true, features = ["avif"] }', False, True),
        ("a re-export naming the four again",
         f'[dependencies]\nimage = {{ workspace = true, features = [{four}] }}', False, True),
        ("a bare version", '[dependencies]\nimage = "0.25.10"', True, True),
        ("a table with its defaults and avif and rayon",
         '[workspace.dependencies.image]\nversion = "0.25.10"\n'
         'features = ["png", "jpeg", "gif", "webp", "avif", "rayon"]', True, True),
        ("a rename adding avif",
         '[dependencies]\ncodec = { package = "image", version = "0.25", '
         'default-features = false, features = ["png", "jpeg", "gif", "webp", "avif"] }',
         False, True),
        ("dotted keys adding rayon",
         '[workspace.dependencies]\nimage.version = "0.25.10"\n'
         'image.features = ["png", "jpeg", "gif", "webp", "rayon"]\n'
         'image.default-features = false', False, True),
        ("a target table with its defaults",
         "[target.'cfg(unix)'.dependencies.image]\nversion = \"0.25.10\"\n"
         f'features = [{four}]', True, False),
        ("a validator with its defaults",
         '[workspace.dependencies]\njsonschema = "0.56"', True, False),
        ("the four alone",
         f'[dependencies]\nimage = {{ version = "0.25", default-features = false, '
         f'features = [{four}] }}', False, False),
        ("the four alone as a table",
         '[workspace.dependencies.image]\nversion = "0.25.10"\ndefault-features = false\n'
         f'features = [{four}]', False, False),
        ("the four alone in the legacy spelling",
         f'[workspace.dependencies]\nimage = {{ version = "0.25", default_features = false, '
         f'features = [{four}] }}', False, False),
        ("a plain re-export", '[dependencies]\nimage = { workspace = true }', False, False),
        ("a validator without its defaults",
         '[workspace.dependencies]\njsonschema = { version = "0.56", default-features = false }',
         False, False),
    ):
        manifest = tomllib.loads(text)
        defaults = bool(default_feature_problems("fixture", manifest))
        exact = bool(exact_feature_problems("fixture", manifest))
        right = (defaults, exact) == (defaults_refused, exact_refused)
        if not right:
            failures += 1
        caught = defaults or exact
        print(f"  {'caught' if caught else 'passed'}: {description}"
              f"{'' if right else f' (WRONG: defaults {defaults}, exact {exact})'}")

    # The rules are only as good as their call: a workspace whose root turns
    # the codec's defaults on and whose crate re-exports it with a fifth
    # format must be refused by `workspace_problems`, which `main` runs.
    problems, _seen = workspace_problems(
        ("root", tomllib.loads('[workspace.dependencies]\nimage = "0.25.10"')),
        [("crate", tomllib.loads(
            '[package]\nname = "oath-inference"\n'
            '[dependencies]\nimage = { workspace = true, features = ["avif"] }'
        ))],
    )
    wired = (
        any(problem.startswith("root: `image` must be declared with default-features") for problem in problems)
        and any(problem.startswith("crate: `image` re-exported") for problem in problems)
    )
    if not wired:
        failures += 1
    print(f"  {'caught' if wired else 'MISSED'}: a bad workspace, through the check main runs")

    if failures:
        print(f"{failures} evasion(s) not caught", file=sys.stderr)
        return 1
    print("self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    raise SystemExit(main())
