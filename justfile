# Cross-language task runner.
#
# Every recipe is a thin wrapper around a command CI runs directly, so CI does
# not depend on `just` being installed and a contributor without it can read
# this file to find the underlying command.

default: check

# Everything CI runs, in the order CI runs it.
check: fmt-check lint deps public-suffix-check model-catalog notices citations exceptions conformance attestation-check test schema-check doc

# Build every crate.
build:
    cargo build --workspace --all-targets

# Install `oath` into ~/.local/bin, the one program a person runs, then say
# what this machine still lacks for it (guide/install.md): what doctor finds
# fails nothing here, since the install is done. `oath-bench` is a
# developer's and is not installed; `oath uninstall` removes what oath made.
install:
    cargo install --path apps/cli --locked --root "$HOME/.local"
    -"$HOME/.local/bin/oath" doctor --environment

# Format the workspace.
fmt:
    cargo fmt --all

# Fail if anything is unformatted.
fmt-check:
    cargo fmt --all -- --check

# Lint with warnings as errors.
lint:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p oath-cli --all-targets --features fault-injection -- -D warnings
    cargo clippy -p oath-execution --all-targets --features fault-injection -- -D warnings
    cargo clippy -p oath-runtime --all-targets --features fault-injection -- -D warnings
    cargo clippy -p oath-store --all-targets --features fault-injection -- -D warnings

# Run every test, as CI does: nextest for the test binaries, and cargo test
# for the doctests nextest does not run.
test:
    cargo nextest run --workspace --profile ci
    cargo test --workspace --doc
    cargo nextest run -p oath-cli --features fault-injection --test fault_matrix --test plan_accounts --test uninstall --profile ci
    cargo nextest run -p oath-execution --features fault-injection --test handle_races --profile ci
    cargo nextest run -p oath-runtime --features fault-injection --test handle_races --profile ci
    cargo nextest run -p oath-store --features fault-injection --test artifact_durability --profile ci

# The tests of the packages changed since `base`, and of every package
# depending on one (scripts/affected_packages.py): the fastest tier, for
# work in progress, never a gate. Anything after `--` goes to nextest: `just
# test-affected HEAD -- eval_live::`.
test-affected base="HEAD" *nextest:
    python3 scripts/affected_packages.py --self-test
    python3 scripts/affected_packages.py --base {{base}} --run -- {{nextest}}

# The deterministic subset: no network, no live model, no wall clock.
#
# Every test in this workspace is deterministic today; the recipe exists so the
# distinction stays visible once live-provider tests land.
test-deterministic:
    cargo nextest run --workspace --profile ci

# Enforce the dependency graph.
deps:
    python3 scripts/check_dependency_direction.py --self-test
    python3 scripts/check_dependency_direction.py

# Check the code against the specification: the checks that need only the
# repository, after their self-test; then, where the design suite in docs/ is
# present, the full check, which runs them again and then its own. docs/ is
# kept out of the repository, so without it only the public checks run, and
# the recipe says the rest did not.
conformance:
    #!/bin/sh
    set -e
    python3 scripts/check_public_conformance.py --self-test
    if [ -d docs ]; then
        python3 docs/tools/check_specification_conformance.py
    else
        python3 scripts/check_public_conformance.py
        echo "docs/ is not in this checkout; the checks against it did not run"
    fi

# A release requires a record that the full conformance run passed on its
# tree, which the design suite in docs/ must be present to make: run this on
# the commit to release, with docs/ a repository of its own and nothing in
# it uncommitted, then commit `attestations/conformance.toml` alone and tag
# that commit (scripts/attest_conformance.py).
attest:
    python3 scripts/attest_conformance.py --write

# Every way a release's check of that record must refuse.
attestation-check:
    python3 scripts/attest_conformance.py --self-test

# Fail if the vendored public suffix list is not what its record says
# (`crates/core/src/public_suffix/`). Offline.
public-suffix-check:
    python3 scripts/refresh_public_suffix_list.py --self-test
    python3 scripts/refresh_public_suffix_list.py --check

# The catalog of well-known models' shape
# (`crates/inference/catalog/models.toml`), refreshed by hand. Offline.
model-catalog:
    python3 scripts/check_model_catalog.py --self-test
    python3 scripts/check_model_catalog.py

# The licence and notice texts of every crate compiled into `oath`, which a
# release's archive carries as THIRD-PARTY-NOTICES.txt, generated in memory
# and checked, never written into the tree. Offline: it reads the packages
# cargo has fetched (`cargo fetch --locked`).
notices:
    python3 scripts/third_party_notices.py --self-test
    python3 scripts/third_party_notices.py --check

# Nothing tracked cites the design documents, which are kept outside the
# repository.
citations:
    python3 scripts/check_citations.py --self-test
    python3 scripts/check_citations.py

# Every marked exception (a lint allowed away, an ignored test, `unsafe`,
# `noqa`, a shellcheck exception) is listed with its reason. `--missing`
# prints an entry to fill in for each one that is not.
exceptions:
    python3 scripts/check_marked_exceptions.py --self-test
    python3 scripts/check_marked_exceptions.py

# Fetch the public suffix list again and rewrite the vendored file and its
# record, by hand: nothing fetches it at run time. Review the diff.
public-suffix-list:
    python3 scripts/refresh_public_suffix_list.py

# Regenerate the protocol schemas.
schema:
    cargo run -q -p oath-cli -- schema emit --out schemas

# Fail if the checked-in schemas are stale.
schema-check:
    cargo run -q -p oath-cli -- schema check --dir schemas

# Dependency licence and advisory policy. Needs `cargo install cargo-deny`.
audit:
    cargo deny check

# Documentation, with broken intra-doc links treated as errors.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
