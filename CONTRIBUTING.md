# Contributing to oath

Issues and pull requests are both welcome. A small fix can go straight to a
pull request; for a large change, an issue first lets us agree on its shape
before you spend the time.

- **A bug, a request or a documentation problem:** open an
  [issue](https://github.com/digital-grease/oath-agent/issues/new/choose).
- **A question about using oath:** ask in
  [Discussions](https://github.com/digital-grease/oath-agent/discussions).
- **A vulnerability:** report it privately, as [SECURITY.md](SECURITY.md)
  says, never in an issue.

Taking part means keeping to the [code of conduct](CODE_OF_CONDUCT.md).

## Building

You need:

- the Rust toolchain `rust-toolchain.toml` names, which rustup installs when
  you build;
- **bubblewrap** and **prlimit** (from util-linux), since the sandbox's
  tests run real sandboxes, and a delegated cgroup, which a desktop session
  has (the [install guide](guide/install.md) says what to do over SSH);
- **uv**, for the Python tests;
- **cargo-nextest**, the test runner CI uses, at the version
  `.github/workflows/ci.yml` installs;
- **Python 3**, for the scripts in `scripts/`;
- optionally **just**, whose recipes each wrap commands you can also run
  yourself, and **cargo-deny** for `just audit`.

```sh
cargo build --workspace
cargo nextest run --workspace   # the tests, as CI runs them
cargo test --workspace --doc    # the doctests, which nextest does not run
just check                      # everything CI runs
```

Without bubblewrap or uv, the tests that need them fail rather than skip.

## Where things live

```text
directory          read first     what it is for
crates/core        src/lib.rs     the domain: ids, records, events, pure rules
crates/store       src/lib.rs     SQLite, the ledger, repositories, artifacts
crates/cognition   src/lib.rs     the context compiler, task state, memory rules
crates/inference   src/lib.rs     the model contract, routing, adapters, OAuth
crates/execution   src/lib.rs     the broker, sandbox, processes, workspaces
crates/extensions  src/lib.rs     extensions; the MCP, A2A and plugin clients
crates/runtime     src/lib.rs     the agent loop, sessions, children, recovery
crates/protocol    src/lib.rs     the public client protocol and its schemas
crates/telemetry   src/lib.rs     traces and evaluation records, pure
apps/cli           src/main.rs    `oath`, the one installed executable
apps/daemon        src/lib.rs     the host service behind the client protocol
apps/tui           src/lib.rs     the shell, presentation only
apps/acp           src/lib.rs     the editor adapter behind `oath acp`
python/            README.md      the `oath` SDK, the kernel, the skill runner
tests/contracts    ../README.md   the provider contract suite
tests/benchmarks   src/lib.rs     `oath-bench`, the runtime benchmarks
tests/evals        ../README.md   the case corpus, search and held-out
guide/             README.md      the person's guide
examples/          README.md      an example of each file the host reads, tested
```

Each crate's `lib.rs` says what it owns. Read it before adding to one.

Dependencies point one way, and `scripts/check_dependency_direction.py`
holds them to it: `core` never depends on SQLite, a provider's SDK, a UI
library, a sandbox backend, or an interoperability protocol.

## The rules a change keeps

oath's design rests on a few rules, and a change that breaks one is not
merged however useful it is otherwise. Several are held by tests.

- **The ledger is the record.** Every step is an event. The conversation a
  person sees is rebuilt from the events, never the other way round, and the
  current-state tables, which say what is true now, commit with the events
  that say how it got there.
- **Authority comes from grants and policy alone.** A repository's files, a
  skill, an MCP server's descriptions and a model's words can ask for
  anything and grant nothing. Direct tools and Python code go through the
  same checks, and a child agent never gets more than its parent.
- **Fail closed.** A default that cannot evaluate policy denies, a partly
  built grant authorizes nothing, and a security boundary is never stubbed
  to say yes.
- **The sandbox always holds.** Approving a call never turns it off, and a
  machine that cannot build one runs nothing.
- **An effect whose outcome is unknown is never repeated on a guess.** It is
  confirmed, or the person decides.
- **The model is a replaceable part.** Nothing depends on a provider keeping
  the conversation or its reasoning, Python never holds the authoritative
  state, and a reusable agent profile never names a current model.
- **Memory goes through its pipeline.** What an agent infers becomes memory
  only through it, and a search index is never the memory itself.
- **Typed over generic.** An explicit domain type rather than a JSON blob.
  The protocol's types are not the domain model, and the domain model is
  not the wire format.
- **Large data goes to artifacts,** not into events.
- **A provisional number says so.** Where a rule needs a number nobody has
  measured yet, a bound or a chunk size, its doc comment says it is
  provisional and why it was chosen.

## Tests

Tests are deterministic: `oath_core::testing::DeterministicWorld` gives
reproducible identifiers and `FixedClock` reproducible time, and nothing in
the domain reads the wall clock. Name a test after what it protects, so its
name says what breaks when it fails.

What a change needs depends on what it touches:

- security or persistence: deterministic tests;
- a provider: the contract suite in `tests/contracts`;
- capabilities: attenuation and authorization tests;
- the sandbox: adversarial tests, a process trying to get out;
- recovery: fault injection, which kills the real binary at each point;
- memory: provenance, scope and hallucination tests;
- context: tests that critical context and constraints survive compilation.

Each crate's integration tests build one binary, `integration`, so a test
is named `<file>::<test>`: `cargo nextest run -p oath-runtime --test
integration eval_live::` runs one file's. The fault injection matrix and a
few other suites need a feature; `just test` runs them all.

While you work, `just test-affected` runs the tests of what you changed and
of everything depending on it. Before you open a large pull request, run
`just check`, which takes the better part of half an hour.

## Pull requests

- One change per pull request, with tests, and CI passing.
- Commits follow the history's style: a type, `feat`, `fix`, `docs`, `test`
  or `chore`, optionally with a scope such as `feat(store):`, then what
  changed and why. A pull request is squashed when it is merged, so its
  title and description become the commit's.
- Run `cargo fmt --all` and `just lint` (clippy, warnings as errors).
- Comments and documentation say what the code does and why, in their own
  words. `just citations` fails a line that points outside the repository,
  to a document's section or a numbered decision, instead.
- Where a change alters what a person sees, the guide, the help text and the
  README say so in the same pull request.
- Generated files are generated, never edited: `just schema` writes
  `schemas/` from the protocol's types, and CI fails when they are stale.

## Licence

oath is licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)), or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option, as the
[README](README.md#licence) says.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
