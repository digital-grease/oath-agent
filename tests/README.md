# Cross-crate fixtures and suites

The design asks for first-class, reusable fixtures.

| Directory      | What belongs here                                           |
| -------------- | ----------------------------------------------------------- |
| `fixtures/`    | shared repositories, workspaces, and data used by several suites |
| `contracts/`   | provider and protocol contract suites |
| `adversarial/` | malicious-repository, MCP, and sandbox-escape fixtures |
| `evals/`       | the evaluation case corpus: `search/` and sealed `heldout/` cases |

`contracts/` is the provider contract suite, filled: a workspace crate,
`oath-contracts`, that runs `oath-inference`'s `probe` checks against the
scripted model and against a loopback server for each live wire format, and
checks across them that errors normalize alike, that a context is handed from
one to another whole, and that a refusal stays a refusal. Its live subset runs
only by hand, with a credential: `cargo test -p oath-contracts --test live --
--ignored`, the deployment named in the environment as
`tests/contracts/tests/live.rs` says. `oath model probe` runs the same checks
against a configured deployment and records what they found.

`evals/` is the project's evaluation case corpus, begun: one TOML case per
file, reviewed like code. A case under `search/` may be read by anyone working
on the harness, a proposer included; one under `heldout/` is sealed, run only
when `oath eval run --held-out <purpose>` names why, and never shown to what it
evaluates. The set is where the file is, and a case that says otherwise is
refused. A case in this repository is readable by anyone working on it, an
agent improving the harness among them, so the project keeps its held-out cases
elsewhere, in a private corpus outside the repository that `eval.toml`'s
`[corpus] held_out` names, read beside this one; `evals/` holds search cases,
and the harness's own tests keep the held-out case they need as a fixture,
`apps/cli/tests/fixtures/eval-held-out/`. `oath eval cases` lists them, `oath
eval run` runs them in a lab of its own under the data directory, and
`apps/cli/tests/eval_commands.rs` runs the search set through the installed
binary, so every search case must pass.

`adversarial/` is still empty. The sandbox's adversarial tests live beside
it, in `crates/execution/tests/sandbox_adversarial.rs`, until fixtures several
suites share appear. A fixture with nothing to test against is a fixture that
rots.

The context compiler *did* arrive, and its constraint-preservation coverage
lives beside it as a crate test rather than here:
`crates/cognition/src/context/compile.rs` asserts that mandatory context is
never silently dropped.

Per-crate tests live in each crate's own `tests/` directory:

```text
crates/store/tests/            the ledger, repositories, artifacts, and
                               schema_invariants.rs, which asserts architectural
                               invariants against the live database schema
crates/inference/tests/        the scripted model against the provider contract
crates/execution/tests/        the capability SDK through a real broker,
                               including the workspace-containment regressions
crates/runtime/tests/          the agent loop against a scripted model
apps/cli/tests/                the vertical slice through the installed binary
```
