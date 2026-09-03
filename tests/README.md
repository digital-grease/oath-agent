# Cross-crate fixtures and suites

The design asks for first-class, reusable fixtures.

| Directory      | What belongs here                                           |
| -------------- | ----------------------------------------------------------- |
| `fixtures/`    | shared repositories, workspaces, and data used by several suites |
| `contracts/`   | provider and protocol contract suites |
| `adversarial/` | malicious-repository, MCP, and sandbox-escape fixtures |
| `evals/`       | memory and context evaluation cases |

Still empty. `contracts/` waits on a live provider adapter and `adversarial/`
on the sandbox; `evals/` waits on memory and on the evaluation framework
itself. A fixture with nothing to test against is a fixture that rots.

The context compiler *did* arrive, and its constraint-preservation coverage
lives beside it as a crate test rather than here:
`crates/cognition/src/context/compile.rs` asserts that mandatory context is
never silently dropped. `evals/` gets the context cases when there is a scoring
harness to run them under.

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
