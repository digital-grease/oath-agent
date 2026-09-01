# Cross-crate fixtures and suites

The design asks for first-class, reusable fixtures.

| Directory      | What belongs here                                           |
| -------------- | ----------------------------------------------------------- |
| `fixtures/`    | shared repositories, workspaces, and data used by several suites |
| `contracts/`   | provider and protocol contract suites |
| `adversarial/` | malicious-repository, MCP, and sandbox-escape fixtures |
| `evals/`       | memory and context evaluation cases |

Empty at. Everything these suites would exercise — providers, the sandbox,
memory, the context compiler — arrives later, and a fixture with nothing to
test against is a fixture that rots.

Per-crate tests live in each crate's own `tests/` directory. The suites are in
`crates/store/tests/` and `crates/inference/tests/`, including
`crates/store/tests/schema_invariants.rs`, which asserts architectural
invariants against the live database schema.
