# Client SDKs

External clients talk to the daemon over the protocol in `crates/protocol`.

| Directory     | What it will be                    |
| ------------- | ---------------------------------- |
| `python/`     | generated Python client            |
| `typescript/` | generated TypeScript client        |

Types here are **generated** from the canonical Rust protocol definitions, not
hand-written. The JSON Schemas they derive from are in `schemas/`, regenerated
with `just schema` and checked for drift in CI.
