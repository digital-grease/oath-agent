# Python packages

The Python side is thin. Convenience lives in Python; authority lives in Rust.

| Directory      | What it will be                              |
| -------------- | -------------------------------------------- |
| `runtime-sdk/` | the thin host-call API the model's code uses  |
| `kernel/`      | the managed persistent interpreter process    |
| `skill-sdk/`   | the invocation-scoped SDK for executable skills |

Nothing here exists yet, and that ordering is deliberate. The design puts the
Python kernel inside the execution sandbox with no privileged bypass,
persistent code execution must not enter the project as an unsandboxed
shortcut. The capability and sandbox foundations and the workspace abstraction
come first.

Also leaves the managed Python distribution mechanism unresolved — `uv`, a
standalone CPython build, or another reproducible mechanism — so no tooling is
committed here yet.
