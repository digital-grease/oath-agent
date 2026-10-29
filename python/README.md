# Python packages

The Python side is thin. Convenience lives in Python; authority lives in Rust.

| Directory      | What it is                                      |
| -------------- | ----------------------------------------------- |
| `runtime-sdk/` | `oath`, the thin host-call API the model's code uses |
| `kernel/`      | `oath_kernel`, the managed persistent interpreter, and its locked packages |
| `skill-sdk/`   | the invocation-scoped SDK for executable skills |

`oath`'s modules are `fs`, `proc`, `artifacts` and `skills` and `memory`,
`history`, `agents`, `integrations`, `workspace` and `task`: each method is the
direct tool it names, taking that tool's argument names, and answers a typed
record (`_records.py`) naming the operation it was. `handles.py` holds the
handles a saved namespace keeps by identity, `ArtifactRef`, `ProcessHandle`,
`MemoryRef`, `AgentHandle`, `TaskRef` and `ChangeSetRef`, which the host
validates before a restore.

`runtime-sdk/` also holds `oath.plugin`, the protocol a runtime plugin
written in Python serves: a telemetry exporter subclasses `TelemetryExporter`,
implements `export`, and calls `serve`. It runs on the plugin's own
environment's interpreter, in a sandbox with no network, and the host sends
what it renders.

Nothing here is installed from this directory. The host embeds these sources
in its binary and writes them out when it provisions the managed runtime with
`uv`, beside a pinned CPython and the packages `kernel/requirements.lock`
names, every one pinned and hashed. So the Python a kernel runs is the Python
its host was built with.

`kernel/requirements.in` is what the lock is made from. To change it:

```console
$ uv pip compile python/kernel/requirements.in --generate-hashes \
    --python-version 3.13 --universal --no-header -o python/kernel/requirements.lock
```

A new source file must also be listed in
`crates/execution/src/python/sources.rs`; a test fails until it is.

The kernel runs inside the session's sandbox with no privileged bypass, speaks
newline-delimited JSON over its standard streams, and holds working state only:
the host holds everything canonical.
