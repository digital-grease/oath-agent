# Python packages

The Python side is thin. Convenience lives in Python; authority lives in Rust.

| Directory      | What it is                                      |
| -------------- | ----------------------------------------------- |
| `runtime-sdk/` | `oath`, the thin host-call API the model's code uses |
| `kernel/`      | `oath_kernel`, the managed persistent interpreter, and its locked packages |
| `skill-sdk/`   | the invocation-scoped SDK for executable skills |

`oath`'s modules are `fs`, `proc`, `artifacts` and `skills` and `memory`,
`history`, `agents`, `integrations`, `workspace` and `task`: each method is the
direct tool it names, taking that tool's argument names, and answers what the
tool's value says, naming the operation it was in `operation_id`: a typed
record (`_records.py`), a `RunResult` or `ProcessHandle` from `proc`, or the
value as a dict from `fs` and `artifacts`. A skill export's answer is the
export's own value, and names none. A value that names nothing where a call
wants an identity, or that JSON cannot write, raises `InvalidArguments` before
anything is sent. A call that needs a person's approval asks them and waits for
the answer inside the execution, the time waited not counted against its
timeout, and raises `CapabilityDenied` if they say no; `ApprovalRequired` is
raised only where no one can be asked, in an evaluation lab and from a skill's
runner. A join and `ProcessHandle.wait()` wait inside the execution too,
counted against it. `oath.artifacts` has no `view`: `artifact.view`, which
shows the model an image once, is the model's act alone (item 16), so code
reads an artifact's lines and its own displays' lines, and the model views the
image. A call names the execution its code runs in, and the host answers only a
call naming the execution running. The kernel starts every `threading.Thread`
in a copy of the context of the thread that started it, and every thread pool's
work item in its submitter's, so a thread or a task carries the execution that
started it: one an ended execution left running is refused when it calls the
host, raising `HostError`, and what it prints is dropped, the next execution's
result counting its lines. What it displays is never a later execution's
display either: the kernel sends only an empty frame naming the thread's own
execution, which the host refuses and counts in the running execution's result.
An execution's result names the host calls that failed, so a refusal the code
caught and went past is still said. `oath.proc.run` of a command past its
timeout raises as before, its message's first line unchanged and the command's
summary, where it stopped, after it. `handles.py` holds the handles a saved
namespace keeps by identity, `ArtifactRef`, `ProcessHandle`, `MemoryRef`,
`AgentHandle`, `TaskRef` and `ChangeSetRef`, which the host validates before a
restore.

`runtime-sdk/` also holds the skill runner (`oath/skill_runner.py`), which an
executable skill's invocation runs.

`runtime-sdk/` also holds `oath.plugin`, the protocol a runtime plugin
written in Python serves: a telemetry exporter subclasses `TelemetryExporter`,
implements `export`, and calls `serve`. It runs on the plugin's own
environment's interpreter, in a sandbox with no network, and the host sends
what it renders.

Nothing here is installed from this directory. The host embeds these sources
in its binary and writes them out when it provisions the managed runtime with
`uv` (and for an executable skill's environment), beside a pinned CPython and
the packages `kernel/requirements.lock` names, every one pinned and hashed. So
the Python a kernel runs is the Python its host was built with.

The kernel's display publisher (`kernel/src/oath_kernel/display.py`) replaces
IPython's, so `display()`, an object's rich representations and a final value's
forms other than text are sent to the host as display frames, bounded: nine
media types, sixteen displays an execution, 4 MiB a representation and 16 MiB
in all, what does not fit left out and named. The host bounds them again and
keeps each representation as an artifact. Nothing plots by itself: the
runtime's packages hold no plotting library, so an image is one the code made
or read, or one a library a person added draws.

A person adds packages for a folder's kernels at their terminal:

```console
$ oath python add matplotlib pandas      # or -r a file they name
$ oath python packages                   # what the folder's kernels see
$ oath python remove pandas
```

`uv` resolves them against the runtime's interpreter, beside the runtime's own
locked packages and leaving those out, into a hash-locked list, and installs
it, wheels only, into an environment of the folder's under the data
directory, named by the digest of the runtime and the list. Every kernel
working in the folder mounts it read-only at `/opt/oath/kernel-env` and has
its `site` at the end of `sys.path`, after the runtime's, so a package named
`oath` or `IPython` replaces nothing, and no `.pth` file in it runs. A change
replaces each kernel at its next execution, its namespace restored. No agent,
tool, SDK call or repository file can add a package, and the kernel still has
no network.

`kernel/requirements.in` is what the lock is made from. To change it:

```console
$ uv pip compile python/kernel/requirements.in --generate-hashes \
    --python-version 3.13 --universal --no-header -o python/kernel/requirements.lock
```

A new source file must also be listed in
`crates/execution/src/python/sources.rs`; a test fails until it is.

The kernel runs inside the session's sandbox with no privileged bypass, speaks
newline-delimited JSON over its standard streams, and holds working state only:
the host holds everything canonical. An execution's code ends with it: before
the kernel reports an execution's end it cancels every asyncio task left on
IPython's loop, an interrupted cell's own among them, and each host call names
the execution its task was made in, so nothing an execution left behind is done
on behalf of the next one.
