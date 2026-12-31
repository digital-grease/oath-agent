"""Processes, through the host's process capability and supervisor
(`proc.run` is `exec`; `proc.start` is `process.start`)."""

from . import _channel
from ._records import Record
from .handles import ArtifactRef, ProcessHandle


class RunResult(Record):
    """How one command run to completion went, and `operation_id`, the run,
    which `oath.memory.propose` can cite. `limit_reached` is "MEMORY" when
    the host's kernel ended its whole sandbox at its memory bound, "TASKS"
    when a process it started was refused at its bound on processes, and
    None when it reached neither."""

    _fields = (
        "program",
        "exit_code",
        "timed_out",
        "summary",
        "stdout",
        "stderr",
        "limit_reached",
    )
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.timed_out = fields.get("timed_out", False)
        self.summary = fields.get("summary", "")
        self.stdout = _payload(fields.get("stdout"))
        self.stderr = _payload(fields.get("stderr"))

    @property
    def ok(self):
        """Whether it exited 0 and was not stopped."""
        return self.exit_code == 0 and not self.timed_out

    def __repr__(self):
        return "RunResult(%r, exit_code=%r)" % (self.program, self.exit_code)


def _payload(payload):
    """Inline text, or an ArtifactRef for output too large to carry."""
    if not payload:
        return ""
    if payload.get("kind") == "INLINE":
        return payload.get("text", "")
    return ArtifactRef(payload.get("artifact_id"), payload.get("preview"))


def _elevation(grants, env_refs):
    """`grants` and `env_refs` as the tool takes them, each left out when
    absent."""
    return {
        "grants": None if grants is None else [dict(grant) for grant in grants],
        "env_refs": None if env_refs is None else dict(env_refs),
    }


async def run(
    argv, cwd=None, timeout_ms=None, grants=None, env_refs=None, reads_only=False
):
    """Run a command to completion, as `exec` does. Returns `RunResult`.

    `reads_only` says it changes nothing, which its sandbox holds it to: the
    workspace is read-only to it and it has no network.

    Needs `process.exec`. `grants` and `env_refs` ask for what this command
    alone holds, as `exec`'s do: `grants`, a list of
    `{"capability": "network.connect", "destinations": [...]}`,
    `{"capability": "network.lan", "destinations": ["nas.local:5000"]}`, a
    machine of the person's own network by its name or address, and
    `{"capability": "workspace.secret_path_read", "paths": [...]}`, the
    secret-looking files, a `.env` or a key, it may read, which otherwise
    read as empty; and
    `env_refs`, a dict of environment variable to the name of a credential
    binding a person declared for processes: one declared for revealing
    puts its value there, asked of the person for this command alone; one
    declared with destinations puts a stand-in there, which the host swaps
    for the credential in requests to those destinations alone. The kernel
    itself never holds either.
    May ask the person, and then waits for the answer, the time waited not
    counted against the execution's timeout; raises `oath.CapabilityDenied`
    when refused or denied and `oath.InvalidArguments` for a grant or
    reference out of bounds."""
    arguments = {"argv": list(argv), "cwd": cwd, "timeout_ms": timeout_ms}
    if reads_only:
        arguments["reads_only"] = True
    arguments.update(_elevation(grants, env_refs))
    fields = await _channel.call("proc", "run", arguments)
    return RunResult(fields)


async def start(argv, cwd=None, grants=None, env_refs=None):
    """Start a long-running command, as `process.start` does. Returns a
    `ProcessHandle`, whose `operation_id` is the start.

    Needs `process.spawn_background`; `grants` and `env_refs` as for
    `run`."""
    arguments = {"argv": list(argv), "cwd": cwd}
    arguments.update(_elevation(grants, env_refs))
    fields = await _channel.call("proc", "start", arguments)
    return ProcessHandle(fields["process_id"], fields.get("program"), fields.get("operation_id"))
