"""Processes, through the host's process capability and supervisor
(`proc.run` is `exec`; `proc.start` is `process.start`)."""

from . import _channel
from .handles import ArtifactRef, ProcessHandle


class RunResult:
    """How one command run to completion went."""

    __slots__ = ("program", "exit_code", "timed_out", "summary", "stdout", "stderr")

    def __init__(self, fields):
        self.program = fields.get("program")
        self.exit_code = fields.get("exit_code")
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


async def run(argv, cwd=None, timeout_ms=None):
    """Run a command to completion, as `exec` does."""
    fields = await _channel.call(
        "proc", "run", {"argv": list(argv), "cwd": cwd, "timeout_ms": timeout_ms}
    )
    return RunResult(fields)


async def start(argv, cwd=None):
    """Start a long-running command, as `process.start` does."""
    fields = await _channel.call("proc", "start", {"argv": list(argv), "cwd": cwd})
    return ProcessHandle(fields["process_id"], fields.get("program"))
