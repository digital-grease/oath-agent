"""Host-backed handles.

A handle holds an identity, never the data behind it: the host owns the
artifact or the process, and the handle asks for what it needs. Handles survive
a kernel restart by identity alone, and the host validates each before it is
given back.
"""

from . import _channel


class ArtifactRef:
    """A reference to bulk content the host stores, such as a command's output."""

    __slots__ = ("id", "summary")

    def __init__(self, artifact_id, summary=None):
        self.id = artifact_id
        self.summary = summary

    @property
    def __oath_handle__(self):
        return {"kind": "artifact", "id": self.id}

    async def lines(self, first=1, last=None):
        """Lines `first` to `last`, one-based and inclusive, bounded by the host."""
        return await _channel.call(
            "artifacts", "read", {"artifact_id": self.id, "first_line": first, "last_line": last}
        )

    async def search(self, query, limit=None):
        """Lines containing `query`."""
        return await _channel.call(
            "artifacts", "search", {"artifact_id": self.id, "query": query, "limit": limit}
        )

    def __repr__(self):
        return "ArtifactRef(%r)" % self.id


class ProcessHandle:
    """A long-running process the host's supervisor owns.

    Reading keeps a cursor per stream, so each read returns what is new.
    """

    __slots__ = ("id", "program", "_stdout", "_stderr")

    def __init__(self, process_id, program=None):
        self.id = process_id
        self.program = program
        self._stdout = 0
        self._stderr = 0

    @property
    def __oath_handle__(self):
        return {"kind": "process", "id": self.id}

    async def read(self, max_bytes=None):
        """What the process has written since the last read: a dict with
        `stdout`, `stderr` and `status`."""
        result = await _channel.call(
            "proc",
            "read",
            {
                "process_id": self.id,
                "stdout_from": self._stdout,
                "stderr_from": self._stderr,
                "max_bytes": max_bytes,
            },
        )
        self._stdout = result["stdout"]["to"]
        self._stderr = result["stderr"]["to"]
        return result

    async def send(self, data, close=False):
        """Write `data` to its standard input."""
        await _channel.call(
            "proc", "stdin", {"process_id": self.id, "data": data, "close": close}
        )

    async def signal(self, signal):
        """Send INTERRUPT, TERMINATE, HANGUP or KILL."""
        await _channel.call("proc", "signal", {"process_id": self.id, "signal": signal})

    async def stop(self, grace_ms=None):
        """Ask it to end, end it after `grace_ms` if it has not, and return its status."""
        return await _channel.call("proc", "stop", {"process_id": self.id, "grace_ms": grace_ms})

    async def status(self):
        """Whether it is running, and how it ended if not."""
        return await _channel.call("proc", "status", {"process_id": self.id})

    def __repr__(self):
        return "ProcessHandle(%r)" % self.id
