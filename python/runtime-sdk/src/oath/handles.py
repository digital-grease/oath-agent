"""Host-backed handles.

A handle holds an identity, never the data behind it: the host owns the
artifact, the process, the memory, the child agent, the task or the change
set, and the handle asks for what it needs through its module. What a handle
was given when it was made, a memory's gist or a task's state, is a copy of
what the host said then, and changing it changes nothing.

Handles survive a kernel restart by identity alone, and the host validates
each before it is given back, by its kind's rule: a memory still eligible in
the session's scope, a child of this kernel's agent, a task of that agent or of
one of its children, a change set one of those children made. A handle of
another session's, or of something gone, is dropped `HANDLE_INVALID`. A
restored handle holds its identity and nothing more: read the rest again.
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
    `operation_id` is the start that made it, which `oath.memory.propose`
    can cite; a restored handle holds its identity alone, and no start.
    """

    __slots__ = ("id", "program", "operation_id", "_stdout", "_stderr")

    def __init__(self, process_id, program=None, operation_id=None):
        self.id = process_id
        self.program = program
        self.operation_id = operation_id
        self._stdout = 0
        self._stderr = 0

    @property
    def __oath_handle__(self):
        return {"kind": "process", "id": self.id}

    async def read(self, max_bytes=None):
        """What the process has written since the last read: a dict with
        `stdout`, `stderr` and `status`, the last as `status()` returns it."""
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
        """Write `data` to its standard input; returns what the host said,
        naming the operation."""
        return await _channel.call(
            "proc", "stdin", {"process_id": self.id, "data": data, "close": close}
        )

    async def signal(self, signal):
        """Send INTERRUPT, TERMINATE, HANGUP or KILL; returns what the host
        said, naming the operation."""
        return await _channel.call("proc", "signal", {"process_id": self.id, "signal": signal})

    async def stop(self, grace_ms=None):
        """Ask it to end, end it after `grace_ms` if it has not, and return its
        status, as `status()` returns it."""
        return await _channel.call("proc", "stop", {"process_id": self.id, "grace_ms": grace_ms})

    async def status(self):
        """Whether it is running, and how it ended if not: a dict with
        `status`, `exit_code`, and, once it ended at a bound of its sandbox,
        `limit_reached`, "MEMORY" or "TASKS", left out when it reached
        none."""
        return await _channel.call("proc", "status", {"process_id": self.id})

    async def wait(self):
        """Wait for it to end, as `process.wait` does, inside the execution,
        counted against its timeout: at once if it has ended. Returns what
        the host said, naming the operation: `processes`, each with its
        `status` and `exit_code`, as `status()` gives them.

        Needs `process.spawn_background`, as `status` does; never asks the
        person. Raises `NotFound` for a process that is not this agent's,
        or `HostError` when the execution ends first, the process going on
        (item
        2)."""
        return await _channel.call("proc", "wait", {"process_ids": [self.id]})

    def __repr__(self):
        return "ProcessHandle(%r)" % self.id


class MemoryRef:
    """A memory the host keeps: its identity, and what the call that made this said of
it, its type, veracity, currency, authority, confidence and words, the gist a
search shows or the words a `get` asked for. Read it again with its methods;
nothing here is authority over it, and a memory is never made by making one.
    """

    __slots__ = (
        "id",
        "type",
        "veracity",
        "currency",
        "authority",
        "confidence",
        "content",
        "score",
        "operation_id",
    )

    def __init__(self, memory_id, fields=None, score=None, operation_id=None):
        fields = fields or {}
        self.id = memory_id
        self.type = fields.get("type")
        self.veracity = fields.get("veracity")
        self.currency = fields.get("currency")
        self.authority = fields.get("authority")
        self.confidence = fields.get("confidence")
        self.content = fields.get("content")
        self.score = score
        self.operation_id = operation_id

    @classmethod
    def _of(cls, line, score=None, operation_id=None):
        if not isinstance(line, dict) or not line.get("memory_id"):
            return None
        return cls(line["memory_id"], line, score, operation_id)

    @property
    def __oath_handle__(self):
        return {"kind": "memory", "id": self.id}

    async def get(self, fidelity=None):
        """The memory again, `fidelity` "gist" or "full" (`memory.get`)."""
        from . import memory

        return await memory.get(self, fidelity)

    async def related(self):
        """The memories one relation away (`memory.related`)."""
        from . import memory

        return await memory.related(self)

    async def history(self):
        """Its supersession chain, oldest first (`memory.history`)."""
        from . import memory

        return await memory.history(self)

    async def why(self):
        """Why it is believed (`memory.why`)."""
        from . import memory

        return await memory.why(self)

    def __eq__(self, other):
        return isinstance(other, MemoryRef) and other.id == self.id

    def __hash__(self):
        return hash(("memory", self.id))

    def __repr__(self):
        return "MemoryRef(%r)" % self.id


class AgentHandle:
    """A child agent this kernel's agent delegated: its identity, its task and its
profile. A child is reached only by its parent (invariant 8), so a handle of
another agent's child reaches nothing.
    """

    __slots__ = ("id", "task_id", "profile", "restart_of", "operation_id")

    def __init__(self, agent_id, task_id=None, profile=None, restart_of=None, operation_id=None):
        self.id = agent_id
        self.task_id = task_id
        self.profile = profile
        self.restart_of = restart_of
        self.operation_id = operation_id

    @property
    def __oath_handle__(self):
        return {"kind": "agent", "id": self.id}

    @property
    def task(self):
        """Its task, as a handle, when the handle knows it."""
        return TaskRef(self.task_id) if self.task_id else None

    async def join(self):
        """Wait for it to end and read its result (`agents.join`)."""
        from . import agents

        return await agents.join(self)

    async def cancel(self):
        """Cancel it, if it has not run yet (`agents.cancel`)."""
        from . import agents

        return await agents.cancel(self)

    async def restart(self):
        """Restart it, if it was lost (`agents.restart`)."""
        from . import agents

        return await agents.restart(self)

    async def message(self, type, body, **options):
        """Send it a typed message (`agents.message`)."""
        from . import agents

        return await agents.message(self, type, body, **options)

    def __eq__(self, other):
        return isinstance(other, AgentHandle) and other.id == self.id

    def __hash__(self):
        return hash(("agent", self.id))

    def __repr__(self):
        return "AgentHandle(%r)" % self.id


class TaskRef:
    """A task: its identity and, when `oath.task.current()` made it, its contract and
its execution state as the turn held them, version included. A copy: changing
it changes nothing until `update` commits a validated change (invariant 2).
    """

    __slots__ = (
        "id",
        "objective",
        "deliverable",
        "success_criteria",
        "initial_constraints",
        "contract_version",
        "has_result_schema",
        "state",
    )

    def __init__(self, task_id, fields=None):
        fields = fields or {}
        self.id = task_id
        self.objective = fields.get("objective")
        self.deliverable = fields.get("deliverable")
        self.success_criteria = fields.get("success_criteria")
        self.initial_constraints = fields.get("initial_constraints")
        self.contract_version = fields.get("contract_version")
        self.has_result_schema = fields.get("has_result_schema")
        state = fields.get("state")
        self.state = TaskState(state) if isinstance(state, dict) else None

    @property
    def __oath_handle__(self):
        return {"kind": "task", "id": self.id}

    @property
    def version(self):
        """The execution state's version this copy holds, which `update`
        proposes against, or None for a handle that holds no state."""
        return self.state.version if self.state is not None else None

    async def update(self, **changes):
        """Propose `changes` to its execution state against the version this
        copy holds (`task.update`)."""
        from . import task

        return await task.update(self.version, task_id=self.id, **changes)

    def __eq__(self, other):
        return isinstance(other, TaskRef) and other.id == self.id

    def __hash__(self):
        return hash(("task", self.id))

    def __repr__(self):
        return "TaskRef(%r)" % self.id


class TaskState:
    """A task's execution state, as `oath.task.current()` read it."""

    __slots__ = (
        "version",
        "status",
        "current_plan_ref",
        "active_constraint_ids",
        "completed",
        "current",
        "blocked",
        "active_files",
        "active_symbols",
        "unresolved",
    )

    def __init__(self, fields):
        for name in self.__slots__:
            setattr(self, name, fields.get(name))

    def __repr__(self):
        return "TaskState(version=%r, status=%r)" % (self.version, self.status)


class ChangeSetRef:
    """A change set one of this agent's children made: what `oath.workspace.publish`
publishes once a verifier has passed it."""

    __slots__ = ("id",)

    def __init__(self, changeset_id):
        self.id = changeset_id

    @property
    def __oath_handle__(self):
        return {"kind": "changeset", "id": self.id}

    async def publish(self):
        """Publish it into the workspace (`changeset.publish`)."""
        from . import workspace

        return await workspace.publish(self)

    def __eq__(self, other):
        return isinstance(other, ChangeSetRef) and other.id == self.id

    def __hash__(self):
        return hash(("changeset", self.id))

    def __repr__(self):
        return "ChangeSetRef(%r)" % self.id


# Each kind's class, for a restore and for a save's account of a type
# (closed list).
KINDS = {
    "artifact": ArtifactRef,
    "process": ProcessHandle,
    "memory": MemoryRef,
    "agent": AgentHandle,
    "task": TaskRef,
    "changeset": ChangeSetRef,
}


def from_handle(kind, identity):
    """The handle a restore gives back for a validated `kind` and `identity`:
    its identity, and nothing the save did not hold."""
    return KINDS[kind](identity)
