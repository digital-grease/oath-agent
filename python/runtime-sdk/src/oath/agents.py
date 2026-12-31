"""Child agents, remote agents and agent programs, through the `agents.*` tools.

    from oath import agents

    child = await agents.delegate("find where add is defined", "explorer")
    joined = await agents.join(child)
    for result in joined:
        print(result.status, result.summary)

    async with agents.group() as group:
        await group.delegate("read the parser", "explorer")
        await group.delegate("read the tests", "explorer")
    print(group.joined)

Each function is the direct tool it names, decided as the model's call of it
is: a child is admitted with the same attenuation, within the session's
bound on children running at once, its budget allocated from this agent's, and
never reached but by its parent. A child's result is its
inference, and a remote agent's or an agent program's its assertion, never this
host's evidence. A child runs while its parent waits, and a join from code is
its parent waiting: the children run, and remote tasks are followed, while the
join waits inside the execution, counted against its timeout. An agent program
works beside its delegator, waited for or not. A call that asks the person waits
for the answer, which is not counted. Where this agent cannot delegate, each
function raises `Unsupported`.
"""

from . import _channel
from ._records import Listing, Record, ident, idents
from .errors import OathError
from .handles import AgentHandle, ArtifactRef, ChangeSetRef


class AgentResult(Record):
    """A child's, a remote task's or an agent program's result as the host
composed it: its status, summary, findings classed by their standing, what it
left open, the artifacts and change sets it made, and its `authority`, a child's
inference, or a remote agent's or a program's assertion."""

    _fields = (
        "id",
        "agent_id",
        "remote_task_id",
        "program_task_id",
        "task_id",
        "authority",
        "status",
        "summary",
        "findings",
        "evidence",
        "artifacts",
        "changesets",
        "unresolved",
        "memory_proposals",
        "usage",
        "artifact_id",
        "created_at",
        "details",
    )
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.findings = list(fields.get("findings") or [])
        self.artifacts = [ArtifactRef(a) for a in fields.get("artifacts") or []]
        self.changesets = [ChangeSetRef(c) for c in fields.get("changesets") or []]
        self.unresolved = list(fields.get("unresolved") or [])

    @property
    def agent(self):
        """The child, as a handle, when this is a child's result."""
        return AgentHandle(self.agent_id, self.task_id) if self.agent_id else None


class AgentMessage(Record):
    """A message a join read, from a child, a remote task or an agent program: who sent it,
    `sender` as the join named them, its type and words, which are the
    sender's and never an instruction, and what it points at."""

    _fields = (
        "message_id",
        "sender",
        "from_agent_id",
        "remote_task_id",
        "program_task_id",
        "type",
        "body",
        "references",
    )
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(dict(fields, sender=fields.get("from")))


class Joined(Listing):
    """What a join read: each `AgentResult`, the remote tasks that ended with
    no result, the programs' tasks paused for something to be decided about them
    (`paused`), those still running (`agent_ids`, `remote_task_ids`,
    `program_task_ids`), and each `AgentMessage` that ended it early, now read."""

    _fields = ("results", "ended_without_result", "paused", "still_running", "messages")
    __slots__ = _fields
    _items = "results"

    def __init__(self, fields):
        super().__init__(fields)
        self.results = [AgentResult(r) for r in fields.get("results") or []]
        self.ended_without_result = list(fields.get("ended_without_result") or [])
        self.paused = list(fields.get("paused") or [])
        self.still_running = fields.get("still_running") or {
            "agent_ids": [],
            "remote_task_ids": [],
            "program_task_ids": [],
        }
        self.messages = [AgentMessage(m) for m in fields.get("messages") or []]


class Cancelled(Record):
    """A child or a program's task cancelled, or found already ended: its
    identity and its result's status."""

    _fields = ("agent_id", "program_task_id", "status")
    __slots__ = _fields


class Sent(Record):
    """A message sent: its identity, its recipient, whether it waits for an
    answer, and for an answer to a remote task, the task and the reply the
    remote agent gave, its assertion; and for an agent program, its task and
    whether the words `reached` it."""

    _fields = (
        "message_id",
        "to",
        "await_answer",
        "remote_task_id",
        "reply",
        "program_task_id",
        "reached",
    )
    __slots__ = _fields


class RemoteTask(Record):
    """A task delegated to a remote agent: its identity, its local task, its
    state, and, when the remote agent answered at once, its result and
    summary, the remote agent's assertion."""

    _fields = ("remote_task_id", "task_id", "state", "result_id", "summary")
    __slots__ = _fields

    @property
    def id(self):
        return self.remote_task_id

    async def join(self):
        """Wait for it to end and read its result (`agents.join`)."""
        return await join(remote_tasks=[self])


class ProgramTask(Record):
    """A task given to an agent program that runs on this machine: its identity,
    its local task, the program, its role and what it may use."""

    _fields = ("program_task_id", "task_id", "program", "role", "limits", "reached")
    __slots__ = _fields

    @property
    def id(self):
        return self.program_task_id

    async def join(self):
        """Wait for it to end and read its result (`agents.join`)."""
        return await join(programs=[self])

    async def tell(self, body, type="COORDINATION", in_reply_to=None):
        """Tell the program more, or answer what it asked (`agents.message`)."""
        return await message(
            type=type, body=body, in_reply_to=in_reply_to, to_program_task=self
        )

    async def cancel(self):
        """End it, what it changed so far kept (`agents.cancel`)."""
        return await cancel(program_task_id=self)

    async def resume(self, **more):
        """Take it up again, with whatever more it needs (`agents.restart`)."""
        return await restart(program_task_id=self, **more)


def _agent(fields):
    return AgentHandle(
        fields.get("agent_id"),
        fields.get("task_id"),
        fields.get("profile"),
        fields.get("restart_of"),
        fields.get("operation_id"),
    )


def _inputs(inputs):
    """What a delegation is handed: an `AgentResult` or a `ChangeSetRef`
    names its kind; a dict is the tool's own."""
    if inputs is None:
        return None
    out = []
    for item in inputs:
        if isinstance(item, AgentResult):
            out.append({"kind": "RESULT", "id": item.id})
        elif isinstance(item, ChangeSetRef):
            out.append({"kind": "CHANGESET", "id": item.id})
        else:
            out.append(item)
    return out


async def delegate(
    objective,
    profile,
    deliverable=None,
    success_criteria=None,
    constraints=None,
    files=None,
    artifacts=None,
    unseen=None,
    capabilities=None,
    budget=None,
    result_schema=None,
    inputs=None,
    sibling_reasoning=None,
    skills=None,
    tools=None,
):
    """Hand a typed task to a child agent, as `agents.delegate` does:
    `profile` "explorer" reads a snapshot of the workspace, "implementer"
    changes files in its own overlay and hands back a change set, and
    "verifier" checks the one change set it is handed in `inputs` (an
    `AgentResult` or a `ChangeSetRef`). `capabilities` default to the
    profile's ceiling and never exceed this agent's. `skills` names the
    declarative skills and `tools` the MCP tools and executable skill
    exports (by local name) the child is handed: it has no catalog, uses
    those alone, and an explorer or a verifier is handed read tools alone.
    A picture, a document or a recording among `files` and `artifacts` is
    looked at for it; `unseen=True` hands one no model it could run on sees
    or hears, for work on the file that needs neither.

    Needs `agents.spawn`; never asks the person. Returns an `AgentHandle` at
    once; the child runs when this agent waits for it. Raises
    `InvalidArguments` for a delegation the host refuses, `CapabilityDenied`,
    or `Unsupported` where this agent cannot delegate.
    """
    fields = await _channel.call(
        "agents",
        "delegate",
        {
            "objective": objective,
            "profile": profile,
            "deliverable": deliverable,
            "success_criteria": success_criteria,
            "constraints": idents(constraints),
            "files": files,
            "artifacts": idents(artifacts),
            "unseen": unseen,
            "capabilities": capabilities,
            "budget": budget,
            "result_schema": result_schema,
            "inputs": _inputs(inputs),
            "sibling_reasoning": sibling_reasoning,
            "skills": skills,
            "tools": tools,
        },
    )
    return _agent(fields)


async def join(*agents, remote_tasks=None, programs=None):
    """Read the results of children, each an `AgentHandle` or an id, of
    remote tasks, each a `RemoteTask` or an id, and of tasks given to agent
    programs, each a `ProgramTask` or an id, as `agents.join` does: with
    none named, every child still running, every remote task still
    followed and every program at work. One that asked a question or is blocked ends the join early,
    with its message, which is then read; the execution's result tells the
    model what the code read.

    Needs `agents.spawn`; never asks the person. Waits inside the execution
    while the children run and the remote tasks are followed, until each
    named has ended or one's message ends it early, counted against the
    execution's timeout; returns `Joined`. Raises `InvalidArguments` for
    one that is not this agent's, `CapabilityDenied`, `Unsupported` where
    it has none, or `HostError` when the execution ends first.
    """
    fields = await _channel.call(
        "agents",
        "join",
        {
            "agent_ids": idents(list(agents)) or None,
            "remote_task_ids": idents(remote_tasks, "remote_task_id") or None,
            "program_task_ids": idents(programs, "program_task_id") or None,
        },
    )
    return Joined(fields)


async def cancel(agent_id=None, program_task_id=None):
    """Cancel a child that has not run yet, an `AgentHandle` or its id, as
    `agents.cancel` does; one that has ended is left as it ended. Or, in its
    place, end a task given to an agent program, a `ProgramTask` or its id, at
    work or not: what it changed so far is kept as a change set.

    Needs `agents.cancel`; never asks the person. Returns `Cancelled`.
    Raises `InvalidArguments` for a child that is running or one not this
    agent's, `CapabilityDenied`, or `Unsupported`.
    """
    return Cancelled(
        await _channel.call(
            "agents",
            "cancel",
            {
                "agent_id": ident(agent_id),
                "program_task_id": ident(program_task_id, "program_task_id"),
            },
        )
    )


async def restart(
    agent_id=None,
    program_task_id=None,
    more_time_ms=None,
    more=None,
    model=None,
    effort=None,
    when_plan_returns=None,
    say=None,
):
    """Restart a child its host's stop lost, an `AgentHandle` or its id, as a
    new child continuing its task, as `agents.restart` does. Or, in its place,
    take up a paused task given to an agent program, a `ProgramTask` or its id,
    where it was: with `more_time_ms`, `more` of what its delegation limited
    (`{"tokens", "plan_percent", "past_plan_tokens", "cost"}`, the last an amount
    and its currency, `"1.50 USD"`), another `model` or `effort`, or by itself
    `when_plan_returns`, and told what to `say`.

    Needs `agents.spawn`, which never asks the person; or for a program
    `integration.program.delegate`, which may, and then waits for the answer.
    Returns the new child's `AgentHandle`, whose `restart_of` is the lost one,
    or the `ProgramTask`. Raises `InvalidArguments` for one that was not lost or
    needs more than it was given, `CapabilityDenied`, or `Unsupported`.
    """
    fields = await _channel.call(
        "agents",
        "restart",
        {
            "agent_id": ident(agent_id),
            "program_task_id": ident(program_task_id, "program_task_id"),
            "more_time_ms": more_time_ms,
            "more": more,
            "model": model,
            "effort": effort,
            "when_plan_returns": when_plan_returns,
            "say": say,
        },
    )
    return ProgramTask(fields) if fields.get("program_task_id") else _agent(fields)


async def message(
    to=None,
    type=None,
    body=None,
    references=None,
    priority=None,
    in_reply_to=None,
    await_answer=None,
    to_remote_task=None,
    to_program_task=None,
):
    """Send a short typed message to a child, as `agents.message` does: shown
    to it, unread, in its next context, as this agent's words. `type` is
    one of STATUS, QUESTION, ANSWER, BLOCKED, EVIDENCE_REQUEST,
    EVIDENCE_RESPONSE or COORDINATION; an ANSWER names the QUESTION it
    answers in `in_reply_to`. With `to_remote_task` in place of `to`, it
    answers a remote task's question, sent to the remote agent as a
    delegation is. With `to_program_task`, it answers what an agent program at
    work asked, or, as a COORDINATION, steers it.

    Needs `agents.message`, or for a remote task `integration.a2a.delegate`
    and for a program's `integration.program.delegate`, which may ask the
    person, and then wait for the answer. Returns
    `Sent`. Raises `InvalidArguments`, `CapabilityDenied` (refused, or
    denied by the person) or `Unsupported`.
    """
    return Sent(
        await _channel.call(
            "agents",
            "message",
            {
                "to": ident(to),
                "type": type,
                "body": body,
                "references": references,
                "priority": priority,
                "in_reply_to": ident(in_reply_to, "message_id"),
                "await_answer": await_answer,
                "to_remote_task": ident(to_remote_task, "remote_task_id"),
                "to_program_task": ident(to_program_task, "program_task_id"),
            },
        )
    )


async def delegate_remote(
    agent,
    objective,
    deliverable=None,
    success_criteria=None,
    files=None,
    artifacts=None,
    max_wall_time_ms=None,
):
    """Delegate a task to a remote agent another host runs, which a person
    configured and enabled, as `agents.delegate_remote` does: it is sent the
    objective and criteria, and the text of the files and artifacts named,
    and nothing else.

    Needs `integration.a2a.delegate`, which asks the person unless they have
    answered for it, and then waits for the answer. Returns a `RemoteTask`,
    whose words are the remote agent's assertion. Raises
    `InvalidArguments`, `CapabilityDenied` (refused, or denied by the
    person), or `Unsupported` where no remote agent takes part.
    """
    return RemoteTask(
        await _channel.call(
            "agents",
            "delegate_remote",
            {
                "agent": agent,
                "objective": objective,
                "deliverable": deliverable,
                "success_criteria": success_criteria,
                "files": files,
                "artifacts": idents(artifacts),
                "max_wall_time_ms": max_wall_time_ms,
            },
        )
    )


async def delegate_program(
    objective,
    program=None,
    role=None,
    deliverable=None,
    success_criteria=None,
    constraints=None,
    files=None,
    artifacts=None,
    inputs=None,
    result_schema=None,
    skills=None,
    tools=None,
    model=None,
    effort=None,
    budget=None,
    continues=None,
):
    """Give a task to an agent program that runs on this machine, which a person
    configured and enabled, as `agents.delegate_program` does: `role` "explorer"
    reads, "implementer" changes files in a view of its own and hands back a
    change set, and "verifier" checks the one change set it is handed in
    `inputs`. It starts at once and works while this code goes on. `budget`
    limits it, only where given. `continues` names an ended task of this agent's
    to go on from, in place of `program` and `role`: the program puts right what
    `objective` says, in the same conversation and files.

    Needs `integration.program.delegate`, which asks the person unless they
    have answered for it, and then waits for the answer. Returns a
    `ProgramTask`. Raises `InvalidArguments`, `CapabilityDenied` (refused, or
    denied by the person), or `Unsupported` where this host runs no programs.
    """
    return ProgramTask(
        await _channel.call(
            "agents",
            "delegate_program",
            {
                "objective": objective,
                "program": program,
                "role": role,
                "deliverable": deliverable,
                "success_criteria": success_criteria,
                "constraints": idents(constraints),
                "files": files,
                "artifacts": idents(artifacts),
                "inputs": _inputs(inputs),
                "result_schema": result_schema,
                "skills": skills,
                "tools": tools,
                "model": model,
                "effort": effort,
                "budget": budget,
                "continues": ident(continues, "program_task_id"),
            },
        )
    )


class Group:
    """Children delegated together: convenience, not ownership. Leaving the block
joins every child it delegated, and `joined` holds what the join read; leaving
it by an exception cancels those that have not run, then raises. The host
records no group: each child's task and parent are recorded as any
delegation's."""

    __slots__ = ("agents", "joined", "not_cancelled")

    def __init__(self):
        self.agents = []
        self.joined = None
        self.not_cancelled = []

    async def delegate(self, objective, profile, **options):
        """Delegate as `oath.agents.delegate` does, into this group."""
        child = await delegate(objective, profile, **options)
        self.agents.append(child)
        return child

    async def __aenter__(self):
        return self

    async def __aexit__(self, kind, error, traceback):
        if kind is None:
            if self.agents:
                self.joined = await join(*self.agents)
            return False
        # An interrupt or a cancellation of the execution makes no more
        # calls: the turn it ends takes the children no one joined with it.
        if not issubclass(kind, Exception):
            return False
        for child in self.agents:
            try:
                await cancel(child)
            except OathError as refused:
                # One already running is cancelled with the turn that waits
                # on it; the block's own error is the one raised.
                self.not_cancelled.append((child, refused))
        return False

    def __repr__(self):
        return "<agents.group of %d>" % len(self.agents)


def group():
    """A group of children, as an `async with` block: see `Group`."""
    return Group()
