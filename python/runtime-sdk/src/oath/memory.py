"""Memory, through the host's memory tools.

    from oath import memory

    for hit in await memory.search("how deploys go out"):
        print(hit.id, hit.type, hit.content)
    found = await memory.get(hit, fidelity="full")
    await memory.propose("deploys need a green canary", "CONSTRAINT",
                         rationale="the release notes say so")

Each function is the direct tool it names, decided as the model's call of it
is (invariant 7). Only memory eligible in this session's scope is reached; one
outside it is `NotFound`, saying nothing of it. A proposal is a proposal: the
curator decides whether it becomes a memory, and making one never does
(invariant 4). Where the host keeps no memory, every function raises
`Unsupported`.
"""

import datetime

from . import _channel
from ._records import Listing, Record, ident, idents
from .errors import InvalidArguments
from .handles import MemoryRef


class ShadowItem(Record):
    """A proposal not yet established, which a search finds and says is
    unverified: its words are an inference, never a memory."""

    _fields = ("proposal_id", "type", "authority", "content", "score")
    __slots__ = _fields


class MemorySearch(Listing):
    """A search's results, ranked: each a `MemoryRef`, its gist and its
    score, or a `ShadowItem`."""

    _fields = ("results",)
    __slots__ = _fields
    _items = "results"

    def __init__(self, fields):
        super().__init__(fields)
        results = []
        for item in fields.get("results") or []:
            if item.get("shadow_proposal_id"):
                shadow = dict(item, proposal_id=item.get("shadow_proposal_id"))
                results.append(ShadowItem(shadow))
            else:
                found = MemoryRef._of(item.get("memory"), item.get("score"), self.operation_id)
                if found is not None:
                    results.append(found)
        self.results = results

    @property
    def memories(self):
        """The established memories among the results."""
        return [r for r in self.results if isinstance(r, MemoryRef)]


class Related(Record):
    """A memory one relation away: the relation, which way it points, and
    the memory."""

    _fields = ("relation", "direction", "memory")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.memory = MemoryRef._of(fields.get("memory"))


class MemoryRelated(Listing):
    """What `related` found, each a `Related`."""

    _fields = ("related",)
    __slots__ = _fields
    _items = "related"

    def __init__(self, fields):
        super().__init__(fields)
        self.related = [Related(r) for r in fields.get("related") or []]


class Version(Record):
    """One version of a memory, and when it applied."""

    _fields = ("valid_from", "valid_until", "memory")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.memory = MemoryRef._of(fields.get("memory"))


class MemoryHistory(Listing):
    """A memory's supersession chain, oldest first, each a `Version`."""

    _fields = ("versions",)
    __slots__ = _fields
    _items = "versions"

    def __init__(self, fields):
        super().__init__(fields)
        self.versions = [Version(v) for v in fields.get("versions") or []]


class MemoryAsOf(Listing):
    """What was current at `at`, each a `MemoryRef`."""

    _fields = ("at", "memories")
    __slots__ = _fields
    _items = "memories"

    def __init__(self, fields):
        super().__init__(fields)
        self.memories = [
            m for m in (MemoryRef._of(line) for line in fields.get("memories") or []) if m
        ]


class MemoryWhy(Record):
    """Why a memory is believed: its standing, each evidence edge with its
    relation, reference, authority and family, and each curation."""

    _fields = (
        "memory_id",
        "veracity",
        "authority",
        "created_by",
        "curator_version",
        "confidence",
        "evidence",
        "curations",
    )
    __slots__ = _fields


class Proposal(Record):
    """What a proposal came to: its `outcome` (`SHADOW`, `MERGED`,
    `REMEMBERED`, `REJECTED`, `REFUSED` or `AWAITING_SCOPE`), the proposal a
    shadow item is, the memory it became or joined, and why it was refused
    or rejected."""

    _fields = ("outcome", "proposal_id", "memory_id", "reason")
    __slots__ = _fields

    @property
    def memory(self):
        """The memory it became or joined, as a handle, if it did."""
        return MemoryRef(self.memory_id) if self.memory_id else None


class Note(Record):
    """A working-memory note written or expired: its identity."""

    _fields = ("item_id",)
    __slots__ = _fields


async def search(query, limit=None, include_history=None):
    """Search what was remembered in this session's scope, as `memory.search`
    does: decisions, constraints, preferences, facts and episodes, ranked,
    with shadow items said to be unverified.

    Needs `memory.read`; never asks the person. Returns a `MemorySearch`, a
    list of `MemoryRef` and `ShadowItem`. Raises `CapabilityDenied`,
    `InvalidArguments` for an empty query, or `Unsupported` where the host
    keeps no memory.
    """
    fields = await _channel.call(
        "memory", "search", {"query": query, "limit": limit, "include_history": include_history}
    )
    return MemorySearch(fields)


async def get(memory_id, fidelity=None):
    """One memory, by `MemoryRef` or id, at `fidelity` "gist" or "full", as
    `memory.get` reads it.

    Needs `memory.read`; never asks the person. Returns a `MemoryRef` holding
    its words at that fidelity. Raises `NotFound` for one not in this
    session's scope, and `CapabilityDenied` or `Unsupported`.
    """
    fields = await _channel.call(
        "memory", "get", {"memory_id": ident(memory_id), "fidelity": fidelity}
    )
    return MemoryRef._of(fields, operation_id=fields.get("operation_id"))


async def related(memory_id):
    """The memories one relation away from one, in scope, as `memory.related`
    finds them: what supports, contradicts or supersedes it.

    Needs `memory.read`. Returns `MemoryRelated`. Raises `NotFound`,
    `CapabilityDenied` or `Unsupported`.
    """
    return MemoryRelated(
        await _channel.call("memory", "related", {"memory_id": ident(memory_id)})
    )


async def history(memory_id):
    """A memory's supersession chain, oldest first, with when each applied,
    as `memory.history` reads it.

    Needs `memory.read`. Returns `MemoryHistory`. Raises `NotFound`,
    `CapabilityDenied` or `Unsupported`.
    """
    return MemoryHistory(
        await _channel.call("memory", "history", {"memory_id": ident(memory_id)})
    )


async def as_of(query, at):
    """What was remembered as current at `at`, for `query`, as
    `memory.as_of` reads it. `at` is a timezone-aware `datetime`, sent as
    UTC, or an RFC 3339 string with its offset. A naive `datetime`, such as
    `datetime.now()` gives, names no instant, and is refused rather than
    guessed at: use `datetime.now(timezone.utc)`.

    Needs `memory.read`. Returns `MemoryAsOf`. Raises `InvalidArguments`
    for a naive `datetime` or any other `at`, `CapabilityDenied` or
    `Unsupported`.
    """
    if isinstance(at, datetime.datetime):
        if at.utcoffset() is None:
            raise InvalidArguments(
                "memory.as_of needs a timezone-aware datetime, such as "
                "datetime.now(timezone.utc); a naive one names no instant"
            )
        at = at.astimezone(datetime.timezone.utc).isoformat()
    elif not isinstance(at, str):
        raise InvalidArguments(
            "memory.as_of's `at` is a timezone-aware datetime or an RFC 3339 string, not %s"
            % type(at).__name__
        )
    return MemoryAsOf(await _channel.call("memory", "as_of", {"query": query, "at": at}))


async def why(memory_id):
    """Why a memory is believed: its evidence, their authority and families,
    and how it was curated, as `memory.why` says.

    Needs `memory.read`. Returns `MemoryWhy`. Raises `NotFound`,
    `CapabilityDenied` or `Unsupported`.
    """
    return MemoryWhy(await _channel.call("memory", "why", {"memory_id": ident(memory_id)}))


async def propose(content, type, entities=None, rationale=None, scope=None, cites=None):
    """Propose something worth remembering beyond this session, as
    `memory.propose` does. It is this agent's inference, curated as any
    proposal is, and stays an unverified shadow item until it is
established; it never becomes a memory by being made (invariant 4). Never
propose credentials.

    `type` is one of FACT, DECISION, CONSTRAINT, PREFERENCE, OBSERVATION,
    HYPOTHESIS, KNOWN_FAILURE, PROCEDURE or OPEN_QUESTION; `scope` is
    "project", "task" or "session". `cites` names operations of this
    session whose results it rests on, each an operation id or a result
    that names one: every result of these modules has `operation_id`, a
    `RunResult` and a started `ProcessHandle` among them, but a skill
    export's, which is the export's own value, and a restored handle's,
    which holds its identity alone; one that names none raises
    `InvalidArguments`. Left out, it cites this execution: the most recent
    sixty-four of the calls it has made so far that completed, but the
    memory tools', which are never evidence. More than sixty-four named
    raises `InvalidArguments`.
    Each citation keeps its own authority, so a proposal resting on an MCP
    tool's words is external evidence, never more. An operation of another
    session is refused.

    Needs `memory.propose`; never asks the person. At most sixteen per
    execution. Returns a `Proposal`. Raises `InvalidArguments` past the
    bound, for an episode, a note cited, or a citation not of this session;
    `CapabilityDenied`; or `Unsupported` where the host keeps no memory.
    """
    return Proposal(
        await _channel.call(
            "memory",
            "propose",
            {
                "content": content,
                "type": type,
                "entities": list(entities) if entities is not None else None,
                "rationale": rationale,
                "scope": scope,
                "cites": idents(cites, "operation_id"),
            },
        )
    )


async def note(kind, content=None, priority=None, source_ref=None):
    """Keep a tentative, private note in this agent's working memory, as
    `memory.note` does: seen in its later contexts while its task lasts, by
no one else, never treated as true, and never evidence for a memory.

    `kind` is one of TENTATIVE_HYPOTHESIS, PRIVATE_NOTE, RECALL_CUE,
    ATTENTION_FILE, ATTENTION_SYMBOL, PRIVATE_TODO, TENTATIVE_BLOCKER or
    TASK_STATE_REF. Needs `memory.note`; never asks the person. Returns a
    `Note`. Raises `InvalidArguments`, `CapabilityDenied` or `Unsupported`.
    """
    return Note(
        await _channel.call(
            "memory",
            "note",
            {"kind": kind, "content": content, "priority": priority, "source_ref": source_ref},
        )
    )


async def expire(note):
    """Drop one of this agent's notes, by `Note` or id, as `memory.note` with
    `expire` does.

    Needs `memory.note`. Returns the `Note`. Raises `InvalidArguments` for a
    note that is not this agent's, `CapabilityDenied` or `Unsupported`.
    """
    return Note(await _channel.call("memory", "expire", {"expire": ident(note, "item_id")}))
