"""This session's own history, through the `history.*` tools.

    from oath import history

    found = await history.search("trailing commas")
    page = await history.read(found[0], limit=20)
    whole = await history.event(page[0])

The ledger is authoritative history; `oath.memory` is derived knowledge, and
the two are distinct. Each event is what its tool's line shows of it and no
more; `event` reads one whole. A fork's history is its lineage, as the tools
read it. Each function needs `history.read` and never asks the person; where
the host offers no history tools, each raises `Unsupported`.
"""

from . import _channel
from ._records import Listing, Record, ident
from .handles import ArtifactRef


class HistoryEvent(Record):
    """One event: its identity, type, time, turn, task and agent, and `text`,
    what its line shows of it (the whole body, from `event`), with the
    artifacts holding anything larger, from `event` only."""

    _fields = ("id", "type", "occurred_at", "turn_id", "task_id", "agent_id", "text", "artifacts")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        artifacts = fields.get("artifacts")
        self.artifacts = [ArtifactRef(a) for a in artifacts] if artifacts else []


class HistoryPage(Listing):
    """Events in the ledger's order, and `next`, the event to read from to
    continue, or None at the end."""

    _fields = ("events", "next")
    __slots__ = _fields
    _items = "events"

    def __init__(self, fields):
        super().__init__(fields)
        self.events = [HistoryEvent(e) for e in fields.get("events") or []]

    async def following(self, limit=None):
        """The next page, or None when this was the last."""
        if self.next is None:
            return None
        return await read(self.next, limit=limit)


class HistorySearch(Listing):
    """Events holding a query's words, most words first, then newest; and
    `more`, how many matched that did not fit."""

    _fields = ("events", "more")
    __slots__ = _fields
    _items = "events"

    def __init__(self, fields):
        super().__init__(fields)
        self.events = [HistoryEvent(e) for e in fields.get("events") or []]


async def search(query, limit=None, task=None, agent=None):
    """Search this session's history for events holding the words of
    `query`, as `history.search` does, of one task or one agent when given
    (a `TaskRef`, an `AgentHandle` or an id).

    Returns `HistorySearch`. Raises `InvalidArguments`, `CapabilityDenied` or
    `Unsupported`.
    """
    return HistorySearch(
        await _channel.call(
            "history",
            "search",
            {"query": query, "limit": limit, "task": ident(task), "agent": ident(agent)},
        )
    )


async def read(start, to=None, limit=None):
    """Read this session's events in order from `start`, up to `to` or
    `limit`, as `history.read` does. `start` is the tool's `from`, a Python
    keyword; each is an event, a `HistoryEvent` or its id.

    Returns `HistoryPage`, whose `next` says where to continue. Raises
    `NotFound` for an event not in this session's history,
    `InvalidArguments`, `CapabilityDenied` or `Unsupported`.
    """
    return HistoryPage(
        await _channel.call(
            "history", "read", {"from": ident(start), "to": ident(to), "limit": limit}
        )
    )


async def event(id):
    """One event of this session in full, `id` a `HistoryEvent` or its id, as
    `history.event` reads it, naming the artifacts that hold anything
    larger.

    Returns `HistoryEvent`. Raises `NotFound`, `CapabilityDenied` or
    `Unsupported`.
    """
    return HistoryEvent(await _channel.call("history", "event", {"id": ident(id)}))
