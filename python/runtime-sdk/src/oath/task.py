"""This agent's own task.

    from oath import task

    mine = await task.current()
    await mine.update(unresolved=["whether add is tested"])

Python holds no authoritative state: what `current` returns is a
copy, and changing it changes nothing until `update` commits a validated
change, which the model's next context then shows.
"""

from . import _channel
from ._records import Record, ident
from .handles import TaskRef


class Updated(Record):
    """A task-state update that was valid: the task, its new `version`, its
    `status`, the fields it `changed`, the change set an implementer's
    completion made, if any, and the event that recorded it."""

    _fields = ("task_id", "version", "status", "changed", "changeset_id", "event_id")
    __slots__ = _fields


async def current():
    """This agent's task as the turn holds it: its contract and its execution
    state, version included, which its context already shows. Asks no
    capability, never asks the person, and records nothing. Returns a
    `TaskRef`, a copy.
    """
    fields = await _channel.call("task", "current", {})
    return TaskRef(fields.get("task_id"), fields)


async def update(expected_task_state_version, task_id=None, **changes):
    """Propose `changes` to this agent's task's execution state against
    `expected_task_state_version`, as `task.update` does: `status`,
    `completed`, `current`, `blocked`, `active_files`, `active_symbols` or
    `unresolved`; or `title`, what the session is called in its person's
    list, which is for the session's own agent to give. The contract, its objective, deliverable and success
    criteria, is not changed this way. `task_id` defaults to this agent's
    own task.

    Asks no capability and never the person. Returns `Updated`. Raises
    `InvalidArguments` for a proposal the host refuses, a version no longer
    current among them, naming the current one.
    """
    if task_id is None:
        task_id = (await current()).id
    arguments = {"task_id": ident(task_id), "expected_task_state_version": expected_task_state_version}
    arguments.update(changes)
    return Updated(await _channel.call("task", "update", arguments))
