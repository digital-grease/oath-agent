"""The workspace, through the workspace tools that exist.

    from oath import agents, workspace

    joined = await agents.join(implementer)
    for changeset in joined[0].changesets:
        ...  # a verifier passes it first
    await workspace.publish(changeset)

Only publishing a change set has a tool, `changeset.publish`; this module
gains a method when another tools exists, and not before.
"""

from . import _channel
from ._records import Record, ident


class Published(Record):
    """A publish's outcome: the change set, and its `status`, PUBLISHED, or
    CONFLICTED with the `paths` the workspace changed under it."""

    _fields = ("changeset_id", "status", "paths")
    __slots__ = _fields


async def publish(changeset_id):
    """Publish a change set one of this agent's children made, a
    `ChangeSetRef` or its id, into the workspace, as `changeset.publish`
    does. Only one a verifier has passed, for the workspace as it is now,
    publishes.

    Needs `workspace.publish`, which the host asks the person about before
    every publish unless they have answered for it, and then waits for the
    answer, the time waited not counted against the execution's timeout.
    Returns `Published`. Raises `InvalidArguments` for one not verified or
    not this agent's children's, `CapabilityDenied` (refused, or denied by
    the person), or `Unsupported` where this agent cannot delegate.
    """
    return Published(
        await _channel.call("workspace", "publish", {"changeset_id": ident(changeset_id)})
    )
