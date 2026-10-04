"""Artifacts this session's work produced (`artifact.read`, `artifact.search`)."""

from . import _channel


def _id(artifact):
    return getattr(artifact, "id", artifact)


async def read(artifact, first_line=None, last_line=None):
    """Lines of an artifact, by ArtifactRef or id, bounded by the host."""
    return await _channel.call(
        "artifacts",
        "read",
        {"artifact_id": _id(artifact), "first_line": first_line, "last_line": last_line},
    )


async def search(artifact, query, limit=None):
    """Lines of an artifact containing `query`."""
    return await _channel.call(
        "artifacts", "search", {"artifact_id": _id(artifact), "query": query, "limit": limit}
    )
