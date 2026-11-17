"""Workspace files, through the host's filesystem capability
(`fs.read` is `inspect.file`)."""

from . import _channel


async def read(path, first_line=None, last_line=None):
    """A file's lines and content hash, as `inspect.file` returns them."""
    return await _channel.call(
        "fs", "read", {"path": path, "first_line": first_line, "last_line": last_line}
    )


async def search(query, root=None, glob=None, limit=None):
    """Lines containing `query`, as `inspect.search` returns them."""
    return await _channel.call(
        "fs", "search", {"query": query, "root": root, "glob": glob, "limit": limit}
    )


async def patch(path, operations, expected_hash=None):
    """Change one file, as `patch` does. `operations` are the same objects: each
    line number names a line of the file as read, whatever the operations before
    it change, and operations whose lines overlap are refused."""
    return await _channel.call(
        "fs", "patch", {"path": path, "operations": operations, "expected_hash": expected_hash}
    )
