"""The host-call channel.

The kernel installs a sender when it starts; a call sends a `host_call` frame
and waits for its `host_call_result`, which the kernel's reader thread delivers
here. Calls are reentrant: several may be in flight at once, each matched by its
id, and waiting on one never blocks the reader.

Identity is not sent and would not be honoured: the host authorizes every call
as the session and agent of the kernel it started.
"""

import asyncio
import concurrent.futures
import itertools
import threading

_send = None
_pending = {}
_lock = threading.Lock()
_ids = itertools.count(1)
_execution = {"id": None}


def install(send):
    """Install the function that writes a frame to the host."""
    global _send
    _send = send


def set_execution(execution_id):
    """The execution host calls are made for, until the next one."""
    _execution["id"] = execution_id


def resolve(call_id, ok, result, error):
    """Deliver a `host_call_result`. Called from the kernel's reader thread."""
    with _lock:
        future = _pending.pop(call_id, None)
    if future is None:
        return
    if ok:
        future.set_result(result)
    else:
        from .errors import from_host

        error = error or {}
        future.set_exception(from_host(error.get("kind"), error.get("message", "")))


def fail_all(reason):
    """Fail every call in flight: the channel is closing."""
    from .errors import HostError

    with _lock:
        pending = list(_pending.values())
        _pending.clear()
    for future in pending:
        if not future.done():
            future.set_exception(HostError(reason))


async def call(service, method, arguments):
    """Make one host call and return its result."""
    if _send is None:
        from .errors import Unsupported

        raise Unsupported("not running in an oath kernel")
    call_id = "call_%d" % next(_ids)
    future = concurrent.futures.Future()
    with _lock:
        _pending[call_id] = future
    _send(
        {
            "type": "host_call",
            "call_id": call_id,
            "execution_id": _execution["id"],
            "service": service,
            "method": method,
            "arguments": arguments,
        }
    )
    return await asyncio.wrap_future(future)
