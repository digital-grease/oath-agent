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
    # Gone, or no longer waited for: the code that made the call cancelled it
    # (`asyncio.wait_for`, a task group), and its answer has nowhere to go.
    if future is None or future.done():
        return
    try:
        if ok:
            future.set_result(result)
        else:
            from .errors import from_host

            error = error or {}
            future.set_exception(from_host(error.get("kind"), error.get("message", "")))
    except concurrent.futures.InvalidStateError:
        pass  # cancelled between the check and now


def fail_all(reason):
    """Fail every call in flight: the channel is closing."""
    from .errors import HostError

    with _lock:
        pending = list(_pending.values())
        _pending.clear()
    for future in pending:
        if not future.done():
            try:
                future.set_exception(HostError(reason))
            except concurrent.futures.InvalidStateError:
                pass  # cancelled meanwhile


async def call(service, method, arguments):
    """Make one host call and return its result."""
    if _send is None:
        from .errors import Unsupported

        raise Unsupported("not running in an oath kernel")
    call_id = "call_%d" % next(_ids)
    future = concurrent.futures.Future()
    with _lock:
        _pending[call_id] = future
    try:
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
    except ValueError as refused:  # larger than one frame carries
        with _lock:
            _pending.pop(call_id, None)
        from .errors import InvalidArguments

        raise InvalidArguments(str(refused)) from None
    return await asyncio.wrap_future(future)
