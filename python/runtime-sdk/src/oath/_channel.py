"""The host-call channel.

The kernel installs a sender when it starts; a call sends a `host_call` frame
and waits for its `host_call_result`, which the kernel's reader thread delivers
here. Calls are reentrant: several may be in flight at once, each matched by its
id, and waiting on one never blocks the reader.

Identity is not sent and would not be honoured: the host authorizes every call
as the session and agent of the kernel it started.

A call names the execution it was made for, and the host answers only a call
naming the execution running. Code that outlives its execution, a task left on
the loop or cancelled while it unwinds, therefore names an execution that has
ended, or none, and is refused rather than done on behalf of the next one.
"""

import asyncio
import concurrent.futures
import contextvars
import itertools
import threading

_send = None
_pending = {}
_lock = threading.Lock()
_ids = itertools.count(1)
# The execution running, or None between executions and while the kernel
# settles what one left behind.
_execution = {"id": None}
# The execution a task was made in: a task copies its context when it is
# created, so one an execution left running keeps naming that execution
# (as built). A thread starts with an empty context and names the execution
# running, as it always has.
_made_in = contextvars.ContextVar("oath_execution", default=None)


def install(send):
    """Install the function that writes a frame to the host."""
    global _send
    _send = send


def set_execution(execution_id):
    """The execution host calls are made for, until the next one. Called by
    the kernel's main thread, whose context each execution's code copies."""
    _execution["id"] = execution_id
    _made_in.set(execution_id)


def _stamp():
    """The execution a call names: none while none runs, else the one the
    calling task was made in, or for a thread, the one running."""
    running = _execution["id"]
    if running is None:
        return None
    made_in = _made_in.get()
    return running if made_in is None else made_in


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
                "execution_id": _stamp(),
                "service": service,
                "method": method,
                "arguments": arguments,
            }
        )
    except BaseException as refused:
        # Nothing was sent, so no answer will come for it.
        with _lock:
            _pending.pop(call_id, None)
        # Larger than one frame carries (`ValueError`), or a value JSON
        # cannot write (`TypeError`): the arguments, refused.
        if isinstance(refused, (TypeError, ValueError)):
            from .errors import InvalidArguments

            raise InvalidArguments(str(refused)) from None
        raise
    return await asyncio.wrap_future(future)
