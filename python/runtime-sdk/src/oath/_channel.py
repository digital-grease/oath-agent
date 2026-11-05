"""The host-call channel.

The kernel installs a sender when it starts; a call sends a `host_call` frame
and waits for its `host_call_result`, which the kernel's reader thread delivers
here. Calls are reentrant: several may be in flight at once, each matched by its
id, and waiting on one never blocks the reader.

Identity is not sent and would not be honoured: the host authorizes every call
as the session and agent of the kernel it started.

A call names the execution it was made for, and the host answers only a call
naming the execution running. Code that outlives its execution, a task left on
the loop or cancelled while it unwinds, or a thread it started, therefore names
an execution that has ended, or none, and is refused rather than done on behalf
of the next one.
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
# The execution a task or a thread was made in: a task copies its context
# when it is created, so one an execution left running keeps naming that
# execution (as built), and once `carry_into_threads` has run so does a thread,
# which runs in a copy of the context of the thread that started it. A thread
# made by other means, native code's, names none, and its calls are refused.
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


def made_in():
    """The execution the calling task or thread was made in, or None: what
the kernel stamps Python's own output."""
    return _made_in.get()


def _stamp():
    """The execution a call names: none while none runs, else the one the
    calling task or thread was made in, or none for one made in no execution.
    Never the one running in its place: a thread an ended execution left
names that execution, and the host refuses it."""
    if _execution["id"] is None:
        return None
    return _made_in.get()


def carry_into_threads():
    """Make every `threading.Thread` started from now on run in a copy of the
    context of the thread that started it, as an asyncio task runs in a copy
of its creator's, so a thread names the execution that started it; and every
work item a `concurrent.futures` thread pool is given run in a copy of its
submitter's, since a pool's threads outlive the execution that made them and
serve whichever submits next.

    Called once, by the kernel's start-up and the skill runner's, before any
    user code runs. The pinned CPython 3.13 starts a thread with an empty
    context, which a thread's `_bootstrap_inner` here replaces; from 3.14 a
    thread runs in the context it is given, and is given its starter's."""
    import concurrent.futures.thread

    if getattr(threading.Thread, "_oath_carries_context", False):
        return
    start = threading.Thread.start
    bootstrap = threading.Thread._bootstrap_inner
    submit = concurrent.futures.thread.ThreadPoolExecutor.submit

    def carrying_start(self):
        context = contextvars.copy_context()
        if hasattr(self, "_context"):
            # 3.14 and later run a thread in its `_context`, an empty one
            # unless the interpreter is told to inherit: given its starter's.
            if self._context is None:
                self._context = context
        else:
            self._oath_context = context
        return start(self)

    def carried_bootstrap(self):
        context = self.__dict__.pop("_oath_context", None)
        if context is None:
            return bootstrap(self)
        return context.run(bootstrap, self)

    def carrying_submit(self, fn, /, *args, **kwargs):
        return submit(self, contextvars.copy_context().run, fn, *args, **kwargs)

    threading.Thread.start = carrying_start
    threading.Thread._bootstrap_inner = carried_bootstrap
    concurrent.futures.thread.ThreadPoolExecutor.submit = carrying_submit
    threading.Thread._oath_carries_context = True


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
