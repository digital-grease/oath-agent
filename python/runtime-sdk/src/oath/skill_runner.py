"""Runs one export of an executable skill, once.

Started as `python -m oath.skill_runner` with the skill's environment's
interpreter, in the skill's own sandbox: its package at `/opt/oath/skill`, its
environment at `/opt/oath/skill-env`, the runtime's SDK at `/opt/oath/python/sdk`,
and no network. It speaks the kernel's channel: it announces itself, takes one
`invoke` frame naming the export's module and function and its arguments, calls
it, answering the host calls it makes as the kernel's code does, and sends one
`invocation_result` or `invocation_error`. Then it ends: one process per
invocation.

Before the skill's code is imported, the standard input and output it was
started with become private descriptors, the channel, and descriptor 1 is
pointed at standard error, so nothing the skill prints, and nothing a raw
write to descriptor 1 sends, is taken for a frame. What it prints is the
host's to keep, as an artifact, never the model's to read.

A failure is typed: `DEPENDENCY` when the export's module cannot be imported
for want of something it imports, `RUNTIME` when its code raises, and
`INVALID_OUTPUT` when what it returns is not JSON. The host types a timeout and
a refused capability itself, and checks the result against the export's output
schema.
"""

import asyncio
import importlib
import inspect
import json
import os
import platform
import sys
import threading
import traceback

from . import _channel

# 1.1: `display_chunk` and `display_data`, which only a kernel sends. One
# protocol, so the host's version and this one move together.
PROTOCOL_VERSION = "1.1"

# The channel's bound on one frame, as the host's.
_MAX_FRAME_BYTES = 1024 * 1024

# How much of an error's message and traceback a frame carries.
# **Provisional**: the host stores a traceback as an artifact and shows the
# model none of it; 64 KiB keeps a deep one whole.
_MESSAGE_CHARS = 2000
_TRACEBACK_CHARS = 64 * 1024


def _take_channel():
    """Make the standard streams the channel, and point the process's own
    elsewhere: input at nothing, output at standard error."""
    reading = os.dup(0)
    writing = os.dup(1)
    nothing = os.open(os.devnull, os.O_RDONLY)
    os.dup2(nothing, 0)
    os.close(nothing)
    os.dup2(2, 1)
    sys.stdin = open(os.devnull)
    sys.stdout = sys.stderr
    return reading, writing


class Channel:
    """The private descriptors, framed as newline-delimited JSON."""

    def __init__(self, reading, writing):
        self._reader = os.fdopen(reading, "rb", buffering=0)
        self._writing = writing
        self._lock = threading.Lock()

    def send(self, frame):
        """Write one frame whole. Raises `ValueError` for one larger than the
        channel carries, before anything is written."""
        data = (json.dumps(frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        if len(data) > _MAX_FRAME_BYTES:
            raise ValueError(
                "a message of %d bytes is larger than the channel carries (%d)"
                % (len(data), _MAX_FRAME_BYTES)
            )
        with self._lock:
            view = memoryview(data)
            while view:
                view = view[os.write(self._writing, view):]

    def frames(self):
        buffered = b""
        while True:
            chunk = self._reader.read(65536)
            if not chunk:
                return
            buffered += chunk
            while b"\n" in buffered:
                line, buffered = buffered.split(b"\n", 1)
                if line.strip():
                    yield line


def _failure(invocation_id, kind, error):
    return {
        "type": "invocation_error",
        "invocation_id": invocation_id,
        "kind": kind,
        "name": type(error).__name__,
        "message": str(error)[:_MESSAGE_CHARS],
        "traceback": "".join(
            traceback.format_exception(type(error), error, error.__traceback__)
        )[-_TRACEBACK_CHARS:],
    }


def _serve_results(frames):
    """Deliver host-call results as they come; the main thread waits on them."""
    for line in frames:
        try:
            frame = json.loads(line)
        except ValueError:
            continue
        if isinstance(frame, dict) and frame.get("type") == "host_call_result":
            _channel.resolve(
                frame.get("call_id"), frame.get("ok"), frame.get("result"), frame.get("error")
            )
    _channel.fail_all("the host closed the channel")


async def _awaited(value):
    return await value


def _run(invocation):
    """Call the export, and say how it went, as a frame."""
    invocation_id = invocation["invocation_id"]
    try:
        module = importlib.import_module(invocation["module"])
        function = getattr(module, invocation["function"])
    except ImportError as error:
        return _failure(invocation_id, "DEPENDENCY", error)
    except BaseException as error:  # noqa: BLE001 - the skill's own code, reported
        return _failure(invocation_id, "RUNTIME", error)
    try:
        value = function(**invocation["arguments"])
        if inspect.isawaitable(value):
            value = asyncio.run(_awaited(value))
    except BaseException as error:  # noqa: BLE001 - the skill's own code, reported
        return _failure(invocation_id, "RUNTIME", error)
    try:
        json.dumps(value)
    except (TypeError, ValueError) as error:
        return _failure(invocation_id, "INVALID_OUTPUT", error)
    return {"type": "invocation_result", "invocation_id": invocation_id, "value": value}


def main():
    # A thread the skill starts carries its invocation, as a kernel's does
    # its execution: a call names the context it was made in, never the one
    # running in its place.
    _channel.carry_into_threads()
    channel = Channel(*_take_channel())
    _channel.install(channel.send)
    channel.send(
        {
            "type": "hello",
            "protocol": PROTOCOL_VERSION,
            "runtime_version": platform.python_version(),
            "package_fingerprint": "oath.skill_runner",
        }
    )
    frames = channel.frames()
    try:
        invocation = json.loads(next(frames, b"null"))
    except ValueError:
        invocation = None
    if not (
        isinstance(invocation, dict)
        and invocation.get("type") == "invoke"
        and isinstance(invocation.get("arguments"), dict)
    ):
        channel.send({"type": "protocol_error", "detail": "the first frame is one invoke"})
        return 2
    threading.Thread(target=_serve_results, args=(frames,), daemon=True).start()
    _channel.set_execution(invocation["invocation_id"])
    outcome = _run(invocation)
    try:
        channel.send(outcome)
    except ValueError as error:
        channel.send(_failure(invocation["invocation_id"], "INVALID_OUTPUT", error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
