"""The kernel's entry point: take the channel, then serve it.

Order matters. Before any user code runs, the kernel moves the standard streams
it was started with to private descriptors, which are the channel to the host,
and points its own standard streams elsewhere: Python's `print` goes through
stream objects that send frames, and whatever writes to descriptor 1 or 2
directly, a raw subprocess included, goes to pipes the kernel reads and
forwards. Printed text therefore never becomes a frame.

That keeps output from being mistaken for the protocol; it does not make the
kernel trusted. User code runs in this process and can reach anything here,
the channel included, so the host decides every host call as the kernel's own
session and agent, bounds everything it reads, and gives up on a kernel that
stops answering (Security Implications).

Threads:

- the reader takes frames off the channel. Host-call results are delivered from
  it at once, so an execution waiting on one never blocks it; an interrupt is
  raised in the executing code from it; everything else is queued for the main
  thread, which runs executions one at a time.
- the writer puts frames on the channel, whole, in the order they were sent,
  whichever thread sent them. No other thread writes to it, so a signal can
  never leave half a frame behind.
- two forwarders read what is written to descriptors 1 and 2.

A thread user code starts runs in a copy of the context of the thread that
started it, so it carries the execution it was started in, as an asyncio task
does: its host calls name that execution, and once it has ended the host
refuses them; what it prints is stamped with that execution, and the host drops
it and counts it in the next execution's result. What it writes to descriptor 1
or 2 directly cannot be told from the running execution's, and is forwarded as
that.
"""

import codecs
import json
import os
import queue
import signal
import sys
import threading
import traceback
import io

from . import PROTOCOL_VERSION
from .catalog import catalog
from .display import Displays, publisher
from . import snapshot as snapshots

# The most characters one output or snapshot frame carries. **Provisional**:
# escaped, a character is at most six bytes, so a frame stays well inside the
# channel's 1 MiB bound; the host stores what a result does not show.
_CHUNK = 64 * 1024

# The channel's bound on one frame, as the host's.
_MAX_FRAME_BYTES = 1024 * 1024

# How long an execution's end waits for raw output already written to be
# forwarded. **Provisional**: a forwarder drains a pipe in milliseconds; a
# descriptor someone else keeps busy must not hold the result back for long.
_DRAIN_SECONDS = 2.0

# How long an execution's end waits for the tasks it left on the loop to
# unwind once cancelled. **Provisional**: a cancelled task normally unwinds
# at once, its `finally` blocks and `__aexit__` running and any host call
# they make refused; one that does not is left, naming an ended execution.
# Short, so the settling and the drain together fit inside the host's five
# seconds of grace after an interrupt (`INTERRUPT_GRACE`).
_SETTLE_SECONDS = 1.0

# Where the runtime is mounted, and what it says about itself.
_RUNTIME = "/opt/oath/python"


class Channel:
    """The private descriptors to the host, framed as newline-delimited JSON."""

    def __init__(self, reading, writing):
        self._reader = os.fdopen(reading, "rb", buffering=0)
        self._writing = writing
        self._outbox = queue.Queue()
        self._writer = threading.Thread(target=self._write, daemon=True)
        self._writer.start()

    def send(self, frame):
        """Queue one frame for the writer.

        Raises `ValueError` for a frame larger than the channel carries, before
        anything is written: the caller learns, and the channel stays whole.
        """
        data = (json.dumps(frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        if len(data) > _MAX_FRAME_BYTES:
            raise ValueError(
                "a message of %d bytes is larger than the channel carries (%d)"
                % (len(data), _MAX_FRAME_BYTES)
            )
        self._outbox.put(data)

    def send_all(self, frames):
        """Queue several frames as one write, so nothing comes between them
        and an interrupt cannot leave some of them unsent: a display's pieces
        and the frame that closes it (`display.py`).

        Raises `ValueError`, before anything is queued, for any frame larger
        than the channel carries.
        """
        encoded = []
        for frame in frames:
            data = (json.dumps(frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
            if len(data) > _MAX_FRAME_BYTES:
                raise ValueError(
                    "a message of %d bytes is larger than the channel carries (%d)"
                    % (len(data), _MAX_FRAME_BYTES)
                )
            encoded.append(data)
        if encoded:
            self._outbox.put(b"".join(encoded))

    def _write(self):
        while True:
            data = self._outbox.get()
            if data is None:
                return
            view = memoryview(data)
            try:
                while view:
                    view = view[os.write(self._writing, view):]
            except OSError:
                return  # the host is gone

    def close(self):
        """Write everything queued, then stop writing."""
        self._outbox.put(None)
        self._writer.join(timeout=5)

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


class FrameStream(io.TextIOBase):
    """`sys.stdout` or `sys.stderr`: text written becomes frames at once."""

    def __init__(self, kernel, name):
        self._kernel = kernel
        self._name = name

    def writable(self):
        return True

    def write(self, text):
        if text:
            # Stamped with the execution the writing thread or task was made
            # in, so what a thread an ended execution left writes is dropped
            # by the host and counted, never taken for the running one's; one
            # made in none, the running execution's, as a raw descriptor's is.
            import oath._channel as host

            self._kernel.output(self._name, text, host.made_in())
        return len(text)

    def flush(self):
        pass


class Kernel:
    def __init__(self, channel, pipes):
        self.channel = channel
        self.execution = None
        self.inbox = queue.Queue()
        self._lock = threading.Lock()
        # Interrupts for executions not yet begun: an interrupt can arrive
        # before the main thread takes up the execution it names.
        self._early_interrupts = set()
        self._main = threading.main_thread().ident
        # What the main thread writes to a raw descriptor to learn that the
        # forwarder has read everything before it. Random, so no output
        # matches it by accident.
        self._marker = b"\x00oath-drained-" + os.urandom(8).hex().encode() + b"\x00"
        self._pipes = pipes
        self._drained = {name: threading.Event() for name in pipes}
        # Whether user code is running, which is when SIGINT raises.
        self.in_user_code = False
        # What the execution displays (`display.py`), and the rich
        # representations of its final expression's value, which IPython's
        # display hook formats and `_run` publishes as a display.
        self.displays = Displays(channel)
        self.final = None

    # ── Output ────────────────────────────────────────────────────────────

    def output(self, stream, text, execution=None):
        """Send `text` as `stream` frames, stamped with `execution`, or with
        the execution running when it is None."""
        stamp = self.execution if execution is None else execution
        for start in range(0, len(text), _CHUNK):
            self.channel.send(
                {"type": stream, "execution_id": stamp, "text": text[start : start + _CHUNK]}
            )

    def forward(self, descriptor, stream):
        """Forward what is written to a raw descriptor, until it closes.

        Decoded incrementally, so a character split across two reads arrives
        whole; the drain marker is taken out wherever it falls.
        """
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        marker = self._marker
        pending = b""
        while True:
            data = os.read(descriptor, 65536)
            if not data:
                tail = decoder.decode(pending, final=True)
                if tail:
                    self.output(stream, tail)
                return
            pending += data
            while True:
                at = pending.find(marker)
                if at < 0:
                    break
                text = decoder.decode(pending[:at])
                if text:
                    self.output(stream, text)
                pending = pending[at + len(marker):]
                self._drained[stream].set()
            # Hold back what could be the start of a marker split across reads.
            keep = 0
            for size in range(min(len(marker) - 1, len(pending)), 0, -1):
                if marker.startswith(pending[-size:]):
                    keep = size
                    break
            text = decoder.decode(pending[: len(pending) - keep])
            if text:
                self.output(stream, text)
            pending = pending[len(pending) - keep :]

    def drain(self):
        """Wait until what was written to descriptors 1 and 2 so far has been
        forwarded, so an execution's output precedes its end."""
        for name, descriptor in (("stdout", 1), ("stderr", 2)):
            event = self._drained[name]
            event.clear()
            try:
                os.write(descriptor, self._marker)
            except OSError:
                continue  # user code closed it
            event.wait(_DRAIN_SECONDS)

    # ── The reader thread ─────────────────────────────────────────────────

    def read(self):
        import oath._channel as host

        try:
            for line in self.channel.frames():
                # One bad frame never ends the reader: the kernel would then
                # be unreachable while it still looked alive.
                try:
                    frame = json.loads(line)
                    kind = frame.get("type")
                    if kind == "host_call_result":
                        host.resolve(frame["call_id"], frame.get("ok"), frame.get("result"), frame.get("error"))
                    elif kind == "interrupt":
                        self.interrupt(frame.get("execution_id"))
                    else:
                        self.inbox.put(frame)
                except Exception as failure:
                    try:
                        self.channel.send(
                            {"type": "protocol_error", "detail": "%s: %s" % (type(failure).__name__, failure)}
                        )
                    except Exception:
                        pass
        finally:
            host.fail_all("the host closed the channel")
            self.inbox.put({"type": "shutdown"})

    def interrupt(self, execution_id):
        """Raise KeyboardInterrupt in the named execution, now or when it begins.

        A real SIGINT, sent to the main thread, so a blocking call (a sleep, a
        read) is woken rather than waited out. Its handler raises only while
        user code runs (`_on_interrupt`), so it never lands in the kernel's own
        work, and one that arrives after the execution ended is dropped.
        """
        with self._lock:
            if self.execution is not None and execution_id == self.execution:
                signal.pthread_kill(self._main, signal.SIGINT)
            elif execution_id is not None:
                self._early_interrupts.add(execution_id)

    # ── The main thread ───────────────────────────────────────────────────

    def serve(self, shell):
        restore_buffer = []
        while True:
            frame = self.inbox.get()
            kind = frame.get("type")
            if kind == "shutdown":
                return
            # What fails here is the kernel's own work, or code that replaced
            # it: said to the host, which decides, never the end of the loop.
            try:
                if kind == "execute":
                    self.execute(shell, frame)
                elif kind == "snapshot":
                    self.snapshot(shell, frame)
                elif kind == "restore_chunk":
                    restore_buffer.append(frame.get("data", ""))
                elif kind == "restore":
                    self.restore(shell, frame, "".join(restore_buffer))
                    restore_buffer = []
                else:
                    self.channel.send({"type": "protocol_error", "detail": "unknown message %r" % kind})
            except Exception as failure:
                self.channel.send(
                    {"type": "protocol_error", "detail": "%s: %s" % (type(failure).__name__, failure)}
                )

    def execute(self, shell, frame):
        import oath._channel as host

        execution_id = frame["execution_id"]
        with self._lock:
            self.execution = execution_id
            interrupted_early = execution_id in self._early_interrupts
            self._early_interrupts.discard(execution_id)
        host.set_execution(execution_id)
        self.displays.begin(execution_id)
        self.channel.send({"type": "execution_started", "execution_id": execution_id})
        status = "interrupted" if interrupted_early else "ok"
        if not interrupted_early:
            try:
                status = self._run(shell, execution_id, frame.get("code", ""))
            except KeyboardInterrupt:
                # Raised between the cell's end and the flag's reset.
                status = "interrupted"
            try:
                status = self._settle(status)
            except Exception as failure:
                # The code broke the loop or asyncio itself. Its end is still
                # reported; a task left behind keeps naming this execution,
                # whose calls the host refuses from now on.
                self.output("stderr", "oath: the tasks this execution left could not be ended: %s: %s\n"
                            % (type(failure).__name__, failure))
        self.drain()
        with self._lock:
            self.execution = None
        host.set_execution(None)
        displays_dropped = self.displays.finish()
        self.channel.send(
            {
                "type": "execution_completed",
                "execution_id": execution_id,
                "status": status,
                "catalog": catalog(shell.user_ns, shell.user_ns_hidden),
                "displays_dropped": displays_dropped,
            }
        )

    def _run(self, shell, execution_id, code):
        """Run the cell, interruptible, and report what it did."""
        self.final = None
        self.in_user_code = True
        try:
            result = shell.run_cell(code, store_history=False, silent=False)
        finally:
            self.in_user_code = False
        try:
            sys.stdout.flush()
            sys.stderr.flush()
            error = result.error_before_exec or result.error_in_exec
            if isinstance(error, KeyboardInterrupt):
                return "interrupted"
            if error is not None:
                self.channel.send(
                    {
                        "type": "execution_error",
                        "execution_id": execution_id,
                        "name": type(error).__name__,
                        "message": str(error)[:2000],
                        "traceback": "".join(
                            traceback.format_exception(type(error), error, error.__traceback__)
                        )[-8000:],
                    }
                )
                return "error"
            if result.result is not None:
                try:
                    shown = repr(result.result)
                except Exception as failure:  # the value's own repr may fail
                    shown = "<repr failed: %s>" % type(failure).__name__
                self.channel.send(
                    {"type": "execution_result", "execution_id": execution_id, "repr": shown[:_CHUNK]}
                )
                # Its text form is the result; any other representation, a
                # table's HTML for instance, is a display, sent with the text
                # form so a client that shows none of the others has it. A
                # failure to send it is the kernel's, never the code's, as a
                # `display()`'s is (`display.py`): the code ran, and its
                # execution ends as it came to, said on standard error.
                final, self.final = self.final, None
                if final is not None:
                    format_dict, md_dict = final
                    try:
                        if any(media_type != "text/plain" for media_type in format_dict):
                            self.displays.publish(format_dict, md_dict)
                    except Exception as failure:
                        sys.stderr.write(
                            "oath: a display could not be sent: %s: %s\n"
                            % (type(failure).__name__, failure)
                        )
            return "ok"
        except KeyboardInterrupt:
            return "interrupted"

    def _settle(self, status):
        """End every task the execution left on IPython's loop before its
        end is reported, and return its status.

        IPython runs top-level `await` on one loop that runs only while a
        cell does. An interrupt that lands while the loop waits leaves the
        cell's own task pending on it, and a task the code made and did not
        await is left the same way; either would resume inside the next
        execution. So each is cancelled and given `_SETTLE_SECONDS` to
        unwind, with no execution named meanwhile, so whatever it asks of
        the host as it unwinds is refused, not done. One that outlasts the
        bound, or catches its cancellation, keeps naming this execution,
        and the host refuses every call naming one that has ended
        As
        built). Code that ended normally is told what was cancelled.
        """
        import asyncio
        import oath._channel as host
        from IPython.core.async_helpers import get_asyncio_loop

        loop = get_asyncio_loop()
        left = [task for task in asyncio.all_tasks(loop) if not task.done()]
        if not left:
            return status
        host.set_execution(None)
        for task in left:
            task.cancel()
        unwound, stuck = set(), set(left)
        self.in_user_code = True
        try:
            unwound, stuck = loop.run_until_complete(asyncio.wait(left, timeout=_SETTLE_SECONDS))
        except KeyboardInterrupt:
            status = "interrupted"
        finally:
            self.in_user_code = False
        for task in unwound:
            if not task.cancelled():
                task.exception()  # retrieved, so the loop never logs it
        if status != "interrupted":
            said = "oath: %d asyncio task(s) this execution left running were cancelled as it ended" % len(left)
            if stuck:
                said += "; %d did not finish within %gs, and the host refuses what they ask" % (
                    len(stuck),
                    _SETTLE_SECONDS,
                )
            self.output("stderr", said + "\n")
        return status

    def snapshot(self, shell, frame):
        request_id = frame.get("request_id")
        document, saved, skipped, unlisted = snapshots.save(
            shell.user_ns, shell.user_ns_hidden, int(frame.get("max_bytes", 4 * 1024 * 1024))
        )
        for start in range(0, len(document), _CHUNK):
            self.channel.send(
                {"type": "snapshot_chunk", "request_id": request_id, "data": document[start : start + _CHUNK]}
            )
        self.channel.send(
            {
                "type": "snapshot_result",
                "request_id": request_id,
                "variables": saved,
                "skipped": skipped,
                "unlisted": unlisted,
            }
        )

    def restore(self, shell, frame, document):
        from oath.handles import from_handle

        try:
            restored, dropped = snapshots.restore(
                document, shell.user_ns, frame.get("valid_handles", []), from_handle
            )
            self.channel.send(
                {"type": "restore_result", "request_id": frame.get("request_id"), "restored": restored, "dropped": dropped}
            )
        except Exception as failure:  # a document this kernel cannot read
            self.channel.send(
                {
                    "type": "restore_result",
                    "request_id": frame.get("request_id"),
                    "error": "%s: %s" % (type(failure).__name__, failure),
                    "restored": [],
                    "dropped": [],
                }
            )


def _take_channel():
    """Move the host's channel off the standard descriptors, and point them at
pipes this process reads."""
    reading = os.dup(0)
    writing = os.dup(1)
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    pipes = {}
    for descriptor, name in ((1, "stdout"), (2, "stderr")):
        read_end, write_end = os.pipe()
        os.dup2(write_end, descriptor)
        os.close(write_end)
        pipes[name] = read_end
    return reading, writing, pipes


def _fingerprint():
    try:
        with open(os.path.join(_RUNTIME, "FINGERPRINT"), encoding="ascii") as found:
            return found.read().strip()
    except OSError:
        return "unknown"


def main():
    import oath._channel as host

    # Before any thread of the kernel's own and any user code: every thread
    # started from now on carries the execution that started it.
    host.carry_into_threads()
    reading, writing, pipes = _take_channel()
    kernel = Kernel(Channel(reading, writing), pipes)

    # SIGINT is how an interrupt arrives (`Kernel.interrupt`). Python runs a
    # signal's handler in the main thread, between bytecodes; this one raises
    # only while user code runs, and otherwise lets the signal pass, so a late
    # one never lands in the kernel's own work or in the next execution.
    def _on_interrupt(signum, frame):
        if kernel.in_user_code:
            raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _on_interrupt)
    sys.stdout = FrameStream(kernel, "stdout")
    sys.stderr = FrameStream(kernel, "stderr")
    for name, descriptor in pipes.items():
        threading.Thread(target=kernel.forward, args=(descriptor, name), daemon=True).start()

    host.install(kernel.channel.send)

    from IPython.core.interactiveshell import InteractiveShell

    shell = InteractiveShell.instance(colors="NoColor")
    # The value of a final expression is reported as a result, not printed;
    # what IPython formatted of it is kept for `_run`, which sends its rich
    # representations as a display.
    shell.displayhook.write_output_prompt = lambda: None

    def _keep_final(format_dict, md_dict=None):
        kernel.final = (dict(format_dict), md_dict or {})

    shell.displayhook.write_format_data = _keep_final
    # `display()` and every published representation become display frames
    # rather than text on standard output (`display.py`, display hooks).
    shell.display_pub = publisher(kernel.displays, shell)

    import platform

    kernel.channel.send(
        {
            "type": "hello",
            "protocol": PROTOCOL_VERSION,
            "runtime_version": platform.python_version(),
            "package_fingerprint": _fingerprint(),
        }
    )
    threading.Thread(target=kernel.read, daemon=True).start()
    try:
        kernel.serve(shell)
    finally:
        kernel.channel.close()


if __name__ == "__main__":
    main()
