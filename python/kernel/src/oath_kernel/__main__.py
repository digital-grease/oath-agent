"""The kernel's entry point: take the channel, then serve it.

Order matters. Before any user code runs, the kernel moves the standard streams
it was started with to private descriptors, which are the channel to the host,
and points its own standard streams elsewhere: Python's `print` goes through
stream objects that send frames, and whatever writes to descriptor 1 or 2
directly, a raw subprocess included, goes to pipes the kernel reads and
forwards. Nothing user code does can write a frame.

One thread reads the channel. Host-call results are delivered from it at once,
so an execution waiting on one never blocks the reader; an interrupt is raised
in the executing code from it; everything else is queued for the main thread,
which runs executions one at a time.
"""

import io
import json
import os
import queue
import sys
import threading
import traceback

from . import PROTOCOL_VERSION
from .catalog import catalog
from . import snapshot as snapshots

# The most text one output frame carries. Well inside the channel's frame
# bound; the host stores what a result does not show.
_CHUNK = 64 * 1024

# Where the runtime is mounted, and what it says about itself.
_RUNTIME = "/opt/oath/python"


class Channel:
    """The private descriptors to the host, framed as newline-delimited JSON."""

    def __init__(self, reading, writing):
        self._reader = os.fdopen(reading, "rb", buffering=0)
        self._writer = os.fdopen(writing, "wb", buffering=0)
        self._lock = threading.Lock()

    def send(self, frame):
        data = (json.dumps(frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        with self._lock:
            self._writer.write(data)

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
                    yield json.loads(line)


class FrameStream(io.TextIOBase):
    """`sys.stdout` or `sys.stderr`: text written becomes frames at once."""

    def __init__(self, kernel, name):
        self._kernel = kernel
        self._name = name

    def writable(self):
        return True

    def write(self, text):
        if text:
            self._kernel.output(self._name, text)
        return len(text)

    def flush(self):
        pass


class Kernel:
    def __init__(self, channel):
        self.channel = channel
        self.execution = None
        self.inbox = queue.Queue()
        self._descriptor_buffers = {"stdout": b"", "stderr": b""}

    # ── Output ────────────────────────────────────────────────────────────

    def output(self, stream, text):
        for start in range(0, len(text), _CHUNK):
            self.channel.send(
                {"type": stream, "execution_id": self.execution, "text": text[start : start + _CHUNK]}
            )

    def forward(self, descriptor, stream):
        """Forward what is written to a raw descriptor, until it closes."""
        while True:
            data = os.read(descriptor, 65536)
            if not data:
                return
            self.output(stream, data.decode("utf-8", "replace"))

    # ── The reader thread ─────────────────────────────────────────────────

    def read(self):
        import oath._channel as host

        try:
            for frame in self.channel.frames():
                kind = frame.get("type")
                if kind == "host_call_result":
                    host.resolve(frame["call_id"], frame.get("ok"), frame.get("result"), frame.get("error"))
                elif kind == "interrupt":
                    if self.execution is not None and frame.get("execution_id") == self.execution:
                        import _thread

                        _thread.interrupt_main()
                else:
                    self.inbox.put(frame)
        finally:
            host.fail_all("the host closed the channel")
            self.inbox.put({"type": "shutdown"})

    # ── The main thread ───────────────────────────────────────────────────

    def serve(self, shell):
        restore_buffer = []
        while True:
            frame = self.inbox.get()
            kind = frame.get("type")
            if kind == "shutdown":
                return
            if kind == "execute":
                self.execute(shell, frame)
            elif kind == "snapshot":
                self.snapshot(shell, frame)
            elif kind == "restore_chunk":
                restore_buffer.append(frame.get("data", ""))
            elif kind == "restore":
                self.restore(shell, frame, "".join(restore_buffer))
                restore_buffer = []
            elif kind == "catalog":
                self.channel.send(
                    {
                        "type": "catalog_result",
                        "request_id": frame.get("request_id"),
                        "catalog": catalog(shell.user_ns, shell.user_ns_hidden),
                    }
                )
            else:
                self.channel.send({"type": "protocol_error", "detail": "unknown message %r" % kind})

    def execute(self, shell, frame):
        import oath._channel as host

        execution_id = frame["execution_id"]
        self.execution = execution_id
        host.set_execution(execution_id)
        self.channel.send({"type": "execution_started", "execution_id": execution_id})
        status = "ok"
        try:
            result = shell.run_cell(frame.get("code", ""), store_history=False, silent=False)
        except KeyboardInterrupt:
            # Arrived between IPython's own handlers.
            result = None
            status = "interrupted"
        sys.stdout.flush()
        sys.stderr.flush()
        if result is not None:
            error = result.error_before_exec or result.error_in_exec
            if isinstance(error, KeyboardInterrupt):
                status = "interrupted"
            elif error is not None:
                status = "error"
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
            elif result.result is not None:
                try:
                    shown = repr(result.result)
                except Exception as failure:  # the value's own repr may fail
                    shown = "<repr failed: %s>" % type(failure).__name__
                self.channel.send(
                    {"type": "execution_result", "execution_id": execution_id, "repr": shown[:_CHUNK]}
                )
        self.execution = None
        host.set_execution(None)
        self.channel.send(
            {
                "type": "execution_completed",
                "execution_id": execution_id,
                "status": status,
                "catalog": catalog(shell.user_ns, shell.user_ns_hidden),
            }
        )

    def snapshot(self, shell, frame):
        request_id = frame.get("request_id")
        document, saved, skipped = snapshots.save(
            shell.user_ns, shell.user_ns_hidden, int(frame.get("max_bytes", 4 * 1024 * 1024))
        )
        for start in range(0, len(document), _CHUNK * 4):
            self.channel.send(
                {"type": "snapshot_chunk", "request_id": request_id, "data": document[start : start + _CHUNK * 4]}
            )
        self.channel.send(
            {
                "type": "snapshot_result",
                "request_id": request_id,
                "variables": saved,
                "skipped": skipped,
                "handles": [list(h) for h in snapshots.handles_in(document)],
            }
        )

    def restore(self, shell, frame, document):
        from oath.handles import ArtifactRef, ProcessHandle

        def make_handle(handle):
            if handle.get("kind") == "process":
                return ProcessHandle(handle.get("id"))
            return ArtifactRef(handle.get("id"))

        try:
            restored, dropped = snapshots.restore(
                document, shell.user_ns, frame.get("invalid_handles", []), make_handle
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
    reading, writing, pipes = _take_channel()
    kernel = Kernel(Channel(reading, writing))
    sys.stdout = FrameStream(kernel, "stdout")
    sys.stderr = FrameStream(kernel, "stderr")
    for name, descriptor in pipes.items():
        threading.Thread(target=kernel.forward, args=(descriptor, name), daemon=True).start()

    import oath._channel as host

    host.install(kernel.channel.send)

    from IPython.core.interactiveshell import InteractiveShell

    shell = InteractiveShell.instance(colors="NoColor")
    # The value of a final expression is reported as a result, not printed.
    shell.displayhook.write_output_prompt = lambda: None
    shell.displayhook.write_format_data = lambda *args, **kwargs: None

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
    kernel.serve(shell)


if __name__ == "__main__":
    main()
