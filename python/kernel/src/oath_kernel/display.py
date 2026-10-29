"""What an execution displays, sent to the host as display frames.

The kernel registers `publisher` in place of IPython's default display
publisher, so `display()` and an object's rich representations become frames
rather than text printed to standard output. Each display is numbered from zero
within its execution, in the order displayed, and each of its representations
travels as `display_chunk` frames, a piece of its bytes each, base64, then the
display is closed by one `display_data` naming each representation sent and
each one left out, and why.

What is kept is bounded here, and the host bounds it again, since this process
runs the user's code and is not trusted: only the nine media types a client can
use and the host can describe; sixteen displays an execution; each
representation at most 4 MiB; an execution's displays 16 MiB in all. Past a
bound, what does not fit is left out and named, and a display past the count is
counted, not sent.

`update_display` and `clear_output` are not built: a display updated is a new
one, and clearing output clears nothing the host holds.
"""

import base64
import json
import threading

# The media types a display keeps, the closed list (`DisplayMediaType` on the
# host). **Provisional**, as the host's is.
KEPT = (
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/svg+xml",
    "text/html",
    "text/markdown",
    "text/plain",
    "application/json",
)

# Images, whose bytes are binary: IPython gives them as bytes, or as base64
# text from an older formatter.
_BINARY = ("image/png", "image/jpeg", "image/gif", "image/webp")

# The bounds, **Provisional**: enough for a few figures at print resolution,
# while a loop that plots every iteration is stopped and told.
MAX_DISPLAYS = 16
MAX_REPRESENTATION_BYTES = 4 * 1024 * 1024
MAX_EXECUTION_BYTES = 16 * 1024 * 1024

# The bytes of a representation one `display_chunk` carries. **Provisional**:
# base64 makes 256 KiB about 342 KiB of text, so a piece and its envelope stay
# well inside the channel's 1 MiB bound on a frame, as a save's pieces do.
_PIECE = 256 * 1024

# What a `display_data` names of what it left out, so the frame stays small
# whatever the code displayed: so many representations, each media type cut to
# so many characters. **Provisional.**
_MAX_DROPPED_LISTED = 16
_MAX_MEDIA_TYPE_CHARS = 100

# The most metadata one representation carries, as JSON. **Provisional**: an
# image's width and height are a few bytes; the host keeps none of it yet.
_MAX_METADATA_BYTES = 4 * 1024


class Displays:
    """One execution's displays at a time, and the bounds on them.

    Called from whatever thread displays, so its state is behind a lock; the
    frames of one display are queued together, so an interrupt between them
    cannot leave a display half sent.
    """

    def __init__(self, channel):
        self._channel = channel
        self._lock = threading.Lock()
        self._execution = None
        self._next = 0
        self._bytes = 0
        self._past_count = 0

    def begin(self, execution_id):
        """Displays from now on are `execution_id`'s, numbered from zero."""
        with self._lock:
            self._execution = execution_id
            self._next = 0
            self._bytes = 0
            self._past_count = 0

    def finish(self):
        """End the execution's displays, and return how many were past the
        count and not sent, for its `execution_completed`."""
        with self._lock:
            self._execution = None
            past, self._past_count = self._past_count, 0
            return past

    def publish(self, data, metadata=None):
        """Send one display: `data` maps a media type to a representation, as
        IPython's formatters give it, and `metadata` is what they said of
        it. Nothing is sent between executions, which have none to name."""
        if not isinstance(data, dict) or not data:
            return
        with self._lock:
            execution_id = self._execution
            if execution_id is None:
                return
            if self._next >= MAX_DISPLAYS:
                self._past_count += 1
                return
            index = self._next
            self._next += 1
            frames, kept, dropped = [], [], []
            for media_type, value in data.items():
                name = str(media_type)
                if name not in KEPT:
                    dropped.append((name, "MEDIA_TYPE"))
                    continue
                raw = _bytes_of(name, value)
                if raw is None:
                    dropped.append((name, "UNREADABLE"))
                    continue
                if len(raw) > MAX_REPRESENTATION_BYTES:
                    dropped.append((name, "TOO_LARGE"))
                    continue
                if self._bytes + len(raw) > MAX_EXECUTION_BYTES:
                    dropped.append((name, "TOTAL"))
                    continue
                self._bytes += len(raw)
                # At least one piece, so a representation with no bytes is
                # still one the host saw sent.
                for start in range(0, max(len(raw), 1), _PIECE):
                    frames.append(
                        {
                            "type": "display_chunk",
                            "execution_id": execution_id,
                            "index": index,
                            "media_type": name,
                            "data": base64.b64encode(raw[start : start + _PIECE]).decode("ascii"),
                        }
                    )
                kept.append({"media_type": name, "metadata": _metadata_of(metadata, name)})
            frames.append(
                {
                    "type": "display_data",
                    "execution_id": execution_id,
                    "index": index,
                    "representations": kept,
                    "dropped": [
                        {"media_type": name[:_MAX_MEDIA_TYPE_CHARS], "reason": reason}
                        for name, reason in dropped[:_MAX_DROPPED_LISTED]
                    ],
                }
            )
            self._channel.send_all(frames)


def _bytes_of(media_type, value):
    """A representation's bytes, or None for one the kernel cannot read."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if media_type in _BINARY:
        if isinstance(value, str):
            try:
                return base64.b64decode(value.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                return None
        return None
    if media_type == "application/json":
        try:
            return json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
        except (TypeError, ValueError):
            return None
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    return None


def _metadata_of(metadata, media_type):
    """What IPython said of one representation: its entry when the metadata is
    keyed by media type, as an image's width and height are; bounded, and
    nothing when it cannot be written as JSON."""
    if not isinstance(metadata, dict):
        return {}
    found = metadata.get(media_type)
    if not isinstance(found, dict):
        return {}
    try:
        if len(json.dumps(found, allow_nan=False)) > _MAX_METADATA_BYTES:
            return {}
    except (TypeError, ValueError):
        return {}
    return found


def publisher(displays, shell):
    """IPython's display publisher, replaced: what `display()` publishes, and
    every rich representation IPython formats, goes to `displays`.

    Made here rather than at import, so IPython is imported only once the
    kernel has taken its channel off the standard descriptors.
    """
    from IPython.core.displaypub import DisplayPublisher

    class Publisher(DisplayPublisher):
        def publish(self, data, metadata=None, *args, **kwargs):
            # `update=True` and a `display_id` are taken as a new display. A
            # failure here is the kernel's, never the code's, so the code that
            # displayed goes on; it is said on standard error.
            try:
                displays.publish(data, metadata)
            except Exception as failure:
                import sys

                sys.stderr.write(
                    "oath: a display could not be sent: %s: %s\n" % (type(failure).__name__, failure)
                )

        def clear_output(self, wait=False):
            """Not built: the host holds every display made."""

    return Publisher(shell=shell, parent=shell)
