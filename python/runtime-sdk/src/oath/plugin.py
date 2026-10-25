"""Write a runtime plugin in Python.

A plugin is any executable that speaks its interface over JSON-RPC 2.0 on its
standard streams, one message a line; this is that protocol, so a Python
plugin need only say what it does:

    from oath.plugin import TelemetryExporter, serve

    class Exporter(TelemetryExporter):
        def export(self, batch):
            spans = [r for r in batch["records"] if r.get("span")]
            return "application/json", json.dumps(spans).encode()

    serve(Exporter())

`export` is given one batch of the trace projection, a dictionary with
`format_version`, `visibility`, `after_global_seq`, `through_global_seq` and
`records`, and returns the media type and the bytes the host sends to the
destination its operator configured. The plugin never sees that destination
or its credential, and has no network to reach one: the host sends.

A batch may come again after a crash or a restart, since delivery is at
least once, so an export should be the same for the same batch. An exception
`export` raises is answered as a refusal, which the host counts as the
plugin's failure and launches it again.

What the plugin prints goes to its standard error, which the host keeps, and
never into the channel.
"""

import base64
import json
import os
import sys
import traceback

TELEMETRY_EXPORTER = "TELEMETRY_EXPORTER"

# JSON-RPC's codes for an unknown method, and for an application's failure.
_METHOD_NOT_FOUND = -32601
_FAILED = -32000

# The longest message a refusal carries; the host cuts its own copy too.
_MAX_MESSAGE = 200


class TelemetryExporter:
    """A telemetry exporter. Subclass it and implement `export`."""

    #: The versions of the interface this exporter serves, oldest first.
    versions = (1,)

    def export(self, batch):
        """Render `batch`; return `(media_type, body)`, `body` bytes."""
        raise NotImplementedError("an exporter implements export")

    def health(self):
        """Whether it can serve: `True`, or `(False, "why")`."""
        return True

    def shutdown(self):
        """Called when the host asks it to stop, before its input closes."""


def _answer(out, ident, result=None, error=None):
    message = {"jsonrpc": "2.0", "id": ident}
    if error is None:
        message["result"] = result
    else:
        message["error"] = error
    out.write(json.dumps(message) + "\n")
    out.flush()


def _refusal(code, text):
    text = str(text).splitlines()[0] if str(text) else "it failed"
    return {"code": code, "message": text[:_MAX_MESSAGE]}


def _health(exporter):
    said = exporter.health()
    if isinstance(said, tuple):
        healthy, detail = said
        return {"healthy": bool(healthy), "detail": str(detail)}
    return {"healthy": bool(said)}


def _export(exporter, batch):
    media_type, body = exporter.export(batch)
    if not isinstance(media_type, str) or not isinstance(body, (bytes, bytearray)):
        raise TypeError("export returns (media_type: str, body: bytes)")
    return {"media_type": media_type, "body": base64.b64encode(bytes(body)).decode("ascii")}


def serve(exporter):
    """Serve `exporter` until the host closes the plugin's input."""
    # The channel is the descriptors the plugin was started with; descriptor
    # 1 then points at standard error, so a print is never taken for an
    # answer.
    channel_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    channel_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    agreed = {}
    for line in channel_in:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method = message.get("method")
        if "id" not in message:
            if method == "initialized":
                for interface in message.get("params", {}).get("interfaces", []):
                    agreed[interface.get("name")] = interface.get("version")
            continue
        ident = message["id"]
        if method is None:
            # An answer to a request this plugin never makes.
            continue
        try:
            if method == "initialize":
                result = {
                    "interfaces": [
                        {"name": TELEMETRY_EXPORTER, "versions": list(exporter.versions)}
                    ]
                }
            elif method == "export" and TELEMETRY_EXPORTER in agreed:
                result = _export(exporter, message.get("params", {}))
            elif method == "health":
                result = _health(exporter)
            elif method == "shutdown":
                exporter.shutdown()
                result = {}
            else:
                _answer(channel_out, ident, error=_refusal(_METHOD_NOT_FOUND, "no such method"))
                continue
        except Exception as failure:  # noqa: BLE001 - every failure is answered
            traceback.print_exc()
            _answer(channel_out, ident, error=_refusal(_FAILED, failure))
            continue
        _answer(channel_out, ident, result)
