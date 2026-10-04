"""The bounded variable catalog: name, type, a short repr, and whether the
snapshot keeps it. Never the values."""

import reprlib

from .snapshot import _Cycle, _encode, _NotDurable, durable_names

MAX_ENTRIES = 50
MAX_REPR = 80

_repr = reprlib.Repr()
_repr.maxstring = MAX_REPR
_repr.maxother = MAX_REPR


def catalog(namespace, hidden):
    entries = []
    names = durable_names(namespace, hidden)
    for name in names[:MAX_ENTRIES]:
        value = namespace[name]
        try:
            _encode(value, set())
            durable = True
        except (_NotDurable, _Cycle, RecursionError, ValueError, TypeError):
            durable = False
        try:
            short = _repr.repr(value)
        except Exception:  # a repr is the value's own code, which may fail
            short = "<%s>" % type(value).__name__
        if len(short) > MAX_REPR:
            short = short[: MAX_REPR - 1] + "…"
        entries.append(
            {"name": name, "type": type(value).__name__, "repr": short, "durable": durable}
        )
    return {"entries": entries, "total": len(names)}
