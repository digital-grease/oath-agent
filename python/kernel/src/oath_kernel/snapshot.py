"""Saving and restoring the durable namespace.

Durable: JSON values, tuples, sets, bytes, dates and times, and host handles by
identity. Everything else is reported skipped, never silently dropped. The
document is `oath.kernel.snapshot/1`.
"""

import base64
import datetime
import json

FORMAT = "oath.kernel.snapshot/1"

NOT_DURABLE = "NOT_DURABLE"
TOO_LARGE = "TOO_LARGE"
UNSERIALIZABLE = "UNSERIALIZABLE"
HANDLE_INVALID = "HANDLE_INVALID"


# Bounds on what one save lists, so the result fits one frame and every name
# fits an event. **Provisional**: a namespace past them is unusual, and what
# does not fit is reported skipped, never dropped silently.
MAX_NAME_CHARS = 200
MAX_LISTED = 1000

# The exact types a save keeps. A subclass (a `defaultdict`, an `IntEnum`, a
# namedtuple) is not kept: restored as its base, it would change silently.
_SCALARS = (type(None), bool, int, float, str)


class _NotDurable(Exception):
    pass


class _Cycle(Exception):
    pass


def _encode(value, seen):
    kind = type(value)
    if kind in _SCALARS:
        if kind is float and (value != value or value in (float("inf"), float("-inf"))):
            return {"$float": repr(value)}
        return value
    handle = getattr(kind, "__oath_handle__", None)
    if handle is not None:
        return {"$handle": value.__oath_handle__}
    if kind is bytes:
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if kind is datetime.datetime:
        return {"$datetime": value.isoformat()}
    if kind is datetime.date:
        return {"$date": value.isoformat()}
    if kind is datetime.time:
        return {"$time": value.isoformat()}
    if kind in (list, tuple, set, frozenset, dict):
        if id(value) in seen:
            raise _Cycle()
        seen.add(id(value))
        try:
            if kind is list:
                return [_encode(v, seen) for v in value]
            if kind is tuple:
                return {"$tuple": [_encode(v, seen) for v in value]}
            if kind is frozenset:
                return {"$frozenset": [_encode(v, seen) for v in value]}
            if kind is set:
                return {"$set": [_encode(v, seen) for v in value]}
            if all(type(k) is str and not k.startswith("$") for k in value):
                return {k: _encode(v, seen) for k, v in value.items()}
            return {"$dict": [[_encode(k, seen), _encode(v, seen)] for k, v in value.items()]}
        finally:
            seen.discard(id(value))
    raise _NotDurable()


def durable_names(namespace, hidden):
    """The user's names, in the order they were bound."""
    return [
        name
        for name in namespace
        if not name.startswith("_") and name not in hidden and name not in ("In", "Out", "exit", "quit", "get_ipython")
    ]


def _short(text, limit):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def save(namespace, hidden, max_bytes):
    """The document's text, the names saved, the names skipped with why, and
    how many more were skipped than are listed.

    `max_bytes` bounds the document's UTF-8 encoding, not its characters.
    """
    variables = {}
    saved = []
    skipped = []
    unlisted = 0
    used = 0
    for name in durable_names(namespace, hidden):
        value = namespace[name]
        type_name = _short(type(value).__name__, MAX_NAME_CHARS)
        if len(name) > MAX_NAME_CHARS or len(saved) >= MAX_LISTED:
            if len(skipped) < MAX_LISTED:
                skipped.append(
                    {"name": _short(name, MAX_NAME_CHARS), "type_name": type_name, "reason": TOO_LARGE}
                )
            else:
                unlisted += 1
            continue
        try:
            encoded = _encode(value, set())
            size = len(json.dumps(encoded, ensure_ascii=False).encode("utf-8")) + len(name.encode("utf-8")) + 4
        except _NotDurable:
            reason = NOT_DURABLE
        except (_Cycle, RecursionError, ValueError, TypeError):
            reason = UNSERIALIZABLE
        else:
            if used + size <= max_bytes:
                used += size
                variables[name] = encoded
                saved.append(name)
                continue
            reason = TOO_LARGE
        if len(skipped) < MAX_LISTED:
            skipped.append({"name": name, "type_name": type_name, "reason": reason})
        else:
            unlisted += 1
    document = json.dumps({"format": FORMAT, "variables": variables}, ensure_ascii=False)
    return document, saved, skipped, unlisted


class _Invalid(Exception):
    pass


def _decode(value, valid, make_handle):
    if isinstance(value, list):
        return [_decode(v, valid, make_handle) for v in value]
    if not isinstance(value, dict):
        return value
    if len(value) == 1:
        (tag, inner), = value.items()
        if tag == "$handle":
            # Only a handle the host validated comes back; a malformed one is
            # not validated, so it is not among them.
            if not isinstance(inner, dict):
                raise _Invalid()
            kind, identity = inner.get("kind"), inner.get("id")
            if not isinstance(kind, str) or not isinstance(identity, str):
                raise _Invalid()
            if (kind, identity) not in valid:
                raise _Invalid()
            return make_handle(kind, identity)
        if tag == "$tuple":
            return tuple(_decode(v, valid, make_handle) for v in inner)
        if tag == "$set":
            return {_decode(v, valid, make_handle) for v in inner}
        if tag == "$frozenset":
            return frozenset(_decode(v, valid, make_handle) for v in inner)
        if tag == "$bytes":
            return base64.b64decode(inner)
        if tag == "$datetime":
            return datetime.datetime.fromisoformat(inner)
        if tag == "$date":
            return datetime.date.fromisoformat(inner)
        if tag == "$time":
            return datetime.time.fromisoformat(inner)
        if tag == "$float":
            return float(inner)
        if tag == "$dict":
            return {
                _decode(k, valid, make_handle): _decode(v, valid, make_handle)
                for k, v in inner
            }
    return {k: _decode(v, valid, make_handle) for k, v in value.items()}


# What each handle kind's class is called, for a dropped variable's account; a
# kind this kernel does not know is named as a handle.
_HANDLE_TYPES = {
    "artifact": "ArtifactRef",
    "process": "ProcessHandle",
    "memory": "MemoryRef",
    "agent": "AgentHandle",
    "task": "TaskRef",
    "changeset": "ChangeSetRef",
}


_TAGGED = {
    "$tuple": "tuple",
    "$set": "set",
    "$frozenset": "frozenset",
    "$bytes": "bytes",
    "$datetime": "datetime",
    "$date": "date",
    "$time": "time",
    "$float": "float",
    "$dict": "dict",
}


def _type_of(encoded):
    """The type a saved value had, read from its encoding."""
    if isinstance(encoded, list):
        return "list"
    if isinstance(encoded, dict):
        if len(encoded) == 1:
            (tag, inner), = encoded.items()
            if tag == "$handle":
                kind = inner.get("kind") if isinstance(inner, dict) else None
                return _HANDLE_TYPES.get(kind, "handle")
            if tag in _TAGGED:
                return _TAGGED[tag]
        return "dict"
    return type(encoded).__name__


def restore(document, namespace, valid, make_handle):
    """Bind the document's variables into `namespace`; return (restored, dropped).

    A variable holding a handle the host did not validate is dropped whole,
    with HANDLE_INVALID, never restored with a hole in it. Nothing is bound
    until every variable has been decoded, so a document that cannot be read
    leaves the namespace as it was, never partly restored.
    """
    parsed = json.loads(document)
    if parsed.get("format") != FORMAT:
        raise ValueError("not an %s document" % FORMAT)
    valid = {tuple(h) for h in valid}
    decoded = {}
    dropped = []
    for name, encoded in parsed.get("variables", {}).items():
        try:
            decoded[name] = _decode(encoded, valid, make_handle)
        except _Invalid:
            dropped.append({"name": name, "type_name": _type_of(encoded), "reason": HANDLE_INVALID})
        except RecursionError:
            dropped.append({"name": name, "type_name": _type_of(encoded), "reason": UNSERIALIZABLE})
    namespace.update(decoded)
    return list(decoded), dropped
