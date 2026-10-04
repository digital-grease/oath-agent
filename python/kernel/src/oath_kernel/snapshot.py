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


class _NotDurable(Exception):
    pass


class _Cycle(Exception):
    pass


def _encode(value, seen):
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return {"$float": repr(value)}
        return value
    handle = getattr(type(value), "__oath_handle__", None)
    if handle is not None:
        return {"$handle": value.__oath_handle__}
    if isinstance(value, bytes):
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, datetime.datetime):
        return {"$datetime": value.isoformat()}
    if isinstance(value, datetime.date):
        return {"$date": value.isoformat()}
    if isinstance(value, datetime.time):
        return {"$time": value.isoformat()}
    if isinstance(value, (list, tuple, set, frozenset, dict)):
        if id(value) in seen:
            raise _Cycle()
        seen.add(id(value))
        try:
            if isinstance(value, list):
                return [_encode(v, seen) for v in value]
            if isinstance(value, tuple):
                return {"$tuple": [_encode(v, seen) for v in value]}
            if isinstance(value, frozenset):
                return {"$frozenset": [_encode(v, seen) for v in value]}
            if isinstance(value, set):
                return {"$set": [_encode(v, seen) for v in value]}
            if all(isinstance(k, str) and not k.startswith("$") for k in value):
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


def save(namespace, hidden, max_bytes):
    """The document's text, the names saved and the names skipped with why."""
    variables = {}
    saved = []
    skipped = []
    used = 0
    for name in durable_names(namespace, hidden):
        value = namespace[name]
        type_name = type(value).__name__
        try:
            encoded = _encode(value, set())
            size = len(json.dumps(encoded, ensure_ascii=False))
        except _NotDurable:
            skipped.append({"name": name, "type_name": type_name, "reason": NOT_DURABLE})
            continue
        except (_Cycle, RecursionError, ValueError, TypeError):
            skipped.append({"name": name, "type_name": type_name, "reason": UNSERIALIZABLE})
            continue
        if used + size > max_bytes:
            skipped.append({"name": name, "type_name": type_name, "reason": TOO_LARGE})
            continue
        used += size
        variables[name] = encoded
        saved.append(name)
    document = json.dumps({"format": FORMAT, "variables": variables}, ensure_ascii=False)
    return document, saved, skipped


def handles_in(document):
    """Every handle a document names, as (kind, id), for the host to validate."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            if "$handle" in value and len(value) == 1:
                handle = value["$handle"]
                found.append((handle.get("kind"), handle.get("id")))
                return
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)

    walk(json.loads(document).get("variables", {}))
    return found


class _Invalid(Exception):
    pass


def _decode(value, invalid, make_handle):
    if isinstance(value, list):
        return [_decode(v, invalid, make_handle) for v in value]
    if not isinstance(value, dict):
        return value
    if len(value) == 1:
        (tag, inner), = value.items()
        if tag == "$handle":
            key = (inner.get("kind"), inner.get("id"))
            if key in invalid:
                raise _Invalid()
            return make_handle(inner)
        if tag == "$tuple":
            return tuple(_decode(v, invalid, make_handle) for v in inner)
        if tag == "$set":
            return {_decode(v, invalid, make_handle) for v in inner}
        if tag == "$frozenset":
            return frozenset(_decode(v, invalid, make_handle) for v in inner)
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
                _decode(k, invalid, make_handle): _decode(v, invalid, make_handle)
                for k, v in inner
            }
    return {k: _decode(v, invalid, make_handle) for k, v in value.items()}


def restore(document, namespace, invalid, make_handle):
    """Bind the document's variables into `namespace`; return (restored, dropped).

    A variable holding a handle the host did not validate is dropped whole,
    with HANDLE_INVALID, never restored with a hole in it.
    """
    parsed = json.loads(document)
    if parsed.get("format") != FORMAT:
        raise ValueError("not an %s document" % FORMAT)
    invalid = {tuple(h) for h in invalid}
    restored = []
    dropped = []
    for name, encoded in parsed.get("variables", {}).items():
        try:
            namespace[name] = _decode(encoded, invalid, make_handle)
            restored.append(name)
        except _Invalid:
            dropped.append({"name": name, "type_name": "handle", "reason": HANDLE_INVALID})
    return restored, dropped
