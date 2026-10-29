"""Typed values a host call returns.

Each fronted tool gives its value beside the observation the model reads, and
a value says what its observation says, under the same bounds of disclosure.
A record holds that value's fields by name, and `operation_id`, the operation
the call was, which `oath.memory.propose` can cite. A record is a copy:
changing it changes nothing the host holds (invariant 5).
"""


class Record:
    """A value the host returned, its fields by the host's names."""

    __slots__ = ("operation_id",)
    _fields = ()

    def __init__(self, fields=None):
        fields = fields if isinstance(fields, dict) else {}
        for name in self._fields:
            setattr(self, name, fields.get(name))
        self.operation_id = fields.get("operation_id")

    def as_dict(self):
        """The record's fields, as plain values."""
        out = {}
        for name in self._fields:
            value = getattr(self, name)
            out[name] = _plain(value)
        return out

    def __eq__(self, other):
        return type(other) is type(self) and other.as_dict() == self.as_dict()

    __hash__ = None

    def __repr__(self):
        shown = ", ".join(
            "%s=%r" % (name, getattr(self, name))
            for name in self._fields[:3]
            if getattr(self, name) is not None
        )
        return "%s(%s)" % (type(self).__name__, shown)


def _plain(value):
    if isinstance(value, Record):
        return value.as_dict()
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    handle = getattr(type(value), "__oath_handle__", None)
    if handle is not None:
        return value.__oath_handle__
    return value


def ident(value, attribute="id"):
    """The identity a call names: a handle's or a record's `attribute`, or
    failing that its `id`, or the string given.

    An operation is named by `operation_id` alone: a handle's or a record's
    `id` is the thing itself, never the call that returned it, so it is not
    sent in its place. A value that names nothing raises `InvalidArguments`
    here, rather than reaching the channel as something JSON cannot write.
    """
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, dict):  # a value `oath.fs` or `oath.proc` returned
        found = value.get(attribute)
        if found is None and attribute != "operation_id":
            found = value.get("id")
    else:
        found = getattr(value, attribute, None)
        if found is None and attribute not in ("id", "operation_id"):
            found = getattr(value, "id", None)
    if isinstance(found, str):
        return found
    from .errors import InvalidArguments

    raise InvalidArguments(
        "%s names no %s: pass the identity, or a handle or result that has one"
        % (type(value).__name__, attribute)
    )


def idents(values, attribute="id"):
    """`ident` of each, or None for None. One value is a list of one: a
    string, a dict an older module returned, or a record, even one that is
    also a list of its items, names itself."""
    if values is None:
        return None
    if isinstance(values, (str, dict, Record)) or not hasattr(values, "__iter__"):
        values = [values]
    return [ident(v, attribute) for v in values]


class Listing(Record):
    """A record that is also the list of its items, under `items_field`."""

    __slots__ = ()
    _items = "items"

    def __iter__(self):
        return iter(getattr(self, self._items) or [])

    def __len__(self):
        return len(getattr(self, self._items) or [])

    def __getitem__(self, index):
        return (getattr(self, self._items) or [])[index]

    def __bool__(self):
        return len(self) > 0
