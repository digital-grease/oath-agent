"""Executable skills' exports, called from Python.

    from oath import skills

    report = await skills.release_audit.audit(version="2.4.0")

Each name here is a proxy, generated as it is reached: `skills.<skill>` is a
skill, and `skills.<skill>.<export>` an async function that asks the host to
invoke that export with its keyword arguments and returns what the export
returned. A skill's or export's name writes `-` as `_`, as its tool name
does. Nothing runs here: the invocation is the host's, through the same
manager a direct `skill.*` tool call reaches, selected the same way, with
`integrations.use`, and checked against the export's schemas there, which
are the source of truth. What the skill may do is its invocation's own grants,
never this kernel's.
"""

from . import _channel


async def invoke(tool, /, **arguments):
    """Invoke the export whose tool name is `tool`, `skill.<skill>.<export>`,
    with `arguments`, and return its result. `tool` is positional, so every
    keyword is the export's own, one named `tool` among them."""
    if not isinstance(tool, str) or not tool.startswith("skill."):
        from .errors import InvalidArguments

        raise InvalidArguments("an export's tool name is skill.<skill>.<export>")
    answer = await _channel.call("skills", "invoke", {"tool": tool, "arguments": arguments})
    return answer.get("result") if isinstance(answer, dict) else answer


class Skill:
    """One skill's exports, each reached as an attribute."""

    def __init__(self, name):
        self._name = name

    def __getattr__(self, export):
        if export.startswith("_"):
            raise AttributeError(export)
        tool = "skill.%s.%s" % (self._name, export)

        async def call(**arguments):
            return await invoke(tool, **arguments)

        call.__name__ = export
        call.__qualname__ = "%s.%s" % (self._name, export)
        call.__doc__ = (
            "Invoke the executable skill export %s through the host. Select it "
            "with integrations.use first; its arguments are keyword arguments, "
            "checked against its input schema by the host." % tool
        )
        return call

    def __repr__(self):
        return "<skill %s>" % self._name


def __getattr__(name):
    if name.startswith("_"):
        raise AttributeError(name)
    return Skill(name)
