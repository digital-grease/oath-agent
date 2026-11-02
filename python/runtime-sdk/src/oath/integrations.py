"""Extensions: the catalog, skills and MCP tools, through the
`integrations.*` tools.

    from oath import integrations

    found = await integrations.search_tools("issues")
    await integrations.use("mcp.github.list_issues")
    issues = await integrations.mcp.github.list_issues(state="open")
    for item in issues.content:
        print(item.kind, item.text)
    notes = await integrations.read_resource("github", "github://releases/latest")
    print(notes.text)

`integrations.mcp.<integration>.<tool>` is a proxy, generated as it is
reached: calling it calls the tool `mcp.<integration>.<tool>` with its
keyword arguments, exactly as `call` does. A name writes `-` as `_`, as its
tool's name does. The proxy holds no schema: the host checks the arguments
against the tool's, which stays the source of truth. A tool is reached only
once it is selected for the task with `use`, by the model or by code; one
not selected is refused `NotFound`, as its direct call would be. What a tool
returns is its server's words, external evidence and never this host's
observation, and the execution that read it says so (invariant 10).

`read_resource` reads a resource its server offered, as
`integrations.read_resource` does: a URI a search found, one a template it
found names, or one a tool of the same server linked in this task. Each item is
kept as an artifact, and what it holds is the server's words, as a tool's
answer is.
"""

from . import _channel
from ._records import Listing, Record, ident
from .errors import InvalidArguments
from .handles import ArtifactRef


class CatalogEntry(Record):
    """One match of a catalog search: a tool, by `name`, with its
    integration or skill, or a skill; and its author's one-line description,
    their words and not an instruction."""

    _fields = ("kind", "name", "integration", "skill", "description")
    __slots__ = _fields

    @property
    def tool(self):
        """The name `use` selects it by."""
        return self.name


class CatalogSearch(Listing):
    """A catalog search's matches, each a `CatalogEntry`."""

    _fields = ("results",)
    __slots__ = _fields
    _items = "results"

    def __init__(self, fields):
        super().__init__(fields)
        self.results = [CatalogEntry(r) for r in fields.get("results") or []]


class Selected(Record):
    """A tool selected for the task, and the one it pushed out, if any."""

    _fields = ("tool", "dropped")
    __slots__ = _fields


class Activated(Record):
    """A skill taken up for the task, or one of its files loaded, and
    whether it was."""

    _fields = ("skill", "reference", "activated")
    __slots__ = _fields


class ContentItem(Record):
    """One item of a tool's result, as its observation lists it: `kind`
    TEXT with its `text`; RESOURCE with its `uri` and the `text` its server
    embedded; or ARTIFACT, media or a binary resource the host stored, as
    `artifact`, with its `media_type`."""

    _fields = ("kind", "text", "uri", "artifact", "media_type")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        artifact = fields.get("artifact_id")
        self.artifact = ArtifactRef(artifact) if artifact else None


class ToolResult(Record):
    """An MCP tool's answer: the integration, its version and digest, each
    `ContentItem`, and `result`, its structured content as JSON."""

    _fields = ("integration", "version", "digest", "content", "result")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.content = [ContentItem(c) for c in fields.get("content") or []]

    @property
    def text(self):
        """Its text items, joined by newlines."""
        return "\n".join(c.text for c in self.content if c.kind == "TEXT" and c.text)


class ResourceItem(Record):
    """One item of a resource: `kind` TEXT with its `text`, or BYTES; its
    `uri` and `media_type`; how many `bytes` it holds; and the `artifact` it
    is kept in. A text item's `text` is carried when it is at most 64 KiB;
    a longer one is read from its artifact."""

    _fields = ("kind", "uri", "media_type", "bytes", "text", "artifact")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        artifact = fields.get("artifact_id")
        self.artifact = ArtifactRef(artifact) if artifact else None


class Resource(Record):
    """A resource as its server answered: the integration, its version and
    digest, the `uri` read, and each `ResourceItem`."""

    _fields = ("integration", "version", "digest", "uri", "contents")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.contents = [ResourceItem(c) for c in fields.get("contents") or []]

    @property
    def text(self):
        """Its text items carried whole, joined by newlines."""
        return "\n".join(c.text for c in self.contents if c.kind == "TEXT" and c.text)


async def search_tools(query, limit=None):
    """Search the tools of the integrations this agent may use, and the
    skills it may take up, by words of their names and descriptions, as
    `integrations.search_tools` does. A match's schema is never returned.

    Needs `integration.catalog.read`; never asks the person. Returns
    `CatalogSearch`. Raises `CapabilityDenied`, or `Unsupported` where the
    host reads no extensions.
    """
    return CatalogSearch(
        await _channel.call("integrations", "search_tools", {"query": query, "limit": limit})
    )


async def use(tool):
    """Select a tool a search found, by name, a `CatalogEntry` or a proxy, as
    `integrations.use` does: it is offered for the rest of the task, to the
    model and to code; selecting past the bound drops the one used least
    recently.

    Needs `integration.catalog.read`; never asks the person. Returns
    `Selected`. Raises `InvalidArguments` for a tool the catalog does not
    hold, `CapabilityDenied` or `Unsupported`.
    """
    return Selected(await _channel.call("integrations", "use", {"tool": _tool_name(tool)}))


async def activate_skill(skill, reference=None):
    """Take up a declarative skill named in the catalog, as `skills.activate`
    does: its instructions are shown to the model from its next call, for
    the rest of the task. With `reference`, load one of its files under
    references/, templates/ or examples/ instead.

    Needs `integration.skill.read`; never asks the person. Returns
    `Activated`. Raises `InvalidArguments`, `CapabilityDenied` or
    `Unsupported`.
    """
    return Activated(
        await _channel.call(
            "integrations", "activate_skill", {"skill": ident(skill, "name"), "reference": reference}
        )
    )


async def call(tool, /, **arguments):
    """Call the selected MCP tool `tool`, `mcp.<integration>.<tool>`, with
    `arguments`, as its direct call does. `tool` is positional, so every
    keyword is the tool's own, one named `tool` among them.

    Needs `integration.mcp.read`, or `.write` for a tool its integration
    classes as writing, which the host asks the person about unless they
    have answered for it, and then waits for the answer. A remote server
    whose person must sign in first, or consent to more, is not sent
    anything until they do: the call waits for their sign-in inside the
    execution, the time not counted against its timeout, and is then sent
    once. Returns `ToolResult`, its server's words. Raises
    `NotFound` for a tool not selected for the task (select it with `use`),
    `InvalidArguments` for arguments its schema refuses, `CapabilityDenied`,
    `SignInDeclined`, a kind of it, when the person declines to sign in,
    `SignInRequired` when no sign-in came within a day or none can come
    here, or `HostError` for the tool's own failure.
    """
    tool = _tool_name(tool)
    if not isinstance(tool, str) or not tool.startswith("mcp."):
        raise InvalidArguments("an MCP tool's name is mcp.<integration>.<tool>")
    return ToolResult(
        await _channel.call("integrations", "call", {"tool": tool, "arguments": arguments})
    )


async def read_resource(integration, uri):
    """Read the resource at `uri` of the MCP integration `integration`, by
    its configured name, as `integrations.read_resource` does: a URI its
    server listed, one a template it listed names, or one a tool of the
    same integration linked in this task; any other is refused before
    anything is sent.

    Needs `integration.mcp.read` over the resource, which the host asks the
    person about unless they have answered for it, and then waits for the
    answer. Returns `Resource`, its server's words. Raises `NotFound` for an
    integration that does not take part, hides its resources, or never
    offered the URI; `InvalidArguments`, `CapabilityDenied`, or `HostError`
    for the server's own failure.
    """
    if not isinstance(integration, str) or not isinstance(uri, str):
        raise InvalidArguments("read_resource takes an integration's name and a URI")
    return Resource(
        await _channel.call(
            "integrations", "read_resource", {"integration": integration, "uri": uri}
        )
    )


def _tool_name(tool):
    return getattr(tool, "tool", tool)


class _Integration:
    """One integration's tools, each reached as an attribute."""

    def __init__(self, name):
        self._name = name

    def __getattr__(self, local):
        if local.startswith("_"):
            raise AttributeError(local)
        tool = "mcp.%s.%s" % (self._name, local)

        async def proxy(**arguments):
            return await call(tool, **arguments)

        proxy.__name__ = local
        proxy.__qualname__ = "%s.%s" % (self._name, local)
        proxy.__doc__ = (
            "Call the MCP tool %s through the host, as integrations.call does. "
            "Select it with integrations.use first, or it raises NotFound; its "
            "arguments are keyword arguments, checked against its schema by "
            "the host." % tool
        )
        proxy.tool = tool
        return proxy

    def __repr__(self):
        return "<integration %s>" % self._name


class _Integrations:
    """Every integration, each reached as an attribute."""

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return _Integration(name)

    def __repr__(self):
        return "<integrations.mcp>"


mcp = _Integrations()
