"""Working the agent's browser, through `browser`.

    from oath import browser

    came = await browser.run([
        {"do": "navigate", "url": "localhost:3000/login"},
        {"do": "type", "element": "textbox \"Email\"", "text": "ada@example.com"},
        {"do": "read_page"},
    ])
    print(came.steps[2].told)
    for thing in came.steps[2].found:
        if thing.role == "link":
            print(thing.name, thing.address)

    for path in ("/", "/about", "/terms"):
        came = await browser.run([
            {"do": "navigate", "url": "localhost:3000" + path},
            {"do": "expect", "no_errors": True, "no_failed_requests": True},
        ])
        if not came.ok:
            print(path, came.told)

The steps are the tool's own, done in order until one cannot be, in the same
browser the tool works. What the agent serves opens with no question; a site of
the web asks its person first, as the tool does. What a page says is the page's
words. Where this host has no browser, `run` raises `Unsupported`.
"""

from . import _channel
from ._records import Listing, Record


class Element(Record):
    """One thing on a page: the `ref` a step acts on it by, its `role`, its
    `name`, the `value` it holds, its `states`, as `checked`, and the `address`
    it leads to, whole."""

    _fields = ("ref", "role", "name", "value", "states", "address")
    __slots__ = _fields


class Step(Record):
    """One step: what it was asked to `do`, whether it was `done`, or for an
    `expect` whether that held, what it `told`, which says why where it was
    not, and the things it `found`, each an `Element`."""

    _fields = ("do", "done", "told", "found")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.found = [Element(e) for e in fields.get("found") or []]


class Picture(Record):
    """A picture a step took, kept as the artifact `artifact_id`, and what it
    is `of`."""

    _fields = ("artifact_id", "of")
    __slots__ = _fields


class File(Record):
    """A file a step made or a page gave, kept as the artifact `artifact_id`:
    its `name`, and the `path` its agent's commands and code find it at, where
    they run beside the browser."""

    _fields = ("artifact_id", "name", "path")
    __slots__ = _fields


class BrowserRun(Listing):
    """What a list of steps came to: `ok`, whether every one was done; the
    `steps` begun, in order; what the page went on to say, `after` them, and the
    things that `found` there; all of it as the tool tells it, `told`, which
    where it is long is whole in the artifact `whole`; the `pictures` taken; the
    `files` kept; and `outside`, whether it holds the words of a page of the
    web."""

    _fields = ("ok", "steps", "after", "found", "told", "whole", "pictures", "files", "outside")
    __slots__ = _fields
    _items = "steps"

    def __init__(self, fields):
        super().__init__(fields)
        self.steps = [Step(s) for s in fields.get("steps") or []]
        self.found = [Element(e) for e in fields.get("found") or []]
        self.pictures = [Picture(p) for p in fields.get("pictures") or []]
        self.files = [File(f) for f in fields.get("files") or []]


async def run(steps, *, signed_in=None):
    """Do `steps`, a list of dictionaries as the tool `browser` takes them, or
    one, in order until one cannot be; at the site `signed_in` as the agent's
    person, where they signed in there for it: they are asked first, and before
    each change a page there would send.

    Returns `BrowserRun`; a step that cannot be done is told there. Raises
    `InvalidArguments` for a list with a step that is none, of which nothing is
    done, `CapabilityDenied` or `Unsupported`.
    """
    if isinstance(steps, dict):
        steps = [steps]
    asked = {"steps": list(steps)}
    if signed_in is not None:
        asked["signed_in"] = signed_in
    return BrowserRun(await _channel.call("browser", "run", asked))
