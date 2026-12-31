"""Working the agent's browser, through `browser`.

    from oath import browser

    came = await browser.run([
        {"do": "navigate", "url": "localhost:3000/login"},
        {"do": "find", "query": "email field"},
    ])
    print(came.steps[1].told)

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


class Step(Record):
    """One step: what it was asked to `do`, whether it was `done`, or for an
    `expect` whether that held, and what it `told`, which says why where it was
    not."""

    _fields = ("do", "done", "told")
    __slots__ = _fields


class Picture(Record):
    """A picture a step took, kept as the artifact `artifact_id`, and what it
    is `of`."""

    _fields = ("artifact_id", "of")
    __slots__ = _fields


class BrowserRun(Listing):
    """What a list of steps came to: `ok`, whether every one was done; the
    `steps` begun, in order; what the page went on to say, `after` them; all of
    it as the tool tells it, `told`, which where it is long is whole in the
    artifact `whole`; the `pictures` taken; and `outside`, whether it holds the
    words of a page of the web."""

    _fields = ("ok", "steps", "after", "told", "whole", "pictures", "outside")
    __slots__ = _fields
    _items = "steps"

    def __init__(self, fields):
        super().__init__(fields)
        self.steps = [Step(s) for s in fields.get("steps") or []]
        self.pictures = [Picture(p) for p in fields.get("pictures") or []]


async def run(steps):
    """Do `steps`, a list of dictionaries as the tool `browser` takes them, or
    one, in order until one cannot be.

    Returns `BrowserRun`; a step that cannot be done is told there. Raises
    `InvalidArguments` for a list with a step that is none, of which nothing is
    done, `CapabilityDenied` or `Unsupported`.
    """
    if isinstance(steps, dict):
        steps = [steps]
    return BrowserRun(await _channel.call("browser", "run", {"steps": list(steps)}))
