"""Searching the web, through `web.search`.

    from oath import web

    found = await web.search(["tokio 2.0 release notes"], sites=["tokio.rs"])
    for page in found[0].pages:
        print(page.address, page.title)

Who answers is the host's to say: a service its person named, or a model whose
provider searches. A search asks that person first, as the tool does, and its
words leave this computer. What a searching model says of a page is its own
account; `passages` are the page's words, as far as they were given. A page is
found and not opened. Where nobody here can search, `search` raises
`Unsupported`.
"""

from . import _channel
from ._records import Listing, Record


class WebPage(Record):
    """A page a search found: its `address`, `title`, `age` as it was given,
    or None, and `passages`, its own words."""

    _fields = ("address", "title", "age", "passages")
    __slots__ = _fields


class Said(Record):
    """Something a searching model said, `text`, and `pages`, where the pages
    it gave for it are in its answer's `pages`: none, and it is its own."""

    _fields = ("text", "pages")
    __slots__ = _fields


class Found(Record):
    """What one query found: the `query`, the words `searched_for`, what was
    `said` of the pages, empty where a service answered, the `pages`, and
    `failed`, why nothing came, or None."""

    _fields = ("query", "searched_for", "said", "pages", "failed")
    __slots__ = _fields

    def __init__(self, fields):
        super().__init__(fields)
        self.said = [Said(s) for s in fields.get("said") or []]
        self.pages = [WebPage(p) for p in fields.get("pages") or []]


class WebSearch(Listing):
    """What each query found, in order, and `by`, who answered."""

    _fields = ("found", "by")
    __slots__ = _fields
    _items = "found"

    def __init__(self, fields):
        super().__init__(fields)
        self.found = [Found(f) for f in fields.get("found") or []]


async def search(queries, sites=None, not_sites=None, since=None, most=None):
    """Search the web for each of `queries`, one to four of them, or one
    string, side by side: within `sites` or out of `not_sites`, hosts' names;
    `since` a "day", "week", "month" or "year"; at most `most` pages of each.

    Returns `WebSearch`. Raises `InvalidArguments`, `CapabilityDenied` or
    `Unsupported`.
    """
    if isinstance(queries, str):
        queries = [queries]
    return WebSearch(
        await _channel.call(
            "web",
            "search",
            {
                "queries": list(queries),
                "sites": sites,
                "not_sites": not_sites,
                "since": since,
                "most": most,
            },
        )
    )
