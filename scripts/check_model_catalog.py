#!/usr/bin/env python3
"""Check the shape of the catalog of well-known models.

The catalog, `crates/inference/catalog/models.toml`, is embedded in the
binary as a source of drafts for `oath setup`, `oath model add` and `oath
model discover`. It is refreshed by hand against each provider's own
documentation, as the public suffix list is. This script holds its shape:
the keys an entry may and must hold, each value's form, the two limits, a
`checked` date that is a date and not in the future, a documentation page
over HTTPS, no entry twice, nothing a credential could be, and the list of
keys equal to the one the Rust reader holds (`ENTRY_KEYS` in
`crates/inference/src/known_models.rs`). An entry checked more than 180 days
ago is reported, not failed: its draft says so.

    python3 scripts/check_model_catalog.py              # check the catalog
    python3 scripts/check_model_catalog.py --self-test  # check the checker
"""

from __future__ import annotations

import datetime
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = ROOT / "crates/inference/catalog/models.toml"
READER = ROOT / "crates/inference/src/known_models.rs"
IMAGE_RULES = ROOT / "crates/core/src/image.rs"

REQUIRED = {
    "provider", "model", "family", "version", "context_limit", "output_limit",
    "documentation", "checked",
}
OPTIONAL = {"modalities", "tools", "structured_output", "image_long_edge", "pricing", "flex"}
# A price per million tokens; a long prompt's need the length they begin past.
PRICES = {"input", "output", "cached_input", "cache_write", "lasting_cache_write"}
LONG_PRICES = {f"long_{key}" for key in PRICES}
# What a minute of sound costs, where its provider asks for that and no token.
MINUTE = "minute"
PROVIDERS = {"anthropic", "openai", "google"}
MODALITIES = {"TEXT", "IMAGE", "AUDIO", "DOCUMENT", "VIDEO"}
STALE_DAYS = 180
# The largest side an image shown to a model may have, `MAX_VIEW_SIDE` in
# `crates/core/src/image.rs`: an `image_long_edge` is a whole number from 1
# to it.
MAX_VIEW_SIDE = 8000
# Shapes a credential takes; none belongs in a catalog.
SECRET = re.compile(r"(sk-[A-Za-z0-9_-]{8,}|ghp_|xox[abpr]-|AIza|-----BEGIN|Bearer )")


def problems_in(text: str, today: datetime.date) -> tuple[list[str], list[str]]:
    """The catalog's problems, and the entries old enough to say so."""
    problems: list[str] = []
    stale: list[str] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"not TOML: {error}"], stale
    if data.get("schema_version") != 1:
        problems.append("schema_version is not 1")
    extra = set(data) - {"schema_version", "model"}
    if extra:
        problems.append(f"unknown top-level keys {sorted(extra)}")
    entries = data.get("model")
    if not isinstance(entries, list) or not entries:
        return problems + ["no [[model]] entries"], stale
    if SECRET.search(text):
        problems.append("something shaped like a credential is in the catalog")
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries, start=1):
        at = f"entry {index}"
        if not isinstance(entry, dict):
            problems.append(f"{at}: not a table")
            continue
        # One that takes sound alone is sent it a part at a time: it may say no limit.
        hears = entry.get("modalities") == ["AUDIO"]
        missing = REQUIRED - set(entry) - ({"context_limit", "output_limit"} if hears else set())
        unknown = set(entry) - REQUIRED - OPTIONAL
        if missing:
            problems.append(f"{at}: missing {sorted(missing)}")
        if unknown:
            problems.append(f"{at}: unknown keys {sorted(unknown)}")
        if entry.get("provider") not in PROVIDERS:
            problems.append(f"{at}: provider is not one of {sorted(PROVIDERS)}")
        for key in ("model", "family", "version"):
            value = entry.get(key)
            if not isinstance(value, str) or not value or len(value) > 256:
                problems.append(f"{at}: {key} is not text")
        limits = {}
        for key in ("context_limit", "output_limit"):
            value = entry.get(key)
            if hears and value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                problems.append(f"{at}: {key} is not a positive whole number")
            else:
                limits[key] = value
        if len(limits) == 2 and limits["output_limit"] > limits["context_limit"]:
            problems.append(f"{at}: output_limit is past context_limit")
        modalities = entry.get("modalities", ["TEXT"])
        if not isinstance(modalities, list) or not set(modalities) <= MODALITIES or not modalities:
            problems.append(f"{at}: modalities are not among {sorted(MODALITIES)}")
        for key in ("tools", "structured_output", "flex"):
            if key in entry and not isinstance(entry[key], bool):
                problems.append(f"{at}: {key} is not true or false")
        if "image_long_edge" in entry:
            edge = entry["image_long_edge"]
            if isinstance(edge, bool) or not isinstance(edge, int) or not 1 <= edge <= MAX_VIEW_SIDE:
                problems.append(f"{at}: image_long_edge is not a whole number from 1 to {MAX_VIEW_SIDE}")
            elif "IMAGE" not in modalities:
                problems.append(f"{at}: image_long_edge given for a model that takes no IMAGE")
        problems += [f"{at}: {why}" for why in pricing_problems(entry.get("pricing"))]
        page = entry.get("documentation")
        if not isinstance(page, str) or not page.startswith("https://"):
            problems.append(f"{at}: documentation is not an https:// page")
        checked = entry.get("checked")
        if type(checked) is not datetime.date:
            problems.append(f"{at}: checked is not a date, YYYY-MM-DD")
        elif checked > today:
            problems.append(f"{at}: checked {checked} is in the future")
        elif (today - checked).days > STALE_DAYS:
            stale.append(f"{entry.get('provider')} {entry.get('model')} (checked {checked})")
        key = (entry.get("provider"), entry.get("model"))
        if key in seen:
            problems.append(f"{at}: {key[0]} {key[1]} twice")
        seen.add(key)
    return problems, stale


def pricing_problems(pricing: object) -> list[str]:
    """What is wrong with an entry's `pricing`, where it gives one."""
    if pricing is None:
        return []
    if not isinstance(pricing, dict):
        return ["pricing is not a table"]
    problems = []
    unknown = set(pricing) - PRICES - LONG_PRICES - {"long_over", MINUTE}
    if unknown:
        problems.append(f"pricing has unknown keys {sorted(unknown)}")
    if MINUTE not in pricing and (missing := {"input", "output"} - set(pricing)):
        problems.append(f"pricing lacks {sorted(missing)}")
    for key in (PRICES | LONG_PRICES | {MINUTE}) & set(pricing):
        value = pricing[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            problems.append(f"pricing.{key} is not a price")
    over = pricing.get("long_over")
    if over is None:
        if LONG_PRICES & set(pricing):
            problems.append("pricing gives a long prompt's prices and not its long_over")
        return problems
    if isinstance(over, bool) or not isinstance(over, int) or over <= 0:
        problems.append("pricing.long_over is not a positive whole number")
    if missing := {"long_input", "long_output"} - set(pricing):
        problems.append(f"pricing lacks {sorted(missing)}")
    return problems


def reader_keys() -> set[str]:
    """The keys the Rust reader takes, from its ENTRY_KEYS."""
    source = READER.read_text()
    block = re.search(r"pub const ENTRY_KEYS: &\[&str\] = &\[(.*?)\];", source, re.S)
    if not block:
        return set()
    return set(re.findall(r'"([a-z_]+)"', block.group(1)))


def rust_max_view_side() -> int | None:
    """`MAX_VIEW_SIDE` as `crates/core/src/image.rs` defines it."""
    found = re.search(r"pub const MAX_VIEW_SIDE: u32 = ([0-9_]+);", IMAGE_RULES.read_text())
    return int(found.group(1).replace("_", "")) if found else None


def self_test() -> int:
    today = datetime.date(2026, 11, 10)
    good = (
        'schema_version = 1\n[[model]]\nprovider = "openai"\nmodel = "m"\nfamily = "f"\n'
        'version = "1"\ncontext_limit = 100\noutput_limit = 10\n'
        'documentation = "https://example.com"\nchecked = 2026-11-01\n'
    )
    assert problems_in(good, today) == ([], []), problems_in(good, today)
    for broken in (
        good.replace('"openai"', '"openai_compatible"'),
        good.replace("output_limit = 10", "output_limit = 1000"),
        good.replace("checked = 2026-11-01", 'checked = "soon"'),
        good.replace("checked = 2026-11-01", "checked = 2027-01-01"),
        good.replace("https://", "http://"),
        good.replace('family = "f"', 'family = "sk-abcdefghijklmnop"'),
        good + good[len("schema_version = 1\n"):],
        good.replace('family = "f"\n', ""),
        good.replace("output_limit = 10\n", 'output_limit = 10\nmodalities = ["TEXT", "IMAGE"]\nimage_long_edge = 0\n'),
        good.replace("output_limit = 10\n", 'output_limit = 10\nmodalities = ["TEXT", "IMAGE"]\nimage_long_edge = 9000\n'),
        good.replace("output_limit = 10\n", 'output_limit = 10\nmodalities = ["TEXT", "IMAGE"]\nimage_long_edge = "big"\n'),
        good.replace("output_limit = 10\n", "output_limit = 10\nimage_long_edge = 2576\n"),
        good.replace("output_limit = 10\n", "output_limit = 10\npricing = { input = 1 }\n"),
        good.replace("output_limit = 10\n", 'output_limit = 10\npricing = { input = 1, output = "2" }\n'),
        good.replace("output_limit = 10\n", "output_limit = 10\npricing = { input = 1, output = 2, long_input = 2 }\n"),
        good.replace("output_limit = 10\n", "output_limit = 10\npricing = { input = 1, output = 2, long_over = 5 }\n"),
        good.replace("output_limit = 10\n", "output_limit = 10\npricing = { input = 1, output = 2, tax = 5 }\n"),
    ):
        assert problems_in(broken, today)[0], broken
    seeing = good.replace(
        "output_limit = 10\n", 'output_limit = 10\nmodalities = ["TEXT", "IMAGE"]\nimage_long_edge = 2576\n'
    )
    assert problems_in(seeing, today) == ([], []), problems_in(seeing, today)
    priced = good.replace(
        "output_limit = 10\n",
        "output_limit = 10\npricing = { input = 1, output = 2.5, long_over = 5, long_input = 2, long_output = 5 }\n",
    )
    assert problems_in(priced, today) == ([], []), problems_in(priced, today)
    old = good.replace("2026-11-01", "2026-01-01")
    assert problems_in(old, today) == ([], ["openai m (checked 2026-01-01)"])
    print("ok  check_model_catalog self-test")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return self_test()
    problems, stale = problems_in(CATALOG.read_text(), datetime.date.today())
    keys = reader_keys()
    if keys != REQUIRED | OPTIONAL:
        problems.append(
            f"the Rust reader's ENTRY_KEYS {sorted(keys)} differ from this script's "
            f"{sorted(REQUIRED | OPTIONAL)}"
        )
    if rust_max_view_side() != MAX_VIEW_SIDE:
        problems.append(
            f"MAX_VIEW_SIDE in {IMAGE_RULES.relative_to(ROOT)} is not this script's {MAX_VIEW_SIDE}"
        )
    for entry in stale:
        print(f"note: {entry} was checked more than {STALE_DAYS} days ago; refresh it")
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}")
        return 1
    print(f"ok  model catalog ({CATALOG.relative_to(ROOT)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
