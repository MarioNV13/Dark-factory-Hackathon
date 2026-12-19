"""Strict request validation (spec §3, §4).

Every helper raises `Invalid` with a human-readable message; the HTTP layer turns it into
`422 validation_failed`. Booleans and floats are never accepted where an integer is expected,
and objects may carry only the fields named for them.
"""
from __future__ import annotations

import functools
import json
import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class Invalid(Exception):
    """A request that is malformed, incomplete, mistyped or out of range."""


def parse_json(raw: bytes):
    """Decode a request body. Rejects invalid UTF-8, NaN/Infinity and duplicate fields."""
    def no_constant(name):
        raise Invalid(f"{name} is not allowed in JSON")

    def no_duplicates(pairs):
        found = {}
        for name, value in pairs:
            if name in found:
                raise Invalid(f"field {name!r} appears twice")
            found[name] = value
        return found

    try:
        return json.loads(raw.decode("utf-8"), parse_constant=no_constant,
                          object_pairs_hook=no_duplicates)
    except Invalid:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Invalid("the body is not valid JSON") from None


def fields(value, required, optional=(), where: str = "body") -> dict:
    """`value` as an object holding every `required` field, and no field outside
    `required` and `optional`."""
    if not isinstance(value, dict):
        raise Invalid(f"{where} must be a JSON object")
    allowed = set(required) | set(optional)
    for name in value:
        if name not in allowed:
            raise Invalid(f"{where} has a field that is not allowed: {name!r}")
    for name in required:
        if name not in value:
            raise Invalid(f"{where} is missing the field {name!r}")
    return value


def integer(value, low: int, high: int | None, what: str) -> int:
    """An integer (never a bool or float) within `low..high`."""
    if type(value) is not int:  # pylint: disable=unidiomatic-typecheck
        raise Invalid(f"{what} must be an integer")
    if value < low or (high is not None and value > high):
        bound = f"{low}..{high}" if high is not None else f"{low} or more"
        raise Invalid(f"{what} must be {bound}")
    return value


def day(value) -> int:
    """A day: an integer 0 or more (spec §3)."""
    return integer(value, 0, None, "day")


@functools.lru_cache(maxsize=65536)
def _version_key(text: str) -> tuple[int, int, int] | None:
    found = VERSION_RE.fullmatch(text)
    if not found:
        return None
    return tuple(int(part) for part in found.groups())


def version(value, what: str = "version") -> str:
    """A version string `MAJOR.MINOR.PATCH` (spec §3)."""
    if not isinstance(value, str) or _version_key(value) is None:
        raise Invalid(f"{what} must be a version MAJOR.MINOR.PATCH")
    return value


def vkey(text: str) -> tuple[int, int, int]:
    """The comparable form of a valid version string."""
    found = _version_key(text)
    if found is None:
        raise ValueError(f"not a version: {text!r}")
    return found


def package(value, what: str = "package") -> str:
    """A package name (spec §3)."""
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise Invalid(f"{what} must be a package name matching ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def is_id(value) -> bool:
    """Whether `value` is a well-formed id (spec §3)."""
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def ident(value, what: str) -> str:
    """An id (`team_id`, `deployment_id`, `advisory_id`)."""
    if not is_id(value):
        raise Invalid(f"{what} must be an id matching ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def token(value, what: str = "token") -> str:
    """A token: a non-empty string."""
    if not isinstance(value, str) or not value:
        raise Invalid(f"{what} must be a non-empty string")
    return value


def criticality(value) -> int:
    """A deployment's criticality, 1 to 5."""
    return integer(value, 1, 5, "criticality")


def windows(value) -> list[int]:
    """Maintenance windows: a non-empty list of distinct integers 0 to 6."""
    if not isinstance(value, list) or not value:
        raise Invalid("windows must be a non-empty list")
    for item in value:
        integer(item, 0, 6, "each window")
    if len(set(value)) != len(value):
        raise Invalid("windows must be distinct")
    return list(value)


def ranges(value) -> list[dict]:
    """An advisory's ranges: 1 to 10 `{"introduced", "fixed"}` objects (spec §3, §7)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise Invalid("ranges must be a list of 1 to 10 ranges")
    result = []
    for item in value:
        fields(item, ("introduced", "fixed"), where="a range")
        bounds = {}
        for name in ("introduced", "fixed"):
            bound = item[name]
            bounds[name] = None if bound is None else version(bound, f"a range's {name}")
        if bounds["introduced"] is not None and bounds["fixed"] is not None and \
                vkey(bounds["introduced"]) >= vkey(bounds["fixed"]):
            raise Invalid("a range's introduced version must be older than its fixed version")
        result.append(bounds)
    return result


def inside(at: tuple, parsed_ranges) -> bool:
    """Whether the version key `at` lies inside any of `parsed_ranges`, a list of
    (introduced key or None, fixed key or None)."""
    for low, high in parsed_ranges:
        if (low is None or at >= low) and (high is None or at < high):
            return True
    return False


def parse_ranges(rows: list[dict]) -> list[tuple]:
    """Ranges as comparable keys for `inside`."""
    return [(None if r["introduced"] is None else vkey(r["introduced"]),
             None if r["fixed"] is None else vkey(r["fixed"])) for r in rows]
