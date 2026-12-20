"""Strict request validation (spec §3, §4) and the four version ecosystems (stage 2).

Every helper raises `Invalid` with a human-readable message; the HTTP layer turns it into
`422 validation_failed`. Booleans and floats are never accepted where an integer is expected,
and objects may carry only the fields named for them.

A version is kept as the text a request wrote; `vkey(ecosystem, text)` gives the key it sorts
by. Two texts are the same version exactly when their keys are equal.
"""
from __future__ import annotations

import functools
import json
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
SHARED = frozenset(("wren", "heron", "crane"))     # upgrades to one version share a slot
LONGEST = 64                                       # characters of a version

_N = r"(?:0|[1-9][0-9]{0,8})"                      # a number
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+{_IDENT}(?:\.{_IDENT})*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_NUMBER = re.compile(_N)
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)                             # an absent run pair: empty text, number 0

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class Invalid(Exception):
    """A request that is malformed, incomplete, mistyped or out of range."""


# ---- JSON and generic fields --------------------------------------------------------------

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


def day(value, what: str = "day") -> int:
    """A day: an integer 0 or more (spec §3)."""
    return integer(value, 0, None, what)


def ecosystem(body: dict, where: str = "body") -> str:
    """The optional `ecosystem` of a release, advisory, scan entry or yank; `plain` if absent."""
    if "ecosystem" not in body:
        return "plain"
    value = body["ecosystem"]
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise Invalid(f"{where}'s ecosystem must be one of {', '.join(ECOSYSTEMS)}")
    return value


# ---- versions -----------------------------------------------------------------------------

def _plain_key(text: str):
    found = _PLAIN.fullmatch(text)
    return None if not found else tuple(int(part) for part in found.groups())


def _wren_key(text: str):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not _NUMBER.fullmatch(identifier):
                return None
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron_key(text: str):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _HERON_RANK[kind], int(number or 0)


def _crane_weight(char: str) -> int:
    """`~` < end of a run < letters < `.` < `+`."""
    if char == "~":
        return -1
    if char == ".":
        return 300
    if char == "+":
        return 301
    return ord(char)


def _crane_part(text: str) -> tuple:
    runs = []
    for letters, digits in _RUNS.findall(text):
        if letters or digits:
            runs.append(((*map(_crane_weight, letters), 0), int(digits or 0)))
    return (*runs, _CRANE_END)


def _crane_key(text: str):
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_KEYS = {"plain": _plain_key, "wren": _wren_key, "heron": _heron_key, "crane": _crane_key}


@functools.lru_cache(maxsize=200000)
def _key(eco: str, text: str):
    if len(text) > LONGEST or not text.isascii():
        return None
    return _KEYS[eco](text)


def version(eco: str, value, what: str = "version") -> str:
    """A version string of ecosystem `eco` (stage 2, Versions)."""
    if not isinstance(value, str) or _key(eco, value) is None:
        raise Invalid(f"{what} must be a {eco} version of at most {LONGEST} characters")
    return value


def vkey(eco: str, text: str):
    """The comparable key of a valid version of `eco`."""
    found = _key(eco, text)
    if found is None:
        raise ValueError(f"not a {eco} version: {text!r}")
    return found


# ---- names, ids, other fields -------------------------------------------------------------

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


def ranges(eco: str, value) -> list[dict]:
    """An advisory's ranges in `eco`: 1 to 10 `{"introduced", "fixed"}` objects."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise Invalid("ranges must be a list of 1 to 10 ranges")
    return [one_range(eco, item) for item in value]


def one_range(eco: str, item, where: str = "a range") -> dict:
    """One `{"introduced", "fixed"}` range of `eco` (spec §3): each bound a version or null,
    and introduced older than fixed when both are given."""
    fields(item, ("introduced", "fixed"), where=where)
    bounds = {}
    for name in ("introduced", "fixed"):
        bound = item[name]
        bounds[name] = None if bound is None else version(eco, bound, f"{where}'s {name}")
    if bounds["introduced"] is not None and bounds["fixed"] is not None and \
            vkey(eco, bounds["introduced"]) >= vkey(eco, bounds["fixed"]):
        raise Invalid(f"{where}'s introduced version must be older than its fixed version")
    return bounds


def requires(eco: str, own: str, value) -> list[dict]:
    """A release's `requires` (stage 3): 0 to 10 `{"package", "range"}` objects, each naming
    another package of `eco` at most once, with a range in `eco`'s order."""
    if not isinstance(value, list) or len(value) > 10:
        raise Invalid("requires must be a list of at most 10 requirements")
    result, seen = [], set()
    for item in value:
        fields(item, ("package", "range"), where="a requirement")
        name = package(item["package"], "a requirement's package")
        if name == own:
            raise Invalid("a release cannot require its own package")
        if name in seen:
            raise Invalid(f"package {name} is required twice")
        seen.add(name)
        result.append({"package": name,
                       "range": one_range(eco, item["range"], "a requirement's range")})
    return result


def parse_requires(eco: str, rows: list[dict]) -> tuple:
    """Requirements as ((ecosystem, package), (introduced key, fixed key)) pairs."""
    return tuple(((eco, r["package"]), parse_ranges(eco, [r["range"]])[0]) for r in rows)


_DAY_TEXT = re.compile(r"0|[1-9][0-9]{0,15}")


def as_of(params: dict, low: int, high: int):
    """The `as_of` query parameter (stage 3): None when absent, else a day from `low` to
    `high` written as a plain decimal integer."""
    if "as_of" not in params:
        return None
    text = params["as_of"]
    if not (text.isascii() and _DAY_TEXT.fullmatch(text)) or not low <= int(text) <= high:
        raise Invalid(f"as_of must be a day from {low} to {high}")
    return int(text)


def known(params: dict, as_of_day, low: int, high: int):
    """The `known` query parameter (stage 4): None when absent; only with `as_of`, a day
    from `as_of` (and `low`) to `high` written as a plain decimal integer."""
    if "known" not in params:
        return None
    text = params["known"]
    if as_of_day is None:
        raise Invalid("known needs as_of")
    floor = max(as_of_day, low)
    if not (text.isascii() and _DAY_TEXT.fullmatch(text)) or not floor <= int(text) <= high:
        raise Invalid(f"known must be a day from {floor} to {high}")
    return int(text)


def inside(at, parsed_ranges) -> bool:
    """Whether the version key `at` lies inside any of `parsed_ranges`, a list of
    (introduced key or None, fixed key or None)."""
    for low, high in parsed_ranges:
        if (low is None or at >= low) and (high is None or at < high):
            return True
    return False


def parse_ranges(eco: str, rows: list[dict]) -> list[tuple]:
    """Ranges as comparable keys for `inside`."""
    return [(None if r["introduced"] is None else vkey(eco, r["introduced"]),
             None if r["fixed"] is None else vkey(eco, r["fixed"])) for r in rows]
