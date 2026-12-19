"""Patch planning (spec §1 rules 3 and 4, §10, §14; stage 2 "Plans", yanks and freezes).

Slots: each `plain` upgrade takes a slot of its own; the upgrades of one `wren`, `heron` or
`crane` package to the same version take one slot together, on any number of deployments.
Rule 3 allows only deployments in their windows and not frozen on the plan's day, only
packages they run, and only released, not yanked versions newer than the running one.

Two policies:

* `starting` — the stage-2 starting policy, verbatim, kept for comparison.
* `optimized` — the default. Every (deployment, package) gets a value for each version it
  may move to: the expected loss (§11, with the advisory's likelihood as the chance of
  exploitation and the 5x overdue factor) over the next `HORIZON` days of the exposures that
  version closes, plus small credits for moving to a version past advisories rarely cover and
  for freshness, minus the expected loss of any exposure it would open. A version that closes
  nothing is only considered when it opens nothing. Upgrades are bought slot by slot, best
  value per slot first: a `plain` upgrade is one deployment, a shared slot is every plannable
  deployment that gains from moving that package to that version. Any slot left over goes to
  the remaining upgrades that close an exposure, joining a chosen shared slot where one
  closes it, so rule 4 always holds.

Neither policy changes what a deployment runs.
"""
from __future__ import annotations

import heapq
import math

from . import validation as V
from .state import EXPLOITED, OVERDUE, BANDS

POLICIES = ("optimized", "starting")
EXPLOIT_MEAN_DAYS = 10.0      # assumed mean delay from publication to exploitation
HORIZON = 7                   # days of expected loss that value an upgrade
PREVENTION = 10.0             # weight of the expected future exposures an upgrade avoids
FRESHNESS = 0.01              # credit per release skipped, so spare slots keep packages current


def plan(state, day: int, slots: int, policy: str) -> list[dict]:
    """The upgrades of the plan for `day` with `slots`, under `policy`."""
    if slots <= 0:
        return []
    if policy == "starting":
        return starting(state, day, slots)
    return optimized(state, day, slots)


def _upgrade(deployment_id: str, pkg: tuple, text: str) -> dict:
    return {"deployment_id": deployment_id, "ecosystem": pkg[0], "package": pkg[1],
            "version": text}


class Slots:
    """Slot accounting for one plan."""

    def __init__(self, slots: int):
        self.slots, self.used, self.groups = slots, 0, set()

    def cost(self, pkg: tuple, key) -> int:
        """Slots an upgrade of `pkg` to the version `key` would add."""
        if pkg[0] not in V.SHARED:
            return 1
        return 0 if (pkg, key) in self.groups else 1

    def fits(self, pkg: tuple, key) -> bool:
        """Whether the upgrade still fits in the plan."""
        return self.used + self.cost(pkg, key) <= self.slots

    def take(self, pkg: tuple, key) -> None:
        """Count the upgrade."""
        self.used += self.cost(pkg, key)
        if pkg[0] in V.SHARED:
            self.groups.add((pkg, key))


# ---- the starting policy ----------------------------------------------------------------

def starting(state, day: int, slots: int) -> list[dict]:
    """Stage 2's starting policy: §14 with ecosystems, shared slots, freezes and yanks; the
    walk goes on to the end of the list."""
    listed = []
    for deployment_id, held in state.exposures.items():
        if not held or not state.plannable(deployment_id, day):
            continue
        for advisory_id, exposure in held.items():
            pkg = exposure["pkg"]
            closers = [row for row in state.newer(pkg, state.key(pkg, exposure["version"]))
                       if advisory_id not in state.cover(pkg, row[0])]
            if closers:
                listed.append((-state.weight_of(deployment_id, advisory_id, exposure, day),
                               deployment_id, advisory_id, pkg, closers))
    listed.sort(key=lambda row: row[:3])
    upgrades, done, count = [], set(), Slots(slots)
    for _, deployment_id, _, pkg, closers in listed:
        if (deployment_id, pkg) in done:
            continue
        for key, text in closers:
            if count.fits(pkg, key):
                count.take(pkg, key)
                done.add((deployment_id, pkg))
                upgrades.append(_upgrade(deployment_id, pkg, text))
                break
    return upgrades


# ---- the optimized policy ---------------------------------------------------------------

def _exploit_factor(advisory: dict, day: int, horizon: int) -> list[float]:
    """Expected exploitation multiplier on each of `day .. day + horizon - 1`."""
    if advisory["exploited_day"] is not None:
        return [float(EXPLOITED)] * horizon
    chance = advisory["likelihood"] / 1000.0
    published = advisory["published_day"]
    if chance <= 0.0:
        return [1.0] * horizon
    alive = math.exp(-max(0, day - published) / EXPLOIT_MEAN_DAYS)
    unflagged = (1.0 - chance) + chance * alive
    factors = []
    for t in range(day, day + horizon):
        later = math.exp(-max(0, t - published) / EXPLOIT_MEAN_DAYS)
        hit = chance * (alive - later) / unflagged if unflagged > 0 else 0.0
        factors.append(1.0 + (EXPLOITED - 1) * hit)
    return factors


def _expected(criticality: int, advisory: dict, due: int, day: int, factors: list[float]) -> float:
    """Expected weight of an exposure summed over the horizon from `day`."""
    base = criticality * advisory["severity"]
    return sum(base * factor * (OVERDUE if day + offset > due else 1)
               for offset, factor in enumerate(factors))


def _covered_share(state, pkg: tuple, key) -> float:
    """The share of the package's advisories whose ranges contain the version: how likely a
    future advisory of the package is to cover it."""
    total = len(state.adv_by_pkg.get(pkg, ()))
    return len(state.cover(pkg, key)) / total if total else 0.0


def _options(state, day: int) -> dict:  # pylint: disable=too-many-locals
    """For every plannable (deployment, package): {version key: (value, closes, text)} of the
    versions rule 3 allows and the policy would consider."""
    factor_cache: dict[str, list[float]] = {}
    severities = [a["severity"] for a in state.advisories.values()]
    mean_severity = sum(severities) / len(severities) if severities else 50.0

    def factors(advisory_id: str) -> list[float]:
        if advisory_id not in factor_cache:
            factor_cache[advisory_id] = _exploit_factor(state.advisories[advisory_id], day,
                                                        HORIZON)
        return factor_cache[advisory_id]

    options = {}
    for deployment_id, deployment in state.deployments.items():
        if not deployment["packages"] or not state.plannable(deployment_id, day):
            continue
        criticality = deployment["criticality"]
        by_package: dict[tuple, dict] = {}
        for advisory_id, exposure in state.exposures.get(deployment_id, {}).items():
            by_package.setdefault(exposure["pkg"], {})[advisory_id] = exposure
        for pkg, running in deployment["packages"].items():
            newer = state.newer(pkg, state.key(pkg, running))
            if not newer:
                continue
            opened = by_package.get(pkg, {})
            saved = {a: _expected(criticality, state.advisories[a], e["fix_by"], day, factors(a))
                     for a, e in opened.items()}
            rate = (len(state.adv_by_pkg.get(pkg, ())) + 0.5) / (day + 7.0)
            prevent = PREVENTION * criticality * mean_severity * rate
            here = _covered_share(state, pkg, state.key(pkg, running))
            found = {}
            for skipped, (key, text) in enumerate(newer, 1):
                covered = state.cover(pkg, key)
                closed = [a for a in opened if a not in covered]
                fresh = [a for a in covered if a not in opened]
                if not closed and (opened or fresh):
                    continue      # an upgrade that closes nothing must not open anything
                value = sum(saved[a] for a in closed)
                value += prevent * (here - _covered_share(state, pkg, key))
                value += FRESHNESS * criticality * skipped
                for advisory_id in fresh:
                    advisory = state.advisories[advisory_id]
                    due = day + next(d for floor, d in BANDS if advisory["severity"] >= floor)
                    value -= _expected(criticality, advisory, due, day, factors(advisory_id))
                found[key] = (value, bool(closed), text)
            if found:
                options[(deployment_id, pkg)] = found
    return options


def optimized(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches
    """The default policy; see the module docstring."""
    options = _options(state, day)
    # units: one per plain (deployment, package), one per shared (package, version)
    units = []           # (pkg, key or None, members {deployment: (value, text)})
    shared: dict[tuple, dict] = {}
    for (deployment_id, pkg), found in sorted(options.items()):
        if pkg[0] in V.SHARED:
            for key, (value, _, text) in found.items():
                if value > 0:
                    shared.setdefault((pkg, key), {})[deployment_id] = (value, text)
        else:
            key, (value, _, text) = max(found.items(), key=lambda kv: (kv[1][0], kv[0]))
            if value > 0:
                units.append((pkg, key, {deployment_id: (value, text)}))
    for (pkg, key), members in sorted(shared.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        units.append((pkg, key, members))

    done: set[tuple] = set()
    chosen: list[dict] = []
    count = Slots(slots)

    def worth(index: int) -> float:
        pkg, _, members = units[index]
        return sum(v for d, (v, _) in members.items() if (d, pkg) not in done)

    heap = [(-worth(i), i) for i in range(len(units))]
    heapq.heapify(heap)
    while heap and count.used < slots:
        negative, index = heapq.heappop(heap)
        current = worth(index)
        if current <= 0:
            continue
        if current < -negative - 1e-9:
            heapq.heappush(heap, (-current, index))
            continue
        pkg, key, members = units[index]
        count.take(pkg, key)
        for deployment_id, (_, text) in sorted(members.items()):
            if (deployment_id, pkg) not in done:
                done.add((deployment_id, pkg))
                chosen.append(_upgrade(deployment_id, pkg, text))

    # rule 4: while slots are left, add the remaining upgrades that close an exposure, those
    # that join a chosen shared slot first, then the most valuable
    pending = {pair: found for pair, found in options.items()
               if pair not in done and any(closes for _, closes, _ in found.values())}
    while pending and count.used < slots:
        best = None
        for (deployment_id, pkg), found in sorted(pending.items()):
            for key, (value, closes, text) in found.items():
                if closes:
                    rank = (count.cost(pkg, key), -value)
                    if best is None or rank < best[0]:
                        best = (rank, deployment_id, pkg, key, text)
        _, deployment_id, pkg, key, text = best
        count.take(pkg, key)
        done.add((deployment_id, pkg))
        del pending[(deployment_id, pkg)]
        chosen.append(_upgrade(deployment_id, pkg, text))
    return chosen
