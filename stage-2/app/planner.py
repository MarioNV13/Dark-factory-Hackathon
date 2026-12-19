"""Patch planning (spec §1 rules 3 and 4, §10, §14).

Two policies:

* `starting` — the spec's §14 starting policy, verbatim, kept for comparison.
* `optimized` — the default. For every (deployment, package) it picks the released version
  newer than the running one with the largest value: the expected loss (§11, with the
  advisory's likelihood as the chance of exploitation and the 5x overdue factor) of the
  exposures it closes over the next `HORIZON` days, plus a small credit for moving to a
  version past advisories rarely cover and for freshness, minus the expected loss of any
  exposure it would open; ties go to the newest version. Upgrades that close nothing are only
  considered when they open nothing. Upgrades are then spread, best first, over the coming
  week's windows and expected slots (`_capacities`); the plan is what lands on its own day.
  An upgrade possible only today may push one that can wait to a later window. Any slot left
  over goes to the remaining upgrades that close an exposure, so rule 4 always holds.

Both choose only among upgrades rule 3 allows; neither changes what a deployment runs.
"""
from __future__ import annotations

import math

from .state import EXPLOITED, OVERDUE, BANDS

POLICIES = ("optimized", "starting")
EXPLOIT_MEAN_DAYS = 10.0      # assumed mean delay from publication to exploitation


def in_window(deployment: dict, day: int) -> bool:
    """Spec §3: whether `day` is in the deployment's windows."""
    return day % 7 in deployment["windows"]


def gap(deployment: dict, day: int) -> int:
    """Days from `day` to the deployment's next window after it (1 to 7)."""
    windows = deployment["windows"]
    for ahead in range(1, 8):
        if (day + ahead) % 7 in windows:
            return ahead
    return 7


def plan(state, day: int, slots: int, policy: str) -> list[dict]:
    """The upgrades of the plan for `day` with `slots`, under `policy`."""
    if slots <= 0:
        return []
    if policy == "starting":
        return starting(state, day, slots)
    return optimized(state, day, slots)


# ---- §14 starting policy ----------------------------------------------------------------

def starting(state, day: int, slots: int) -> list[dict]:
    """Spec §14: rank closable open exposures by weight; one upgrade per deployment and
    package, to the oldest newer release outside the advisory's ranges."""
    listed = []
    for deployment_id, held in state.exposures.items():
        deployment = state.deployments[deployment_id]
        if not in_window(deployment, day):
            continue
        for advisory_id, exposure in held.items():
            package = exposure["package"]
            target = next((v for _, v in state.newer(package, exposure["version"])
                           if advisory_id not in state.cover(package, v)), None)
            if target is not None:
                listed.append((-state.weight_of(deployment_id, advisory_id, exposure, day),
                               deployment_id, advisory_id, package, target))
    listed.sort()
    upgrades, done = [], set()
    for _, deployment_id, _, package, target in listed:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in done:
            continue
        done.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": target})
    return upgrades


# ---- optimized policy -------------------------------------------------------------------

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


def _expected(criticality: int, advisory: dict, due: int, day: int, horizon: int,
              factors: list[float]) -> float:
    """Expected weight of an exposure summed over `horizon` days from `day`."""
    base = criticality * advisory["severity"]
    total = 0.0
    for offset in range(horizon):
        t = day + offset
        total += base * factors[offset] * (OVERDUE if t > due else 1)
    return total


HORIZON = 7            # days of expected loss that rank an upgrade
LOOKAHEAD = 7          # days over which upgrades are spread across windows and slots
PREVENTION = 10.0      # weight of the expected future exposures an upgrade avoids
FRESHNESS = 0.01       # credit per release skipped, so spare slots keep packages current


def _advisory_rate(state, package: str, day: int) -> float:
    """Advisories per day seen so far on `package`, smoothed."""
    return (len(state.adv_by_pkg.get(package, ())) + 0.5) / (day + 7.0)


def _covered_share(state, package: str, version: str) -> float:
    """The share of `package`'s advisories whose ranges contain `version`: how likely a
    future advisory of the package is to cover it."""
    total = len(state.adv_by_pkg.get(package, ()))
    if not total:
        return 0.0
    return len(state.cover(package, version)) / total


def _capacities(state, day: int, slots: int) -> list[int]:
    """Slots expected on `day .. day + LOOKAHEAD - 1`: today's, then the most recent plan's
    on the same day of the week, else today's."""
    recent: dict[int, int] = {}
    for past in sorted(state.plans):
        recent[past % 7] = state.plans[past]["slots"]
    return [slots] + [recent.get((day + k) % 7, slots) for k in range(1, LOOKAHEAD)]


def optimized(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    """The default policy; see the module docstring."""
    factor_cache: dict[tuple, list[float]] = {}
    mean_severity = (sum(a["severity"] for a in state.advisories.values()) /
                     len(state.advisories)) if state.advisories else 50.0

    def factors(advisory_id: str) -> list[float]:
        if advisory_id not in factor_cache:
            factor_cache[advisory_id] = _exploit_factor(state.advisories[advisory_id], day,
                                                        HORIZON)
        return factor_cache[advisory_id]

    # every worthwhile upgrade of every deployment, with the days it could be made
    items = []
    for deployment_id, deployment in state.deployments.items():
        if not deployment["packages"]:
            continue
        days = [k for k in range(LOOKAHEAD) if (day + k) % 7 in deployment["windows"]]
        if not days:
            continue
        today = days[0] == 0
        criticality = deployment["criticality"]
        held = state.exposures.get(deployment_id, {})
        by_package: dict[str, dict[str, dict]] = {}
        for advisory_id, exposure in held.items():
            by_package.setdefault(exposure["package"], {})[advisory_id] = exposure
        for package, running in deployment["packages"].items():
            opened = by_package.get(package, {})
            if not today and not opened:
                continue
            saved = {a: _expected(criticality, state.advisories[a], e["fix_by"], day, HORIZON,
                                  factors(a)) for a, e in opened.items()}
            prevent = PREVENTION * criticality * mean_severity * \
                _advisory_rate(state, package, day)
            here = _covered_share(state, package, running)
            best = None
            for skipped, (key, version) in enumerate(state.newer(package, running), 1):
                covered = state.cover(package, version)
                closed = [a for a in opened if a not in covered]
                fresh = [a for a in covered if a not in opened]
                if not closed and (opened or fresh):
                    continue      # an upgrade that closes nothing must not open anything
                gain = sum(saved[a] for a in closed)
                gain += prevent * (here - _covered_share(state, package, version))
                gain += FRESHNESS * criticality * skipped
                for advisory_id in fresh:
                    advisory = state.advisories[advisory_id]
                    due = day + next(d for floor, d in BANDS if advisory["severity"] >= floor)
                    gain -= _expected(criticality, advisory, due, day, HORIZON,
                                      factors(advisory_id))
                closes = bool(closed)
                if best is None or (closes, gain, key) > (best[0], best[1], best[2]):
                    best = (closes, gain, key, version)
            if best is not None and (best[0] or best[1] > 0):
                items.append((-best[1], deployment_id, package, best[3], days))
    items.sort(key=lambda row: row[:3])

    # spread them over the coming days, best first, each on its earliest day with a free
    # slot; an upgrade possible only today may push one that can wait to a later window
    capacity = _capacities(state, day, slots)
    assigned_today: list[tuple] = []
    for row in items:
        value, days = -row[0], row[4]
        free = next((k for k in days if capacity[k] > 0), None)
        if free is not None:
            capacity[free] -= 1
            if free == 0:
                assigned_today.append(row)
            continue
        if days[0] != 0 or not assigned_today:
            continue
        bump, cost = None, value
        for index, other in enumerate(assigned_today):
            later = next((k for k in other[4][1:] if capacity[k] > 0), None)
            if later is not None:
                delay = -other[0] * later / HORIZON
                if delay < cost:
                    bump, cost = (index, later), delay
        if bump is not None:
            index, later = bump
            capacity[later] -= 1
            assigned_today[index] = row
    assigned_today.sort(key=lambda row: row[:3])
    upgrades = [{"deployment_id": d, "package": p, "version": v}
                for _, d, p, v, _ in assigned_today]
    if len(upgrades) < slots:
        # rule 4: never leave a slot unused while an upgrade could close an exposure
        taken = {(u["deployment_id"], u["package"]) for u in upgrades}
        for _, d, p, v, days in items:
            if len(upgrades) >= slots:
                break
            if days[0] == 0 and (d, p) not in taken:
                taken.add((d, p))
                upgrades.append({"deployment_id": d, "package": p, "version": v})
    return upgrades
