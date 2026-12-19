"""Patch planning (spec §1 rules 3 and 4, §10, §14).

Two policies:

* `starting` — the spec's §14 starting policy, verbatim, kept for comparison.
* `optimized` — the default. Tier 1 holds every upgrade that would close an open exposure
  (so rule 4 holds whenever slots are left over). For each windowed (deployment, package) it
  picks the released version with the largest expected loss saved until the deployment's next
  window, preferring the newest such version, and ranks those upgrades by that saving.
  Tier 2 spends any remaining slots moving stale packages on windowed deployments to the
  newest released version no published advisory covers.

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


def optimized(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The default policy; see the module docstring."""
    factor_cache: dict[tuple, list[float]] = {}

    def factors(advisory_id: str, horizon: int) -> list[float]:
        key = (advisory_id, horizon)
        if key not in factor_cache:
            factor_cache[key] = _exploit_factor(state.advisories[advisory_id], day, horizon)
        return factor_cache[key]

    closing = []
    for deployment_id, held in state.exposures.items():
        if not held:
            continue
        deployment = state.deployments[deployment_id]
        if not in_window(deployment, day):
            continue
        horizon, criticality = gap(deployment, day), deployment["criticality"]
        by_package: dict[str, dict[str, dict]] = {}
        for advisory_id, exposure in held.items():
            by_package.setdefault(exposure["package"], {})[advisory_id] = exposure
        for package, opened in by_package.items():
            running = deployment["packages"][package]
            saved = {a: _expected(criticality, state.advisories[a], e["fix_by"], day, horizon,
                                  factors(a, horizon)) for a, e in opened.items()}
            best = None
            for key, version in state.newer(package, running):
                covered = state.cover(package, version)
                closed = [a for a in opened if a not in covered]
                if not closed:
                    continue
                gain = sum(saved[a] for a in closed)
                for advisory_id in covered:
                    if advisory_id not in opened:
                        advisory = state.advisories[advisory_id]
                        due = day + next(d for floor, d in BANDS if advisory["severity"] >= floor)
                        gain -= _expected(criticality, advisory, due, day, horizon,
                                          factors(advisory_id, horizon))
                if best is None or (gain, key) > (best[0], best[1]):
                    best = (gain, key, version)
            if best is not None:
                closing.append((-best[0], deployment_id, package, best[2]))
    closing.sort()
    upgrades = [{"deployment_id": d, "package": p, "version": v}
                for _, d, p, v in closing[:slots]]
    if len(upgrades) < slots:
        upgrades += _fresher(state, day, slots - len(upgrades),
                             {(u["deployment_id"], u["package"]) for u in upgrades})
    return upgrades


def _fresher(state, day: int, room: int, taken: set) -> list[dict]:
    """Up to `room` upgrades of stale packages on windowed deployments to the newest release
    that no published advisory covers, most valuable first."""
    listed = []
    for deployment_id, deployment in state.deployments.items():
        if not in_window(deployment, day):
            continue
        horizon, criticality = gap(deployment, day), deployment["criticality"]
        for package, running in deployment["packages"].items():
            if (deployment_id, package) in taken:
                continue
            newer = state.newer(package, running)
            target, stale = None, 0
            for index in range(len(newer) - 1, -1, -1):
                if not state.cover(package, newer[index][1]):
                    target, stale = newer[index][1], index + 1
                    break
            if target is None:
                continue
            exposure_rate = 1 + len(state.adv_by_pkg.get(package, ()))
            score = criticality * horizon * stale * exposure_rate
            listed.append((-score, deployment_id, package, target))
    listed.sort()
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in listed[:room]]
