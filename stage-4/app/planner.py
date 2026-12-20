"""Patch planning (spec §1 rules 3 and 4, §10, §14; stage 2 "Plans", yanks and freezes;
stage 3 requirements; stage 4 accepted risk).

Slots: each `plain` upgrade takes a slot of its own; the upgrades of one `wren`, `heron` or
`crane` package to the same version take one slot together, on any number of deployments.
Rule 3 allows only deployments in their windows and not frozen on the plan's day, only
packages they run, only released, not yanked versions newer than the running one, and (stage
3) only sets of upgrades of a deployment after which every requirement of or on an upgraded
package holds. Rule 4: slots may stay unused only when no set of upgrades of one deployment,
which rule 3 allows to join the plan, would close an open exposure; an exposure accepted on
the plan's day does not count (stage 4).

Two policies:

* `starting` — the stage-4 starting policy (stage 3's, with every exposure accepted on the
  plan's day left off the list), verbatim, kept for comparison.
* `optimized` — the default. Every (deployment, package, version) move gets a value: the
  expected loss (§11, with the advisory's likelihood as the chance of exploitation and the
  5x overdue factor; nothing on days an acceptance covers) over the next `HORIZON` days of
  the exposures it closes, plus small credits for moving past versions advisories often
  cover and for freshness, minus the expected loss of any exposure it would open. Each
  worthwhile move is completed into a bundle that rule 3 allows (mending each broken
  requirement by moving the required package into range or the requiring one to a newer
  release). Stage 4: a bundle of a team that seems unable to work, or with a move planned
  recently and not seen in a scan since (failed, or done and reported late), is discounted
  (`Reliability`). Bundles that take the same slots are pooled across deployments, and
  pools are bought best value per slot first; bundles whose slots are already taken ride
  along for free. Slots left over go to the exact rule-4 sweep.

Neither policy changes what a deployment runs.
"""
from __future__ import annotations

import heapq
import math
import time

from . import validation as V
from .state import EXPLOITED, OVERDUE, BANDS

POLICIES = ("optimized", "starting")
EXPLOIT_MEAN_DAYS = 10.0      # assumed mean delay from publication to exploitation
HORIZON = 7                   # days of expected loss that value an upgrade
PREVENTION = 10.0             # weight of the expected future exposures an upgrade avoids
FRESHNESS = 0.01              # credit per release skipped, so spare slots keep packages current
BUNDLE_NODES = 200            # search effort per candidate bundle of the optimized policy
POOL_KEYS = 4                 # versions of a shared package tried as candidates, best first
CANDIDATE_SECONDS = 0.4       # time for candidates; deployments most at risk come first
LATE_WINDOW = 14              # stage 4: days a scan may lag, so days a plan is looked back on
FAILED_SHARE = 0.1            # assumed share of planned upgrades a team fails to carry out
SILENT_DONE = 1.0             # odds weight of "carried out, scan still to come" for a silent
                              # attempt (tuned on world_4; the simulator's own late share is 0.08)
TEAM_MIN = 2                  # unconfirmed upgrades in a row that suggest a team cannot work
TEAM_DAYS = 4                 # days such a spell is assumed to last
TEAM_FACTOR = 0.05            # the value of a move of a team in such a spell
RETRY_DISCOUNT = 1            # whether to discount moves possibly already carried out


def plan(state, day: int, slots: int, policy: str) -> list[dict]:
    """The upgrades of the plan for `day` with `slots`, under `policy`."""
    if slots <= 0:
        return []
    if policy == "starting":
        return starting(state, day, slots)
    return optimized(state, day, slots)


def _inside(at, bounds) -> bool:
    low, high = bounds
    return (low is None or at >= low) and (high is None or at < high)


class Draft:
    """A plan being built, with rule 3 as stage 3 states it."""

    def __init__(self, state, slots: int):
        self.state, self.slots = state, slots
        self.used = 0
        self.groups: set = set()            # shared (pkg, key) slots taken
        self.moves: dict[str, dict] = {}    # deployment -> {pkg: key}
        self.chosen: list[dict] = []        # the upgrades, in the order added
        self._run: dict[str, dict] = {}     # deployment -> {pkg: running key}
        self._rev: dict[str, dict] = {}     # deployment -> {pkg: [(holder, range)]}
        self._newer: dict[tuple, list] = {}  # (pkg, running key) -> newer (key, text)

    # ---- the fleet ------------------------------------------------------------------------

    def running(self, deployment_id: str) -> dict:
        """{pkg: version key} the deployment runs."""
        found = self._run.get(deployment_id)
        if found is None:
            state = self.state
            found = {pkg: state.key(pkg, text)
                     for pkg, text in state.deployments[deployment_id]["packages"].items()}
            self._run[deployment_id] = found
        return found

    def required_by(self, deployment_id: str) -> dict:
        """{pkg: [(package that requires it as it runs now, range)]}."""
        found = self._rev.get(deployment_id)
        if found is None:
            found = {}
            for pkg, key in self.running(deployment_id).items():
                for dep, bounds in self.state.needs(pkg, key):
                    found.setdefault(dep, []).append((pkg, bounds))
            self._rev[deployment_id] = found
        return found

    def newer(self, deployment_id: str, pkg: tuple) -> list:
        """(key, text) the deployment may move `pkg` to: not yet upgraded in the plan, run,
        released, not yanked and newer than what runs."""
        if pkg in self.moves.get(deployment_id, ()):
            return []
        running = self.running(deployment_id).get(pkg)
        if running is None:
            return []
        found = self._newer.get((pkg, running))
        if found is None:
            found = self.state.newer(pkg, running)
            self._newer[(pkg, running)] = found
        return found

    # ---- rules 3 and 4 --------------------------------------------------------------------

    def broken(self, deployment_id: str, extra: dict):
        """The first requirement that does not hold once the deployment's upgrades in the
        plan and `extra` ({pkg: key}) are carried out together, among those of or on a moved
        package, as (holder, required package, range); or None."""
        moves = {**self.moves.get(deployment_id, {}), **extra}
        running = self.running(deployment_id)
        needs = self.state.needs
        for pkg, key in moves.items():
            for dep, bounds in needs(pkg, key):
                at = moves.get(dep)
                if at is None:
                    at = running.get(dep)
                if at is None or not _inside(at, bounds):
                    return pkg, dep, bounds
        holders = self.required_by(deployment_id)
        for dep, key in moves.items():
            for pkg, bounds in holders.get(dep, ()):
                if pkg not in moves and not _inside(key, bounds):
                    return pkg, dep, bounds
        return None

    def cost(self, extra: dict) -> int:
        """Slots `extra` ({pkg: key}, one deployment) would add to the plan."""
        added = 0
        for pkg, key in extra.items():
            if pkg[0] not in V.SHARED or (pkg, key) not in self.groups:
                added += 1
        return added

    def fits(self, extra: dict) -> bool:
        """Whether `extra` still fits in the plan's slots."""
        return self.used + self.cost(extra) <= self.slots

    def search(self, deployment_id: str, seeds, limit: int | None = None,
               budget: int | None = None):
        """A set of upgrades of the deployment ({pkg: key}) that moves one of `seeds`
        [(pkg, key)] and that rule 3 lets join the plan within its slots, or None. A broken
        requirement is mended by moving the required package into its range or the
        requiring one to a newer release, each package at most once: every such set
        contains a set this search reaches, so it is exact. `limit` bounds the set's size;
        `budget` bounds the effort (then None may be inexact)."""
        seen: set = set()
        nodes = [0]

        def step(chosen: dict):
            marker = frozenset(chosen.items())
            if marker in seen:
                return None
            seen.add(marker)
            nodes[0] += 1
            if budget is not None and nodes[0] > budget:
                return None
            if not self.fits(chosen):
                return None
            problem = self.broken(deployment_id, chosen)
            if problem is None:
                return chosen
            if limit is not None and len(chosen) >= limit:
                return None
            holder, dep, bounds = problem
            options = []
            if dep not in chosen:
                options += [(dep, key) for key, _ in self.newer(deployment_id, dep)
                            if _inside(key, bounds)]
            if holder not in chosen:
                options += [(holder, key) for key, _ in self.newer(deployment_id, holder)]
            for pkg, key in options:
                found = step({**chosen, pkg: key})
                if found is not None:
                    return found
            return None

        for pkg, key in seeds:
            if pkg in self.moves.get(deployment_id, ()) or not self.fits({pkg: key}):
                continue
            found = step({pkg: key})
            if found is not None:
                return found
        return None

    def smallest(self, deployment_id: str, seeds):
        """A set as `search` finds, with the fewest upgrades; on a tie, the earliest seed."""
        some = self.search(deployment_id, seeds)
        if some is None or len(some) == 1:
            return some
        for limit in range(1, len(some) + 1):
            for seed in seeds:
                found = self.search(deployment_id, [seed], limit=limit)
                if found is not None:
                    return found
        return None

    # ---- building -------------------------------------------------------------------------

    def text(self, pkg: tuple, key) -> str:
        """The version as it was released."""
        return self.state.releases[pkg][key][0]

    def add(self, deployment_id: str, extra: dict) -> None:
        """Put the upgrades `extra` ({pkg: key}) of the deployment on the plan."""
        self.used += self.cost(extra)
        mine = self.moves.setdefault(deployment_id, {})
        for pkg, key in sorted(extra.items()):
            if pkg[0] in V.SHARED:
                self.groups.add((pkg, key))
            mine[pkg] = key
            self.chosen.append({"deployment_id": deployment_id, "ecosystem": pkg[0],
                                "package": pkg[1], "version": self.text(pkg, key)})


class Closers:
    """(key, text) of released, not yanked versions newer than a running one outside an
    advisory's ranges, oldest first; the versions newer than each running one are worked
    out once per plan."""

    def __init__(self, state):
        self.state = state
        self._newer: dict[tuple, list] = {}

    def __call__(self, pkg: tuple, running: str, advisory_id: str) -> list:
        state = self.state
        place = (pkg, state.key(pkg, running))
        rows = self._newer.get(place)
        if rows is None:
            rows = [(key, text, state.cover(pkg, key)) for key, text in state.newer(*place)]
            self._newer[place] = rows
        return [(key, text) for key, text, covered in rows if advisory_id not in covered]


def _listed(state, day: int, closing: Closers) -> list:
    """§14's list: open exposures, not accepted on `day`, on deployments plannable on `day`
    that some newer release would close, by weight on `day` (highest first), then
    deployment, then advisory."""
    listed = []
    for deployment_id, held in state.exposures.items():
        if not held or not state.plannable(deployment_id, day):
            continue
        for advisory_id, exposure in held.items():
            if state.accepted_until(deployment_id, advisory_id, day) is not None:
                continue
            closers = closing(exposure["pkg"], exposure["version"], advisory_id)
            if closers:
                listed.append((-state.weight_of(deployment_id, advisory_id, exposure, day),
                               deployment_id, advisory_id, exposure["pkg"], closers))
    listed.sort(key=lambda row: row[:3])
    return listed


# ---- the starting policy ----------------------------------------------------------------

def starting(state, day: int, slots: int) -> list[dict]:
    """The stage-3 starting policy: §14 walks where an upgrade is added only when rule 3
    allows it, to the oldest closing version rule 3 allows, walking again while a walk adds
    one; then the fewest upgrades of one deployment that close the first exposure on the
    list such a set closes, and walk again; stop when there is none."""
    draft = Draft(state, slots)
    listed = _listed(state, day, Closers(state))
    hopeless: set = set()           # rule 4 only grows harder as the plan grows
    # A walk step that found nothing finds nothing again until the deployment's upgrades
    # or the shared groups grow: the slots used only grow, so nothing else can help it.
    failed: dict[int, tuple] = {}

    def walk() -> bool:
        added = False
        for index, (_, deployment_id, _, pkg, closers) in enumerate(listed):
            mine = draft.moves.get(deployment_id, ())
            if pkg in mine:
                continue
            stamp = (len(mine), len(draft.groups))
            if failed.get(index) == stamp:
                continue
            full = draft.used >= draft.slots
            if full and pkg[0] not in V.SHARED:
                continue
            for key, _ in closers:
                if full and (pkg, key) not in draft.groups:
                    continue
                single = {pkg: key}
                if draft.fits(single) and draft.broken(deployment_id, single) is None:
                    draft.add(deployment_id, single)
                    added = True
                    break
            else:
                failed[index] = stamp
        return added

    while True:
        while walk():
            pass
        for _, deployment_id, advisory_id, pkg, closers in listed:
            if (deployment_id, advisory_id) in hopeless or \
                    pkg in draft.moves.get(deployment_id, ()):
                continue
            found = draft.smallest(deployment_id, [(pkg, key) for key, _ in closers])
            if found is not None:
                draft.add(deployment_id, found)
                break
            hopeless.add((deployment_id, advisory_id))
        else:
            return draft.chosen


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


def _expected(criticality: int, advisory: dict, due: int, day: int, factors: list[float],  # pylint: disable=too-many-arguments,too-many-positional-arguments
              accepted: int | None = None) -> float:
    """Expected weight of an exposure summed over the horizon from `day`; nothing on the
    days up to `accepted`, the end of an acceptance covering `day`."""
    base = criticality * advisory["severity"]
    skip = -1 if accepted is None else accepted - day
    return sum(base * factor * (OVERDUE if day + offset > due else 1)
               for offset, factor in enumerate(factors) if offset > skip)


def _covered_share(state, pkg: tuple, key) -> float:
    """The share of the package's advisories whose ranges contain the version: how likely a
    future advisory of the package is to cover it."""
    total = sum(1 for a in state.adv_by_pkg.get(pkg, ()) if a not in state.gone)
    return len(state.cover(pkg, key)) / total if total else 0.0


class Values:
    """The value of each move a plan for `day` could make."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self._factors: dict[str, list[float]] = {}
        self._tables: dict[tuple, dict] = {}
        self._units: dict[tuple, dict] = {}
        self._open: dict[str, dict] = {}
        severities = [a["severity"] for a in state.advisories.values()]
        self.mean_severity = sum(severities) / len(severities) if severities else 50.0

    def factors(self, advisory_id: str) -> list[float]:
        found = self._factors.get(advisory_id)
        if found is None:
            found = _exploit_factor(self.state.advisories[advisory_id], self.day, HORIZON)
            self._factors[advisory_id] = found
        return found

    def opened(self, deployment_id: str) -> dict:
        """{pkg: {advisory: exposure}} open on the deployment."""
        found = self._open.get(deployment_id)
        if found is None:
            found = {}
            for advisory_id, exposure in self.state.exposures.get(deployment_id, {}).items():
                found.setdefault(exposure["pkg"], {})[advisory_id] = exposure
            self._open[deployment_id] = found
        return found

    def table(self, deployment_id: str, pkg: tuple) -> dict:  # pylint: disable=too-many-locals
        """{key: (value, closes, primary)} for every version the deployment may move `pkg`
        to; `primary` marks the versions worth moving to for their own sake: those that
        close an exposure, or that open none on a package with none open."""
        cached = self._tables.get((deployment_id, pkg))
        if cached is not None:
            return cached
        state = self.state
        criticality = state.deployments[deployment_id]["criticality"]
        running = state.key(pkg, state.deployments[deployment_id]["packages"][pkg])
        opened = self.opened(deployment_id).get(pkg, {})
        if opened:
            found = self._table(deployment_id, pkg, running, criticality, opened)
        else:
            # with nothing open, every value is proportional to the criticality
            unit = self._units.get((pkg, running))
            if unit is None:
                unit = self._table(None, pkg, running, 1, {})
                self._units[(pkg, running)] = unit
            found = {key: (value * criticality, closes, primary)
                     for key, (value, closes, primary) in unit.items()}
        self._tables[(deployment_id, pkg)] = found
        return found

    def _table(self, deployment_id, pkg: tuple, running, criticality: int,  # pylint: disable=too-many-locals,too-many-arguments,too-many-positional-arguments
               opened: dict) -> dict:
        state, day = self.state, self.day
        saved = {a: _expected(criticality, state.advisories[a], e["fix_by"], day,
                              self.factors(a), state.accepted_until(deployment_id, a, day))
                 for a, e in opened.items()}
        rate = (len(state.adv_by_pkg.get(pkg, ())) + 0.5) / (day + 7.0)
        prevent = PREVENTION * criticality * self.mean_severity * rate
        here = _covered_share(state, pkg, running)
        found = {}
        for skipped, (key, _) in enumerate(state.newer(pkg, running), 1):
            covered = state.cover(pkg, key)
            closed = [a for a in opened if a not in covered]
            fresh = [a for a in covered if a not in opened]
            value = sum(saved[a] for a in closed)
            value += prevent * (here - _covered_share(state, pkg, key))
            value += FRESHNESS * criticality * skipped
            for advisory_id in fresh:
                advisory = state.advisories[advisory_id]
                due = day + next(d for floor, d in BANDS if advisory["severity"] >= floor)
                value -= _expected(criticality, advisory, due, day, self.factors(advisory_id))
            primary = bool(closed) or not (opened or fresh)
            found[key] = (value, bool(closed), primary)
        return found

    def of(self, deployment_id: str, moves: dict) -> float:
        """The value of a set of moves ({pkg: key}) of the deployment."""
        return sum(self.table(deployment_id, pkg)[key][0] for pkg, key in moves.items())


class Reliability:
    """How likely a planned upgrade is to be needed and carried out, read only from the
    plans the service made and the scans it received since (stage 4: teams may fail to
    carry out an upgrade, a team may be unable to for some days, and a scan may arrive up to
    14 days late).

    An upgrade carried out on day P is reported from day P + 1 on. A planned upgrade with no
    scan of its deployment since either failed or was carried out and is reported late; after
    `k` such attempts the move is taken to be still needed with chance f^k / (f^k + (1 -
    f^k) * w * share of delays not yet over), `w` weighing "carried out, scan still to come"
    (`SILENT_DONE`, tuned on world_4: waiting for the scan is cheaper than a wasted slot). A team none of whose recent upgrades shows up in a scan,
    over at least `TEAM_MIN` of them, is likely unable to work for a few days: its moves are
    worth `TEAM_FACTOR` of their value until `TEAM_DAYS` days after the first of them."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self.attempts: dict[tuple, list] = {}           # (deployment, pkg) -> [(day, key, news)]
        by_team: dict[str, dict] = {}                     # team -> day -> [tried, confirmed]
        for planned in range(max(0, day - LATE_WINDOW), day):
            made = state.plans.get(planned)
            if not made:
                continue
            for upgrade in made["upgrades"]:
                deployment_id = upgrade["deployment_id"]
                if deployment_id not in state.deployments:
                    continue
                pkg = (upgrade["ecosystem"], upgrade["package"])
                key = state.key(pkg, upgrade["version"])
                after = [row for row in state.scans.get(deployment_id, ()) if row[0] > planned]
                done = any(pkg in row[2] and state.key(pkg, row[2][pkg]) >= key for row in after)
                self.attempts.setdefault((deployment_id, pkg), []).append(
                    (planned, key, bool(after)))
                team = state.deployments[deployment_id]["team_id"]
                tally = by_team.setdefault(team, {}).setdefault(planned, [0, 0])
                tally[0] += 1
                tally[1] += done
        self.team: dict[str, float] = {}
        for team, days in by_team.items():
            tried, first = 0, None
            for planned in sorted(days, reverse=True):
                if days[planned][1]:
                    break
                tried += days[planned][0]
                first = planned
            if first is not None and tried >= TEAM_MIN and day - first < TEAM_DAYS:
                self.team[team] = TEAM_FACTOR

    def needed(self, deployment_id: str, pkg: tuple, _key=None) -> float:
        """The chance a move of `pkg` is still needed: an earlier move of it that may have
        been carried out already took the value, and a move to an older version than one
        carried out would not be carried out at all."""
        rows = self.attempts.get((deployment_id, pkg))
        if not rows:
            return 1.0
        silent = [planned for planned, _, news in rows if not news]
        if not silent:
            return 1.0
        failed = FAILED_SHARE ** len(silent)
        left = max(0.0, 1.0 - (self.day - min(silent) - 1) / LATE_WINDOW)
        return failed / (failed + (1.0 - failed) * SILENT_DONE * left)

    def factor(self, deployment_id: str, moves: dict) -> float:
        """The share of a bundle's value worth paying slots for."""
        value = self.team.get(self.state.deployments[deployment_id]["team_id"], 1.0)
        if RETRY_DISCOUNT:
            value *= min(self.needed(deployment_id, pkg, key) for pkg, key in moves.items())
        return value


def _slot_keys(deployment_id: str, moves: dict) -> frozenset:
    """The slots a bundle takes: shared (pkg, key), or a plain upgrade's own."""
    return frozenset((pkg, key) if pkg[0] in V.SHARED else ("plain", deployment_id, pkg, key)
                     for pkg, key in moves.items())


def _by_risk(state, day: int) -> list[str]:
    """Deployments plannable on `day` that run something, the most at risk first: by the
    weight on `day` of their open exposures not accepted then, then by id."""
    found = []
    for deployment_id, deployment in state.deployments.items():
        if not deployment["packages"] or not state.plannable(deployment_id, day):
            continue
        risk = sum(state.weight_of(deployment_id, a, e, day)
                   for a, e in state.exposures.get(deployment_id, {}).items())
        found.append((-risk, deployment_id))
    found.sort()
    return [deployment_id for _, deployment_id in found]


def optimized(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    """The default policy; see the module docstring."""
    draft = Draft(state, slots)
    values = Values(state, day)
    reliable = Reliability(state, day)

    # candidate bundles, pooled by the slots they take
    pools: dict[frozenset, dict] = {}       # slot keys -> {deployment: (value, moves)}
    started = time.perf_counter()
    for deployment_id in _by_risk(state, day):
        if time.perf_counter() - started > CANDIDATE_SECONDS:
            break                       # stay well inside the spec's time per request
        for pkg in state.deployments[deployment_id]["packages"]:
            table = values.table(deployment_id, pkg)
            # every closing version of a shared package may pool with other deployments;
            # otherwise the most valuable version that a bundle completes is enough
            ranked = sorted(((value, key) for key, (value, closes, primary) in table.items()
                             if primary and value > 0 and
                             (closes or pkg not in values.opened(deployment_id))),
                            reverse=True)
            pooled = pkg[0] in V.SHARED and pkg in values.opened(deployment_id)
            for _, key in ranked[:POOL_KEYS]:
                single = {pkg: key}
                if draft.broken(deployment_id, single) is None:
                    moves = single
                else:
                    moves = draft.search(deployment_id, [(pkg, key)], budget=BUNDLE_NODES)
                    if moves is None:
                        continue
                worth = values.of(deployment_id, moves) * reliable.factor(deployment_id, moves)
                if worth <= 0:
                    continue
                members = pools.setdefault(_slot_keys(deployment_id, moves), {})
                if deployment_id not in members or members[deployment_id][0] < worth:
                    members[deployment_id] = (worth, moves)
                if not pooled:
                    break

    pool_list = list(pools.items())
    by_slot: dict = {}
    for index, (keys, _) in enumerate(pool_list):
        for slot in keys:
            if slot[0] != "plain":
                by_slot.setdefault(slot, []).append(index)

    def free(deployment_id: str, moves: dict) -> bool:
        taken = draft.moves.get(deployment_id)
        return not taken or not any(pkg in taken for pkg in moves)

    def rank(index: int) -> tuple[float, int, float]:
        keys, members = pool_list[index]
        worth = sum(v for d, (v, moves) in members.items() if free(d, moves))
        cost = sum(1 for slot in keys if slot[0] == "plain" or slot not in draft.groups)
        ratio = worth / cost if cost else math.inf
        return ratio, cost, worth

    heap = []
    for index in range(len(pool_list)):
        ratio, _, worth = rank(index)
        if worth > 0:
            heap.append((-ratio, -worth, index))
    heapq.heapify(heap)
    while heap:
        old_ratio, old_worth, index = heapq.heappop(heap)
        ratio, cost, worth = rank(index)
        if worth <= 0 or cost > slots - draft.used:
            continue
        if (ratio, worth) < (-old_ratio, -old_worth):
            heapq.heappush(heap, (-ratio, -worth, index))
            continue
        keys, members = pool_list[index]
        joined = []
        for deployment_id, (_, moves) in sorted(members.items()):
            if free(deployment_id, moves) and draft.broken(deployment_id, moves) is None \
                    and draft.fits(moves):
                draft.add(deployment_id, moves)
                joined.append(deployment_id)
        if joined:
            for slot in keys:
                for other in by_slot.get(slot, ()):
                    if other != index:
                        ratio, _, worth = rank(other)
                        if worth > 0:
                            heapq.heappush(heap, (-ratio, -worth, other))

    _sweep(state, day, draft, values)

    # bundles whose slots the plan already takes ride along for free
    for keys, members in pool_list:
        if all(slot[0] != "plain" and slot in draft.groups for slot in keys):
            for deployment_id, (_, moves) in sorted(members.items()):
                if free(deployment_id, moves) and draft.broken(deployment_id, moves) is None:
                    draft.add(deployment_id, moves)
    return draft.chosen


def _sweep(state, day: int, draft: Draft, values: Values) -> None:
    """Rule 4, exactly: while slots are left, add the set of upgrades of one deployment that
    closes an open exposure taking the fewest further slots, then the most valuable; stop
    when no such set exists."""
    hopeless: set = set()           # rule 4 only grows harder as the plan grows
    closing = Closers(state)
    while draft.used < draft.slots:
        best = None
        for deployment_id, held in state.exposures.items():
            if not held or not state.plannable(deployment_id, day):
                continue
            for advisory_id, exposure in held.items():
                pkg = exposure["pkg"]
                if (deployment_id, advisory_id) in hopeless or \
                        pkg in draft.moves.get(deployment_id, ()) or \
                        state.accepted_until(deployment_id, advisory_id, day) is not None:
                    continue
                table = values.table(deployment_id, pkg)
                closers = sorted(closing(pkg, exposure["version"], advisory_id),
                                 key=lambda row: -table[row[0]][0])
                found = draft.search(deployment_id, [(pkg, key) for key, _ in closers])
                if found is None:
                    hopeless.add((deployment_id, advisory_id))
                    continue
                rank = (draft.cost(found), -values.of(deployment_id, found),
                        deployment_id, advisory_id)
                if best is None or rank < best[0]:
                    best = (rank, deployment_id, found)
        if best is None:
            return
        draft.add(best[1], best[2])
