"""The service's authoritative in-memory state and its serialised form (spec §13).

A package is `(ecosystem, name)`. Versions are kept as the text a request wrote; every
comparison uses `V.vkey(ecosystem, text)`, so differently written equal versions are one.

Stage 3 keeps what each release requires, and sparse day-by-day timelines of everything a
read of the past shows: each deployment's criticality and windows, each scan, and each
exposure's opening, change of version and closing. A day before the highest accepted day
can no longer change (spec §4 `stale_time`), so its reads are cached.
"""
from __future__ import annotations

import bisect

from . import validation as V

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))      # spec §9: severity floor, days to fix
EXPLOITED, OVERDUE = 10, 5                           # spec §11


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (spec §11)."""
    value = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        value *= EXPLOITED
    if day > due:
        value *= OVERDUE
    return value


def at_day(timeline: list, day: int):
    """The last `(day, ...)` entry of a day-sorted timeline on or before `day`, or None."""
    index = bisect.bisect_right(timeline, day, key=lambda row: row[0])
    return timeline[index - 1] if index else None


def team_caller(team_id: str) -> str:
    """The caller identity of a team."""
    return f"team:{team_id}"


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows. Mutated only by `engine.Service`."""

    def __init__(self):
        self.teams: list[str] = []                       # team ids, in reset order
        self.team_set: set[str] = set()
        self.deployments: dict[str, dict] = {}           # id -> record; packages: {pkg: text}
        self.token_of: dict[str, str] = {}               # caller -> current token
        self.caller_of: dict[str, str] = {}              # current token -> caller
        self.retired: set[str] = set()                   # tokens once held, no longer valid
        self.releases: dict[tuple, dict] = {}            # pkg -> key -> (text, day)
        self.versions: dict[tuple, list] = {}            # pkg -> sorted [(key, text)]
        self.yanked: dict[tuple, dict] = {}              # pkg -> key -> day
        self.advisories: dict[str, dict] = {}            # id -> public record
        self.adv_ranges: dict[str, list] = {}            # id -> parsed ranges
        self.adv_by_pkg: dict[tuple, list[str]] = {}     # pkg -> advisory ids
        self.exposures: dict[str, dict[str, dict]] = {}  # deployment -> advisory -> exposure
        self.freezes: dict[str, list[tuple]] = {}        # deployment -> [(from, until, day)]
        self.plans: dict[int, dict] = {}                 # day -> plan
        self.highest = 0                                 # highest accepted day
        self.idem: dict[tuple, list] = {}                # (caller, key) -> [path, body, status, text]
        self.runners: dict[tuple, set[str]] = {}         # pkg -> deployments running it
        self._cover: dict[tuple, dict] = {}              # pkg -> version key -> advisory ids
        # stage 3
        self.reqs: dict[tuple, dict] = {}                # pkg -> key -> (rows, parsed)
        self.min_as_of = 0                               # the earliest day a read may ask
        self.meta_hist: dict[str, list] = {}             # deployment -> [(day, crit, windows)]
        self.scan_hist: dict[str, list] = {}             # deployment -> [(day, {pkg: text})]
        self.exp_hist: dict[str, dict] = {}              # deployment -> advisory -> [(day, row)]
        self._past: dict[int, list] = {}                 # day -> open rows (days < highest)
        self._now: list | None = None                    # open rows now, until a change
        self._via: dict[str, tuple] = {}                 # deployment -> (running, via map)

    # ---- derived lookups ------------------------------------------------------------------

    def key(self, pkg: tuple, text: str):
        """The version key of `text` in `pkg`'s ecosystem."""
        return V.vkey(pkg[0], text)

    def cover(self, pkg: tuple, key) -> frozenset:
        """The advisories of `pkg` whose ranges contain the version with key `key`."""
        cache = self._cover.setdefault(pkg, {})
        found = cache.get(key)
        if found is None:
            found = frozenset(a for a in self.adv_by_pkg.get(pkg, ())
                              if V.inside(key, self.adv_ranges[a]))
            cache[key] = found
        return found

    def newer(self, pkg: tuple, key) -> list:
        """Released, not yanked versions of `pkg` newer than `key`, oldest first, as
        (key, text as released) pairs."""
        rows = self.versions.get(pkg, [])
        start = bisect.bisect_right(rows, key, key=lambda row: row[0])
        gone = self.yanked.get(pkg)
        if not gone:
            return rows[start:]
        return [row for row in rows[start:] if row[0] not in gone]

    def frozen(self, deployment_id: str, day: int) -> bool:
        """Whether a freeze covers `day` for the deployment (stage 2, Freezes)."""
        return any(start <= day <= until for start, until, _ in
                   self.freezes.get(deployment_id, ()))

    def plannable(self, deployment_id: str, day: int) -> bool:
        """Rule 3: whether a plan for `day` may upgrade the deployment."""
        record = self.deployments[deployment_id]
        return day % 7 in record["windows"] and not self.frozen(deployment_id, day)

    # ---- mutations shared by requests, replay and import ----------------------------------

    def add_release(self, pkg: tuple, text: str, day: int, requires=()) -> None:
        """Record a release and what it requires (validated `{"package", "range"}` rows)."""
        key = self.key(pkg, text)
        self.releases.setdefault(pkg, {})[key] = (text, day)
        bisect.insort(self.versions.setdefault(pkg, []), (key, text), key=lambda row: row[0])
        if requires:
            rows = [dict(r) for r in requires]
            self.reqs.setdefault(pkg, {})[key] = (rows, V.parse_requires(pkg[0], rows))

    def requires_of(self, pkg: tuple, key) -> list:
        """The `requires` rows of the release of `pkg` with version key `key`."""
        found = self.reqs.get(pkg, {}).get(key)
        return [dict(r) for r in found[0]] if found else []

    def needs(self, pkg: tuple, key) -> tuple:
        """What the release of `pkg` that the version `key` is the same version as requires,
        as ((ecosystem, package), (introduced key, fixed key)) pairs."""
        found = self.reqs.get(pkg)
        if not found:
            return ()
        row = found.get(key)
        return row[1] if row else ()

    def via_of(self, deployment_id: str, day: int) -> dict:
        """`via_map` of what the deployment ran at the end of `day`. A running dict is never
        mutated once recorded, so the last answer is kept while the deployment runs it."""
        running = self.running_at(deployment_id, day)[0]
        cached = self._via.get(deployment_id)
        if cached is not None and cached[0] is running:
            return cached[1]
        found = self.via_map(running)
        self._via[deployment_id] = (running, found)
        return found

    def via_map(self, running: dict) -> dict:
        """For each package of `running` ({pkg: text}), the names of the top-level packages
        that reach it by requirements between running packages, sorted (stage 3)."""
        edges, required = {}, set()
        for pkg, text in running.items():
            found = [dep for dep, _ in self.needs(pkg, self.key(pkg, text)) if dep in running]
            edges[pkg] = found
            required.update(found)
        via: dict[tuple, set] = {pkg: set() for pkg in running}
        for top in running:
            if top in required:
                continue
            seen, stack = set(), [top]
            while stack:
                pkg = stack.pop()
                if pkg not in seen:
                    seen.add(pkg)
                    via[pkg].add(top[1])
                    stack.extend(edges[pkg])
        return {pkg: sorted(names) for pkg, names in via.items()}

    def add_advisory(self, record: dict) -> None:
        """Record an advisory (public form)."""
        advisory_id = record["advisory_id"]
        pkg = (record["ecosystem"], record["package"])
        self.advisories[advisory_id] = record
        self.adv_ranges[advisory_id] = V.parse_ranges(pkg[0], record["ranges"])
        self.adv_by_pkg.setdefault(pkg, []).append(advisory_id)
        self._cover.pop(pkg, None)

    def set_running(self, deployment_id: str, packages: dict[tuple, str]) -> None:
        """Replace what a deployment runs, keeping the package index current."""
        record = self.deployments[deployment_id]
        for pkg in record["packages"]:
            self.runners.get(pkg, set()).discard(deployment_id)
        record["packages"] = dict(packages)
        for pkg in packages:
            self.runners.setdefault(pkg, set()).add(deployment_id)

    def refresh(self, deployment_id: str, day: int) -> None:
        """Open and close a deployment's exposures after what it runs changed on `day`
        (spec §1 rule 2, §9). Exposures that still hold keep their opened and fix-by days."""
        record = self.deployments[deployment_id]
        holding = {}
        for pkg, text in record["packages"].items():
            for advisory_id in self.cover(pkg, self.key(pkg, text)):
                holding[advisory_id] = (pkg, text)
        held = self.exposures.setdefault(deployment_id, {})
        for advisory_id in [a for a in held if a not in holding]:
            del held[advisory_id]
            self.note_exposure(deployment_id, advisory_id, day, None)
        for advisory_id, (pkg, text) in holding.items():
            if advisory_id in held:
                exposure = held[advisory_id]
                if exposure["version"] != text:
                    exposure["version"] = text
                    self.note_exposure(deployment_id, advisory_id, day, exposure)
            else:
                severity = self.advisories[advisory_id]["severity"]
                held[advisory_id] = {"pkg": pkg, "version": text, "opened_day": day,
                                     "fix_by": fix_by(day, severity)}
                self.note_exposure(deployment_id, advisory_id, day, held[advisory_id])

    def open_for_advisory(self, advisory_id: str, day: int) -> None:
        """Open the exposures a newly published advisory causes."""
        advisory = self.advisories[advisory_id]
        pkg = (advisory["ecosystem"], advisory["package"])
        for deployment_id in self.runners.get(pkg, ()):
            text = self.deployments[deployment_id]["packages"][pkg]
            if advisory_id in self.cover(pkg, self.key(pkg, text)):
                exposure = {"pkg": pkg, "version": text, "opened_day": day,
                            "fix_by": fix_by(day, advisory["severity"])}
                self.exposures.setdefault(deployment_id, {})[advisory_id] = exposure
                self.note_exposure(deployment_id, advisory_id, day, exposure)

    # ---- history (stage 3, reading the past) ----------------------------------------------

    @staticmethod
    def _note(timeline: list, day: int, entry: tuple) -> None:
        """Append `entry` (starting with `day`); a later entry of the same day replaces it."""
        if timeline and timeline[-1][0] == day:
            timeline[-1] = entry
        else:
            timeline.append(entry)

    def note_exposure(self, deployment_id: str, advisory_id: str, day: int, exposure) -> None:
        """Record an exposure as it stands after a change on `day` (None: closed)."""
        row = None if exposure is None else (exposure["pkg"], exposure["version"],
                                             exposure["opened_day"], exposure["fix_by"])
        self._now = None
        self._note(self.exp_hist.setdefault(deployment_id, {}).setdefault(advisory_id, []),
                   day, (day, row))

    def note_meta(self, deployment_id: str, day: int) -> None:
        """Record a deployment's criticality and windows as they stand on `day`."""
        record = self.deployments[deployment_id]
        self._note(self.meta_hist.setdefault(deployment_id, []), day,
                   (day, record["criticality"], list(record["windows"])))

    def note_scan(self, deployment_id: str, day: int) -> None:
        """Record what a scan on `day` reported (the running dict is never mutated)."""
        self._note(self.scan_hist.setdefault(deployment_id, []), day,
                   (day, self.deployments[deployment_id]["packages"]))

    def seed_history(self, day: int) -> None:
        """Start every timeline from the present state, as of `day`: after a reset, or after
        importing a document that kept no history (then `as_of` may not go below `day`)."""
        self.min_as_of = day
        self.meta_hist, self.scan_hist, self.exp_hist, self._past = {}, {}, {}, {}
        for deployment_id, record in self.deployments.items():
            self.note_meta(deployment_id, day)
            if record["last_scan_day"] is not None:
                self._note(self.scan_hist.setdefault(deployment_id, []),
                           record["last_scan_day"],
                           (record["last_scan_day"], record["packages"]))
        for deployment_id, held in self.exposures.items():
            for advisory_id, exposure in held.items():
                self.note_exposure(deployment_id, advisory_id, day, exposure)

    def open_rows(self, day: int) -> list:
        """The exposures open at the end of `day`, sorted by (deployment, advisory), as
        (deployment, advisory, (pkg, version, opened day, fix-by day))."""
        if day >= self.highest:
            if self._now is None:
                rows = [(d, a, (e["pkg"], e["version"], e["opened_day"], e["fix_by"]))
                        for d, held in self.exposures.items() for a, e in held.items()]
                rows.sort(key=lambda row: (row[0], row[1]))
                self._now = rows
            return self._now
        rows = self._past.get(day)
        if rows is None:
            rows = []
            for deployment_id, held in self.exp_hist.items():
                for advisory_id, timeline in held.items():
                    found = at_day(timeline, day)
                    if found is not None and found[1] is not None:
                        rows.append((deployment_id, advisory_id, found[1]))
            rows.sort(key=lambda row: (row[0], row[1]))
            if len(self._past) >= 8:
                self._past.pop(next(iter(self._past)))
            self._past[day] = rows
        return rows

    def running_at(self, deployment_id: str, day: int) -> tuple:
        """(what the deployment ran at the end of `day`, the day of that scan or None)."""
        if day >= self.highest:
            record = self.deployments[deployment_id]
            return record["packages"], record["last_scan_day"]
        found = at_day(self.scan_hist.get(deployment_id, ()), day)
        return (found[1], found[0]) if found else ({}, None)

    def meta_at(self, deployment_id: str, day: int) -> tuple:
        """(criticality, windows) of a deployment at the end of `day`."""
        if day >= self.highest:
            record = self.deployments[deployment_id]
            return record["criticality"], record["windows"]
        found = at_day(self.meta_hist[deployment_id], day)
        return found[1], found[2]

    # ---- views ----------------------------------------------------------------------------

    def deployment_view(self, deployment_id: str, day: int | None = None) -> dict:
        """A deployment as `GET /deployments/{id}` shows it (spec §8, stage 2), or as it
        stood at the end of `day` (stage 3)."""
        record = self.deployments[deployment_id]
        when = self.highest if day is None else day
        criticality, windows = self.meta_at(deployment_id, when)
        running, scanned = self.running_at(deployment_id, when)
        return {"deployment_id": deployment_id, "team_id": record["team_id"],
                "criticality": criticality, "windows": list(windows),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(running.items())],
                "last_scan_day": scanned}

    def exposure_row(self, deployment_id: str, advisory_id: str, row: tuple, via: list,
                     day: int) -> dict:
        """An exposure as `GET /exposures` shows it at the end of `day` (spec §9, stages 2
        and 3); `row` is (pkg, version, opened day, fix-by day)."""
        pkg, version, opened, due = row
        exploited = self.advisories[advisory_id]["exploited_day"]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": pkg[0], "package": pkg[1], "version": version, "via": via,
                "opened_day": opened, "fix_by": due,
                "exploited": exploited is not None and exploited <= day,
                "overdue": day > due}

    def weight_of(self, deployment_id: str, advisory_id: str, exposure: dict, day: int) -> int:
        """The weight of an open exposure on `day` (spec §11)."""
        advisory = self.advisories[advisory_id]
        return weight(self.deployments[deployment_id]["criticality"], advisory["severity"],
                      advisory["exploited_day"], day, exposure["fix_by"])

    # ---- serialised form ------------------------------------------------------------------

    def to_doc(self) -> dict:
        """Everything, as plain JSON (spec §13), in the stage-3 layout: the stage-2 layout
        with what each release requires, the earliest readable day and the timelines."""
        return {
            "teams": list(self.teams),
            "deployments": [{**{k: v for k, v in r.items() if k != "packages"},
                             "packages": [[e, p, v] for (e, p), v in
                                          sorted(r["packages"].items())]}
                            for r in self.deployments.values()],
            "tokens": sorted(self.token_of.items()),
            "retired": sorted(self.retired),
            "releases": [[e, p, text, d, self.requires_of((e, p), k)]
                         for (e, p), rows in self.releases.items()
                         for k, (text, d) in rows.items()],
            "yanks": [[e, p, self.releases[(e, p)][k][0], d]
                      for (e, p), rows in self.yanked.items() for k, d in rows.items()],
            "advisories": list(self.advisories.values()),
            "exposures": [[d, a, e["pkg"][0], e["pkg"][1], e["version"], e["opened_day"],
                           e["fix_by"]]
                          for d, held in self.exposures.items() for a, e in held.items()],
            "freezes": [[d, start, until, given] for d, rows in self.freezes.items()
                        for start, until, given in rows],
            "plans": [self.plans[day] for day in sorted(self.plans)],
            "highest": self.highest,
            "idempotency": [[c, k, *rest] for (c, k), rest in self.idem.items()],
            "min_as_of": self.min_as_of,
            "history": {
                "meta": [[d, day, c, list(w)] for d, rows in self.meta_hist.items()
                         for day, c, w in rows],
                "scans": [[d, day, [[e, p, v] for (e, p), v in sorted(running.items())]]
                          for d, rows in self.scan_hist.items() for day, running in rows],
                "exposures": [[d, a, day, None if row is None else
                               [row[0][0], row[0][1], row[1], row[2], row[3]]]
                              for d, held in self.exp_hist.items()
                              for a, rows in held.items() for day, row in rows],
            },
        }

    @staticmethod
    def upgrade_v1(doc: dict) -> dict:
        """A stage-1 state document in the stage-2 layout: every package in `plain`."""
        def plain_advisory(record):
            V.fields(record, ("advisory_id", "package", "ranges", "severity", "likelihood",
                              "published_day", "exploited_day"))
            return {"advisory_id": record["advisory_id"], "ecosystem": "plain",
                    **{k: v for k, v in record.items() if k != "advisory_id"}}

        def plain_plan(plan):
            return {**plan, "upgrades": [{"deployment_id": u["deployment_id"],
                                          "ecosystem": "plain", "package": u["package"],
                                          "version": u["version"]}
                                         for u in plan["upgrades"]]}

        return {
            "teams": doc["teams"],
            "deployments": [{**{k: v for k, v in r.items() if k != "packages"},
                             "packages": [["plain", p, v] for p, v in r["packages"]]}
                            for r in doc["deployments"]],
            "tokens": doc["tokens"], "retired": doc["retired"],
            "releases": [["plain", p, v, d] for p, v, d in doc["releases"]],
            "yanks": [],
            "advisories": [plain_advisory(r) for r in doc["advisories"]],
            "exposures": [[d, a, "plain", p, v, o, f] for d, a, p, v, o, f in doc["exposures"]],
            "freezes": [],
            "plans": [plain_plan(p) for p in doc["plans"]],
            "highest": doc["highest"],
            "idempotency": doc["idempotency"],
        }

    @classmethod
    def from_doc(cls, doc: dict, legacy: bool = False) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        """Rebuild a state from `to_doc`'s output, or with `legacy` from a stage-2 layout
        (whose releases require nothing and which kept no history: reads of the past start
        at its highest day). Raises on any inconsistency."""
        state = cls()
        state.teams = [V.ident(t, "team_id") for t in doc["teams"]]
        state.team_set = set(state.teams)
        if len(state.team_set) != len(state.teams):
            raise ValueError("duplicate team")
        for row in doc["deployments"]:
            V.fields(row, ("deployment_id", "team_id", "criticality", "windows", "packages",
                           "last_scan_day"))
            record = {"deployment_id": V.ident(row["deployment_id"], "deployment_id"),
                      "team_id": row["team_id"], "criticality": V.criticality(row["criticality"]),
                      "windows": V.windows(row["windows"]), "packages": {},
                      "last_scan_day": row["last_scan_day"]}
            if record["team_id"] not in state.team_set:
                raise ValueError("deployment of an unknown team")
            if record["last_scan_day"] is not None:
                V.day(record["last_scan_day"])
            state.deployments[record["deployment_id"]] = record
            running = {}
            for eco, name, text in row["packages"]:
                if eco not in V.ECOSYSTEMS:
                    raise ValueError("unknown ecosystem")
                running[(eco, V.package(name))] = V.version(eco, text)
            state.set_running(record["deployment_id"], running)
        for caller, held in doc["tokens"]:
            state.token_of[caller] = V.token(held)
            state.caller_of[held] = caller
        state.retired = {V.token(t) for t in doc["retired"]}
        for row in doc["releases"]:
            if legacy:
                (eco, name, text, day), requires = row, []
            else:
                eco, name, text, day, requires = row
            if eco not in V.ECOSYSTEMS:
                raise ValueError("unknown ecosystem")
            pkg = (eco, V.package(name))
            if state.key(pkg, V.version(eco, text)) in state.releases.get(pkg, {}):
                raise ValueError("a release listed twice")
            state.add_release(pkg, text, V.day(day), V.requires(eco, name, requires))
        for eco, name, text, day in doc["yanks"]:
            pkg = (eco, name)
            key = state.key(pkg, text)
            if key not in state.releases.get(pkg, {}):
                raise ValueError("yank of an unknown release")
            state.yanked.setdefault(pkg, {})[key] = V.day(day)
        for record in doc["advisories"]:
            V.fields(record, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                              "likelihood", "published_day", "exploited_day"))
            if record["ecosystem"] not in V.ECOSYSTEMS:
                raise ValueError("unknown ecosystem")
            V.ranges(record["ecosystem"], record["ranges"])
            state.add_advisory(dict(record))
        for deployment_id, advisory_id, eco, name, text, opened, due in doc["exposures"]:
            if deployment_id not in state.deployments or advisory_id not in state.advisories:
                raise ValueError("exposure of an unknown deployment or advisory")
            state.exposures.setdefault(deployment_id, {})[advisory_id] = {
                "pkg": (eco, V.package(name)), "version": V.version(eco, text),
                "opened_day": V.day(opened), "fix_by": V.day(due)}
        for deployment_id, start, until, given in doc["freezes"]:
            if deployment_id not in state.deployments:
                raise ValueError("freeze of an unknown deployment")
            state.freezes.setdefault(deployment_id, []).append(
                (V.day(start), V.day(until), V.day(given)))
        for plan in doc["plans"]:
            state.plans[V.day(plan["day"])] = plan
        state.highest = V.day(doc["highest"])
        for caller, key, path, body, status, text in doc["idempotency"]:
            if not all(isinstance(x, str) for x in (caller, key, path, body, text)) or \
                    type(status) is not int:  # pylint: disable=unidiomatic-typecheck
                raise ValueError("bad idempotency record")
            state.idem[(caller, key)] = [path, body, status, text]
        if legacy:
            state.seed_history(state.highest)
        else:
            state.load_history(doc)
        return state

    def load_history(self, doc: dict) -> None:  # pylint: disable=too-many-locals
        """Rebuild the timelines of a stage-3 document, checking them."""
        self.min_as_of = V.day(doc["min_as_of"], "min_as_of")
        if self.min_as_of > self.highest:
            raise ValueError("min_as_of after the highest day")
        history = doc["history"]
        V.fields(history, ("meta", "scans", "exposures"), where="history")

        def append(timeline: list, entry: tuple) -> None:
            if timeline and timeline[-1][0] >= entry[0]:
                raise ValueError("a timeline out of order")
            timeline.append(entry)

        for deployment_id, day, crit, windows in history["meta"]:
            if deployment_id not in self.deployments:
                raise ValueError("history of an unknown deployment")
            append(self.meta_hist.setdefault(deployment_id, []),
                   (V.day(day), V.criticality(crit), V.windows(windows)))
        for deployment_id in self.deployments:
            rows = self.meta_hist.get(deployment_id)
            if not rows or rows[0][0] > self.min_as_of:
                raise ValueError("a deployment without its settings")
        for deployment_id, day, packages in history["scans"]:
            if deployment_id not in self.deployments:
                raise ValueError("history of an unknown deployment")
            running = {}
            for eco, name, text in packages:
                if eco not in V.ECOSYSTEMS:
                    raise ValueError("unknown ecosystem")
                running[(eco, V.package(name))] = V.version(eco, text)
            append(self.scan_hist.setdefault(deployment_id, []), (V.day(day), running))
        for deployment_id, advisory_id, day, row in history["exposures"]:
            if deployment_id not in self.deployments or advisory_id not in self.advisories:
                raise ValueError("history of an unknown exposure")
            if row is not None:
                eco, name, text, opened, due = row
                if eco not in V.ECOSYSTEMS:
                    raise ValueError("unknown ecosystem")
                row = ((eco, V.package(name)), V.version(eco, text), V.day(opened), V.day(due))
            append(self.exp_hist.setdefault(deployment_id, {}).setdefault(advisory_id, []),
                   (V.day(day), row))
