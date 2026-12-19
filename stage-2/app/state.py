"""The service's authoritative in-memory state and its serialised form (spec §13).

A package is `(ecosystem, name)`. Versions are kept as the text a request wrote; every
comparison uses `V.vkey(ecosystem, text)`, so differently written equal versions are one.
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

    def add_release(self, pkg: tuple, text: str, day: int) -> None:
        """Record a release."""
        key = self.key(pkg, text)
        self.releases.setdefault(pkg, {})[key] = (text, day)
        bisect.insort(self.versions.setdefault(pkg, []), (key, text), key=lambda row: row[0])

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
        for advisory_id, (pkg, text) in holding.items():
            if advisory_id in held:
                held[advisory_id]["version"] = text
            else:
                severity = self.advisories[advisory_id]["severity"]
                held[advisory_id] = {"pkg": pkg, "version": text, "opened_day": day,
                                     "fix_by": fix_by(day, severity)}

    def open_for_advisory(self, advisory_id: str, day: int) -> None:
        """Open the exposures a newly published advisory causes."""
        advisory = self.advisories[advisory_id]
        pkg = (advisory["ecosystem"], advisory["package"])
        for deployment_id in self.runners.get(pkg, ()):
            text = self.deployments[deployment_id]["packages"][pkg]
            if advisory_id in self.cover(pkg, self.key(pkg, text)):
                self.exposures.setdefault(deployment_id, {})[advisory_id] = {
                    "pkg": pkg, "version": text, "opened_day": day,
                    "fix_by": fix_by(day, advisory["severity"])}

    # ---- views ----------------------------------------------------------------------------

    def deployment_view(self, deployment_id: str) -> dict:
        """A deployment as `GET /deployments/{id}` shows it (spec §8, stage 2)."""
        record = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": record["team_id"],
                "criticality": record["criticality"], "windows": list(record["windows"]),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(record["packages"].items())],
                "last_scan_day": record["last_scan_day"]}

    def exposure_view(self, deployment_id: str, advisory_id: str, exposure: dict) -> dict:
        """An exposure as `GET /exposures` shows it (spec §9, stage 2)."""
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": exposure["pkg"][0], "package": exposure["pkg"][1],
                "version": exposure["version"],
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": self.advisories[advisory_id]["exploited_day"] is not None,
                "overdue": self.highest > exposure["fix_by"]}

    def weight_of(self, deployment_id: str, advisory_id: str, exposure: dict, day: int) -> int:
        """The weight of an open exposure on `day` (spec §11)."""
        advisory = self.advisories[advisory_id]
        return weight(self.deployments[deployment_id]["criticality"], advisory["severity"],
                      advisory["exploited_day"], day, exposure["fix_by"])

    # ---- serialised form ------------------------------------------------------------------

    def to_doc(self) -> dict:
        """Everything, as plain JSON (spec §13), in the stage-2 layout."""
        return {
            "teams": list(self.teams),
            "deployments": [{**{k: v for k, v in r.items() if k != "packages"},
                             "packages": [[e, p, v] for (e, p), v in
                                          sorted(r["packages"].items())]}
                            for r in self.deployments.values()],
            "tokens": sorted(self.token_of.items()),
            "retired": sorted(self.retired),
            "releases": [[e, p, text, d] for (e, p), rows in self.releases.items()
                         for text, d in rows.values()],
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
    def from_doc(cls, doc: dict) -> "State":  # pylint: disable=too-many-locals,too-many-branches
        """Rebuild a state from `to_doc`'s output. Raises on any inconsistency."""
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
        for eco, name, text, day in doc["releases"]:
            if eco not in V.ECOSYSTEMS:
                raise ValueError("unknown ecosystem")
            state.add_release((eco, V.package(name)), V.version(eco, text), V.day(day))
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
        return state
