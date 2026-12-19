"""The service's authoritative in-memory state and its serialised form (spec §13)."""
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


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service knows. Mutated only by `engine.Service`."""

    def __init__(self):
        self.teams: list[str] = []                       # team ids, in reset order
        self.team_set: set[str] = set()
        self.deployments: dict[str, dict] = {}           # id -> record (packages as dict)
        self.token_of: dict[str, str] = {}               # caller -> current token
        self.caller_of: dict[str, str] = {}              # current token -> caller
        self.retired: set[str] = set()                   # tokens once held, no longer valid
        self.releases: dict[str, dict[str, int]] = {}    # package -> version -> day
        self.versions: dict[str, list] = {}              # package -> sorted [(key, version)]
        self.advisories: dict[str, dict] = {}            # id -> public record
        self.adv_ranges: dict[str, list] = {}            # id -> parsed ranges
        self.adv_by_pkg: dict[str, list[str]] = {}       # package -> advisory ids
        self.exposures: dict[str, dict[str, dict]] = {}  # deployment -> advisory -> exposure
        self.plans: dict[int, dict] = {}                 # day -> plan
        self.highest = 0                                 # highest accepted day
        self.idem: dict[tuple, list] = {}                # (caller, key) -> [path, body, status, text]
        self.runners: dict[str, set[str]] = {}           # package -> deployments running it
        self._cover: dict[str, dict[str, frozenset]] = {}

    # ---- derived lookups ------------------------------------------------------------------

    def cover(self, package: str, version: str) -> frozenset:
        """The advisories of `package` whose ranges contain `version`."""
        cache = self._cover.setdefault(package, {})
        found = cache.get(version)
        if found is None:
            at = V.vkey(version)
            found = frozenset(a for a in self.adv_by_pkg.get(package, ())
                              if V.inside(at, self.adv_ranges[a]))
            cache[version] = found
        return found

    def newer(self, package: str, version: str) -> list:
        """Released versions of `package` newer than `version`, oldest first, as
        (key, version) pairs."""
        rows = self.versions.get(package, [])
        return rows[bisect.bisect_right(rows, (V.vkey(version), "￿")):]

    # ---- mutations shared by requests, replay and import ----------------------------------

    def add_release(self, package: str, version: str, day: int) -> None:
        """Record a release."""
        self.releases.setdefault(package, {})[version] = day
        bisect.insort(self.versions.setdefault(package, []), (V.vkey(version), version))

    def add_advisory(self, record: dict) -> None:
        """Record an advisory (public form) and open the exposures it causes."""
        advisory_id, package = record["advisory_id"], record["package"]
        self.advisories[advisory_id] = record
        self.adv_ranges[advisory_id] = V.parse_ranges(record["ranges"])
        self.adv_by_pkg.setdefault(package, []).append(advisory_id)
        self._cover.pop(package, None)

    def set_running(self, deployment_id: str, packages: dict[str, str]) -> None:
        """Replace what a deployment runs, keeping the package index current."""
        record = self.deployments[deployment_id]
        for package in record["packages"]:
            self.runners.get(package, set()).discard(deployment_id)
        record["packages"] = dict(packages)
        for package in packages:
            self.runners.setdefault(package, set()).add(deployment_id)

    def refresh(self, deployment_id: str, day: int) -> None:
        """Open and close a deployment's exposures after what it runs changed on `day`
        (spec §1 rule 2, §9). Exposures that still hold keep their opened and fix-by days."""
        record = self.deployments[deployment_id]
        holding = {}
        for package, version in record["packages"].items():
            for advisory_id in self.cover(package, version):
                holding[advisory_id] = (package, version)
        held = self.exposures.setdefault(deployment_id, {})
        for advisory_id in [a for a in held if a not in holding]:
            del held[advisory_id]
        for advisory_id, (package, version) in holding.items():
            if advisory_id in held:
                held[advisory_id]["version"] = version
            else:
                severity = self.advisories[advisory_id]["severity"]
                held[advisory_id] = {"package": package, "version": version,
                                     "opened_day": day, "fix_by": fix_by(day, severity)}

    def open_for_advisory(self, advisory_id: str, day: int) -> None:
        """Open the exposures a newly published advisory causes."""
        advisory = self.advisories[advisory_id]
        package = advisory["package"]
        for deployment_id in self.runners.get(package, ()):
            version = self.deployments[deployment_id]["packages"][package]
            if advisory_id in self.cover(package, version):
                self.exposures.setdefault(deployment_id, {})[advisory_id] = {
                    "package": package, "version": version, "opened_day": day,
                    "fix_by": fix_by(day, advisory["severity"])}

    # ---- views ----------------------------------------------------------------------------

    def deployment_view(self, deployment_id: str) -> dict:
        """A deployment as `GET /deployments/{id}` shows it (spec §8)."""
        record = self.deployments[deployment_id]
        return {"deployment_id": deployment_id, "team_id": record["team_id"],
                "criticality": record["criticality"], "windows": list(record["windows"]),
                "packages": [{"package": p, "version": v}
                             for p, v in sorted(record["packages"].items())],
                "last_scan_day": record["last_scan_day"]}

    def exposure_view(self, deployment_id: str, advisory_id: str, exposure: dict) -> dict:
        """An exposure as `GET /exposures` shows it (spec §9)."""
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": exposure["package"], "version": exposure["version"],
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
        """Everything, as plain JSON (spec §13)."""
        return {
            "teams": list(self.teams),
            "deployments": [{**{k: v for k, v in r.items() if k != "packages"},
                             "packages": sorted(r["packages"].items())}
                            for r in self.deployments.values()],
            "tokens": sorted(self.token_of.items()),
            "retired": sorted(self.retired),
            "releases": [[p, v, d] for p, rows in self.releases.items() for v, d in rows.items()],
            "advisories": list(self.advisories.values()),
            "exposures": [[d, a, e["package"], e["version"], e["opened_day"], e["fix_by"]]
                          for d, held in self.exposures.items() for a, e in held.items()],
            "plans": [self.plans[day] for day in sorted(self.plans)],
            "highest": self.highest,
            "idempotency": [[c, k, *rest] for (c, k), rest in self.idem.items()],
        }

    @classmethod
    def from_doc(cls, doc: dict) -> "State":
        """Rebuild a state from `to_doc`'s output. Raises on any inconsistency."""
        state = cls()
        state.teams = [V.ident(t, "team_id") for t in doc["teams"]]
        state.team_set = set(state.teams)
        for row in doc["deployments"]:
            record = {"deployment_id": V.ident(row["deployment_id"], "deployment_id"),
                      "team_id": row["team_id"], "criticality": V.criticality(row["criticality"]),
                      "windows": V.windows(row["windows"]), "packages": {},
                      "last_scan_day": row["last_scan_day"]}
            if record["team_id"] not in state.team_set:
                raise ValueError("deployment of an unknown team")
            if record["last_scan_day"] is not None:
                V.day(record["last_scan_day"])
            state.deployments[record["deployment_id"]] = record
            state.set_running(record["deployment_id"],
                              {V.package(p): V.version(v) for p, v in row["packages"]})
        for caller, held in doc["tokens"]:
            state.token_of[caller] = V.token(held)
            state.caller_of[held] = caller
        state.retired = {V.token(t) for t in doc["retired"]}
        for package, version, day in doc["releases"]:
            state.add_release(V.package(package), V.version(version), V.day(day))
        for record in doc["advisories"]:
            V.fields(record, ("advisory_id", "package", "ranges", "severity", "likelihood",
                              "published_day", "exploited_day"))
            V.ranges(record["ranges"])
            state.add_advisory(dict(record))
        for deployment_id, advisory_id, package, version, opened, due in doc["exposures"]:
            if deployment_id not in state.deployments or advisory_id not in state.advisories:
                raise ValueError("exposure of an unknown deployment or advisory")
            state.exposures.setdefault(deployment_id, {})[advisory_id] = {
                "package": V.package(package), "version": V.version(version),
                "opened_day": V.day(opened), "fix_by": V.day(due)}
        for plan in doc["plans"]:
            state.plans[V.day(plan["day"])] = plan
        state.highest = V.day(doc["highest"])
        for caller, key, path, body, status, text in doc["idempotency"]:
            if not all(isinstance(x, str) for x in (caller, key, path, body, text)) or \
                    type(status) is not int:  # pylint: disable=unidiomatic-typecheck
                raise ValueError("bad idempotency record")
            state.idem[(caller, key)] = [path, body, status, text]
        return state
