"""The service's authoritative in-memory state and its serialised form (spec §13).

A package is `(ecosystem, name)`. Versions are kept as the text a request wrote; every
comparison uses `V.vkey(ecosystem, text)`, so differently written equal versions are one.

Stage 4 orders every accepted request by its moment `(day, seq)`: its `day`, then the order
the service accepted it (`seq`). What a deployment runs at a moment is its last scan up to
then; what an advisory covers is its last revision up to then, nothing before publication or
after withdrawal. Each deployment keeps the exposures worked out moment by moment from those
("live"): every record has its advisory, package, `opened_day` and the day it `closed`. A
scan dated before the highest accepted day (a late scan) works the deployment out again from
its start; nothing else can be dated in the past.

Reads of day `d` as known at the end of day `k` ("Reading what was known") see the requests
accepted before the first one dated after `k`: only late scans and exploit flags with `since`
can be accepted later yet speak of day `d`, so only they are filtered by `seq`.

A state imported from an earlier stage's document starts each deployment from the exposures
the document records ("base", seq 0), with their history; moments after the import replay on
top of it.
"""
from __future__ import annotations

import bisect

from . import validation as V

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))      # spec §9: severity floor, days to fix
EXPLOITED, OVERDUE = 10, 5                           # spec §11
LATE_DAYS = 14                                       # stage 4: how much lower a scan's day may be


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9, the BANDS)."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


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


def _record(advisory_id: str, pkg: tuple, opened_day: int, closed=None) -> dict:
    return {"advisory_id": advisory_id, "pkg": pkg, "opened_day": opened_day, "closed": closed}


def _running_rows(running: dict) -> list:
    return [[e, p, v] for (e, p), v in sorted(running.items())]


def _parse_running(rows) -> dict:
    running = {}
    for eco, name, text in rows:
        if eco not in V.ECOSYSTEMS:
            raise ValueError("unknown ecosystem")
        pkg = (eco, V.package(name))
        if pkg in running:
            raise ValueError("a package listed twice")
        running[pkg] = V.version(eco, text)
    return running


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
        self.adv_ranges: dict[str, list] = {}            # id -> parsed current ranges
        self.adv_by_pkg: dict[tuple, list[str]] = {}     # pkg -> advisory ids (withdrawn too)
        self.exposures: dict[str, dict[str, dict]] = {}  # deployment -> advisory -> open now
        self.freezes: dict[str, list[tuple]] = {}        # deployment -> [(from, until, day)]
        self.plans: dict[int, dict] = {}                 # day -> plan
        self.highest = 0                                 # highest accepted day
        self.idem: dict[tuple, list] = {}                # (caller, key) -> [path, body, status, text]
        self.runners: dict[tuple, set[str]] = {}         # pkg -> deployments running it now
        self._cover: dict[tuple, dict] = {}              # pkg -> version key -> advisory ids
        # stage 3
        self.reqs: dict[tuple, dict] = {}                # pkg -> key -> (rows, parsed)
        self.min_as_of = 0                               # the earliest day a read may ask
        self.meta_hist: dict[str, list] = {}             # deployment -> [(day, crit, windows)]
        # stage 4
        self.seq = 0                                     # accepted requests so far
        self.firsts: list[tuple] = []                    # (day, seq) of each day's first request
        self.min_known = 0                               # the earliest `known` and scan day
        self.revisions: dict[str, list] = {}             # advisory -> [(day, seq, raw, parsed, sev)]
        self.gone: dict[str, tuple] = {}                 # advisory -> (day, seq) withdrawn
        self.exploited_seq: dict[str, int] = {}          # advisory -> seq of its flag
        self.scans: dict[str, list] = {}                 # deployment -> [(day, seq, running)]
        self.ran: dict[str, set] = {}                    # deployment -> packages ever run
        self.base: dict[str, tuple] = {}                 # deployment -> (running, records)
        self.live: dict[str, dict] = {}                  # deployment -> running, held, made
        self.acceptances: dict[tuple, list] = {}         # (deployment, advisory) -> [(from, until, seq)]
        self.gen = 0                                     # bumped whenever an exposure changes
        self._rows: dict[tuple, list] = {}               # (day, cutoff, gen) -> open rows
        self._known: dict[tuple, dict | None] = {}       # (deployment, cutoff) -> live
        self._via: dict[int, tuple] = {}                 # id(running) -> (running, via map)

    # ---- derived lookups ------------------------------------------------------------------

    def key(self, pkg: tuple, text: str):
        """The version key of `text` in `pkg`'s ecosystem."""
        return V.vkey(pkg[0], text)

    def cover(self, pkg: tuple, key) -> frozenset:
        """The advisories of `pkg` whose current ranges contain the version with key `key`
        (withdrawn advisories cover nothing)."""
        cache = self._cover.setdefault(pkg, {})
        found = cache.get(key)
        if found is None:
            found = frozenset(a for a in self.adv_by_pkg.get(pkg, ())
                              if a not in self.gone and V.inside(key, self.adv_ranges[a]))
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

    def cutoff(self, known: int | None):
        """The last `seq` known at the end of day `known`: before the first accepted request
        dated after it. None: everything accepted so far."""
        if known is None:
            return None
        index = bisect.bisect_right(self.firsts, known, key=lambda row: row[0])
        if index == len(self.firsts):
            return None
        return self.firsts[index][1] - 1

    def severity_on(self, advisory_id: str, day: int) -> int:
        """An advisory's severity at the end of `day` (its first before publication)."""
        rows = self.revisions[advisory_id]
        for row in reversed(rows):
            if row[0] <= day:
                return row[4]
        return rows[0][4]

    def due(self, advisory_id: str, opened_day: int, day: int) -> int:
        """Rule 5 of stage 4: the fix-by day by the advisory's severity on `day`."""
        return fix_by(opened_day, self.severity_on(advisory_id, day))

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int):
        """The highest `until` of the acceptances covering `day`, or None. An acceptance is
        dated the day it was made, so none made after a `known` day covers an earlier one."""
        best = None
        for start, until, _ in self.acceptances.get((deployment_id, advisory_id), ()):
            if start <= day <= until and (best is None or until > best):
                best = until
        return best

    def exploited(self, advisory_id: str, day: int, cutoff=None) -> int | None:
        """The advisory's `exploited_day` if it is at most `day` and was flagged by `cutoff`."""
        found = self.advisories[advisory_id]["exploited_day"]
        if found is None or found > day:
            return None
        if cutoff is not None and self.exploited_seq.get(advisory_id, 0) > cutoff:
            return None
        return found

    # ---- releases and requirements (stage 3) ----------------------------------------------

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

    def via_of(self, running: dict) -> dict:
        """`via_map` of a running dict. Running dicts are never mutated once recorded, and a
        release's requirements are fixed before any deployment can run it, so answers keep."""
        cached = self._via.get(id(running))
        if cached is not None and cached[0] is running:
            return cached[1]
        found = self.via_map(running)
        if len(self._via) >= 100_000:
            self._via.clear()
        self._via[id(running)] = (running, found)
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

    # ---- moments (stage 4) ----------------------------------------------------------------

    def covering(self, advisory_id: str, day: int, seq: int):
        """The parsed ranges of an advisory at moment `(day, seq)`, or None when it covers
        nothing then (not yet published, or withdrawn)."""
        gone = self.gone.get(advisory_id)
        if gone is not None and gone <= (day, seq):
            return None
        for row in reversed(self.revisions[advisory_id]):
            if (row[0], row[1]) <= (day, seq):
                return row[3]
        return None

    def moment(self, live: dict, day: int, seq: int, running: dict | None = None,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               advisory_id: str | None = None):
        """Bring a deployment's exposures `live` up to moment `(day, seq)`: a scan reporting
        `running`, or a change of one advisory. Returns the advisories it looked at: no
        other exposure of the deployment changed."""
        if running is not None:
            # Only a package whose version changed can open or close an exposure here: an
            # advisory's own changes are moments of their own.
            # The first scan after an import checks everything.
            before = {} if live.pop("fresh", False) else live["running"]
            live["running"] = running
            check = {a for pkg, text in running.items() if before.get(pkg) != text
                     for a in self.adv_by_pkg.get(pkg, ())}
            check.update(a for a, r in live["held"].items() if r["pkg"] not in running)
        else:
            check = (advisory_id,)
        held, current = live["held"], live["running"]
        for changed in check:
            advisory = self.advisories[changed]
            pkg = (advisory["ecosystem"], advisory["package"])
            text = current.get(pkg)
            record = held.get(changed)
            ranges = None if text is None else self.covering(changed, day, seq)
            if ranges is None or not V.inside(self.key(pkg, text), ranges):
                if record is not None:
                    record["closed"] = day
                    del held[changed]
                continue
            if record is None:
                record = _record(changed, pkg, day)
                held[changed] = record
                live["made"].append(record)
        return check

    def fresh_live(self, deployment_id: str):
        """A deployment's exposures as an import left them, or None (it ran nothing)."""
        found = self.base.get(deployment_id)
        if found is None:
            return None
        running, records = found
        made, held = [], {}
        for record in records:
            if record["closed"] is None:
                record = dict(record)
                held[record["advisory_id"]] = record
            made.append(record)
        return {"running": running, "held": held, "made": made, "fresh": True}

    def rebuild(self, deployment_id: str, max_seq: int | None = None):
        """Work a deployment's exposures out again from its start, moment by moment, with
        only the moments up to `max_seq` when given."""
        def wanted(_day, seq):
            return seq > 0 and (max_seq is None or seq <= max_seq)

        moments = [(day, seq, running, None, None) for day, seq, running in
                   self.scans.get(deployment_id, ()) if wanted(day, seq)]
        for pkg in self.ran.get(deployment_id, ()):
            for advisory_id in self.adv_by_pkg.get(pkg, ()):
                moments += [(row[0], row[1], None, advisory_id, pkg)
                            for row in self.revisions[advisory_id] if wanted(row[0], row[1])]
                gone = self.gone.get(advisory_id)
                if gone is not None and wanted(*gone):
                    moments.append((gone[0], gone[1], None, advisory_id, pkg))
        moments.sort(key=lambda m: (m[0], m[1]))
        live = self.fresh_live(deployment_id)
        for day, seq, running, advisory_id, pkg in moments:
            if live is None:
                if running is None:
                    continue                    # nothing runs before the first scan
                live = {"running": {}, "held": {}, "made": []}
            elif running is None and pkg not in live["running"] and \
                    advisory_id not in live["held"]:
                continue                        # a change to a package not running then
            self.moment(live, day, seq, running, advisory_id)
        return live

    def resume(self, deployment_id: str, day: int, seq: int):
        """`rebuild(deployment_id)` after a late scan accepted at `(day, seq)`, worked out
        from the moment before it: every other moment up to `day` came before it, so the
        exposures then are the records opened by `day`, open again if they closed after it,
        over the deployment's previous scan; only the scan and later days are replayed."""
        live = self.live.get(deployment_id)
        scans = self.scans[deployment_id]
        index = bisect.bisect_left(scans, (day, seq), key=lambda row: (row[0], row[1]))
        if live is None or index == 0 or scans[index - 1][1] == 0:
            return self.rebuild(deployment_id)
        made, held = [], {}
        for record in live["made"]:
            if record["opened_day"] > day:
                continue
            if record["closed"] is None or record["closed"] > day:
                record = dict(record, closed=None)
                held[record["advisory_id"]] = record
            made.append(record)
        moments = [(d, s, running, None, None) for d, s, running in scans[index:]]
        for pkg in self.ran.get(deployment_id, ()):
            for advisory_id in self.adv_by_pkg.get(pkg, ()):
                moments += [(row[0], row[1], None, advisory_id, pkg)
                            for row in self.revisions[advisory_id] if row[0] > day]
                gone = self.gone.get(advisory_id)
                if gone is not None and gone[0] > day:
                    moments.append((gone[0], gone[1], None, advisory_id, pkg))
        moments.sort(key=lambda m: (m[0], m[1]))
        live = {"running": scans[index - 1][2], "held": held, "made": made}
        for d, s, running, advisory_id, pkg in moments:
            if running is None and pkg not in live["running"] and \
                    advisory_id not in live["held"]:
                continue
            self.moment(live, d, s, running, advisory_id)
        return live

    def known_live(self, deployment_id: str, cutoff: int):
        """A deployment's exposures as known up to `cutoff`. Moments up to a cutoff never
        change once accepted, so the answer keeps; reads filter its records by day."""
        token = (deployment_id, cutoff)
        live = self._known.get(token, False)
        if live is False:
            live = self.rebuild(deployment_id, cutoff)
            if len(self._known) >= 4096:
                self._known.clear()
            self._known[token] = live
        return live

    def sync(self, deployment_id: str, changed=None) -> None:
        """Make the deployment's current record (what it runs, its last scan day, its open
        exposures) follow its live exposures; only the exposures to `changed` advisories
        when given (the others did not change)."""
        record = self.deployments[deployment_id]
        live = self.live.get(deployment_id)
        running = live["running"] if live is not None else {}
        if record["packages"] is not running:
            for pkg in record["packages"]:
                self.runners.get(pkg, set()).discard(deployment_id)
            record["packages"] = running
            for pkg in running:
                self.runners.setdefault(pkg, set()).add(deployment_id)
        scans = self.scans.get(deployment_id)
        record["last_scan_day"] = scans[-1][0] if scans else None     # sorted by day
        if live is None or not live["held"]:
            self.exposures.pop(deployment_id, None)
            return
        view = self.exposures.get(deployment_id)
        if changed is not None and view is not None:
            held = live["held"]
            for a in changed:
                r = held.get(a)
                if r is None:
                    view.pop(a, None)
                else:
                    view[a] = {"pkg": r["pkg"], "version": running[r["pkg"]],
                               "opened_day": r["opened_day"],
                               "fix_by": fix_by(r["opened_day"], self.advisories[a]["severity"])}
            return
        self.exposures[deployment_id] = {
            a: {"pkg": r["pkg"], "version": running[r["pkg"]], "opened_day": r["opened_day"],
                "fix_by": fix_by(r["opened_day"], self.advisories[a]["severity"])}
            for a, r in live["held"].items()}

    def add_scan(self, deployment_id: str, day: int, seq: int, running: dict,
                 late: bool) -> None:
        """A scan accepted at `(day, seq)`; `late` when dated before the highest day."""
        bisect.insort(self.scans.setdefault(deployment_id, []), (day, seq, running),
                      key=lambda row: (row[0], row[1]))
        self.ran.setdefault(deployment_id, set()).update(running)
        if late:
            self.live[deployment_id] = self.resume(deployment_id, day, seq)
            changed = None
        else:
            live = self.live.get(deployment_id)
            if live is None:
                live = self.live[deployment_id] = {"running": {}, "held": {}, "made": []}
            changed = self.moment(live, day, seq, running)
        self.gen += 1
        self.sync(deployment_id, changed)

    def retell(self, advisory_id: str, day: int, seq: int) -> None:
        """An advisory changed at `(day, seq)`: every deployment running its package now."""
        advisory = self.advisories[advisory_id]
        pkg = (advisory["ecosystem"], advisory["package"])
        self._cover.pop(pkg, None)
        ranges = self.covering(advisory_id, day, seq)
        inside: dict = {}               # version text -> covered now
        for deployment_id in sorted(self.runners.get(pkg, ())):
            live = self.live[deployment_id]
            if advisory_id not in live["held"]:
                text = live["running"].get(pkg)
                hit = inside.get(text)
                if hit is None:
                    hit = inside[text] = text is not None and ranges is not None and \
                        V.inside(self.key(pkg, text), ranges)
                if not hit:
                    continue            # not exposed before or after: nothing changes
            self.moment(live, day, seq, advisory_id=advisory_id)
            self.sync(deployment_id, (advisory_id,))
        self.gen += 1

    def add_advisory(self, record: dict, seq: int) -> None:
        """Record an advisory published (public form) at `(published_day, seq)`."""
        advisory_id = record["advisory_id"]
        pkg = (record["ecosystem"], record["package"])
        self.advisories[advisory_id] = record
        parsed = V.parse_ranges(pkg[0], record["ranges"])
        self.adv_ranges[advisory_id] = parsed
        self.revisions[advisory_id] = [(record["published_day"], seq, record["ranges"], parsed,
                                        record["severity"])]
        self.adv_by_pkg.setdefault(pkg, []).append(advisory_id)
        self._cover.pop(pkg, None)

    def amend(self, advisory_id: str, day: int, seq: int, ranges=None, severity=None) -> None:
        """An amendment at `(day, seq)`: the advisory has the new values from then on."""
        record = self.advisories[advisory_id]
        if ranges is not None:
            record["ranges"] = ranges
            self.adv_ranges[advisory_id] = V.parse_ranges(record["ecosystem"], ranges)
        if severity is not None:
            record["severity"] = severity
        record["amended_day"] = day
        self.revisions[advisory_id].append((day, seq, record["ranges"],
                                            self.adv_ranges[advisory_id], record["severity"]))
        self.retell(advisory_id, day, seq)

    def withdraw(self, advisory_id: str, day: int, seq: int) -> None:
        """A withdrawal at `(day, seq)`: the advisory covers nothing from then on."""
        self.gone[advisory_id] = (day, seq)
        self.advisories[advisory_id]["withdrawn_day"] = day
        self.retell(advisory_id, day, seq)

    def note_meta(self, deployment_id: str, day: int) -> None:
        """Record a deployment's criticality and windows as they stand on `day`."""
        record = self.deployments[deployment_id]
        timeline = self.meta_hist.setdefault(deployment_id, [])
        entry = (day, record["criticality"], list(record["windows"]))
        if timeline and timeline[-1][0] == day:
            timeline[-1] = entry
        else:
            timeline.append(entry)

    def seed_meta(self, day: int) -> None:
        """Start every deployment's settings timeline at `day`."""
        self.meta_hist = {}
        for deployment_id in self.deployments:
            self.note_meta(deployment_id, day)

    # ---- reads ----------------------------------------------------------------------------

    def running_at(self, deployment_id: str, day: int, cutoff=None) -> tuple:
        """(what the deployment ran at the end of `day`, the day of that scan or None), as
        known up to `cutoff`."""
        scans = self.scans.get(deployment_id, ())
        index = bisect.bisect_right(scans, day, key=lambda row: row[0])
        while index:
            index -= 1
            row = scans[index]
            if cutoff is None or row[1] <= cutoff:
                return row[2], row[0]
        return {}, None

    def meta_at(self, deployment_id: str, day: int) -> tuple:
        """(criticality, windows) of a deployment at the end of `day`."""
        if day >= self.highest:
            record = self.deployments[deployment_id]
            return record["criticality"], record["windows"]
        found = at_day(self.meta_hist[deployment_id], day)
        return found[1], found[2]

    def open_rows(self, day: int, cutoff=None) -> list:
        """The exposures open at the end of `day` as known up to `cutoff`, sorted by
        (deployment, advisory), as (deployment, advisory, record)."""
        if cutoff is not None and cutoff >= self.seq:
            cutoff = None
        token = (day, cutoff, self.gen)
        rows = self._rows.get(token)
        if rows is not None:
            return rows
        rows = []
        now = day >= self.highest and cutoff is None
        for deployment_id, live in self.live.items():
            if cutoff is not None and any(seq > cutoff and scanned <= day for scanned, seq, _
                                          in self.scans.get(deployment_id, ())):
                live = self.known_live(deployment_id, cutoff)
                if live is None:
                    continue
            if now:
                found = live["held"].values()
            else:
                found = [r for r in live["made"] if r["opened_day"] <= day and
                         (r["closed"] is None or r["closed"] > day)]
            rows += [(deployment_id, r["advisory_id"], r) for r in found]
        rows.sort(key=lambda row: (row[0], row[1]))
        if len(self._rows) >= 16:
            self._rows.clear()
        self._rows[token] = rows
        return rows

    def deployment_view(self, deployment_id: str, day: int | None = None) -> dict:
        """A deployment as `GET /deployments/{id}` shows it (spec §8, stage 2), or as it
        stood at the end of `day` (stage 3), with every scan received since."""
        record = self.deployments[deployment_id]
        if day is None:
            criticality, windows = record["criticality"], record["windows"]
            running, scanned = record["packages"], record["last_scan_day"]
        else:
            criticality, windows = self.meta_at(deployment_id, day)
            running, scanned = self.running_at(deployment_id, day)
        return {"deployment_id": deployment_id, "team_id": record["team_id"],
                "criticality": criticality, "windows": list(windows),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(running.items())],
                "last_scan_day": scanned}

    def exposure_row(self, deployment_id: str, advisory_id: str, record: dict, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                     cutoff=None) -> dict:
        """An exposure as `GET /exposures` shows it at the end of `day` as known up to
        `cutoff` (spec §9, stages 2 to 4)."""
        pkg, opened = record["pkg"], record["opened_day"]
        running = self.running_at(deployment_id, day, cutoff)[0]
        due = self.due(advisory_id, opened, day)
        until = self.accepted_until(deployment_id, advisory_id, day)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": pkg[0], "package": pkg[1], "version": running.get(pkg),
                "via": self.via_of(running).get(pkg, []),
                "opened_day": opened, "fix_by": due,
                "exploited": self.exploited(advisory_id, day, cutoff) is not None,
                "overdue": day > due and until is None, "accepted_until": until}

    def row_weight(self, deployment_id: str, advisory_id: str, record: dict, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                   cutoff=None) -> tuple:
        """(weight on `day` (§11, 0 when accepted), overdue, exploited) of an open exposure."""
        due = self.due(advisory_id, record["opened_day"], day)
        flagged = self.exploited(advisory_id, day, cutoff)
        if self.accepted_until(deployment_id, advisory_id, day) is not None:
            return 0, False, flagged is not None
        value = weight(self.meta_at(deployment_id, day)[0],
                       self.severity_on(advisory_id, day), flagged, day, due)
        return value, day > due, flagged is not None

    def weight_of(self, deployment_id: str, advisory_id: str, exposure: dict, day: int) -> int:
        """The weight of an open exposure on `day` (spec §11), 0 when accepted then."""
        if self.accepted_until(deployment_id, advisory_id, day) is not None:
            return 0
        advisory = self.advisories[advisory_id]
        return weight(self.deployments[deployment_id]["criticality"], advisory["severity"],
                      advisory["exploited_day"], day, exposure["fix_by"])

    # ---- serialised form ------------------------------------------------------------------

    def to_doc(self) -> dict:
        """Everything, as plain JSON (spec §13), in the stage-4 layout: what the service was
        told, each at its moment; the exposures follow from it."""
        return {
            "teams": list(self.teams),
            "deployments": [{k: v for k, v in r.items() if k not in ("packages",
                                                                       "last_scan_day")}
                            for r in self.deployments.values()],
            "tokens": sorted(self.token_of.items()),
            "retired": sorted(self.retired),
            "releases": [[e, p, text, d, self.requires_of((e, p), k)]
                         for (e, p), rows in self.releases.items()
                         for k, (text, d) in rows.items()],
            "yanks": [[e, p, self.releases[(e, p)][k][0], d]
                      for (e, p), rows in self.yanked.items() for k, d in rows.items()],
            "advisories": list(self.advisories.values()),
            "revisions": [[a, day, seq, raw, severity] for a, rows in self.revisions.items()
                          for day, seq, raw, _, severity in rows],
            "withdrawals": [[a, day, seq] for a, (day, seq) in self.gone.items()],
            "flags": sorted([a, seq] for a, seq in self.exploited_seq.items()),
            "freezes": [[d, start, until, given] for d, rows in self.freezes.items()
                        for start, until, given in rows],
            "plans": [self.plans[day] for day in sorted(self.plans)],
            "highest": self.highest,
            "idempotency": [[c, k, *rest] for (c, k), rest in self.idem.items()],
            "min_as_of": self.min_as_of,
            "min_known": self.min_known,
            "seq": self.seq,
            "firsts": [list(row) for row in self.firsts],
            "meta": [[d, day, c, list(w)] for d, rows in self.meta_hist.items()
                     for day, c, w in rows],
            "scans": [[d, day, seq, _running_rows(running)]
                      for d, rows in self.scans.items() for day, seq, running in rows],
            "base": [[d, _running_rows(running),
                      [[r["advisory_id"], r["pkg"][0], r["pkg"][1], r["opened_day"],
                        r["closed"]] for r in records]]
                     for d, (running, records) in self.base.items()],
            "acceptances": [[d, a, start, until, seq] for (d, a), rows in
                            self.acceptances.items() for start, until, seq in rows],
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
    def from_doc(cls, doc: dict, version: int = 4) -> "State":  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        """Rebuild a state from `to_doc`'s output (`version` 4), or from a stage-3 (3) or
        stage-2 (2, or 1 upgraded) layout. Raises on any inconsistency."""
        state = cls()
        state.teams = [V.ident(t, "team_id") for t in doc["teams"]]
        state.team_set = set(state.teams)
        if len(state.team_set) != len(state.teams):
            raise ValueError("duplicate team")
        old_running: dict[str, dict] = {}
        for row in doc["deployments"]:
            if version == 4:
                V.fields(row, ("deployment_id", "team_id", "criticality", "windows"))
            else:
                V.fields(row, ("deployment_id", "team_id", "criticality", "windows",
                               "packages", "last_scan_day"))
            record = {"deployment_id": V.ident(row["deployment_id"], "deployment_id"),
                      "team_id": row["team_id"], "criticality": V.criticality(row["criticality"]),
                      "windows": V.windows(row["windows"]), "packages": {},
                      "last_scan_day": None}
            if record["team_id"] not in state.team_set:
                raise ValueError("deployment of an unknown team")
            if record["deployment_id"] in state.deployments:
                raise ValueError("duplicate deployment")
            state.deployments[record["deployment_id"]] = record
            if version < 4:
                running = _parse_running(row["packages"])
                if row["last_scan_day"] is not None:
                    V.day(row["last_scan_day"])
                    old_running[record["deployment_id"]] = (row["last_scan_day"], running)
                elif running:
                    raise ValueError("packages without a scan")
        for caller, held in doc["tokens"]:
            state.token_of[caller] = V.token(held)
            state.caller_of[held] = caller
        state.retired = {V.token(t) for t in doc["retired"]}
        for row in doc["releases"]:
            if version < 3:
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
            names = ("advisory_id", "ecosystem", "package", "ranges", "severity",
                     "likelihood", "published_day", "exploited_day")
            if version == 4:
                names += ("amended_day", "withdrawn_day")
            V.fields(record, names)
            if record["ecosystem"] not in V.ECOSYSTEMS:
                raise ValueError("unknown ecosystem")
            V.ranges(record["ecosystem"], record["ranges"])
            record = dict(record)
            if version < 4:
                record.update(amended_day=None, withdrawn_day=None)
            state.add_advisory(record, 0)
            if record["exploited_day"] is not None:
                state.exploited_seq[record["advisory_id"]] = 0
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
        if version == 4:
            state.load_v4(doc)
        elif version == 3:
            state.load_v3(doc, old_running)
        else:
            state.load_v2(doc, old_running)
        for deployment_id in state.deployments:
            live = state.rebuild(deployment_id)
            if live is not None:
                state.live[deployment_id] = live
            state.sync(deployment_id)
        return state

    def _exposure_rows(self, rows) -> list:
        """Imported (deployment, advisory, pkg, version, opened, fix-by) rows, checked."""
        found = []
        for deployment_id, advisory_id, eco, name, text, opened, due in rows:
            if deployment_id not in self.deployments or advisory_id not in self.advisories:
                raise ValueError("exposure of an unknown deployment or advisory")
            if eco not in V.ECOSYSTEMS:
                raise ValueError("unknown ecosystem")
            found.append((deployment_id, advisory_id, (eco, V.package(name)),
                          V.version(eco, text), V.day(opened), V.day(due)))
        return found

    def _base_scans(self, old_running: dict, timelines: dict) -> None:
        """Imported scans (seq 0) and each deployment's starting point."""
        for deployment_id, rows in timelines.items():
            self.scans[deployment_id] = [(day, 0, running) for day, running in rows]
            for _, running in rows:
                self.ran.setdefault(deployment_id, set()).update(running)
        for deployment_id, (_, running) in old_running.items():
            self.ran.setdefault(deployment_id, set()).update(running)

    def load_v2(self, doc: dict, old_running: dict) -> None:
        """A stage-1/2 document: it kept no history, so reads of the past, `known` and scans
        start at its highest day."""
        self.min_as_of = self.min_known = self.highest
        self.seed_meta(self.highest)
        timelines = {d: [(day, running)] for d, (day, running) in old_running.items()}
        self._base_scans(old_running, timelines)
        records: dict[str, list] = {}
        for deployment_id, advisory_id, pkg, text, opened, _ in \
                self._exposure_rows(doc["exposures"]):
            if old_running.get(deployment_id, (None, {}))[1].get(pkg) != text:
                raise ValueError("an exposure of a package not run")
            records.setdefault(deployment_id, []).append(_record(advisory_id, pkg, opened))
        for deployment_id, (_, running) in old_running.items():
            self.base[deployment_id] = (running, records.get(deployment_id, []))

    def load_v3(self, doc: dict, old_running: dict) -> None:  # pylint: disable=too-many-locals
        """A stage-3 document: its timelines become each deployment's starting history;
        `known` and scans start at its highest day."""
        self.min_as_of = V.day(doc["min_as_of"], "min_as_of")
        if self.min_as_of > self.highest:
            raise ValueError("min_as_of after the highest day")
        self.min_known = self.highest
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
        timelines: dict[str, list] = {}
        for deployment_id, day, packages in history["scans"]:
            if deployment_id not in self.deployments:
                raise ValueError("history of an unknown deployment")
            append(timelines.setdefault(deployment_id, []), (V.day(day), _parse_running(packages)))
        for deployment_id, (day, running) in old_running.items():
            rows = timelines.get(deployment_id)
            if not rows or rows[-1][0] != day or rows[-1][1] != running:
                raise ValueError("a deployment's packages differ from its last scan")
            rows[-1] = (day, running)
        self._base_scans(old_running, timelines)
        made: dict[str, list] = {}
        hist: dict[tuple, list] = {}
        for deployment_id, advisory_id, day, row in history["exposures"]:
            if deployment_id not in self.deployments or advisory_id not in self.advisories:
                raise ValueError("history of an unknown exposure")
            if row is not None:
                eco, name, text, opened, _ = row
                if eco not in V.ECOSYSTEMS:
                    raise ValueError("unknown ecosystem")
                row = ((eco, V.package(name)), V.version(eco, text), V.day(opened))
            append(hist.setdefault((deployment_id, advisory_id), []), (V.day(day), row))
        for (deployment_id, advisory_id), timeline in hist.items():
            current = None
            for day, row in timeline:
                if current is not None and (row is None or row[2] != current["opened_day"]):
                    current["closed"] = day
                    current = None
                if row is not None and current is None:
                    current = _record(advisory_id, row[0], row[2])
                    made.setdefault(deployment_id, []).append(current)
        now = {(d, a): (pkg, opened) for d, a, pkg, _, opened, _ in
               self._exposure_rows(doc["exposures"])}
        held = {(d, r["advisory_id"]): (r["pkg"], r["opened_day"])
                for d, rows in made.items() for r in rows if r["closed"] is None}
        if now != held:
            raise ValueError("the open exposures differ from their history")
        for deployment_id, (_, running) in old_running.items():
            self.base[deployment_id] = (running, made.pop(deployment_id, []))
        if made:
            raise ValueError("exposures of a deployment that runs nothing")

    def load_v4(self, doc: dict) -> None:  # pylint: disable=too-many-locals,too-many-branches
        """The stage-4 parts of a document `to_doc` wrote."""
        self.min_as_of = V.day(doc["min_as_of"], "min_as_of")
        self.min_known = V.day(doc["min_known"], "min_known")
        self.seq = V.day(doc["seq"], "seq")
        if self.min_as_of > self.highest or self.min_known > self.highest:
            raise ValueError("a floor after the highest day")
        last = (-1, 0)
        for day, seq in doc["firsts"]:
            if (V.day(day), V.day(seq)) <= last or seq > self.seq or day > self.highest:
                raise ValueError("bad firsts")
            last = (day, seq)
            self.firsts.append((day, seq))
        for deployment_id, day, crit, windows in doc["meta"]:
            if deployment_id not in self.deployments:
                raise ValueError("history of an unknown deployment")
            timeline = self.meta_hist.setdefault(deployment_id, [])
            if timeline and timeline[-1][0] >= day:
                raise ValueError("a timeline out of order")
            timeline.append((V.day(day), V.criticality(crit), V.windows(windows)))
        for deployment_id in self.deployments:
            rows = self.meta_hist.get(deployment_id)
            if not rows or rows[0][0] > self.min_as_of:
                raise ValueError("a deployment without its settings")
        self.revisions = {}
        for advisory_id, day, seq, raw, severity in doc["revisions"]:
            advisory = self.advisories.get(advisory_id)
            if advisory is None:
                raise ValueError("a revision of an unknown advisory")
            eco = advisory["ecosystem"]
            raw = V.ranges(eco, raw)
            entry = (V.day(day), V.day(seq), raw, V.parse_ranges(eco, raw),
                     V.integer(severity, 0, 100, "severity"))
            rows = self.revisions.setdefault(advisory_id, [])
            if rows and (rows[-1][0], rows[-1][1]) >= (entry[0], entry[1]):
                raise ValueError("revisions out of order")
            rows.append(entry)
        for advisory_id, advisory in self.advisories.items():
            rows = self.revisions.get(advisory_id)
            if not rows or rows[0][0] != advisory["published_day"] or \
                    rows[-1][2] != advisory["ranges"] or rows[-1][4] != advisory["severity"]:
                raise ValueError("an advisory without its revisions")
        for advisory_id, day, seq in doc["withdrawals"]:
            if advisory_id not in self.advisories or advisory_id in self.gone or \
                    self.advisories[advisory_id]["withdrawn_day"] != day:
                raise ValueError("a bad withdrawal")
            self.gone[advisory_id] = (V.day(day), V.day(seq))
        for advisory_id, seq in doc["flags"]:
            if advisory_id not in self.advisories or \
                    self.advisories[advisory_id]["exploited_day"] is None:
                raise ValueError("a bad flag")
            self.exploited_seq[advisory_id] = V.day(seq, "seq")
        for deployment_id, day, seq, packages in doc["scans"]:
            if deployment_id not in self.deployments:
                raise ValueError("a scan of an unknown deployment")
            running = _parse_running(packages)
            rows = self.scans.setdefault(deployment_id, [])
            entry = (V.day(day), V.day(seq), running)
            if rows and (rows[-1][0], rows[-1][1]) >= entry[:2]:
                raise ValueError("scans out of order")
            rows.append(entry)
            self.ran.setdefault(deployment_id, set()).update(running)
        for deployment_id, packages, records in doc["base"]:
            if deployment_id not in self.deployments or deployment_id in self.base:
                raise ValueError("a bad starting point")
            running = _parse_running(packages)
            self.ran.setdefault(deployment_id, set()).update(running)
            made = []
            for advisory_id, eco, name, opened, closed in records:
                if advisory_id not in self.advisories:
                    raise ValueError("a starting exposure of an unknown advisory")
                if closed is not None:
                    V.day(closed)
                made.append(_record(advisory_id, (eco, V.package(name)), V.day(opened), closed))
            self.base[deployment_id] = (running, made)
        for deployment_id, advisory_id, start, until, seq in doc["acceptances"]:
            if deployment_id not in self.deployments or advisory_id not in self.advisories:
                raise ValueError("an acceptance of an unknown exposure")
            self.acceptances.setdefault((deployment_id, advisory_id), []).append(
                (V.day(start), V.day(until), V.day(seq)))
        for advisory_id in self.advisories:
            self.adv_ranges[advisory_id] = self.revisions[advisory_id][-1][3]
