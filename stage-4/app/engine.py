"""Request handling: routing, the spec §4 check order, every endpoint, idempotency (§12) and
state transfer (§13). Framework-free: `Service.handle` takes the parts of an HTTP request and
returns (status, body text or None, content type).

All processing is synchronous and runs on one thread, so requests are applied one at a time
in arrival order; the store is written before an answer leaves.
"""
from __future__ import annotations

import bisect
import hashlib
import json
from urllib.parse import parse_qsl

from . import planner
from . import validation as V
from .dashboard import PAGE
from .state import LATE_DAYS, State, team_caller

EXPORT_FORMAT = "exposure-service-state"
EXPORT_VERSION = 4          # stage 4's layout; stage 1 to 3 documents (1, 2, 3) still import
JSON = "application/json"
HTML = "text/html; charset=utf-8"


class ApiError(Exception):
    """An error answer (spec §4)."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def dumps(value) -> str:
    """Compact JSON text."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def canonical(value) -> str:
    """A body's identity for the repeated-key check: equal JSON values, equal text."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def error_text(code: str, message: str) -> str:
    """The error body of spec §4."""
    return dumps({"error": {"code": code, "message": message}})


def checksum(state_doc: dict) -> str:
    """The seal on an exported document."""
    return hashlib.sha256(canonical(state_doc).encode("utf-8")).hexdigest()


# Routes: (method, path pattern) -> (name, roles allowed). `{id}` is a path id.
ROUTES = {
    ("POST", ("tokens",)): ("tokens", {"ops"}),
    ("POST", ("releases",)): ("releases", {"feed"}),
    ("POST", ("yanks",)): ("yanks", {"feed"}),
    ("POST", ("advisories",)): ("advisories", {"feed"}),
    ("GET", ("advisories", "{id}")): ("get_advisory", {"ops"}),
    ("POST", ("advisories", "{id}", "exploited")): ("exploited", {"feed"}),
    ("POST", ("advisories", "{id}", "amendments")): ("amendments", {"feed"}),
    ("POST", ("advisories", "{id}", "withdrawal")): ("withdrawal", {"feed"}),
    ("POST", ("acceptances",)): ("acceptances", {"ops", "team"}),
    ("GET", ("deployments", "{id}")): ("get_deployment", {"ops", "team"}),
    ("POST", ("deployments", "{id}", "scans")): ("scans", {"scanner"}),
    ("POST", ("deployments", "{id}", "changes")): ("changes", {"ops"}),
    ("POST", ("freezes",)): ("freezes", {"ops", "team"}),
    ("GET", ("exposures",)): ("exposures", {"ops", "team"}),
    ("POST", ("plans",)): ("plans", {"ops"}),
    ("GET", ("summary",)): ("summary", {"ops"}),
}
PATTERNS = {pattern for _, pattern in ROUTES}
PUBLIC = {"/health": "GET", "/dashboard": "GET", "/_test/reset": "POST",
          "/_test/export": "GET", "/_test/import": "POST"}


def match(segments: list[str]):
    """The pattern `segments` fits and its path ids, or (None, None)."""
    for pattern in PATTERNS:
        if len(pattern) != len(segments):
            continue
        ids = []
        for want, got in zip(pattern, segments):
            if want == "{id}":
                ids.append(got)
            elif want != got:
                break
        else:
            return pattern, ids
    return None, None


def package_of(body: dict, where: str = "body") -> tuple:
    """The validated (ecosystem, package) a body or entry names."""
    return V.ecosystem(body, where), V.package(body["package"])


class Service:  # pylint: disable=too-many-public-methods
    """The Exposure service over a `Storage`."""

    def __init__(self, storage, policy: str = "optimized"):
        if policy not in planner.POLICIES:
            raise ValueError(f"unknown policy {policy!r}; choose one of {planner.POLICIES}")
        self.storage, self.policy = storage, policy
        self.state = State()
        self.replaying = False

    # ---- start-up -------------------------------------------------------------------------

    def load(self) -> None:
        """Restore the state the store holds."""
        snapshot, entries = self.storage.load()
        self.state = State.from_doc(snapshot) if snapshot else State()
        self.replaying = True
        try:
            for entry in entries:
                self.mutate(entry["c"], entry["r"], entry["i"], entry["b"], entry["k"],
                            entry["p"], forced=entry.get("u"))
        finally:
            self.replaying = False

    # ---- HTTP entry point -----------------------------------------------------------------

    def handle(self, method: str, path: str, query: str, headers: dict,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               body: bytes) -> tuple[int, str | None, str]:
        """Answer one request: (status, body text or None, content type)."""
        try:
            return self._handle(method, path, query, headers, body)
        except ApiError as error:
            return error.status, error_text(error.code, error.message), JSON

    def _handle(self, method, path, query, headers, body):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements
        if path in PUBLIC:
            if method != PUBLIC[path]:
                raise ApiError(405, "method_not_allowed", f"use {PUBLIC[path]}")
            if path == "/health":
                return 200, dumps({"status": "ok"}), JSON
            if path == "/dashboard":
                return 200, PAGE, HTML
            if path == "/_test/reset":
                return self.reset(body)
            if path == "/_test/export":
                return 200, dumps(self.export()), JSON
            return self.import_(body)
        segments = path.split("/")[1:] if path.startswith("/") else []
        pattern, ids = match(segments)
        if pattern is None:
            raise ApiError(404, "not_found", f"no such resource: {path}")
        route = ROUTES.get((method, pattern))
        if route is None:
            raise ApiError(405, "method_not_allowed", f"{method} is not allowed on {path}")
        name, roles = route
        # 1. the token
        caller = self.authenticate(headers.get("authorization"))
        # 2. what the caller may do
        kind = caller.split(":", 1)[0]
        if kind not in roles:
            raise ApiError(403, "forbidden", "this caller may not make this request")
        # 3. the ids in the path
        self.check_path(name, caller, ids)
        if method == "GET":
            reader = getattr(self, name if name.startswith("get_") else f"get_{name}")
            return 200, dumps(reader(caller, ids, query)), JSON
        # 4. the body and the key
        key = headers.get("idempotency-key")
        if key is None or not 1 <= len(key) <= 200:
            raise ApiError(422, "validation_failed",
                           "an Idempotency-Key header of 1 to 200 characters is required")
        try:
            parsed = V.parse_json(body)
            if name == "amendments":
                self.validate_amendments(parsed, self.state.advisories[ids[0]]["ecosystem"])
            else:
                getattr(self, f"validate_{name}")(parsed)
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None
        # 5.-7. the repeated key, stale_time and the state
        status, text = self.mutate(caller, name, ids, parsed, key, path)
        return status, text, JSON

    def authenticate(self, header) -> str:
        """The caller a bearer token names (spec §5)."""
        if not header or not header.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "a bearer token is required")
        caller = self.state.caller_of.get(header[len("Bearer "):])
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return caller

    def check_path(self, name: str, caller: str, ids: list[str]) -> None:
        """Spec §4 step 3: unknown ids in the path, and other teams' deployments, are 404."""
        if not ids:
            return
        if name in ("get_advisory", "exploited", "amendments", "withdrawal"):
            if ids[0] not in self.state.advisories:
                raise ApiError(404, "not_found", f"no advisory {ids[0]}")
            return
        self.visible_deployment(caller, ids[0])

    def visible_deployment(self, caller: str, deployment_id: str) -> dict:
        """A deployment the caller may see, else 404."""
        record = self.state.deployments.get(deployment_id)
        if record is None or (caller.startswith("team:") and
                              caller != team_caller(record["team_id"])):
            raise ApiError(404, "not_found", f"no deployment {deployment_id}")
        return record

    # ---- step 5 onward: retries, stale_time, state ----------------------------------------

    def mutate(self, caller, name, ids, body, key, path, forced=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """Apply a validated state-changing request once; repeat the first answer for a
        repeated key (spec §12)."""
        state = self.state
        identity = canonical(body)
        record = state.idem.get((caller, key))
        if record is not None:
            if record[0] == path and record[1] == identity:
                return record[2], record[3]
            raise ApiError(409, "idempotency_key_reuse",
                           "this key was used with a different request")
        try:
            floor = max(state.highest - LATE_DAYS, state.min_known) if name == "scans" \
                else state.highest
            if body["day"] < floor:
                raise ApiError(409, "stale_time", f"day {body['day']} is before day {floor}")
            status, answer, extra = getattr(self, f"do_{name}")(caller, ids, body, forced)
            text = dumps(answer)
        except ApiError as error:
            status, text, extra = error.status, error_text(error.code, error.message), None
        if status in (200, 201):
            state.seq += 1
            if body["day"] > state.highest:
                state.firsts.append((body["day"], state.seq))
                state.highest = body["day"]
        state.idem[(caller, key)] = [path, identity, status, text]
        if not self.replaying:
            entry = {"c": caller, "r": name, "i": ids, "b": body, "k": key, "p": path}
            if extra is not None:
                entry["u"] = extra
            self.storage.append(entry)
        return status, text

    # ---- tokens (spec §5) -----------------------------------------------------------------

    @staticmethod
    def validate_tokens(body) -> None:
        V.fields(body, ("token", "day"), ("role", "team_id"))
        if ("role" in body) == ("team_id" in body):
            raise V.Invalid("name exactly one of role and team_id")
        if "role" in body and body["role"] not in ("feed", "scanner"):
            raise V.Invalid("role must be feed or scanner")
        if "team_id" in body:
            V.ident(body["team_id"], "team_id")
        V.token(body["token"])
        V.day(body["day"])

    def do_tokens(self, _caller, _ids, body, _forced):
        state = self.state
        if "team_id" in body:
            if body["team_id"] not in state.team_set:
                raise ApiError(404, "not_found", f"no team {body['team_id']}")
            whom, shown = team_caller(body["team_id"]), {"team_id": body["team_id"]}
        else:
            whom, shown = body["role"], {"role": body["role"]}
        new = body["token"]
        if new in state.caller_of or new in state.retired:
            raise ApiError(409, "token_taken", "this token is or was held by a caller")
        old = state.token_of.get(whom)
        if old is not None:
            state.caller_of.pop(old, None)
            state.retired.add(old)
        state.token_of[whom] = new
        state.caller_of[new] = whom
        return 200, {"token": {**shown, "day": body["day"]}}, None

    # ---- releases (spec §6) and yanks (stage 2) -------------------------------------------

    @staticmethod
    def validate_releases(body) -> None:
        V.fields(body, ("package", "version", "day"), ("ecosystem", "requires"))
        eco, name = package_of(body)
        V.version(eco, body["version"])
        V.day(body["day"])
        if "requires" in body:
            V.requires(eco, name, body["requires"])

    def do_releases(self, _caller, _ids, body, _forced):
        pkg = package_of(body)
        if self.state.key(pkg, body["version"]) in self.state.releases.get(pkg, ()):
            raise ApiError(409, "already_released",
                           f"{pkg[0]} {pkg[1]} {body['version']} is already released")
        requires = V.requires(pkg[0], pkg[1], body.get("requires", []))
        self.state.add_release(pkg, body["version"], body["day"], requires)
        return 201, {"release": {"ecosystem": pkg[0], "package": pkg[1],
                                 "version": body["version"], "day": body["day"],
                                 "requires": requires}}, None

    @staticmethod
    def validate_yanks(body) -> None:
        V.fields(body, ("package", "version", "day"), ("ecosystem",))
        eco, _ = package_of(body)
        V.version(eco, body["version"])
        V.day(body["day"])

    def do_yanks(self, _caller, _ids, body, _forced):
        state = self.state
        pkg = package_of(body)
        key = state.key(pkg, body["version"])
        release = state.releases.get(pkg, {}).get(key)
        if release is None:
            raise ApiError(409, "unknown_release",
                           f"{pkg[0]} {pkg[1]} {body['version']} has not been released")
        if key in state.yanked.get(pkg, ()):
            raise ApiError(409, "already_yanked",
                           f"{pkg[0]} {pkg[1]} {release[0]} is already yanked")
        state.yanked.setdefault(pkg, {})[key] = body["day"]
        return 200, {"yank": {"ecosystem": pkg[0], "package": pkg[1], "version": release[0],
                              "day": body["day"]}}, None

    # ---- advisories (spec §7) -------------------------------------------------------------

    @staticmethod
    def validate_advisories(body) -> None:
        V.fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                 ("ecosystem",))
        V.ident(body["advisory_id"], "advisory_id")
        eco, _ = package_of(body)
        V.ranges(eco, body["ranges"])
        V.integer(body["severity"], 0, 100, "severity")
        V.integer(body["likelihood"], 0, 1000, "likelihood")
        V.day(body["day"])

    def do_advisories(self, _caller, _ids, body, _forced):
        state = self.state
        advisory_id = body["advisory_id"]
        if advisory_id in state.advisories:
            raise ApiError(409, "already_exists", f"advisory {advisory_id} already exists")
        eco, name = package_of(body)
        record = {"advisory_id": advisory_id, "ecosystem": eco, "package": name,
                  "ranges": V.ranges(eco, body["ranges"]), "severity": body["severity"],
                  "likelihood": body["likelihood"], "published_day": body["day"],
                  "exploited_day": None, "amended_day": None, "withdrawn_day": None}
        seq = state.seq + 1
        state.add_advisory(record, seq)
        state.retell(advisory_id, body["day"], seq)
        return 201, {"advisory": record}, None

    @staticmethod
    def validate_exploited(body) -> None:
        V.fields(body, ("day",), ("since",))
        V.day(body["day"])
        if "since" in body:
            V.integer(body["since"], 0, body["day"], "since")

    def not_withdrawn(self, advisory_id: str) -> dict:
        """The advisory, unless withdrawn (stage 4: 409 withdrawn)."""
        if advisory_id in self.state.gone:
            raise ApiError(409, "withdrawn", f"advisory {advisory_id} is withdrawn")
        return self.state.advisories[advisory_id]

    def do_exploited(self, _caller, ids, body, _forced):
        record = self.not_withdrawn(ids[0])
        if record["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", f"advisory {ids[0]} is already exploited")
        since = body.get("since", body["day"])
        if since < record["published_day"]:
            raise ApiError(409, "before_publication",
                           f"advisory {ids[0]} was published on day {record['published_day']}")
        record["exploited_day"] = since
        self.state.exploited_seq[ids[0]] = self.state.seq + 1
        return 200, {"advisory": record}, None

    @staticmethod
    def validate_amendments(body, eco: str) -> None:
        V.fields(body, ("day",), ("ranges", "severity"))
        V.day(body["day"])
        if "ranges" not in body and "severity" not in body:
            raise V.Invalid("an amendment needs ranges or severity")
        if "ranges" in body:
            V.ranges(eco, body["ranges"])
        if "severity" in body:
            V.integer(body["severity"], 0, 100, "severity")

    def do_amendments(self, _caller, ids, body, _forced):
        record = self.not_withdrawn(ids[0])
        ranges = V.ranges(record["ecosystem"], body["ranges"]) if "ranges" in body else None
        self.state.amend(ids[0], body["day"], self.state.seq + 1, ranges, body.get("severity"))
        return 200, {"advisory": record}, None

    @staticmethod
    def validate_withdrawal(body) -> None:
        V.fields(body, ("day",))
        V.day(body["day"])

    def do_withdrawal(self, _caller, ids, body, _forced):
        record = self.not_withdrawn(ids[0])
        self.state.withdraw(ids[0], body["day"], self.state.seq + 1)
        return 200, {"advisory": record}, None

    def get_advisory(self, _caller, ids, _query):
        return {"advisory": self.state.advisories[ids[0]]}

    # ---- deployments, scans, changes (spec §8) and freezes (stage 2) ----------------------

    @staticmethod
    def validate_scans(body) -> None:
        V.fields(body, ("day", "packages"))
        V.day(body["day"])
        if not isinstance(body["packages"], list):
            raise V.Invalid("packages must be a list")
        seen = set()
        for item in body["packages"]:
            V.fields(item, ("package", "version"), ("ecosystem",), where="a package")
            pkg = package_of(item, "a package")
            V.version(pkg[0], item["version"])
            if pkg in seen:
                raise V.Invalid(f"package {pkg[0]} {pkg[1]} is listed twice")
            seen.add(pkg)

    def do_scans(self, _caller, ids, body, _forced):
        state = self.state
        running = {}
        for item in body["packages"]:
            pkg = package_of(item)
            if state.key(pkg, item["version"]) not in state.releases.get(pkg, ()):
                raise ApiError(409, "unknown_release",
                               f"{pkg[0]} {pkg[1]} {item['version']} has not been released")
            running[pkg] = item["version"]
        deployment_id = ids[0]
        state.add_scan(deployment_id, body["day"], state.seq + 1, running,
                       late=body["day"] < state.highest)
        return 200, {"deployment": state.deployment_view(deployment_id)}, None

    def as_of(self, params: dict):
        """The validated `as_of` of a read (stage 3), or None."""
        try:
            return V.as_of(params, self.state.min_as_of, self.state.highest)
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None

    def known(self, params: dict, as_of_day):
        """The validated `known` of a read (stage 4), or None."""
        try:
            return V.known(params, as_of_day, self.state.min_known, self.state.highest)
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None

    def get_deployment(self, _caller, ids, query):
        day = self.as_of(dict(parse_qsl(query, keep_blank_values=True)))
        return {"deployment": self.state.deployment_view(ids[0], day)}

    @staticmethod
    def validate_changes(body) -> None:
        V.fields(body, ("day",), ("criticality", "windows"))
        V.day(body["day"])
        if "criticality" not in body and "windows" not in body:
            raise V.Invalid("a change needs criticality or windows")
        if "criticality" in body:
            V.criticality(body["criticality"])
        if "windows" in body:
            V.windows(body["windows"])

    def do_changes(self, _caller, ids, body, _forced):
        record = self.state.deployments[ids[0]]
        if "criticality" in body:
            record["criticality"] = body["criticality"]
        if "windows" in body:
            record["windows"] = list(body["windows"])
        self.state.note_meta(ids[0], body["day"])
        return 200, {"deployment": self.state.deployment_view(ids[0])}, None

    @staticmethod
    def validate_freezes(body) -> None:
        V.fields(body, ("deployment_id", "from", "until", "day"))
        V.ident(body["deployment_id"], "deployment_id")
        V.day(body["day"])
        V.day(body["from"], "from")
        V.day(body["until"], "until")
        if body["from"] < body["day"]:
            raise V.Invalid("from must be at least day")
        if body["until"] < body["from"]:
            raise V.Invalid("until must be at least from")

    def do_freezes(self, caller, _ids, body, _forced):
        deployment_id = body["deployment_id"]
        self.visible_deployment(caller, deployment_id)
        self.state.freezes.setdefault(deployment_id, []).append(
            (body["from"], body["until"], body["day"]))
        return 201, {"freeze": {"deployment_id": deployment_id, "from": body["from"],
                                "until": body["until"], "day": body["day"]}}, None

    # ---- accepted risk (stage 4) ----------------------------------------------------------

    @staticmethod
    def validate_acceptances(body) -> None:
        V.fields(body, ("deployment_id", "advisory_id", "until", "day"))
        V.ident(body["deployment_id"], "deployment_id")
        V.ident(body["advisory_id"], "advisory_id")
        V.day(body["day"])
        V.day(body["until"], "until")
        if body["until"] < body["day"]:
            raise V.Invalid("until must be at least day")

    def do_acceptances(self, caller, _ids, body, _forced):
        state = self.state
        deployment_id, advisory_id = body["deployment_id"], body["advisory_id"]
        self.visible_deployment(caller, deployment_id)
        if advisory_id not in state.exposures.get(deployment_id, {}):
            raise ApiError(409, "not_exposed",
                           f"deployment {deployment_id} has no open exposure to {advisory_id}")
        state.acceptances.setdefault((deployment_id, advisory_id), []).append(
            (body["day"], body["until"], state.seq + 1))
        state.gen += 1
        return 201, {"acceptance": {"deployment_id": deployment_id, "advisory_id": advisory_id,
                                    "from": body["day"], "until": body["until"]}}, None

    # ---- exposures (spec §9, stage 2) -----------------------------------------------------

    def get_exposures(self, caller, _ids, query):  # pylint: disable=too-many-locals
        state = self.state
        params = dict(parse_qsl(query, keep_blank_values=True))
        limit = 100
        if "limit" in params:
            text = params["limit"]
            if not (text.isascii() and text.isdigit() and len(text) <= 4
                    and 1 <= int(text) <= 500):
                raise ApiError(422, "validation_failed", "limit must be an integer 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not all(V.is_id(p) for p in parts):
                raise ApiError(422, "validation_failed",
                               "after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        day = self.as_of(params)
        cutoff = state.cutoff(self.known(params, day))
        eco = params.get("ecosystem")
        if eco is not None and eco not in V.ECOSYSTEMS:
            raise ApiError(422, "validation_failed",
                           f"ecosystem must be one of {', '.join(V.ECOSYSTEMS)}")
        if "deployment_id" in params:
            self.visible_deployment(caller, params["deployment_id"])
            scope = [params["deployment_id"]]
        elif caller.startswith("team:"):
            team_id = caller.split(":", 1)[1]
            scope = [d for d, r in state.deployments.items() if r["team_id"] == team_id]
        else:
            scope = None
        when = state.highest if day is None else day
        wanted = None if scope is None else set(scope)
        rows = state.open_rows(when, cutoff)
        start = 0 if after is None else \
            bisect.bisect_right(rows, after, key=lambda row: (row[0], row[1]))
        shown, more = [], False
        for index in range(start, len(rows)):
            deployment_id, advisory_id, record = rows[index]
            if (wanted is not None and deployment_id not in wanted) or \
                    (eco is not None and record["pkg"][0] != eco):
                continue
            if len(shown) == limit:
                more = True
                break
            shown.append(state.exposure_row(deployment_id, advisory_id, record, when, cutoff))
        return {"exposures": shown, "has_more": more}

    # ---- plans (spec §10, stage 2) --------------------------------------------------------

    @staticmethod
    def validate_plans(body) -> None:
        V.fields(body, ("day", "slots"))
        V.day(body["day"])
        V.integer(body["slots"], 0, 1000, "slots")

    def do_plans(self, _caller, _ids, body, forced):
        state = self.state
        day = body["day"]
        if day in state.plans:
            raise ApiError(409, "already_planned", f"day {day} already has a plan")
        upgrades = forced if forced is not None else \
            planner.plan(state, day, body["slots"], self.policy)
        made = {"day": day, "slots": body["slots"], "upgrades": upgrades}
        state.plans[day] = made
        return 201, {"plan": made}, upgrades

    # ---- summary (spec §11) ---------------------------------------------------------------

    def get_summary(self, _caller, _ids, query):
        state = self.state
        params = dict(parse_qsl(query, keep_blank_values=True))
        asked = self.as_of(params)
        cutoff = state.cutoff(self.known(params, asked))
        day = state.highest if asked is None else asked
        count = overdue = exploited = risk = 0
        for deployment_id, advisory_id, record in state.open_rows(day, cutoff):
            value, late, flagged = state.row_weight(deployment_id, advisory_id, record, day,
                                                    cutoff)
            count += 1
            overdue += late
            exploited += flagged
            risk += value
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- /_test (spec §4, §13) ------------------------------------------------------------

    def reset(self, body: bytes):
        """POST /_test/reset."""
        try:
            parsed = V.parse_json(body)
            fresh = self.reset_state(parsed)
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None
        self.storage.replace(fresh.to_doc())
        self.state = fresh
        return 204, None, JSON

    @staticmethod
    def reset_state(body) -> State:
        """The state a reset body describes (spec §4)."""
        V.fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        state = State()
        tokens: dict[str, str] = {}

        def give(caller, value):
            V.token(value, f"the token of {caller}")
            if value in tokens:
                raise V.Invalid("tokens must be unique")
            tokens[value] = caller

        if not isinstance(body["teams"], list):
            raise V.Invalid("teams must be a list")
        for team in body["teams"]:
            V.fields(team, ("team_id", "token"), where="a team")
            team_id = V.ident(team["team_id"], "team_id")
            if team_id in state.team_set:
                raise V.Invalid(f"team {team_id} is listed twice")
            state.teams.append(team_id)
            state.team_set.add(team_id)
            give(team_caller(team_id), team["token"])
        for role in ("feed", "scanner", "ops"):
            give(role, body[f"{role}_token"])
        if not isinstance(body["deployments"], list):
            raise V.Invalid("deployments must be a list")
        for row in body["deployments"]:
            V.fields(row, ("deployment_id", "team_id", "criticality", "windows"),
                     where="a deployment")
            deployment_id = V.ident(row["deployment_id"], "deployment_id")
            if deployment_id in state.deployments:
                raise V.Invalid(f"deployment {deployment_id} is listed twice")
            if not V.is_id(row["team_id"]) or row["team_id"] not in state.team_set:
                raise V.Invalid(f"deployment {deployment_id} names an unknown team")
            state.deployments[deployment_id] = {
                "deployment_id": deployment_id, "team_id": row["team_id"],
                "criticality": V.criticality(row["criticality"]),
                "windows": V.windows(row["windows"]), "packages": {}, "last_scan_day": None}
        for value, caller in tokens.items():
            state.token_of[caller] = value
            state.caller_of[value] = caller
        state.seed_meta(0)
        return state

    def export(self) -> dict:
        """GET /_test/export: a sealed copy of the whole state."""
        doc = self.state.to_doc()
        return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION, "state": doc,
                "checksum": checksum(doc)}

    def import_(self, body: bytes):
        """POST /_test/import: restore a document this service or the stage-1, stage-2 or
        stage-3 service exported, or 422 changing nothing."""
        try:
            parsed = V.parse_json(body)
            V.fields(parsed, ("format", "version", "state", "checksum"), where="the document")
            if parsed["format"] != EXPORT_FORMAT or parsed["version"] not in (1, 2, 3, 4) or \
                    type(parsed["version"]) is not int:  # pylint: disable=unidiomatic-typecheck
                raise V.Invalid("not a document this service exported")
            if not isinstance(parsed["state"], dict) or \
                    parsed["checksum"] != checksum(parsed["state"]):
                raise V.Invalid("the document's checksum does not match")
            doc = parsed["state"]
            if parsed["version"] == 1:
                doc = State.upgrade_v1(doc)
            fresh = State.from_doc(doc, parsed["version"])
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ApiError(422, "validation_failed", "not a document this service exported") \
                from None
        self.storage.replace(fresh.to_doc())
        self.state = fresh
        return 204, None, JSON
