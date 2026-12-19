"""Request handling: routing, the spec §4 check order, every endpoint, idempotency (§12) and
state transfer (§13). Framework-free: `Service.handle` takes the parts of an HTTP request and
returns (status, JSON text or None).

All processing is synchronous and runs on one thread, so requests are applied one at a time
in arrival order; the store is written before an answer leaves.
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qsl

from . import planner
from . import validation as V
from .state import State, team_caller

EXPORT_FORMAT = "exposure-service-state"
EXPORT_VERSION = 1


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
    ("POST", ("advisories",)): ("advisories", {"feed"}),
    ("GET", ("advisories", "{id}")): ("get_advisory", {"ops"}),
    ("POST", ("advisories", "{id}", "exploited")): ("exploited", {"feed"}),
    ("GET", ("deployments", "{id}")): ("get_deployment", {"ops", "team"}),
    ("POST", ("deployments", "{id}", "scans")): ("scans", {"scanner"}),
    ("POST", ("deployments", "{id}", "changes")): ("changes", {"ops"}),
    ("GET", ("exposures",)): ("exposures", {"ops", "team"}),
    ("POST", ("plans",)): ("plans", {"ops"}),
    ("GET", ("summary",)): ("summary", {"ops"}),
}
PATTERNS = {pattern for _, pattern in ROUTES}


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


class Service:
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
               body: bytes) -> tuple[int, str | None]:
        """Answer one request: (status, JSON text, or None for no body)."""
        try:
            return self._handle(method, path, query, headers, body)
        except ApiError as error:
            return error.status, error_text(error.code, error.message)

    def _handle(self, method, path, query, headers, body):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements
        if path == "/health":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "use GET")
            return 200, dumps({"status": "ok"})
        if path == "/_test/reset":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "use POST")
            return self.reset(body)
        if path == "/_test/export":
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "use GET")
            return 200, dumps(self.export())
        if path == "/_test/import":
            if method != "POST":
                raise ApiError(405, "method_not_allowed", "use POST")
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
            return 200, dumps(getattr(self, f"get_{name}" if not name.startswith("get_")
                                      else name)(caller, ids, query))
        # 4. the body and the key
        key = headers.get("idempotency-key")
        if key is None or not 1 <= len(key) <= 200:
            raise ApiError(422, "validation_failed",
                           "an Idempotency-Key header of 1 to 200 characters is required")
        try:
            parsed = V.parse_json(body)
            getattr(self, f"validate_{name}")(parsed)
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None
        # 5.-7. the repeated key, stale_time and the state
        return self.mutate(caller, name, ids, parsed, key, path)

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
        if name in ("get_advisory", "exploited"):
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
            if body["day"] < state.highest:
                raise ApiError(409, "stale_time",
                               f"day {body['day']} is before day {state.highest}")
            status, answer, extra = getattr(self, f"do_{name}")(caller, ids, body, forced)
            text = dumps(answer)
        except ApiError as error:
            status, text, extra = error.status, error_text(error.code, error.message), None
        if status in (200, 201):
            state.highest = max(state.highest, body["day"])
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

    # ---- releases (spec §6) ---------------------------------------------------------------

    @staticmethod
    def validate_releases(body) -> None:
        V.fields(body, ("package", "version", "day"))
        V.package(body["package"])
        V.version(body["version"])
        V.day(body["day"])

    def do_releases(self, _caller, _ids, body, _forced):
        package, version = body["package"], body["version"]
        if version in self.state.releases.get(package, ()):
            raise ApiError(409, "already_released", f"{package} {version} is already released")
        self.state.add_release(package, version, body["day"])
        return 201, {"release": {"package": package, "version": version,
                                 "day": body["day"]}}, None

    # ---- advisories (spec §7) -------------------------------------------------------------

    @staticmethod
    def validate_advisories(body) -> None:
        V.fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        V.ident(body["advisory_id"], "advisory_id")
        V.package(body["package"])
        V.ranges(body["ranges"])
        V.integer(body["severity"], 0, 100, "severity")
        V.integer(body["likelihood"], 0, 1000, "likelihood")
        V.day(body["day"])

    def do_advisories(self, _caller, _ids, body, _forced):
        state = self.state
        advisory_id = body["advisory_id"]
        if advisory_id in state.advisories:
            raise ApiError(409, "already_exists", f"advisory {advisory_id} already exists")
        record = {"advisory_id": advisory_id, "package": body["package"],
                  "ranges": V.ranges(body["ranges"]), "severity": body["severity"],
                  "likelihood": body["likelihood"], "published_day": body["day"],
                  "exploited_day": None}
        state.add_advisory(record)
        state.open_for_advisory(advisory_id, body["day"])
        return 201, {"advisory": record}, None

    @staticmethod
    def validate_exploited(body) -> None:
        V.fields(body, ("day",))
        V.day(body["day"])

    def do_exploited(self, _caller, ids, body, _forced):
        record = self.state.advisories[ids[0]]
        if record["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", f"advisory {ids[0]} is already exploited")
        record["exploited_day"] = body["day"]
        return 200, {"advisory": record}, None

    def get_advisory(self, _caller, ids, _query):
        return {"advisory": self.state.advisories[ids[0]]}

    # ---- deployments and scans (spec §8) --------------------------------------------------

    @staticmethod
    def validate_scans(body) -> None:
        V.fields(body, ("day", "packages"))
        V.day(body["day"])
        if not isinstance(body["packages"], list):
            raise V.Invalid("packages must be a list")
        seen = set()
        for item in body["packages"]:
            V.fields(item, ("package", "version"), where="a package")
            V.package(item["package"])
            V.version(item["version"])
            if item["package"] in seen:
                raise V.Invalid(f"package {item['package']} is listed twice")
            seen.add(item["package"])

    def do_scans(self, _caller, ids, body, _forced):
        state = self.state
        for item in body["packages"]:
            if item["version"] not in state.releases.get(item["package"], ()):
                raise ApiError(409, "unknown_release",
                               f"{item['package']} {item['version']} has not been released")
        deployment_id = ids[0]
        state.set_running(deployment_id, {i["package"]: i["version"] for i in body["packages"]})
        state.deployments[deployment_id]["last_scan_day"] = body["day"]
        state.refresh(deployment_id, body["day"])
        return 200, {"deployment": state.deployment_view(deployment_id)}, None

    def get_deployment(self, _caller, ids, _query):
        return {"deployment": self.state.deployment_view(ids[0])}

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
        return 200, {"deployment": self.state.deployment_view(ids[0])}, None

    # ---- exposures (spec §9) --------------------------------------------------------------

    def get_exposures(self, caller, _ids, query):
        state = self.state
        params = dict(parse_qsl(query, keep_blank_values=True))
        if "deployment_id" in params:
            self.visible_deployment(caller, params["deployment_id"])
            scope = [params["deployment_id"]]
        elif caller.startswith("team:"):
            team_id = caller.split(":", 1)[1]
            scope = [d for d, r in state.deployments.items() if r["team_id"] == team_id]
        else:
            scope = list(state.deployments)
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
        keys = sorted((d, a) for d in scope for a in state.exposures.get(d, ()))
        if after is not None:
            keys = [k for k in keys if k > after]
        page = keys[:limit]
        return {"exposures": [state.exposure_view(d, a, state.exposures[d][a]) for d, a in page],
                "has_more": len(keys) > limit}

    # ---- plans (spec §10) -----------------------------------------------------------------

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

    def get_summary(self, _caller, _ids, _query):
        state = self.state
        day = state.highest
        count = overdue = exploited = risk = 0
        for deployment_id, held in state.exposures.items():
            for advisory_id, exposure in held.items():
                count += 1
                overdue += day > exposure["fix_by"]
                exploited += state.advisories[advisory_id]["exploited_day"] is not None
                risk += state.weight_of(deployment_id, advisory_id, exposure, day)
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
        return 204, None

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
        return state

    def export(self) -> dict:
        """GET /_test/export: a sealed copy of the whole state."""
        doc = self.state.to_doc()
        return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION, "state": doc,
                "checksum": checksum(doc)}

    def import_(self, body: bytes):
        """POST /_test/import: restore an exported document, or 422 changing nothing."""
        try:
            parsed = V.parse_json(body)
            V.fields(parsed, ("format", "version", "state", "checksum"), where="the document")
            if parsed["format"] != EXPORT_FORMAT or parsed["version"] != EXPORT_VERSION:
                raise V.Invalid("not a document this service exported")
            if not isinstance(parsed["state"], dict) or \
                    parsed["checksum"] != checksum(parsed["state"]):
                raise V.Invalid("the document's checksum does not match")
            fresh = State.from_doc(parsed["state"])
        except V.Invalid as error:
            raise ApiError(422, "validation_failed", str(error)) from None
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ApiError(422, "validation_failed", "not a document this service exported") \
                from None
        self.storage.replace(fresh.to_doc())
        self.state = fresh
        return 204, None
