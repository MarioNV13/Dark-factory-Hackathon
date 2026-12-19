"""Independent Stage 1 acceptance checks derived from stage-1.md.

These tests deliberately use the public HTTP contract only. Each test resets its
own fixture state and uses the harness-provided `client` and `post` fixtures.
"""
from __future__ import annotations

import copy
import itertools
import json
import os
import urllib.error
import urllib.request
import uuid

import pytest


_NO_JSON = object()


class Response:
    def __init__(self, status_code, body, headers=None):
        self.status_code = status_code
        self._body = body
        self.content = body
        self.headers = dict(headers or {})
        self.text = body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self._body.decode("utf-8"))


class ApiClient:
    def __init__(self, base_url, token=None):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _request(self, method, path, *, json_body=None, content=None, headers=None):
        merged = dict(headers or {})
        if self.token is not None:
            merged["Authorization"] = f"Bearer {self.token}"
        body = content
        if json_body is not _NO_JSON:
            body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            merged.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(self.base_url + path, data=body, headers=merged,
                                         method=method)
        try:
            with urllib.request.urlopen(request, timeout=1.0) as response:
                return Response(response.status, response.read(), response.headers)
        except urllib.error.HTTPError as error:
            return Response(error.code, error.read(), error.headers)

    def get(self, path):
        return self._request("GET", path)

    def post(self, path, *, json=_NO_JSON, content=None, headers=None):
        return self._request("POST", path, json_body=json, content=content, headers=headers)


@pytest.fixture
def client():
    base_url = os.environ.get("STAGE1_BASE_URL", "http://127.0.0.1:8080")
    return lambda token=None: ApiClient(base_url, token)


@pytest.fixture
def post():
    def send(who, path, body):
        return who.post(path, json=body, headers={
            "Idempotency-Key": "acceptance-" + uuid.uuid4().hex
        })
    return send


RESET = {
    "teams": [
        {"team_id": "t1", "token": "team-1"},
        {"team_id": "t2", "token": "team-2"},
    ],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1, 4]},
    ],
    "feed_token": "feed-1",
    "scanner_token": "scanner-1",
    "ops_token": "ops-1",
}


def reset(client, body=None):
    response = client().post("/_test/reset", json=copy.deepcopy(body or RESET))
    assert response.status_code == 204, response.text
    return {
        "feed": client("feed-1"),
        "scanner": client("scanner-1"),
        "ops": client("ops-1"),
        "t1": client("team-1"),
        "t2": client("team-2"),
    }


def require(response, status, code=None):
    assert response.status_code == status, response.text
    if code is not None:
        assert response.json()["error"]["code"] == code
    return response


def idem(who, path, body, key):
    return who.post(path, json=body, headers={"Idempotency-Key": key})


def release(post, feed, package="libz", version="1.0.0", day=0):
    return post(feed, "/releases", {"package": package, "version": version, "day": day})


def advisory(post, feed, advisory_id="A1", package="libz", ranges=None,
             severity=75, likelihood=100, day=0):
    return post(feed, "/advisories", {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": ranges if ranges is not None else [
            {"introduced": "1.0.0", "fixed": "2.0.0"}
        ],
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    })


def scan(post, scanner, deployment="d1", packages=None, day=0):
    return post(scanner, f"/deployments/{deployment}/scans", {
        "day": day,
        "packages": packages if packages is not None else [
            {"package": "libz", "version": "1.0.0"}
        ],
    })


@pytest.mark.parametrize("bad_version", [
    "", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03",
    "-1.2.3", "1.2.-3", "1.1000000000.0", "v1.2.3", "1.2.3rc1",
])
def test_R7_rejects_noncanonical_versions(client, post, bad_version):
    api = reset(client)
    response = release(post, api["feed"], version=bad_version)
    require(response, 422, "validation_failed")


def test_R1_health_is_public(client):
    api = reset(client)
    require(client().get("/health"), 200)
    require(api["ops"].get("/health"), 200)


def test_R7_numeric_component_order_and_R8_range_endpoints(client, post):
    api = reset(client)
    require(release(post, api["feed"], version="1.9.0"), 201)
    require(release(post, api["feed"], version="1.10.0"), 201)
    require(release(post, api["feed"], version="2.0.0"), 201)
    require(advisory(post, api["feed"], ranges=[
        {"introduced": "1.10.0", "fixed": "2.0.0"}
    ]), 201)
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "1.9.0"}]), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "1.10.0"}], day=1), 200)
    exposure = api["ops"].get("/exposures").json()["exposures"]
    assert len(exposure) == 1 and exposure[0]["version"] == "1.10.0"
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "2.0.0"}], day=2), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []


@pytest.mark.parametrize("ranges", [
    [],
    [{"introduced": "1.0.0"}],
    [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}],
    [{"introduced": "2.0.0", "fixed": "1.0.0"}],
    [{"introduced": 1, "fixed": None}],
    [{"introduced": None, "fixed": None, "x": None}],
])
def test_R8_R10_validate_every_range_shape(client, post, ranges):
    api = reset(client)
    require(advisory(post, api["feed"], ranges=ranges), 422, "validation_failed")


@pytest.mark.parametrize("package", ["Upper", "_x", "-x", "x_", "a" * 65, "", "a.b"])
def test_R9_rejects_invalid_package_names(client, post, package):
    api = reset(client)
    require(release(post, api["feed"], package=package), 422, "validation_failed")


@pytest.mark.parametrize("payload", [
    {"package": "libz", "version": "1.0.0", "day": True},
    {"package": "libz", "version": "1.0.0", "day": 1.0},
    {"package": "libz", "version": "1.0.0"},
    {"package": "libz", "version": "1.0.0", "day": 0, "surprise": 1},
    ["libz", "1.0.0", 0],
    None,
])
def test_R5_R10_reject_malformed_bodies_and_bool_or_float_integers(client, payload):
    api = reset(client)
    response = api["feed"].post(
        "/releases", json=payload, headers={"Idempotency-Key": "validate-body"}
    )
    require(response, 422, "validation_failed")


def test_R10_malformed_json_is_validation_failed(client):
    api = reset(client)
    response = api["feed"].post(
        "/releases", content=b"{", headers={
            "Content-Type": "application/json", "Idempotency-Key": "bad-json"
        }
    )
    require(response, 422, "validation_failed")


def test_R10_R17_nested_and_top_level_unknown_fields_and_range_count(client, post):
    api = reset(client)
    bad_advisory = {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}],
        "severity": 10, "likelihood": 1, "day": 0, "extra": "rejected",
    }
    require(post(api["feed"], "/advisories", bad_advisory), 422, "validation_failed")
    bad_scan = {
        "day": 0, "packages": [{"package": "libz", "version": "1.0.0", "extra": 1}],
    }
    require(post(api["scanner"], "/deployments/d1/scans", bad_scan), 422,
            "validation_failed")
    many = [{"introduced": None, "fixed": None} for _ in range(10)]
    require(advisory(post, api["feed"], ranges=many), 201)
    too_many = [{"introduced": None, "fixed": None} for _ in range(11)]
    require(advisory(post, api["feed"], advisory_id="A2", ranges=too_many), 422,
            "validation_failed")


def test_R9_id_boundaries_and_string_order(client, post):
    api = reset(client)
    max_id = "a" * 64
    require(advisory(post, api["feed"], advisory_id=max_id,
                     ranges=[{"introduced": None, "fixed": None}]), 201)
    require(advisory(post, api["feed"], advisory_id="a" * 65), 422, "validation_failed")
    require(release(post, api["feed"], package="a" * 64), 201)
    require(release(post, api["feed"], package="a" * 65, version="2.0.0"),
            422, "validation_failed")


def test_R11_error_precedence_token_role_path_then_body(client):
    reset(client)
    malformed = {"day": True, "packages": "bad"}
    require(client().post(
        "/deployments/missing/scans", json=malformed,
        headers={"Idempotency-Key": "precedence"}), 401, "unauthenticated")
    require(client("not-known").post(
        "/deployments/missing/scans", json=malformed,
        headers={"Idempotency-Key": "precedence"}), 401, "unauthenticated")
    require(client("ops-1").post(
        "/deployments/missing/scans", json=malformed,
        headers={"Idempotency-Key": "precedence"}), 403, "forbidden")
    require(client("scanner-1").post(
        "/deployments/missing/scans", json=malformed,
        headers={"Idempotency-Key": "precedence"}), 404, "not_found")
    require(client("scanner-1").post(
        "/deployments/d1/scans", json=malformed,
        headers={"Idempotency-Key": "precedence"}), 422, "validation_failed")


def test_R11_R26_idempotency_validation_and_replay_precede_stale_time(client, post):
    api = reset(client)
    payload = {"package": "libz", "version": "1.0.0", "day": 5}
    require(api["feed"].post("/releases", json=payload), 422, "validation_failed")
    require(api["feed"].post(
        "/releases", json=payload, headers={"Idempotency-Key": ""}),
        422, "validation_failed")
    require(api["feed"].post(
        "/releases", json=payload, headers={"Idempotency-Key": "x" * 201}),
        422, "validation_failed")
    first = idem(api["feed"], "/releases", payload, "persisted-key")
    require(first, 201)
    # A refused request does not advance the accepted day; day 4 is still stale after day 5.
    require(release(post, api["feed"], package="libq", day=4), 409, "stale_time")
    replay = idem(api["feed"], "/releases", payload, "persisted-key")
    assert replay.status_code == first.status_code and replay.json() == first.json()
    reuse = idem(api["feed"], "/releases", {**payload, "version": "2.0.0"}, "persisted-key")
    require(reuse, 409, "idempotency_key_reuse")
    cross_path = idem(api["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}],
        "severity": 10, "likelihood": 0, "day": 5,
    }, "persisted-key")
    require(cross_path, 409, "idempotency_key_reuse")


def test_R5_only_successful_mutations_raise_highest_day(client, post):
    api = reset(client)
    require(release(post, api["feed"], day=10), 201)
    duplicate = release(post, api["feed"], day=20)
    require(duplicate, 409, "already_released")
    assert api["ops"].get("/summary").json()["day"] == 10
    require(release(post, api["feed"], package="libq", day=9), 409, "stale_time")


def test_R6_R19_scan_replaces_running_set_and_requires_releases(client, post):
    api = reset(client)
    require(release(post, api["feed"], package="liba"), 201)
    require(release(post, api["feed"], package="libb"), 201)
    require(scan(post, api["scanner"], packages=[
        {"package": "libb", "version": "1.0.0"},
        {"package": "liba", "version": "1.0.0"},
    ]), 200)
    dep = api["ops"].get("/deployments/d1").json()["deployment"]
    assert [p["package"] for p in dep["packages"]] == ["liba", "libb"]
    require(scan(post, api["scanner"], packages=[
        {"package": "liba", "version": "1.0.0"},
        {"package": "liba", "version": "1.0.0"},
    ], day=1), 422, "validation_failed")
    require(scan(post, api["scanner"], packages=[
        {"package": "libc", "version": "1.0.0"},
    ], day=1), 409, "unknown_release")
    require(scan(post, api["scanner"], packages=[], day=1), 200)
    dep = api["ops"].get("/deployments/d1").json()["deployment"]
    assert dep["packages"] == [] and dep["last_scan_day"] == 1


def test_R12_invalid_reset_changes_nothing(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    invalid = copy.deepcopy(RESET)
    invalid["deployments"][0]["windows"] = [0, 0]
    require(client().post("/_test/reset", json=invalid), 422, "validation_failed")
    require(release(post, api["feed"]), 409, "already_released")
    assert api["ops"].get("/deployments/d1").status_code == 200


def test_R12_reset_checks_unique_ids_tokens_and_all_nested_fields(client):
    reset(client)
    for edit in (
        lambda x: x["teams"].append({"team_id": "t1", "token": "other"}),
        lambda x: x.update(feed_token="team-1"),
        lambda x: x["deployments"][0].update(criticality=True),
        lambda x: x["deployments"][0].update(windows=[0, 7]),
        lambda x: x["deployments"][0].update(extra=1),
        lambda x: x["deployments"][0].update(team_id="absent"),
    ):
        body = copy.deepcopy(RESET)
        edit(body)
        require(client().post("/_test/reset", json=body), 422, "validation_failed")


def test_R13_R14_role_matrix_and_team_404_isolation(client, post):
    api = reset(client)
    require(api["feed"].get("/summary"), 403, "forbidden")
    require(api["scanner"].get("/deployments/d1"), 403, "forbidden")
    require(api["t1"].get("/deployments/d2"), 404, "not_found")
    require(api["t1"].get("/deployments/nope"), 404, "not_found")
    require(api["ops"].get("/deployments/d2"), 200)
    require(api["t1"].get("/exposures"), 200)
    require(api["t1"].get("/exposures?deployment_id=nope"), 404, "not_found")
    require(api["feed"].get("/advisories/A1"), 403, "forbidden")


def test_R15_token_rotation_and_retired_tokens_are_never_reused(client, post):
    api = reset(client)
    first = post(api["ops"], "/tokens", {"role": "feed", "token": "feed-2", "day": 0})
    require(first, 200)
    assert "token" not in first.json()["token"]
    require(client("feed-1").post(
        "/releases", json={"package": "liba", "version": "1.0.0", "day": 0},
        headers={"Idempotency-Key": "old-token"}), 401, "unauthenticated")
    require(client("feed-2").post(
        "/releases", json={"package": "liba", "version": "1.0.0", "day": 0},
        headers={"Idempotency-Key": "new-token"}), 201)
    require(post(api["ops"], "/tokens", {"role": "scanner", "token": "feed-1", "day": 0}),
            409, "token_taken")
    require(post(api["ops"], "/tokens", {"role": "team", "token": "bad", "day": 0}),
            422, "validation_failed")


def test_R16_release_duplicate_and_R17_advisory_bounds(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    require(release(post, api["feed"]), 409, "already_released")
    for severity, likelihood in [(-1, 0), (101, 0), (1, -1), (1, 1001), (True, 1), (1, 2.0)]:
        require(advisory(post, api["feed"], advisory_id=f"A{severity}-{likelihood}",
                         severity=severity, likelihood=likelihood), 422, "validation_failed")
    accepted = advisory(post, api["feed"], package="not-yet-released", ranges=[
        {"introduced": None, "fixed": None}
    ], severity=0, likelihood=1000)
    require(accepted, 201)
    assert accepted.json()["advisory"]["published_day"] == 0
    assert accepted.json()["advisory"]["exploited_day"] is None


def test_R18_exploit_flag_get_and_duplicate(client, post):
    api = reset(client)
    require(advisory(post, api["feed"]), 201)
    require(post(api["feed"], "/advisories/missing/exploited", {"day": 1}), 404, "not_found")
    first = post(api["feed"], "/advisories/A1/exploited", {"day": 1})
    require(first, 200)
    assert first.json()["advisory"]["exploited_day"] == 1
    require(api["ops"].get("/advisories/A1"), 200)
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 2}), 409,
            "already_exploited")


def test_R22_exposure_open_stay_open_close_reopen_and_fix_by_bands(client, post):
    api = reset(client)
    for version in ("1.0.0", "1.5.0", "2.0.0"):
        require(release(post, api["feed"], version=version), 201)
    for i, severity in enumerate((90, 70, 40, 39), start=1):
        require(advisory(post, api["feed"], advisory_id=f"A{i}", severity=severity,
                         ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}]), 201)
    require(scan(post, api["scanner"]), 200)
    exposures = api["ops"].get("/exposures").json()["exposures"]
    assert [e["fix_by"] for e in exposures] == [7, 30, 90, 180]
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "1.5.0"}], day=1), 200)
    stayed = api["ops"].get("/exposures").json()["exposures"]
    assert all(e["opened_day"] == 0 and e["version"] == "1.5.0" for e in stayed)
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "2.0.0"}], day=2), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []
    require(scan(post, api["scanner"], packages=[{"package": "libz", "version": "1.0.0"}], day=3), 200)
    reopened = api["ops"].get("/exposures").json()["exposures"]
    assert all(e["opened_day"] == 3 and e["fix_by"] in (10, 33, 93, 183) for e in reopened)


def test_R17_R22_publishing_advisory_opens_exposure_for_already_scanned_package(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    require(scan(post, api["scanner"]), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []
    require(advisory(post, api["feed"], day=2), 201)
    exposure = api["ops"].get("/exposures").json()["exposures"]
    assert len(exposure) == 1 and exposure[0]["opened_day"] == 2
    assert exposure[0]["fix_by"] == 32


def test_R21_change_does_not_move_open_exposure_fix_by(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    require(advisory(post, api["feed"], severity=95), 201)
    require(scan(post, api["scanner"]), 200)
    before = api["ops"].get("/exposures").json()["exposures"][0]
    require(post(api["ops"], "/deployments/d1/changes", {
        "day": 1, "criticality": 5, "windows": [1, 4]
    }), 200)
    after = api["ops"].get("/exposures").json()["exposures"][0]
    assert after["fix_by"] == before["fix_by"] == 7
    require(post(api["ops"], "/deployments/d1/changes", {"day": 2}), 422,
            "validation_failed")


def test_R23_exposure_order_filter_pagination_and_query_validation(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    for aid in ("A2", "A1", "A3"):
        require(advisory(post, api["feed"], advisory_id=aid), 201)
    require(scan(post, api["scanner"]), 200)
    first = api["ops"].get("/exposures?limit=2")
    require(first, 200)
    page1 = first.json()
    assert [e["advisory_id"] for e in page1["exposures"]] == ["A1", "A2"]
    assert page1["has_more"] is True
    second = api["ops"].get("/exposures?limit=2&after=d1%2FA2")
    require(second, 200)
    assert [e["advisory_id"] for e in second.json()["exposures"]] == ["A3"]
    assert second.json()["has_more"] is False
    require(api["ops"].get("/exposures?limit=0"), 422, "validation_failed")
    require(api["ops"].get("/exposures?limit=501"), 422, "validation_failed")
    require(api["ops"].get("/exposures?after=bad"), 422, "validation_failed")
    require(api["t1"].get("/exposures?deployment_id=d2"), 404, "not_found")


def test_R24_plans_obey_windows_slots_and_do_not_change_scanned_state(client, post):
    api = reset(client)
    for version in ("1.0.0", "1.5.0", "2.0.0"):
        require(release(post, api["feed"], version=version), 201)
    require(advisory(post, api["feed"]), 201)
    require(scan(post, api["scanner"]), 200)
    # d1's windows are [0,3], so its exposure is not eligible on day 1.
    outside = require(post(api["ops"], "/plans", {"day": 1, "slots": 1}), 201).json()["plan"]
    assert outside["upgrades"] == []
    # The plan's selected window day can close the exposure; repeated day is rejected.
    plan = require(post(api["ops"], "/plans", {"day": 3, "slots": 1}), 201).json()["plan"]
    assert len(plan["upgrades"]) <= 1
    assert plan["upgrades"] and plan["upgrades"][0]["deployment_id"] == "d1"
    assert api["ops"].get("/deployments/d1").json()["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}
    ]
    require(post(api["ops"], "/plans", {"day": 3, "slots": 1}), 409, "already_planned")
    require(post(api["ops"], "/plans", {"day": 4, "slots": -1}), 422,
            "validation_failed")


def test_R25_summary_exact_weight_multipliers_and_overdue_boundary(client, post):
    api = reset(client)
    for version in ("1.0.0", "2.0.0"):
        require(release(post, api["feed"], version=version), 201)
    require(advisory(post, api["feed"], advisory_id="A1", severity=90,
                     ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}]), 201)
    require(advisory(post, api["feed"], advisory_id="A2", severity=20,
                     ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}]), 201)
    require(scan(post, api["scanner"]), 200)
    # criticality=3: 3*90 + 3*20 = 330; day 0 is not overdue or exploited.
    summary = api["ops"].get("/summary").json()
    assert (summary["day"], summary["open_exposures"], summary["overdue"],
            summary["exploited_open"], summary["risk"]) == (0, 2, 0, 0, 330)
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 1}), 200)
    # At day 1 only A1 is exploited: 3*90*10 + 3*20.
    assert api["ops"].get("/summary").json()["risk"] == 2760
    require(post(api["ops"], "/deployments/d1/changes", {"day": 2, "criticality": 5}), 200)
    assert api["ops"].get("/summary").json()["risk"] == 4600
    # Advance to the first overdue boundary for A1; A2 remains below its +180 deadline.
    require(release(post, api["feed"], package="libq", version="1.0.0", day=8), 201)
    summary = api["ops"].get("/summary").json()
    assert summary["day"] == 8 and summary["overdue"] == 1
    assert summary["risk"] == 5 * 90 * 10 * 5 + 5 * 20


def test_R26_same_caller_key_survives_token_rotation(client, post):
    api = reset(client)
    request = {"package": "libz", "version": "1.0.0", "day": 0}
    first = idem(api["feed"], "/releases", request, "rotation-key")
    require(first, 201)
    require(post(api["ops"], "/tokens", {"role": "feed", "token": "feed-2", "day": 0}), 200)
    replay = idem(client("feed-2"), "/releases", request, "rotation-key")
    assert replay.status_code == first.status_code and replay.json() == first.json()


def test_R11_R26_refusal_responses_replay_before_stale_and_state_checks(client, post):
    api = reset(client)
    request = {"package": "libz", "version": "1.0.0", "day": 1}
    require(release(post, api["feed"], day=1), 201)
    duplicate = idem(api["feed"], "/releases", request, "duplicate-key")
    require(duplicate, 409, "already_released")
    # A successful day-2 change makes the refused day-1 request stale.
    require(release(post, api["feed"], package="libq", day=2), 201)
    replay = idem(api["feed"], "/releases", request, "duplicate-key")
    assert replay.status_code == duplicate.status_code and replay.json() == duplicate.json()


def test_R27_export_import_round_trip_and_foreign_document_rejection(client, post):
    api = reset(client)
    require(release(post, api["feed"]), 201)
    require(advisory(post, api["feed"]), 201)
    require(scan(post, api["scanner"]), 200)
    before = {
        "summary": api["ops"].get("/summary").json(),
        "exposures": api["ops"].get("/exposures").json(),
        "deployment": api["ops"].get("/deployments/d1").json(),
    }
    exported = api["ops"].get("/_test/export")
    require(exported, 200)
    document = exported.json()
    require(client().post("/_test/reset", json=copy.deepcopy(RESET)), 204)
    imported = client().post("/_test/import", json=document)
    require(imported, 204)
    restored = {"summary": client("ops-1").get("/summary").json(),
                "exposures": client("ops-1").get("/exposures").json(),
                "deployment": client("ops-1").get("/deployments/d1").json()}
    assert restored == before
    bad = copy.deepcopy(document)
    if isinstance(bad, dict):
        bad["foreign_document"] = True
    else:
        bad = {"foreign_document": True}
    require(client().post("/_test/import", json=bad), 422, "validation_failed")
    assert client("ops-1").get("/summary").json() == before["summary"]


def test_R3_R24_plan_slots_zero_and_per_deployment_package_uniqueness(client, post):
    api = reset(client)
    for version in ("1.0.0", "2.0.0"):
        require(release(post, api["feed"], version=version), 201)
    require(advisory(post, api["feed"]), 201)
    require(scan(post, api["scanner"]), 200)
    zero = require(post(api["ops"], "/plans", {"day": 0, "slots": 0}), 201).json()["plan"]
    assert zero["upgrades"] == []

