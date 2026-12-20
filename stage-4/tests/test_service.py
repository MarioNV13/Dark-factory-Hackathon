"""Behaviour of the stage-1 API, from the spec."""
from __future__ import annotations

import json

import pytest

from conftest import FEED, OPS, SCANNER, Client, fleet_body

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


def release(api, version, day=0, package="libz"):
    return api.post("/releases", {"package": package, "version": version, "day": day}, FEED)


def scan(api, deployment, day, **running):
    return api.post(f"/deployments/{deployment}/scans", {"day": day, "packages": [
        {"package": p, "version": v} for p, v in sorted(running.items())]}, SCANNER)


def libz(api):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert release(api, version)[0] == 201
    assert api.post("/advisories", A1, FEED)[0] == 201
    assert scan(api, "d1", 0, libz="1.0.0")[0] == 200


# ---- health, reset, validation ----------------------------------------------------------

def test_health(api):
    assert api.call("GET", "/health") == (200, {"status": "ok"})


@pytest.mark.parametrize("change", [
    {"ops_token": ""}, {"ops_token": "feed-token"}, {"extra": 1},
    {"deployments": [{"deployment_id": "d1", "team_id": "zz", "criticality": 1,
                      "windows": [0]}]},
    {"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6,
                      "windows": [0]}]},
    {"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1,
                      "windows": [0, 0]}]},
    {"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1,
                      "windows": []}]},
    {"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True,
                      "windows": [1]}]},
])
def test_invalid_reset_changes_nothing(api, change):
    assert api.call("POST", "/_test/reset", {**fleet_body(), **change})[0] == 422
    assert api.get("/deployments/d1", OPS)[0] == 200


@pytest.mark.parametrize("version", ["01.0.0", "1.2", "1.2.3-rc1", "1000000000.0.0", " 1.0.0",
                                     "1.0.0\n", 100, None])
def test_bad_versions(api, version):
    status, body = release(api, version)
    assert status == 422 and body["error"]["code"] == "validation_failed"


@pytest.mark.parametrize("day", [-1, 1.0, True, "1", None])
def test_bad_days(api, day):
    assert release(api, "1.0.0", day=day)[0] == 422


def test_malformed_and_extra_fields(api):
    assert api.call("POST", "/releases", token=FEED, raw=b"{")[0] == 422
    assert api.call("POST", "/releases", token=FEED, raw=b"[]")[0] == 422
    assert api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0, "x": 1},
                    FEED)[0] == 422
    bad = {**A1, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "x": None}]}
    assert api.post("/advisories", bad, FEED)[0] == 422
    bad = {**A1, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]}
    assert api.post("/advisories", bad, FEED)[0] == 422
    assert api.post("/advisories", {**A1, "ranges": [A1["ranges"][0]] * 11}, FEED)[0] == 422
    assert api.post("/advisories", {**A1, "severity": 101}, FEED)[0] == 422
    assert api.post("/advisories", {**A1, "likelihood": 1001}, FEED)[0] == 422
    assert api.post("/advisories", {**A1, "package": "Libz"}, FEED)[0] == 422


# ---- callers ----------------------------------------------------------------------------

def test_auth_and_roles(api):
    assert api.get("/summary", None)[0] == 401
    assert api.get("/summary", "nope")[0] == 401
    assert api.call("GET", "/summary", token=None)[0] == 401
    assert api.get("/summary", FEED)[1]["error"]["code"] == "forbidden"
    assert api.get("/summary", "tok-t1")[0] == 403
    assert release(api, "1.0.0")[0] == 201
    assert api.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0},
                    SCANNER)[0] == 403
    assert api.get("/deployments/d1", "tok-t1")[0] == 200
    assert api.get("/deployments/d1", "tok-t2")[0] == 404
    assert api.get("/deployments/zz", OPS)[0] == 404
    assert api.get("/deployments/d1", FEED)[0] == 403


def test_precedence(api):
    # 401 before 403 before 404 before 422
    assert api.post("/deployments/zz/scans", {"bad": 1}, "nope")[0] == 401
    assert api.post("/deployments/zz/scans", {"bad": 1}, FEED)[0] == 403
    assert api.post("/deployments/zz/scans", {"bad": 1}, SCANNER)[0] == 404
    assert api.post("/deployments/d1/scans", {"bad": 1}, SCANNER)[0] == 422
    assert api.post("/deployments/d1/scans", {"day": 0, "packages": []}, SCANNER, key=None)[0] \
        == 422
    assert api.post("/deployments/d1/scans", {"day": 0, "packages": []}, SCANNER,
                    key="x" * 201)[0] == 422
    # repeated key before stale_time; stale_time before state
    assert release(api, "1.0.0", day=5)[0] == 201
    status, body = api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1},
                            FEED)
    assert (status, body["error"]["code"]) == (409, "stale_time")


def test_tokens(api):
    status, body = api.post("/tokens", {"role": "feed", "token": "feed-2", "day": 0}, OPS)
    assert (status, body) == (200, {"token": {"role": "feed", "day": 0}})
    assert release(api, "1.0.0")[0] == 401
    assert api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                    "feed-2")[0] == 201
    assert api.post("/tokens", {"role": "scanner", "token": FEED, "day": 0}, OPS)[1][
        "error"]["code"] == "token_taken"
    assert api.post("/tokens", {"role": "scanner", "token": "tok-t1", "day": 0}, OPS)[0] == 409
    assert api.post("/tokens", {"team_id": "t9", "token": "new", "day": 0}, OPS)[0] == 404
    assert api.post("/tokens", {"role": "ops", "token": "new", "day": 0}, OPS)[0] == 422
    assert api.post("/tokens", {"role": "feed", "team_id": "t1", "token": "n", "day": 0},
                    OPS)[0] == 422
    assert api.post("/tokens", {"token": "n", "day": 0}, OPS)[0] == 422
    status, body = api.post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 1}, OPS)
    assert (status, body) == (200, {"token": {"team_id": "t1", "day": 1}})
    assert api.get("/deployments/d1", "tok-t1")[0] == 401
    assert api.get("/deployments/d1", "t1-new")[0] == 200


# ---- exposures --------------------------------------------------------------------------

def test_exposure_lifecycle(api):
    libz(api)
    status, listed = api.get("/exposures", OPS)
    assert status == 200 and listed["has_more"] is False
    assert listed["exposures"] == [{"deployment_id": "d1", "advisory_id": "A1",
                                    "ecosystem": "plain", "package": "libz", "version": "1.0.0", "via": ["libz"], "opened_day": 0,
                                    "fix_by": 30, "exploited": False, "overdue": False,
                                    "accepted_until": None}]
    # another vulnerable version keeps the exposure, with its days
    assert scan(api, "d1", 3, libz="1.1.0")[0] == 200
    row = api.get("/exposures", OPS)[1]["exposures"][0]
    assert (row["version"], row["opened_day"], row["fix_by"]) == ("1.1.0", 0, 30)
    # closing and reopening makes a new exposure
    assert scan(api, "d1", 4, libz="1.2.0")[0] == 200
    assert api.get("/exposures", OPS)[1]["exposures"] == []
    assert scan(api, "d1", 6, libz="1.0.0")[0] == 200
    row = api.get("/exposures", OPS)[1]["exposures"][0]
    assert (row["opened_day"], row["fix_by"]) == (6, 36)
    assert scan(api, "d1", 37, libz="1.0.0")[0] == 200
    assert api.get("/exposures", OPS)[1]["exposures"][0]["overdue"] is True
    summary = api.get("/summary", OPS)[1]
    assert summary == {"day": 37, "open_exposures": 1, "overdue": 1, "exploited_open": 0,
                       "risk": 3 * 75 * 5}
    assert api.post("/advisories/A1/exploited", {"day": 37}, FEED)[0] == 200
    assert api.get("/summary", OPS)[1]["risk"] == 3 * 75 * 50
    assert api.post("/advisories/A1/exploited", {"day": 37}, FEED)[1]["error"]["code"] == \
        "already_exploited"
    assert api.post("/advisories/A9/exploited", {"day": 37}, FEED)[0] == 404


@pytest.mark.parametrize("severity,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90),
                                           (40, 90), (39, 180), (0, 180)])
def test_fix_by_bands(api, severity, days):
    assert release(api, "1.0.0")[0] == 201
    assert scan(api, "d1", 2, libz="1.0.0")[0] == 200
    assert api.post("/advisories", {**A1, "severity": severity, "day": 3}, FEED)[0] == 201
    assert api.get("/exposures", OPS)[1]["exposures"][0]["fix_by"] == 3 + days


def test_exposure_pages_and_scoping(api):
    for version in ("1.0.0", "1.2.0"):
        release(api, version)
    for number in range(5):
        api.post("/advisories", {**A1, "advisory_id": f"A{number}"}, FEED)
    for deployment in ("d1", "d2", "d3"):
        scan(api, deployment, 0, libz="1.0.0")
    rows = api.get("/exposures", OPS)[1]["exposures"]
    keys = [(r["deployment_id"], r["advisory_id"]) for r in rows]
    assert keys == sorted(keys) and len(keys) == 15
    page = api.get("/exposures", OPS, "limit=4&after=d1/A3")[1]
    assert [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]] == \
        [("d1", "A4"), ("d2", "A0"), ("d2", "A1"), ("d2", "A2")]
    assert page["has_more"] is True
    assert api.get("/exposures", OPS, "after=d3/A4")[1] == {"exposures": [], "has_more": False}
    team = api.get("/exposures", "tok-t1")[1]["exposures"]
    assert {r["deployment_id"] for r in team} == {"d1", "d3"}
    assert api.get("/exposures", "tok-t1", "deployment_id=d2")[0] == 404
    assert api.get("/exposures", OPS, "deployment_id=zz")[0] == 404
    for query in ("limit=0", "limit=501", "limit=x", "limit=", "after=d1", "after=d1/A1/x",
                  "after=/A1"):
        assert api.get("/exposures", OPS, query)[0] == 422, query
    assert len(api.get("/exposures", OPS, "limit=500")[1]["exposures"]) == 15


def test_scan_rules(api):
    release(api, "1.0.0")
    assert api.post("/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]},
        SCANNER)[0] == 422
    assert scan(api, "d1", 0, libz="9.9.9")[1]["error"]["code"] == "unknown_release"
    assert api.get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"] is None
    release(api, "1.0.0", package="abc")
    deployment = scan(api, "d1", 1, libz="1.0.0", abc="1.0.0")[1]["deployment"]
    assert [p["package"] for p in deployment["packages"]] == ["abc", "libz"]
    assert deployment["last_scan_day"] == 1
    assert scan(api, "d1", 2)[1]["deployment"]["packages"] == []


def test_changes(api):
    libz(api)
    status, body = api.post("/deployments/d1/changes", {"day": 2, "criticality": 5,
                                                        "windows": [4, 1]}, OPS)
    assert status == 200 and body["deployment"]["windows"] == [4, 1]
    assert body["deployment"]["criticality"] == 5
    assert api.get("/summary", OPS)[1]["risk"] == 5 * 75
    assert api.post("/deployments/d1/changes", {"day": 2}, OPS)[0] == 422
    assert api.get("/exposures", OPS)[1]["exposures"][0]["fix_by"] == 30


# ---- plans ------------------------------------------------------------------------------

@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_plan_closes_and_obeys_rules(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    libz(api)
    status, body = api.post("/plans", {"day": 0, "slots": 1}, OPS)
    assert status == 201
    want = "1.2.0"
    assert body["plan"] == {"day": 0, "slots": 1, "upgrades": [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": want}]}
    assert api.post("/plans", {"day": 0, "slots": 1}, OPS)[1]["error"]["code"] == \
        "already_planned"
    assert api.post("/plans", {"day": 1, "slots": 1001}, OPS)[0] == 422
    # d1 is outside its window on day 1: nothing to do
    assert api.post("/plans", {"day": 1, "slots": 5}, OPS)[1]["plan"]["upgrades"] == []


def test_optimized_closes_every_advisory_at_once(api):
    for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        release(api, version)
    api.post("/advisories", A1, FEED)
    api.post("/advisories", {**A1, "advisory_id": "A2",
                             "ranges": [{"introduced": None, "fixed": "1.3.0"}]}, FEED)
    scan(api, "d1", 0, libz="1.0.0")
    upgrades = api.post("/plans", {"day": 0, "slots": 3}, OPS)[1]["plan"]["upgrades"]
    assert upgrades == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                         "version": "1.3.0"}]


def test_plan_uses_spare_slots_only_after_closers(api):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        release(api, version)
    release(api, "2.0.0", package="abc")
    release(api, "2.1.0", package="abc")
    api.post("/advisories", A1, FEED)
    scan(api, "d1", 0, libz="1.0.0", abc="2.0.0")
    scan(api, "d2", 0, libz="1.0.0")
    upgrades = api.post("/plans", {"day": 0, "slots": 2}, OPS)[1]["plan"]["upgrades"]
    # both close A1; abc, which closes nothing, waits for a spare slot
    assert sorted((u["deployment_id"], u["package"]) for u in upgrades) == [("d1", "libz"),
                                                                             ("d2", "libz")]
    upgrades = api.post("/plans", {"day": 7, "slots": 5}, OPS)[1]["plan"]["upgrades"]
    assert {(u["deployment_id"], u["package"], u["version"]) for u in upgrades} == {
        ("d1", "libz", "1.2.0"), ("d2", "libz", "1.2.0"), ("d1", "abc", "2.1.0")}


# ---- retries, restart, transfer -------------------------------------------------------

def test_repeated_keys(api):
    body = {"package": "libz", "version": "1.0.0", "day": 3}
    first = api.post("/releases", body, FEED, key="r1")
    assert first[0] == 201
    assert api.post("/releases", body, FEED, key="r1") == first
    assert api.post("/releases", {**body, "version": "1.1.0"}, FEED, key="r1")[1]["error"][
        "code"] == "idempotency_key_reuse"
    assert api.post("/advisories", A1, FEED, key="r1")[0] == 409
    # a refusal is repeated too, even once the day has moved on
    refused = api.post("/releases", body, FEED, key="r2")
    assert refused[1]["error"]["code"] == "already_released"
    assert release(api, "2.0.0", day=9)[0] == 201
    assert api.post("/releases", body, FEED, key="r2") == refused
    # keys belong to the caller, not its token
    api.post("/tokens", {"role": "feed", "token": "feed-2", "day": 9}, OPS)
    assert api.post("/releases", body, "feed-2", key="r1") == first
    # another caller's key space is separate
    assert api.post("/plans", {"day": 9, "slots": 1}, OPS, key="r1")[0] == 201
    api.restart()
    assert api.post("/releases", body, "feed-2", key="r1") == first
    assert api.post("/releases", body, "feed-2", key="r2") == refused


def test_state_survives_restart(api):
    libz(api)
    api.post("/advisories/A1/exploited", {"day": 2}, FEED)
    plan = api.post("/plans", {"day": 7, "slots": 3}, OPS, key="p")
    before = (api.get("/exposures", OPS), api.get("/summary", OPS),
              api.get("/deployments/d1", OPS), api.get("/advisories/A1", OPS))
    api.restart()
    after = (api.get("/exposures", OPS), api.get("/summary", OPS),
             api.get("/deployments/d1", OPS), api.get("/advisories/A1", OPS))
    assert before == after
    assert api.post("/plans", {"day": 7, "slots": 3}, OPS, key="p") == plan
    assert api.post("/plans", {"day": 7, "slots": 3}, OPS)[0] == 409


def test_export_import_round_trip(api, tmp_path):
    libz(api)
    api.post("/tokens", {"role": "feed", "token": "feed-2", "day": 1}, OPS)
    first = api.post("/plans", {"day": 1, "slots": 2}, OPS, key="p")
    status, doc = api.call("GET", "/_test/export")
    assert status == 200
    other = Client(tmp_path / "other")
    assert other.call("POST", "/_test/import", doc)[0] == 204
    assert other.get("/exposures", OPS) == api.get("/exposures", OPS)
    assert other.get("/summary", OPS) == api.get("/summary", OPS)
    assert other.post("/plans", {"day": 1, "slots": 2}, OPS, key="p") == first
    assert other.post("/tokens", {"role": "scanner", "token": FEED, "day": 1}, OPS)[0] == 409
    assert release(other, "3.0.0", day=1)[0] == 401
    other.restart()
    assert other.get("/summary", OPS) == api.get("/summary", OPS)
    # foreign or altered documents change nothing
    altered = json.loads(json.dumps(doc))
    altered["state"]["highest"] = 99
    for bad in ({}, {"teams": []}, altered, [], {**doc, "extra": 1}):
        assert other.call("POST", "/_test/import", bad)[0] == 422
    assert other.call("POST", "/_test/import", raw=b"nope")[0] == 422
    assert other.get("/summary", OPS) == api.get("/summary", OPS)
