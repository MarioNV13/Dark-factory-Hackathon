"""Stage 2: ecosystems, versions, shared slots, yanks, freezes, stage-1 import, dashboard."""
from __future__ import annotations

import importlib
import importlib.util
import json
import pathlib
import sys

import pytest

from app import validation as V
from conftest import FEED, OPS, SCANNER, Client, fleet_body

ORDERED = {   # each list strictly oldest to newest; in wren a numeric identifier is newer
    "plain": ["0.0.0", "0.0.1", "1.9.0", "1.10.0", "999999999.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2",
             "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1", "1.0.0", "1.0.1-0", "1.0.1"],
    "heron": ["0!1.0.dev0", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1",
              "1.0.1", "1.1", "9.9.9.9.9", "1!0.1"],
    "crane": ["1.0~rc1", "1.0~rc1-1", "1.0", "1.0-1", "1.0a", "1.0.1", "1.0+dfsg1", "1.2",
              "1.10", "2:0.1"],
}
SAME = [("wren", "1.0.0+a", "1.0.0+b.7"), ("heron", "2", "0!2.0.0.0.0"), ("heron", "1.0a1", "1a1"),
        ("crane", "1.02", "1.2"), ("crane", "1.2", "0:1.2-0"), ("crane", "1.0-00", "1.0")]
INVALID = [("plain", "1.0"), ("plain", "01.0.0"), ("wren", "1.0.0-01"), ("wren", "1.0.0-"),
           ("wren", "1.0.0+"), ("wren", "1.0.0-a..b"), ("heron", "1.0.0.0.0.0"),
           ("heron", "1.0a1.post1"), ("heron", "1.0-1"), ("heron", "01.0"),
           ("crane", "a1.0"), ("crane", "1.0-1-2"), ("crane", "1234567890"), ("crane", "01:1.0"),
           ("crane", "1.0-"), ("wren", "1." + "0" * 70 + ".0"), ("heron", "1.0é"),
           ("plain", "1.0.0 ")]


@pytest.mark.parametrize("eco", sorted(ORDERED))
def test_versions_order(eco):
    keys = [V.vkey(eco, v) for v in ORDERED[eco]]
    assert all(a < b for a, b in zip(keys, keys[1:])), ORDERED[eco]


@pytest.mark.parametrize("eco,a,b", SAME)
def test_same_versions(eco, a, b):
    assert V.vkey(eco, a) == V.vkey(eco, b)


@pytest.mark.parametrize("eco,text", INVALID)
def test_invalid_versions(eco, text):
    with pytest.raises(V.Invalid):
        V.version(eco, text)


def release(api, eco, package, version, day=0):
    return api.post("/releases", {"ecosystem": eco, "package": package, "version": version,
                                  "day": day}, FEED)


def scan(api, deployment, day, *running):
    return api.post(f"/deployments/{deployment}/scans", {"day": day, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]}, SCANNER)


def advise(api, advisory_id, eco, package, fixed, introduced=None, day=0, severity=50):
    return api.post("/advisories", {"advisory_id": advisory_id, "ecosystem": eco,
                                    "package": package,
                                    "ranges": [{"introduced": introduced, "fixed": fixed}],
                                    "severity": severity, "likelihood": 10, "day": day}, FEED)


def test_records_carry_ecosystems_and_spellings(api):
    status, body = api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
    assert (status, body) == (201, {"release": {"ecosystem": "plain", "package": "libz",
                                                "version": "1.0.0", "day": 0,
                                                "requires": []}})
    assert release(api, "heron", "libz", "2.0")[0] == 201
    assert release(api, "heron", "libz", "2.0.0")[1]["error"]["code"] == "already_released"
    assert release(api, "pip", "libz", "1.0")[0] == 422
    assert api.post("/releases", {"ecosystem": None, "package": "libz", "version": "1.0.0",
                                  "day": 0}, FEED)[0] == 422
    assert release(api, "crane", "abc", "1.0-1")[0] == 201
    deployment = scan(api, "d1", 0, ("plain", "libz", "1.0.0"), ("heron", "libz", "2.0.0.0"),
                      ("crane", "abc", "0:1.0-1"))[1]["deployment"]
    assert deployment["packages"] == [
        {"ecosystem": "crane", "package": "abc", "version": "0:1.0-1"},
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert scan(api, "d1", 0, ("heron", "libz", "2.0"), ("heron", "libz", "2.0"))[0] == 422
    assert scan(api, "d1", 0, ("heron", "libz", "2.1"))[1]["error"]["code"] == "unknown_release"
    status, body = advise(api, "A1", "heron", "libz", "2.0.1", introduced="2")
    assert status == 201 and body["advisory"]["ecosystem"] == "heron"
    assert body["advisory"]["ranges"] == [{"introduced": "2", "fixed": "2.0.1"}]
    assert advise(api, "A2", "heron", "libz", "2.0.0", introduced="2")[0] == 422
    row = api.get("/exposures", OPS)[1]["exposures"][0]
    assert (row["ecosystem"], row["package"], row["version"]) == ("heron", "libz", "2.0.0.0")
    assert api.get("/exposures", OPS, "ecosystem=plain")[1]["exposures"] == []
    assert len(api.get("/exposures", OPS, "ecosystem=heron")[1]["exposures"]) == 1
    for bad in ("ecosystem=", "ecosystem=pip", "ecosystem=Heron"):
        assert api.get("/exposures", OPS, bad)[0] == 422


def test_yanks(api):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert release(api, "wren", "libz", version)[0] == 201
    status, body = api.post("/yanks", {"ecosystem": "wren", "package": "libz",
                                       "version": "1.1.0+build.3", "day": 1}, FEED)
    assert (status, body) == (200, {"yank": {"ecosystem": "wren", "package": "libz",
                                             "version": "1.1.0", "day": 1}})
    assert api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0",
                               "day": 1}, FEED)[1]["error"]["code"] == "already_yanked"
    assert api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.3.0",
                               "day": 1}, FEED)[1]["error"]["code"] == "unknown_release"
    assert api.post("/yanks", {"package": "libz", "version": "1.1.0", "day": 1},
                    FEED)[1]["error"]["code"] == "unknown_release"
    assert api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.2.0",
                               "day": 1}, SCANNER)[0] == 403
    assert api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.2.0",
                               "day": 0}, FEED)[1]["error"]["code"] == "stale_time"
    advise(api, "A1", "wren", "libz", "1.1.0", day=1)
    assert scan(api, "d3", 1, ("wren", "libz", "1.0.0"))[0] == 200
    assert scan(api, "d2", 1, ("wren", "libz", "1.1.0"))[0] == 200     # a yanked release
    upgrades = api.post("/plans", {"day": 1, "slots": 2}, OPS)[1]["plan"]["upgrades"]
    assert [(u["deployment_id"], u["version"]) for u in upgrades] == [("d3", "1.2.0")]


def test_freezes(api):
    body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
    assert api.post("/freezes", body, "tok-t1") == (201, {"freeze": body})
    assert api.post("/freezes", body, "tok-t2")[1]["error"]["code"] == "not_found"
    assert api.post("/freezes", {**body, "deployment_id": "zz"}, OPS)[0] == 404
    assert api.post("/freezes", body, FEED)[0] == 403
    assert api.post("/freezes", {**body, "from": 0, "until": 0}, OPS)[0] == 201
    for bad in ({"from": 4, "until": 3}, {"day": 2}, {"from": True}, {"extra": 1}):
        assert api.post("/freezes", {**body, **bad}, OPS)[0] == 422, bad
    release(api, "plain", "libz", "1.0.0")
    release(api, "plain", "libz", "1.1.0")
    advise(api, "A1", "plain", "libz", "1.1.0")
    scan(api, "d3", 0, ("plain", "libz", "1.0.0"))
    api.post("/freezes", {"deployment_id": "d3", "from": 1, "until": 1, "day": 0}, "tok-t1")
    assert api.post("/plans", {"day": 1, "slots": 5}, OPS)[1]["plan"]["upgrades"] == []
    assert len(api.post("/plans", {"day": 2, "slots": 5}, OPS)[1]["plan"]["upgrades"]) == 1
    api.restart()
    assert api.post("/plans", {"day": 3, "slots": 5}, OPS)[0] == 201


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_one_version_shares_a_slot(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    release(api, "crane", "libq", "1.0-1")
    release(api, "crane", "libq", "1.0-2")
    release(api, "plain", "libp", "1.0.0")
    release(api, "plain", "libp", "1.0.1")
    advise(api, "A1", "crane", "libq", "1.0-2")
    advise(api, "A2", "plain", "libp", "1.0.1")
    for deployment in ("d1", "d2", "d3"):
        scan(api, deployment, 0, ("crane", "libq", "1.0-1"), ("plain", "libp", "1.0.0"))
    upgrades = api.post("/plans", {"day": 0, "slots": 2}, OPS)[1]["plan"]["upgrades"]
    crane = sorted(u["deployment_id"] for u in upgrades if u["ecosystem"] == "crane")
    plain = [u for u in upgrades if u["ecosystem"] == "plain"]
    assert crane == ["d1", "d2", "d3"] and len(plain) == 1
    assert all(u["version"] in ("1.0-2", "1.0.1") for u in upgrades)


def test_starting_policy_rides_along_when_slots_are_full(tmp_path):
    api = Client(tmp_path, "starting")
    api.call("POST", "/_test/reset", fleet_body())
    for version in ("1.0", "1.1", "1.2"):
        release(api, "heron", "libz", version)
    advise(api, "A1", "heron", "libz", "1.1", severity=90)     # d2 first (criticality 5)
    advise(api, "A2", "heron", "libz", "1.2", severity=10)
    scan(api, "d2", 0, ("heron", "libz", "1.0"))
    scan(api, "d1", 0, ("heron", "libz", "1.0"))
    upgrades = api.post("/plans", {"day": 0, "slots": 1}, OPS)[1]["plan"]["upgrades"]
    # one slot: both move to 1.1, the oldest closer of their highest-weight exposure
    assert sorted((u["deployment_id"], u["version"]) for u in upgrades) == [("d1", "1.1"),
                                                                            ("d2", "1.1")]


def test_rule_four_fills_slots_with_closers(api):
    release(api, "plain", "liba", "1.0.0")
    release(api, "plain", "liba", "2.0.0")
    advise(api, "A1", "plain", "liba", "2.0.0", severity=10)
    advise(api, "A2", "plain", "liba", None, introduced="2.0.0", severity=100)
    scan(api, "d3", 0, ("plain", "liba", "1.0.0"))
    # the only closer opens a worse advisory, yet rule 4 still requires it
    upgrades = api.post("/plans", {"day": 1, "slots": 1}, OPS)[1]["plan"]["upgrades"]
    assert [u["version"] for u in upgrades] == ["2.0.0"]


def test_export_import_keeps_stage_two_state(api, tmp_path):
    release(api, "wren", "libz", "1.0.0")
    api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0+x", "day": 0},
             FEED, key="y")
    api.post("/freezes", {"deployment_id": "d1", "from": 2, "until": 4, "day": 0}, OPS)
    doc = api.call("GET", "/_test/export")[1]
    other = Client(tmp_path / "other")
    assert other.call("POST", "/_test/import", doc)[0] == 204
    assert other.call("GET", "/_test/export")[1] == doc
    assert other.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0+x",
                                 "day": 0}, FEED, key="y")[0] == 200


def stage_one_engine():
    """The frozen stage-1 service's engine, loaded beside this one."""
    root = pathlib.Path(__file__).resolve().parents[2] / "stage-1" / "app"
    if not root.is_dir():
        pytest.skip("stage-1 folder not present")
    spec = importlib.util.spec_from_file_location("stage1app", root / "__init__.py",
                                                  submodule_search_locations=[str(root)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["stage1app"] = module
    spec.loader.exec_module(module)
    return importlib.import_module("stage1app.engine"), importlib.import_module(
        "stage1app.storage")


def test_stage_one_export_imports(tmp_path):
    engine1, storage1 = stage_one_engine()
    old = engine1.Service(storage1.Storage(str(tmp_path / "s1.db")))

    def call(method, path, body=None, token=None, key=None):
        headers = {}
        if token:
            headers["authorization"] = f"Bearer {token}"
        if key:
            headers["idempotency-key"] = key
        return old.handle(method, path, "", headers, json.dumps(body).encode() if body else b"")

    call("POST", "/_test/reset", fleet_body())
    first = call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED, "r")
    call("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, FEED, "r2")
    call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                 "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                 "severity": 95, "likelihood": 5, "day": 1}, FEED, "a")
    call("POST", "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, SCANNER, "s")
    plan = call("POST", "/plans", {"day": 1, "slots": 1}, OPS, "p")
    status, text = call("GET", "/_test/export")
    new = Client(tmp_path / "new")
    assert new.call("POST", "/_test/import", raw=text.encode())[0] == 204
    # completed responses are repeated exactly as the stage-1 service gave them
    assert new.service.handle("POST", "/releases", "", {"authorization": f"Bearer {FEED}",
                                                        "idempotency-key": "r"},
                              json.dumps({"package": "libz", "version": "1.0.0",
                                          "day": 0}).encode())[:2] == first
    assert new.service.handle("POST", "/plans", "", {"authorization": f"Bearer {OPS}",
                                                     "idempotency-key": "p"},
                              json.dumps({"day": 1, "slots": 1}).encode())[:2] == plan
    row = new.get("/exposures", OPS)[1]["exposures"][0]
    assert (row["ecosystem"], row["package"], row["opened_day"], row["fix_by"]) == \
        ("plain", "libz", 1, 8)
    assert new.post("/plans", {"day": 1, "slots": 1}, OPS)[1]["error"]["code"] == \
        "already_planned"
    assert scan(new, "d1", 2, ("plain", "libz", "1.1.0"))[0] == 200
    assert new.get("/exposures", OPS)[1]["exposures"] == []
    tampered = json.loads(text)
    tampered["state"]["highest"] = 7
    assert new.call("POST", "/_test/import", tampered)[0] == 422


def test_dashboard_is_served(api):
    status, page = api.call("GET", "/dashboard")
    assert status == 200 and "<html" in page
    for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                   "summary-day", "summary-open-exposures", "summary-overdue",
                   "summary-exploited-open", "summary-risk", "exposures-ecosystem",
                   '"exposures"'):
        assert testid in page
    assert "http://" not in page and "https://" not in page
    assert api.call("POST", "/dashboard", {})[0] == 405
