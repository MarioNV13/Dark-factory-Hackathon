"""Stage 3: requirements, `via`, rules 3 and 4 with requirements, the starting policy, reading
the past, and stage-2 documents."""
from __future__ import annotations

import importlib
import importlib.util
import json
import pathlib
import sys

import pytest

from conftest import FEED, OPS, SCANNER, Client, fleet_body

T1 = "tok-t1"


def release(api, package, version, *requires, eco="wren", day=0, key="auto"):
    """A release; `requires` are (package, introduced, fixed)."""
    body = {"ecosystem": eco, "package": package, "version": version, "day": day}
    if requires:
        body["requires"] = [{"package": p, "range": {"introduced": i, "fixed": f}}
                            for p, i, f in requires]
    return api.post("/releases", body, FEED, key=key)


def scan(client, deployment_id, day, eco="wren", **running):
    return client.post(f"/deployments/{deployment_id}/scans", {"day": day, "packages": [
        {"ecosystem": eco, "package": p, "version": v} for p, v in sorted(running.items())]},
        SCANNER)


def advise(api, advisory_id, package, fixed, eco="wren", day=0, severity=80, introduced=None):
    return api.post("/advisories", {
        "advisory_id": advisory_id, "ecosystem": eco, "package": package,
        "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
        "likelihood": 100, "day": day}, FEED)


def plan(api, day, slots):
    status, body = api.post("/plans", {"day": day, "slots": slots}, OPS)
    assert status == 201, body
    return sorted((u["deployment_id"], u["package"], u["version"])
                  for u in body["plan"]["upgrades"])


def exposures(api, token=OPS, query=""):
    status, body = api.get("/exposures", token, query)
    assert status == 200, body
    return body["exposures"]


# ---- requirements on releases -------------------------------------------------------------

def test_release_shows_requires(api):
    status, body = release(api, "api", "1.0.0", ("libz", "1.0.0", "2.0.0"), ("libq", None, None))
    assert status == 201
    assert body["release"] == {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                               "requires": [
                                   {"package": "libz", "range": {"introduced": "1.0.0",
                                                                 "fixed": "2.0.0"}},
                                   {"package": "libq", "range": {"introduced": None,
                                                                 "fixed": None}}]}
    assert release(api, "libz", "1.0.0")[1]["release"]["requires"] == []
    status, body = api.post("/releases", {"ecosystem": "heron", "package": "x", "version": "1.0",
                                          "day": 0, "requires": []}, FEED)
    assert (status, body["release"]["requires"]) == (201, [])


@pytest.mark.parametrize("requires", [
    None, {}, "libz", [None], [{"package": "libz"}],
    [{"package": "libz", "range": {"introduced": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "api", "range": {"introduced": None, "fixed": None}}],          # itself
    [{"package": "libz", "range": {"introduced": None, "fixed": None}}] * 2,      # twice
    [{"package": "Libz", "range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0+b"}}],  # empty
    [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],         # not wren
    [{"package": "libz", "range": []}],
    [{"package": f"p{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)],
])
def test_invalid_requires(api, requires):
    status, body = api.post("/releases", {"ecosystem": "wren", "package": "api",
                                          "version": "1.0.0", "day": 0,
                                          "requires": requires}, FEED)
    assert (status, body["error"]["code"]) == (422, "validation_failed")


def test_ten_requirements_and_unknown_packages_are_fine(api):
    rows = [(f"p{i}", None, None) for i in range(10)]
    assert release(api, "api", "1.0.0", *rows)[0] == 201


def test_yanks_take_no_requires(api):
    release(api, "libz", "1.0.0")
    status, body = api.post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0",
                                       "day": 0, "requires": []}, FEED)
    assert (status, body["error"]["code"]) == (422, "validation_failed")


# ---- via ------------------------------------------------------------------------------------

def test_via_with_equal_versions_diamonds_and_cycles(api):
    release(api, "libz", "1.0.0")
    release(api, "mid-a", "1.0.0", ("libz", None, None))
    release(api, "mid-b", "1.0.0", ("libz", "2.0.0", None))      # does not hold: still counts
    release(api, "top", "1.0.0", ("mid-a", None, None), ("mid-b", None, None))
    release(api, "solo", "1.0.0", ("ghost", None, None))           # requires what is not run
    release(api, "cyc-a", "1.0.0", ("cyc-b", None, None))
    release(api, "cyc-b", "1.0.0", ("cyc-a", None, None), ("libz", None, None))
    release(api, "libz", "1.0.0", eco="heron")
    for pkg in ("libz", "top", "solo", "cyc-a", "cyc-b"):
        advise(api, f"A-{pkg}", pkg, None, introduced="0.0.0")
    advise(api, "A-heron", "libz", None, eco="heron", introduced="0")
    scan(api, "d3", 0, libz="1.0.0+build", **{"mid-a": "1.0.0", "mid-b": "1.0.0+x",
                                               "top": "1.0.0", "solo": "1.0.0",
                                               "cyc-a": "1.0.0", "cyc-b": "1.0.0"})
    api.post("/deployments/d2/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1.0"},
        {"ecosystem": "wren", "package": "top", "version": "1.0.0"}]}, SCANNER)
    found = {(e["deployment_id"], e["advisory_id"]): e["via"] for e in exposures(api)}
    assert found == {("d3", "A-libz"): ["top"], ("d3", "A-top"): ["top"],
                     ("d3", "A-solo"): ["solo"], ("d3", "A-cyc-a"): [], ("d3", "A-cyc-b"): [],
                     ("d2", "A-heron"): ["libz"], ("d2", "A-top"): ["top"]}


# ---- rules 3 and 4 with requirements ---------------------------------------------------

def spec_example(api):
    """The stage-3 spec's example on d3 (every day a window)."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        release(api, "libz", version)
    release(api, "api", "1.0.0", ("libz", None, "1.1.0"))
    release(api, "worker", "1.0.0", ("libz", None, "1.1.0"))
    release(api, "api", "2.0.0", ("libz", "1.1.0", None))
    release(api, "worker", "2.0.0", ("libz", "1.1.0", "2.0.0"))
    advise(api, "A1", "libz", "1.1.0", severity=90)
    scan(api, "d3", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_spec_example_three_slots(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    spec_example(api)
    assert plan(api, 1, 3) == [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"),
                               ("d3", "worker", "2.0.0")]


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_spec_example_two_slots(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    spec_example(api)
    upgrades = plan(api, 1, 2)
    # no set fits: libz cannot move without both clients; a client alone breaks libz's range
    assert not any(p == "libz" for _, p, _ in upgrades)
    for _, package, version in upgrades:
        assert (package, version) not in (("api", "2.0.0"), ("worker", "2.0.0"))


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_requirement_on_a_package_not_run_blocks(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    release(api, "libz", "1.0.0")
    release(api, "libz", "1.1.0", ("helper", None, None))
    release(api, "helper", "1.0.0")
    advise(api, "A1", "libz", "1.1.0")
    scan(api, "d3", 0, libz="1.0.0")
    assert plan(api, 1, 5) == []


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_chain_of_three_moves_together(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    for version in ("1.0.0", "1.1.0"):
        release(api, "libz", version)
    release(api, "mid", "1.0.0", ("libz", None, "1.1.0"))
    release(api, "mid", "2.0.0", ("libz", "1.1.0", None))
    release(api, "top", "1.0.0", ("mid", None, "2.0.0"))
    release(api, "top", "2.0.0", ("mid", "2.0.0", None))
    advise(api, "A1", "libz", "1.1.0")
    scan(api, "d3", 0, libz="1.0.0", mid="1.0.0", top="1.0.0")
    assert plan(api, 1, 3) == [("d3", "libz", "1.1.0"), ("d3", "mid", "2.0.0"),
                               ("d3", "top", "2.0.0")]


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_bundles_share_slots_across_deployments(tmp_path, policy):
    api = Client(tmp_path, policy)
    api.call("POST", "/_test/reset", fleet_body())
    spec_example(api)
    scan(api, "d1", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")
    scan(api, "d2", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")
    upgrades = plan(api, 0, 3)       # day 0: every deployment has a window
    assert len(upgrades) == 9 and {v for _, _, v in upgrades} == {"1.1.0", "2.0.0"}


def test_starting_policy_walks_again_and_falls_back_to_the_fewest(tmp_path):
    api = Client(tmp_path, "starting")
    api.call("POST", "/_test/reset", fleet_body())
    # libq's fix needs api moved first; api's own exposure ranks lower, so the first walk
    # passes libq over, moves api, and the second walk moves libq
    for version in ("1.0.0", "1.1.0"):
        release(api, "libq", version)
    release(api, "api", "1.0.0", ("libq", None, "1.1.0"))
    release(api, "api", "1.1.0")
    advise(api, "Q", "libq", "1.1.0", severity=90)
    advise(api, "P", "api", "1.1.0", severity=10)
    scan(api, "d3", 0, libq="1.0.0", api="1.0.0")
    assert plan(api, 1, 2) == [("d3", "api", "1.1.0"), ("d3", "libq", "1.1.0")]
    # a fix that needs a client moved, which no walk adds: the fallback adds both together
    api.call("POST", "/_test/reset", fleet_body())
    spec_example(api)
    assert plan(api, 1, 5) == [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"),
                               ("d3", "worker", "2.0.0")]


def test_rule_four_with_requirements_uses_spare_slots(api):
    """Even an upgrade the policy would not value must be made when it closes something."""
    spec_example(api)
    scan(api, "d1", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")
    upgrades = plan(api, 0, 6)
    assert {(d, p) for d, p, _ in upgrades} >= {("d1", "libz"), ("d3", "libz")}


# ---- reading the past -----------------------------------------------------------------

def history(api):
    release(api, "libz", "1.0.0")
    release(api, "libz", "1.1.0")
    release(api, "api", "1.0.0", ("libz", None, None))
    advise(api, "A1", "libz", "1.1.0", day=0, severity=80)
    scan(api, "d3", 0, libz="1.0.0")
    api.post("/deployments/d3/changes", {"criticality": 4, "windows": [1], "day": 2}, OPS)
    scan(api, "d3", 2, libz="1.0.0+b", api="1.0.0")
    api.post("/advisories/A1/exploited", {"day": 3}, FEED)
    scan(api, "d1", 4, libz="1.0.0")
    scan(api, "d3", 5, libz="1.1.0", api="1.0.0")
    api.post("/deployments/d3/changes", {"criticality": 2, "day": 5}, OPS)
    api.post("/deployments/d3/changes", {"criticality": 3, "day": 5}, OPS)   # same day: last


def test_exposures_as_of(api):
    history(api)
    rows = {day: [(e["deployment_id"], e["version"], e["via"], e["exploited"], e["overdue"])
                  for e in exposures(api, query=f"as_of={day}")] for day in range(6)}
    assert rows[0] == rows[1] == [("d3", "1.0.0", ["libz"], False, False)]
    assert rows[2] == [("d3", "1.0.0+b", ["api"], False, False)]
    assert rows[3] == [("d3", "1.0.0+b", ["api"], True, False)]
    assert rows[4] == [("d1", "1.0.0", ["libz"], True, False), ("d3", "1.0.0+b", ["api"], True, False)]
    assert rows[5] == [("d1", "1.0.0", ["libz"], True, False)]
    assert exposures(api, query="as_of=5") == exposures(api)
    assert exposures(api, T1, "as_of=4&deployment_id=d3")[0]["opened_day"] == 0
    assert [e["deployment_id"] for e in exposures(api, query="as_of=4&limit=1&after=d1/A1")] == \
        ["d3"]
    assert exposures(api, query="as_of=4&ecosystem=plain") == []


def test_summary_as_of(api):
    history(api)
    want = {0: (1, 0, 80), 1: (1, 0, 80), 2: (1, 0, 320), 3: (1, 1, 3200), 4: (2, 2, 5600),
            5: (1, 1, 2400)}
    for day, (count, exploited, risk) in want.items():
        body = api.get("/summary", OPS, f"as_of={day}")[1]
        assert body == {"day": day, "open_exposures": count, "overdue": 0,
                        "exploited_open": exploited, "risk": risk}, day


def test_overdue_as_of(api):
    release(api, "libz", "1.0.0")
    advise(api, "A1", "libz", None, introduced="0.0.0", severity=95)     # fix by day 7
    scan(api, "d3", 0, libz="1.0.0")
    api.post("/deployments/d3/changes", {"criticality": 1, "day": 9}, OPS)
    assert [e["overdue"] for e in exposures(api, query="as_of=7")] == [False]
    assert [e["overdue"] for e in exposures(api, query="as_of=8")] == [True]
    assert api.get("/summary", OPS, "as_of=8")[1]["risk"] == 95 * 5


def test_deployment_as_of(api):
    history(api)
    def at(day, token=OPS, deployment="d3"):
        return api.get(f"/deployments/{deployment}", token, f"as_of={day}")
    status, body = at(0)
    assert status == 200 and body["deployment"] == {
        "deployment_id": "d3", "team_id": "t1", "criticality": 1,
        "windows": [0, 1, 2, 3, 4, 5, 6], "last_scan_day": 0,
        "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}
    body = at(3, T1)[1]["deployment"]
    assert (body["criticality"], body["windows"], body["last_scan_day"]) == (4, [1], 2)
    assert [p["version"] for p in body["packages"]] == ["1.0.0", "1.0.0+b"]
    assert at(5)[1]["deployment"]["criticality"] == 3
    body = at(3, deployment="d1")[1]["deployment"]
    assert (body["packages"], body["last_scan_day"]) == ([], None)
    assert at(3, "tok-t2")[0] == 404                       # another team's: 404 before as_of
    assert api.get("/deployments/zz", OPS, "as_of=bad")[0] == 404


@pytest.mark.parametrize("text", ["", "-1", "6", "01", "+1", " 1", "1 ", "1.0", "1e0", "x",
                                  "١", "99999999999999999999"])
def test_as_of_must_be_a_day_so_far(api, text):
    history(api)                     # highest day 5
    for path in ("/exposures", "/summary", "/deployments/d3"):
        status, body = api.get(path, OPS, f"as_of={text}")
        assert (status, body["error"]["code"]) == (422, "validation_failed"), path


def test_as_of_is_checked_after_limit_and_after(api):
    history(api)
    assert api.get("/exposures", OPS, "as_of=9&limit=0")[1]["error"]["message"].startswith("limit")
    assert api.get("/exposures", OPS, "as_of=9&after=x")[1]["error"]["message"].startswith("after")
    assert api.get("/exposures", OPS, "as_of=9&deployment_id=zz")[0] == 422
    assert api.get("/exposures", OPS, "as_of=5&deployment_id=zz")[0] == 404


def test_past_survives_restart_and_export(api, tmp_path):
    history(api)
    before = {day: (exposures(api, query=f"as_of={day}"), api.get("/summary", OPS, f"as_of={day}"),
                    api.get("/deployments/d3", OPS, f"as_of={day}")) for day in range(6)}
    api.restart()
    after = {day: (exposures(api, query=f"as_of={day}"), api.get("/summary", OPS, f"as_of={day}"),
                   api.get("/deployments/d3", OPS, f"as_of={day}")) for day in range(6)}
    assert before == after
    doc = api.call("GET", "/_test/export")[1]
    assert doc["version"] == 4
    other = Client(tmp_path / "other")
    assert other.call("POST", "/_test/import", doc)[0] == 204
    assert other.call("GET", "/_test/export")[1] == doc
    assert exposures(other, query="as_of=2") == before[2][0]
    other.restart()
    assert other.get("/summary", OPS, "as_of=3") == before[3][1]
    tampered = json.loads(json.dumps(doc))
    tampered["state"]["meta"][0][1] = 9
    assert other.call("POST", "/_test/import", tampered)[0] == 422


def test_requires_survive_restart(api):
    release(api, "libz", "1.0.0")
    release(api, "libz", "2.0.0")
    release(api, "api", "1.0.0", ("libz", None, "2.0.0"))
    advise(api, "A1", "libz", "2.0.0")
    scan(api, "d3", 0, libz="1.0.0", api="1.0.0")
    api.restart()
    assert exposures(api)[0]["via"] == ["api"]
    assert plan(api, 1, 3) == []


# ---- stage-2 documents ----------------------------------------------------------------

def stage_two_engine():
    """The frozen stage-2 service's engine, loaded beside this one."""
    root = pathlib.Path(__file__).resolve().parents[2] / "stage-2" / "app"
    if not root.is_dir():
        pytest.skip("stage-2 folder not present")
    spec = importlib.util.spec_from_file_location("stage2app", root / "__init__.py",
                                                  submodule_search_locations=[str(root)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["stage2app"] = module
    spec.loader.exec_module(module)
    return importlib.import_module("stage2app.engine"), importlib.import_module(
        "stage2app.storage")


def test_stage_two_export_imports(tmp_path):
    engine2, storage2 = stage_two_engine()
    old = engine2.Service(storage2.Storage(str(tmp_path / "s2.db")))

    def call(method, path, body=None, token=None, key=None, query=""):
        headers = {}
        if token:
            headers["authorization"] = f"Bearer {token}"
        if key:
            headers["idempotency-key"] = key
        return old.handle(method, path, query, headers,
                          json.dumps(body).encode() if body else b"")[:2]

    call("POST", "/_test/reset", fleet_body())
    body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
    first = call("POST", "/releases", body, FEED, "r")
    call("POST", "/releases", {**body, "version": "1.1.0"}, FEED, "r2")
    call("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                                 "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                 "severity": 95, "likelihood": 5, "day": 1}, FEED, "a")
    call("POST", "/deployments/d1/scans", {"day": 2, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0+m"}]}, SCANNER, "s")
    text = call("GET", "/_test/export")[1]
    assert json.loads(text)["version"] == 2
    new = Client(tmp_path / "new")
    assert new.call("POST", "/_test/import", raw=text.encode())[0] == 204
    replay = new.service.handle("POST", "/releases", "", {"authorization": f"Bearer {FEED}",
                                                          "idempotency-key": "r"},
                                json.dumps(body).encode())[:2]
    assert replay == first and "requires" not in replay[1]
    # reads of the past start at the document's highest day
    assert new.get("/summary", OPS, "as_of=1")[0] == 422
    row = exposures(new, query="as_of=2")[0]
    assert (row["version"], row["via"], row["opened_day"]) == ("1.0.0+m", ["libz"], 2)
    deployment = new.get("/deployments/d1", OPS, "as_of=2")[1]["deployment"]
    assert deployment["last_scan_day"] == 2
    # the quarter goes on with requirements and history
    assert release(new, "api", "1.0.0", ("libz", None, "1.1.0"), day=3)[0] == 201
    assert scan(new, "d1", 3, libz="1.0.0", api="1.0.0")[0] == 200
    assert [e["via"] for e in exposures(new)] == [["api"]]
    assert [e["via"] for e in exposures(new, query="as_of=2")] == [["libz"]]
    doc = new.call("GET", "/_test/export")[1]
    assert doc["state"]["min_as_of"] == 2
    again = Client(tmp_path / "again")
    assert again.call("POST", "/_test/import", doc)[0] == 204
    assert again.get("/summary", OPS, "as_of=1")[0] == 422
    assert again.get("/summary", OPS, "as_of=2")[0] == 200


def test_frozen_stage_two_fixture_imports(tmp_path):
    """The stage-2 export kept for this stage, when it is at hand."""
    folder = pathlib.Path(__file__).resolve().parents[3] / "checks"
    fixture, manifest = folder / "stage2-export-fixture.json", folder / "stage2-export-manifest.json"
    if not fixture.is_file() or not manifest.is_file():
        pytest.skip("stage-2 fixture not present")
    facts = json.loads(manifest.read_text(encoding="utf-8"))
    new = Client(tmp_path)
    assert new.call("POST", "/_test/import", raw=fixture.read_bytes())[0] == 204
    highest = facts["highest_day"]
    ops = facts["tokens"]["ops"]
    assert new.get("/summary", ops, f"as_of={highest - 1}")[0] == 422
    assert new.get("/summary", ops, f"as_of={highest}")[1] == facts["summary_at_export"]
    listed = new.get("/exposures", ops)[1]["exposures"]
    assert [{k: v for k, v in e.items() if k not in ("via", "accepted_until")} for e in listed] == \
        facts["exposures_at_export"]["exposures"]
    assert all(e["via"] == [e["package"]] or e["via"] for e in listed)
    assert all(e["accepted_until"] is None for e in listed)
