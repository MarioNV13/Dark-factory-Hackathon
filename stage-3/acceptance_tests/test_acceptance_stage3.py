"""Independent Stage 3 API tests derived from stage-3.md and PLAN R52-R64."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest

from test_acceptance_stage1 import client, idem, post, require
from test_acceptance_stage2 import adv, rel, scan_ecos, stage2_reset


def release3(post, feed, package, version, requires=(), *, eco="wren", day=0):
    return post(feed, "/releases", {
        "ecosystem": eco, "package": package, "version": version, "day": day,
        "requires": list(requires) if isinstance(requires, (tuple, list)) else requires,
    })


def requirement(package, introduced=None, fixed=None):
    return {"package": package,
            "range": {"introduced": introduced, "fixed": fixed}}


def checks_dir() -> Path:
    if os.name == "nt":
        return Path(r"C:\Users\mario\band-work\checks")
    return Path("/mnt/c/Users/mario/band-work/checks")


STAGE1_FIXTURE = Path(os.environ.get(
    "STAGE1_EXPORT_FIXTURE", str(checks_dir() / "stage1-export-fixture.json")))
STAGE1_MANIFEST = Path(os.environ.get(
    "STAGE1_EXPORT_MANIFEST", str(checks_dir() / "stage1-export-manifest.json")))
STAGE2_FIXTURE = Path(os.environ.get(
    "STAGE2_EXPORT_FIXTURE", str(checks_dir() / "stage2-export-fixture.json")))
STAGE2_MANIFEST = Path(os.environ.get(
    "STAGE2_EXPORT_MANIFEST", str(checks_dir() / "stage2-export-manifest.json")))


@pytest.mark.parametrize("bad", [
    None, "no-list", [requirement(f"d{i}") for i in range(11)],
    [requirement("bad/name")], [requirement("dep", "2.0.0", "1.0.0")],
    [1], [{"package": "dep"}], [requirement("dep") | {"range": None}],
    [{"package": "dep", "range": {
        "introduced": None, "fixed": None}, "extra": 1}],
    [requirement("dep"), requirement("dep")],
    [requirement("self")],
])
def test_R53_requires_rejects_bad_lists_items_ranges_and_names(client, post, bad):
    api = stage2_reset(client)
    require(release3(post, api["feed"], "self", "1.0.0", bad), 422,
            "validation_failed")


def test_R53_requires_zero_and_ten_are_valid_and_dependency_need_not_exist(client, post):
    api = stage2_reset(client)
    empty = require(release3(post, api["feed"], "api", "1.0.0"), 201).json()
    assert empty["release"]["requires"] == []
    ten = [requirement(f"dep{i}", "1.0.0", "2.0.0") for i in range(10)]
    response = require(release3(post, api["feed"], "worker", "1.0.0", ten), 201)
    assert response.json()["release"]["requires"] == ten


def test_R53_yanks_reject_requires_even_when_release_exists(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    response = post(api["feed"], "/yanks", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
        "requires": [],
    })
    require(response, 422, "validation_failed")


def test_R54_requires_are_returned_and_found_by_version_equivalence(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    body = [requirement("libz", "1.0.0+bound", "2.0.0")]
    response = require(release3(post, api["feed"], "api", "1.0.0+published", body), 201)
    assert response.json()["release"]["requires"] == body
    require(rel(post, api["feed"], "wren", "libz", "2.0.0"), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0+scan"), ("wren", "libz", "1.0.0")]), 200)
    exposure = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert exposure["via"] == ["api"]


def test_R54_R55_R59_later_release_does_not_change_old_running_or_historical_via(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    require(rel(post, api["feed"], "wren", "libz", "2.0.0"), 201)
    require(release3(post, api["feed"], "api", "1.0.0"), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
    first = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert first["via"] == ["libz"]
    # An equivalent release cannot replace requirements of a version already scanned.
    duplicate = release3(post, api["feed"], "api", "1.0.0+build",
                         [requirement("libz", "1.0.0", "2.0.0")], day=1)
    require(duplicate, 409, "already_released")
    # A new version may add a dependency, but that does not alter the old running version.
    require(release3(post, api["feed"], "api", "1.1.0",
                     [requirement("libz", "1.0.0", "2.0.0")], day=1), 201)
    assert api["ops"].get("/exposures").json()["exposures"][0]["via"] == ["libz"]
    assert api["ops"].get("/exposures?as_of=0").json()["exposures"][0]["via"] == ["libz"]
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.1.0"), ("wren", "libz", "1.0.0")], day=1), 200)
    assert api["ops"].get("/exposures").json()["exposures"][0]["via"] == ["api"]
    assert api["ops"].get("/exposures?as_of=0").json()["exposures"][0]["via"] == ["libz"]


def test_R55_via_diamond_multiple_roots_cycles_and_cross_ecosystem_isolation(client, post):
    api = stage2_reset(client)
    # A diamond reaches libz once from root. worker is a second top-level root.
    releases = [
        ("wren", "libz", "1.0.0", []),
        ("wren", "left", "1.0.0", [requirement("libz", "2.0.0", None)]),
        ("wren", "right", "1.0.0", [requirement("libz", None, "2.0.0")]),
        ("wren", "root", "1.0.0", [requirement("left"), requirement("right")]),
        ("wren", "worker", "1.0.0", [requirement("libz")]),
        ("wren", "cycle-a", "1.0.0", [requirement("cycle-b")]),
        ("wren", "cycle-b", "1.0.0", [requirement("cycle-a")]),
        ("wren", "solo", "1.0.0", []),
        ("heron", "libz", "1.0", []),
        ("heron", "hroot", "1.0", [requirement("libz")]),
    ]
    for eco, package, version, reqs in releases:
        require(release3(post, api["feed"], package, version, reqs, eco=eco), 201)
    require(adv(post, api["feed"], "Aw", "wren", "libz", None, "2.0.0"), 201)
    require(adv(post, api["feed"], "Ac", "wren", "cycle-a", None, "2.0.0"), 201)
    require(adv(post, api["feed"], "Ah", "heron", "libz", None, "2.0"), 201)
    require(adv(post, api["feed"], "As", "wren", "solo", None, "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", name, "1.0.0") for name in
        ("libz", "left", "right", "root", "worker", "cycle-a", "cycle-b", "solo")
    ] + [("heron", "libz", "1.0"), ("heron", "hroot", "1.0")]), 200)
    rows = {e["advisory_id"]: e for e in
            require(api["ops"].get("/exposures"), 200).json()["exposures"]}
    assert rows["Aw"]["via"] == ["root", "worker"]
    assert rows["Ac"]["via"] == []
    assert rows["Ah"]["via"] == ["hroot"]
    assert rows["As"]["via"] == ["solo"]


def _dependency_fixture(client, post, deployments=None):
    api = stage2_reset(client, deployments or [{
        "deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0]
    }])
    lib = (("1.0.0", []), ("1.1.0", []), ("2.0.0", []))
    for version, reqs in lib:
        require(release3(post, api["feed"], "libz", version, reqs), 201)
    require(release3(post, api["feed"], "api", "1.0.0",
                     [requirement("libz", None, "1.1.0")]), 201)
    require(release3(post, api["feed"], "api", "2.0.0",
                     [requirement("libz", "1.1.0", None)]), 201)
    require(release3(post, api["feed"], "worker", "1.0.0",
                     [requirement("libz", None, "1.1.0")]), 201)
    require(release3(post, api["feed"], "worker", "2.0.0",
                     [requirement("libz", "1.1.0", "2.0.0")]), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "1.1.0",
                severity=95), 201)
    return api


def _plan(api, post, slots):
    return require(post(api["ops"], "/plans", {"day": 0, "slots": slots}), 201).json()["plan"]


def test_R56_R57_coupgrade_three_packages_is_required_for_closure(client, post):
    api = _dependency_fixture(client, post)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
        ("wren", "worker", "1.0.0"),
    ]), 200)
    plan = _plan(api, post, 3)
    actual = {(u["package"], u["version"]) for u in plan["upgrades"]}
    assert actual == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
    assert len(plan["upgrades"]) == 3


def test_R56_R57_two_slots_cannot_claim_a_broken_partial_bundle(client, post):
    api = _dependency_fixture(client, post)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
        ("wren", "worker", "1.0.0"),
    ]), 200)
    plan = _plan(api, post, 2)
    assert len(plan["upgrades"]) <= 2
    assert {e["package"] for e in api["ops"].get("/exposures").json()["exposures"]} == {"libz"}
    assert not ({u["package"] for u in plan["upgrades"]} == {"api", "worker"})


def test_R56_missing_dependency_blocks_a_new_release_but_old_broken_edges_do_not(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    require(release3(post, api["feed"], "holder", "1.0.0",
                     [requirement("libz", "2.0.0", None)]), 201)
    require(release3(post, api["feed"], "other", "1.0.0"), 201)
    require(release3(post, api["feed"], "other", "2.0.0"), 201)
    require(release3(post, api["feed"], "api", "1.0.0"), 201)
    require(release3(post, api["feed"], "api", "2.0.0",
                     [requirement("missing", None, None)]), 201)
    require(adv(post, api["feed"], "A1", "wren", "api", None, "2.0.0"), 201)
    require(adv(post, api["feed"], "A2", "wren", "other", None, "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("wren", "holder", "1.0.0"),
        ("wren", "other", "1.0.0"), ("wren", "api", "1.0.0"),
    ]), 200)
    plan = _plan(api, post, 1)
    assert [(u["package"], u["version"]) for u in plan["upgrades"]] == [
        ("other", "2.0.0")]


def test_R57_shared_slots_allow_same_dependency_bundle_across_deployments(client, post):
    deployments = [
        {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
         "windows": [0]} for i in (1, 2)
    ]
    api = _dependency_fixture(client, post, deployments)
    for deployment_id in ("d1", "d2"):
        require(scan_ecos(post, api["scanner"], deployment_id, [
            ("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
            ("wren", "worker", "1.0.0"),
        ]), 200)
    plan = _plan(api, post, 3)
    assert len(plan["upgrades"]) == 6
    assert {(u["package"], u["version"]) for u in plan["upgrades"]} == {
        ("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}


def _historical_fixture(client, post):
    api = stage2_reset(client, [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
         "windows": list(range(7))},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 2,
         "windows": list(range(7))},
    ])
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    require(rel(post, api["feed"], "wren", "libz", "1.1.0"), 201)
    require(rel(post, api["feed"], "wren", "libz", "2.0.0"), 201)
    require(release3(post, api["feed"], "api", "1.0.0",
                     [requirement("libz", None, "2.0.0")]), 201)
    require(release3(post, api["feed"], "worker", "1.0.0",
                     [requirement("libz", None, "2.0.0")]), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "2.0.0",
                severity=90), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
    return api


def test_R58_as_of_format_bounds_and_endpoint_precedence(client, post):
    api = _historical_fixture(client, post)
    for bad in ("", "-1", "01", "%2B1", "%201", "1%20", "1.0", "99"):
        require(api["ops"].get(f"/exposures?as_of={bad}"), 422, "validation_failed")
    require(api["ops"].get("/exposures?limit=0&as_of=bad"), 422,
            "validation_failed")
    require(api["ops"].get("/exposures?as_of=bad&deployment_id=missing"), 422,
            "validation_failed")
    require(api["ops"].get("/exposures?deployment_id=missing&as_of=0"), 404, "not_found")
    require(api["ops"].get("/deployments/missing?as_of=bad"), 404, "not_found")
    require(client("bad-token").get("/deployments/missing?as_of=bad"), 401,
            "unauthenticated")


def test_R59_R60_historical_exposure_summary_via_and_risk_boundaries(client, post):
    api = _historical_fixture(client, post)
    first = require(api["ops"].get("/exposures?as_of=0"), 200).json()["exposures"][0]
    assert (first["version"], first["via"], first["opened_day"], first["fix_by"],
            first["exploited"], first["overdue"]) == ("1.0.0", ["api"], 0, 7, False, False)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "worker", "1.0.0"), ("wren", "libz", "1.1.0")], day=2), 200)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0"), ("wren", "libz", "1.1.0")], day=2), 200)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "worker", "1.0.0"), ("wren", "libz", "1.1.0")], day=3), 200)
    require(post(api["ops"], "/deployments/d1/changes", {
        "day": 4, "criticality": 5}), 200)
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 5}), 200)
    require(post(api["ops"], "/deployments/d2/changes", {
        "day": 8, "criticality": 4}), 200)
    for day, expected in ((3, 270), (4, 450), (5, 4500), (7, 4500), (8, 22500)):
        summary = require(api["ops"].get(f"/summary?as_of={day}"), 200).json()
        assert summary["day"] == day and summary["open_exposures"] == 1
        assert summary["risk"] == expected
    middle = require(api["ops"].get("/exposures?as_of=8"), 200).json()["exposures"][0]
    assert (middle["version"], middle["via"], middle["exploited"], middle["overdue"]) == (
        "1.1.0", ["worker"], True, True)
    same_day_end = require(api["ops"].get("/exposures?as_of=2"), 200).json()["exposures"][0]
    assert same_day_end["via"] == ["api"]
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "2.0.0")], day=9), 200)
    assert require(api["ops"].get("/exposures?as_of=9"), 200).json()["exposures"] == []
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")], day=10), 200)
    reopened = require(api["ops"].get("/exposures?as_of=10"), 200).json()["exposures"][0]
    assert reopened["opened_day"] == 10 and reopened["fix_by"] == 17
    assert reopened["exploited"] is True and reopened["overdue"] is False
    assert [e["deployment_id"] for e in api["t1"].get(
        "/exposures?as_of=10").json()["exposures"]] == ["d1"]


def test_R61_deployment_as_of_tracks_scan_metadata_and_unscanned_state(client, post):
    api = stage2_reset(client, [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
         "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 2,
         "windows": [1]},
    ])
    require(rel(post, api["feed"], "wren", "pkg", "1.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("wren", "pkg", "1.0.0")], day=2), 200)
    require(post(api["ops"], "/deployments/d1/changes", {
        "day": 4, "criticality": 5, "windows": [1, 4]}), 200)
    require(post(api["ops"], "/deployments/d1/changes", {
        "day": 4, "windows": [0, 4]}), 200)
    d1_0 = require(api["ops"].get("/deployments/d1?as_of=0"), 200).json()["deployment"]
    assert d1_0["criticality"] == 3 and d1_0["windows"] == [0, 3]
    assert d1_0["packages"] == [] and d1_0["last_scan_day"] is None
    d1_3 = require(api["ops"].get("/deployments/d1?as_of=3"), 200).json()["deployment"]
    assert d1_3["criticality"] == 3 and d1_3["last_scan_day"] == 2
    assert d1_3["packages"][0]["version"] == "1.0.0"
    d1_4 = require(api["ops"].get("/deployments/d1?as_of=4"), 200).json()["deployment"]
    assert d1_4["criticality"] == 5 and d1_4["windows"] == [0, 4]
    d2 = require(api["t2"].get("/deployments/d2?as_of=4"), 200).json()["deployment"]
    assert d2["packages"] == [] and d2["last_scan_day"] is None
    require(api["t1"].get("/deployments/d2?as_of=4"), 404, "not_found")


def _replay(client, row, expected_status, expected_text, key_name):
    response = client(row["token"]).post(row["path"], json=row["body"], headers={
        "Idempotency-Key": row[key_name],
    })
    assert response.status_code == expected_status
    assert response.content.decode("utf-8") == expected_text


def test_R62_import_v2_fixture_min_as_of_and_exact_replays(client):
    fixture = json.loads(STAGE2_FIXTURE.read_text(encoding="utf-8"))
    manifest = json.loads(STAGE2_MANIFEST.read_text(encoding="utf-8"))
    require(client().post("/_test/import", json=fixture), 204)
    summary = require(client(manifest["tokens"]["ops"]).get("/summary?as_of=5"), 200).json()
    assert summary == manifest["summary_at_export"]
    for path in ("/summary?as_of=4", "/exposures?as_of=4", "/deployments/d1?as_of=4"):
        require(client(manifest["tokens"]["ops"]).get(path), 422, "validation_failed")
    exposures = require(client(manifest["tokens"]["ops"]).get("/exposures"), 200).json()["exposures"]
    assert all("via" in e for e in exposures)
    assert {e["via"][0] for e in exposures if e["package"] == "libz"} == {"libz"}
    for row in manifest["replays"]:
        _replay(client, row, row["expected_status"], row["expected_text"],
                "idempotency_key")


def test_R62_import_v1_fixture_floor_and_byte_exact_replays(client):
    fixture = json.loads(STAGE1_FIXTURE.read_text(encoding="utf-8"))
    manifest = json.loads(STAGE1_MANIFEST.read_text(encoding="utf-8"))
    require(client().post("/_test/import", json=fixture), 204)
    summary = require(client(manifest["tokens"]["ops"]).get("/summary?as_of=4"), 200).json()
    assert summary == manifest["summary"]
    require(client(manifest["tokens"]["ops"]).get("/summary?as_of=3"), 422,
            "validation_failed")
    for row in manifest["requests"].values():
        _replay(client, row, row["status"], row["response_text"], "idempotency_key")


def test_R62_invalid_foreign_import_changes_nothing_and_v3_roundtrips(client, post):
    api = _historical_fixture(client, post)
    require(post(api["ops"], "/deployments/d1/changes", {
        "day": 4, "criticality": 4}), 200)
    before_doc = require(api["ops"].get("/_test/export"), 200).json()
    assert before_doc["version"] == 3
    assert before_doc["state"]["min_as_of"] == 0
    tampered = copy.deepcopy(before_doc)
    tampered["checksum"] = "foreign"
    before = {
        "summary": api["ops"].get("/summary").json(),
        "exposures": api["ops"].get("/exposures").json(),
        "deployment": api["ops"].get("/deployments/d1").json(),
    }
    require(client().post("/_test/import", json=tampered), 422, "validation_failed")
    assert api["ops"].get("/summary").json() == before["summary"]
    assert api["ops"].get("/exposures").json() == before["exposures"]
    assert api["ops"].get("/deployments/d1").json() == before["deployment"]
    require(client().post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1,
                         "windows": [0]}],
        "feed_token": "feed-1", "scanner_token": "scanner-1", "ops_token": "ops-1",
    }), 204)
    require(client().post("/_test/import", json=before_doc), 204)
    restored = require(client("ops-1").get("/_test/export"), 200).json()
    assert restored == before_doc
    assert client("ops-1").get("/summary?as_of=3").status_code == 200


@pytest.mark.skipif(os.environ.get("STAGE3_POLICY") != "starting",
                    reason="run against the container started with EXPOSURE_POLICY=starting")
def test_R64_starting_policy_uses_minimum_dependency_repair_fallback(client, post):
    api = _dependency_fixture(client, post)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
        ("wren", "worker", "1.0.0"),
    ]), 200)
    plan = _plan(api, post, 3)
    assert {(u["package"], u["version"]) for u in plan["upgrades"]} == {
        ("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
