"""Independent Stage 4 checks derived from stage-4.md and ledger R65-R76."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest

from test_acceptance_stage1 import client, idem, post, require
from test_acceptance_stage2 import adv, rel, scan_ecos, stage2_reset


def stage4_fixture(client, post, *, eco="wren", severity=80, advisory_day=0,
                   scan_day=0, version="1.0.0", fixed="2.0.0"):
    api = stage2_reset(client)
    require(rel(post, api["feed"], eco, "libz", version, advisory_day), 201)
    require(rel(post, api["feed"], eco, "libz", fixed, advisory_day), 201)
    require(adv(post, api["feed"], "A1", eco, "libz", None, fixed,
                day=advisory_day, severity=severity), 201)
    require(scan_ecos(post, api["scanner"], "d1", [(eco, "libz", version)],
                      day=scan_day), 200)
    return api


def stage4_paths():
    root = (Path(r"C:\Users\mario\band-work\checks") if os.name == "nt"
            else Path("/mnt/c/Users/mario/band-work/checks"))
    return {
        "v1": (Path(os.environ.get("STAGE1_EXPORT_FIXTURE", root / "stage1-export-fixture.json")),
               Path(os.environ.get("STAGE1_EXPORT_MANIFEST", root / "stage1-export-manifest.json"))),
        "v2": (Path(os.environ.get("STAGE2_EXPORT_FIXTURE", root / "stage2-export-fixture.json")),
               Path(os.environ.get("STAGE2_EXPORT_MANIFEST", root / "stage2-export-manifest.json"))),
        "v3": (Path(os.environ.get("STAGE3_EXPORT_FIXTURE", root / "stage3-export-fixture.json")),
               Path(os.environ.get("STAGE3_EXPORT_MANIFEST", root / "stage3-export-manifest.json"))),
    }


def assert_replay(client, tokens, row, *, status_field="expected_status",
                  text_field="expected_text", key_field="idempotency_key"):
    raw_token = row.get("token")
    if raw_token is None:
        caller = row.get("caller", "ops")
        caller = caller.split(":", 1)[1] if caller.startswith("team:") else caller
        raw_token = tokens[caller]
    key = row.get(key_field, row.get("key"))
    expected_status = row.get(status_field, row.get("status"))
    expected_text = row.get(text_field, row.get("raw_response", row.get("response_text")))
    response = client(raw_token).post(row["path"], json=row["body"],
                                      headers={"Idempotency-Key": key})
    assert response.status_code == expected_status
    assert response.text == expected_text


def test_R65_advisory_and_exposure_records_always_include_stage4_fields(client, post):
    api = stage4_fixture(client, post)
    created = require(adv(post, api["feed"], "A2", "wren", "libz", None,
                          "2.0.0", day=0), 201).json()["advisory"]
    assert created["amended_day"] is None and created["withdrawn_day"] is None
    current = require(api["ops"].get("/advisories/A1"), 200).json()["advisory"]
    assert current["amended_day"] is None and current["withdrawn_day"] is None
    exposure = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert exposure["accepted_until"] is None
    past = require(api["ops"].get("/exposures?as_of=0"), 200).json()["exposures"][0]
    assert past["accepted_until"] is None
    known = require(api["ops"].get("/exposures?as_of=0&known=0"), 200).json()["exposures"][0]
    assert known["accepted_until"] is None


def test_R66_amendment_range_validation_uses_advisory_ecosystem_and_is_idempotent(client, post):
    api = stage4_fixture(client, post, eco="heron", version="1.0", fixed="2.0")
    missing_key = api["feed"].post("/advisories/A1/amendments", json={"day": 1,
                                                                      "severity": 95})
    require(missing_key, 422, "validation_failed")
    bad = post(api["feed"], "/advisories/A1/amendments", {
        "day": 1, "ranges": [{"introduced": "1.0.0-1", "fixed": "2.0.0"}],
    })
    require(bad, 422, "validation_failed")
    body = {"day": 1, "severity": 95}
    first = idem(api["feed"], "/advisories/A1/amendments", body, "amend-same")
    replay = idem(api["feed"], "/advisories/A1/amendments", body, "amend-same")
    require(first, 200)
    assert replay.status_code == first.status_code and replay.text == first.text
    advisory = first.json()["advisory"]
    assert advisory["severity"] == 95 and advisory["amended_day"] == 1
    assert advisory["withdrawn_day"] is None


@pytest.mark.parametrize("body", [
    {"day": 1}, {"day": 1, "severity": True}, {"day": 1, "severity": 101},
    {"day": 1, "ranges": []}, {"day": 1, "severity": 70, "extra": 1},
    {"day": 1, "ranges": [{"introduced": "2.0", "fixed": "1.0"}]},
    {"day": 1, "ranges": [{"introduced": None, "fixed": None}] * 11},
])
def test_R66_amendment_rejects_bad_shapes_ranges_and_missing_changes(client, post, body):
    api = stage4_fixture(client, post, eco="heron", version="1.0", fixed="2.0")
    require(post(api["feed"], "/advisories/A1/amendments", body), 422,
            "validation_failed")


def test_R66_withdrawal_requires_day_only_and_unknown_advisory_is_404(client, post):
    api = stage4_fixture(client, post)
    require(post(api["feed"], "/advisories/missing/withdrawal", {"day": 1}), 404,
            "not_found")
    require(post(api["feed"], "/advisories/A1/withdrawal", {
        "day": 1, "extra": 1,
    }), 422, "validation_failed")


def test_R66_amendment_changes_coverage_and_withdrawal_closes_exposure(client, post):
    api = stage4_fixture(client, post, severity=80)
    before = require(api["ops"].get("/exposures?as_of=0"), 200).json()["exposures"]
    assert len(before) == 1 and before[0]["opened_day"] == 0
    changed = require(post(api["feed"], "/advisories/A1/amendments", {
        "day": 1, "ranges": [{"introduced": "2.0.0", "fixed": None}],
    }), 200).json()["advisory"]
    assert changed["amended_day"] == 1
    assert require(api["ops"].get("/exposures"), 200).json()["exposures"] == []
    reopened = require(post(api["feed"], "/advisories/A1/amendments", {
        "day": 2, "ranges": [{"introduced": None, "fixed": "2.0.0"}],
    }), 200)
    assert reopened.json()["advisory"]["amended_day"] == 2
    row = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert row["opened_day"] == 2
    withdraw_body = {"day": 3}
    withdrawn = require(idem(api["feed"], "/advisories/A1/withdrawal", withdraw_body,
                             "withdraw-key"), 200)
    replay = idem(api["feed"], "/advisories/A1/withdrawal", withdraw_body, "withdraw-key")
    assert replay.status_code == withdrawn.status_code and replay.text == withdrawn.text
    assert withdrawn.json()["advisory"]["withdrawn_day"] == 3
    assert api["ops"].get("/exposures").json()["exposures"] == []
    assert api["ops"].get("/exposures?as_of=2").json()["exposures"][0]["opened_day"] == 2


def test_R66_withdrawn_state_precedes_flag_and_blocks_amendment_or_second_withdrawal(client, post):
    api = stage4_fixture(client, post)
    require(post(api["feed"], "/advisories/A1/withdrawal", {"day": 1}), 200)
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 1, "since": 0}),
            409, "withdrawn")
    require(post(api["feed"], "/advisories/A1/amendments", {
        "day": 1, "severity": 90,
    }), 409, "withdrawn")
    require(post(api["feed"], "/advisories/A1/withdrawal", {"day": 1}), 409,
            "withdrawn")
    require(post(api["feed"], "/advisories/A1/amendments", {
        "day": 0, "severity": 90,
    }), 409, "stale_time")


def test_R67_late_exploit_since_bounds_publication_and_known_history(client, post):
    api = stage4_fixture(client, post, advisory_day=10, scan_day=10)
    require(post(api["ops"], "/deployments/d2/changes", {"day": 30, "criticality": 4}), 200)
    for since in (-1, 31, True, 1.0, "10"):
        require(post(api["feed"], "/advisories/A1/exploited", {
            "day": 30, "since": since,
        }), 422, "validation_failed")
    require(post(api["feed"], "/advisories/A1/exploited", {
        "day": 30, "since": 9,
    }), 409, "before_publication")
    flagged = require(post(api["feed"], "/advisories/A1/exploited", {
        "day": 30, "since": 10,
    }), 200).json()["advisory"]
    assert flagged["exploited_day"] == 10
    assert flagged["amended_day"] is None and flagged["withdrawn_day"] is None
    assert api["ops"].get("/exposures?as_of=10&known=29").json()["exposures"][0]["exploited"] is False
    assert api["ops"].get("/exposures?as_of=10&known=30").json()["exposures"][0]["exploited"] is True
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 30}), 409,
            "already_exploited")


def test_R68_severity_revision_changes_fix_by_and_risk_for_read_day(client, post):
    api = stage4_fixture(client, post, severity=80, scan_day=2)
    require(post(api["ops"], "/deployments/d2/changes", {"day": 5, "criticality": 4}), 200)
    require(post(api["feed"], "/advisories/A1/amendments", {
        "day": 5, "severity": 95,
    }), 200)
    old = require(api["ops"].get("/exposures?as_of=2"), 200).json()["exposures"][0]
    now = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert old["opened_day"] == now["opened_day"] == 2
    assert old["fix_by"] == 32 and now["fix_by"] == 9
    assert now["overdue"] is False
    require(post(api["ops"], "/deployments/d2/changes", {"day": 10, "criticality": 4}), 200)
    due = require(api["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert due["fix_by"] == 9 and due["overdue"] is True
    assert require(api["ops"].get("/summary"), 200).json()["risk"] == 1425


def test_R69_late_scan_floor_rewrites_history_but_known_excludes_late_arrival(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0"), 201)
    require(rel(post, api["feed"], "wren", "libz", "2.0.0"), 201)
    require(post(api["feed"], "/releases", {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {
            "introduced": None, "fixed": "2.0.0"}}],
    }), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [], day=0), 200)
    # Advance highest to 20, and establish a later scan that runs nothing.
    require(post(api["ops"], "/deployments/d2/changes", {"day": 20, "criticality": 3}), 200)
    require(scan_ecos(post, api["scanner"], "d1", [], day=20), 200)
    require(scan_ecos(post, api["scanner"], "d1", [], day=5), 409, "stale_time")
    late = require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")], day=6), 200)
    assert late.json()["deployment"]["last_scan_day"] == 20
    current = require(api["ops"].get("/exposures?as_of=10"), 200).json()["exposures"][0]
    assert current["opened_day"] == 6 and current["via"] == ["api"]
    assert api["ops"].get("/exposures?as_of=10&known=19").json()["exposures"] == []
    historical_known = require(api["ops"].get("/exposures?as_of=10&known=20"), 200).json()["exposures"]
    assert historical_known[0]["opened_day"] == 6
    dep = require(api["ops"].get("/deployments/d1?as_of=10"), 200).json()["deployment"]
    assert dep["packages"][0]["version"] == "1.0.0" and dep["last_scan_day"] == 6
    require(post(api["ops"], "/deployments/d2/changes", {"day": 19, "criticality": 2}),
            409, "stale_time")


@pytest.mark.parametrize("query", [
    "?known=0", "?as_of=0&known=-1", "?as_of=0&known=01", "?as_of=0&known=1.0",
    "?as_of=2&known=1", "?as_of=0&known=999",
])
def test_R70_known_requires_as_of_and_strict_bounds(client, post, query):
    api = stage4_fixture(client, post)
    require(post(api["ops"], "/deployments/d2/changes", {"day": 5, "criticality": 3}), 200)
    require(api["ops"].get("/exposures" + query), 422, "validation_failed")
    require(api["ops"].get("/summary" + query), 422, "validation_failed")


def test_R70_known_validation_precedes_exposure_filters_and_follows_as_of(client, post):
    api = stage4_fixture(client, post)
    require(api["ops"].get("/exposures?deployment_id=missing&as_of=bad&known=bad"),
            422, "validation_failed")
    require(api["ops"].get("/exposures?deployment_id=missing&as_of=0&known=0"),
            404, "not_found")


def test_R71_acceptance_precedence_roles_team_isolation_and_validation(client, post):
    api = stage4_fixture(client, post)
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 1, "day": 0}
    require(post(api["feed"], "/acceptances", body), 403, "forbidden")
    require(post(api["scanner"], "/acceptances", body), 403, "forbidden")
    require(post(api["t2"], "/acceptances", body), 404, "not_found")
    require(post(api["t1"], "/acceptances", {**body, "deployment_id": "missing"}),
            404, "not_found")
    require(post(api["t1"], "/acceptances", {**body, "advisory_id": "missing"}),
            409, "not_exposed")
    require(post(api["t1"], "/acceptances", {**body, "until": -1}), 422,
            "validation_failed")
    require(post(api["t1"], "/acceptances", {**body, "until": True}), 422,
            "validation_failed")
    unknown_token = client("no-such-token")
    require(post(unknown_token, "/acceptances", body), 401, "unauthenticated")


def test_R71_R72_overlapping_acceptances_zero_risk_and_accepted_until_boundaries(client, post):
    api = stage4_fixture(client, post, severity=95)
    require(post(api["ops"], "/deployments/d2/changes", {"day": 30, "criticality": 4}), 200)
    a1 = require(post(api["t1"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 30,
    }), 201).json()["acceptance"]
    assert a1 == {"deployment_id": "d1", "advisory_id": "A1", "from": 30, "until": 40}
    a2 = require(post(api["ops"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 50, "day": 35,
    }), 201).json()["acceptance"]
    assert a2["until"] == 50
    require(post(api["feed"], "/advisories/A1/exploited", {"day": 35}), 200)
    before = require(api["ops"].get("/exposures?as_of=29"), 200).json()["exposures"][0]
    active = require(api["ops"].get("/exposures?as_of=35"), 200).json()["exposures"][0]
    assert before["accepted_until"] is None
    assert active["accepted_until"] == 50 and active["overdue"] is False
    summary = require(api["ops"].get("/summary?as_of=35"), 200).json()
    assert (summary["open_exposures"], summary["exploited_open"],
            summary["overdue"], summary["risk"]) == (1, 1, 0, 0)
    # Advance to the day after both overlapping acceptances expire.
    require(post(api["ops"], "/deployments/d2/changes", {"day": 51, "criticality": 4}), 200)
    expired = require(api["ops"].get("/exposures?as_of=51"), 200).json()["exposures"][0]
    assert expired["accepted_until"] is None and expired["overdue"] is True


def test_R71_acceptance_idempotency_replays_refusal_and_detects_reuse(client, post):
    api = stage4_fixture(client, post)
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 0}
    first = idem(api["t1"], "/acceptances", body, "accept-key")
    replay = idem(api["t1"], "/acceptances", body, "accept-key")
    assert first.status_code == 201 and replay.status_code == 201 and first.text == replay.text
    reused = idem(api["t1"], "/acceptances", {**body, "until": 11}, "accept-key")
    require(reused, 409, "idempotency_key_reuse")


def test_R73_plans_do_not_change_running_state_when_upgrade_is_not_carried_out(client, post):
    api = stage4_fixture(client, post)
    require(rel(post, api["feed"], "wren", "libz", "1.1.0", 0), 201)
    first = require(post(api["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    assert first["upgrades"]
    running = require(api["ops"].get("/deployments/d1"), 200).json()["deployment"]
    assert running["packages"][0]["version"] == "1.0.0"
    require(post(api["ops"], "/deployments/d2/changes", {"day": 1, "criticality": 3}), 200)
    second = require(post(api["ops"], "/plans", {"day": 1, "slots": 1}), 201).json()["plan"]
    assert any(u["deployment_id"] == "d1" and u["package"] == "libz"
               for u in second["upgrades"])
    still_running = require(api["ops"].get("/deployments/d1"), 200).json()["deployment"]
    assert still_running["packages"][0]["version"] == "1.0.0"


def test_R74_stage3_import_min_known_floor_and_byte_exact_replays(client):
    fixture_path, manifest_path = stage4_paths()["v3"]
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(client().post("/_test/import", json=fixture), 204)
    ops = client(manifest["tokens"]["ops"])
    require(ops.get("/summary?as_of=0&known=4"), 422, "validation_failed")
    require(ops.get("/summary?as_of=0&known=5"), 200)
    require(client(manifest["tokens"]["scanner"]).post(
        "/deployments/d1/scans", json={"day": 4, "packages": []},
        headers={"Idempotency-Key": "below-min-known"}), 409, "stale_time")
    for row in manifest["replays"]:
        assert_replay(client, manifest["tokens"], row)
    exported = require(ops.get("/_test/export"), 200).json()
    assert exported["version"] == 4
    assert exported["state"]["min_known"] == 5


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_R74_legacy_imports_set_min_known_and_preserve_fixture_replays(client, version):
    fixture_path, manifest_path = stage4_paths()[version]
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(client().post("/_test/import", json=fixture), 204)
    highest = manifest.get("highest_day", fixture.get("highest"))
    assert highest is not None
    ops_token = manifest["tokens"]["ops"]
    require(client(ops_token).get(f"/summary?as_of={highest}&known={highest}"), 200)
    if highest > 0:
        require(client(ops_token).get(f"/summary?as_of={highest}&known={highest - 1}"),
                422, "validation_failed")
    exported = require(client(ops_token).get("/_test/export"), 200).json()
    assert exported["version"] == 4 and exported["state"]["min_known"] == highest
    rows = (manifest.get("replays") or list(manifest.get("requests", {}).values()))
    for row in rows:
        status_field = "expected_status" if "expected_status" in row else "status"
        text_field = "expected_text" if "expected_text" in row else "response_text"
        key_field = "idempotency_key"
        assert_replay(client, manifest["tokens"], row, status_field=status_field,
                      text_field=text_field, key_field=key_field)


def test_R74_v4_export_import_roundtrip_preserves_history_acceptances_and_replays(client, post):
    api = stage4_fixture(client, post)
    require(post(api["ops"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 0,
    }), 201)
    document = require(api["ops"].get("/_test/export"), 200).json()
    assert document["version"] == 4
    tampered = copy.deepcopy(document)
    tampered["checksum"] = "foreign"
    require(client().post("/_test/import", json=tampered), 422, "validation_failed")
    assert require(api["ops"].get("/_test/export"), 200).json() == document
    require(client().post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                         "windows": [0]}],
        "feed_token": "feed-1", "scanner_token": "scanner-1", "ops_token": "ops-1",
    }), 204)
    require(client().post("/_test/import", json=document), 204)
    restored = require(client("ops-1").get("/_test/export"), 200).json()
    assert restored == document
    row = require(client("ops-1").get("/exposures"), 200).json()["exposures"][0]
    assert row["accepted_until"] == 10


@pytest.mark.skipif(os.environ.get("STAGE4_POLICY") != "starting",
                    reason="run against the container started with EXPOSURE_POLICY=starting")
def test_R76_starting_policy_leaves_accepted_exposures_off_plan(client, post):
    api = stage4_fixture(client, post)
    require(rel(post, api["feed"], "wren", "libz", "1.1.0", 0), 201)
    require(post(api["t1"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 0, "day": 0,
    }), 201)
    plan = require(post(api["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    assert plan["upgrades"] == []
