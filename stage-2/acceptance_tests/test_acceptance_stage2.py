"""Independent Stage 2 checks derived from stage-2.md and its R29-R51 ledger."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import pytest
from playwright.sync_api import sync_playwright

from test_acceptance_stage1 import advisory, client, idem, post, release, require, reset, scan


ECOS = ("plain", "wren", "heron", "crane")
IMPORT_FIXTURE = Path(os.environ.get(
    "STAGE1_EXPORT_FIXTURE", "/mnt/c/Users/mario/band-work/checks/stage1-export-fixture.json"))
IMPORT_MANIFEST = Path(os.environ.get(
    "STAGE1_EXPORT_MANIFEST", "/mnt/c/Users/mario/band-work/checks/stage1-export-manifest.json"))


def stage2_reset(client, deployments=None):
    body = {
        "teams": [{"team_id": "t1", "token": "team-1"},
                  {"team_id": "t2", "token": "team-2"}],
        "deployments": deployments or [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 4,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "feed-1", "scanner_token": "scanner-1", "ops_token": "ops-1",
    }
    return reset(client, body)


def rel(post, feed, eco, pkg, ver, day=0):
    body = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post(feed, "/releases", body)


def adv(post, feed, aid, eco, pkg, introduced, fixed, day=0, severity=75, likelihood=100):
    body = {"advisory_id": aid, "package": pkg,
            "ranges": [{"introduced": introduced, "fixed": fixed}],
            "severity": severity, "likelihood": likelihood, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post(feed, "/advisories", body)


def scan_ecos(post, scanner, dep, entries, day=0):
    return post(scanner, f"/deployments/{dep}/scans", {
        "day": day,
        "packages": [{"ecosystem": eco, "package": pkg, "version": ver}
                     for eco, pkg, ver in entries],
    })


def test_R30_R31_R32_R33_package_identity_defaults_fields_and_order(client, post):
    api = stage2_reset(client)
    for eco, ver in (("plain", "1.0.0"), ("wren", "1.0.0"),
                     ("heron", "1.0"), ("crane", "1.0")):
        response = rel(post, api["feed"], eco, "libz", ver)
        require(response, 201)
        assert response.json()["release"]["ecosystem"] == eco
    defaulted = rel(post, api["feed"], None, "liba", "1.0.0")
    require(defaulted, 201)
    assert defaulted.json()["release"]["ecosystem"] == "plain"
    for i, eco in enumerate(ECOS, start=1):
        require(adv(post, api["feed"], f"A{i}", eco, "libz", None,
                    "2.0.0" if eco in ("plain", "wren", "crane") else "2.0"), 201)
    scanned = scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
        ("heron", "libz", "1.0"), ("crane", "libz", "1.0"),
        ("plain", "liba", "1.0.0"),
    ])
    require(scanned, 200)
    packages = scanned.json()["deployment"]["packages"]
    assert [(p["ecosystem"], p["package"]) for p in packages] == [
        ("crane", "libz"), ("heron", "libz"), ("plain", "liba"),
        ("plain", "libz"), ("wren", "libz")]
    assert all("ecosystem" in p for p in packages)
    assert api["ops"].get("/deployments/d1").json()["deployment"]["packages"] == packages
    exposures = api["ops"].get("/exposures").json()["exposures"]
    assert {e["ecosystem"] for e in exposures} == set(ECOS)
    assert all("ecosystem" in e for e in exposures)
    for eco in ECOS:
        assert all(e["ecosystem"] == eco for e in
                   api["ops"].get(f"/exposures?ecosystem={eco}").json()["exposures"])


@pytest.mark.parametrize("bad", [None, "", "pip", 1, [], {}])
def test_R31_R34_invalid_ecosystem_is_422(client, post, bad):
    api = stage2_reset(client)
    if bad is None:
        require(post(api["feed"], "/releases", {
            "ecosystem": None, "package": "libz", "version": "1.0.0", "day": 0
        }), 422, "validation_failed")
    else:
        require(rel(post, api["feed"], bad, "libz", "1.0.0"), 422, "validation_failed")
    require(api["ops"].get(f"/exposures?ecosystem={bad}"), 422, "validation_failed")


def test_R30_duplicate_scan_key_is_ecosystem_package_pair(client, post):
    api = stage2_reset(client)
    for eco in ("plain", "wren"):
        require(rel(post, api["feed"], eco, "libz", "1.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], day=1),
        422, "validation_failed")


def test_R34_ecosystem_filter_combines_with_paging_and_team_scope(client, post):
    api = stage2_reset(client)
    for eco in ("plain", "wren"):
        require(rel(post, api["feed"], eco, "libz", "1.0.0"), 201)
        for i in range(3):
            require(adv(post, api["feed"], f"{eco[0]}{i}", eco, "libz", None,
                        "2.0.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
    page = api["ops"].get("/exposures?ecosystem=wren&limit=2")
    require(page, 200)
    assert len(page.json()["exposures"]) == 2 and page.json()["has_more"] is True
    last = page.json()["exposures"][-1]
    after = api["ops"].get(
        f"/exposures?ecosystem=wren&limit=2&after={last['deployment_id']}%2F{last['advisory_id']}")
    require(after, 200)
    assert len(after.json()["exposures"]) == 1
    assert all(e["ecosystem"] == "wren" for e in after.json()["exposures"])
    assert all(e["ecosystem"] == "wren" for e in
               api["t1"].get("/exposures?ecosystem=wren").json()["exposures"])


def test_R35_R38_wren_numeric_order_build_equivalence_and_validation(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.2.0-rc"), 201)
    require(rel(post, api["feed"], "wren", "libz", "1.2.0-1"), 201)
    require(rel(post, api["feed"], "wren", "libz", "1.2.0"), 201)
    require(rel(post, api["feed"], "wren", "libq", "1.0.0+build.7"), 201)
    require(rel(post, api["feed"], "wren", "libq", "1.0.0+other"), 409,
            "already_released")
    for invalid in ("1.2.0-01", "1.2.0-1000000000", "1.2.0-rc..1", "é.2.0",
                    "1.2.0+" + "x" * 59):
        require(rel(post, api["feed"], "wren", "bad", invalid), 422, "validation_failed")
    # Numeric pre-release identifiers sort above alphanumeric identifiers.
    require(adv(post, api["feed"], "Aw", "wren", "libz", "1.2.0-rc",
                "1.2.0-1"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.2.0-rc")]), 200)
    assert len(api["ops"].get("/exposures").json()["exposures"]) == 1
    require(scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.2.0-1")], day=1), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []
    # Build metadata is ignored for released-version lookup, but the scan spelling is kept.
    require(scan_ecos(post, api["scanner"], "d2", [
        ("wren", "libq", "1.0.0+new-build")], day=1), 200)
    assert api["ops"].get("/deployments/d2").json()["deployment"]["packages"][0]["version"] == "1.0.0+new-build"


def test_R35_R39_heron_epoch_trailing_zero_and_suffix_order(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "heron", "pkg", "2.0"), 201)
    require(rel(post, api["feed"], "heron", "pkg", "0!2.0.0.0.0"), 409,
            "already_released")
    for version in ("2.0.dev1", "2.0a1", "2.0b1", "2.0rc1", "2.0.post1", "1!0.1"):
        require(rel(post, api["feed"], "heron", "pkg", version), 201)
    require(rel(post, api["feed"], "heron", "bad", "1.2.3.4.5.6"), 422,
            "validation_failed")
    require(rel(post, api["feed"], "heron", "bad", "2.0rc1.post2"), 422,
            "validation_failed")
    # 1!0.1 is newer than every version in epoch zero.
    require(adv(post, api["feed"], "Ah", "heron", "pkg", "2.0", "1!0.1"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("heron", "pkg", "2.0")]), 200)
    assert len(api["ops"].get("/exposures").json()["exposures"]) == 1


def test_R35_R40_crane_order_equivalence_and_syntax(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "crane", "pkg", "1.02"), 201)
    require(rel(post, api["feed"], "crane", "pkg", "1.2"), 409, "already_released")
    for version in ("1.0~rc1", "1.0", "1.0a", "1.0.", "1.0+"):
        require(rel(post, api["feed"], "crane", "pkg", version), 201)
    require(rel(post, api["feed"], "crane", "bad", "1.0000000000"), 422,
            "validation_failed")
    require(rel(post, api["feed"], "crane", "bad", "1.0-2-3"), 422,
            "validation_failed")
    require(adv(post, api["feed"], "Ac", "crane", "pkg", "1.0~rc1", "1.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("crane", "pkg", "1.0~rc1")]), 200)
    assert len(api["ops"].get("/exposures").json()["exposures"]) == 1
    require(scan_ecos(post, api["scanner"], "d1", [("crane", "pkg", "1.0")], day=1), 200)
    assert api["ops"].get("/exposures").json()["exposures"] == []


def test_R35_R36_64_char_version_boundary_and_spelling_preservation(client, post):
    api = stage2_reset(client)
    at_limit = "1.2.3+" + "x" * 58
    over_limit = "1.2.3+" + "x" * 59
    require(rel(post, api["feed"], "wren", "pkg", at_limit), 201)
    require(rel(post, api["feed"], "wren", "pkg", over_limit), 422, "validation_failed")
    require(rel(post, api["feed"], "heron", "her", "2.0"), 201)
    require(rel(post, api["feed"], "heron", "her", "2.0.0"), 409, "already_released")
    require(adv(post, api["feed"], "Ah", "heron", "her", None, "3.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("heron", "her", "2.0.0")]), 200)
    exposure = api["ops"].get("/exposures").json()["exposures"][0]
    assert exposure["version"] == "2.0.0"


def test_R32_all_package_bearing_routes_emit_ecosystem(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], None, "libz", "1.0.0"), 201)
    require(rel(post, api["feed"], None, "libz", "2.0.0"), 201)
    created = adv(post, api["feed"], "A1", None, "libz", None, "2.0.0")
    require(created, 201)
    assert created.json()["advisory"]["ecosystem"] == "plain"
    assert api["ops"].get("/advisories/A1").json()["advisory"]["ecosystem"] == "plain"
    require(scan_ecos(post, api["scanner"], "d1", [("plain", "libz", "1.0.0")]), 200)
    dep = api["ops"].get("/deployments/d1").json()["deployment"]
    assert dep["packages"][0]["ecosystem"] == "plain"
    changed = post(api["ops"], "/deployments/d1/changes", {"day": 1, "criticality": 5})
    require(changed, 200)
    assert all("ecosystem" in u for u in
               post(api["ops"], "/plans", {"day": 1, "slots": 1}).json()["plan"]["upgrades"])
    yanked = post(api["feed"], "/yanks", {"package": "libz", "version": "2.0.0", "day": 2})
    require(yanked, 200)
    assert yanked.json()["yank"]["ecosystem"] == "plain"


def test_R41_wren_equivalent_release_range_and_scan_lookup(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "pkg", "1.0.0+one"), 201)
    require(rel(post, api["feed"], "wren", "pkg", "1.0.0+two"), 409,
            "already_released")
    require(adv(post, api["feed"], "A1", "wren", "pkg", "1.0.0+one",
                "1.0.0+two"), 422, "validation_failed")
    require(adv(post, api["feed"], "A2", "wren", "pkg", None, "2.0.0"), 201)
    scan_resp = scan_ecos(post, api["scanner"], "d1", [("wren", "pkg", "1.0.0+alternate")])
    require(scan_resp, 200)
    assert scan_resp.json()["deployment"]["packages"][0]["version"] == "1.0.0+alternate"


def test_R42_shared_slots_plain_isolation_and_frozen_deployment(client, post):
    deployments = [
        {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
         "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 4)
    ]
    api = stage2_reset(client, deployments)
    for eco, pkg, versions in (("heron", "libz", ("1.0", "2.0")),
                               ("plain", "libq", ("1.0.0", "2.0.0"))):
        for version in versions:
            require(rel(post, api["feed"], eco, pkg, version), 201)
        require(adv(post, api["feed"], f"A-{eco}", eco, pkg, None,
                    versions[1]), 201)
    for d in ("d1", "d2", "d3"):
        require(scan_ecos(post, api["scanner"], d, [
            ("heron", "libz", "1.0"), ("plain", "libq", "1.0.0")]), 200)
    # Freeze d1 today; shared heron upgrades for d2+d3 still use one slot.
    require(post(api["t1"], "/freezes", {
        "deployment_id": "d1", "from": 0, "until": 0, "day": 0}), 201)
    plan = require(post(api["ops"], "/plans", {"day": 0, "slots": 2}), 201).json()["plan"]
    heron = [u for u in plan["upgrades"] if u["ecosystem"] == "heron"]
    plain = [u for u in plan["upgrades"] if u["ecosystem"] == "plain"]
    assert {u["deployment_id"] for u in heron} == {"d2", "d3"}
    assert len(plain) == 1 and plain[0]["deployment_id"] in {"d2", "d3"}
    assert len(heron) + len(plain) == 3


def test_R43_R44_yank_equivalence_replay_refusal_and_scan_after_yank(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "wren", "libz", "1.0.0", 0), 201)
    require(rel(post, api["feed"], "wren", "libz", "1.1.0+released", 0), 201)
    require(rel(post, api["feed"], "wren", "libz", "1.2.0", 0), 201)
    require(adv(post, api["feed"], "A1", "wren", "libz", None, "1.2.0", 0), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("wren", "libz", "1.0.0")]), 200)
    body = {"ecosystem": "wren", "package": "libz", "version": "1.1.0+different", "day": 1}
    first = idem(api["feed"], "/yanks", body, "yank-key")
    require(first, 200)
    assert first.json()["yank"]["version"] == "1.1.0+released"
    replay = idem(api["feed"], "/yanks", body, "yank-key")
    assert replay.status_code == first.status_code and replay.content == first.content
    require(post(api["feed"], "/yanks", {**body, "version": "1.2.0", "day": 2}), 200)
    require(post(api["feed"], "/yanks", {**body, "day": 3}), 409, "already_yanked")
    plan = require(post(api["ops"], "/plans", {"day": 3, "slots": 2}), 201).json()["plan"]
    assert all(u["version"] != "1.1.0+released" for u in plan["upgrades"])
    still_reportable = scan_ecos(post, api["scanner"], "d1", [
        ("wren", "libz", "1.1.0+scanned")], day=4)
    require(still_reportable, 200)
    assert api["ops"].get("/deployments/d1").json()["deployment"]["packages"][0]["version"] == "1.1.0+scanned"


def test_R43_yank_auth_validation_and_unknown_release(client, post):
    api = stage2_reset(client)
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    require(client().post("/yanks", json=body), 401, "unauthenticated")
    require(post(api["ops"], "/yanks", body), 403, "forbidden")
    require(post(api["feed"], "/yanks", {**body, "extra": True}), 422,
            "validation_failed")
    require(post(api["feed"], "/yanks", body), 409, "unknown_release")


def test_R45_R46_freeze_permissions_ranges_and_planning_boundaries(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "plain", "libz", "1.0.0"), 201)
    require(rel(post, api["feed"], "plain", "libz", "2.0.0"), 201)
    require(adv(post, api["feed"], "A1", "plain", "libz", None, "2.0.0"), 201)
    for d in ("d1", "d2"):
        require(scan_ecos(post, api["scanner"], d, [("plain", "libz", "1.0.0")]), 200)
    body = {"deployment_id": "d1", "from": 2, "until": 3, "day": 0}
    require(post(api["feed"], "/freezes", body), 403, "forbidden")
    require(post(api["t2"], "/freezes", body), 404, "not_found")
    require(post(api["t1"], "/freezes", {**body, "from": -1}), 422,
            "validation_failed")
    require(post(api["t1"], "/freezes", {**body, "until": 1}), 422,
            "validation_failed")
    require(post(api["t1"], "/freezes", body), 201)
    # Freeze endpoints are inclusive: day 1 and day 4 are eligible, days 2 and 3 are not.
    p1 = require(post(api["ops"], "/plans", {"day": 1, "slots": 2}), 201).json()["plan"]
    p2 = require(post(api["ops"], "/plans", {"day": 2, "slots": 2}), 201).json()["plan"]
    p3 = require(post(api["ops"], "/plans", {"day": 3, "slots": 2}), 201).json()["plan"]
    p4 = require(post(api["ops"], "/plans", {"day": 4, "slots": 2}), 201).json()["plan"]
    assert any(u["deployment_id"] == "d1" for u in p1["upgrades"])
    assert all(u["deployment_id"] != "d1" for u in p2["upgrades"])
    assert all(u["deployment_id"] != "d1" for u in p3["upgrades"])
    assert any(u["deployment_id"] == "d1" for u in p4["upgrades"])


def test_R45_freeze_refusals_are_idempotent_before_stale_and_state(client, post):
    api = stage2_reset(client)
    missing = {"deployment_id": "missing", "from": 2, "until": 3, "day": 2}
    first = idem(api["ops"], "/freezes", missing, "missing-freeze")
    require(first, 404, "not_found")
    require(rel(post, api["feed"], None, "advance", "1.0.0", day=3), 201)
    replay = idem(api["ops"], "/freezes", missing, "missing-freeze")
    assert replay.status_code == first.status_code and replay.content == first.content


def test_R47_v1_import_continuation_verbatim_replay_and_tamper_no_change(client, post):
    assert IMPORT_FIXTURE.is_file() and IMPORT_MANIFEST.is_file(), "Stage 1 export fixture missing"
    document = json.loads(IMPORT_FIXTURE.read_text(encoding="utf-8"))
    manifest = json.loads(IMPORT_MANIFEST.read_text(encoding="utf-8"))
    api = stage2_reset(client)
    require(client().post("/_test/import", json=document), 204)
    ops = client(manifest["tokens"]["ops"])
    summary = require(ops.get("/summary"), 200).json()
    assert summary == manifest["summary"]
    dep = require(ops.get("/deployments/d1"), 200).json()["deployment"]
    assert all(p["ecosystem"] == "plain" for p in dep["packages"])
    assert {p["package"] for p in dep["packages"]} == {"libq", "libz"}
    assert client(manifest["tokens"]["t1_retired"]).get("/deployments/d1").status_code == 401
    for record in manifest["requests"].values():
        response = idem(client(record["token"]), record["path"], record["body"],
                        record["idempotency_key"])
        assert response.status_code == record["status"]
        assert response.text == record["response_text"]
    bad = copy.deepcopy(document)
    bad["version"] = 999
    before = ops.get("/summary").json()
    require(client().post("/_test/import", json=bad), 422, "validation_failed")
    assert ops.get("/summary").json() == before
    require(rel(post, client(manifest["tokens"]["feed"]), "wren", "libz", "1.0.0", day=5), 201)
    assert ops.get("/summary").json()["day"] == 5


def test_R47_v2_export_import_keeps_ecosystems_yanks_and_freezes(client, post):
    api = stage2_reset(client)
    require(rel(post, api["feed"], "heron", "libz", "2.0"), 201)
    require(rel(post, api["feed"], "heron", "libz", "3.0"), 201)
    require(adv(post, api["feed"], "A1", "heron", "libz", None, "3.0"), 201)
    require(scan_ecos(post, api["scanner"], "d1", [("heron", "libz", "2.0")]), 200)
    require(post(api["feed"], "/yanks", {"ecosystem": "heron", "package": "libz",
                                            "version": "3.0", "day": 1}), 200)
    require(post(api["t1"], "/freezes", {"deployment_id": "d1", "from": 2,
                                            "until": 4, "day": 1}), 201)
    exported = require(api["ops"].get("/_test/export"), 200).json()
    before = api["ops"].get("/exposures").json()
    require(client().post("/_test/reset", json={
        "teams": [{"team_id": "t1", "token": "team-1"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1,
                         "windows": [0]}],
        "feed_token": "feed-1", "scanner_token": "scanner-1", "ops_token": "ops-1",
    }), 204)
    require(client().post("/_test/import", json=exported), 204)
    assert client("ops-1").get("/exposures").json() == before
    require(post(client("ops-1"), "/plans", {"day": 2, "slots": 2}), 201)
    assert all(p["ecosystem"] == "heron" for p in
               client("ops-1").get("/deployments/d1").json()["deployment"]["packages"])


def _dashboard_fixture(client, post):
    api = stage2_reset(client, [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                 "windows": [0, 1, 2, 3, 4, 5, 6]}])
    by_eco = {eco: "1.0.0" if eco in ("plain", "wren", "crane") else "1.0" for eco in ECOS}
    for eco, version in by_eco.items():
        require(rel(post, api["feed"], eco, "libz", version), 201)
    for i in range(60):
        eco = ECOS[i % len(ECOS)]
        fixed = "2.0" if eco == "heron" else "2.0.0"
        severity = 95 if i in (0, 1) else 50
        require(adv(post, api["feed"], f"A{i:03d}", eco, "libz", None, fixed,
                    severity=severity), 201)
    require(scan_ecos(post, api["scanner"], "d1", [
        (eco, "libz", version) for eco, version in by_eco.items()]), 200)
    require(post(api["feed"], "/advisories/A000/exploited", {"day": 1}), 200)
    require(rel(post, api["feed"], None, "clock", "1.0.0", day=8), 201)
    return api


def test_R48_dashboard_public_html_and_non_get_405(client):
    api = stage2_reset(client)
    response = client().get("/dashboard")
    require(response, 200)
    content_type = next((value for key, value in response.headers.items()
                         if key.lower() == "content-type"), "")
    assert content_type.lower().startswith("text/html; charset=utf-8")
    require(client().post("/dashboard", json={}), 405, "method_not_allowed")


def test_R49_R50_dashboard_auth_filter_refresh_rows_and_no_external_assets(client, post):
    api = _dashboard_fixture(client, post)
    base = os.environ.get("STAGE1_BASE_URL", "http://127.0.0.1:8080")
    origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
    outside = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.on("request", lambda request: outside.append(request.url)
                if f"{urlparse(request.url).scheme}://{urlparse(request.url).netloc}" != origin else None)
        page.goto(base.rstrip("/") + "/dashboard")
        assert page.locator('[data-testid^="summary-"]:visible').count() == 0
        assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
        assert page.locator('[data-testid="dashboard-error"]:visible').count() == 0
        page.get_by_test_id("dashboard-token").fill("ops-1")
        page.get_by_test_id("dashboard-open").click()
        page.wait_for_selector('[data-testid="summary-risk"]:visible')
        summary = api["ops"].get("/summary").json()
        for name, value in (("day", "day"), ("open-exposures", "open_exposures"),
                            ("overdue", "overdue"), ("exploited-open", "exploited_open"),
                            ("risk", "risk")):
            assert page.get_by_test_id(f"summary-{name}").inner_text().strip() == str(summary[value])
        select = page.get_by_test_id("exposures-ecosystem")
        assert set(select.locator("option").evaluate_all("els => els.map(e => e.value)")) == {
            "", "plain", "wren", "heron", "crane"}
        rows = page.get_by_test_id("exposures").locator(":scope > *")
        expected = api["ops"].get("/exposures").json()["exposures"][:50]
        assert rows.count() == 50
        ids = [row.get_attribute("data-testid") for row in rows.all()]
        assert ids == [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in expected]
        # Check text and enum state for each emitted row, including precedence and plain numbers.
        for item in expected:
            row = f"exposure-{item['deployment_id']}/{item['advisory_id']}"
            assert page.get_by_test_id(row + "-package").inner_text().strip() == \
                f"{item['ecosystem']} {item['package']}"
            assert page.get_by_test_id(row + "-version").inner_text().strip() == item["version"]
            due = page.get_by_test_id(row + "-due").inner_text().strip()
            assert due.isdecimal() and due == str(item["fix_by"])
            state = ("exploited" if item["exploited"] else
                     "overdue" if item["overdue"] else "open")
            assert page.get_by_test_id(row + "-state").inner_text().strip() == state
        select.select_option("wren")
        page.wait_for_timeout(100)
        filtered = [row.get_attribute("data-testid") for row in
                    page.get_by_test_id("exposures").locator(":scope > *").all()]
        expected_wren = api["ops"].get("/exposures?ecosystem=wren").json()["exposures"][:50]
        assert filtered == [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                            for e in expected_wren]
        token_value = page.get_by_test_id("dashboard-token").input_value()
        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_timeout(100)
        assert page.get_by_test_id("dashboard-token").input_value() == token_value
        assert select.input_value() == "wren"
        page.get_by_test_id("dashboard-token").fill("team-1")
        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_selector('[data-testid="dashboard-error"]:visible')
        assert page.locator('[data-testid^="summary-"]:visible').count() == 0
        assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
        assert page.get_by_test_id("dashboard-error").inner_text().strip()
        browser.close()
    assert outside == []


@pytest.mark.parametrize("bad_token", ["", "bogus", "team-1", "feed-1", "scanner-1"])
def test_R49_dashboard_rejects_non_ops_tokens_without_exposing_fleet(client, bad_token):
    stage2_reset(client)
    base = os.environ.get("STAGE1_BASE_URL", "http://127.0.0.1:8080")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(base.rstrip("/") + "/dashboard")
        page.get_by_test_id("dashboard-token").fill(bad_token)
        page.get_by_test_id("dashboard-open").click()
        page.wait_for_selector('[data-testid="dashboard-error"]:visible')
        assert page.locator('[data-testid^="summary-"]:visible').count() == 0
        assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
        browser.close()


def test_R49_dashboard_hides_fleet_after_team_token_is_retired(client, post):
    api = stage2_reset(client)
    require(post(api["ops"], "/tokens", {
        "team_id": "t1", "token": "team-1-new", "day": 0}), 200)
    base = os.environ.get("STAGE1_BASE_URL", "http://127.0.0.1:8080")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(base.rstrip("/") + "/dashboard")
        page.get_by_test_id("dashboard-token").fill("team-1")
        page.get_by_test_id("dashboard-open").click()
        page.wait_for_selector('[data-testid="dashboard-error"]:visible')
        assert page.locator('[data-testid^="summary-"]:visible').count() == 0
        assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
        browser.close()


def test_R49_dashboard_hides_fleet_after_team_token_is_retired(client, post):
    api = stage2_reset(client)
    require(post(api["ops"], "/tokens", {
        "team_id": "t1", "token": "team-1-new", "day": 0}), 200)
    base = os.environ.get("STAGE1_BASE_URL", "http://127.0.0.1:8080")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(base.rstrip("/") + "/dashboard")
        page.get_by_test_id("dashboard-token").fill("team-1")
        page.get_by_test_id("dashboard-open").click()
        page.wait_for_selector('[data-testid="dashboard-error"]:visible')
        assert page.locator('[data-testid^="summary-"]:visible').count() == 0
        assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
        browser.close()

