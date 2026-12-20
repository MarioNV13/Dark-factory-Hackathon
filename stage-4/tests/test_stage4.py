"""Stage 4: amendments and withdrawals, exploits found late, late scans, reading what was
known, accepted risk, failed upgrades, stage-3 imports and the stage-4 starting policy."""
from __future__ import annotations

import json
import pathlib

import pytest

from conftest import FEED, OPS, SCANNER, Client, fleet_body
from app import planner
from app.state import State

T1, T2 = "tok-t1", "tok-t2"
CHECKS = pathlib.Path(__file__).resolve().parents[3] / "checks"


def release(api, package, version, day=0, eco="plain"):
    return api.post("/releases", {"ecosystem": eco, "package": package, "version": version,
                                  "day": day}, FEED)


def advise(api, advisory_id, package, fixed, day=0, severity=50, introduced=None, eco="plain"):
    return api.post("/advisories", {
        "advisory_id": advisory_id, "ecosystem": eco, "package": package,
        "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
        "likelihood": 10, "day": day}, FEED)


def scan(api, deployment_id, day, **running):
    return api.post(f"/deployments/{deployment_id}/scans", {"day": day, "packages": [
        {"package": p, "version": v} for p, v in sorted(running.items())]}, SCANNER)


def rows(api, query="", token=OPS):
    status, body = api.get("/exposures", token, query)
    assert status == 200, body
    return body["exposures"]


def pick(rows_, *names):
    return [tuple(r[n] for n in names) for r in rows_]


def libz(api):
    """libz 1.0.0-1.2.0, A1 (severity 50) below 1.1.0, d3 running 1.0.0 from day 0."""
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert release(api, "libz", version)[0] == 201
    assert advise(api, "A1", "libz", "1.1.0")[0] == 201
    assert scan(api, "d3", 0, libz="1.0.0")[0] == 200


def bump(api, day):
    """Raise the highest accepted day."""
    assert release(api, "filler", f"1.0.{day}", day=day)[0] == 201


# ---- amendments and withdrawals -------------------------------------------------------

def test_advisory_records_carry_revision_days(api):
    libz(api)
    status, body = api.get("/advisories/A1", OPS)
    assert status == 200
    assert body["advisory"]["amended_day"] is None and body["advisory"]["withdrawn_day"] is None


def test_range_amendment_opens_and_closes(api):
    libz(api)
    assert scan(api, "d1", 2, libz="1.1.0")[0] == 200
    status, body = api.post("/advisories/A1/amendments", {
        "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, FEED)
    assert status == 200
    assert body["advisory"]["amended_day"] == 3
    assert body["advisory"]["ranges"] == [{"introduced": None, "fixed": "1.2.0"}]
    assert body["advisory"]["severity"] == 50
    assert pick(rows(api), "deployment_id", "opened_day") == [("d1", 3), ("d3", 0)]
    assert pick(rows(api, "as_of=2"), "deployment_id") == [("d3",)]
    status, _ = api.post("/advisories/A1/amendments", {
        "day": 5, "ranges": [{"introduced": "1.0.5", "fixed": "1.2.0"}]}, FEED)
    assert status == 200
    assert pick(rows(api), "deployment_id", "opened_day") == [("d1", 3)]
    assert pick(rows(api, "as_of=4"), "deployment_id") == [("d1",), ("d3",)]


def test_severity_amendment_moves_fix_by_by_the_day_read(api):
    libz(api)                                    # severity 50: 90 days
    bump(api, 100)
    assert rows(api)[0]["fix_by"] == 90 and rows(api)[0]["overdue"] is True
    status, _ = api.post("/advisories/A1/amendments", {"day": 101, "severity": 30}, FEED)
    assert status == 200                         # severity 30: 180 days
    now = rows(api)[0]
    assert now["fix_by"] == 180 and now["overdue"] is False and now["opened_day"] == 0
    then = rows(api, "as_of=100")[0]
    assert then["fix_by"] == 90 and then["overdue"] is True
    summary = api.get("/summary", OPS)[1]
    assert summary["overdue"] == 0 and summary["risk"] == 1 * 30
    assert api.get("/summary", OPS, "as_of=100")[1]["risk"] == 1 * 50 * 5


def test_withdrawal_closes_and_refuses_further_changes(api):
    libz(api)
    status, body = api.post("/advisories/A1/withdrawal", {"day": 4}, FEED)
    assert status == 200 and body["advisory"]["withdrawn_day"] == 4
    assert rows(api) == []
    assert len(rows(api, "as_of=3")) == 1
    for path, body in (("withdrawal", {"day": 4}), ("amendments", {"day": 4, "severity": 1}),
                       ("exploited", {"day": 4})):
        status, answer = api.post(f"/advisories/A1/{path}", body, FEED)
        assert (status, answer["error"]["code"]) == (409, "withdrawn")
    assert scan(api, "d1", 5, libz="1.0.0")[0] == 200
    assert rows(api) == []
    assert api.get("/summary", OPS)[1]["open_exposures"] == 0


def test_amendment_and_withdrawal_validation(api):
    libz(api)
    assert advise(api, "H1", "hz", "2.0", eco="heron")[0] == 201
    cases = [
        ("/advisories/A1/amendments", {"day": 1}),
        ("/advisories/A1/amendments", {"day": 1, "severity": 101}),
        ("/advisories/A1/amendments", {"day": 1, "severity": 5, "extra": 1}),
        ("/advisories/A1/amendments", {"day": 1, "ranges": []}),
        ("/advisories/A1/amendments", {"day": 1, "ranges": [{"introduced": None,
                                                              "fixed": "1.0"}]}),
        ("/advisories/H1/amendments", {"day": 1, "ranges": [{"introduced": None,
                                                              "fixed": "2.0-x"}]}),
        ("/advisories/A1/withdrawal", {"day": 1, "severity": 5}),
        ("/advisories/A1/withdrawal", {}),
    ]
    for path, body in cases:
        status, answer = api.post(path, body, FEED)
        assert (status, answer["error"]["code"]) == (422, "validation_failed"), (path, body)
    assert api.post("/advisories/H1/amendments", {"day": 1, "ranges": [
        {"introduced": None, "fixed": "2.0.post1"}]}, FEED)[0] == 200
    assert api.post("/advisories/NOPE/amendments", {"day": 1, "severity": 5}, FEED)[0] == 404
    assert api.post("/advisories/A1/amendments", {"day": 1, "severity": 5}, OPS)[0] == 403
    assert api.post("/advisories/A1/withdrawal", {"day": 1}, SCANNER)[0] == 403
    bump(api, 3)
    status, answer = api.post("/advisories/A1/amendments", {"day": 2, "severity": 5}, FEED)
    assert (status, answer["error"]["code"]) == (409, "stale_time")


def test_amendment_replays(api):
    libz(api)
    first = api.post("/advisories/A1/amendments", {"day": 1, "severity": 70}, FEED, key="am")
    again = api.post("/advisories/A1/amendments", {"day": 1, "severity": 70}, FEED, key="am")
    assert first == again and first[0] == 200
    other = api.post("/advisories/A1/amendments", {"day": 1, "severity": 71}, FEED, key="am")
    assert other[1]["error"]["code"] == "idempotency_key_reuse"
    assert api.get("/advisories/A1", OPS)[1]["advisory"]["severity"] == 70


# ---- exploits found late --------------------------------------------------------------

def test_exploited_since(api):
    libz(api)
    advise(api, "A2", "libz", "1.1.0", day=2)
    for body in ({"day": 5, "since": 6}, {"day": 5, "since": -1}, {"day": 5, "since": "2"},
                 {"day": 5, "since": None}, {"day": 5, "since": 2.0}, {"day": 5, "when": 2}):
        status, answer = api.post("/advisories/A2/exploited", body, FEED)
        assert (status, answer["error"]["code"]) == (422, "validation_failed"), body
    status, answer = api.post("/advisories/A2/exploited", {"day": 5, "since": 1}, FEED)
    assert (status, answer["error"]["code"]) == (409, "before_publication")
    status, answer = api.post("/advisories/A2/exploited", {"day": 5, "since": 2}, FEED)
    assert status == 200 and answer["advisory"]["exploited_day"] == 2
    status, answer = api.post("/advisories/A2/exploited", {"day": 5, "since": 2}, FEED)
    assert (status, answer["error"]["code"]) == (409, "already_exploited")
    status, answer = api.post("/advisories/A1/exploited", {"day": 6}, FEED)
    assert answer["advisory"]["exploited_day"] == 6


def test_late_flag_is_not_known_before_it_came(api):
    libz(api)
    bump(api, 4)
    assert api.post("/advisories/A1/exploited", {"day": 6, "since": 2}, FEED)[0] == 200
    assert rows(api, "as_of=3")[0]["exploited"] is True
    assert rows(api, "as_of=3&known=5")[0]["exploited"] is False
    assert rows(api, "as_of=3&known=6")[0]["exploited"] is True
    assert api.get("/summary", OPS, "as_of=3&known=5")[1]["exploited_open"] == 0
    assert api.get("/summary", OPS, "as_of=3")[1]["risk"] == 50 * 10


# ---- late scans -----------------------------------------------------------------------

def test_late_scan_floor(api):
    libz(api)
    bump(api, 20)
    status, answer = scan(api, "d2", 5, libz="1.0.0")
    assert (status, answer["error"]["code"]) == (409, "stale_time")
    assert scan(api, "d2", 6, libz="1.0.0")[0] == 200
    status, answer = release(api, "late", "1.0.0", day=19)
    assert (status, answer["error"]["code"]) == (409, "stale_time")
    assert api.post("/deployments/d2/changes", {"day": 19, "criticality": 1}, OPS)[0] == 409


def test_late_scan_rewrites_the_days_it_covers(api):
    libz(api)
    assert scan(api, "d1", 10, libz="1.1.0")[0] == 200     # d1 clean from day 10
    bump(api, 20)
    assert scan(api, "d1", 6, libz="1.0.0")[0] == 200      # ...but exposed days 6-9
    assert pick(rows(api, "deployment_id=d1"), "opened_day") == []
    assert pick(rows(api, "as_of=8&deployment_id=d1"), "opened_day", "version") == [(6, "1.0.0")]
    assert rows(api, "as_of=10&deployment_id=d1") == []
    assert rows(api, "as_of=5&deployment_id=d1") == []
    view = api.get("/deployments/d1", OPS)[1]["deployment"]
    assert view["last_scan_day"] == 10 and view["packages"][0]["version"] == "1.1.0"
    then = api.get("/deployments/d1", OPS, "as_of=7")[1]["deployment"]
    assert then["last_scan_day"] == 6 and then["packages"][0]["version"] == "1.0.0"
    assert scan(api, "d1", 8, libz="1.0.0")[0] == 200       # nothing changes on day 8
    assert pick(rows(api, "as_of=9&deployment_id=d1"), "opened_day") == [(6,)]


def test_late_scan_after_the_last_one_changes_now(api):
    libz(api)
    assert scan(api, "d2", 3, libz="1.1.0")[0] == 200
    bump(api, 10)
    assert scan(api, "d2", 5, libz="1.0.0")[0] == 200
    assert pick(rows(api, "deployment_id=d2"), "opened_day") == [(5,)]
    assert api.get("/deployments/d2", OPS)[1]["deployment"]["last_scan_day"] == 5


def test_late_scan_pulls_opened_day_earlier_and_splits(api):
    libz(api)
    assert scan(api, "d1", 8, libz="1.0.0")[0] == 200       # exposed from 8
    bump(api, 12)
    assert scan(api, "d1", 4, libz="1.0.0")[0] == 200       # known now: from 4
    assert pick(rows(api, "deployment_id=d1"), "opened_day", "fix_by") == [(4, 94)]
    assert scan(api, "d1", 6, libz="1.1.0")[0] == 200       # clean on 6 and 7
    assert pick(rows(api, "deployment_id=d1"), "opened_day") == [(8,)]
    assert pick(rows(api, "as_of=5&deployment_id=d1"), "opened_day") == [(4,)]
    assert rows(api, "as_of=7&deployment_id=d1") == []


def test_same_day_scans_follow_acceptance_order(api):
    libz(api)
    bump(api, 5)
    assert scan(api, "d1", 3, libz="1.0.0")[0] == 200
    assert scan(api, "d1", 3, libz="1.1.0")[0] == 200
    assert rows(api, "deployment_id=d1") == []
    assert api.get("/deployments/d1", OPS, "as_of=3")[1]["deployment"]["packages"][0][
        "version"] == "1.1.0"


# ---- reading what was known -----------------------------------------------------------

def test_known_validation(api):
    libz(api)
    bump(api, 6)
    for query in ("known=3", "as_of=3&known=2", "as_of=3&known=7", "as_of=3&known=03",
                  "as_of=3&known=", "as_of=3&known=x", "as_of=3&known=-1"):
        assert api.get("/exposures", OPS, query)[0] == 422, query
        assert api.get("/summary", OPS, query)[0] == 422, query
    assert api.get("/exposures", OPS, "as_of=x&known=x")[1]["error"]["message"].startswith(
        "as_of")
    assert api.get("/exposures", OPS, "as_of=3&known=x&deployment_id=nope")[0] == 422
    assert api.get("/exposures", OPS, "as_of=3&known=3&deployment_id=nope")[0] == 404
    assert api.get("/exposures", OPS, "as_of=3&known=6")[0] == 200


def test_known_hides_late_scans_received_after(api):
    libz(api)
    bump(api, 4)
    bump(api, 7)
    assert scan(api, "d1", 2, libz="1.0.0")[0] == 200       # arrives on day 7
    assert pick(rows(api, "as_of=3"), "deployment_id") == [("d1",), ("d3",)]
    assert pick(rows(api, "as_of=3&known=4"), "deployment_id") == [("d3",)]
    assert pick(rows(api, "as_of=3&known=6"), "deployment_id") == [("d3",)]
    assert pick(rows(api, "as_of=3&known=7"), "deployment_id") == [("d1",), ("d3",)]
    assert api.get("/summary", OPS, "as_of=3&known=4")[1]["open_exposures"] == 1
    assert api.get("/summary", OPS, "as_of=3&known=7")[1]["open_exposures"] == 2
    assert pick(rows(api, "as_of=3&known=4", T1), "deployment_id") == [("d3",)]


def test_known_reads_keep_after_later_late_scans(api):
    libz(api)
    bump(api, 4)
    assert scan(api, "d1", 2, libz="1.0.0")[0] == 200       # arrives on day 4

    def known_reads(highest):
        return {(as_of, known): pick(rows(api, f"as_of={as_of}&known={known}"),
                                     "deployment_id", "opened_day")
                for known in range(highest + 1) for as_of in range(known + 1)}
    first = known_reads(4)
    assert first[(3, 3)] == [("d3", 0)] and first[(3, 4)] == [("d1", 2), ("d3", 0)]
    bump(api, 9)
    assert scan(api, "d1", 5, libz="1.1.0")[0] == 200       # arrives on day 9, closes d1
    assert scan(api, "d2", 3, libz="1.0.0")[0] == 200       # arrives on day 9, opens d2
    second = known_reads(9)
    assert {k: v for k, v in second.items() if k[1] <= 4} == first
    assert second[(6, 8)] == [("d1", 2), ("d3", 0)]
    assert second[(6, 9)] == [("d2", 3), ("d3", 0)]
    assert second[(4, 9)] == [("d1", 2), ("d2", 3), ("d3", 0)]
    api.restart()
    assert known_reads(9) == second


def test_known_with_a_late_scan_that_closes(api):
    libz(api)
    assert scan(api, "d1", 1, libz="1.0.0")[0] == 200
    bump(api, 5)
    assert scan(api, "d1", 2, libz="1.1.0")[0] == 200       # d1 was clean from day 2
    assert pick(rows(api, "as_of=3"), "deployment_id") == [("d3",)]
    assert pick(rows(api, "as_of=3&known=4"), "deployment_id", "version") == \
        [("d1", "1.0.0"), ("d3", "1.0.0")]


# ---- accepted risk --------------------------------------------------------------------

def test_acceptance_effects(api):
    libz(api)
    status, body = api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                             "until": 20, "day": 5}, T1)
    assert status == 201
    assert body == {"acceptance": {"deployment_id": "d3", "advisory_id": "A1", "from": 5,
                                   "until": 20}}
    assert rows(api)[0]["accepted_until"] == 20
    summary = api.get("/summary", OPS)[1]
    assert summary["risk"] == 0 and summary["open_exposures"] == 1
    assert api.get("/summary", OPS, "as_of=4")[1]["risk"] == 50
    assert rows(api, "as_of=4")[0]["accepted_until"] is None
    assert api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                     "until": 30, "day": 6}, OPS)[0] == 201
    assert rows(api)[0]["accepted_until"] == 30
    assert rows(api, "as_of=5")[0]["accepted_until"] == 20
    bump(api, 200)
    late = rows(api)[0]
    assert late["accepted_until"] is None and late["overdue"] is True
    assert rows(api, "as_of=30")[0]["overdue"] is False


def test_acceptance_refusals(api):
    libz(api)
    body = {"deployment_id": "d3", "advisory_id": "A1", "until": 9, "day": 1}
    assert api.post("/acceptances", body, FEED)[0] == 403
    assert api.post("/acceptances", body, SCANNER)[0] == 403
    status, answer = api.post("/acceptances", body, T2)
    assert (status, answer["error"]["code"]) == (404, "not_found")
    status, answer = api.post("/acceptances", {**body, "deployment_id": "nope"}, OPS)
    assert (status, answer["error"]["code"]) == (404, "not_found")
    for advisory_id in ("A9", "A1"):
        target = "d1" if advisory_id == "A1" else "d3"
        status, answer = api.post("/acceptances", {**body, "deployment_id": target,
                                                   "advisory_id": advisory_id}, T1)
        assert (status, answer["error"]["code"]) == (409, "not_exposed")
    for bad in ({**body, "until": 0}, {**body, "extra": 1}, {**body, "until": "9"},
                {k: v for k, v in body.items() if k != "until"},
                {**body, "advisory_id": "a b"}):
        status, answer = api.post("/acceptances", bad, T1)
        assert (status, answer["error"]["code"]) == (422, "validation_failed"), bad
    assert api.post("/acceptances", {**body, "until": 1}, T1)[0] == 201
    first = api.post("/acceptances", body, T1, key="acc")
    assert api.post("/acceptances", body, T1, key="acc") == first
    bump(api, 3)
    status, answer = api.post("/acceptances", body, T1)
    assert (status, answer["error"]["code"]) == (409, "stale_time")


@pytest.mark.parametrize("policy", ["optimized", "starting"])
def test_rule_four_does_not_count_accepted_exposures(tmp_path, policy):
    api = Client(tmp_path, policy)
    assert api.call("POST", "/_test/reset", fleet_body())[0] == 204
    libz(api)
    assert api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                     "until": 10, "day": 1}, T1)[0] == 201
    early = api.post("/plans", {"day": 1, "slots": 3}, OPS)[1]["plan"]["upgrades"]
    if policy == "starting":
        assert early == []          # rule 4 allows the empty plan; the optimized policy may
    assert len(early) <= 1          # still use a slot it values
    later = Client(tmp_path / "later", policy)
    assert later.call("POST", "/_test/reset", fleet_body())[0] == 204
    libz(later)
    assert later.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                       "until": 10, "day": 1}, T1)[0] == 201
    upgrades = later.post("/plans", {"day": 11, "slots": 3}, OPS)[1]["plan"]["upgrades"]
    assert [(u["deployment_id"], u["package"]) for u in upgrades] == [("d3", "libz")]


def test_starting_policy_leaves_accepted_exposures_off_the_list(tmp_path):
    api = Client(tmp_path, "starting")
    assert api.call("POST", "/_test/reset", fleet_body())[0] == 204
    libz(api)
    release(api, "libq", "1.0.0")
    release(api, "libq", "2.0.0")
    advise(api, "Q1", "libq", "2.0.0", severity=10)
    assert scan(api, "d3", 0, libz="1.0.0", libq="1.0.0")[0] == 200
    assert api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                     "until": 10, "day": 1}, OPS)[0] == 201
    upgrades = api.post("/plans", {"day": 1, "slots": 1}, OPS)[1]["plan"]["upgrades"]
    assert [(u["package"], u["version"]) for u in upgrades] == [("libq", "2.0.0")]


# ---- upgrades that fail ---------------------------------------------------------------

def test_plans_never_change_what_runs(api):
    libz(api)
    first = api.post("/plans", {"day": 1, "slots": 2}, OPS)[1]["plan"]["upgrades"]
    assert first
    assert api.get("/deployments/d3", OPS)[1]["deployment"]["packages"][0]["version"] == "1.0.0"
    again = api.post("/plans", {"day": 2, "slots": 2}, OPS)[1]["plan"]["upgrades"]
    assert [(u["deployment_id"], u["package"]) for u in again] == [("d3", "libz")]
    assert len(rows(api)) == 1


def test_reliability_reads_plans_and_scans(api):
    libz(api)
    state = api.service.state
    assert api.post("/plans", {"day": 1, "slots": 1}, OPS)[0] == 201
    silent = planner.Reliability(state, 2).needed("d3", ("plain", "libz"))
    assert 0 < silent < 1
    assert scan(api, "d3", 2, libz="1.0.0")[0] == 200       # failed: still needed
    assert planner.Reliability(state, 2).needed("d3", ("plain", "libz")) == 1.0
    assert planner.Reliability(state, 20).needed("d3", ("plain", "libz")) == 1.0


# ---- state transfer -------------------------------------------------------------------

def history(api):
    libz(api)
    assert scan(api, "d1", 2, libz="1.0.0")[0] == 200
    assert api.post("/advisories/A1/amendments", {"day": 3, "severity": 80}, FEED)[0] == 200
    assert advise(api, "A2", "libz", "1.2.0", day=3)[0] == 201
    bump(api, 6)
    assert api.post("/advisories/A2/exploited", {"day": 7, "since": 4}, FEED)[0] == 200
    assert scan(api, "d2", 1, libz="1.1.0")[0] == 200
    assert api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A2",
                                     "until": 40, "day": 7}, T1)[0] == 201
    assert api.post("/advisories/A1/withdrawal", {"day": 8}, FEED)[0] == 200
    assert api.post("/plans", {"day": 8, "slots": 2}, OPS)[0] == 201


def reads(api):
    found = {}
    for as_of in range(9):
        found[as_of] = (rows(api, f"as_of={as_of}"), api.get("/summary", OPS, f"as_of={as_of}"),
                        api.get("/deployments/d2", OPS, f"as_of={as_of}"))
        for known in range(as_of, 9):
            found[(as_of, known)] = (rows(api, f"as_of={as_of}&known={known}"),
                                     api.get("/summary", OPS, f"as_of={as_of}&known={known}"))
    return found


def test_state_survives_restart_export_and_import(api, tmp_path):
    history(api)
    before = reads(api)
    assert before[(4, 6)][0] != before[4][0]                 # the late scan, unknown on 6
    api.restart()
    assert reads(api) == before
    doc = api.call("GET", "/_test/export")[1]
    assert doc["version"] == 4
    other = Client(tmp_path / "other")
    assert other.call("POST", "/_test/import", doc)[0] == 204
    assert other.call("GET", "/_test/export")[1] == doc
    assert reads(other) == before
    other.restart()
    assert reads(other) == before
    tampered = json.loads(json.dumps(doc))
    tampered["state"]["scans"][0][1] = 1
    assert other.call("POST", "/_test/import", tampered)[0] == 422
    tampered["checksum"] = __import__("app.engine", fromlist=["checksum"]).checksum(
        tampered["state"])
    del tampered["state"]["acceptances"]
    tampered["checksum"] = __import__("app.engine", fromlist=["checksum"]).checksum(
        tampered["state"])
    assert other.call("POST", "/_test/import", tampered)[0] == 422
    assert reads(other) == before


def same_as_rebuilt(state):
    """Every deployment's live exposures (in order) and view equal a rebuild from scratch."""
    def shown(x):
        return None if x is None else (
            [(r["advisory_id"], r["opened_day"], r["closed"]) for r in x["made"]],
            [(a, r["opened_day"]) for a, r in x["held"].items()], x["running"])
    for deployment_id in state.deployments:
        assert shown(state.live.get(deployment_id)) == shown(state.rebuild(deployment_id))


def test_incremental_and_rebuilt_exposures_agree(api):
    history(api)
    state = api.service.state
    same_as_rebuilt(state)
    for deployment_id in state.deployments:
        kept = list((state.exposures.get(deployment_id) or {}).items())
        state.sync(deployment_id)                 # worked out in full again
        assert kept == list((state.exposures.get(deployment_id) or {}).items())


def test_late_scans_resume_like_a_rebuild(api):
    libz(api)
    assert release(api, "libq", "2.0.0")[0] == 201
    assert release(api, "libq", "2.1.0")[0] == 201
    assert advise(api, "Q1", "libq", "2.1.0")[0] == 201
    assert scan(api, "d1", 1, libz="1.0.0", libq="2.0.0")[0] == 200
    assert scan(api, "d1", 3, libz="1.1.0", libq="2.0.0")[0] == 200
    assert api.post("/advisories/A1/amendments", {"day": 4, "ranges": [
        {"introduced": None, "fixed": "1.2.0"}]}, FEED)[0] == 200
    assert scan(api, "d1", 6, libz="1.2.0", libq="2.1.0")[0] == 200
    assert advise(api, "A3", "libz", "1.2.0", day=7)[0] == 201
    assert api.post("/advisories/Q1/withdrawal", {"day": 8}, FEED)[0] == 200
    bump(api, 9)
    state = api.service.state
    for late, running in ((2, {"libz": "1.0.0", "libq": "2.1.0"}),     # between scans
                          (5, {"libz": "1.0.0"}),                       # drops libq
                          (4, {"libz": "1.1.0", "libq": "2.0.0"}),      # amendment day
                          (8, {"libz": "1.0.0", "libq": "2.0.0"}),      # after the last scan
                          (6, {"libz": "1.0.0", "libq": "2.0.0"})):     # same day as a scan
        assert scan(api, "d1", late, **running)[0] == 200
        same_as_rebuilt(state)
        kept = list(state.exposures.get("d1", {}).items())
        state.sync("d1")
        assert kept == list(state.exposures.get("d1", {}).items())
    shown = pick(rows(api, "as_of=6"), "deployment_id", "advisory_id", "opened_day")
    assert ("d1", "A1", 6) in shown
    before = {d: rows(api, f"as_of={d}") for d in range(10)}
    api.restart()
    assert {d: rows(api, f"as_of={d}") for d in range(10)} == before


def imported(tmp_path, name):
    fixture, manifest = CHECKS / f"{name}-export-fixture.json", \
        CHECKS / f"{name}-export-manifest.json"
    if not fixture.is_file() or not manifest.is_file():
        pytest.skip(f"{name} fixture not present")
    facts = json.loads(manifest.read_text(encoding="utf-8"))
    new = Client(tmp_path)
    assert new.call("POST", "/_test/import", raw=fixture.read_bytes())[0] == 204
    return new, facts


def test_frozen_stage_three_fixture_imports(tmp_path):
    new, facts = imported(tmp_path, "stage3")
    ops, scanner = facts["tokens"]["ops"], facts["tokens"]["scanner"]
    highest = facts["highest_day"]
    strip = (lambda listed: [{k: v for k, v in e.items() if k != "accepted_until"}
                             for e in listed])
    assert strip(rows(new, token=ops)) == facts["exposures_at_export"]["exposures"]
    assert strip(rows(new, "as_of=2", ops)) == facts["exposures_as_of_2"]["exposures"]
    assert new.get("/summary", ops)[1] == facts["summary_at_export"]
    assert new.get("/summary", ops, "as_of=2")[1] == facts["summary_as_of_2"]
    assert new.get("/summary", ops, f"as_of=2&known={highest - 1}")[0] == 422
    assert new.get("/summary", ops, f"as_of=2&known={highest}")[1] == facts["summary_as_of_2"]
    for replay in facts["replays"]:
        token = facts["tokens"][replay["caller"].split(":")[-1]]
        status, text, _ = new.service.handle(
            "POST", replay["path"], "", {"authorization": f"Bearer {token}",
                                         "idempotency-key": replay["key"]},
            json.dumps(replay["body"]).encode())
        assert (status, text) == (replay["status"], replay["raw_response"])
    deployment = next(iter(new.service.state.deployments))
    status, answer = new.post(f"/deployments/{deployment}/scans",
                              {"day": highest - 1, "packages": []}, scanner)
    assert (status, answer["error"]["code"]) == (409, "stale_time")
    assert new.post(f"/deployments/{deployment}/scans",
                    {"day": highest, "packages": []}, scanner)[0] == 200
    doc = new.call("GET", "/_test/export")[1]
    assert doc["version"] == 4 and doc["state"]["min_known"] == highest
    again = Client(tmp_path / "again")
    assert again.call("POST", "/_test/import", doc)[0] == 204
    assert again.call("GET", "/_test/export")[1] == doc


@pytest.mark.parametrize("name", ["stage1", "stage2"])
def test_frozen_earlier_fixtures_import(tmp_path, name):
    new, facts = imported(tmp_path, name)
    ops = facts["tokens"]["ops"]
    highest = facts["highest_day"]
    assert new.get("/summary", ops, f"as_of={highest}&known={highest}")[0] == 200
    assert new.get("/summary", ops, f"as_of={highest - 1}")[0] == 422
    assert all(e["accepted_until"] is None for e in rows(new, token=ops))
    for record in new.service.state.advisories.values():
        assert record["amended_day"] is None and record["withdrawn_day"] is None


def test_documents_of_every_version_import(api, tmp_path):
    libz(api)
    doc = api.call("GET", "/_test/export")[1]
    for version in (0, 5, "4", True):
        bad = {**doc, "version": version}
        assert Client(tmp_path / f"v{version}").call("POST", "/_test/import", bad)[0] == 422
    state = State.from_doc(doc["state"])
    assert json.loads(json.dumps(state.to_doc())) == doc["state"]
