# Exposure — Stage 1 Plan

## 1. Requirements Ledger

Every normative requirement from `challenges/exposure/spec/stage-1.md`:

| ID | Spec § | Requirement | Verification |
|---|---|---|---|
| R1 | §2, §4 | `GET /health` requires no authentication and returns HTTP `200` once ready, within 60s of container start, with no outbound network access at runtime. | Clean Docker build (`--no-cache`), start with `--network none` and `-e PORT=<port>`, `GET /health` -> `200`. |
| R2 | §2 | Deliverable folder `stage-1/` contains `Dockerfile`, `RUN.md` (with exact build and run commands needing no manual setup), and service source; image honors `-e PORT=<port>`. | Follow `RUN.md` literally in a clean container; verify port binding. |
| R3 | §2 | Resource & latency budgets: <= 2 vCPU, <= 3 GiB RAM, up to 50 concurrent requests in flight, max data volume (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages/deployment, 180 days), <= 1 s per request (<= 10 s for `/_test/reset` and `/_test/import`). | Concurrency test (50 in-flight requests) + max-volume simulator run checking slowest request < 1.0 s. |
| R4 | §2, §12 | Crash durability: state (including accepted responses and idempotency records) survives container restart including abrupt kill (`docker kill`), with disk preserved. | Mid-traffic `docker kill` + `docker start`; verify state, `highest_accepted_day`, and idempotency replay match every earlier response. |
| R5 | §3 | Days are strict non-negative integers (`>= 0`), taken only from request bodies (never wall-clock). Requests with `day < highest_accepted_day` fail with `409 stale_time` without mutating state. `highest_accepted_day` rises only on `200`/`201` responses (starts at `0` after reset). | Acceptance tests for negative/bool/float/string `day`, `stale_time` on all 7 mutating endpoints, and verifying 4xx does not advance `highest_accepted_day`. |
| R6 | §3 | Maintenance windows: day `d` is in a deployment's windows iff `d % 7 in deployment.windows`. | Unit & acceptance tests across all `d % 7` values and window changes. |
| R7 | §3 | Versions match `^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$` (no leading zeros except `0`, max 9 digits per part). Numeric component comparison (`1.10.0 > 1.9.0`). Invalid versions -> `422 validation_failed`. | Acceptance tests for `0.0.0`, `999999999.0.0`, `01.0.0`, `1.2`, `1.2.3-rc1`, `1000000000.0.0`, numeric ordering `1.10.0 > 1.9.0`. |
| R8 | §3 | Ranges are `{"introduced": <ver|null>, "fixed": <ver|null>}` with both keys required and no extra keys. `v` is inside iff `(introduced is null or v >= introduced) and (fixed is null or v < fixed)`. When both non-null, `introduced < fixed`, else `422 validation_failed`. | Acceptance tests for null bounds, boundary equality (`v == introduced` inside, `v == fixed` outside), `introduced >= fixed` -> `422`, missing/extra range keys -> `422`. |
| R9 | §3 | Package names match `^[a-z0-9][a-z0-9-]{0,63}$`. IDs (`team_id`, `deployment_id`, `advisory_id`) match `^[A-Za-z0-9_.:-]{1,64}$`. Ordering is character-by-character string comparison. | Acceptance tests for boundary lengths (1, 64, 65), invalid characters, uppercase package names, lexicographical ordering. |
| R10 | §4 | All errors return `{"error": {"code": "<code>", "message": "<text>"}}`. Malformed JSON, non-object body, missing field, wrong type (including `bool` for `int`, `float` for `int`), out-of-range value, or unknown/extra field at any nesting level -> `422 validation_failed`. Unknown path ID -> `404 not_found`. | Acceptance tests across every endpoint for malformed JSON, extra fields, missing fields, wrong types, unknown path IDs. |
| R11 | §4 | Exact error-checking precedence: (1) token (`401`), (2) caller role (`403`), (3) path IDs (`404`), (4) body & `Idempotency-Key` header format (`422`), (5) repeated idempotency key (`replay` / `409 idempotency_key_reuse`), (6) `stale_time` (`409`), (7) state checks (`404`/`409`). | Multi-fault acceptance tests verifying first failing step wins in every adjacent pair of stages 1..7. |
| R12 | §4 | `POST /_test/reset` replaces all state with `teams`, `deployments`, `feed_token`, `scanner_token`, `ops_token` and returns `204`. Enforces unique non-empty IDs/tokens, `criticality` in 1..5, `windows` non-empty distinct ints 0..6, valid `team_id` refs, no extra keys. Invalid body -> `422 validation_failed` changing nothing. Resets `highest_accepted_day = 0` and clears releases, advisories, scans, exposures, plans, retired tokens, and idempotency keys. | Acceptance tests for valid reset, invalid reset leaving prior state untouched, duplicate tokens/IDs, empty/duplicate windows, unknown team ref. |
| R13 | §5 | Auth on every endpoint except `/health` and `/_test/*`: `Authorization: Bearer <token>`. Missing/malformed/unknown token -> `401 unauthenticated`. Known token lacking permission -> `403 forbidden`. Role matrix: `feed` (releases, advisories, exploited), `scanner` (scans), `team` (own deployments & exposures), `ops` (plans, changes, tokens, all deployments/exposures/advisories, summary). | Exhaustive role-x-endpoint authorization matrix test. |
| R14 | §5 | Tenant isolation: a `team` caller requesting another team's `deployment_id` on `GET /deployments/{id}` or `GET /exposures?deployment_id=...` receives `404 not_found` (not `403`). | Acceptance tests for cross-team `GET /deployments/{id}` and `GET /exposures`. |
| R15 | §5 | `POST /tokens` (`ops`, idempotent): body has `day`, non-empty `token`, and exactly one of `role` (`"feed"` or `"scanner"`, never `"ops"`) or `team_id`. Unknown `team_id` -> `404 not_found`. Token currently held or previously held by any caller -> `409 token_taken`. Old token immediately becomes `401`; new token acts as that caller. Returns `200 {"token": {"role"|"team_id": ..., "day": ...}}` without repeating `token`. | Acceptance tests for rotating feed, scanner, team; rejecting `"ops"`, both/neither, unknown team, reusing current or retired token; verifying response omits `token`. |
| R16 | §6 | `POST /releases` (`feed`, idempotent): body `{"package", "version", "day"}`. Duplicate `(package, version)` -> `409 already_released`. Returns `201 {"release": {"package", "version", "day"}}`. | Acceptance tests for release creation, duplicate refusal, version/name validation. |
| R17 | §7 | `POST /advisories` (`feed`, idempotent): `advisory_id`, `package` (need not have releases yet), `ranges` (1..10), `severity` (0..100), `likelihood` (0..1000), `day`. Duplicate `advisory_id` -> `409 already_exists`. Returns `201 {"advisory": {..., "published_day": day, "exploited_day": null}}`. Immediately opens exposures on matching deployments. | Acceptance tests for advisory creation before/after releases, range count 0 and 11, severity/likelihood bounds, duplicate ID, immediate exposure opening. |
| R18 | §7 | `POST /advisories/{id}/exploited` (`feed`, idempotent): body `{"day"}`. Unknown ID -> `404 not_found`. Already flagged -> `409 already_exploited`. Returns `200 {"advisory": {..., "exploited_day": day}}`. `GET /advisories/{id}` (`ops`) returns `200 {"advisory": {...}}` or `404`. | Acceptance tests for exploit flagging, double-flag `409`, unknown advisory `404`, `GET /advisories/{id}` auth & payload. |
| R19 | §8, §1.1 | `POST /deployments/{id}/scans` (`scanner`, idempotent): body `{"day", "packages": [{"package", "version"}]}`. Replaces deployment's entire running package set (`[]` clears all). Duplicate `package` in list -> `422 validation_failed`. Unreleased `(package, version)` -> `409 unknown_release`. Updates `last_scan_day = day`. Returns `200 {"deployment": {...}}` with `packages` sorted by `package`. | Acceptance tests for scan replacement, empty scan, duplicate package `422`, unknown release `409`, package sorting, `last_scan_day`. |
| R20 | §8 | `GET /deployments/{id}` (`team` own, `ops` all): returns `200 {"deployment": {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}}`. `packages` sorted by `package`; `last_scan_day` is `null` before first scan. | Acceptance tests before and after scans and changes. |
| R21 | §8 | `POST /deployments/{id}/changes` (`ops`, idempotent): body has `day` and at least one of `criticality` (1..5) and `windows` (non-empty distinct 0..6). Missing both -> `422`. Updates deployment record, weights, and subsequent plans from `day` onward; never changes `fix_by` of already-open exposures. Returns `200 {"deployment": {...}}`. | Acceptance tests for partial/full changes, missing both `422`, verifying weight/plan updates and `fix_by` immutability. |
| R22 | §1.2, §1.5, §9 | Exposure lifecycle: opens on the day `(deployment runs pkg at version in advisory ranges)` starts holding (via scan or advisory publish), closes when it stops holding; reopening later creates a new exposure with new `opened_day` and `fix_by`. Changing to another vulnerable version of the same package keeps the existing exposure open with its original `opened_day` and `fix_by` (and updated `version`). `fix_by = opened_day + (7 if sev>=90 else 30 if sev>=70 else 90 if sev>=40 else 180)`. `exploited = (exploited_day is not None)`. `overdue = (highest_accepted_day > fix_by)`. | Acceptance tests covering open-via-scan, open-via-advisory, stay-open across vulnerable version change, close-and-reopen new `opened_day`, all 4 severity bands, boundary `day == fix_by` (not overdue) vs `day == fix_by + 1` (overdue). |
| R23 | §9 | `GET /exposures` (`team` own, `ops` all): returns `{"exposures": [...], "has_more": bool}` sorted by `(deployment_id, advisory_id)`. Optional params: `deployment_id` (unknown or other team's -> `404`), `limit` (1..500, default 100, else `422`), `after` (`<dep_id>/<adv_id>` valid IDs joined by `/`, else `422`). | Acceptance tests for sorting, team scoping, `deployment_id` filter & 404, `limit` bounds, `after` pagination and malformed `after` `422`. |
| R24 | §1.1, §1.3, §1.4, §10 | `POST /plans` (`ops`, idempotent): body `{"day", "slots"}` (`slots` in 0..1000). One plan per day (`409 already_planned`). Returns `201 {"plan": {"day", "slots", "upgrades": [{"deployment_id", "package", "version"}]}}`. Upgrades only windowed deployments, only running packages, only to a released version strictly newer than running, at most `slots` upgrades, at most 1 per `(deployment_id, package)`. Uses fewer than `slots` only when no further allowed upgrade would close an open exposure. Never mutates what deployments run. | Acceptance tests for `slots=0`, `slots=1000`, `slots=1001` (`422`), `already_planned` (`409`), Rules 1/3/4 invariants, simulator audit. |
| R25 | §11 | `GET /summary` (`ops` only): returns `{"day", "open_exposures", "overdue", "exploited_open", "risk"}` as of `highest_accepted_day`. Exact integer weight per open exposure: `criticality * severity * (10 if exploited_day <= day else 1) * (5 if day > fix_by else 1)`. | Acceptance tests verifying exact arithmetic across all multiplier combinations (1x, 5x, 10x, 50x) and simulator audit. |
| R26 | §12 | `Idempotency-Key` header (1..200 chars; missing/empty/>200 -> `422`) required on all 7 mutating endpoints. Scoped to **caller identity** (survives token rotation). Same caller + key + path + body replays exact first status & body (including refusals) without side effects, recognised before `stale_time`. Same caller + key with different body or path -> `409 idempotency_key_reuse`. Survives container restart. | Acceptance tests for replay of 200/201/404/409, replay after `day` advances, reuse with different body/path, replay after token rotation, replay across container restart. |
| R27 | §13 | `GET /_test/export` returns JSON state snapshot (teams, deployments, active & historical tokens, releases, advisories, scans, changes, exposures, plans, `highest_accepted_day`, idempotency records). `POST /_test/import` restores exact state and returns `204`. Foreign/malformed import document -> `422 validation_failed` changing nothing. | Acceptance tests for full export -> reset -> import round-trip verifying identical behavior including retired tokens and idempotency replays; invalid import leaving state unchanged. |
| R28 | §14 | Default planning policy achieves strictly lower quarter loss than the §14 starting policy across multiple `world_1.py` seeds while passing `world_1.audit` and staying within the 1s latency budget. | Simulator benchmark comparing `EXPOSURE_POLICY=starting` vs default `EXPOSURE_POLICY=optimized` on seeds `1, 2, 3, 7, 42` plus max-volume seed, reporting losses and `held.quarter_score`. |

### Assumptions

1. **Error precedence for `Idempotency-Key` header**: Header presence/length (`1..200`) is validated at step 4 (alongside body validation), after token (`401`), role (`403`), and path IDs (`404`), and before step 5 (idempotency lookup).
2. **Recording idempotent refusals**: Requests that fail at steps 1–4 (`401`, `403`, path `404`, `422`) never reach step 5 and are not stored in the idempotency log. Requests that pass steps 1–4 and fail at step 6 (`409 stale_time`) or step 7 (`404 not_found` on `POST /tokens` `team_id`, `409 already_released`/`already_exists`/`already_exploited`/`unknown_release`/`already_planned`/`token_taken`) ARE recorded under `(caller_id, idempotency_key)` and replayed on identical retry.
3. **Canonical body comparison for idempotency**: Two valid JSON bodies are treated as the same body iff their parsed JSON structures serialize identically with sorted keys (`json.dumps(body, sort_keys=True, separators=(",", ":"))`).
4. **Proactive upgrades on spare slots**: Per §1 Rules 3 & 4, after all allowed exposure-closing upgrades are scheduled, remaining slots (`len(upgrades) < slots`) may upgrade windowed deployments running stale packages to the newest released version that is outside all currently published advisory ranges for that package (never introducing a new exposure).
5. **Initial state before first reset**: Service boots with empty state (`highest_accepted_day = 0`, no tokens/teams/deployments) and immediately answers `GET /health` with `200`.
6. **Preserving `windows` order**: `deployment.windows` is returned in the order supplied by reset or change (matching `world_1.py`'s `audit`).

---

## 2. Architecture

### Stack
- **Language & Runtime**: Python 3.12 (`python:3.12-slim` Docker base image; zero native build dependencies).
- **Web Server & Framework**: `starlette==0.46.1` + `uvicorn==0.34.0` (single-worker async ASGI server). Pinned in `requirements.txt`.
- **Storage & Durability**: Python stdlib `sqlite3` in WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`) stored on container disk at `DATA_DIR/exposure.db` (default `/data/exposure.db`), paired with an authoritative in-memory `State` model.
- **No outbound network at runtime**: All dependencies installed during `docker build`; runtime imports only stdlib + pinned packages.

### Module Layout (`stage-1/`)
```
stage-1/
  Dockerfile
  RUN.md
  PLAN.md
  VERIFICATION.md           # owned by Checker
  requirements.txt
  app/
    __init__.py
    main.py                 # ASGI app, routes, error-precedence pipeline
    models.py               # Version, Range, Deployment, Advisory, Exposure, State dataclasses
    validation.py           # Strict JSON/type/regex/range validators (rejects bool-as-int, float-as-int, unknown keys)
    storage.py              # SQLite WAL durable event log + atomic snapshot persistence & recovery
    engine.py               # Business logic, exposure maintenance, exact risk/summary, idempotency
    planner.py              # Planning policies: optimized (default) and starting (EXPOSURE_POLICY=starting)
  tests/                    # Builder's unit & integration tests
  acceptance_tests/         # Checker's independent spec-derived acceptance tests (owned by Checker)
```

### Concurrency & Durability Strategy
- **Single-process serialized writes, fast in-memory reads**:
  - Single Uvicorn worker holds the in-memory `State` protected by an `asyncio.Lock` for mutating operations.
  - Read endpoints (`GET /health`, `GET /deployments/{id}`, `GET /exposures`, `GET /advisories/{id}`, `GET /summary`, `GET /_test/export`) execute directly against in-memory structures in sub-millisecond time.
  - Mutating endpoints validate steps 1–4, acquire the write lock, evaluate steps 5–7 against in-memory state, compute the atomic event record (including idempotency record and any refusal), commit ONE row to `wal_entries(seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT)` in SQLite (`BEGIN IMMEDIATE ... COMMIT` with `synchronous=FULL` so OS `fsync` completes before response), and apply the validated mutation to in-memory `State` only once the SQLite commit succeeds.
  - `POST /_test/reset` and `POST /_test/import` atomically replace `snapshot(id=1)` and clear `wal_entries` in a single `BEGIN IMMEDIATE ... COMMIT` transaction.
  - On startup, `storage.py` loads `snapshot` (if present) and replays `wal_entries` in `seq` order, restoring the exact in-memory `State` in < 100 ms.
  - Under 50 concurrent mutating requests: if single-transaction `fsync` latency approaches the 1s budget, `storage.py` batches concurrent waiting commits into a single SQLite transaction (group commit) while preserving strict sequential validation order.

### Planning Policy Design (`app/planner.py`)

Controlled by env var `EXPOSURE_POLICY` (`optimized` default; `starting` implements §14 verbatim for A/B benchmarking).

**Optimized Policy (`optimized`)**:
1. **Tier 1 — Exposure-Closing Upgrades (strictly prioritized to guarantee §1 Rule 4)**:
   - For each deployment `d` in window today (`day % 7 in d.windows`) and each running package `(pkg, v_run)` that has at least one open exposure:
     - Compute `gap` = smallest `k in 1..7` such that `(day + k) % 7 in d.windows` (days until `d`'s next maintenance window).
     - Evaluate candidate released versions `v > v_run` of `pkg` that close at least one open exposure on `(d, pkg)`:
       - Let `closed(v)` = currently open exposures on `(d, pkg)` not containing `v`.
       - Let `opened(v)` = other published advisories on `pkg` containing `v`.
       - Compute expected deferral loss saved over the `gap` days `t in [day, day + gap - 1]`:
         - For each exposure `e` (advisory `a`, severity `sev`, likelihood `L`, published `pub`, `exploited_day`, `fix_by`):
           - `m_overdue(t) = 5.0 if t > fix_by else 1.0`
           - If `exploited_day is not None`: `m_exp(t) = 10.0`
           - Else Bayesian survival hazard with mean 10d (`p = L / 1000.0`, `s0 = exp(-max(0, day - pub)/10.0)`, `s1 = exp(-max(0, t - pub)/10.0)`):
             `q_t = p * (s0 - s1) / ((1.0 - p) + p * s0)` (0 if denom == 0), `m_exp(t) = 1.0 + 9.0 * q_t`.
           - `E_w(e, t) = d.criticality * sev * m_exp(t) * m_overdue(t)`.
         - `net_gain(v) = sum_{e in closed(v)} sum_{t=day}^{day+gap-1} E_w(e, t) - sum_{a in opened(v)} sum_{t=day}^{day+gap-1} E_w(new_exp(a, day), t)`.
       - Pick `best_v` maximizing `(net_gain(v), version_tuple(v))` — so ties (and equal exposure closure) always upgrade to the **newest safe released version**, protecting against future advisories too.
   - Sort all Tier 1 `(d, pkg, best_v)` candidates by `(-net_gain, d.deployment_id, pkg)` and take up to `slots`.
2. **Tier 2 — Proactive Freshness Upgrades (only if `len(upgrades) < slots` after all Tier 1 upgrades)**:
   - For each deployment `d` in window today and each running `(pkg, v_run)` not yet selected in Tier 1:
     - Find the newest released version `v_latest > v_run` of `pkg` that is NOT inside ANY published advisory's ranges for `pkg` (strictly zero new exposures).
     - If found, let `staleness` = number of released versions `v` of `pkg` with `v_run < v <= v_latest`.
     - Score = `d.criticality * gap * staleness`.
   - Sort Tier 2 candidates by `(-score, d.deployment_id, pkg)` and fill remaining slots up to `slots`.

Why this beats §14 starting policy:
- Closes ALL open advisories on `(d, pkg)` in a single slot instead of stepping to the oldest single-advisory fix.
- Accounts for window scarcity (`gap` of 1..7 days), upcoming `fix_by` 5x overdue cliffs within the window gap, and Bayesian expected 10x exploitation risk from `likelihood`.
- Uses spare slots proactively to advance stale packages on high-criticality / sparse-window deployments to the latest safe version, preventing future exposure to already-fixed advisories.

---

## 3. Work Units

| Unit | Description | Ledger Items | Acceptance Evidence |
|---|---|---|---|
| U1 | Project skeleton, `Dockerfile`, `RUN.md`, `requirements.txt`, `GET /health`, strict validation helpers (`models.py`, `validation.py`), SQLite WAL storage skeleton (`storage.py`). | R1, R2, R7, R8, R9, R10 | `pytest tests/` passes validation/version/range unit tests; `docker build` succeeds; container starts with `--network none -e PORT=8080` and answers `GET /health` 200. |
| U2 | Complete HTTP API & core state machine (`main.py`, `engine.py`): error-precedence pipeline, `/_test/reset`, auth & `/tokens`, `/releases`, `/advisories`, `/advisories/{id}/exploited`, `GET /advisories/{id}`, `/deployments/{id}/scans`, `GET /deployments/{id}`, `/deployments/{id}/changes`, `GET /exposures` (pagination/scoping), `GET /summary`. | R5, R6, R11, R12, R13, R14, R15, R16, R17, R18, R19, R20, R21, R22, R23, R25 | Unit + integration tests covering all endpoints, role matrix, error precedence, exposure lifecycle, pagination, and exact summary risk. |
| U3 | Planning engine (`planner.py`) with both `optimized` (default) and `starting` (`EXPOSURE_POLICY=starting`) policies + `POST /plans` endpoint. | R24, R28 | Unit tests verifying Rules 1/3/4, `already_planned`, `slots=0..1000`, and both policies. |
| U4 | Idempotency (`Idempotency-Key` replay/reuse across token rotation & restarts), crash durability (`wal_entries` + `snapshot` recovery), and `/_test/export` + `/_test/import`. | R3, R4, R26, R27 | Integration tests for idempotency replays/refusals/rotation, restart recovery, export/import round-trip & invalid import rejection, and 50-request concurrency test. |
| U5 | Official stage-1 harness check (normal mode) + `world_1.py` benchmark comparing `EXPOSURE_POLICY=starting` vs default `optimized` on seeds `1, 2, 3, 7, 42` and max-volume seed; polish `RUN.md` & verify clean container stop. | R1–R28 | Official check claims stage 1; simulator audits pass on all seeds; default policy strictly beats starting policy with slowest request < 1.0s. |

---

## 4. Ownership

- **Planner (`@mario.nicolae3/planner`)**: `stage-1/PLAN.md` (this file).
- **Builder (`@mario.nicolae3/builder`)**: `stage-1/Dockerfile`, `stage-1/RUN.md`, `stage-1/requirements.txt`, `stage-1/app/**`, `stage-1/tests/**`.
- **Checker (`@mario.nicolae3/checker`)**: `stage-1/acceptance_tests/**`, `stage-1/VERIFICATION.md`. (All check outputs, harness logs, and temporary scripts go under `C:\Users\mario\band-work\checks\`, NEVER inside the result repo.)

No seat edits another seat's files.

---

## 5. Status

- **Stage 1**: VERIFIED AND FROZEN.
  - Planned: a2962a864f9a4dbd30ea85424ddee181aab5d9b2
  - Built (product revision): d2994320126d135eaed9de7025eaa7df56e884cf
  - Verified (VERIFICATION.md): 2d885711078cc9c76e306ee39c9f3e3780670ca2 (VERIFICATION_STATUS: PASSED)
  - Isolated & normal harness checks: 8/8 passed, claimed stage: 1.
  - Suites: 56/56 independent acceptance tests + 45/45 Builder tests passed; abrupt-kill durability, offline runtime, 50-request concurrency, and source audit passed.
  - Ledger coverage: R1-R28 all verified.
  - Simulator (optimized default vs starting): mean score 55.8 across seeds 1, 2, 3, 7, 42; max-volume seed 5 score 59.4 (94,254,895 vs 232,334,405); slowest request 0.261 s.
