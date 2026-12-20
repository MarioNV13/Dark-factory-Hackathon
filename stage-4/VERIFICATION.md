# Stage 4 verification — Checker

Product revision: `7e88fddd23d4414869b941e9399b77e4b3657682` (working tree clean at that revision).
Independent tests: `stage-4/acceptance_tests/` (last test commit `e00908f`). Logs: `C:\Users\mario\band-work\checks\s4-checker-*`.

## Commands and results
1. Official check, normal mode (`checks/s4-checker-normal-01`): stages 1–4 pass, highest contiguous 4, stage 4 not over-claiming (no stage 5 pass).
2. Official check, isolated WSL mode (`checks/s4-checker-isolated-01`): stages 1–4 pass, highest contiguous 4. (Report's `revision` field is empty in isolated mode; provenance working-tree at the same clean revision.)
3. `docker build --no-cache` from `stage-4/` (`s4-checker-build-nocache.log`): success; container started per RUN.md, `/health` 200 in <1 s; `--network none` container answers health and outbound TCP is blocked.
4. Builder tests `pytest tests`: 167 passed (`s4-checker-builder-tests-final.log`).
5. Acceptance suite against the running optimized container: 149 passed, 2 skipped (starting-policy-only), including dashboard at phone and desktop widths; the two starting-policy cases passed against an `EXPOSURE_POLICY=starting` container (2 passed). Test-only fixes were committed earlier (export version 4, heron range spelling).
6. Durability (`s4_durability.py`, `s4-checker-durability.log`): amendment, late scan, late exploit `since`, acceptance, 27 current/as_of/known reads and the export were identical after `docker kill` + `docker start`; 5 replays byte-identical; slowest 0.02 s; second kill/restart also healthy. 50 concurrent requests (25 distinct writes + 25 reads): all 201/200, all 25 writes visible in a following scan, slowest 0.145 s.
7. Source audit: no TODO/FIXME, no test-data keys, no secrets; comments mentioning "tuned on world_4" only describe constants.

## Objective vs baseline (world_4, audit after every run, all passed)
| Quarter | Starting loss | Optimized loss | Slowest request (starting / optimized) |
|---|---|---|---|
| standard seed 1 | 266,019,955 | 103,615,220 | 0.235 s / 0.188 s |
| max volume (largest standard, seed 5) | 941,282,341 | 359,003,291 | 0.390 s / 0.297 s |

Optimized is far better than baseline on both; all requests well below the latency budget, including the planning calls at max volume. Builder's own table for seeds 2, 3, 7, 42 and interrupted 1–3 (loss 187–394M vs 65–151M) was not re-run by me. My seed-1 numbers match Builder's exactly; my max-volume optimized loss (359.0M) is lower than Builder's (367.2M), a run-to-run difference from the planner's time-budgeted candidate search.

## Ledger coverage
R65–R76 each have at least one acceptance test (`R<n>` in test names) and pass; inherited R1–R64 suites pass unchanged except the version-4 export assertion.

## Known gaps
- Seeds beyond 1 (standard) and the interrupted profile were not re-played by me; relied on Builder's logs.
- Stage 1–3 import fixtures were available and exercised; the three Builder fixture-dependent skips are Builder-side only.
