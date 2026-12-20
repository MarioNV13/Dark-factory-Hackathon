# Stage 3 Verification

- Product revision verified: `e70c3065285af2a045f36a4c350027b5fa05cd7b`.
- Checker acceptance-test revision: `4bdc15178fd68a64cad08fbf0fd15541f5c7f5f6` (tests only).
- Verdict: PASSED. Requirements R52–R64 were checked against the Stage 3 specification and ledger. No blocking gaps found.

## Checks

- Official normal harness: `harness run --track exposure --repo C:\Users\mario\band-work\checks\review-stage3-e70c306 --stage 3 --out C:\Users\mario\band-work\checks\s3-checker-normal-01` — passed Stage 1, 2, and 3; Stage 3 6/6; `claimed stage: 3`. Stage 4 failed as expected; only its pass/fail line was inspected.
- Official isolated harness: `wsl -d Ubuntu -- bash -lc "DOCKER_CONFIG=/mnt/c/Users/mario/band-work/checks/checker-docker-config timeout 1800s .venv-wsl/bin/python -m harness run --track exposure --repo /mnt/c/Users/mario/band-work/checks/review-stage3-e70c306 --stage 3 --mode isolated --out /mnt/c/Users/mario/band-work/checks/s3-checker-isolated-01"` — passed Stage 1, 2, and 3; Stage 3 6/6; `claimed stage: 3`. Stage 4 failed as expected; only its pass/fail line was inspected.
- Clean Docker build: `docker build --no-cache -t checker-exposure-stage3-e70 .` from the exact product worktree’s `stage-3/` — passed.
- `RUN.md` startup with `PORT=18085` — `GET /health` returned 200 in 1.293 seconds.
- Offline runtime on `--network none` — health returned 200; outbound TCP probe was blocked.
- Independent acceptance suite, including inherited Stage 1/2 continuity and browser dashboard checks: 119 passed, 1 skipped. The skip was the starting-policy-only case when the shared test run used the optimized container. That case was then run separately against `EXPOSURE_POLICY=starting`: 1 passed. Browser checks ran in the browser-enabled runner because the WSL environment lacks `libnspr4`.
- Builder suite from the exact product worktree: `pytest tests -p no:cacheprovider -q` — 136 passed.
- Durability: after `docker kill` and restart, health returned in 1.029 seconds; 16 current/historical reads, export, and earlier release/freeze/plan idempotency replays matched exactly.
- Concurrency: 50 mixed concurrent requests completed; all 25 unique release writes were subsequently observed. Slowest response was 0.4168 seconds (batch 0.4673 seconds).
- Source audit: no TODO/FIXME, unimplemented stubs, supplied-test keyed behavior, or secrets found; no runtime outbound-network path found.

## Simulator objective

`world_3.audit` passed for every run. Default optimized loss was lower than the Stage 3 starting policy on all five standard seeds and at max volume. Slowest request per run stayed under the 1-second limit.

| Seed | Starting loss | Optimized loss | Score | Slowest request |
|---|---:|---:|---:|---:|
| 1 | 226,395,759 | 86,991,061 | 61.6 | 0.2265 s |
| 2 | 188,795,925 | 86,086,314 | 54.4 | 0.2512 s |
| 3 | 152,185,874 | 56,971,968 | 62.6 | 0.1856 s |
| 7 | 234,418,135 | 71,606,928 | 69.5 | 0.3014 s |
| 42 | 363,401,885 | 129,809,059 | 64.3 | 0.2209 s |
| 5, max volume | 809,547,437 | 318,269,527 | 60.7 | 0.8102 s |

The five standard seeds were completed in the independent multi-seed run. That command reached its 30-minute cap before the max-volume case; the max-volume case was then run separately to completion on fresh containers, with audit passing. The measured max-volume optimized request was 0.8102 seconds.

## Coverage and cleanup

- R52–R55: dependency requirement validation, ecosystem version-equivalent lookup, `via` reachability and release-history behavior, plus source and unit checks.
- R56–R58: dependency-safe planning, slot bundling, Rule 3/4 completion and starting policy, covered by Stage 3 acceptance and Builder tests plus simulator audit.
- R59–R61: historical exposure, summary, and deployment reads, `as_of` validation and request precedence, covered by acceptance tests and restart comparison.
- R62–R64: Stage 1/2 import compatibility, replay preservation, v3 export/import, and starting policy, covered by fixture/round-trip tests and the dedicated starting-policy run.
- All Checker-created containers, image, network, and exact-revision worktree were removed. Check output and logs remain under `C:\Users\mario\band-work\checks`.
