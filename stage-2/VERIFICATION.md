# Stage 2 Verification

## Revisions

- Product revision verified: `f487b69a4d707f9e82456f6071e1ba116b54139c`
- Checker acceptance tests: `5959674217b04eeddb8cb9f7f5d0533df6825427`
- Verification report commit: recorded by the final Git revision.

Product files were unchanged at the verified revision. The working tree was clean before this report was added.

## Official checks

- Normal mode: `$env:PYTHONUTF8='1'; .venv\Scripts\python.exe -m harness run --track exposure --repo C:\Users\mario\band-work\result --stage 2 --out C:\Users\mario\band-work\checks\s2-checker-final-02` - passed; Stage 1 and Stage 2 passed, `claimed stage: 2`. Stage 3 failed as expected. Log: `C:\Users\mario\band-work\checks\s2-checker-final-02`.
- Isolated mode: `DOCKER_CONFIG=/mnt/c/Users/mario/band-work/checks/checker-docker-config timeout 1800s .venv-wsl/bin/python -m harness run --track exposure --repo /mnt/c/Users/mario/band-work/result --stage 2 --mode isolated --out /mnt/c/Users/mario/band-work/checks/s2-final-04` - passed; Stage 1 and Stage 2 passed, `claimed stage: 2`. Stage 3 failed as expected. Stage 2 sample suite: 12 passed. Log: `C:\Users\mario\band-work\checks\s2-final-04`.
- `pytest -q tests` in `stage-2/` - 83 passed.
- Independent Stage 2 acceptance suite, including Stage 1 continuity, ecosystem parsing/order/equivalence, yanks/freezes, import/replay, and desktop/phone Playwright dashboard checks - 93 passed. Dashboard checks confirmed token/error hiding, summary values, first 50 rows and order, filtering, refresh state, and no external requests.
- Clean image build: `docker build --no-cache -t checker-exposure-stage2-a25922 .` - passed. `RUN.md` startup and health check passed; isolated `--network none` probe returned healthy and could not reach an external address.
- Docker durability/concurrency check: after abrupt `docker kill` and restart, exported state, summary, exposures, and yank/freeze replays were identical. Restart health took 0.0038 s. 50 concurrent requests completed; 25 writes were verified, with slowest request 0.1418 s.
- Source audit found no TODO/FIXME, stub, supplied-data hardcoding, or secret matches. The only URL-related match was the standard-library `urllib.parse` query parser.
- All checker-owned containers and the checker image were removed.

## Ledger coverage

Verified R29-R51: ecosystem identity/defaults and package-bearing responses; strict version grammars, ordering and equivalence for all four ecosystems; ecosystem filters and response ordering; yanks and freezes; shared-slot planning and saturation; Stage 1 v1 import with verbatim earlier idempotency replay; dashboard behavior; durability, concurrency, and policy benchmark. No blocking gaps found.

## Simulator

`world_2.py` was run against `EXPOSURE_POLICY=starting` and the default optimized policy. `world_2.audit` passed on every run. Loss is lower for optimized in every case; all measured request latencies are below 1 second.

| Seed | Starting loss | Optimized loss | Score |
|---|---:|---:|---:|
| 1 | 86,292,676 | 37,502,579 | 56.5 |
| 2 | 33,545,621 | 14,824,269 | 55.8 |
| 3 | 54,541,659 | 19,661,167 | 64.0 |
| 7 | 57,393,453 | 25,094,999 | 56.3 |
| 42 | 39,221,622 | 18,249,331 | 53.5 |
| 5, max volume (300 deployments, 20 teams, 100 packages, 600 advisories, 180 days) | 295,188,759 | 64,239,876 | 78.2 |

Worst request across all six runs: 0.1007 s.
