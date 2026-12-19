# Stage 1 Verification

## Revision and verdict

- Verified product revision: `d2994320126d135eaed9de7025eaa7df56e884cf`.
- Verification report revision: recorded by the commit containing this file.
- The shared result repository was clean at the product revision before checks and remained unchanged during verification.
- Verdict: **PASSED**.

## Commands and results

| Check | Command / evidence | Result |
|---|---|---|
| Normal harness | `PYTHONUTF8=1 .venv\Scripts\python.exe -m harness run --track exposure --repo C:\Users\mario\band-work\result --stage 1 --out C:\Users\mario\band-work\checks\s1-checker-02` | Stage 1 passed 8/8; `claimed stage: 1`. Stage 2 fails as expected. Full stage log: `checks/s1-checker-02/stage-1.log`. |
| Isolated harness | `wsl -d Ubuntu -- bash -lc "cd /mnt/c/Users/mario/starfield-buildathon-2026 && timeout 1800s .venv-wsl/bin/python -m harness run --track exposure --repo /mnt/c/Users/mario/band-work/result --stage 1 --mode isolated --out /mnt/c/Users/mario/band-work/checks/s1-final-04"` | Stage 1 passed 8/8; `claimed stage: 1`; report completed at the verified revision. Stage 2 probe fails as expected. Full stage log: `checks/s1-final-04/stage-1.log`. The isolated pytest log has one expected read-only cache warning. |
| Clean build | `wsl -d Ubuntu -- bash -lc "cd /mnt/c/Users/mario/band-work/result/stage-1 && timeout 1800s docker build --no-cache -t checker-exposure-stage1-d299 ."` | Passed. Image built from scratch with pinned dependencies. |
| Health and runtime networking | Started the image with `PORT=8080`, CPU 2, memory 3 GiB. Health returned `200` on the mapped bridge port. A separate `--network none` container returned health `200` from inside the container; an outbound connection to `1.1.1.1:443` failed. | Passed. `--network none` does not expose a host port in this Docker environment, so the HTTP port check and offline probe used separate containers. Startup and restart health were under 60 s. |
| Independent acceptance suite | `STAGE1_BASE_URL=http://127.0.0.1:18081 .venv-wsl/bin/python -m pytest -q /mnt/c/Users/mario/band-work/result/stage-1/acceptance_tests/test_acceptance_stage1.py` | 56 passed. |
| Builder suite | `cd /mnt/c/Users/mario/band-work/result/stage-1 && /mnt/c/Users/mario/starfield-buildathon-2026/.venv-wsl/bin/python -m pytest -q tests` | 45 passed. |
| Abrupt restart and concurrent traffic | `checks/checker_s1_runtime.py` against the built image | `docker kill` / `docker start` restored identical summary and exposures; health returned in 0.006 s; an earlier idempotent release replay returned the same status and bytes. 50 concurrent mixed requests completed; all 25 writes were confirmed persisted. Slowest measured request: 0.1533 s. |
| Simulator | `checks/checker_s1_benchmark.py` using `world_1.py` and `held.quarter_score` | Six audits passed. Optimized policy strictly beat starting policy in every run; all requests were below 1 s. Losses and scores are below. |
| Source audit | `rg -n -i "TODO|FIXME|NotImplemented|hard.?coded|A1|libz|d1|stage_1|pytest" stage-1/app stage-1/Dockerfile stage-1/requirements.txt` | No matches. No test-specific fixture identifiers, TODOs, stubs, or secrets found in product source. `urllib.parse` is used for query parsing; no outbound client is present. |

The first two isolated harness invocations remained in `running` state without output and were stopped. A later full invocation completed successfully; its report is `checks/s1-final-04/report.json`. An initial attempt to publish a port from a `--network none` container did not expose a host port; this was a Docker networking limitation, addressed by the separate mapped-port and offline-container checks above.

## Simulator results

Each row passed `world_1.audit`. Scores use `held.quarter_score(optimized_loss, starting_loss)`.

| Seed / volume | Starting loss | Optimized loss | Score | Starting slowest request | Optimized slowest request |
|---|---:|---:|---:|---:|---:|
| 1 | 71,929,400 | 35,771,878 | 50.3 | 0.047 s | 0.084 s |
| 2 | 71,666,129 | 32,857,149 | 54.2 | 0.055 s | 0.088 s |
| 3 | 79,355,806 | 33,103,372 | 58.3 | 0.051 s | 0.261 s |
| 7 | 80,301,721 | 36,607,679 | 54.4 | 0.059 s | 0.088 s |
| 42 | 57,699,072 | 21,899,551 | 62.0 | 0.027 s | 0.070 s |
| 5, max volume (300 deployments, 20 teams, 100 packages, 600 advisories, 180 days) | 232,334,405 | 94,254,895 | 59.4 | 0.058 s | 0.114 s |

Mean score on seeds 1, 2, 3, 7 and 42: **55.8**. Slowest request across all six runs: **0.261 s**.

## Requirements ledger coverage

- **R1–R4:** public health, Docker delivery and `PORT`, resource limits, runtime without outbound network, and abrupt-kill durability checked by the clean image, bounded container run, offline probe, and restart exercise.
- **R5–R11:** day advancement and stale-time precedence, windows, version/range/name validation, malformed-body handling, and error precedence covered by acceptance tests and Builder tests.
- **R12–R18:** reset validation, role matrix and team isolation, token rotation/retirement, release/advisory bounds, exploit lifecycle, and reads covered by the two suites.
- **R19–R23:** scan replacement and release checks, deployment reads/changes, exposure open/stay-open/close/reopen and fix-by bands, exposure ordering/filter/paging, and summary weights covered by the two suites.
- **R24–R25:** plans, windows, slots, one-plan-per-day, policy behavior and exact risk weights covered by the two suites and audited simulator runs.
- **R26–R27:** idempotency key validation, exact replay/refusal, token rotation, restart persistence, and export/import round-trip with invalid-document rejection covered by tests and the restart exercise.
- **R28:** optimized policy strictly beats the starting policy across five regular seeds and max volume; all simulator audits and latency limits passed.

## Gaps

None observed. Stage 2's expected overshoot probe fails, leaving the claimed stage at 1.
