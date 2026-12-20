# Dark Factory — Exposure track

This repository holds an autonomous three-seat software factory and what it built: a vulnerability exposure service, in four stages, for the Starfield Labs × BAND Dark Factory Hackathon. The service tracks advisories, releases, scans and deployments, reports exposures, and plans upgrades.

The seats are Planner, Builder and Checker. They worked in one BAND room, from one dispatched task, with no further human input. All four stages are built and passed independent verification.

| Stage | Product revision | Verified by Checker | Isolated check | Ledger | Mean score (std seeds) | Slowest request |
|---|---|---|---|---|---|---|
| 1 | `d299432` | PASSED (`2d88571`) | claimed stage 1 | R1–R28 | 55.8 | 0.26 s |
| 2 | `f487b69` | PASSED (`a25836d`) | claimed stage 2 | R29–R51 | 57.2 | 0.10 s |
| 3 | `e70c306` | PASSED (`2b40340`) | claimed stage 3 | R52–R64 | 62.5 | 0.81 s |
| 4 | `7e88fdd` | PASSED (`66c1f31`) | claimed stage 4 | R65–R76 | 62.0 (9 quarters) | 0.30 s |

How the scores are counted:
- Each score is the share of the starting policy's loss removed: 0 is the starting policy, 100 is no loss.
- They come from the shipped `world_N.py` simulator. Every run passed its audit.
- The per-seed tables are in each `stage-N/VERIFICATION.md` and in the Planner's final report in `room.json`.

## Layout

```
README.md        this file
FACTORY.md       how the factory is set up, why, what it cost, and how it recovers
mandates/        planner.md, builder.md, checker.md: one per seat, with harness and model
room.json        the BAND room, downloaded with "Download full session"
usage.json       token use of the Claude Code and Codex seats (harness usage)
stage-1/ … stage-4/
                 each a complete service: Dockerfile, RUN.md, app/, the Builder's tests/,
                 the Checker's acceptance_tests/, PLAN.md (Planner) and
                 VERIFICATION.md (Checker)
```

## Run a stage

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -s http://127.0.0.1:8080/health
```

Then open the operations dashboard at <http://127.0.0.1:8080/dashboard>. It exists from stage 2 on. The full instructions are in each stage's `RUN.md`.

## The run in numbers

- **Dispatch to final report:** about 19 h 45 min, from 2026-12-19 20:37 UTC to 2026-12-20 16:22 UTC. That includes about 2 h 40 min when the Builder was stopped by a plan limit.
- **Human input:** one dispatch message in the room and nothing else. The operator acted on seat runtimes three times, outside the room, and never wrote in it. All three are documented in [FACTORY.md](FACTORY.md#operator-actions-during-the-submitted-run).
- **Tests at stage 4:**
  - 149 independent acceptance tests from the Checker, plus 2 that only run against the starting policy;
  - 167 Builder tests.
- **Room activity:** 3,662 room events, with 1,305 tool calls across the three seats.

See [FACTORY.md](FACTORY.md) for the design, the cost and the failure handling.
