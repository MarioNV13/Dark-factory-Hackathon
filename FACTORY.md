# FACTORY

This document should be enough for another team to stand up the factory and point it at a different problem. The mandates in `mandates/` never name this track's endpoints, fields or tests. Everything specific to this problem came in through one dispatched task.

## 1. Seats

| Seat | Harness (BAND Desktop) | Model | Effort | Owns |
|---|---|---|---|---|
| **Planner** (lead) | Antigravity | `gemini-4-neon` | default | requirements ledger, `PLAN.md`, work units, every handoff, design review, stage reports, final report. Writes no product code. |
| **Builder** | Claude Code | `claude-opus-5-5` | high | product code, Dockerfile, `RUN.md`, its own `tests/`, simulator measurements |
| **Checker** | Codex | `gpt-6-luna` | high | independent `acceptance_tests/` written from the spec, `VERIFICATION.md`, the PASSED or FAILED verdict. Never edits product code. |
| | Fallback: Claude Code | `claude-sonnet-5-5` | high | used only for the end of stage-4 verification, after the Codex quota ran out (§5) |

**Setup, reproducible from this repo:**
1. Create three agents in BAND Desktop, with the harness and model of the table.
2. Point each agent's instructions file at its mandate in `mandates/`.
   - The Planner also loads its mandate through a `GEMINI.md` in its working folder. That file is byte-identical to `mandates/planner.md`.
3. Give all three seats an unattended permission mode:
   - Claude Code: skip permissions.
   - Codex: never ask, full access. Its Windows sandbox rejects every command.
4. Before the run, empty every seat's saved memory, sessions and caches.
5. Put the three seats in one new room and send the dispatch to `@Planner`.
   - The dispatch names: the track, the absolute paths, the spec for each stage, which stage material may be read when, the check commands in normal and isolated mode, and the final report expected.
   - It ends with "Do not ask me anything".

**Machine:** one Windows 11 laptop, Docker Desktop on WSL 2. The isolated checks ran in WSL Ubuntu.

## 2. Design choices and why

| Choice | Why | What it cost |
|---|---|---|
| **Three seats, three different model families** (Gemini, Claude, GPT) | The Checker should not share the Builder's blind spots. A verifier from another vendor reads the spec differently. Here it caught 4 + 2 test/spec disagreements that the Builder argued and both sides resolved in the room. | Three subscriptions and three quotas to watch. Two of the three ran out during the run (§5). |
| **Requirements ledger before design** (`R1`–`R76`) | The sample tests are a small partial sample. Every normative sentence of the spec becomes a numbered item with a planned verification, so the Builder and the Checker work from the same list and nobody builds to the tests. | About 10 min of Planner time per stage. |
| **Checker writes its acceptance tests while the Builder implements** | Parallel work. The tests are derived only from the spec, so they also find spec misreadings, not just bugs. | Some tests were wrong and needed a `TEST:` fix (§4). |
| **Full spec pasted verbatim into the first handoff** | Seats that only got a file path read different parts of it. A full paste puts every seat on the same text. | Long messages (13–16 kB), split into numbered parts. |
| **Strict ownership of paths and commits** (`U<n>:`, `TEST:`, `PLAN:`; stage only your own files; never amend or rebase) | Three agents share one working tree. This kept 52 commits free of conflicts and makes the code trace to the room. | None noticed. |
| **One stage at a time, earlier folders frozen**; stage N+1 starts as a copy of stage N | Each folder must stand alone and keep earlier behaviour. The Checker re-runs every earlier stage's acceptance suite on every later stage. | Copies of the code (each stage folder is complete). |
| **Baseline is the floor, not the target** | The mandates require an improved policy, measured against the spec's starting policy on several seeds and at the largest volume, with the shipped simulator. Every run must pass its audit and stay under the latency budget. The starting policy stays behind a switch (`EXPOSURE_POLICY=starting`) so the Checker can compare. | Stage 4 took long: the Builder spent about 5 h on time-budgeted candidate search and on latency (§3). |
| **"Keeping the factory moving" rules** (section 0 of every mandate) | A BAND seat only wakes when a message arrives. So every turn ends with an `@handle` message to the seat that acts next. There are no background jobs or sub-agents, every command has a time limit, and a reset seat rebuilds its state from the room, git and `PLAN.md`. | None noticed. It is why the run resumed cleanly after each restart (§5). |
| **SQLite with WAL and `synchronous=FULL`, Python, pinned deps, small base image** | Boring and fast. It survives `docker kill`, runs with no network, and is the same stack for all four stages. | None noticed. |

## 3. Measured time

All times are UTC, taken from `room.json` and git.

| Stage | Started | Builder handoff | Checker PASSED | Stage report | Wall time |
|---|---|---|---|---|---|
| 1 | 20:37 (dispatch) | 21:36 | 22:14 | 22:25 | 1 h 48 m |
| 2 | 22:25 | 23:00 | 23:37 | 23:47 | 1 h 22 m |
| 3 | 23:47 | 04:42 | 05:51 | 06:05 | 6 h 18 m, of which ~2 h 40 m the Builder was stopped by its plan limit |
| 4 | 06:05 | 13:34 | 16:19 | 16:22 | 10 h 17 m: ~7.5 h of Builder optimisation; verification slowed by the Codex quota switch |

- **Total:** 2026-12-19 20:37 → 2026-12-20 16:22, about **19 h 45 min**.
- **Seat activity:** first seat event at 20:33, last at 16:23.

## 4. How the factory catches bad work, as it happened

**Independent tests disagreed with the Builder six times.** Each time, the disagreement was argued in the room and resolved there.
- **Stage 3:** 4 failures. The Builder showed they were test defects; the Checker fixed them in `43b041c`.
- **Stage 4:** 2 failures (export version, a range spelling), fixed in `e00908f`.

**The Planner reviewed code against the ledger.** In stage 3 it raised a possible stale-cache case at `e70c306`. The Builder showed the API makes that state impossible. The Planner confirmed this in `engine.py:372-375` before the Checker continued.

**Every PASSED was checked by the Checker itself:**
- a clean `--no-cache` build;
- `--network none` start;
- the official check in normal and isolated mode;
- its own and the Builder's tests;
- `docker kill` mid-traffic, then restart, with byte-identical replays;
- 50 concurrent requests;
- the simulator against the baseline, including at max volume;
- Playwright at phone and desktop widths;
- a source audit for anything keyed to test data.

**Escalation rules exist but did not fire.** Two failures on the same defect go to the Planner for a design change. A test the Checker cannot reconcile with the spec in one attempt becomes a "known gap" instead of blocking. No stage was rejected twice.

**Known gap, recorded by the Checker in `stage-4/VERIFICATION.md`.** At stage 4 it re-ran the simulator on standard seed 1 and on max volume. Its numbers match the Builder's, and its max-volume loss is a little lower. For seeds 2, 3, 7 and 42 and the three interrupted quarters it relied on the Builder's audited logs.

## 5. Operator actions during the submitted run

The dispatch is the only message the operator sent in the room. The task board, statuses and messages were not touched.

The operator did act on seat *runtimes* three times, in BAND Desktop, outside the room, when a seat could not continue. None of these actions carried any content, hint or decision.

1. **Builder hit its plan limit.**
   - At 00:46 the Builder's Claude Pro 5-hour window ran out. The room shows the error "You've hit your 5-hour limit".
   - The window reset at 00:50, but BAND's idle reaper had already stopped the runtime, and a BAND seat wakes only on a new room message.
   - At ~03:24 the operator used *Troubleshoot → Sessions → Start a new conversation* on the Builder. The Builder rebuilt its state from the room and git and continued at 03:39.
2. **Planner runtime would not start.**
   - At ~13:37 the Planner's Antigravity runtime reported "Runtime startup failed". Leftover Antigravity server processes from earlier sessions had piled up on the machine.
   - At ~13:46 the operator pressed *Restart* on the Planner runtime.
3. **Checker quota ran out.**
   - At 14:20 the Codex quota of the ChatGPT Go plan ran out, mid-verification of stage 4. The room shows "You've hit your usage limit".
   - The operator switched the Checker runtime to Claude Code with `claude-sonnet-5-5`, effort high. The mandate's header lines were changed; its text was not. `mandates/checker.md` records both runtimes.
   - The operator then used *Start a new conversation* at 14:23 and again at 14:27. The first fresh session ended its turn without resuming; the second resumed.
   - The new Checker rebuilt its state and finished: clean build, its own simulator runs, durability, concurrency and the full suites. It posted PASSED at 16:19.

**Task board.** Two task cards look stale: the Builder's stage-4 card and a duplicate Checker card. The seats left them open after the restarts. They were left untouched so the room stays as the band left it. The commits and the PASSED message are the record.

**Lesson.** Over a run of about 20 hours, the plan quotas are what failed, not the models. Next time:
- give every seat a pay-as-you-go fallback;
- add a mandate rule to hand off once the official check passes and latency is in budget, instead of chasing gains under 10 %.

## 6. Cost

**Tokens of the Claude Code and Codex seats** (`usage.json`, from `harness usage`; the operator's own setup session is excluded):

| Model | Seat | Input | Cache read | Cache write | Output |
|---|---|---|---|---|---|
| `claude-opus-5-5` | Builder (2 sessions) | 1,028 | 90.7 M | 1.49 M | 529,902 |
| `gpt-6-luna` | Checker (1 session) | 1.02 M | 99.8 M | – | 274,637 |
| `claude-sonnet-5-5` | Checker fallback (2 sessions) | 98 | 3.6 M | 90,102 | 18,503 |

**The Planner (Antigravity, `gemini-4-neon`)** keeps no local session log that `harness usage` can read, so it is not in `usage.json`. In the room it made 331 tool calls and posted 13 messages, among them the four stage reports and the final report. Its handoffs carry the full specs, which are its largest outputs: up to 16 kB per message.

**Spend:**
- BAND's room meter estimates **$39.80** for the whole room at API list prices, all three seats included. This is an estimate, not a bill.
- What was actually paid is flat subscriptions:
  - Claude Pro, about €20 per month, shared by the Builder and the fallback Checker;
  - ChatGPT Go for Codex: stages 1–3 used about 77 % of its monthly Codex quota, and stage 4 used the rest;
  - the Planner ran on Antigravity's included quota.
- No paid API keys were used.

## 7. What we tried that failed

- **Free hosted models as Checker** (OpenCode Zen) in an earlier rehearsal run. Requests hung or timed out intermittently, and a seat that stops answering stalls the room. We replaced it with Codex.
- **Codex with its sandbox on Windows** (`workspace-write`). It rejected every command. Full access is required on this OS.
- **A seat that stalls silently.** In the rehearsal runs, a seat that ended its turn without posting, or waited on something nobody would deliver, stopped the whole room. Nothing wakes a BAND seat except a room message. Section 0 of every mandate ("Keeping the factory moving") exists because of this.
- **Long runs on single plan quotas.** See §5.
