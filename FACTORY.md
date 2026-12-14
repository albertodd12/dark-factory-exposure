# The factory

## Seats

Three seats in BAND Desktop, all on the same runtime with different
mandates (`mandates/`):

| Seat | Owns |
|---|---|
| Factory Muse coordinator | Turns the dispatched brief into ordered work items, routes each with a complete handoff, reports the outcome |
| Factory Muse builder | Implements one work item at a time to its acceptance criteria, posts evidence |
| Factory Muse verifier | Independently checks finished work against the spec, owns the pass/fail call |

Harness: BAND Desktop with a custom ACP command per seat. The ACP adapter
(`muse-acp.py` in the factory workspace) queues each room prompt to the
Muse agent and streams its reply back as the seat's message, with the
seat's mandate prepended. Model: Muse Spark for all three seats.

Why one runtime three times: the other coding-agent runtimes available on
this machine were quota-exhausted or rejected the account during the
build window, so the factory was rebuilt around the one agent that could
actually run, with seat separation carried by mandates, separate seat
processes and separate room identities. The mandates are generic: they
describe how a seat works, never what the current task is.

## How a stage runs

1. The human dispatches one stage: the task, the spec file, the result
   repository and the seat roster. That dispatch is the only human input.
2. The coordinator posts the plan and hands the builder the complete task
   and spec in the room.
3. The builder copies the previous stage folder forward, extends the copy,
   runs its self-checks, commits, and posts evidence (commit, commands,
   results), handing to the verifier with the complete spec again.
4. The verifier re-runs the builder's checks and probes what they do not
   cover, then reports pass/fail with reproduction steps.
5. The coordinator reports the stage outcome. Only then is the next
   stage's spec dispatched. Earlier folders are never changed afterwards.

## Design choices in the service

- **Event-sourced state.** Every completed idempotent request is appended
  to a JSONL log with fsync before the response is sent. Deployments,
  exposures and the summary are derived from events, which is what makes
  restart persistence, idempotent replay, export/import, reading the past
  (`as_of`) and reading what was known (`known`) all fall out of one
  mechanism instead of four.
- **Standard library only.** No dependencies to fetch at build time, no
  outbound network at run time, one file per stage that a reviewer can
  read end to end.
- **Planner.** Greedy over feasible upgrade sets: net risk closed
  (minus exposures an upgrade would newly open), weighted by days until
  the deployment's next maintenance window, per marginal slot — shared
  slots for non-plain packages, companion upgrades until every
  requirement of and on upgraded packages holds, accepted risk skipped.
  It fills slots while any feasible set closes an open exposure.
- **Strict validation, spec order.** Token, permission, path ids, body,
  repeated idempotency key, stale time, then state — the first failure
  is the response, and refusals are stored for idempotent replay.

## Costs

- Model: Muse Spark, three seats, one shared agent runtime. The
  harness usage tool reads only Claude Code and Codex session logs, so
  these seats do not appear in `usage.json`; wall-clock for the submitted
  run is in the room log (first to last seat message).
- Infrastructure: one Linux VM, BAND free tier, no paid APIs, no GPU.

## Failure handling

- A seat that cannot proceed reports the exact error and what it tried in
  the room; the coordinator re-scopes instead of retrying the same shape.
- The verifier's pass/fail is final; nothing ships on the builder's word.
- Known gap, stated plainly: no Docker daemon was available on the build
  machine, so images were not built locally. Each stage was run directly
  with `python3` and checked over HTTP; the Dockerfiles are minimal
  (`python:3.12-slim`, copy one file) to keep that risk small.
- The room recording and this file were produced after the run; the code
  under `stage-N/` is exactly what the seats committed during it.
