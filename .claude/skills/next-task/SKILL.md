---
name: next-task
description: Pick the next unchecked GateWhale work-plan task, implement it with tests, verify, update the plan, and commit it as one unit. Use when the user says "next task", "continue the plan", or runs /next-task; pass "loop" to keep going until a stage gate or blocker.
argument-hint: "[task-id | loop]"
---

# Next work-plan task

Execute exactly one task from `docs/work_plan.md` (or keep going when the argument is `loop`), following `AGENTS.md` and `CONTRIBUTING.md`.

## 1. Select

1. Read `docs/work_plan.md`. If section 11 (blocker log) has an open item, report it and stop.
2. If an argument names a task ID, use it. Otherwise take the first `- [ ]` task in document order whose earlier tasks in the same stage are checked and whose previous stage is closed.
3. If the selected task is the first task of a new stage and the previous stage's report has not been reviewed by the user in this conversation, stop and ask before starting the new stage.

## 2. Prepare

- Read the documents and specs the task references (docs 02, 04, 05, 10 are always relevant for data-plane work).
- Check `git status`; the tree must be clean except for files this task will change. Do not discard someone else's changes.
- Verify external API shapes against the pinned module (`go doc`, generated types, compiler) before writing code that uses them. Never guess a signature or version.
- Needing a dependency not already pinned means writing an ADR in `docs/adr/` within this task first.

## 3. Implement

- Keep the change to this one task. Code, contract updates (`specs/`, examples), docs, and tests for the same behavior go together.
- Hold the security invariants: no origin delivery before final allow, no fail-open, no partial inspection reported as complete, limits enforced in detect-only, snapshot pinned per request, no secrets or raw bodies in logs.

## 4. Verify

- Run `make check` and every test named by the task. Integration claims about origin non-delivery require the real Envoy integration harness, not mocks.
- If the task touches the data plane, policy activation, parsing, logging, or auth, run the `invariant-reviewer` subagent on the diff and fix confirmed findings before committing.
- Record exactly which commands ran and their results; anything not run is "not run".

## 5. Record and commit

1. In `docs/work_plan.md`, check the task box and add one evidence line beneath it:
   `  - 증거: <commit-independent summary: commands run and result, report path>`
2. Commit with an English Conventional Commits message per `CONTRIBUTING.md`, with `Refs: <task id>, <FR/INV/T ids>` and the `Co-Authored-By` trailer. Do not use `--no-verify`. Do not push.

## 6. Stop or continue

Stop and summarize (task, commit hash, tests run, remaining risks, next task) when any of these holds:

- the task was a stage closeout (S*-last, writes `reports/s*_test_report.md`);
- a stage exit test failed and could not be fixed inside the task;
- holding an invariant would require changing scope or requirements;
- a new external account, secret, paid service, or human decision is needed;
- the pinned API differs from what the docs assume.

For blockers, add an entry to section 11 of the plan (date, task, cause, decision needed), commit it as `docs: record blocker for <task id>`, and stop.

With the `loop` argument and no stop condition, return to step 1.
