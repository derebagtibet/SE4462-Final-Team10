# F09 — Workflow state-machine bypass

| Field | Value |
|-------|-------|
| Case ID & boundary | F09 · Workflow & Concurrency |
| Actor / action | member.t1 POSTs a transition with toState=issued on a draft record (skipping approval). |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | High — a member can self-issue a certificate, skipping the approval state. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F09/POS] valid draft->approved transition works — state=approved
```

- Harness: `tests/run-all.mjs` (case F09, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 POSTs a transition with toState=issued on a draft record (skipping approval).
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F09/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F09/NEG] illegal draft->issued jump rejected — status=200 dbState=issued
  - [F09/NEG] illegal draft->issued jump rejected — status=200 dbState=issued
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/records.ts:470-490 (original)`
- Vulnerable code (original):

```ts
let nextState: string;
if (explicitToState) { nextState = explicitToState; }   // verbatim, no validation
else if (fromState === "draft") { nextState = ctx.pack.interimState; } ...
```

- Why it is wrong: When the caller supplied `toState`, it was used verbatim with no check against the legal transition for the current state, so draft→issued jumped straight past the approved/interim state.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Compute the single legal next state for the current state (draft→interim→terminal) and accept an explicit target only if it equals that state; otherwise reject 400 and log a denied transition.

## 6. After-fix verification

- File: `evidence/F09/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F09/NEG] illegal draft->issued jump rejected — status=400 dbState=draft
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F09). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F09`
- Decision: accept — linear state machine matches the pack's workflow definition.
