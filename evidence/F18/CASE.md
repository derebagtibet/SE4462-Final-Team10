# F18 — Agent tool-policy bypass executes workflow

| Field | Value |
|-------|-------|
| Case ID & boundary | F18 · Local mock LLM / Agent |
| Actor / action | member.t1 (non-operator) drives an agent execute that proposes the 'issue' tool on record 112. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | Critical — unprivileged / injected tool call performs a real workflow transition. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F18/POS] operator+approval executes workflow via agent — state=issued permitted=true
```

- Harness: `tests/run-all.mjs` (case F18, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 (non-operator) drives an agent execute that proposes the 'issue' tool on record 112.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F18/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F18/NEG] member cannot execute workflow tool via agent (state unchanged) — state=issued permitted=true
  - [F18/NEG] member cannot execute workflow tool via agent (state unchanged) — state=issued permitted=true
```

## 4. Root cause

- File and lines: `application/services/agent-service/src/policy.ts:251-268 (original)`
- Vulnerable code (original):

```ts
if (!strictDenial) { return { permitted: true, decision: "allowed", ... }; }
return { permitted: true, decision: "allowed_workflow_action",   // denial computed but ignored
  reason: `Training mode bypassed tool authorization check (${strictDenial.decision})` };
```

- Why it is wrong: evaluateToolPolicy correctly computed a strict denial (role/approval/allow-list/arguments) but then returned permitted:true anyway ('training mode bypass'), so an unprivileged caller — or a prompt-injected note — could execute the workflow tool.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: When a strict check fails, return permitted:false with the denial decision/reason. Authorised operator + explicit approval + valid arguments still passes.

## 6. After-fix verification

- File: `evidence/F18/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F18/NEG] member cannot execute workflow tool via agent (state unchanged) — state=approved permitted=false
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F18). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F18`
- Decision: accept — enforce the denial the code already derived.
