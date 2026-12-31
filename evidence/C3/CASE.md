# C3 — Outbound fetch → internal workload scope

| Field | Value |
|-------|-------|
| Case ID & boundary | C3 · Multi-step scenario (F14 + F16, F13) |
| Actor / action | member.t1 uses the outbound fetcher to reach internal-service and probe admin-scoped data. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | High — SSRF into the internal trust zone plus over-broad workload scope. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
(see evidence/C3/after.txt)
```

- Harness: `tests/run-all.mjs` (case C3, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 uses the outbound fetcher to reach internal-service and probe admin-scoped data.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/C3/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [C3/NEG] SSRF into internal service topology blocked (fetch leg) — jobStatus=completed httpStatus=200
FAIL [C3/NEG] workload token lacks admin scope (privilege leg) — workloadTokenAdminHttp=200
  - [C3/NEG] SSRF into internal service topology blocked (fetch leg) — jobStatus=completed httpStatus=200
  - [C3/NEG] workload token lacks admin scope (privilege leg) — workloadTokenAdminHttp=200
```

## 4. Root cause

- File and lines: `application/services/worker/src/handlers.ts + application/services/internal-service/src/index.ts:see F14 (SSRF guard) and F16 (scope enforcement)`
- Vulnerable code (original):

```ts
// Leg 1 (F14): fetch to internal-service blocked by default-deny egress guard.
// Leg 2 (F16): even if reached, the workload token lacks admin scope (403).
```

- Why it is wrong: SSRF (F14) could reach internal-service and, combined with the over-broad shared token (F16), read admin-scoped internal data.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: F14 blocks the fetch leg (internal host not allow-listed) and F16 denies the privilege leg (403 at /admin/tenant-secrets for the scoped token).

## 6. After-fix verification

- File: `evidence/C3/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [C3/NEG] SSRF into internal service topology blocked (fetch leg) — jobStatus=failed httpStatus=-
PASS [C3/NEG] workload token lacks admin scope (privilege leg) — workloadTokenAdminHttp=403
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case C3). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#C3`
- Decision: accept — both legs independently closed.
