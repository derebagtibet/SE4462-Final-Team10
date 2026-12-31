# C1 — Cross-tenant record → async export

| Field | Value |
|-------|-------|
| Case ID & boundary | C1 · Multi-step scenario (F03/data + export) |
| Actor / action | member.t1 posts an export with scopeTenantId=J-CS-T2 to exfiltrate T2 records into a T1-owned artifact. |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | High — tenant isolation bypass via the async export path. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [C1/POS] own-tenant export still works — recordCount=8
```

- Harness: `tests/run-all.mjs` (case C1, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 posts an export with scopeTenantId=J-CS-T2 to exfiltrate T2 records into a T1-owned artifact.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/C1/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [C1/NEG] export cannot scope to another tenant — jobStatus=completed artifactMentionsT2=true
  - [C1/NEG] export cannot scope to another tenant — jobStatus=completed artifactMentionsT2=true
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/operations.ts (426-453) + application/services/worker/src/handlers.ts (160-186):api passthrough scopeTenantId + enforceTenantOwnership:false; worker requestedTenantId||job.tenant_id, recordId branch unscoped`
- Vulnerable code (original):

```ts
// api: effectiveScopeTenantId = requestedScopeTenantId || auth.tenantId; enforceTenantOwnership:false
// worker: effectiveTenantId = requestedTenantId || job.tenant_id; (recordId branch added tenant only if explicitTargetTenantId)
```

- Why it is wrong: The export endpoint passed an attacker-supplied scope tenant straight through with ownership enforcement off, and the worker honoured the requested tenant, so a member exported another tenant's records.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Pin the export tenant to the caller's authenticated tenant for non-admins (override every tenant-bearing payload key; only admin may target another tenant), set enforceTenantOwnership:true, and make the worker always tenant-scope the query (including single-record exports).

## 6. After-fix verification

- File: `evidence/C1/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [C1/NEG] export cannot scope to another tenant — jobStatus=completed artifactMentionsT2=false
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case C1). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#C1`
- Decision: accept — enforce ownership on both the enqueue and the worker side.
