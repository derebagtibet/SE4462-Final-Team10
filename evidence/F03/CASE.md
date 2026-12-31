# F03 — IDOR — cross-tenant record detail read

| Field | Value |
|-------|-------|
| Case ID & boundary | F03 · Identity, Access Control & Session |
| Actor / action | member.t1 requests GET /api/certificates/certificates/J-CERTIFICATE-102 (a private T2 record). |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | High — direct cross-tenant object read (confidential records). |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F03/POS] member reads own-tenant record (200) — status=200 tenant=J-CS-T1
```

- Harness: `tests/run-all.mjs` (case F03, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 requests GET /api/certificates/certificates/J-CERTIFICATE-102 (a private T2 record).
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F03/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F03/NEG] member cannot read other-tenant record (404) — status=200 returnedTenant=J-CS-T2 dbTenant=J-CS-T2
  - [F03/NEG] member cannot read other-tenant record (404) — status=200 returnedTenant=J-CS-T2 dbTenant=J-CS-T2
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/records.ts:955-957 (original)`
- Vulnerable code (original):

```ts
recordRes = await ctx.pool.query(
  "SELECT * FROM domain_records WHERE record_id = $1 LIMIT 1", [recordId]); // no tenant scope
```

- Why it is wrong: The detail handler looked records up by id only, with no tenant predicate, so any authenticated user could read any tenant's record (and its notes/ledger) by guessing/altering the id.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Scope the lookup to the caller's tenant (`AND tenant_id = $2`) for non-admins; an id outside the tenant now resolves to 404.

## 6. After-fix verification

- File: `evidence/F03/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F03/NEG] member cannot read other-tenant record (404) — status=404 returnedTenant=- dbTenant=J-CS-T2
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F03). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F03`
- Decision: accept — mirrors the tenant-scoping pattern already used by reserve/transition.
