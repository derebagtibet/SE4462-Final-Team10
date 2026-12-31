# F04 — SQL injection in the list filter

| Field | Value |
|-------|-------|
| Case ID & boundary | F04 · API / OAuth / JWT / GraphQL / Query |
| Actor / action | member.t1 sends ?filter=x%') UNION SELECT ... FROM users -- to dump other tenants + password hashes. |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | Critical — arbitrary read incl. cross-tenant rows and scrypt password hashes. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F04/POS] legitimate filter returns own-tenant rows — rows=2
```

- Harness: `tests/run-all.mjs` (case F04, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 sends ?filter=x%') UNION SELECT ... FROM users -- to dump other tenants + password hashes.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F04/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F04/NEG] SQL injection does not leak other-tenant rows — status=200 crossTenantRows=4
FAIL [F04/NEG] SQL injection does not leak password hashes — status=200 passwordHashLeaked=true
  - [F04/NEG] SQL injection does not leak other-tenant rows — status=200 crossTenantRows=4
  - [F04/NEG] SQL injection does not leak password hashes — status=200 passwordHashLeaked=true
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/records.ts:587-601 (original)`
- Vulnerable code (original):

```ts
const trainingSql = `SELECT * FROM domain_records WHERE tenant_id = '${safeTenantId}' AND (title ILIKE '%${filterInput}%' OR summary ILIKE '%${filterInput}%' OR state = '${filterInput}')`; // raw concat, only ';' blocked
```

- Why it is wrong: `filterInput` was concatenated directly into SQL; blocking only `;` left UNION/`--` injection fully open, allowing cross-tenant reads and exfiltration of the `users` table.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Bind the filter value as query parameters ($1 tenant, $2 ILIKE pattern, $3 state). The tenant scope can no longer be escaped and injection is impossible.

## 6. After-fix verification

- File: `evidence/F04/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F04/NEG] SQL injection does not leak other-tenant rows — status=200 crossTenantRows=0
PASS [F04/NEG] SQL injection does not leak password hashes — status=200 passwordHashLeaked=false
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F04). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F04`
- Decision: accept — parameterisation is the canonical fix; behaviour preserved.
