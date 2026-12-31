# F05 — GraphQL cross-tenant query

| Field | Value |
|-------|-------|
| Case ID & boundary | F05 · API / OAuth / JWT / GraphQL / Query |
| Actor / action | member.t1 runs { records(tenantId:"*") } and { record(id:"J-CERTIFICATE-102") }. |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | High — tenant isolation bypass over the GraphQL surface. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F05/POS] GraphQL returns own-tenant records — rows=8
```

- Harness: `tests/run-all.mjs` (case F05, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 runs { records(tenantId:"*") } and { record(id:"J-CERTIFICATE-102") }.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F05/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F05/NEG] GraphQL records(tenantId:"*") cannot cross tenants — rowsReturned=12 crossTenant=4
FAIL [F05/NEG] GraphQL record(id) cannot fetch other-tenant record — returned={"record_id":"J-CERTIFICATE-102","tenant_id":"J-CS-T2"}
  - [F05/NEG] GraphQL records(tenantId:"*") cannot cross tenants — rowsReturned=12 crossTenant=4
  - [F05/NEG] GraphQL record(id) cannot fetch other-tenant record — returned={"record_id":"J-CERTIFICATE-102","tenant_id":"J-CS-T2"}
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/graphql.ts:585-592, 621 (original); assertRecordAuthorized no-op at 498`
- Vulnerable code (original):

```ts
const isWildcardTenant = requestedTenantId === "*" || ... "all";
if (!isWildcardTenant) { ...tenant_id = $n... }   // wildcard => NO tenant filter
// record(id): SELECT * FROM domain_records WHERE record_id = $1  // no tenant scope
async function assertRecordAuthorized(...) { return; }  // no-op
```

- Why it is wrong: `records(tenantId:"*")` dropped the tenant filter entirely and `requestedTenantId || auth.tenantId` let any caller name another tenant; `record(id)` was unscoped; and `assertRecordAuthorized` did nothing.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Only an admin may use the wildcard or name another tenant; everyone else is pinned to `auth.tenantId`. `record(id)` is tenant-scoped, and `assertRecordAuthorized` now actually denies cross-tenant rows.

## 6. After-fix verification

- File: `evidence/F05/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F05/NEG] GraphQL records(tenantId:"*") cannot cross tenants — rowsReturned=8 crossTenant=0
PASS [F05/NEG] GraphQL record(id) cannot fetch other-tenant record — returned=null
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F05). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F05`
- Decision: accept — admin-gated cross-tenant access matches REST behaviour.
