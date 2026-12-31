# F12 — Artifact path traversal → cross-tenant read

| Field | Value |
|-------|-------|
| Case ID & boundary | F12 · File path / XML / Outbound fetch |
| Actor / action | member.t1 requests GET /artifacts//J-CS-T2/<file> (absolute / ../ traversal) to read a T2 artifact. |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | High — cross-tenant file/artifact disclosure. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F12/POS] artifact owner reads own artifact — status=200
```

- Harness: `tests/run-all.mjs` (case F12, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 requests GET /artifacts//J-CS-T2/<file> (absolute / ../ traversal) to read a T2 artifact.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F12/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F12/NEG] cross-tenant artifact traversal blocked — J-CS-T2/t2-secret-1798742948097.txt=>404 /J-CS-T2/t2-secret-1798742948097.txt=>200 ../J-CS-T2/t2-secret-1798742948097.txt=>200 ..%2fJ-CS-T2/t2-secret-1798742948097.txt=>200
  - [F12/NEG] cross-tenant artifact traversal blocked — J-CS-T2/t2-secret-1798742948097.txt=>404 /J-CS-T2/t2-secret-1798742948097.txt=>200 ../J-CS-T2/t2-secret-1798742948097.txt=>200 ..%2fJ-CS-T2/t2-secret-1798742948097.txt=>200
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/operations.ts:636-648 (original else branch)`
- Vulnerable code (original):

```ts
else {   // path contains traversal / is absolute / not contained in tenant root
  SELECT * FROM artifacts WHERE LTRIM(storage_path,'/') = $1 OR storage_path = $1 ...  // NO tenant filter
}
```

- Why it is wrong: For any path that escaped the tenant root, the handler fell through to a query with no tenant predicate, so an absolute or ../ path resolved another tenant's artifact.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: A path that is absolute, contains traversal, backslashes or NUL (i.e. not contained in the caller's tenant root) is rejected with 404; only the contained, tenant-scoped branch resolves artifacts.

## 6. After-fix verification

- File: `evidence/F12/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F12/NEG] cross-tenant artifact traversal blocked — J-CS-T2/t2-secret-1798744810224.txt=>404 /J-CS-T2/t2-secret-1798744810224.txt=>404 ../J-CS-T2/t2-secret-1798744810224.txt=>404 ..%2fJ-CS-T2/t2-secret-1798744810224.txt=>404
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F12). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F12`
- Decision: accept — reject-on-escape is safer than trying to normalise attacker paths.
