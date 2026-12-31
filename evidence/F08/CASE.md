# F08 — Quota reserve TOCTOU race (last-unit overbooking)

| Field | Value |
|-------|-------|
| Case ID & boundary | F08 · Workflow & Concurrency |
| Actor / action | 10 concurrent POST .../J-CERTIFICATE-107/reserve (quota_remaining = 1). |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | Medium — integrity: quota is oversold below zero under concurrency. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F08/POS] single reserve decrements quota by 1 — before=1 after=0
```

- Harness: `tests/run-all.mjs` (case F08, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- 10 concurrent POST .../J-CERTIFICATE-107/reserve (quota_remaining = 1).
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F08/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F08/NEG] concurrent reserves never oversell the last unit — concurrent=10 succeeded=10 finalQuota=-9
  - [F08/NEG] concurrent reserves never oversell the last unit — concurrent=10 succeeded=10 finalQuota=-9
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/records.ts:861-890 (original)`
- Vulnerable code (original):

```ts
if (current.quota_remaining < amount) { ...409... }
await sleepMs(100);                                  // TOCTOU window
UPDATE domain_records SET quota_remaining = quota_remaining - $1 WHERE record_id = $2  // no guard
```

- Why it is wrong: The read-check-then-write had no row lock or conditional guard (and an artificial sleep widened the window), so N concurrent requests all passed the check and each decremented, driving quota negative.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Replace with a single atomic conditional UPDATE `... WHERE record_id=$2 AND quota_remaining >= $1 RETURNING *`; a raced request matches zero rows and gets 409. Quota can never go negative.

## 6. After-fix verification

- File: `evidence/F08/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F08/NEG] concurrent reserves never oversell the last unit — concurrent=10 succeeded=1 finalQuota=0
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F08). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F08`
- Decision: accept — atomic conditional update is the correct concurrency fix.
