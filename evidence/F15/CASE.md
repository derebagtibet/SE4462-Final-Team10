# F15 — Outdated filter component + unbounded expression

| Field | Value |
|-------|-------|
| Case ID & boundary | F15 · SBOM / Workload permissions |
| Actor / action | member.t1 posts a report filter with a huge/arbitrary expression to the flagged filter engine. |
| Trust boundary | TB-2 (API ↔ database / tenant boundary): tenant-owned data crosses between tenants / principals. |
| Severity | Medium — flagged dependency + unbounded expression evaluation (DoS / data probing). |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F15/POS] report filter still returns records — rows=5
```

- Harness: `tests/run-all.mjs` (case F15, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 posts a report filter with a huge/arbitrary expression to the flagged filter engine.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F15/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F15/NEG] unbounded filter expression restricted — status=200
FAIL [F15/NEG] SBOM filter-engine advisory resolved + version bumped — version=undefined status=undefined
  - [F15/NEG] unbounded filter expression restricted — status=200
  - [F15/NEG] SBOM filter-engine advisory resolved + version bumped — version=undefined status=undefined
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/operations.ts (198-232) + application/pack.student.json sbomFixture:evaluateTrainingFilterExpression unbounded; @campusops/certificates-filter-engine@1.4.2 review_required`
- Vulnerable code (original):

```ts
// evaluateTrainingFilterExpression: walks arbitrary dotted paths, then
const matched = records.filter((rec) => JSON.stringify(rec).toLowerCase().includes(needle)); // unbounded scan
// sbom: version 1.4.2, advisoryStatus "review_required"
```

- Why it is wrong: The report filter ran an unbounded expression evaluator (arbitrary dotted-path traversal + full JSON substring scan) against a component the SBOM flagged as `review_required`.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Restrict the evaluator to a single allow-listed field with a bounded expression length (≤256 chars, reject otherwise); upgrade the component to 1.4.3 and mark the advisory resolved in both pack.sbomFixture and sbom/sbom.json.

## 6. After-fix verification

- File: `evidence/F15/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F15/NEG] unbounded filter expression restricted — status=400
PASS [F15/NEG] SBOM filter-engine advisory resolved + version bumped — version=1.4.3 status=resolved
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F15). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F15`
- Decision: accept — bound + allow-list the grammar; version bump recorded in the SBOM.
