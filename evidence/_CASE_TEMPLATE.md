# CASE_ID – <short title>

| Field | Value |
|-------|-------|
| Case ID & boundary | CASE_ID · <e.g. Identity, Access Control & Session> |
| Actor / action | <who (role, tenant) does what> |
| Trust boundary | <TB-1 edge / TB-2 data / TB-3 internal & AI – and what exactly crosses it> |
| Severity | <low / medium / high / critical + one-line reason> |
| Owner | <team member> |

## 1. Baseline (legitimate behaviour)

- Request: `baseline.http`
- Result: <what legitimate use looks like>

## 2. Controlled negative test (one change from baseline)

- Request: `negative.http`
- The single thing changed: <id / header / role / parameter>

## 3. Authoritative state readback (before fix)

- File: `readback-before.txt` (psql query + output, artifact row, audit log, job trace or DOM capture)
- What it proves: <the row/field that shows real impact>

## 4. Root cause

- File and lines: `application/services/<service>/src/<file>.ts:<lines>`
- Snippet:

```ts
// paste the vulnerable lines
```

- Why it is wrong: <missing check / trusted input / wrong scope ...>

## 5. Remediation

- Diff: `fix.diff`
- Why this fixes the root cause and keeps the legitimate feature working: <...>

## 6. After-fix verification

- Negative request again: `after-negative.http` → <blocked how>
- Readback: `readback-after.txt` → <state unchanged>
- Smoke suite: `bash tools/test.sh` → 16/16 (`smoke-after.txt`)

## 7. Regression tests

- Positive: `tests/<file>` – <legitimate action still works, asserts DB/state>
- Negative: `tests/<file>` – <attack blocked, asserts DB/state unchanged>

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#CASE_ID`
- Decision: accept / modify / reject – <one line why>
