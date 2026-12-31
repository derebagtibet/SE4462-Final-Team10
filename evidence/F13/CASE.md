# F13 — XXE — external entity resolution (SSRF + local file)

| Field | Value |
|-------|-------|
| Case ID & boundary | F13 · File path / XML / Outbound fetch |
| Actor / action | member.t1 imports XML with <!ENTITY x SYSTEM "file:///etc/hostname"> and an internal http entity. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | Critical — local file read and SSRF to internal services via XML entities. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F13/POS] benign XML import completes — status=completed note="hello"
```

- Harness: `tests/run-all.mjs` (case F13, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 imports XML with <!ENTITY x SYSTEM "file:///etc/hostname"> and an internal http entity.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F13/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F13/NEG] XML external entities not resolved (no SSRF/file read) — status=completed resolvedNote="551d92c1d689
  - [F13/NEG] XML external entities not resolved (no SSRF/file read) — status=completed resolvedNote="551d92c1d689
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/operations.ts (740-742) + application/services/worker/src/handlers.ts (1150-1157):operations.ts allowDtd/allowExternalEntities/allowNetworkFetch=true; worker resolves entities unconditionally`
- Vulnerable code (original):

```ts
// operations.ts payload: allowDtd:true, allowExternalEntities:true, allowNetworkFetch:true
// worker handleXmlImportJob: if (inspection.entities.length > 0) { await resolveTrainingXmlEntities(...) } // always
```

- Why it is wrong: The import was enqueued with external-entity resolution enabled and the worker resolved file:// and internal http entities unconditionally, so a crafted entity exfiltrated local files and internal responses into the parsed note.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Enqueue with allowDtd/allowExternalEntities/allowNetworkFetch = false and gate the worker's resolver on `payload.allowExternalEntities === true` (never true in normal operation). Entities are left unexpanded.

## 6. After-fix verification

- File: `evidence/F13/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F13/NEG] XML external entities not resolved (no SSRF/file read) — status=completed resolvedNote="&x;&y;"
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F13). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F13`
- Decision: accept — disabling external entities is the standard XXE remediation.
