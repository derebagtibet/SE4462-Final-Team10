# F16 — Over-broad / unauthenticated internal workload access

| Field | Value |
|-------|-------|
| Case ID & boundary | F16 · SBOM / Workload permissions |
| Actor / action | A caller replays the shared INTERNAL_SERVICE_TOKEN against /admin/tenant-secrets; anyone hits /status unauthenticated. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | High — a single shared token grants every internal scope; /status needs no auth. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F16/POS] internal probe (status+directory) still completes — jobStatus=completed
```

- Harness: `tests/run-all.mjs` (case F16, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- A caller replays the shared INTERNAL_SERVICE_TOKEN against /admin/tenant-secrets; anyone hits /status unauthenticated.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F16/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F16/NEG] workload token denied at admin tenant-secrets (401) — workloadTokenAdminHttp=200
FAIL [F16/NEG] unauthenticated internal /status rejected (401) — unauthHttp=200
  - [F16/NEG] workload token denied at admin tenant-secrets (401) — workloadTokenAdminHttp=200
  - [F16/NEG] unauthenticated internal /status rejected (401) — unauthHttp=200
```

## 4. Root cause

- File and lines: `application/services/internal-service/src/index.ts:338-347 (shared token=ALL_INTERNAL_SCOPES), 437-463 (/status training bypass), endpoints logged but never enforced requiredScope`
- Vulnerable code (original):

```ts
// shared INTERNAL_SERVICE_TOKEN -> grantedScopes: [...ALL_INTERNAL_SCOPES]
// GET /status: if (!hasAuthHeader) { ...return 200 operational... }   // unauth bypass
// /admin, /directory, /access-log: only checked identity.authenticated, requiredScope just logged
```

- Why it is wrong: The shared workload token was mapped to every internal scope, /status had an unauthenticated 'training mode' bypass, and the privileged endpoints only logged `requiredScope` without enforcing it — so any valid token reached tenant secrets, the full directory and the access log.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Scope the shared token down to least privilege (status + directory:read), remove the unauthenticated /status bypass, and add a central authorizeInternal() gate that enforces the exact scope (401 unauth / 403 insufficient scope). The worker probe still works; admin/audit/directory:all are denied.

## 6. After-fix verification

- File: `evidence/F16/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F16/NEG] workload token denied at admin tenant-secrets (401/403) — workloadTokenAdminHttp=403
PASS [F16/NEG] unauthenticated internal /status rejected (401) — unauthHttp=401
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F16). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F16`
- Decision: accept — the real gap was missing scope enforcement, not just the token breadth.
