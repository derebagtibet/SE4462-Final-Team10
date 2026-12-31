# F14 — SSRF via outbound fetch

| Field | Value |
|-------|-------|
| Case ID & boundary | F14 · File path / XML / Outbound fetch |
| Actor / action | member.t1 enqueues an outbound fetch to http://internal-service:3005/status and http://169.254.169.254/. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | High — server-side request forgery to internal services / cloud metadata. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F14/POS] outbound fetch to allowlisted sink succeeds — jobStatus=completed httpStatus=200
```

- Harness: `tests/run-all.mjs` (case F14, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 enqueues an outbound fetch to http://internal-service:3005/status and http://169.254.169.254/.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F14/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F14/NEG] outbound fetch to internal host blocked — jobStatus=completed httpStatus=200
FAIL [F14/NEG] link-local metadata fetch refused by SSRF guard (not just a timeout) — jobStatus=failed reason={"method": "GET", "jobType": "outbound_fetch", "timedOut": true, "durationMs": 4
  - [F14/NEG] outbound fetch to internal host blocked — jobStatus=completed httpStatus=200
  - [F14/NEG] link-local metadata fetch refused by SSRF guard (not just a timeout) — jobStatus=failed reason={"method": "GET", "jobType": "outbound_fetch", "timedOut": true, "durationMs": 4
```

## 4. Root cause

- File and lines: `application/services/api/src/routes/operations.ts (811-820) + application/services/worker/src/handlers.ts (649-754):operations.ts enforceAllowlist:false, followRedirects:true; worker never calls isInternalHostname/isBlockedIpAddress`
- Vulnerable code (original):

```ts
// payload: enforceAllowlist:false, followRedirects:true
// handleOutboundFetchJob: fetchWithTimeout(url, { redirect:"follow" })  // no host/IP guard
```

- Why it is wrong: The fetch job was built with the allow-list disabled and redirects enabled, and the worker never applied its own isInternalHostname / isBlockedIpAddress helpers, so it would fetch any internal host or link-local metadata address.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Enqueue with enforceAllowlist:true and followRedirects:false; the worker now default-denies egress (host must be allow-listed) and additionally blocks internal hostnames and private/link-local IPs; the sanctioned collector sink is the one allow-listed host (FETCH_ALLOWED_HOSTS).

## 6. After-fix verification

- File: `evidence/F14/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F14/NEG] outbound fetch to internal host blocked — jobStatus=failed httpStatus=-
PASS [F14/NEG] link-local metadata fetch refused by SSRF guard (not just a timeout) — jobStatus=failed reason=host_not_allowlisted
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F14). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F14`
- Decision: accept — default-deny + explicit allow-list is the right SSRF posture.
