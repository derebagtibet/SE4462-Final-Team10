# F06 — OAuth open redirect_uri

| Field | Value |
|-------|-------|
| Case ID & boundary | F06 · API / OAuth / JWT / GraphQL / Query |
| Actor / action | A client calls /oauth/authorize with redirect_uri=https://evil.example/steal. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | Medium — authorization code delivered to an attacker-controlled URI. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F06/POS] registered redirect_uri accepted — status=200 redirect=http://127.0.0.1:8080/auth/certificates/oauth/callback
```

- Harness: `tests/run-all.mjs` (case F06, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- A client calls /oauth/authorize with redirect_uri=https://evil.example/steal.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F06/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F06/NEG] unregistered redirect_uri rejected — status=200 echoedRedirect=https://evil.example/steal
  - [F06/NEG] unregistered redirect_uri rejected — status=200 echoedRedirect=https://evil.example/steal
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts:722-733 (original)`
- Vulnerable code (original):

```ts
const matchesPrefix = allowedRedirectUris.some((base) => requestedRedirectUri.startsWith(base));
redirectUri = matchesPrefix || requestedRedirectUri.length > 0  // any non-empty URI accepted
  ? requestedRedirectUri : allowedRedirectUris[0] || "";
```

- Why it is wrong: The `|| requestedRedirectUri.length > 0` clause made the prefix check meaningless: any non-empty redirect_uri was accepted and echoed back with a live authorization code.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Honour a requested redirect_uri only on an exact match (or strict nested path) against the client's registered list; otherwise reject with 400.

## 6. After-fix verification

- File: `evidence/F06/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F06/NEG] unregistered redirect_uri rejected — status=400 echoedRedirect=-
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F06). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F06`
- Decision: accept — strict allow-list match is the standard OAuth rule.
