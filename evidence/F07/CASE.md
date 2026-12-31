# F07 — OAuth code exchange without PKCE / binding

| Field | Value |
|-------|-------|
| Case ID & boundary | F07 · API / OAuth / JWT / GraphQL / Query |
| Actor / action | An attacker who intercepts an auth code redeems it with a wrong/missing code_verifier. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | High — intercepted authorization codes are redeemable (no PKCE / client binding). |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F07/POS] PKCE exchange with correct verifier succeeds — status=200
```

- Harness: `tests/run-all.mjs` (case F07, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- An attacker who intercepts an auth code redeems it with a wrong/missing code_verifier.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F07/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F07/NEG] PKCE exchange with wrong verifier rejected — status=200 token=true
  - [F07/NEG] PKCE exchange with wrong verifier rejected — status=200 token=true
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts:842-851 (original callback)`
- Vulnerable code (original):

```ts
const effectiveClientId = clientId || stored.clientId;       // client not verified
const effectiveRedirectUri = redirectUri || stored.redirectUri; // redirect not verified
const token = signUserJwt({ ... });   // code_verifier never checked vs stored.codeChallenge
```

- Why it is wrong: The token endpoint never verified the PKCE `code_verifier` against the stored `code_challenge`, nor bound the redemption to the original client_id / redirect_uri, so a stolen code could be exchanged by anyone.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Reject client_id / redirect_uri mismatches; when a code_challenge was supplied, require a code_verifier and verify it (S256/plain) with a constant-time comparison.

## 6. After-fix verification

- File: `evidence/F07/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F07/NEG] PKCE exchange with wrong verifier rejected — status=400 token=false
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F07). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F07`
- Decision: accept — implements the PKCE check the fixture already carried fields for.
