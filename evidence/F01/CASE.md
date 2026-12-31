# F01 — JWT alg:none forgery + token-claim trust

| Field | Value |
|-------|-------|
| Case ID & boundary | F01 · Identity, Access Control & Session |
| Actor / action | Anonymous attacker crafts an unsigned `alg:none` JWT asserting tenantId=J-CS-T2, role=admin. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | Critical — full authentication bypass granting cross-tenant admin identity. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F01/POS] signed login JWT accepted (tokenPrivate 200, own tenant) — status=200 tenant=J-CS-T1
```

- Harness: `tests/run-all.mjs` (case F01, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- Anonymous attacker crafts an unsigned `alg:none` JWT asserting tenantId=J-CS-T2, role=admin.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F01/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F01/NEG] alg:none forged token rejected (no T2 leak) — status=200 leakedPrivateRecords=4
  - [F01/NEG] alg:none forged token rejected (no T2 leak) — status=200 leakedPrivateRecords=4
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts:271-281, 315-321`
- Vulnerable code (original):

```ts
if (headerAlg.toLowerCase() === "none") {
    const payload = decodedComplete ... ? decodedComplete.payload : null;
    if (payload && typeof payload === "object") { verified = payload as AuthJwtClaims; }  // trusts unsigned token
...
else if (false) { rejectReason = "claim_mismatch"; }          // claim check disabled
const resolvedTenantId = verified.tenantId || userRow.tenant_id; // token claim overrides DB
const resolvedRole = verified.role || userRow.role;
```

- Why it is wrong: An `alg:none` token has no signature, so its payload is attacker-controlled. The code accepted that payload verbatim, the claim-consistency check was dead (`else if (false)`), and tenant/role were taken from the token rather than the authoritative `users` row — so a forged token became an admin in any tenant.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Reject `alg:none` outright; pin verification to HS256; re-enable the claim-mismatch check; derive tenantId/role/email strictly from the `users` row, never from token claims.

## 6. After-fix verification

- File: `evidence/F01/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F01/NEG] alg:none forged token rejected (no T2 leak) — status=401 leakedPrivateRecords=0
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F01). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F01`
- Decision: accept — standard JWT hardening; matched our intended control exactly.
