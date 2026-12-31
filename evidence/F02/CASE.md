# F02 — Revoked session still valid on the API

| Field | Value |
|-------|-------|
| Case ID & boundary | F02 · Identity, Access Control & Session |
| Actor / action | A user logs out (session revoked) but replays the same session cookie against the records API. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | High — logout/revocation does not actually terminate API access. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F02/POS] active session can list records (200) — status=200
```

- Harness: `tests/run-all.mjs` (case F02, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- A user logs out (session revoked) but replays the same session cookie against the records API.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F02/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F02/NEG] revoked (logged-out) session rejected on API (401) — status=200 db.revoked=t
  - [F02/NEG] revoked (logged-out) session rejected on API (401) — status=200 db.revoked=t
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts:396-401 (session query), /auth/me only checked revoked_at`
- Vulnerable code (original):

```ts
FROM sessions s JOIN users u ON u.user_id = s.user_id
WHERE s.session_id = $1
  AND s.expires_at > NOW()
  AND u.is_active = TRUE            -- no "AND s.revoked_at IS NULL"
LIMIT 1
```

- Why it is wrong: The session lookup used by `attachAuth` filtered on expiry and user activity but not `revoked_at`. Only `/auth/me` inspected `sessionRevoked`, so every other API route honoured a logged-out session.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Add `AND s.revoked_at IS NULL` to the session lookup, and have `requireAuth` reject `req.auth.sessionRevoked` as defence in depth.

## 6. After-fix verification

- File: `evidence/F02/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F02/NEG] revoked (logged-out) session rejected on API (401) — status=401 db.revoked=t
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F02). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F02`
- Decision: accept — single-clause root-cause fix; no feature impact.
