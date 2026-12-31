# F11 — Proxy cache poisoning of the recovery link

| Field | Value |
|-------|-------|
| Case ID & boundary | F11 · Client Rendering / HTTP routing / Cache |
| Actor / action | Attacker sends GET recover-link with X-Forwarded-Host: evil.example; the poisoned reset URL is cached and served to a victim. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | High — password-reset link host is attacker-controlled and shared-cached. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F11/POS] recover link still returns a reset URL — status=200
```

- Harness: `tests/run-all.mjs` (case F11, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- Attacker sends GET recover-link with X-Forwarded-Host: evil.example; the poisoned reset URL is cached and served to a victim.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F11/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F11/NEG] recover link ignores spoofed Host and is not publicly cacheable — reflectsEvilHost=true cacheControl="public, max-age=30"
  - [F11/NEG] recover link ignores spoofed Host and is not publicly cacheable — reflectsEvilHost=true cacheControl="public, max-age=30"
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts (909-918) + application/services/proxy/src/index.ts (108, 133-135):auth.ts 909-918; proxy makeCacheKey/canServeFromCache/computeCacheTtlMs`
- Vulnerable code (original):

```ts
// auth.ts: host = x-forwarded-host || host || default;  res.setHeader("Cache-Control","public, max-age=30")
// proxy makeCacheKey: key = pathnameWithQuery|ae  (Host omitted)
// proxy canServeFromCache: only skips 'authorization' (cookie-authed GET still cached)
```

- Why it is wrong: The recover endpoint reflected the inbound Host into the reset URL and marked the GET publicly cacheable; the proxy's cache key omitted Host and it cached cookie-authenticated responses, so a poisoned reset link could be served to other users.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Build the reset URL from a canonical host (ignore Host/X-Forwarded-Host) and send Cache-Control: no-store; in the proxy, add Host to the cache key and never cache requests carrying a cookie or Authorization.

## 6. After-fix verification

- File: `evidence/F11/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F11/NEG] recover link ignores spoofed Host and is not publicly cacheable — reflectsEvilHost=false cacheControl="no-store"
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F11). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F11`
- Decision: accept — defence split correctly between origin (no-store, canonical host) and proxy (key/skip).
