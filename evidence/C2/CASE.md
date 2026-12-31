# C2 — Cache/Host + OAuth redirect chaining

| Field | Value |
|-------|-------|
| Case ID & boundary | C2 · Multi-step scenario (F06/F07 + F11) |
| Actor / action | Attacker combines an unregistered redirect_uri with a spoofed Host to steal a code / reset link. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | High — chained edge attack delivering credentials/links to the attacker. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
(see evidence/C2/after.txt)
```

- Harness: `tests/run-all.mjs` (case C2, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- Attacker combines an unregistered redirect_uri with a spoofed Host to steal a code / reset link.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/C2/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [C2/NEG] attacker redirect_uri + spoofed Host both neutralised — redirectBlocked=false hostIgnored=true
  - [C2/NEG] attacker redirect_uri + spoofed Host both neutralised — redirectBlocked=false hostIgnored=true
```

## 4. Root cause

- File and lines: `application/services/api/src/auth.ts + application/services/proxy/src/index.ts:see F06 (redirect_uri), F07 (PKCE), F11 (cache/Host)`
- Vulnerable code (original):

```ts
// Depends on the same roots as F06 (open redirect), F07 (no PKCE/binding) and F11 (host reflection + shared cache).
```

- Why it is wrong: The scenario relied on the open redirect (F06), unverified code exchange (F07) and the host-reflected, shared-cached recover link (F11) acting together.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: The F06/F07/F11 fixes jointly defeat it: unregistered redirect_uri is rejected, codes are PKCE/binding-checked, and the recover link uses a canonical host with no-store.

## 6. After-fix verification

- File: `evidence/C2/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [C2/NEG] attacker redirect_uri + spoofed Host both neutralised — redirectBlocked=true hostIgnored=true
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case C2). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#C2`
- Decision: accept — verified the composite is closed once the component roots are fixed.
