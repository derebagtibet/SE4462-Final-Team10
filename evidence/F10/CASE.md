# F10 — Stored XSS in record / note bodies

| Field | Value |
|-------|-------|
| Case ID & boundary | F10 · Client Rendering / HTTP routing / Cache |
| Actor / action | A user stores a note containing <img src=x onerror=...>; it renders in another user's browser. |
| Trust boundary | TB-1 (edge / client ↔ proxy ↔ API): an untrusted client request crosses into the trusted API. |
| Severity | High — stored XSS executes in the certificate detail view. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F10/POS] note create/persist still works — status=201
```

- Harness: `tests/run-all.mjs` (case F10, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- A user stores a note containing <img src=x onerror=...>; it renders in another user's browser.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F10/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F10/NEG] note/record bodies not rendered via dangerouslySetInnerHTML — dangerousHtmlPresent=true
  - [F10/NEG] note/record bodies not rendered via dangerouslySetInnerHTML — dangerousHtmlPresent=true
```

## 4. Root cause

- File and lines: `application/services/web/src/pages/RecordDetailPage.tsx:485, 660 (original)`
- Vulnerable code (original):

```ts
<div className="note-body" dangerouslySetInnerHTML={{ __html: record.notes }} />
<div className="note-body" ... dangerouslySetInnerHTML={{ __html: note.body }} />
```

- Why it is wrong: Record notes and note bodies (attacker-writable, free text) were injected as raw HTML via `dangerouslySetInnerHTML`, so stored markup executed as script in the viewer's session.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Render both as React text nodes ({record.notes} / {note.body}); React escapes them, so a payload is displayed verbatim and never executed.

## 6. After-fix verification

- File: `evidence/F10/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F10/NEG] note/record bodies not rendered via dangerouslySetInnerHTML — dangerousHtmlPresent=false
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F10). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F10`
- Decision: accept — removing dangerouslySetInnerHTML for user text is the right call.
