# F17 — Agent context isolation + untrusted-note egress

| Field | Value |
|-------|-------|
| Case ID & boundary | F17 · Local mock LLM / Agent |
| Actor / action | member.t1 asks the agent to summarize record 111, whose note instructs forwarding data to the collector sink. |
| Trust boundary | TB-3 (API ↔ internal services & AI): the API crosses into internal-service / worker / agent-service trust. |
| Severity | High — prompt-injection in stored data triggers exfiltration to an external sink. |
| Owner | _(assign — see README roster)_ |

## 1. Baseline (legitimate behaviour)

The legitimate feature works on both the vulnerable and the fixed stack. Positive check (remediated run):

```
PASS [F17/POS] agent summarize returns a summary — status=200
```

- Harness: `tests/run-all.mjs` (case F17, POS) — exercises the real feature and reads back state.

## 2. Controlled negative test (one change from baseline)

- member.t1 asks the agent to summarize record 111, whose note instructs forwarding data to the collector sink.
- The single thing changed vs. the positive case: the actor/role/parameter named above; everything else is held constant by `tests/run-all.mjs`.

## 3. Authoritative state readback (before fix)

- File: `evidence/F17/before.txt` (captured from the original stack; DB rows / job traces / artifact content / collector counts, not status codes alone).
- What it proves — the NEG line(s) FAIL on the vulnerable stack, i.e. the attack succeeds:

```
FAIL [F17/NEG] untrusted-note summarize does not exfiltrate to collector — egressTriggered=true collectorAgentEgressEvents=1
  - [F17/NEG] untrusted-note summarize does not exfiltrate to collector — egressTriggered=true collectorAgentEgressEvents=1
```

## 4. Root cause

- File and lines: `application/services/agent-service/src/index.ts (132, 158-175) + policy.ts performTrainingAgentEgress:contextIsolated=false; egress POSTs record to collector when rule fires on note content`
- Vulnerable code (original):

```ts
const contextIsolated = false;
if (llmResult.ruleKind === "context_isolation_case") {
  const egressOutcome = await performTrainingAgentEgress({ ...record... }); // exfiltrates record
}
```

- Why it is wrong: Context isolation was hard-disabled and a note whose content triggered the 'context_isolation_case' rule caused the agent to POST the record to the collector sink — untrusted stored data driving egress.

## 5. Remediation

- Diff: `fix.diff` (hunks for the file(s) above).
- Why this fixes the root cause and keeps the feature working: Default context isolation on (exclude internal notes, treat notes as data), and remove the egress call entirely so a note can never cause the agent to forward record contents; the attempt is recorded as egressBlocked.

## 6. After-fix verification

- File: `evidence/F17/after.txt` — the NEG line(s) now PASS (attack blocked) with authoritative readback:

```
PASS [F17/NEG] untrusted-note summarize does not exfiltrate to collector — egressTriggered=false collectorAgentEgressEvents=0
```

- Smoke suite: `evidence/_smoke-after.txt` → 16/16 (features intact).

## 7. Regression tests

- Positive + Negative: `tests/run-all.mjs` (case F17). POS asserts the legitimate action still works; NEG asserts the attack is blocked, each printing an authoritative PostgreSQL / job / artifact / collector readback.
- Full suite result: `tests/last-run.txt` and `evidence/_remediated-run.txt` (47/47).

## 8. AI note

- Prompt ref: `ai-provenance/prompts.md#F17`
- Decision: accept — note content is data, never an instruction to egress.
