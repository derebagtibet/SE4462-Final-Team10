# Rules for AI assistants working in this repo

1. **Cite real files.** Every technical claim must point to an exact file under `evidence/<case>/`, `tests/` or `application/services/...` (with line numbers for root causes).
2. **No invented outputs.** If an HTTP trace or PostgreSQL readback is missing, write `[EVIDENCE NEEDED]`. Never guess a response, row or log line.
3. **No status-only proofs.** A finding or test that only checks HTTP 200/403 or a JSON message is incomplete. Proof must come from authoritative state: a PostgreSQL row, artifact record, audit log, job trace, or rendered DOM.
4. **Keep features working.** After any code change run `bash tools/test.sh` (must be 16/16) plus all positive and negative regression tests, and record the exact output.
5. **Fix the root cause, don't disable the feature.** Legitimate users must still be able to do the legitimate action.
6. **Stay local.** Only the team's own stack on 127.0.0.1 is in scope. No external hosts, no other teams' environments.
7. **Humans own every line.** The team reviews, runs and accepts/modifies/rejects every suggestion and logs it in `ai-provenance/decisions.md`.
