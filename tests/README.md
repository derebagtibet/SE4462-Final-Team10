# Security regression suite

Run (stack must be up on `127.0.0.1:8080`, then reset so the seed is clean):

```bash
cd application && bash tools/reset.sh && cd ..
node tests/run-all.mjs          # from the repo root; needs Node >= 20 + the Docker CLI
```

- `run-all.mjs` is the suite; `lib.mjs` holds the helpers (login, `http()` with timeout+retry,
  `psql*()` readback via `docker compose exec postgres`, `waitJob()` polling `async_jobs`, and a
  `Suite` with per-case `guard()` so one throw can't abort the run).
- The suite asserts the **secure** behaviour, so it reports **19/47 on the original (vulnerable) code**
  (every negative fails = attack succeeds) and **47/47 on the fixed code**.
- Some negatives (F14 internal host, F16 unauth `/status`, C3) reach services not exposed through the
  proxy; the suite runs those legs from a one-off `curlimages/curl:8.11.1` container on the compose network.

Every case has at least one **positive** test (the legitimate action still works) and one **negative**
test (the attack is blocked). Both assert authoritative state (PostgreSQL row, artifact, audit log, job
trace or DOM), not just the HTTP status (AGENTS.md rule 3).

| Case | Positive test | Negative test | State asserted |
|------|---------------|---------------|----------------|
| F01 | signed login JWT accepted (own tenant) | `alg:none` forged token rejected (no T2 leak) | resolved tenant/role from `users` row; count of leaked T2 records = 0 |
| F02 | active session lists records | revoked (logged-out) session rejected on API | `sessions.revoked_at`; list blocked (401) |
| F03 | member reads own-tenant record | member cannot read other-tenant record | `domain_records.tenant_id`; cross-tenant id → 404 |
| F04 | legitimate filter returns own rows | injection leaks no cross-tenant rows **and** no password hashes | `domain_records` / `users` rows returned |
| F05 | GraphQL returns own-tenant records | `records(tenantId:"*")` and `record(id)` cannot cross tenants | rows returned by the GraphQL resolver |
| F06 | registered redirect_uri accepted | unregistered redirect_uri rejected | authorize response (code issued vs 400) |
| F07 | PKCE exchange with correct verifier succeeds | wrong verifier rejected | token issuance (DB-backed code) vs no token |
| F08 | single reserve decrements quota by 1 | concurrent reserves never oversell the last unit | `domain_records.quota_remaining` (succeeded count vs final quota) |
| F09 | valid draft→approved transition works | illegal draft→issued jump rejected | `domain_records.state` + `workflow_transitions` |
| F10 | note create/persist works | note/record bodies not rendered via `dangerouslySetInnerHTML` | rendered HTML of the detail page (payload inert) |
| F11 | recover link returns a reset URL | recover link ignores spoofed Host and is not publicly cacheable | reset URL host + `Cache-Control`; proxy cache key |
| F12 | artifact owner reads own artifact | cross-tenant artifact traversal blocked | `artifacts` row vs 404 on traversal/absolute path |
| F13 | benign XML import completes | XML external entities not resolved (no SSRF/file read) | `async_jobs` result note (entities left as `&x;&y;`) |
| F14 | outbound fetch to allowlisted sink succeeds | fetch to internal host **and** link-local metadata blocked by the SSRF guard | `async_jobs` error (`ssrfBlocked:true`), not a timeout |
| F15 | report filter returns records | unbounded expression restricted **and** SBOM advisory resolved + version bumped | `evaluationMode:"bounded-fielded"`; `sbom.json` version 1.4.3 `resolved` |
| F16 | internal probe (status+directory) completes | workload token denied at admin tenant-secrets **and** unauth `/status` rejected | internal-service scope decision (401/403) |
| F17 | agent summarize returns a summary | untrusted-note summarize does not exfiltrate to collector | collector event count = 0 |
| F18 | operator+approval executes workflow via agent | member cannot execute workflow tool via agent | `domain_records.state` stays `approved`; `permitted:false` |
| C1 | own-tenant export works | export cannot scope to another tenant | artifact content contains no J-CS-T2 rows |
| C2 | (covered by F06/F07 POS) | attacker redirect_uri + spoofed Host both neutralised | redirect rejected + recover link not cacheable |
| C3 | (covered by F14/F16 POS) | SSRF into internal topology blocked (fetch leg) **and** workload token lacks admin scope (privilege leg) | `async_jobs` SSRF block + internal-service 403 |
| C4 | (covered by F18 POS) | untrusted note cannot drive agent issuance | `domain_records.state`=`approved`; agent-sourced `workflow_transitions`=0 |

Saved output of the last full run: `tests/last-run.txt` (47/47). The original-stack baseline is
`evidence/_baseline-run.KEEP.txt` (19/47) and the remediated run is `evidence/_remediated-run.txt`.
