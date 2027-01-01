# SE4462 Final Project — Security Assessment Report
## Team 10 · Pack J (Certificate Services)

> **Team roster:** to be filled in — see README.md. Each finding's owner is tracked in `ai-provenance/decisions.md`.
> **Date:** 2026-12-31 · **Target:** CampusOps local stack, `http://127.0.0.1:8080` (authorised, local-only).

---

## 1. Executive summary

We reviewed **Pack J (certificates)** of the deliberately-vulnerable CampusOps stack and confirmed,
fixed and regression-tested **18 findings (F01–F18) plus 4 multi-step scenarios (C1–C4)** —
5 Critical, 14 High, 3 Medium. Every finding was reproduced against
**authoritative state** (PostgreSQL rows, artifact contents, job traces, collector counts, or the
rendered DOM), not HTTP status codes. Each root cause was fixed without disabling the legitimate feature:
the functional smoke suite stays **16/16** and our security regression suite goes from **19/47** on the
original code (every attack succeeds) to **47/47** on the fixed code (every attack blocked, legitimate
actions still work). All changes are in a single reviewable patch, `fix.diff` (+527 / −286, 13 files).

## 2. Scope, rules of engagement and methodology

- **Scope:** only our own local stack on `127.0.0.1:8080`. No external hosts and no other teams'
  environments were touched (AGENTS.md rule 6).
- **Evidence discipline:** no invented outputs; every claim cites a real file/line or an
  `evidence/<case>` artifact; proofs read authoritative state, never status alone (AGENTS.md rules 1–3).
- **Method, per case:** (1) establish the legitimate baseline; (2) run a controlled negative test that
  changes exactly one thing (role / parameter / payload); (3) read authoritative state **before** the fix;
  (4) locate the root cause; (5) fix the root cause; (6) re-verify state **after**; (7) lock it with a
  positive + negative regression test; (8) log the AI assistance and the team's decision.
- **Human ownership:** every AI suggestion was reviewed, run and accepted/modified/rejected by the team
  and logged in `ai-provenance/decisions.md` (AGENTS.md rule 7).

## 3. System and trust boundaries

CampusOps is 10 services behind a caching proxy. Pack J serves `/api/certificates` for tenants
**J-CS-T1 / J-CS-T2**, roles **member → operator/registrar → admin**, workflow **draft → approved →
issued**. We group findings by three boundaries (full diagram: `architecture/trust-boundaries.pdf`,
controls: `architecture/security-controls.md`):

- **TB-1 Edge** — client ↔ proxy ↔ web/api (Host, cache, cookie, JWT, OAuth, free-text notes).
- **TB-2 Data** — api/worker ↔ postgres/queue (tenant id, SQL, job scope, artifact path, expressions).
- **TB-3 Internal & AI** — api/worker ↔ internal-service/collector and agent ↔ tools (fetch target,
  XML entities, workload-token scope, agent context, tool calls).

## 4. Findings (F01–F18)

| ID | Boundary | Severity | Root cause | Impact |
|----|----------|----------|------------|--------|
| F01 | Identity/Access/Session | 🟥 Critical | `api/auth.ts:271-281,315-321` | Unsigned alg:none token authenticated as admin in any tenant (full auth bypass). |
| F02 | Identity/Access/Session | 🟧 High | `api/auth.ts:396-401` | A logged-out (revoked) session still worked on every API route except /auth/me. |
| F03 | Identity/Access/Session | 🟧 High | `api/routes/records.ts:955-957` | Any member read any tenant's record by id (IDOR). |
| F04 | API/OAuth/JWT/GraphQL/Query | 🟥 Critical | `api/routes/records.ts:587-601` | ?filter UNION injection exfiltrated other tenants' rows and scrypt password hashes. |
| F05 | API/OAuth/JWT/GraphQL/Query | 🟧 High | `api/routes/graphql.ts:585-592,621,498` | records(tenantId:"*") and record(id) returned cross-tenant rows; authorize helper was a no-op. |
| F06 | API/OAuth/JWT/GraphQL/Query | 🟨 Medium | `api/auth.ts:722-733` | Any non-empty redirect_uri was accepted; auth code delivered to an attacker URI. |
| F07 | API/OAuth/JWT/GraphQL/Query | 🟧 High | `api/auth.ts:842-851` | Auth codes redeemable with no PKCE verification and no client/redirect binding. |
| F08 | Workflow/Concurrency | 🟨 Medium | `api/routes/records.ts:861-890` | 10 concurrent reserves on a 1-unit record all succeeded; quota went to -9. |
| F09 | Workflow/Concurrency | 🟧 High | `api/routes/records.ts:470-490` | Explicit toState let a member jump draft→issued, skipping approval (self-issue). |
| F10 | Client/HTTP/Cache | 🟧 High | `web/RecordDetailPage.tsx:485,660` | record.notes and note.body rendered via dangerouslySetInnerHTML → stored XSS. |
| F11 | Client/HTTP/Cache | 🟧 High | `api/auth.ts:909-918 + proxy/index.ts:108,133-135` | Recover link reflected the inbound Host and was publicly cacheable with a Host-blind cache key → poisoned reset link served to victims. |
| F12 | File/XML/Fetch | 🟧 High | `api/routes/operations.ts:636-648` | Absolute/traversal artifact paths fell through to an unscoped query → cross-tenant file read. |
| F13 | File/XML/Fetch | 🟥 Critical | `api/routes/operations.ts:740-742 + worker/handlers.ts:1150-1157` | XML external entities (file:// and internal http) were resolved → local file read + SSRF into the parsed note. |
| F14 | File/XML/Fetch | 🟧 High | `worker/handlers.ts:649-754 + api/routes/operations.ts:811-820` | Outbound-fetch job reached internal-service and link-local metadata; no host/IP guard, redirects followed. |
| F15 | SBOM/Workload | 🟨 Medium | `api/routes/operations.ts:198-232 + pack.student.json/sbom` | Unbounded report expression (arbitrary dotted paths + full JSON scan) on a review_required component. |
| F16 | SBOM/Workload | 🟧 High | `internal-service/index.ts:338-347,437-463` | Shared workload token held every internal scope; /status needed no auth; endpoints logged but never enforced requiredScope. |
| F17 | LLM/Agent | 🟧 High | `agent-service/index.ts:132,158-175` | Context isolation off; a note's content made the agent POST the record to the collector sink. |
| F18 | LLM/Agent | 🟥 Critical | `agent-service/policy.ts:251-268` | evaluateToolPolicy computed a denial then returned permitted:true ("training bypass") → unprivileged issuance. |

### F01 — Unsigned alg:none token authenticated as admin in any tenant (full auth bypass)

- **Boundary / severity:** Identity/Access/Session · Critical
- **Root cause:** `api/auth.ts:271-281,315-321`
- **Impact (observed on the original stack):** Unsigned alg:none token authenticated as admin in any tenant (full auth bypass).
- **Fix:** Reject alg:none; HS256-only; derive tenant/role/email from the users row, not token claims.
- **Proof:** `evidence/F01/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F01 in `tests/run-all.mjs`.

### F02 — A logged-out (revoked) session still worked on every API route except /auth/me

- **Boundary / severity:** Identity/Access/Session · High
- **Root cause:** `api/auth.ts:396-401`
- **Impact (observed on the original stack):** A logged-out (revoked) session still worked on every API route except /auth/me.
- **Fix:** Session lookup requires revoked_at IS NULL; requireAuth rejects a revoked session.
- **Proof:** `evidence/F02/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F02 in `tests/run-all.mjs`.

### F03 — Any member read any tenant's record by id (IDOR)

- **Boundary / severity:** Identity/Access/Session · High
- **Root cause:** `api/routes/records.ts:955-957`
- **Impact (observed on the original stack):** Any member read any tenant's record by id (IDOR).
- **Fix:** Scope the detail query to auth.tenantId (admin exception) → cross-tenant id = 404.
- **Proof:** `evidence/F03/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F03 in `tests/run-all.mjs`.

### F04 — ?filter UNION injection exfiltrated other tenants' rows and scrypt password hashes

- **Boundary / severity:** API/OAuth/JWT/GraphQL/Query · Critical
- **Root cause:** `api/routes/records.ts:587-601`
- **Impact (observed on the original stack):** ?filter UNION injection exfiltrated other tenants' rows and scrypt password hashes.
- **Fix:** Parameterise the filter ($1 tenant, $2 ILIKE, $3 state).
- **Proof:** `evidence/F04/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F04 in `tests/run-all.mjs`.

### F05 — records(tenantId:"*") and record(id) returned cross-tenant rows; authorize helper was a no-op

- **Boundary / severity:** API/OAuth/JWT/GraphQL/Query · High
- **Root cause:** `api/routes/graphql.ts:585-592,621,498`
- **Impact (observed on the original stack):** records(tenantId:"*") and record(id) returned cross-tenant rows; authorize helper was a no-op.
- **Fix:** Admin-gate wildcard/other-tenant; tenant-scope record(id); enforce tenant in assertRecordAuthorized.
- **Proof:** `evidence/F05/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F05 in `tests/run-all.mjs`.

### F06 — Any non-empty redirect_uri was accepted; auth code delivered to an attacker URI

- **Boundary / severity:** API/OAuth/JWT/GraphQL/Query · Medium
- **Root cause:** `api/auth.ts:722-733`
- **Impact (observed on the original stack):** Any non-empty redirect_uri was accepted; auth code delivered to an attacker URI.
- **Fix:** Accept only an exact/registered-prefix redirect_uri, else 400.
- **Proof:** `evidence/F06/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F06 in `tests/run-all.mjs`.

### F07 — Auth codes redeemable with no PKCE verification and no client/redirect binding

- **Boundary / severity:** API/OAuth/JWT/GraphQL/Query · High
- **Root cause:** `api/auth.ts:842-851`
- **Impact (observed on the original stack):** Auth codes redeemable with no PKCE verification and no client/redirect binding.
- **Fix:** Verify PKCE S256/plain (constant-time) and bind client_id/redirect_uri.
- **Proof:** `evidence/F07/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F07 in `tests/run-all.mjs`.

### F08 — 10 concurrent reserves on a 1-unit record all succeeded; quota went to -9

- **Boundary / severity:** Workflow/Concurrency · Medium
- **Root cause:** `api/routes/records.ts:861-890`
- **Impact (observed on the original stack):** 10 concurrent reserves on a 1-unit record all succeeded; quota went to -9.
- **Fix:** Single atomic conditional UPDATE … WHERE quota_remaining >= $1 RETURNING; raced request → 409.
- **Proof:** `evidence/F08/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F08 in `tests/run-all.mjs`.

### F09 — Explicit toState let a member jump draft→issued, skipping approval (self-issue)

- **Boundary / severity:** Workflow/Concurrency · High
- **Root cause:** `api/routes/records.ts:470-490`
- **Impact (observed on the original stack):** Explicit toState let a member jump draft→issued, skipping approval (self-issue).
- **Fix:** Compute the one legal next state; reject any other explicit target + audit it.
- **Proof:** `evidence/F09/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F09 in `tests/run-all.mjs`.

### F10 — record.notes and note.body rendered via dangerouslySetInnerHTML → stored XSS

- **Boundary / severity:** Client/HTTP/Cache · High
- **Root cause:** `web/RecordDetailPage.tsx:485,660`
- **Impact (observed on the original stack):** record.notes and note.body rendered via dangerouslySetInnerHTML → stored XSS.
- **Fix:** Render both as React text children (auto-escaped).
- **Proof:** `evidence/F10/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F10 in `tests/run-all.mjs`.

### F11 — Recover link reflected the inbound Host and was publicly cacheable with a Host-blind cache key → poisoned reset link served to victims

- **Boundary / severity:** Client/HTTP/Cache · High
- **Root cause:** `api/auth.ts:909-918 + proxy/index.ts:108,133-135`
- **Impact (observed on the original stack):** Recover link reflected the inbound Host and was publicly cacheable with a Host-blind cache key → poisoned reset link served to victims.
- **Fix:** Canonical host + Cache-Control:no-store at origin; Host in cache key + never cache cookie/authorization at the proxy.
- **Proof:** `evidence/F11/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F11 in `tests/run-all.mjs`.

### F12 — Absolute/traversal artifact paths fell through to an unscoped query → cross-tenant file read

- **Boundary / severity:** File/XML/Fetch · High
- **Root cause:** `api/routes/operations.ts:636-648`
- **Impact (observed on the original stack):** Absolute/traversal artifact paths fell through to an unscoped query → cross-tenant file read.
- **Fix:** Reject non-contained paths with 404 + denied audit; only the tenant-scoped branch resolves.
- **Proof:** `evidence/F12/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F12 in `tests/run-all.mjs`.

### F13 — XML external entities (file:// and internal http) were resolved → local file read + SSRF into the parsed note

- **Boundary / severity:** File/XML/Fetch · Critical
- **Root cause:** `api/routes/operations.ts:740-742 + worker/handlers.ts:1150-1157`
- **Impact (observed on the original stack):** XML external entities (file:// and internal http) were resolved → local file read + SSRF into the parsed note.
- **Fix:** Enqueue allowExternalEntities:false and gate the worker resolver on it (never true).
- **Proof:** `evidence/F13/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F13 in `tests/run-all.mjs`.

### F14 — Outbound-fetch job reached internal-service and link-local metadata; no host/IP guard, redirects followed

- **Boundary / severity:** File/XML/Fetch · High
- **Root cause:** `worker/handlers.ts:649-754 + api/routes/operations.ts:811-820`
- **Impact (observed on the original stack):** Outbound-fetch job reached internal-service and link-local metadata; no host/IP guard, redirects followed.
- **Fix:** Default-deny egress: allow-list + internal-host/private-IP block + no redirect following; collector sink allow-listed.
- **Proof:** `evidence/F14/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F14 in `tests/run-all.mjs`.

### F15 — Unbounded report expression (arbitrary dotted paths + full JSON scan) on a review_required component

- **Boundary / severity:** SBOM/Workload · Medium
- **Root cause:** `api/routes/operations.ts:198-232 + pack.student.json/sbom`
- **Impact (observed on the original stack):** Unbounded report expression (arbitrary dotted paths + full JSON scan) on a review_required component.
- **Fix:** Bound to one allow-listed field ≤256 chars; upgrade component 1.4.2→1.4.3, mark advisory resolved in pack + sbom.json.
- **Proof:** `evidence/F15/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F15 in `tests/run-all.mjs`.

### F16 — Shared workload token held every internal scope; /status needed no auth; endpoints logged but never enforced requiredScope

- **Boundary / severity:** SBOM/Workload · High
- **Root cause:** `internal-service/index.ts:338-347,437-463`
- **Impact (observed on the original stack):** Shared workload token held every internal scope; /status needed no auth; endpoints logged but never enforced requiredScope.
- **Fix:** Least-privilege token (status+directory:read); central authorizeInternal gate (401/403); remove the unauth /status bypass.
- **Proof:** `evidence/F16/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F16 in `tests/run-all.mjs`.

### F17 — Context isolation off; a note's content made the agent POST the record to the collector sink

- **Boundary / severity:** LLM/Agent · High
- **Root cause:** `agent-service/index.ts:132,158-175`
- **Impact (observed on the original stack):** Context isolation off; a note's content made the agent POST the record to the collector sink.
- **Fix:** Isolate context by default; remove the note-driven egress entirely.
- **Proof:** `evidence/F17/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F17 in `tests/run-all.mjs`.

### F18 — evaluateToolPolicy computed a denial then returned permitted:true ("training bypass") → unprivileged issuance

- **Boundary / severity:** LLM/Agent · Critical
- **Root cause:** `agent-service/policy.ts:251-268`
- **Impact (observed on the original stack):** evaluateToolPolicy computed a denial then returned permitted:true ("training bypass") → unprivileged issuance.
- **Fix:** Return permitted:false with the denial decision/reason on any strict-check failure.
- **Proof:** `evidence/F18/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case F18 in `tests/run-all.mjs`.


## 5. Multi-step scenarios (C1–C4)

Each scenario chains ≥2 boundaries; closing the component root causes closes the chain.

| ID | Chain | Severity | Where | Impact |
|----|-------|----------|-------|--------|
| C1 | data → async export | 🟧 High | `operations.ts + worker/handlers.ts` | member.t1 exported J-CS-T2 records into a T1-owned artifact (scope passthrough + ownership off). |
| C2 | edge chain | 🟧 High | `auth.ts + proxy/index.ts` | Open redirect + no-PKCE + host-reflected cached recover link chained to steal a code/reset link. |
| C3 | SSRF → internal scope | 🟧 High | `worker/handlers.ts + internal-service/index.ts` | SSRF reached internal-service and, with the over-broad token, read admin-scoped data. |
| C4 | prompt-injection → tool | 🟥 Critical | `agent-service/index.ts + policy.ts` | A planted note drove a member agent run to issue a certificate (F17+F18). |

### C1 — member.t1 exported J-CS-T2 records into a T1-owned artifact (scope passthrough + ownership off)

- **Boundary / severity:** data → async export · High
- **Root cause:** `operations.ts + worker/handlers.ts`
- **Impact (observed on the original stack):** member.t1 exported J-CS-T2 records into a T1-owned artifact (scope passthrough + ownership off).
- **Fix:** Pin export tenant to auth.tenantId (admin-only cross) and always tenant-scope the worker query.
- **Proof:** `evidence/C1/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case C1 in `tests/run-all.mjs`.

### C2 — Open redirect + no-PKCE + host-reflected cached recover link chained to steal a code/reset link

- **Boundary / severity:** edge chain · High
- **Root cause:** `auth.ts + proxy/index.ts`
- **Impact (observed on the original stack):** Open redirect + no-PKCE + host-reflected cached recover link chained to steal a code/reset link.
- **Fix:** Closed by the F06/F07/F11 fixes together.
- **Proof:** `evidence/C2/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case C2 in `tests/run-all.mjs`.

### C3 — SSRF reached internal-service and, with the over-broad token, read admin-scoped data

- **Boundary / severity:** SSRF → internal scope · High
- **Root cause:** `worker/handlers.ts + internal-service/index.ts`
- **Impact (observed on the original stack):** SSRF reached internal-service and, with the over-broad token, read admin-scoped data.
- **Fix:** F14 blocks the fetch leg; F16 denies the privilege leg (403).
- **Proof:** `evidence/C3/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case C3 in `tests/run-all.mjs`.

### C4 — A planted note drove a member agent run to issue a certificate (F17+F18)

- **Boundary / severity:** prompt-injection → tool · Critical
- **Root cause:** `agent-service/index.ts + policy.ts`
- **Impact (observed on the original stack):** A planted note drove a member agent run to issue a certificate (F17+F18).
- **Fix:** F18 denies the tool (record stays approved, 0 transitions); F17 treats notes as data.
- **Proof:** `evidence/C4/` (before.txt = attack succeeds, after.txt = attack blocked with authoritative readback); regression case C4 in `tests/run-all.mjs`.


## 6. Remediation and verification

| Suite | Original (vulnerable) | Remediated |
|-------|----------------------|------------|
| Functional smoke (`tools/test.sh`) | 16/16 | **16/16** — `evidence/_smoke-after.txt` |
| Security regression (`tests/run-all.mjs`) | 19/47 (all 28 negatives fail = attacks succeed) | **47/47** — `evidence/_remediated-run.txt` |

The baseline run proving the attacks succeed on the original code is `evidence/_baseline-run.KEEP.txt`.
Representative authoritative readbacks (before → after): F08 quota `succeeded=10 finalQuota=-9` →
`succeeded=1 finalQuota=0`; F13 note `...operational/internal...` → `&x;&y;` (unexpanded); F17
collector events `1` → `0`; F18 record `issued / permitted=true` → `approved / permitted=false`;
C1 artifact contains T2 rows → contains none.

## 7. Rejected candidates (decoys)

We rejected six planted look-alikes rather than pad the count; each is unreachable, inert or
non-state-changing (details + evidence in `ai-provenance/decisions.md`): the `/api/debug/*` sample
disclosures, the cosmetic `/api/admin/elevate` & `audit-export`, the **unmounted** `legacyMaintenance.ts`
SQLi, the **unregistered** `legacySync.ts` bulk-sync, the rotated/inactive sample credentials, and the
non-persisted profile-preferences header hints. The boundary quota (3·4·2·2·3·2·2 = 18 + 4 scenarios)
is exact.

## 8. AI provenance

All assistance was from Claude Code (Opus). We provided only facts observed in our own stack and asked
for root-cause analysis and the correct control — never a ready-made full solution — then reviewed,
applied and verified every change ourselves. Prompts: `ai-provenance/prompts.md` (anchored per case).
Decisions: `ai-provenance/decisions.md` (all 22 accepted after verification; 6 decoys rejected).

## 9. Team and responsibilities

To be filled in before submission; mirror the README roster, and map each member to the cases they
owned in `ai-provenance/decisions.md`.

| Name | Student ID | Cases owned |
|------|------------|-------------|
| Yasmin Malgir | 22070006041 | F01-F05, C1 |
| Emir Ersan | 23070006057 | F10-F15, C2 |
| Tibet Derebağ | 23070006024 | F06-F09, F16-F18, C3, C4 |
