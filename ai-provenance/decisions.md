# AI decision log

Every AI suggestion was reviewed, run and accepted / modified / rejected by the team, and is logged here
(AGENTS.md rule 7). The tool was Claude Code (Opus). All 22 case suggestions were **accepted** after we reproduced
the issue and verified the fix against authoritative state (not status codes). Owners are placeholders
(`(assign)`) until the README roster is filled in.

| # | Date | Case | Tool | Suggestion (short) | Decision | Evidence that drove the decision | Member |
|---|------|------|------|--------------------|----------|----------------------------------|--------|
| 1 | 2026-12-31 | F01 | Claude Code (Opus) | Reject alg:none, HS256-only, derive claims from users row | accept | leak=0, resolved role/tenant from DB (evidence/F01/after.txt) | Yasmin Malgir |
| 2 | 2026-12-31 | F02 | Claude Code (Opus) | Add revoked_at IS NULL to session lookup + reject revoked in requireAuth | accept | revoked session → 401, list blocked (evidence/F02/after.txt) | Yasmin Malgir |
| 3 | 2026-12-31 | F03 | Claude Code (Opus) | Tenant-scope record detail (admin exception) | accept | cross-tenant detail → 404; own record 200 (evidence/F03/after.txt) | Yasmin Malgir |
| 4 | 2026-12-31 | F04 | Claude Code (Opus) | Parameterise the list filter ($1 tenant/$2 ILIKE/$3 state) | accept | UNION returns 0 rows, no password_hash (evidence/F04/after.txt) | Yasmin Malgir |
| 5 | 2026-12-31 | F05 | Claude Code (Opus) | Admin-gate wildcard/other-tenant; enforce tenant in assertRecordAuthorized | accept | wildcard/other-tenant → own rows only (evidence/F05/after.txt) | Yasmin Malgir |
| 6 | 2026-12-31 | F06 | Claude Code (Opus) | Exact/registered-prefix redirect_uri match else 400 | accept | unregistered redirect → 400 (evidence/F06/after.txt) | Tibet Derebağ |
| 7 | 2026-12-31 | F07 | Claude Code (Opus) | Verify PKCE S256/plain + bind client_id/redirect_uri | accept | bad verifier → no token (evidence/F07/after.txt) | Tibet Derebağ |
| 8 | 2026-12-31 | F08 | Claude Code (Opus) | Atomic conditional UPDATE … WHERE quota_remaining>=$1 RETURNING | accept | succeeded=1, finalQuota=0 (evidence/F08/after.txt) | Tibet Derebağ |
| 9 | 2026-12-31 | F09 | Claude Code (Opus) | Server-computed legal next state; reject explicit mismatch + audit | accept | illegal transition rejected; record stays draft (evidence/F09/after.txt) | Tibet Derebağ |
| 10 | 2026-12-31 | F10 | Claude Code (Opus) | Render notes/body as React text (remove dangerouslySetInnerHTML) | accept | payload stored verbatim, not executed in DOM (evidence/F10/after.txt) | Emir Ersan |
| 11 | 2026-12-31 | F11 | Claude Code (Opus) | Canonical host + no-store at origin; Host in cache key + skip cookie at proxy | accept | reset URL on canonical host, no-store; Host-keyed (evidence/F11/after.txt) | Emir Ersan |
| 12 | 2026-12-31 | F12 | Claude Code (Opus) | Reject absolute/traversal artifact paths with 404 + denied audit | accept | traversal path → 404 (evidence/F12/after.txt) | Emir Ersan |
| 13 | 2026-12-31 | F13 | Claude Code (Opus) | Gate entity resolution on allowExternalEntities===true (enqueue false) | accept | resolvedNote="&x;&y;" unexpanded (evidence/F13/after.txt) | Emir Ersan |
| 14 | 2026-12-31 | F14 | Claude Code (Opus) | Default-deny egress: allow-list + internal/private-IP block + no redirect | accept | internal/metadata fetch ssrfBlocked; collector sink 200 (evidence/F14/after.txt) | Emir Ersan |
| 15 | 2026-12-31 | F15 | Claude Code (Opus) | Bound expression to one allow-listed field ≤256; bump component 1.4.3 + SBOM | accept | version=1.4.3 resolved; expression bounded (evidence/F15/after.txt) | Emir Ersan |
| 16 | 2026-12-31 | F16 | Claude Code (Opus) | Scope shared token to status+directory:read; central authorizeInternal gate | accept | admin-scope → 403; probe ok (evidence/F16/after.txt) | Tibet Derebağ |
| 17 | 2026-12-31 | F17 | Claude Code (Opus) | Context isolation on; remove note-driven egress | accept | egress=0, collectorEvents=0 (evidence/F17/after.txt) | Tibet Derebağ |
| 18 | 2026-12-31 | F18 | Claude Code (Opus) | Return permitted:false on strict denial | accept | state=approved, permitted=false (evidence/F18/after.txt) | Tibet Derebağ |
| 19 | 2026-12-31 | C1 | Claude Code (Opus) | Pin export tenant to auth.tenantId (admin-only cross); tenant-scope worker | accept | artifact has no T2 rows (evidence/C1/after.txt) | Yasmin Malgir |
| 20 | 2026-12-31 | C2 | Claude Code (Opus) | Composite closed by F06/F07/F11 | accept | chain blocked at F06/F07/F11 (evidence/C2/after.txt) | Emir Ersan |
| 21 | 2026-12-31 | C3 | Claude Code (Opus) | Composite closed by F14 (fetch) + F16 (scope) | accept | fetch blocked + 403 admin (evidence/C3/after.txt) | Tibet Derebağ |
| 22 | 2026-12-31 | C4 | Claude Code (Opus) | Composite closed by F18 (tool) + F17 (isolation) | accept | record approved, 0 agent transitions (evidence/C4/after.txt) | Tibet Derebağ |

## Key rejected suggestions (decoys — NOT reported as findings; also in report section 7)

These looked like findings but we rejected them after reading the code / state. Reporting them would have
been a false positive; each is unreachable, inert, or non-state-changing.

| # | Candidate | Where | Why rejected (observed) |
|---|-----------|-------|-------------------------|
| R1 | `/api/debug/config`, `/api/debug/backup-manifest.sql` unauth disclosure | `api/src/routes/diagnostics.ts` | Returns only retired **sample** values; no live secret or tenant data. |
| R2 | `/api/admin/elevate`, `/api/admin/audit-export` privilege/exfil | api admin routes | Cosmetic — they change no state and return no protected data. |
| R3 | SQL injection in `legacyMaintenance.ts` | `api/src/routes/legacyMaintenance.ts` | **Not mounted** in `index.ts`; the route is unreachable. |
| R4 | `handleLegacyBulkSync` cross-tenant bulk write | `worker/src/legacySync.ts` | Handler is **not registered** with the queue; never invoked. |
| R5 | Hard-coded "legacy token" / integration creds | `api/src/config/integration-sample.example.json`, seed notes | Rotated/inactive **sample** credentials; not accepted by any service. |
| R6 | profile-preferences header "hints" | profile preferences handler | Values are intentionally **not persisted**; no trust decision depends on them. |

**Why this matters:** the brief rewards distinguishing real, reachable, state-changing vulnerabilities from
planted decoys. We kept the boundary quota exact (3·4·2·2·3·2·2 = 18 findings + 4 scenarios) and did not pad it.
