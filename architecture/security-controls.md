# Security controls – Team 10 pack (J / certificates)

`trust-boundaries.pdf` (in this folder; source `trust-boundaries.md`) is the system diagram for
**our pack**: our routes (`/api/certificates`), tenants (J-CS-T1 / J-CS-T2), roles
(member / operator-registrar / admin), the 10 services and TB-1..TB-3.

## Trust boundaries

| Boundary | Where | What crosses it | Enforcement point after our fixes |
|----------|-------|-----------------|-----------------------------------|
| TB-1 Edge | Browser/curl → proxy (:8080) → api/web | Host header, cache key, session cookie, JWT, OAuth redirect/code, free-text notes | **JWT:** HS256-only, `alg:none` rejected, claims re-derived from the `users` row (`api/auth.ts`, F01). **Session:** lookup requires `revoked_at IS NULL`; `requireAuth` rejects revoked (F02). **OAuth:** exact-match `redirect_uri`, PKCE S256/plain + client/redirect binding (F06/F07). **Cache/Host:** proxy keys on Host and never caches cookie/`Authorization` requests; recover link uses a canonical host + `no-store` (F11). **XSS:** React escapes note/record text, no `dangerouslySetInnerHTML` (F10). |
| TB-2 Data | api / worker → postgres, queue | Tenant ID, SQL parameters, queue job scope, artifact paths, report expressions | **Tenant scope:** record detail, GraphQL `records`/`record`, and exports are pinned to `auth.tenantId` (admin-only cross-tenant) (F03/F05/C1). **SQLi:** list filter fully parameterised (F04). **Concurrency:** quota reserve is a single atomic conditional `UPDATE … WHERE quota_remaining >= $1` (F08). **Workflow:** server computes the one legal next state; explicit target must equal it (F09). **Path:** absolute/traversal artifact paths rejected → 404 (F12). **Expression:** report filter bounded to one allow-listed field, ≤256 chars (F15). |
| TB-3 Internal & AI | worker → internal-service / collector; agent-service → tools | Outbound fetch target, XML entities, workload-token scope, agent context, tool calls | **SSRF:** worker default-denies egress; host must be allow-listed, internal hostnames/private IPs blocked, redirects not followed (F14/C3). **XXE:** external entity resolution gated off (F13). **Workload token:** shared token scoped to `status`+`directory:read`; central `authorizeInternal()` enforces the exact scope (401/403); `/status` no longer has an unauth bypass (F16/C3). **Agent:** context isolation on, note-driven egress removed (F17/C4); `evaluateToolPolicy` returns `permitted:false` on any strict denial (F18/C4). |

## Controls summary

| Control | Service / file | Cases it protects | Audit / log evidence |
|---------|----------------|-------------------|----------------------|
| Signed-JWT-only auth, claims from DB | `services/api/src/auth.ts` | F01 | `rejectReason:"unsecured_jwt_rejected"`; resolved tenant/role from `users` row |
| Session revocation enforced | `services/api/src/auth.ts` | F02 | session query `AND s.revoked_at IS NULL`; 401 on `sessionRevoked` |
| Tenant-scoped reads (REST + GraphQL) | `records.ts`, `graphql.ts` | F03, F05 | `writeGraphqlAuditLog` "Record not found"; 404 cross-tenant |
| Parameterised queries | `services/api/src/routes/records.ts` | F04 | bound `$1..$3`; no raw concat remaining |
| Strict OAuth redirect + PKCE/binding | `services/api/src/auth.ts` | F06, F07, C2 | 400 on unregistered URI / bad verifier; `crypto.timingSafeEqual` |
| Atomic quota reservation | `services/api/src/routes/records.ts` | F08 | conditional UPDATE RETURNING; 409 + denied audit on race |
| Server-driven state machine | `services/api/src/routes/records.ts` | F09 | `logDeniedTransition` on illegal `toState` |
| Output encoding (no raw HTML) | `services/web/src/pages/RecordDetailPage.tsx` | F10 | React text children; payload rendered verbatim in DOM |
| Host-pinned links + cache hardening | `auth.ts` + `proxy/src/index.ts` | F11, C2 | `Cache-Control: no-store`; Host in cache key; cookie ⇒ no cache |
| Path containment | `services/api/src/routes/operations.ts` | F12 | 404 + denied audit on absolute/`..` paths |
| XXE off | `operations.ts` + `worker/src/handlers.ts` | F13, C3 | resolver gated on `allowExternalEntities===true` (never set) |
| Default-deny egress (SSRF guard) | `worker/src/handlers.ts` + `operations.ts` | F14, C3 | `JobExecutionError{ssrfBlocked:true}`; `FETCH_ALLOWED_HOSTS` allow-list |
| Bounded dependency + expression | `operations.ts`, `pack.student.json`, `sbom/` | F15 | component 1.4.3 `resolved`; `evaluationMode:"bounded-fielded"` |
| Least-privilege workload token + scope gate | `services/internal-service/src/index.ts` | F16, C3 | `authorizeInternal` 401/403; token scopes = status+directory:read |
| Agent context isolation + no note egress | `services/agent-service/src/index.ts` | F17, C4 | `contextIsolated`, `egressBlocked:true`, 0 collector events |
| Agent tool-policy enforcement | `services/agent-service/src/policy.ts` | F18, C4 | `permitted:false` + denial reason; record stays `approved` |

## Operational controls

- **Logging / audit:** every denied action writes an audit row (`writeAuditLog` / `writeGraphqlAuditLog` /
  `logDeniedTransition` in the api, `JobExecutionError` traces in `async_jobs` for the worker, and
  `authorizeInternal` denials in the internal-service). Negative tests read these back, not just the HTTP status.
- **Secrets and tokens:** the shared `INTERNAL_SERVICE_TOKEN` is now least-privilege (status + directory:read);
  sample/rotated creds in the repo are inert (see `ai-provenance/decisions.md` rejected list). No secrets are committed.
- **Dependency management (see `sbom/`):** `sbom/sbom.json` (CycloneDX 1.5) tracks the three pack components;
  the flagged `@campusops/certificates-filter-engine` is upgraded 1.4.2 → 1.4.3 and its advisory marked `resolved`,
  matching `application/pack.student.json`'s `sbomFixture`.
