# Trust boundaries — CampusOps Pack J (Certificate Services), Team 10

Scope: the local stack on `http://127.0.0.1:8080`. Route prefix `/api/certificates`.
Tenants **J-CS-T1** (primary) / **J-CS-T2** (partner). Roles **member → operator/registrar → admin**.
Workflow **draft → approved (interim) → issued (terminal)**, action **issue**.

```
                         Untrusted                          │ Trusted application zone                     │ Internal / AI zone
                       (client side)                        │ (per-tenant, authenticated)                  │ (east-west, no end user)
───────────────────────────────────────────────────────────┼──────────────────────────────────────────────┼──────────────────────────────
                                                            │                                               │
  ┌──────────┐   HTTP   ┌──────────┐   proxied   ┌────────┐ │  ┌──────────┐    SQL     ┌────────────┐        │
  │ browser  │ ───────► │  proxy   │ ──────────► │  web   │ │  │   api    │ ─────────► │  postgres  │        │
  │  / curl  │          │  :8080   │             │  SSR   │ │  │  :3001   │            │  (tenant   │        │
  └──────────┘          │  cache   │             └────────┘ │  │          │            │   rows)    │        │
       ▲                └────┬─────┘                        │  │          │            └────────────┘        │
       │                     │                              │  │          │   enqueue   ┌────────────┐        │
       │  session cookie     │  Host / cache key            │  │          │ ──────────► │ queue/redis│        │
       │  JWT / OAuth code   │                              │  │          │             └─────┬──────┘        │
       └─────────────────────┘                              │  └────┬─────┘                   │ job           │
                                                            │       │ GraphQL / REST          ▼               │
       ===== TB-1 EDGE =====                                │       │                   ┌────────────┐        │
   crosses: Host header, cache key, session cookie, JWT,    │       │                   │   worker   │        │
   OAuth redirect_uri/code, free-text notes                │       │                   │  :3002     │        │
   fixes: F01 F02 F06 F07 F10 F11  (+C2)                    │       │                   └─────┬──────┘        │
                                                            │       │                         │ outbound      │
                                                            │  ===== TB-2 DATA =====          │ fetch / XML   │
                                                            │  crosses: tenantId, SQL params, │ entity        │
                                                            │  job scope, artifact path,      ▼               │
                                                            │  report expression          ┌───────────────────┴──────────┐
                                                            │  fixes: F03 F04 F05 F08 F09  │  internal-service :3005      │
                                                            │         F12 F15  (+C1)       │  collector :3006             │
                                                            │                              │  fake-llm :3007              │
                                                            │                              │  agent-service :3008         │
                                                            │                              └───────────────────┬──────────┘
                                                            │                                                  │
                                                            │                            ===== TB-3 INTERNAL & AI =====
                                                            │                            crosses: fetch target, XML entities,
                                                            │                            workload-token scope, agent context,
                                                            │                            tool calls
                                                            │                            fixes: F13 F14 F16 F17 F18 (+C3 +C4)
```

## TB-1 — Edge (client ↔ proxy ↔ web/api)

An untrusted client request becomes a trusted, authenticated call. Everything the client controls
(Host header, cookies, JWT, OAuth parameters, and any free text it has stored) crosses here.

- **Threats:** forged identity (F01), replay of a logged-out session (F02), OAuth open redirect (F06)
  and code theft without PKCE/binding (F07), stored XSS in notes (F10), cache/Host poisoning of the
  recovery link (F11), and the C2 chain combining them.
- **Controls after fixes:** HS256-only JWT with DB-derived claims; session lookup requires
  `revoked_at IS NULL`; exact-match `redirect_uri` + PKCE; React output-encoding; proxy keys on Host
  and skips caching for cookie/`Authorization` requests; recover link uses a canonical host + `no-store`.

## TB-2 — Data (api/worker ↔ postgres/queue, per-tenant)

Tenant-owned data and the integrity of the certificate workflow cross here.

- **Threats:** IDOR (F03), SQL injection (F04), GraphQL cross-tenant reads (F05), quota TOCTOU
  overbooking (F08), workflow state-machine bypass / self-issue (F09), artifact path traversal (F12),
  unbounded report expression (F15), and the C1 cross-tenant export.
- **Controls after fixes:** all reads/exports pinned to `auth.tenantId` (admin-only cross-tenant);
  fully parameterised queries; atomic conditional quota update; server-computed legal next state;
  path containment (reject absolute/`..`); bounded, single-field report expressions.

## TB-3 — Internal & AI (api/worker ↔ internal-service/collector; agent ↔ tools)

East-west calls with no end user present, plus the LLM/agent surface where **stored data can act as an instruction**.

- **Threats:** XXE (F13), SSRF into internal-service / cloud metadata (F14), over-broad / unauthenticated
  workload access (F16), agent context-isolation loss + note-driven egress (F17), agent tool-policy
  bypass issuing certificates (F18), and the C3 (SSRF→scope) and C4 (note→tool-action) chains.
- **Controls after fixes:** external XML entities disabled; worker default-denies egress (allow-list +
  internal-host/private-IP block, no redirect following); least-privilege workload token with a central
  scope gate (401/403); agent context isolation on with note egress removed; tool policy denies any
  strict-check failure (`permitted:false`).
