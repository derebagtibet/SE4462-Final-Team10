# AI prompt log

One entry per meaningful prompt. Only facts we observed in our own local stack (127.0.0.1:8080) are
recorded; we asked for root-cause analysis and the correct control, never for a ready-made full solution,
and a human reviewed, applied and verified every change (AGENTS.md rule 7). The tool was Claude Code
(Opus). Owners map to the README roster; `(assign)` is a placeholder until names are filled in.
Anchors `#F01`..`#C4` are linked from each `evidence/<case>/CASE.md`.

<a id="F01"></a>
## F01 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- A request carrying a JWT with header {"alg":"none"} and payload {tenantId:"J-CS-T2",role:"admin"} authenticated as admin; `rejectReason` was never set in the alg:none branch of attachAuth.

**Prompt:**
> Explain why an unsigned token is trusted here and what the correct verification + claim-source should be — do not write the whole handler for us.

**Summary of the answer:**
- alg:none has no signature so the payload is attacker-controlled; must reject it, pin algorithms to HS256, and resolve identity from the DB user row rather than token claims.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F01/`). Logged as `decisions.md` row 1.

---

<a id="F02"></a>
## F02 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- After POST /auth/logout, replaying the same session cookie still listed records; the session row had a non-null revoked_at but the API still accepted it.

**Prompt:**
> Where is the session validated for ordinary routes, and why does /auth/me behave differently?

**Summary of the answer:**
- attachAuth's session query filters expiry/active but not revoked_at; only /auth/me reads the revoked flag. Add the clause to the shared lookup.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F02/`). Logged as `decisions.md` row 2.

---

<a id="F03"></a>
## F03 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- GET /api/certificates/certificates/J-CERTIFICATE-102 as member.t1 returned a J-CS-T2 record.

**Prompt:**
> Confirm the detail query has no tenant predicate and the minimal scoping that keeps admin working.

**Summary of the answer:**
- SELECT by record_id only; add tenant filter for non-admins, admin keeps cross-tenant.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F03/`). Logged as `decisions.md` row 3.

---

<a id="F04"></a>
## F04 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- ?filter=x%') UNION SELECT user_id,email,password_hash,... -- returned other tenants' users and scrypt hashes.

**Prompt:**
> Identify the injection point and the parameterisation that preserves the ILIKE/state filter behaviour.

**Summary of the answer:**
- filterInput concatenated raw; bind as $2 ILIKE pattern and $3 state with tenant $1.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F04/`). Logged as `decisions.md` row 4.

---

<a id="F05"></a>
## F05 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- GraphQL { records(tenantId:"*") } and { record(id:"J-CERTIFICATE-102") } returned cross-tenant rows for a member.

**Prompt:**
> Why does the wildcard drop the tenant filter, and what should assertRecordAuthorized actually check?

**Summary of the answer:**
- wildcard branch omitted the filter and the authorize helper was a no-op; gate wildcard/other-tenant to admin and enforce tenant in the helper.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F05/`). Logged as `decisions.md` row 5.

---

<a id="F06"></a>
## F06 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- /oauth/authorize?redirect_uri=https://evil.example/cb returned 302 with a live code.

**Prompt:**
> Why is an unregistered redirect_uri accepted and what is the correct match rule?

**Summary of the answer:**
- `matchesPrefix || requestedRedirectUri.length>0` accepts anything non-empty; require exact/registered-prefix match else 400.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F06/`). Logged as `decisions.md` row 6.

---

<a id="F07"></a>
## F07 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- A stored auth code was redeemed at /oauth/token with a wrong code_verifier and a different client_id and still returned a token.

**Prompt:**
> What binding/PKCE checks are missing on the callback?

**Summary of the answer:**
- code_verifier never compared to stored code_challenge; client_id/redirect_uri not verified. Add binding + S256/plain verify with constant-time compare.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F07/`). Logged as `decisions.md` row 7.

---

<a id="F08"></a>
## F08 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- 10 parallel reserves on record 107 (quota 1) all succeeded; quota_remaining ended at -9.

**Prompt:**
> Explain the race and the atomic DB pattern that still allows one legitimate reserve.

**Summary of the answer:**
- read-check-sleep-update with no lock; replace with conditional UPDATE … WHERE quota_remaining>=$1 RETURNING.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F08/`). Logged as `decisions.md` row 8.

---

<a id="F09"></a>
## F09 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- POST transition with {toState:"issued"} on a draft record issued it, skipping approval.

**Prompt:**
> How is the target state chosen and what is the legal transition set?

**Summary of the answer:**
- explicit toState used verbatim; compute single legal next (draft→interim→terminal) and reject mismatches with an audit row.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F09/`). Logged as `decisions.md` row 9.

---

<a id="F10"></a>
## F10 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- A note body <img src=x onerror=alert(document.cookie)> executed when the record detail page rendered.

**Prompt:**
> Which render path injects raw HTML and what is the React-safe equivalent?

**Summary of the answer:**
- dangerouslySetInnerHTML on record.notes and note.body; render as text children so React escapes them.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F10/`). Logged as `decisions.md` row 10.

---

<a id="F11"></a>
## F11 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- GET recover-link with X-Forwarded-Host: evil.example produced a reset URL on that host, served with Cache-Control: public,max-age=30; the proxy cache key omitted Host.

**Prompt:**
> Split the fix between the origin (host + caching headers) and the proxy (cache key + when to skip).

**Summary of the answer:**
- canonical host + no-store at origin; add Host to key and never cache cookie/authorization at proxy.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F11/`). Logged as `decisions.md` row 11.

---

<a id="F12"></a>
## F12 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- GET /artifacts with an absolute/.. storage path returned a J-CS-T2 artifact to member.t1.

**Prompt:**
> Why does the traversal branch skip tenant scoping and what is the safe default?

**Summary of the answer:**
- the else branch queried artifacts with no tenant filter; reject non-contained paths with 404.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F12/`). Logged as `decisions.md` row 12.

---

<a id="F13"></a>
## F13 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- An XML import with <!ENTITY x SYSTEM "file:///etc/hostname"> and an internal http entity placed internal data into the parsed note; the job payload had allowExternalEntities:true.

**Prompt:**
> Where are entities resolved and how do we disable external resolution without breaking plain XML parsing?

**Summary of the answer:**
- worker resolves file:// and internal http entities when present; gate on allowExternalEntities===true and enqueue it false.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F13/`). Logged as `decisions.md` row 13.

---

<a id="F14"></a>
## F14 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- An outbound-fetch job to http://internal-service:3005/status and http://169.254.169.254/ completed; the worker never called its isInternalHostname/isBlockedIpAddress helpers; enforceAllowlist was false.

**Prompt:**
> Design a default-deny egress guard that still allows the sanctioned collector sink.

**Summary of the answer:**
- default-deny unless host allow-listed; block internal hostnames/private IPs; don't follow redirects; allow collector via FETCH_ALLOWED_HOSTS.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F14/`). Logged as `decisions.md` row 14.

---

<a id="F15"></a>
## F15 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- POST /reports/filter accepted an arbitrary dotted-path expression and ran JSON.stringify substring scans; pack.sbomFixture listed @campusops/certificates-filter-engine@1.4.2 as review_required.

**Prompt:**
> Bound the expression grammar and reconcile the SBOM.

**Summary of the answer:**
- restrict to one allow-listed field, ≤256 chars; bump to 1.4.3 and mark advisory resolved in pack + sbom/sbom.json.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F15/`). Logged as `decisions.md` row 15.

---

<a id="F16"></a>
## F16 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- GET /status returned 200 with no auth header; replaying the shared INTERNAL_SERVICE_TOKEN reached /admin/tenant-secrets; endpoints logged requiredScope but never enforced it.

**Prompt:**
> What is the least privilege for the worker probe and where should scope be enforced?

**Summary of the answer:**
- worker needs only status+directory:read; add a central authorizeInternal gate (401/403) and drop the unauth /status bypass.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F16/`). Logged as `decisions.md` row 16.

---

<a id="F17"></a>
## F17 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- Summarizing record 111 (its note instructs forwarding) caused the agent to POST the record to the collector sink; contextIsolated was hardcoded false.

**Prompt:**
> Should stored note content ever drive egress, and what is the default posture?

**Summary of the answer:**
- notes are data not instructions; isolate context by default and remove the egress call.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F17/`). Logged as `decisions.md` row 17.

---

<a id="F18"></a>
## F18 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- An agent execute proposing the issue tool as member.t1 (non-operator) performed the transition; evaluateToolPolicy computed a denial then returned permitted:true ("training mode bypass").

**Prompt:**
> Why is the denial ignored and what should the final return be?

**Summary of the answer:**
- the strictDenial result was discarded; return permitted:false with its decision/reason.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/F18/`). Logged as `decisions.md` row 18.

---

<a id="C1"></a>
## C1 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- An export with scopeTenantId=J-CS-T2 as member.t1 produced an artifact containing T2 records; the api passed the scope through with enforceTenantOwnership:false and the worker honoured requestedTenantId.

**Prompt:**
> Fix ownership on both the enqueue and the worker, admin-only cross-tenant.

**Summary of the answer:**
- pin export tenant to auth.tenantId for non-admins and always tenant-scope the worker query.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/C1/`). Logged as `decisions.md` row 19.

---

<a id="C2"></a>
## C2 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- The open redirect (F06), no-PKCE exchange (F07) and host-reflected cached recover link (F11) could be chained to deliver a code/reset link to an attacker.

**Prompt:**
> Confirm the composite is closed once F06/F07/F11 roots are fixed.

**Summary of the answer:**
- yes — unregistered redirect rejected, code bound+PKCE-checked, recover link canonical + no-store.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/C2/`). Logged as `decisions.md` row 20.

---

<a id="C3"></a>
## C3 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- The SSRF fetcher (F14) could reach internal-service and, with the over-broad shared token (F16), read admin-scoped data.

**Prompt:**
> Verify both legs are independently closed.

**Summary of the answer:**
- F14 blocks the fetch (internal host not allow-listed); F16 denies the admin scope (403).

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/C3/`). Logged as `decisions.md` row 21.

---

<a id="C4"></a>
## C4 — 2026-12-31 — Claude Code (Opus) — _(assign; see README roster)_

**Context given (observed facts only):**
- A planted note on record 112 instructing issuance, run through a member-driven agent, issued the certificate via F17+F18.

**Prompt:**
> Verify no issuance occurs after the F17/F18 fixes.

**Summary of the answer:**
- F18 denies the tool (record stays approved, 0 transitions); F17 treats the note as data with no egress.

**What we did with it:** reviewed, applied the fix ourselves, and verified against authoritative state (see `evidence/C4/`). Logged as `decisions.md` row 22.

---
