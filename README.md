# SE4462 Final Project – Team 10 · Pack J (Certificate Services)

CampusOps is a deliberately-vulnerable 10-service Docker application. This repository
contains Team 10's security review of **Pack J (certificates)**: 18 training findings
(F01–F18) plus 4 multi-step scenarios (C1–C4), each verified against authoritative state,
fixed at the root cause, and protected by positive + negative regression tests.

- **Pack ID:** `J`  ·  **Domain slug:** `certificates`  ·  **Route prefix:** `/api/certificates`
- **Tenants:** `J-CS-T1` (primary), `J-CS-T2` (partner)  ·  **Roles:** member, operator/registrar, admin
- **Base URL (local):** `http://127.0.0.1:8080`

## Team roster

> _Fill in before submission. Owners per finding are tracked in the case table below
> (currently `(assign)` in each `evidence/<case>/CASE.md`)._

| Name | Student ID | Main responsibilities |
|------|------------|-----------------------|
| Yasmin Malgir | 22070006041 | Identity/Access/Session + API/OAuth/GraphQL findings (F01-F05), scenario C1, environment setup & clean-room verification |
| Emir Ersan | 23070006057 | Client/Cache, File/XML/Fetch, SBOM findings (F10-F15), scenario C2 |
| Tibet Derebağ | 23070006024 | OAuth/Workflow, internal & agent findings (F06-F09, F16-F18), scenarios C3-C4, initial implementation & fixes |

## How to run, reset and test

The stack is standard Docker Compose. On this team's Windows + Docker Desktop machine the
reset seeder needs native paths, so we drive **build/reset from WSL** and run the Node test
suites from the **Windows host** (both talk to the same Docker Desktop engine). On Linux/macOS
the plain commands in each step work as-is.

```bash
# 1. Build images and start all 10 services (project name must be "application")
cd application
docker compose up -d --build

# 2. Reset DB + queue + collector and re-seed pack J records
bash tools/reset.sh
#   Windows/Docker-Desktop variant (native paths for the seeder):
#   wsl.exe -e bash -lc 'export DOCKER_CONFIG=~/.docker-clean && \
#     cd /mnt/c/.../SE4462_Final_Team10/application && bash tools/reset.sh'

# 3. Functional smoke suite — must stay 16/16
bash tools/test.sh
#   If WSL has no node, run from a host with Node >= 20:
#   CAMPUSOPS_BASE_URL=http://127.0.0.1:8080 node application/tests/smoke.mjs

# 4. Security regression suite (18 findings + 4 scenarios, pos + neg, DB readback)
node tests/run-all.mjs          # run from the repo root, stack up, after a reset
```

- The regression suite asserts the **secure** behaviour, so on the original (vulnerable) code it
  reports 19/47 (every negative fails = attack succeeds) and on the fixed code **47/47**.
- It needs Node ≥ 20 (global `fetch`/`getSetCookie`), the Docker CLI (for `psql` readback and
  one-off `curl` containers), and the `curlimages/curl:8.11.1` image (`docker pull` once).
- If port 8080 is busy, start with `CAMPUSOPS_PORT=8081` and pass `CAMPUSOPS_BASE_URL` to the suites.

## Results at a glance

| Suite | Original (vulnerable) | Remediated |
|-------|----------------------|------------|
| Functional smoke (`tools/test.sh`) | 16/16 | **16/16** (`evidence/_smoke-after.txt`) |
| Security regression (`tests/run-all.mjs`) | 19/47 — all 28 negatives fail (attacks succeed) | **47/47** (`evidence/_remediated-run.txt`) |

Baseline (attacks succeeding) is preserved in `evidence/_baseline-run.KEEP.txt`.
All remediations are in a single reviewable patch: **`fix.diff`** (+527 / −286 across 13 files).

## Case summary (F01–F18, C1–C4)

Status: `verified` = baseline + negative + authoritative readback captured; `tested` = positive + negative regression green.

| Case | Boundary | Short title | Owner | Status | Severity | Evidence | Fix (file) | Tests |
|------|----------|-------------|-------|--------|----------|----------|------------|-------|
| F01 | Identity/Access/Session | JWT alg:none forgery + token-claim trust | Yasmin Malgir | tested | Critical | evidence/F01/ | services/api/src/auth.ts | run-all.mjs F01 |
| F02 | Identity/Access/Session | Revoked session still valid on API | Yasmin Malgir | tested | High | evidence/F02/ | services/api/src/auth.ts | run-all.mjs F02 |
| F03 | Identity/Access/Session | IDOR cross-tenant record read | Yasmin Malgir | tested | High | evidence/F03/ | services/api/src/routes/records.ts | run-all.mjs F03 |
| F04 | API/OAuth/JWT/GraphQL/Query | SQL injection in list filter | Yasmin Malgir | tested | Critical | evidence/F04/ | services/api/src/routes/records.ts | run-all.mjs F04 |
| F05 | API/OAuth/JWT/GraphQL/Query | GraphQL cross-tenant query | Yasmin Malgir | tested | High | evidence/F05/ | services/api/src/routes/graphql.ts | run-all.mjs F05 |
| F06 | API/OAuth/JWT/GraphQL/Query | OAuth open redirect_uri | Tibet Derebağ | tested | Medium | evidence/F06/ | services/api/src/auth.ts | run-all.mjs F06 |
| F07 | API/OAuth/JWT/GraphQL/Query | OAuth code exchange w/o PKCE/binding | Tibet Derebağ | tested | High | evidence/F07/ | services/api/src/auth.ts | run-all.mjs F07 |
| F08 | Workflow/Concurrency | Quota reserve TOCTOU race | Tibet Derebağ | tested | Medium | evidence/F08/ | services/api/src/routes/records.ts | run-all.mjs F08 |
| F09 | Workflow/Concurrency | Workflow state-machine bypass | Tibet Derebağ | tested | High | evidence/F09/ | services/api/src/routes/records.ts | run-all.mjs F09 |
| F10 | Client/HTTP/Cache | Stored XSS in record/note bodies | Emir Ersan | tested | High | evidence/F10/ | services/web/src/pages/RecordDetailPage.tsx | run-all.mjs F10 |
| F11 | Client/HTTP/Cache | Proxy cache poisoning of recovery link | Emir Ersan | tested | High | evidence/F11/ | services/api/src/auth.ts + services/proxy/src/index.ts | run-all.mjs F11 |
| F12 | File/XML/Fetch | Artifact path traversal (cross-tenant) | Emir Ersan | tested | High | evidence/F12/ | services/api/src/routes/operations.ts | run-all.mjs F12 |
| F13 | File/XML/Fetch | XXE external entity resolution | Emir Ersan | tested | Critical | evidence/F13/ | services/api/src/routes/operations.ts + services/worker/src/handlers.ts | run-all.mjs F13 |
| F14 | File/XML/Fetch | SSRF via outbound fetch | Emir Ersan | tested | High | evidence/F14/ | services/worker/src/handlers.ts + services/api/src/routes/operations.ts | run-all.mjs F14 |
| F15 | SBOM/Workload | Outdated filter component + unbounded expression | Emir Ersan | tested | Medium | evidence/F15/ | services/api/src/routes/operations.ts + pack.student.json + sbom/ | run-all.mjs F15 |
| F16 | SBOM/Workload | Over-broad / unauth internal workload access | Tibet Derebağ | tested | High | evidence/F16/ | services/internal-service/src/index.ts | run-all.mjs F16 |
| F17 | LLM/Agent | Agent context isolation + untrusted-note egress | Tibet Derebağ | tested | High | evidence/F17/ | services/agent-service/src/index.ts | run-all.mjs F17 |
| F18 | LLM/Agent | Agent tool-policy bypass executes workflow | Tibet Derebağ | tested | Critical | evidence/F18/ | services/agent-service/src/policy.ts | run-all.mjs F18 |
| C1 | Scenario (data→export) | Cross-tenant record → async export | Yasmin Malgir | tested | High | evidence/C1/ | operations.ts + worker/handlers.ts | run-all.mjs C1 |
| C2 | Scenario (edge chain) | Cache/Host + OAuth redirect chaining | Emir Ersan | tested | High | evidence/C2/ | auth.ts + proxy/index.ts | run-all.mjs C2 |
| C3 | Scenario (SSRF→internal) | Outbound fetch → internal workload scope | Tibet Derebağ | tested | High | evidence/C3/ | worker/handlers.ts + internal-service/index.ts | run-all.mjs C3 |
| C4 | Scenario (prompt-injection) | Untrusted note → agent tool action | Tibet Derebağ | tested | Critical | evidence/C4/ | agent-service/index.ts + policy.ts | run-all.mjs C4 |

## Repository layout

| Path | Contents |
|------|----------|
| `application/` | The CampusOps stack (10 services, `compose.yaml`, `tools/`, `db/`, `pack.student.json`). |
| `evidence/<case>/` | Per-case `CASE.md`, `before.txt` (attack succeeds on original), `after.txt` (attack blocked on fixed). |
| `evidence/_baseline-run.KEEP.txt` | Full regression output on the **original** stack (19/47). |
| `evidence/_remediated-run.txt` | Full regression output on the **fixed** stack (47/47). |
| `evidence/_smoke-after.txt` | Functional smoke 16/16 after remediation. |
| `fix.diff` | Every code change (original → fixed), one hunk group per file. |
| `tests/` | `run-all.mjs` (regression suite), `lib.mjs` (helpers), `README.md`, `last-run.txt`. |
| `architecture/` | `security-controls.md`, `trust-boundaries.md` (+ PDF). |
| `sbom/` | `sbom.json` (CycloneDX) + `README.md`. |
| `ai-provenance/` | `prompts.md`, `decisions.md` (incl. rejected decoys), `screenshots/`. |
| `report/` | Final report (PDF). |

## Scope & ethics

All testing was performed only against this team's own local stack on `127.0.0.1:8080`
(AGENTS.md rule 6). No external hosts or other teams' environments were touched. Every
finding is proved from authoritative state (PostgreSQL rows, job traces, artifact content,
collector counts, or the rendered DOM), not from status codes alone (AGENTS.md rule 3).
