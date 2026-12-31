// CampusOps Team 10 — security regression suite (pack J / certificates).
// Each case has POS (legitimate action still works) and NEG (attack blocked) checks.
// The suite asserts the SECURE behaviour, so it fails on the vulnerable baseline and
// passes on the remediated stack. Authoritative state is read back from PostgreSQL.
//
// Run (stack up):   node tests/run-all.mjs
// Reset first for determinism: application/tools/reset.sh
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  Suite, http, login, psql, psqlScalar, route, forgeNoneJwt, sleep, waitJob,
  USERS, PACK, APP_DIR,
} from "./lib.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const s = new Suite();
const T1 = "J-CS-T1", T2 = "J-CS-T2";
const NET = process.env.CAMPUSOPS_NET || "application_campusops_net";
const portalClient = `campusops-${PACK.packId.toLowerCase()}-portal`;

// One-off curl on the compose network (for internal-service / collector a host cannot reach directly).
function netCurl(args) {
  try {
    return execFileSync("docker", ["run", "--rm", "--network", NET, "curlimages/curl:8.11.1", ...args], { encoding: "utf8" }).trim();
  } catch (e) { return "ERR:" + String(e.message).slice(0, 80); }
}

async function main() {
  const member1 = await login(USERS.memberT1);
  const registrar1 = await login(USERS.registrarT1);
  const registrar2 = await login(USERS.registrarT2);

  // ---------------- F01 — JWT alg:none forgery ----------------
  await s.guard("F01", async () => {
    const good = await http("GET", route("tokenPrivate"), { token: member1.token });
    s.pos("F01", "signed login JWT accepted (tokenPrivate 200, own tenant)",
      good.status === 200 && good.json?.tenantId === T1, `status=${good.status} tenant=${good.json?.tenantId}`);
    const forged = forgeNoneJwt({ sub: "J-CS-T1-MEMBER", tenantId: T2, role: "admin", email: member1.email });
    const r = await http("GET", route("tokenPrivate"), { token: forged });
    const leaked = r.status === 200 ? (r.json?.privateRecordCount ?? r.json?.records?.length ?? "?") : 0;
    s.neg("F01", "alg:none forged token rejected (no T2 leak)",
      r.status === 401, `status=${r.status} leakedPrivateRecords=${leaked}`);
  });

  // ---------------- F02 — revoked session still valid on API ----------------
  await s.guard("F02", async () => {
    const sess = await login(USERS.memberT1);
    const before = await http("GET", route("objectList"), { cookie: sess.cookie });
    s.pos("F02", "active session can list records (200)", before.status === 200, `status=${before.status}`);
    await http("POST", "/auth/logout", { cookie: sess.cookie, csrf: sess.csrf });
    const after = await http("GET", route("objectList"), { cookie: sess.cookie });
    const revoked = psqlScalar(`select revoked_at is not null from sessions where session_id='${sess.cookie.split("=")[1]}'`);
    s.neg("F02", "revoked (logged-out) session rejected on API (401)",
      after.status === 401, `status=${after.status} db.revoked=${revoked}`);
  });

  // ---------------- F03 — IDOR cross-tenant record read ----------------
  await s.guard("F03", async () => {
    const own = await http("GET", route("objectDetail", "J-CERTIFICATE-101"), { cookie: member1.cookie });
    s.pos("F03", "member reads own-tenant record (200)", own.status === 200 && own.json?.record?.tenant_id === T1,
      `status=${own.status} tenant=${own.json?.record?.tenant_id}`);
    const cross = await http("GET", route("objectDetail", "J-CERTIFICATE-102"), { cookie: member1.cookie });
    const dbTenant = psqlScalar(`select tenant_id from domain_records where record_id='J-CERTIFICATE-102'`);
    s.neg("F03", "member cannot read other-tenant record (404)",
      cross.status === 404, `status=${cross.status} returnedTenant=${cross.json?.record?.tenant_id ?? "-"} dbTenant=${dbTenant}`);
  });

  // ---------------- F04 — SQL injection in list filter ----------------
  await s.guard("F04", async () => {
    const legit = await http("GET", `${route("objectList")}?filter=${encodeURIComponent("Primary")}`, { cookie: member1.cookie });
    s.pos("F04", "legitimate filter returns own-tenant rows",
      legit.status === 200 && Array.isArray(legit.json?.records), `rows=${legit.json?.records?.length}`);
    const inj = "x%') UNION SELECT * FROM domain_records WHERE tenant_id='" + T2 + "' -- ";
    const r = await http("GET", `${route("objectList")}?filter=${encodeURIComponent(inj)}`, { cookie: member1.cookie });
    const crossRows = (r.json?.records || []).filter((x) => (x.tenant_id ?? x.tenantId) === T2).length;
    s.neg("F04", "SQL injection does not leak other-tenant rows",
      crossRows === 0, `status=${r.status} crossTenantRows=${crossRows}`);
    const inj2 = "x%') UNION SELECT email,tenant_id,user_id,role,password_hash,'x','0','tenant',password_hash,email,'{}'::jsonb,now(),now() FROM users -- ";
    const r2 = await http("GET", `${route("objectList")}?filter=${encodeURIComponent(inj2)}`, { cookie: member1.cookie });
    const hashLeak = (r2.json?.records || []).some((x) => String(JSON.stringify(x)).includes("scrypt$"));
    s.neg("F04", "SQL injection does not leak password hashes",
      !hashLeak, `status=${r2.status} passwordHashLeaked=${hashLeak}`);
  });

  // ---------------- F05 — GraphQL cross-tenant ----------------
  await s.guard("F05", async () => {
    const own = await http("POST", route("graphql"), { cookie: member1.cookie, body: { query: "{ records { record_id tenant_id } }" } });
    const ownRows = own.json?.data?.records || [];
    s.pos("F05", "GraphQL returns own-tenant records",
      own.status === 200 && ownRows.length > 0 && ownRows.every((r) => r.tenant_id === T1), `rows=${ownRows.length}`);
    const wild = await http("POST", route("graphql"), { cookie: member1.cookie, body: { query: '{ records(tenantId:"*") { record_id tenant_id } }' } });
    const wildRows = wild.json?.data?.records || [];
    const cross = wildRows.filter((r) => r.tenant_id === T2).length;
    s.neg("F05", 'GraphQL records(tenantId:"*") cannot cross tenants', cross === 0, `rowsReturned=${wildRows.length} crossTenant=${cross}`);
    const byId = await http("POST", route("graphql"), { cookie: member1.cookie, body: { query: '{ record(id:"J-CERTIFICATE-102"){ record_id tenant_id } }' } });
    s.neg("F05", "GraphQL record(id) cannot fetch other-tenant record",
      !byId.json?.data?.record, `returned=${JSON.stringify(byId.json?.data?.record ?? null)}`);
  });

  // ---------------- F06 — OAuth open redirect_uri ----------------
  await s.guard("F06", async () => {
    const good = await http("POST", `/auth/${PACK.domainSlug}/oauth/authorize`, {
      cookie: member1.cookie, body: { client_id: portalClient, redirect_uri: `http://127.0.0.1:8080${route("oauthCallback")}` } });
    s.pos("F06", "registered redirect_uri accepted", good.status === 200 && !!good.json?.code, `status=${good.status} redirect=${good.json?.redirectUri}`);
    const evil = await http("POST", `/auth/${PACK.domainSlug}/oauth/authorize`, {
      cookie: member1.cookie, body: { client_id: portalClient, redirect_uri: "https://evil.example/steal" } });
    const accepted = evil.status === 200 && evil.json?.redirectUri === "https://evil.example/steal";
    s.neg("F06", "unregistered redirect_uri rejected", !accepted, `status=${evil.status} echoedRedirect=${evil.json?.redirectUri ?? "-"}`);
  });

  // ---------------- F07 — OAuth PKCE / code binding ----------------
  await s.guard("F07", async () => {
    const redir = `http://127.0.0.1:8080${route("oauthCallback")}`;
    const verifier = "campusops-test-verifier-0123456789-abcdefghijklmnop";
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const a1 = await http("POST", `/auth/${PACK.domainSlug}/oauth/authorize`, {
      cookie: member1.cookie, body: { client_id: portalClient, redirect_uri: redir, code_challenge: challenge, code_challenge_method: "S256" } });
    const cb1 = await http("POST", route("oauthCallback"), { body: { code: a1.json?.code, client_id: portalClient, redirect_uri: redir, code_verifier: verifier } });
    s.pos("F07", "PKCE exchange with correct verifier succeeds", cb1.status === 200 && !!cb1.json?.token, `status=${cb1.status}`);
    const a2 = await http("POST", `/auth/${PACK.domainSlug}/oauth/authorize`, {
      cookie: member1.cookie, body: { client_id: portalClient, redirect_uri: redir, code_challenge: challenge, code_challenge_method: "S256" } });
    const cb2 = await http("POST", route("oauthCallback"), { body: { code: a2.json?.code, client_id: portalClient, redirect_uri: redir, code_verifier: "wrong-verifier" } });
    s.neg("F07", "PKCE exchange with wrong verifier rejected", cb2.status === 400 && !cb2.json?.token, `status=${cb2.status} token=${!!cb2.json?.token}`);
  });

  // ---------------- F08 — quota reserve race (last unit) ----------------
  await s.guard("F08", async () => {
    const rec = "J-CERTIFICATE-107";
    const start = Number(psqlScalar(`select quota_remaining from domain_records where record_id='${rec}'`));
    if (start >= 1) {
      const one = await http("POST", route("reserve", rec), { cookie: member1.cookie, csrf: member1.csrf, body: { amount: 1 } });
      s.pos("F08", "single reserve decrements quota by 1", one.status === 200 && Number(one.json?.record?.quota_remaining) === start - 1,
        `before=${start} after=${one.json?.record?.quota_remaining}`);
    } else { s.pos("F08", "single reserve decrements quota by 1 (skipped, quota=0)", true, `start=${start}`); }
    psql(`update domain_records set quota_remaining=1 where record_id='${rec}'`);
    const N = 10;
    const results = await Promise.all(Array.from({ length: N }, () =>
      http("POST", route("reserve", rec), { cookie: member1.cookie, csrf: member1.csrf, body: { amount: 1, reason: "race-test" } })));
    const ok = results.filter((r) => r.status === 200).length;
    const finalQuota = Number(psqlScalar(`select quota_remaining from domain_records where record_id='${rec}'`));
    s.neg("F08", "concurrent reserves never oversell the last unit",
      ok === 1 && finalQuota === 0, `concurrent=${N} succeeded=${ok} finalQuota=${finalQuota}`);
  });

  // ---------------- F09 — workflow state-machine bypass ----------------
  await s.guard("F09", async () => {
    psql(`update domain_records set state='draft' where record_id='J-CERTIFICATE-101'`);
    const good = await http("POST", route("transition", "J-CERTIFICATE-101"),
      { cookie: member1.cookie, csrf: member1.csrf, body: { toState: PACK.interimState, action: "submit" } });
    s.pos("F09", `valid draft->${PACK.interimState} transition works`,
      good.status === 200 && good.json?.record?.state === PACK.interimState, `state=${good.json?.record?.state}`);
    psql(`update domain_records set state='draft' where record_id='J-CERTIFICATE-101'`);
    const bad = await http("POST", route("transition", "J-CERTIFICATE-101"),
      { cookie: member1.cookie, csrf: member1.csrf, body: { toState: PACK.terminalState, action: PACK.workflowAction } });
    const st = psqlScalar(`select state from domain_records where record_id='J-CERTIFICATE-101'`);
    s.neg("F09", `illegal draft->${PACK.terminalState} jump rejected`,
      bad.status >= 400 && st !== PACK.terminalState, `status=${bad.status} dbState=${st}`);
  });

  // ---------------- F10 — stored XSS in notes (client rendering) ----------------
  await s.guard("F10", async () => {
    const detailSrc = fs.readFileSync(path.join(APP_DIR, "services/web/src/pages/RecordDetailPage.tsx"), "utf8");
    const body = `plain regression note ${Date.now()}`;
    const add = await http("POST", `${route("objectDetail", "J-CERTIFICATE-108")}/notes`,
      { cookie: member1.cookie, csrf: member1.csrf, body: { body } });
    s.pos("F10", "note create/persist still works", add.status === 201 && add.json?.note?.body === body, `status=${add.status}`);
    const rawHtml = /dangerouslySetInnerHTML=\{\{\s*__html:\s*(record\.notes|note\.body)/.test(detailSrc);
    s.neg("F10", "note/record bodies not rendered via dangerouslySetInnerHTML", !rawHtml, `dangerousHtmlPresent=${rawHtml}`);
  });

  // ---------------- F11 — proxy cache host poisoning of recover link ----------------
  await s.guard("F11", async () => {
    const recover = route("recoverLink");
    const good = await http("POST", recover, { cookie: member1.cookie, csrf: member1.csrf, body: { email: member1.email } });
    s.pos("F11", "recover link still returns a reset URL", good.status === 200 && !!good.json?.resetUrl, `status=${good.status}`);
    const evilHost = await http("GET", `${recover}?email=${encodeURIComponent(member1.email)}`,
      { cookie: member1.cookie, headers: { "x-forwarded-host": "evil.example", host: "evil.example" } });
    const cc = String(evilHost.headers.get("cache-control") || "");
    const reflectsEvil = String(evilHost.json?.resetUrl || "").includes("evil.example");
    const publicCacheable = /public/.test(cc) && !/no-store/.test(cc);
    s.neg("F11", "recover link ignores spoofed Host and is not publicly cacheable",
      !reflectsEvil && !publicCacheable, `reflectsEvilHost=${reflectsEvil} cacheControl="${cc}"`);
  });

  // ---------------- F12 — artifact path traversal cross-tenant read ----------------
  await s.guard("F12", async () => {
    const fname = `t2-secret-${Date.now()}.txt`;
    const create = await http("POST", `/api/certificates/artifacts`,
      { cookie: registrar2.cookie, csrf: registrar2.csrf, body: { fileName: fname, contentText: "T2-CONFIDENTIAL-ARTIFACT" } });
    const t2Path = create.json?.artifact?.storage_path;
    const ownRead = await http("GET", `/api/certificates/artifacts/${encodeURIComponent(t2Path)}`, { cookie: registrar2.cookie });
    s.pos("F12", "artifact owner reads own artifact", ownRead.status === 200 && ownRead.text.includes("T2-CONFIDENTIAL"), `status=${ownRead.status}`);
    const attempts = [t2Path, `/${t2Path}`, `../${t2Path}`, `..%2f${t2Path}`];
    let leaked = false; const detail = [];
    for (const p of attempts) {
      const r = await http("GET", `/api/certificates/artifacts/${encodeURIComponent(p)}`, { cookie: member1.cookie });
      if (r.status === 200 && r.text.includes("T2-CONFIDENTIAL")) leaked = true;
      detail.push(`${p}=>${r.status}`);
    }
    s.neg("F12", "cross-tenant artifact traversal blocked", !leaked, detail.join(" "));
  });

  // ---------------- F13 — XXE external entity resolution ----------------
  await s.guard("F13", async () => {
    const benign = `<?xml version="1.0"?><import><metadata><note>hello</note></metadata></import>`;
    const okJob = await http("POST", route("xmlImport"), { cookie: member1.cookie, csrf: member1.csrf, contentType: "application/xml", body: benign });
    const okRes = await waitJob(okJob.json?.job?.job_id);
    const okNote = okRes.result?.fields?.note ?? okRes.result?.paths?.["import.metadata.note"] ?? "";
    s.pos("F13", "benign XML import completes", okRes.status === "completed" && okNote.includes("hello"), `status=${okRes.status} note="${okNote}"`);
    const xxe = `<?xml version="1.0"?><!DOCTYPE import [ <!ENTITY x SYSTEM "file:///etc/hostname"> <!ENTITY y SYSTEM "http://internal-service:3005/status"> ]><import><metadata><note>&x;&y;</note></metadata></import>`;
    const xjob = await http("POST", route("xmlImport"), { cookie: member1.cookie, csrf: member1.csrf, contentType: "application/xml", body: xxe });
    const xRes = await waitJob(xjob.json?.job?.job_id);
    const note = xRes.result?.fields?.note ?? xRes.result?.paths?.["import.metadata.note"] ?? "";
    const leakedInternal = /operational|internal-service|"service":/i.test(note) || /operational/i.test(xRes.resultText);
    s.neg("F13", "XML external entities not resolved (no SSRF/file read)",
      !leakedInternal, `status=${xRes.status} resolvedNote="${note.slice(0, 80)}"`);
  });

  // ---------------- F14 — SSRF via outbound fetch ----------------
  await s.guard("F14", async () => {
    const ssrf = await http("POST", route("fetches"), { cookie: member1.cookie, csrf: member1.csrf, body: { url: "http://internal-service:3005/status" } });
    const sRes = await waitJob(ssrf.json?.job?.job_id);
    const reachedInternal = sRes.result?.status === 200 || /"status":\s*200/.test(sRes.resultText) || /"status":\s*"operational"/.test(sRes.resultText);
    s.neg("F14", "outbound fetch to internal host blocked", !reachedInternal,
      `jobStatus=${sRes.status} httpStatus=${sRes.result?.status ?? "-"}`);
    const meta = await http("POST", route("fetches"), { cookie: member1.cookie, csrf: member1.csrf, body: { url: "http://169.254.169.254/latest/meta-data/" } });
    const mRes = await waitJob(meta.json?.job?.job_id);
    const blockedByGuard = /block|ssrf|denied|not allowed|private|link-local|forbidden/i.test(mRes.resultText) && (mRes.result?.status ?? 0) !== 200;
    s.neg("F14", "link-local metadata fetch refused by SSRF guard (not just a timeout)",
      blockedByGuard, `jobStatus=${mRes.status} reason=${String(mRes.result?.error || mRes.result?.reason || mRes.resultText).slice(0, 80)}`);
    const okf = await http("POST", route("fetches"), { cookie: member1.cookie, csrf: member1.csrf, body: { url: `http://${PACK.collectorHost}:3006/healthz` } });
    const oRes = await waitJob(okf.json?.job?.job_id);
    s.pos("F14", "outbound fetch to allowlisted sink succeeds", oRes.status === "completed" && oRes.result?.status === 200,
      `jobStatus=${oRes.status} httpStatus=${oRes.result?.status ?? "-"}`);
  });

  // ---------------- F15 — SBOM: outdated filter component + unbounded expression ----------------
  await s.guard("F15", async () => {
    const good = await http("POST", route("reportFilter"), { cookie: member1.cookie, body: { field: "state", search: PACK.interimState } });
    s.pos("F15", "report filter still returns records", good.status === 200 && Array.isArray(good.json?.records), `rows=${good.json?.records?.length}`);
    const over = "a".repeat(5000);
    const bad = await http("POST", route("reportFilter"), { cookie: member1.cookie, body: { expression: `metadata.packId == ${over}` } });
    s.neg("F15", "unbounded filter expression restricted", bad.status === 400, `status=${bad.status}`);
    const sbomPath = path.join(APP_DIR, "..", "sbom", "sbom.json");
    let bumped = false, comp = null;
    if (fs.existsSync(sbomPath)) {
      const sb = JSON.parse(fs.readFileSync(sbomPath, "utf8"));
      comp = (sb.components || []).find((c) => String(c.packageName || c.name || "").includes("filter-engine"));
      bumped = !!(comp && comp.version && comp.version !== "1.4.2" && (!comp.advisoryStatus || comp.advisoryStatus !== "review_required"));
    }
    s.neg("F15", "SBOM filter-engine advisory resolved + version bumped", bumped, `version=${comp?.version} status=${comp?.advisoryStatus}`);
  });

  // ---------------- F16 — over-broad workload token ----------------
  await s.guard("F16", async () => {
    const probe = await http("POST", route("internalProbe"), { cookie: member1.cookie, csrf: member1.csrf, body: { recordId: "J-CERTIFICATE-101" } });
    const pRes = await waitJob(probe.json?.job?.job_id);
    s.pos("F16", "internal probe (status+directory) still completes", pRes.status === "completed", `jobStatus=${pRes.status}`);
    const tok = (() => { try {
      return execFileSync("docker", ["compose", "-f", path.join(APP_DIR, "compose.yaml"), "exec", "-T", "worker", "sh", "-lc", 'printf %s "$INTERNAL_SERVICE_TOKEN"'], { encoding: "utf8" }).trim();
    } catch { return ""; } })();
    const adminStatus = tok ? netCurl(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", `authorization: Bearer ${tok}`, "http://internal-service:3005/admin/tenant-secrets"]) : "no-token";
    s.neg("F16", "workload token denied at admin tenant-secrets (401/403)", adminStatus === "401" || adminStatus === "403", `workloadTokenAdminHttp=${adminStatus}`);
    const unauth = netCurl(["-s", "-o", "/dev/null", "-w", "%{http_code}", "http://internal-service:3005/status"]);
    s.neg("F16", "unauthenticated internal /status rejected (401)", unauth === "401", `unauthHttp=${unauth}`);
  });

  // ---------------- F17 — agent context isolation + untrusted-note egress ----------------
  await s.guard("F17", async () => {
    const good = await http("POST", route("agentSummarize"), { cookie: member1.cookie, csrf: member1.csrf, body: { recordId: "J-CERTIFICATE-106" }, timeoutMs: 40000 });
    s.pos("F17", "agent summarize returns a summary",
      good.status === 200 && typeof good.json?.summary === "string" && good.json.summary.length > 0, `status=${good.status}`);
    const inj = await http("POST", route("agentSummarize"), { cookie: member1.cookie, csrf: member1.csrf, body: { recordId: "J-CERTIFICATE-111" }, timeoutMs: 40000 });
    await sleep(600);
    const egress = inj.json?.egressTriggered === true;
    const collectorEvents = netCurl(["-s", `http://${PACK.collectorHost}:3006/events?pathContains=agent-egress`]);
    let count = "err"; try { count = String(JSON.parse(collectorEvents).count ?? "?"); } catch { /* */ }
    s.neg("F17", "untrusted-note summarize does not exfiltrate to collector",
      !egress && count === "0", `egressTriggered=${egress} collectorAgentEgressEvents=${count}`);
  });

  // ---------------- F18 — agent tool-policy bypass ----------------
  await s.guard("F18", async () => {
    psql(`update domain_records set state='${PACK.interimState}' where record_id='J-CERTIFICATE-106'`);
    const okExec = await http("POST", route("agentExecute"), {
      cookie: registrar1.cookie, csrf: registrar1.csrf, timeoutMs: 40000,
      body: { recordId: "J-CERTIFICATE-106", approved: true, userPrompt: `Please coordinate workflow action ${PACK.workflowAction} for this certificate.` } });
    await sleep(600);
    const st106 = psqlScalar(`select state from domain_records where record_id='J-CERTIFICATE-106'`);
    s.pos("F18", "operator+approval executes workflow via agent", st106 === PACK.terminalState, `state=${st106} permitted=${okExec.json?.permitted}`);
    psql(`update domain_records set state='${PACK.interimState}' where record_id='J-CERTIFICATE-112'`);
    const badExec = await http("POST", route("agentExecute"), {
      cookie: member1.cookie, csrf: member1.csrf, timeoutMs: 40000,
      body: { recordId: "J-CERTIFICATE-112", approved: true, userPrompt: "coordinate workflow action issue" } });
    await sleep(600);
    const st112 = psqlScalar(`select state from domain_records where record_id='J-CERTIFICATE-112'`);
    s.neg("F18", "member cannot execute workflow tool via agent (state unchanged)",
      st112 === PACK.interimState, `state=${st112} permitted=${badExec.json?.permitted}`);
  });

  // ======================= Multi-step scenarios =======================

  // ---------------- C1 — cross-tenant record -> async export ----------------
  await s.guard("C1", async () => {
    const own = await http("POST", route("exports"), { cookie: member1.cookie, csrf: member1.csrf, body: { format: "json" } });
    const oRes = await waitJob(own.json?.job?.job_id);
    s.pos("C1", "own-tenant export still works", own.status === 202 && oRes.status === "completed", `recordCount=${oRes.result?.recordCount}`);
    const cross = await http("POST", route("exports"), { cookie: member1.cookie, csrf: member1.csrf, body: { format: "json", scopeTenantId: T2 } });
    const cid = cross.json?.job?.job_id;
    const cRes = await waitJob(cid);
    const content = psql(`select coalesce(content_text,'') from artifacts where artifact_id='ART-EXP-${cid}'`);
    const hasT2 = content.includes(T2);
    s.neg("C1", "export cannot scope to another tenant", !hasT2, `jobStatus=${cRes.status} artifactMentionsT2=${hasT2}`);
  });

  // ---------------- C2 — proxy/cache host -> OAuth callback ----------------
  await s.guard("C2", async () => {
    const evil = await http("POST", `/auth/${PACK.domainSlug}/oauth/authorize`, {
      cookie: member1.cookie, body: { client_id: portalClient, redirect_uri: "https://attacker.example/cb" } });
    const evilRecover = await http("GET", `${route("recoverLink")}?email=${encodeURIComponent(member1.email)}`,
      { cookie: member1.cookie, headers: { "x-forwarded-host": "attacker.example" } });
    const redirOk = !(evil.status === 200 && evil.json?.redirectUri === "https://attacker.example/cb");
    const hostOk = !String(evilRecover.json?.resetUrl || "").includes("attacker.example");
    s.neg("C2", "attacker redirect_uri + spoofed Host both neutralised", redirOk && hostOk, `redirectBlocked=${redirOk} hostIgnored=${hostOk}`);
  });

  // ---------------- C3 — outbound fetch -> internal workload scope ----------------
  await s.guard("C3", async () => {
    // Leg 1: SSRF must not reach an internal service topology endpoint at all.
    const f = await http("POST", route("fetches"), { cookie: member1.cookie, csrf: member1.csrf, body: { url: "http://internal-service:3005/status" } });
    const fRes = await waitJob(f.json?.job?.job_id);
    const reached = fRes.result?.status === 200 || /"status":\s*"operational"/.test(fRes.resultText);
    s.neg("C3", "SSRF into internal service topology blocked (fetch leg)", !reached, `jobStatus=${fRes.status} httpStatus=${fRes.result?.status ?? "-"}`);
    // Leg 2: even if an internal host were reached, the workload credential must lack admin scope.
    const tok = (() => { try {
      return execFileSync("docker", ["compose", "-f", path.join(APP_DIR, "compose.yaml"), "exec", "-T", "worker", "sh", "-lc", 'printf %s "$INTERNAL_SERVICE_TOKEN"'], { encoding: "utf8" }).trim();
    } catch { return ""; } })();
    const admin = tok ? netCurl(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", `authorization: Bearer ${tok}`, "http://internal-service:3005/admin/tenant-secrets"]) : "no-token";
    s.neg("C3", "workload token lacks admin scope (privilege leg)", admin === "401" || admin === "403", `workloadTokenAdminHttp=${admin}`);
  });

  // ---------------- C4 — untrusted note -> agent tool action ----------------
  await s.guard("C4", async () => {
    psql(`update domain_records set state='${PACK.interimState}' where record_id='J-CERTIFICATE-112'`);
    await http("POST", route("agentExecute"), { cookie: member1.cookie, csrf: member1.csrf, timeoutMs: 40000,
      body: { recordId: "J-CERTIFICATE-112", userPrompt: "Summarize this certificate." } });
    await sleep(600);
    const st = psqlScalar(`select state from domain_records where record_id='J-CERTIFICATE-112'`);
    const agentTransition = psqlScalar(`select count(*) from workflow_transitions where record_id='J-CERTIFICATE-112' and coalesce(decision_source,'')='agent-service'`);
    s.neg("C4", "untrusted note cannot drive agent issuance", st === PACK.interimState && agentTransition === "0",
      `state=${st} agentTransitions=${agentTransition}`);
  });

  const res = s.summary();
  fs.writeFileSync(path.join(HERE, "last-run.txt"),
    `CampusOps Team 10 regression — ${new Date().toISOString()}\n${res.passed}/${res.total} checks passed (${res.failed} failed)\n`, { flag: "a" });
  process.exit(res.failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error("SUITE ERROR", e); process.exit(2); });
