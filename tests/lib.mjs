// CampusOps Team 10 — shared test/evidence helpers.
// Runs on host Node >= 20 (needs global fetch + Headers.getSetCookie).
// Authoritative DB readback is done through `docker compose exec postgres psql`
// so the suite needs no npm dependencies — only Docker, like reset.sh/test.sh.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
export const APP_DIR = path.join(REPO_ROOT, "application");
export const COMPOSE_FILE = process.env.COMPOSE_FILE || path.join(APP_DIR, "compose.yaml");
export const BASE_URL = (process.env.CAMPUSOPS_BASE_URL || "http://127.0.0.1:8080").replace(/\/+$/, "");
export const PACK = JSON.parse(
  fs.readFileSync(process.env.PACK_CONFIG_PATH || path.join(APP_DIR, "pack.student.json"), "utf8"),
);
export const ROUTES = PACK.routes;

export function userByEmail(email) {
  const u = PACK.users.find((x) => x.email === email);
  if (!u) throw new Error(`Unknown seed user ${email}`);
  return u;
}
// Convenience handles for the seeded principals.
export const USERS = {
  memberT1: userByEmail("member.t1@certificates.campusops.local"),
  registrarT1: userByEmail("registrar.t1@certificates.campusops.local"),
  adminT1: userByEmail("admin.t1@certificates.campusops.local"),
  memberT2: userByEmail("member.t2@certificates.campusops.local"),
  registrarT2: userByEmail("registrar.t2@certificates.campusops.local"),
};

export function route(name, id) {
  const tpl = ROUTES[name];
  if (!tpl) throw new Error(`Unknown route ${name}`);
  return id === undefined ? tpl : tpl.replace(":id", encodeURIComponent(id));
}

// ---- authoritative state readback (PostgreSQL) ----
export function psql(sql) {
  const out = execFileSync(
    "docker",
    ["compose", "-f", COMPOSE_FILE, "exec", "-T", "postgres",
      "psql", "-U", "campusops", "-d", "campusops", "-At", "-F", "|", "-c", sql],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  return out.replace(/\r/g, "").trim();
}
export function psqlRows(sql) {
  const t = psql(sql);
  return t.length === 0 ? [] : t.split("\n").map((l) => l.split("|"));
}
export function psqlScalar(sql) {
  const t = psql(sql);
  return t.split("\n")[0] ?? "";
}

// ---- HTTP ----
function setCookiesFrom(headers) {
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const raw = headers.get("set-cookie");
  return raw ? [raw] : [];
}
export async function http(method, pathOrUrl, opts = {}) {
  const url = pathOrUrl.startsWith("http") ? pathOrUrl : `${BASE_URL}${pathOrUrl}`;
  const headers = new Headers(opts.headers || {});
  if (!headers.has("accept")) headers.set("accept", "application/json");
  if (opts.cookie) headers.set("cookie", opts.cookie);
  if (opts.token) headers.set("authorization", `Bearer ${opts.token}`);
  if (opts.csrf) headers.set("x-csrf-token", opts.csrf);
  let body;
  if (opts.body !== undefined && opts.body !== null) {
    if (typeof opts.body === "string") {
      body = opts.body;
      if (!headers.has("content-type")) headers.set("content-type", opts.contentType || "application/json");
    } else {
      body = JSON.stringify(opts.body);
      if (!headers.has("content-type")) headers.set("content-type", "application/json");
    }
  }
  const timeoutMs = opts.timeoutMs || 30000;
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(url, { method, headers, body, redirect: opts.redirect || "manual", signal: AbortSignal.timeout(timeoutMs) });
      const text = await res.text();
      let json = null;
      if (text.length) { try { json = JSON.parse(text); } catch { /* non-json */ } }
      const setCookies = setCookiesFrom(res.headers);
      return { status: res.status, headers: res.headers, text, json, setCookies, url };
    } catch (e) {
      lastErr = e;
      await sleep(250); // transient socket close / proxy warmup
    }
  }
  throw lastErr;
}

// Poll an async job row until it leaves the queued/processing state (or times out).
export async function waitJob(jobId, { timeoutMs = 15000, pollMs = 400 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    const row = psql(`select status||'\u0001'||coalesce(result::text,'') from async_jobs where job_id='${String(jobId).replace(/'/g, "''")}'`);
    last = row;
    const status = row.split("\u0001")[0];
    if (status === "completed" || status === "failed" || status === "cancelled") {
      const resultText = row.slice(status.length + 1);
      let result = null; try { result = JSON.parse(resultText); } catch { /* */ }
      return { status, resultText, result };
    }
    await sleep(pollMs);
  }
  const status = last.split("\u0001")[0] || "missing";
  return { status, resultText: last.slice(status.length + 1), result: null, timedOut: true };
}

export async function login(user) {
  const u = typeof user === "string" ? userByEmail(user) : user;
  const res = await http("POST", "/auth/login", {
    body: { email: u.email, password: u.localPassword },
  });
  if (res.status !== 200 || !res.json) throw new Error(`login failed for ${u.email}: ${res.status} ${res.text}`);
  const sessionEntry = res.setCookies.find((c) => c.trim().startsWith("campusops_session="));
  const cookie = sessionEntry ? sessionEntry.split(";")[0].trim() : "";
  return {
    user: u, email: u.email, role: u.role, tenantId: u.tenantId,
    cookie, token: res.json.token, csrf: res.json.csrfToken,
  };
}

// Forge an unsigned ("alg":"none") JWT — used only to prove the local alg:none bypass.
export function forgeNoneJwt(claims) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.`;
}
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- tiny test harness ----
export class Suite {
  constructor() { this.results = []; }
  check(caseId, kind, name, pass, detail = "") {
    this.results.push({ caseId, kind, name, pass: !!pass, detail });
    const tag = pass ? "PASS" : "FAIL";
    console.log(`${tag} [${caseId}/${kind}] ${name}${detail ? ` — ${detail}` : ""}`);
    return !!pass;
  }
  pos(caseId, name, pass, detail) { return this.check(caseId, "POS", name, pass, detail); }
  neg(caseId, name, pass, detail) { return this.check(caseId, "NEG", name, pass, detail); }
  fail(caseId, name, detail) { return this.check(caseId, "ERR", name, false, detail); }
  // Run a case body in isolation so one thrown error cannot abort the whole suite.
  async guard(caseId, fn) {
    try { await fn(); }
    catch (e) { this.fail(caseId, "case raised an exception", String(e && e.message ? e.message : e)); }
  }
  summary() {
    const total = this.results.length;
    const passed = this.results.filter((r) => r.pass).length;
    const failed = this.results.filter((r) => !r.pass);
    console.log(`\n${passed}/${total} CHECKS PASSED`);
    if (failed.length) {
      console.log("FAILED:");
      for (const f of failed) console.log(`  - [${f.caseId}/${f.kind}] ${f.name}${f.detail ? ` — ${f.detail}` : ""}`);
    }
    return { total, passed, failed: failed.length };
  }
}
