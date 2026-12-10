// relative imports only: worker.ts (cron) bundles this file outside Next
import { FtpError, FtpsSession } from "./ftps.ts";
export type Env = CloudflareEnv & { SENDS?: Queue<SendMessage>; ADMIN_PASSWORD: string; GDRIVE_CLIENT_ID: string; GDRIVE_CLIENT_SECRET: string; GDRIVE_REFRESH_TOKEN: string; STORAGEBOX_URL: string; STORAGEBOX_USER: string; STORAGEBOX_PASSWORD: string; HUB_URL: string };
export type Site = { id: string; url: string; secret: string; allowed_admins: string; created_at: number; org_id: string | null; host?: string | null };
export type Org = { id: string; name: string; created_at: number; sites: number };
export type Report = { id: number; site_id: string; type: string; ok: number; data: string; created_at: number };

export const REPORT_TYPES = ["status", "scan", "backup", "update", "restore", "connector", "user", "settings", "plugin"];
// connector plugin version this hub serves at /wp-control-hub.zip; must match the plugin header (checked in hub.test.ts)
export const PLUGIN_VERSION = "0.13.11";
export type BackupScope = "both" | "db" | "files";
const enc = new TextEncoder();

// HMAC-SHA256 hex of "<ts>.<body>" — must match wpch_sign() in the plugin
export async function sign(secret: string, ts: string, body: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}.${body}`));
  return [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function verify(secret: string, ts: string, body: string, sig: string) {
  if (!/^\d+$/.test(ts) || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  return safeEqual(await sign(secret, ts, body), sig);
}

/* Dashboard login. Hub users live in D1 (role "super" manages hub users, "manager" runs the sites).
   Built-in break-glass super admin: username "admin" + the ADMIN_PASSWORD secret.
   Session = "<uid>.<expiry>.<hmac>" keyed by ADMIN_PASSWORD, so changing that secret logs everyone out;
   the user row is re-read on every request, so a deleted user is out immediately. Checked in worker.ts. */
export const SESSION_COOKIE = "wpch_session";
export const SESSION_TTL = 7 * 86_400;
export const ROOT_USERNAME = "admin";
export type Role = "super" | "manager";
// orgs: managers see only these organizations' sites; [] = all organizations (always [] for super admins)
export type HubUser = { id: string; username: string; role: Role; orgs: string[] };
const ROOT: HubUser = { id: "root", username: ROOT_USERNAME, role: "super", orgs: [] };
// user_orgs rows come back as one comma-joined column
const USER_COLS = "id, username, role, (SELECT group_concat(org_id) FROM user_orgs WHERE user_id = users.id) orgs";
const toUser = <T extends { orgs: string | null }>(r: T) => ({ ...r, orgs: r.orgs ? r.orgs.split(",") : [] });

export async function passwordOk(env: Env, pw: string) {
  // compare HMACs so timing doesn't leak the password length/prefix
  return !!env.ADMIN_PASSWORD && safeEqual(await sign(env.ADMIN_PASSWORD, "pw", pw), await sign(env.ADMIN_PASSWORD, "pw", env.ADMIN_PASSWORD));
}

const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const PBKDF2_ITER = 100_000; // Workers' WebCrypto maximum

async function pbkdf2(pw: string, salt: Uint8Array<ArrayBuffer>, iter: number) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256));
}

// "pbkdf2$<iter>$<salt hex>$<hash hex>"
export async function hashPassword(pw: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${hex(salt)}$${await pbkdf2(pw, salt, PBKDF2_ITER)}`;
}

export async function checkPassword(pw: string, stored: string) {
  const [alg, iter, salt, hash] = stored.split("$");
  if (alg !== "pbkdf2" || !hash) return false;
  return safeEqual(await pbkdf2(pw, Uint8Array.from(salt.match(/../g)!.map((h) => parseInt(h, 16))), Number(iter)), hash);
}

export async function authenticate(env: Env, username: string, pw: string): Promise<HubUser | null> {
  if (username === ROOT_USERNAME) return (await passwordOk(env, pw)) ? ROOT : null;
  const row = await env.DB.prepare(`SELECT ${USER_COLS}, pw FROM users WHERE username = ?`).bind(username).first<HubUser & { orgs: string | null; pw: string }>();
  if (!row || !(await checkPassword(pw, row.pw))) return null;
  const { id, role, orgs } = toUser(row);
  return { id, username: row.username, role, orgs };
}

export async function createSession(env: Env, uid: string, now = Date.now()) {
  const exp = String(Math.floor(now / 1000) + SESSION_TTL);
  return `${uid}.${exp}.${await sign(env.ADMIN_PASSWORD, exp, `session:${uid}`)}`;
}

export async function sessionUser(env: Env, token?: string | null): Promise<HubUser | null> {
  const [uid, exp, mac] = (token ?? "").split(".");
  if (!env.ADMIN_PASSWORD || !uid || !/^\d+$/.test(exp) || Number(exp) < Date.now() / 1000) return null;
  if (!safeEqual(await sign(env.ADMIN_PASSWORD, exp, `session:${uid}`), mac ?? "")) return null;
  if (uid === ROOT.id) return ROOT;
  const row = await env.DB.prepare(`SELECT ${USER_COLS} FROM users WHERE id = ?`).bind(uid).first<HubUser & { orgs: string | null }>();
  return row && toUser(row);
}

export async function hubUsers(env: Env) {
  const { results } = await env.DB.prepare(`SELECT ${USER_COLS}, created_at FROM users ORDER BY username`).all<HubUser & { orgs: string | null; created_at: number }>();
  return results.map(toUser);
}

// hub = this dashboard's own origin, so there's no URL to configure
export const connectionKey = (hub: string, site: Site) =>
  btoa(JSON.stringify({ hub, id: site.id, secret: site.secret }));

export async function insertReport(env: Env, siteId: string, type: string, ok: boolean, data: unknown) {
  await env.DB.prepare("INSERT INTO reports (site_id, type, ok, data, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(siteId, type, ok ? 1 : 0, JSON.stringify(data), Date.now())
    .run();
}

// The nightly run checks for updates, then installs them; the next check is a day away. So when a site reports what it
// installed, those items come off its latest successful check's list (noted in installed_since), and the pending
// counts are right at once without asking the site again. A rolled-back run installed nothing.
export async function dropInstalled(env: Env, siteId: string, report: { updated?: string[]; rolled_back?: boolean }) {
  const installed = report.rolled_back ? [] : (report.updated ?? []);
  if (!installed.length) return;
  const row = await env.DB.prepare("SELECT id, data FROM reports WHERE site_id = ? AND type = 'status' AND ok = 1 ORDER BY id DESC LIMIT 1")
    .bind(siteId).first<{ id: number; data: string }>();
  if (!row) return;
  const d = JSON.parse(row.data);
  const updates: { id: string }[] = d.updates ?? [];
  const left = updates.filter((u) => !installed.includes(u.id));
  if (left.length === updates.length) return;
  d.installed_since = [...(d.installed_since ?? []), ...updates.filter((u) => installed.includes(u.id)).map((u) => u.id)];
  d.updates = left;
  await env.DB.prepare("UPDATE reports SET data = ? WHERE id = ?").bind(JSON.stringify(d), row.id).run();
}

// A check sent with the nightly run can report a few seconds after the updates went in, with the list it made before:
// what an update report installed in the 10 minutes before this check came in comes off it too.
export async function dropRecentlyInstalled(env: Env, siteId: string, now = Date.now()) {
  const { results } = await env.DB.prepare("SELECT data FROM reports WHERE site_id = ? AND type = 'update' AND ok = 1 AND created_at > ?")
    .bind(siteId, now - 10 * 60_000).all<{ data: string }>();
  const updated = results.map((r) => JSON.parse(r.data)).filter((d) => !d.rolled_back).flatMap((d) => d.updated ?? []);
  await dropInstalled(env, siteId, { updated });
}

// Fire a job at the plugin. The plugin answers 202 and reports back to /api/report when done.
// fail: record a failure to send as this report type, with this in front (default: the command's own type)
// answers that usually pass in a minute or two: rate limits, an overloaded host, the hosting account's resource limit
// (508, CloudLinux: too many PHP processes at once, e.g. during a big backup), Cloudflare unable to reach it
export const TRANSIENT_STATUS = new Set([429, 502, 503, 504, 508, 520, 521, 522, 523, 524]);

// fail.later: called instead of recording the failure when it's likely to pass (TRANSIENT_STATUS, timeout, network
// error); returns true when the send will be tried again
export async function sendCommand(env: Env, site: Site, cmd: string, args: Record<string, unknown> = {}, timeout = 20_000,
  fail?: { type: string; prefix: string; later?: () => Promise<boolean> }) {
  const body = JSON.stringify({ cmd, args });
  const ts = String(Math.floor(Date.now() / 1000));
  try {
    const res = await fetch(`${site.url.replace(/\/+$/, "")}/?rest_route=/wpch/v1/command`, {
      method: "POST",
      // a fixed User-Agent so a host's firewall or bot protection can be told to let the hub through
      headers: { "content-type": "application/json", "user-agent": HUB_USER_AGENT, "x-wpch-ts": ts, "x-wpch-sig": await sign(site.secret, ts, body) },
      body,
      // one slow site mustn't hold up a bulk send (those run in waitUntil, which has a time budget)
      signal: AbortSignal.timeout(timeout),
    });
    const text = await res.text();
    if (!res.ok) {
      if (TRANSIENT_STATUS.has(res.status) && (await fail?.later?.())) return false;
      await failed(describeFailure(res.status, text));
      return false;
    }
    // HTTP 200 alone isn't enough: bot protection and caches answer 200 with their own page, and the job never starts
    if (!commandAccepted(text)) {
      await failed(describeIntercepted(text));
      return false;
    }
    return true;
  } catch (e) {
    if (await fail?.later?.()) return false;
    await failed(`Site unreachable: ${e instanceof Error ? e.message : e}`);
    return false;
  }
  async function failed(error: string) {
    await insertReport(env, site.id, fail?.type ?? cmd, false, { error: `${fail?.prefix ?? ""}${error}` });
  }
}

/* Backups, updates and restores run on the site in steps of under a minute (some hosts stop any request after two).
   At the end of each step the site reports "continue" and the hub sends the command that starts the next one, through
   the send queue so the site's report gets its answer at once. When the site's host turns the request away for a
   moment (rate limit, overloaded, timeout) it's queued again after STEP_RETRY_SECONDS; a step that still can't be
   started ends the job here (the site's hourly watchdog also retries it). The retries add up to under the 10 minutes
   after which the watchdog takes over. */
export const STEP_KINDS = ["backup", "update", "restore"];
export const STEP_RETRY_SECONDS = [30, 60, 120, 240];

export async function continueJob(env: Env, site: Site, d: { job?: unknown; step?: unknown; kind?: unknown }) {
  if (typeof d.job !== "string" || !Number.isInteger(d.step)) return;
  const kind = STEP_KINDS.includes(String(d.kind)) ? String(d.kind) : "backup";
  await enqueueSends(env, [{ site: site.id, steps: [{ cmd: "continue", args: { job: d.job, step: d.step }, job: "", kind, quiet: true }] }]);
}

/* ---------- Pairing: sites fetch their own key while a super admin has pairing open ----------
   The site says "I'm <url>, here's a one-time code". The hub only answers for sites already added and never connected,
   and sends the key to the address it has on file (never back to the caller), along with that code. Only the real site
   stored the code, so only the real site can accept the key. */
export const PAIRING_HOURS = 24;

export async function getSetting(env: Env, k: string) {
  return env.DB.prepare("SELECT v FROM settings WHERE k = ?").bind(k).first<string>("v");
}
export async function putSetting(env: Env, k: string, v: string) {
  await env.DB.prepare("INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(k, v).run();
}
export const pairingUntil = async (env: Env) => Number((await getSetting(env, "pairing_until")) ?? 0);

// the same site whatever the scheme, "www." or trailing slash
export function siteKey(url: string) {
  try {
    const u = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
    return u.hostname.toLowerCase().replace(/^www\./, "") + u.pathname.replace(/\/+$/, "");
  } catch {
    return "";
  }
}

const everConnected = async (env: Env, siteId: string) =>
  !!(await env.DB.prepare("SELECT 1 FROM reports WHERE site_id = ? AND type = 'status' AND ok = 1 LIMIT 1").bind(siteId).first());

// checks a pairing request; same answer for unknown and already-connected sites so callers can't probe the site list
export async function findPairable(env: Env, url: string, now = Date.now()): Promise<{ site: Site } | { status: number; message: string }> {
  if ((await pairingUntil(env)) < now) return { status: 403, message: "Pairing is closed. A super admin can open it on the hub's dashboard." };
  const key = siteKey(url);
  const site = key ? (await getSites(env)).find((s) => siteKey(s.url) === key) : undefined;
  if (!site || (await everConnected(env, site.id))) return { status: 404, message: "No unconnected site with this address in the hub. Add it there first." };
  // one key delivery per site per minute, so the endpoint can't be used to hammer a site
  const last = Number((await getSetting(env, `pair:${site.id}`)) ?? 0);
  if (now - last < 60_000) return { status: 429, message: "Pairing already in progress; try again in a minute." };
  await putSetting(env, `pair:${site.id}`, String(now));
  return { site };
}

export async function deliverKey(env: Env, hub: string, site: Site, nonce: string) {
  const body = JSON.stringify({ nonce, key: connectionKey(hub, site) });
  try {
    const res = await fetch(`${site.url.replace(/\/+$/, "")}/?rest_route=/wpch/v1/pair`, { method: "POST", headers: { "content-type": "application/json" }, body });
    if (!res.ok) throw new Error(describeFailure(res.status, await res.text()));
  } catch (e) {
    // wording keeps the site flagged "Not connected"
    await insertReport(env, site.id, "status", false, { error: `Plugin not connected: automatic pairing failed. ${e instanceof Error ? e.message : e}` });
    return;
  }
  await queue(env, site, "status", undefined, JOBS.status);
}

// plugin installed but its connection key never pasted (or no check has reached it yet); latest status report of any outcome
export const notConnected = (latestStatus?: Report) =>
  !latestStatus || (!latestStatus.ok && /plugin not connected/i.test(JSON.parse(latestStatus.data).error ?? ""));

const HINTS: Record<number, string> = {
  401: "a firewall or security plugin blocked the hub",
  403: "a firewall or security plugin blocked the hub",
  404: "the Control Hub plugin isn't installed or active on this site",
  429: "the site's host is rate-limiting requests",
  503: "the site shows a maintenance, coming-soon or “closed” page, or is overloaded",
  508: "the hosting account hit its resource limit (too many PHP processes at once)",
};

// Readable reason for a non-2xx answer: the connector's own JSON message if there is one, else a hint plus the page's visible text.
export const HUB_USER_AGENT = "WP-Control-Hub/1.0 (+connector)";

// the connector answers {"running": cmd} or {"queued": cmd}; anything else means something else answered
export function commandAccepted(body: string) {
  try {
    const j = JSON.parse(body);
    // ignored: the same signed request arrived twice and the first one is already running (connector 0.13+)
    return !!j && typeof j === "object" && (typeof j.running === "string" || typeof j.queued === "string" || typeof j.ignored === "string");
  } catch {
    return false;
  }
}

export function describeIntercepted(body: string) {
  const challenge = /location\.reload|captcha|challenge|checking your browser|just a moment|bot protection/i.test(body);
  const text = body.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
  return (challenge
    ? "The site didn't run the command: the host's bot protection answered with a challenge page instead of WordPress. Ask the host to let the hub through (path /?rest_route=/wpch/v1/, User-Agent " + HUB_USER_AGENT + ")."
    : "The site didn't run the command: something other than the connector answered (a cache, firewall or another plugin).")
    + (text ? ` (page says: “${text.slice(0, 120)}${text.length > 120 ? "…" : ""}”)` : "");
}

export function describeFailure(status: number, body: string) {
  try {
    const msg = JSON.parse(body)?.message;
    if (typeof msg === "string" && msg) return msg;
  } catch {}
  const text = body.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
  const hint = HINTS[status] ?? (status >= 500 ? "the site's server had an error" : "the site refused the request");
  return `HTTP ${status}: ${hint}${text ? ` (page says: “${text.slice(0, 120)}${text.length > 120 ? "…" : ""}”)` : ""}.`;
}

// Backups made before the Storage Box switch are in Google Drive; this token is only used to restore those.
export async function driveToken(env: Env) {
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({
      client_id: env.GDRIVE_CLIENT_ID ?? "", client_secret: env.GDRIVE_CLIENT_SECRET ?? "",
      refresh_token: env.GDRIVE_REFRESH_TOKEN ?? "", grant_type: "refresh_token",
    }),
  });
  const j = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!j.access_token) throw new Error(`Google Drive login failed: ${j.error_description ?? j.error ?? res.status}`);
  return j.access_token;
}


// update=true: plugin backs up, uploads, runs updates, health-checks, auto-rolls back on failure
// only: update ids to install (plugin file, theme slug, "core"); omitted = all pending
// scope: what to back up. Before updates the database is enough: an update's rollback puts files back from its own
// copies of the folders it replaces, and only needs the database export (connector 0.13.2+; older ones back up all)
export async function backup(env: Env, site: Site, update: boolean, only?: string[], scope: BackupScope = "both") {
  if (update && scope === "files") scope = "both";
  const name = `${host(site.url)}_${new Date().toISOString().replace(/[:.]/g, "-")}${scope === "both" ? "" : `_${scope}`}.zip`;
  // no backup → no update either; say why in Activity instead of failing silently
  if (!(await storageConfig(env))) {
    await insertReport(env, site.id, "backup", false, { error: `Backup storage isn't set up (Settings → Backup storage)${update ? " (updates skipped)" : ""}` });
    return false;
  }
  const upload = { url: `${env.HUB_URL}/api/store`, name, ...(await uploadTicket(site, name)) };
  return queue(env, site, "backup", { name, upload, update, scope, ...(only && { only }) },
    update ? "Backup & update" : scope === "db" ? "Database backup" : scope === "files" ? "Files backup" : "Backup", update ? "update" : "backup");
}

// send a command and log that it started, so pages show it running until the site reports back.
// kind = the report type that means it finished
export async function queue(env: Env, site: Site, cmd: string, args: Record<string, unknown> | undefined, job: string, kind = cmd, timeout?: number) {
  const sent = await sendCommand(env, site, cmd, args, timeout);
  if (sent) await insertReport(env, site.id, "queued", true, { job, kind });
  return sent;
}

const JOB_TIMEOUT = 30 * 60_000; // no reply by then: assume the site never ran it

const finishes = (kind: string | undefined, r: Report) =>
  !kind ? r.type !== "queued" // markers from before kinds were recorded
  : r.type === kind
    // "Backup & update" ends at the backup report when the backup failed or there was nothing to update
    || (kind === "update" && r.type === "backup" && (!r.ok || !JSON.parse(r.data).update));

export type Progress = { site_id: string; job: string; step: string; pct: number | null; updated_at: number };
const PROGRESS_FRESH = 10 * 60_000; // a site sending progress within this is still working, however long the job takes

// started jobs with no result yet, oldest first; reports in any order.
// With `progress`, a job past JOB_TIMEOUT still counts while its site keeps sending progress (big backups take hours).
export function runningJobs(reports: Report[], now: number, progress?: Map<string, Progress>) {
  const alive = (q: Report) => {
    if (now - q.created_at < JOB_TIMEOUT) return true;
    const p = progress?.get(q.site_id);
    return Boolean(p && p.updated_at > q.created_at && now - p.updated_at < PROGRESS_FRESH);
  };
  return reports
    .filter((q) => q.type === "queued" && alive(q))
    .map((q) => ({ ...q, ...(JSON.parse(q.data) as { job: string; kind?: string }) }))
    .filter((q) => !reports.some((r) => r.site_id === q.site_id && r.id > q.id && finishes(q.kind, r)))
    .sort((a, b) => a.id - b.id);
}

export async function saveProgress(env: Env, siteId: string, d: { job?: unknown; step?: unknown; pct?: unknown }, now = Date.now()) {
  const pct = typeof d.pct === "number" && Number.isFinite(d.pct) ? Math.max(0, Math.min(100, Math.round(d.pct))) : null;
  await env.DB.prepare(
    "INSERT INTO progress (site_id, job, step, pct, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(site_id) DO UPDATE SET job = excluded.job, step = excluded.step, pct = excluded.pct, updated_at = excluded.updated_at",
  ).bind(siteId, String(d.job ?? "").slice(0, 40), String(d.step ?? "").slice(0, 200), pct, now).run();
}

// For the Activity page: jobs running now, with what their site last said it was doing.
export async function activity(env: Env, now = Date.now()) {
  const [{ results: recent }, { results: progress }] = await Promise.all([
    env.DB.prepare("SELECT * FROM reports WHERE created_at > ?").bind(now - 86_400_000).all<Report>(),
    env.DB.prepare("SELECT * FROM progress WHERE updated_at > ?").bind(now - 86_400_000).all<Progress>(),
  ]);
  const bySite = new Map(progress.map((p) => [p.site_id, p]));
  const running = runningJobs(recent, now, bySite).map((j) => {
    const p = bySite.get(j.site_id);
    return { ...j, progress: p && p.updated_at >= j.created_at ? p : null };
  });
  return { running };
}

/* ---------- Activity history: how long results are kept (Settings → Activity history) ----------
   Unset = 90 days. Older results are deleted nightly, except what pages still need: each site's latest result of every
   kind (and latest success and failure), and the records of backups still on the storage, so they stay restorable. */

export const HISTORY_KEY = "history_days";
export const DEFAULT_HISTORY_DAYS = 90;

// days to keep; null = keep forever
export async function getHistoryDays(env: Env): Promise<number | null> {
  const saved = await getSetting(env, HISTORY_KEY);
  if (saved === null) return DEFAULT_HISTORY_DAYS;
  return saved === "forever" ? null : Number(saved) || DEFAULT_HISTORY_DAYS;
}

export async function pruneHistory(env: Env, now = Date.now()) {
  const days = await getHistoryDays(env);
  if (days === null) return 0;
  const res = await env.DB.prepare(
    `DELETE FROM reports WHERE created_at < ?
       AND NOT (type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL)
       AND id NOT IN (SELECT MAX(id) FROM reports GROUP BY site_id, type, ok)`,
  ).bind(now - days * 86_400_000).run();
  await env.DB.prepare("DELETE FROM progress WHERE updated_at < ?").bind(now - 7 * 86_400_000).run();
  return res.meta?.changes ?? 0;
}

export async function historyStats(env: Env) {
  return (await env.DB.prepare("SELECT COUNT(*) n, MIN(created_at) oldest FROM reports").first<{ n: number; oldest: number | null }>()) ?? { n: 0, oldest: null };
}

// Activity page filters: what kind of job, which result, how far back, which sites
export const ACTIVITY_KINDS = {
  status: { label: "Update checks", types: ["status"] },
  scan: { label: "Malware scans", types: ["scan"] },
  backup: { label: "Backups", types: ["backup"] },
  update: { label: "Updates", types: ["update"] },
  restore: { label: "Restores", types: ["restore"] },
  connector: { label: "Connector updates", types: ["connector"] },
  admin: { label: "Users, plugins & site settings", types: ["user", "settings", "plugin"] },
  queued: { label: "Jobs started", types: ["queued"] },
} as const;
export type ActivityKind = keyof typeof ACTIVITY_KINDS;
export type ActivityFilter = { siteIds?: string[]; kind?: ActivityKind; result?: "ok" | "failed"; since?: number; before?: number; limit?: number };

// newest first; one more than `limit` is fetched to tell whether older results exist
export async function activityLog(env: Env, f: ActivityFilter) {
  const where: string[] = [];
  const args: unknown[] = [];
  if (f.siteIds) {
    if (!f.siteIds.length) return { reports: [] as Report[], more: false };
    where.push(`site_id IN (${f.siteIds.map(() => "?").join(",")})`);
    args.push(...f.siteIds);
  }
  if (f.kind) {
    const types = ACTIVITY_KINDS[f.kind].types;
    where.push(`type IN (${types.map(() => "?").join(",")})`);
    args.push(...types);
  }
  if (f.result) where.push(`ok = ${f.result === "ok" ? 1 : 0}`);
  if (f.since) {
    where.push("created_at >= ?");
    args.push(f.since);
  }
  if (f.before) {
    where.push("id < ?");
    args.push(f.before);
  }
  const limit = f.limit ?? 100;
  const { results } = await env.DB.prepare(`SELECT * FROM reports${where.length ? ` WHERE ${where.join(" AND ")}` : ""} ORDER BY id DESC LIMIT ?`)
    .bind(...args, limit + 1).all<Report>();
  return { reports: results.slice(0, limit), more: results.length > limit };
}

export async function recentReports(env: Env, now: number) {
  const { results } = await env.DB.prepare("SELECT * FROM reports WHERE created_at > ?").bind(now - JOB_TIMEOUT).all<Report>();
  return results;
}

// site downloads the hub's own /wp-control-hub.zip and installs it over itself
// timeout: connectors before 0.8.1 only reply once the update is done, and LiteSpeed kills the job if the hub hangs up first
export async function updateConnector(env: Env, site: Site, timeout?: number) {
  await queue(env, site, "connector", undefined, "Connector update", "connector", timeout);
}

// add: WordPress emails the new user a set-password link, so no password passes through the hub
export const SETTINGS = { maintenance: "Maintenance mode", debug: "Debug mode", debug_log: "Debug log" } as const;
export type Setting = keyof typeof SETTINGS;

export async function siteSetting(env: Env, site: Site, setting: Setting, on: boolean) {
  await queue(env, site, "settings", { [setting]: on }, `Turning ${SETTINGS[setting].toLowerCase()} ${on ? "on" : "off"}`);
}

// deactivates and deletes the plugins (files as "folder/file.php"); connector 0.13.11+
export async function removePlugins(env: Env, site: Site, plugins: string[]) {
  await queue(env, site, "plugin", { action: "remove", plugins }, `Removing ${plugins.map((p) => p.split("/")[0]).join(", ")}`);
}

export async function userCommand(env: Env, site: Site, args: { action: "add"; login: string; email: string; role: string } | { action: "delete"; login: string }) {
  await queue(env, site, "user", args, `${args.action === "add" ? "Adding" : "Deleting"} user ${args.login}`);
}

// "0.13.11" >= "0.13.9": compared number by number
export function versionAtLeast(v: string | undefined, min: string) {
  if (!v) return false;
  const a = v.split(".").map(Number), b = min.split(".").map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  return true;
}

// a plugin file as WordPress names it ("folder/file.php"); never the connector itself
export const PLUGIN_FILE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.php$/;
export const removablePlugin = (p: string) => PLUGIN_FILE.test(p) && !p.startsWith("wp-control-hub/") && !p.includes("..");

// version the site last reported; undefined = plugin older than 0.3.0 (can't self-update, needs one manual install)
export const connectorVersion = (status?: Report) => (status?.ok ? (JSON.parse(status.data).connector as string | undefined) : undefined);

// key = Drive file id; only ids this site reported as its own backups
// the backup this site reported under this key, or null: sites can only restore their own backups
export type Volume = { first: number; last: number; size: number };

export async function siteBackup(env: Env, siteId: string, key: string) {
  const row = await env.DB.prepare("SELECT data FROM reports WHERE site_id = ? AND type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL AND json_extract(data, '$.key') = ?")
    .bind(siteId, key).first<{ data: string }>();
  return row ? (JSON.parse(row.data) as { key: string; size: number; parts?: number; volumes?: Volume[] }) : null;
}

/* ---------- Backup storage: Hetzner Storage Box over WebDAV or FTPS ----------
   Its password stays in the hub; a site gets a one-time ticket for one backup name and sends the zip here in pieces
   (Cloudflare caps a request at 100 MB). Pieces live at wpch/<site id>/<name>.p001, .p002, … Since connector 0.13 a backup
   is a series of volumes (small zips, each its own run of pieces; "volumes" in the backup report) and a restore asks for
   one volume at a time; older backups are one zip, streamed back whole.
   Backups made before the switch (key = a Google Drive file id) still restore from Drive. */
const TICKET_TTL = 12 * 3600; // zipping a big site plus uploading can take hours

export async function uploadTicket(site: Site, name: string, now = Date.now()) {
  const exp = String(Math.floor(now / 1000) + TICKET_TTL);
  return { exp, tok: await sign(site.secret, exp, `store:${site.id}:${name}`) };
}

export async function ticketOk(site: Site, name: string, exp: string, tok: string, now = Date.now()) {
  return /^\d+$/.test(exp) && Number(exp) > now / 1000 && safeEqual(await sign(site.secret, exp, `store:${site.id}:${name}`), tok);
}

// Where backups go: a WebDAV (https://…) or FTPS (ftps://host:port) address + login. Saved on the Settings page
// (D1 "storagebox"); hubs set up before that page fall back to the STORAGEBOX_URL/STORAGEBOX_USER vars and the
// STORAGEBOX_PASSWORD secret (WebDAV).
export type Protocol = "webdav" | "ftps";
export type Storage = { url: string; user: string; password: string };
export const STORAGE_KEY = "storagebox";
export const storageProtocol = (s: Pick<Storage, "url">): Protocol => (s.url.startsWith("ftps://") ? "ftps" : "webdav");

export async function storageConfig(env: Env): Promise<Storage | null> {
  const saved = await getSetting(env, STORAGE_KEY);
  const s: Storage = saved ? JSON.parse(saved) : { url: env.STORAGEBOX_URL ?? "", user: env.STORAGEBOX_USER ?? "", password: env.STORAGEBOX_PASSWORD ?? "" };
  return s.url && s.user && s.password ? s : null;
}

export const saveStorage = (env: Env, s: Storage) => putSetting(env, STORAGE_KEY, JSON.stringify(s));

// The server field as typed ("u1.your-storagebox.de", with or without a scheme or port) → the stored address; null = not usable.
// WebDAV: "https://u1.your-storagebox.de[/path]". FTPS: "ftps://u1.your-storagebox.de:21" (explicit TLS, never plain FTP).
// SFTP isn't offered: it needs an SSH client, which the hub doesn't have.
export function storageUrl(protocol: Protocol, input: string) {
  const raw = input.trim();
  if (!raw || /^sftp:/i.test(raw)) return null;
  try {
    const u = new URL(`${protocol === "ftps" ? "ftps" : "https"}://${raw.replace(/^[a-z]+:\/\//i, "")}`);
    if (!u.hostname || u.username || u.password || u.search || u.hash) return null;
    if (protocol === "webdav") return (u.origin + u.pathname).replace(/\/+$/, "");
    if (u.pathname !== "/" && u.pathname !== "") return null;
    return `ftps://${u.hostname}:${u.port || 21}`;
  } catch {
    return null;
  }
}

const ftpsLogin = (s: Storage) => {
  const u = new URL(s.url);
  return { host: u.hostname, port: Number(u.port || 21), user: s.user, password: s.password };
};

// Logs in and writes, then deletes, a tiny file in wpch/, the folder backups go to. null = works, else why not.
export async function testStorage(s: Storage) {
  const host = new URL(s.url).host;
  if (storageProtocol(s) === "ftps") {
    let ftp: FtpsSession | undefined;
    try {
      ftp = await FtpsSession.open(ftpsLogin(s));
      await ftp.mkdirs("wpch");
      await ftp.upload("wpch/.hub-test", new Blob(["ok"]).stream());
      await ftp.delete("wpch/.hub-test").catch(() => {});
      return null;
    } catch (e) {
      return e instanceof FtpError ? e.message : `Can't reach ${host} over FTPS: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      await ftp?.close();
    }
  }
  const opts = (method: string, body?: string) => ({ method, headers: sbAuth(s), body, signal: AbortSignal.timeout(15_000) });
  try {
    await fetch(sbUrl(s, "wpch/"), opts("MKCOL")); // 201 made, 405 already there
    const res = await fetch(sbUrl(s, "wpch/.hub-test"), opts("PUT", "ok"));
    if (res.status === 401 || res.status === 403) return `The Storage Box refused the login (HTTP ${res.status}): check the username and password, and that WebDAV is turned on for this box.`;
    if (!res.ok) return `The Storage Box refused a test file: HTTP ${res.status}.`;
    await fetch(sbUrl(s, "wpch/.hub-test"), opts("DELETE")).catch(() => {});
    return null;
  } catch (e) {
    return `Can't reach ${host}: ${e instanceof Error ? e.message : String(e)}`;
  }
}

const sbAuth = (s: Storage) => ({ authorization: `Basic ${btoa(`${s.user}:${s.password}`)}` });
const sbUrl = (s: Storage, path: string) => `${s.url.replace(/\/+$/, "")}/${path}`;
export const backupPart = (siteId: string, name: string, part: number) => `wpch/${siteId}/${name}.p${String(part).padStart(3, "0")}`;

export async function storePart(env: Env, siteId: string, name: string, part: number, body: ReadableStream, length: number | null) {
  const s = await storageConfig(env);
  if (!s) throw new Error("Backup storage isn't set up (Settings → Backup storage)");
  if (storageProtocol(s) === "ftps") {
    const ftp = await FtpsSession.open(ftpsLogin(s));
    try {
      await ftp.mkdirs(`wpch/${siteId}`);
      await ftp.upload(backupPart(siteId, name, part), body);
    } catch (e) {
      throw new Error(`Backup storage refused piece ${part}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      await ftp.close();
    }
    return;
  }
  // 405 = folder already there
  for (const dir of ["wpch/", `wpch/${siteId}/`]) await fetch(sbUrl(s, dir), { method: "MKCOL", headers: sbAuth(s) });
  let stream = body;
  if (length !== null) { // WebDAV wants a length; keep streaming instead of buffering up to 100 MB
    const fixed = new FixedLengthStream(length);
    body.pipeTo(fixed.writable).catch(() => {});
    stream = fixed.readable;
  }
  const res = await fetch(sbUrl(s, backupPart(siteId, name, part)), { method: "PUT", headers: sbAuth(s), body: stream });
  if (!res.ok) throw new Error(`Backup storage refused piece ${part}: HTTP ${res.status}`);
}

// pieces first…last of a backup joined into one stream (a volume, or a whole backup from before volumes)
export function readBackup(s: Storage, siteId: string, name: string, first: number, last: number) {
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  (async () => {
    if (storageProtocol(s) === "ftps") {
      const ftp = await FtpsSession.open(ftpsLogin(s));
      try {
        for (let i = first; i <= last; i++) await ftp.download(backupPart(siteId, name, i), writable);
      } finally {
        await ftp.close();
      }
    } else {
      for (let i = first; i <= last; i++) {
        const res = await fetch(sbUrl(s, backupPart(siteId, name, i)), { headers: sbAuth(s) });
        if (!res.ok || !res.body) throw new Error(`Backup storage: piece ${i} HTTP ${res.status}`);
        await res.body.pipeTo(writable, { preventClose: true });
      }
    }
    await writable.close();
  })().catch((e) => writable.abort(e));
  return readable;
}

// Site → hub during a restore (GET /api/backup?file=<key>[&vol=<n>], signed like /api/report with the key as the body):
// the site's own backup, from the Storage Box ("sb:<name>"; one volume, or the whole zip of an older backup) or Google
// Drive (older still). worker.ts answers this before Next:
// Next/OpenNext read a streamed body faster than the site downloads it and the worker ran out of memory (128 MB) a third
// of the way into a 511 MB backup, ending the download early as if it were complete.
export async function backupDownload(env: Env, req: Request) {
  const file = new URL(req.url).searchParams.get("file") ?? "";
  const site = await getSite(env, req.headers.get("x-wpch-site") ?? "");
  if (!site || !file || !(await verify(site.secret, req.headers.get("x-wpch-ts") ?? "", file, req.headers.get("x-wpch-sig") ?? ""))) {
    return new Response("Unauthorized", { status: 401 });
  }
  const backup = await siteBackup(env, site.id, file);
  if (!backup) return new Response("Not found", { status: 404 });
  if (file.startsWith("sb:")) {
    const storage = await storageConfig(env);
    if (!storage) return new Response("Backup storage isn't set up (Settings → Backup storage)", { status: 503 });
    const vol = new URL(req.url).searchParams.get("vol");
    let range = { first: 1, last: backup.parts ?? 1, size: backup.size };
    if (vol !== null) {
      const v = backup.volumes?.[Number(vol)];
      if (!v || !/^\d+$/.test(vol)) return new Response("No such volume", { status: 404 });
      range = v;
    } else if (backup.volumes && backup.volumes.length > 1) {
      return new Response("This backup is in volumes: update the connector to restore it", { status: 409 });
    }
    let body = readBackup(storage, site.id, file.slice(3), range.first, range.last);
    // a real Content-Length, so a download cut short is an error on the site instead of a broken zip
    if (typeof FixedLengthStream !== "undefined" && range.size > 0) {
      const fixed = new FixedLengthStream(range.size);
      body.pipeTo(fixed.writable).catch(() => {});
      body = fixed.readable;
    }
    return new Response(body, { headers: { "content-type": "application/zip" } });
  }
  const res = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(file)}?alt=media&supportsAllDrives=true`, {
    headers: { authorization: `Bearer ${await driveToken(env)}` },
  });
  if (!res.ok) return new Response(`Google Drive: HTTP ${res.status}`, { status: 502 });
  const headers = new Headers({ "content-type": "application/zip" });
  const len = res.headers.get("content-length");
  if (len) headers.set("content-length", len);
  return new Response(res.body, { headers });
}

export async function restore(env: Env, site: Site, key: string) {
  const backup = await siteBackup(env, site.id, key);
  if (!backup) throw new Error("Backup does not belong to this site");
  return queue(env, site, "restore", { key, ...(backup.volumes && { volumes: backup.volumes.length }) }, "Restore");
}

// Settings → Control Hub on the site asks for these (signed like /api/report): its backup list, a backup now, a restore.
// One heavy job at a time, like the dashboard; the site's own lock is the second line of defence.
export type SiteAction = { action: "list" } | { action: "backup"; scope?: BackupScope } | { action: "restore"; key: string };

export async function siteAction(env: Env, site: Site, req: SiteAction, now = Date.now()): Promise<{ status: number; body: Record<string, unknown> }> {
  if (req.action === "list") {
    const backups = (await siteBackups(env, site.id)).map((b) => ({ key: b.key, name: b.name ?? b.key, size: b.size, scope: b.scope ?? "both", update: Boolean(b.update), created_at: b.created_at }));
    return { status: 200, body: { backups } };
  }
  if (req.action !== "backup" && req.action !== "restore") return { status: 400, body: { error: "Unknown action" } };
  const busy = runningJobs(await recentReports(env, now), now).find((j) => j.site_id === site.id && ["backup", "update", "restore"].includes(j.kind ?? ""));
  if (busy) return { status: 409, body: { error: `${busy.job} is still running for this site; try again when it has finished.` } };
  if (req.action === "backup") {
    const scope: BackupScope = req.scope === "db" || req.scope === "files" ? req.scope : "both";
    if (!(await storageConfig(env))) return { status: 503, body: { error: "The hub has no backup storage set up yet." } };
    if (!(await backup(env, site, false, undefined, scope))) return { status: 502, body: { error: "The hub couldn't reach this site to start the backup; see the site's Activity on the hub." } };
    return { status: 202, body: { started: "backup", scope } };
  }
  if (typeof req.key !== "string" || !(await siteBackup(env, site.id, req.key))) return { status: 404, body: { error: "That backup isn't one of this site's." } };
  if (!(await restore(env, site, req.key))) return { status: 502, body: { error: "The hub couldn't reach this site to start the restore; see the site's Activity on the hub." } };
  return { status: 202, body: { started: "restore" } };
}

const host = (url: string) => url.replace(/^https?:\/\//, "").replace(/\/+$/, "");

export const JOBS = { status: "Checking for updates", scan: "Malware scan" } as const;

/* ---------- Schedule: what runs when, set under Settings → Schedule ----------
   The cron fires every 30 minutes (wrangler.jsonc); each tick works out the hour in the chosen time zone and runs
   what's due. Half-hour ticks so zones like Asia/Colombo (UTC+5:30) start on their own hour. */

export type Every = 1 | 2 | 7; // days; 7 = weekly on `day`
export type Schedule = {
  tz: string;
  hour: number; // 0–23, local start time for backups and scans
  checks: 1 | 3 | 6 | 12 | 24; // hours between update checks (24 = at the start time)
  backup: "update" | "backup" | "off"; // back up & install updates / back up only / nothing
  backupEvery: Every;
  scan: Every | 0; // 0 = off
  day: number; // 0 = Sunday … 6 = Saturday, for weekly runs
};
export const SCHEDULE_KEY = "schedule";
// what the hub did before this setting existed
export const DEFAULT_SCHEDULE: Schedule = { tz: "UTC", hour: 2, checks: 24, backup: "update", backupEvery: 1, scan: 2, day: 0 };

export async function getSchedule(env: Env): Promise<Schedule> {
  const saved = await getSetting(env, SCHEDULE_KEY);
  return saved ? { ...DEFAULT_SCHEDULE, ...(JSON.parse(saved) as Partial<Schedule>) } : DEFAULT_SCHEDULE;
}

export function validTimeZone(tz: string) {
  try {
    new Intl.DateTimeFormat("en", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

// the local date and time of an instant in `tz`; dayNo counts local days, so "every 2 days" flips at local midnight
export function localTime(tz: string, at: number) {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", weekday: "short" })
      .formatToParts(at).map((p) => [p.type, p.value]),
  );
  const [y, m, d] = [Number(parts.year), Number(parts.month), Number(parts.day)];
  return { hour: Number(parts.hour) % 24, minute: Number(parts.minute), weekday: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].indexOf(parts.weekday), dayNo: Date.UTC(y, m - 1, d) / 86_400_000, y, m, d };
}

const onDay = (every: Every, day: number, t: ReturnType<typeof localTime>) => (every === 7 ? t.weekday === day : t.dayNo % every === 0);

// which jobs a tick at `at` starts; only the tick in the first half of the hour counts
export function dueJobs(s: Schedule, at: number) {
  const t = localTime(s.tz, at);
  const none = { check: false, backup: false, scan: false, prune: false };
  if (t.minute >= 30) return none;
  const start = t.hour === s.hour;
  return {
    check: (t.hour - s.hour + 24) % s.checks === 0,
    backup: start && s.backup !== "off" && onDay(s.backupEvery, s.day, t),
    scan: start && s.scan !== 0 && onDay(s.scan, s.day, t),
    // an hour before the backups, so the space is free before new ones arrive
    prune: t.hour === (s.hour + 23) % 24,
  };
}

// when `job` next starts after `from` (for the settings page); null = never
export function nextRun(s: Schedule, job: "check" | "backup" | "scan", from: number) {
  const first = Math.ceil(from / 1_800_000) * 1_800_000;
  for (let at = first; at < from + 15 * 86_400_000; at += 1_800_000) if (dueJobs(s, at)[job]) return at;
  return null;
}

export async function runScheduled(env: Env, at = Date.now()) {
  const s = await getSchedule(env);
  const due = dueJobs(s, at);
  if (due.prune) {
    await pruneBackups(env, at).catch((e) => console.error("prune", e));
    await pruneHistory(env, at).catch((e) => console.error("history", e));
  }
  if (!due.check && !due.backup && !due.scan) return;
  const { results: sites } = await env.DB.prepare("SELECT id FROM sites").all<{ id: string }>();
  const [plan, lastFull] = due.backup ? await Promise.all([getBackupPlan(env), lastFullBackups(env)]) : [DEFAULT_PLAN, new Map<string, number>()];
  await enqueueSends(env, sites.map((site) => ({ site: site.id, steps: [
    ...(due.check ? [{ cmd: "status", job: JOBS.status }] : []),
    ...(due.backup ? [{ backup: true as const, update: s.backup === "update", scope: scheduledScope(plan, s.tz, at, lastFull.get(site.id)) }] : []),
    ...(due.scan ? [{ cmd: "scan", job: JOBS.scan }] : []),
  ] })));
}

/* ---------- Backup plan: what the scheduled backups contain ----------
   Daily backups hold the database only (small; plenty to undo a bad update, see backup()), and once a month a site
   gets a full backup (database + files). A site with no full backup on the box gets one at the next run, whatever the
   day: that first one is kept forever by retention. A run missed on the month's day catches up at the next run. */
export type BackupPlan = { daily: "db" | "both"; monthly: boolean; monthDay: number };
export const PLAN_KEY = "backup_plan";
export const DEFAULT_PLAN: BackupPlan = { daily: "db", monthly: true, monthDay: 1 };

export async function getBackupPlan(env: Env): Promise<BackupPlan> {
  const saved = await getSetting(env, PLAN_KEY);
  const p = saved ? (JSON.parse(saved) as Partial<BackupPlan>) : {};
  return {
    daily: p.daily === "both" ? "both" : "db",
    monthly: p.monthly ?? DEFAULT_PLAN.monthly,
    monthDay: Number.isInteger(p.monthDay) && p.monthDay! >= 1 && p.monthDay! <= 28 ? p.monthDay! : DEFAULT_PLAN.monthDay,
  };
}

// each site's newest full backup still on the storage, in volumes (connector 0.12+). Older single-zip full backups
// don't count: a site with only those gets a full backup at the next run, and that one becomes its initial backup.
export async function lastFullBackups(env: Env) {
  const { results } = await env.DB.prepare(
    "SELECT site_id, max(created_at) t FROM reports WHERE type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL AND json_extract(data, '$.key') LIKE 'sb:%' AND coalesce(json_extract(data, '$.scope'), 'both') = 'both' AND json_type(data, '$.volumes') = 'array' GROUP BY site_id",
  ).all<{ site_id: string; t: number }>();
  return new Map(results.map((r) => [r.site_id, r.t]));
}

// connected sites with no full backup in volumes yet: what "Make their initial full backups" starts
export async function sitesWithoutFullBackup(env: Env) {
  const [sites, latest, full] = await Promise.all([getSites(env), latestReports(env), lastFullBackups(env)]);
  return sites.filter((s) => !full.has(s.id) && !notConnected(latest.get(`${s.id}:status`)));
}

// what a scheduled backup at `at` holds for a site whose newest full backup is from `lastFull` (dates in the schedule's zone)
export function scheduledScope(p: BackupPlan, tz: string, at: number, lastFull?: number): BackupScope {
  if (!lastFull || p.daily === "both") return "both";
  if (!p.monthly) return "db";
  const t = localTime(tz, at), f = localTime(tz, lastFull);
  // the month's day most recently reached: this month's, or last month's while it hasn't come yet
  const [y, m] = t.d >= p.monthDay ? [t.y, t.m] : t.m === 1 ? [t.y - 1, 12] : [t.y, t.m - 1];
  return f.y * 10_000 + f.m * 100 + f.d < y * 10_000 + m * 100 + p.monthDay ? "both" : "db";
}

/* ---------- Sending to many sites ----------
   A Worker invocation has at most 6 connections open at once; the rest wait in line with their timeout already running,
   and a dashboard button's background work is cut off ~30 s after the page answers. Sending to 72 sites at once, half
   "timed out" without ever being sent. So bulk sends and the schedule put one message per site on a Cloudflare Queue
   (wrangler.jsonc "queues"); worker.ts takes them 5 at a time, each batch in its own invocation with its own time limit. */
// quiet: no "started" marker (the next step of a job that is already showing as running)
export type Step = { cmd: string; args?: Record<string, unknown>; job: string; kind?: string; timeout?: number; quiet?: boolean; tries?: number } | { backup: true; update: boolean; scope?: BackupScope };
export type SendMessage = { site: string; steps: Step[] };
export const SEND_BATCH = 5; // under the 6-connection limit; also wrangler.jsonc max_batch_size

// runs fn over items with at most `limit` running at once
export async function inPool<T>(items: readonly T[], limit: number, fn: (item: T) => Promise<unknown>) {
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const item = items[next++];
      await fn(item).catch((e) => console.error("send", e));
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
}

// one site's steps, in order (a site's status check before its backup, as before)
export async function runSend(env: Env, m: SendMessage) {
  const site = await getSite(env, m.site);
  if (!site) return; // removed since it was queued
  for (const step of m.steps) {
    if ("backup" in step) await backup(env, site, step.update, undefined, step.scope);
    else if (step.quiet) {
      const tries = step.tries ?? 0, delaySeconds = STEP_RETRY_SECONDS[tries];
      const later = env.SENDS && delaySeconds
        ? async () => (await env.SENDS!.send({ site: m.site, steps: [{ ...step, tries: tries + 1 }] }, { delaySeconds }), true)
        : undefined;
      await sendCommand(env, site, step.cmd, step.args, step.timeout, { type: step.kind ?? step.cmd, prefix: "Couldn't start the next step: ", later });
    }
    else await queue(env, site, step.cmd, step.args, step.job, step.kind, step.timeout);
  }
}

// hands the sends to the queue; without one (next dev, tests) sends them here, 5 at a time
export async function enqueueSends(env: Env, messages: SendMessage[]) {
  if (!messages.length) return;
  if (env.SENDS) {
    for (let i = 0; i < messages.length; i += 100) await env.SENDS.sendBatch(messages.slice(i, i + 100).map((body) => ({ body })));
    return;
  }
  await inPool(messages, SEND_BATCH, (m) => runSend(env, m));
}

/* ---------- Retention: which backups to delete from the storage ----------
   Per site: the first full backup forever (initial: the first in volumes, the format the stepped backups make and
   restore piece by piece; a site that only has older single-zip ones keeps its first of those until it has one), the full backup of each of the last `months` calendar months
   (0 = every month, forever; the month's first full backup, UTC), and every other backup (the daily database
   backups, extra full ones) for `days` days. A site's newest backup and newest full backup are always kept, even if
   the site stopped backing up. Without a saved rule nothing is deleted. */

export type Retention = { days: number; months: number; initial: boolean };
export const RETENTION_KEY = "retention";
export const DEFAULT_RETENTION: Retention = { days: 30, months: 12, initial: true };

export async function getRetention(env: Env): Promise<Retention | null> {
  const saved = await getSetting(env, RETENTION_KEY);
  const r = saved ? (JSON.parse(saved) as Partial<Retention>) : null;
  if (!r || !(Number(r.days) >= 1)) return null; // anything else: keep everything
  return { days: Number(r.days), months: Number.isInteger(r.months) ? Number(r.months) : DEFAULT_RETENTION.months, initial: r.initial ?? true };
}

type StoredBackup = { id: number; site_id: string; created_at: number; key: string; name: string; parts: number; size?: number; scope?: string | null; volumes?: boolean };

// one site's backups, newest first → the ones to delete (scope missing = a full backup from before scopes)
export function expiredBackups<T extends { created_at: number; scope?: string | null; volumes?: boolean }>(backups: T[], r: Retention, now: number): T[] {
  if (!backups.length) return [];
  const fulls = backups.filter((b) => (b.scope ?? "both") === "both");
  const keep = new Set<T>([backups[0]]);
  if (fulls.length) {
    keep.add(fulls[0]);
    const current = fulls.filter((b) => b.volumes);
    if (r.initial) keep.add((current.length ? current : fulls)[(current.length ? current : fulls).length - 1]);
  }
  const month = (t: number) => new Date(t).getUTCFullYear() * 12 + new Date(t).getUTCMonth();
  const seen = new Set<number>();
  for (const b of [...fulls].reverse()) {
    const m = month(b.created_at);
    if (seen.has(m)) continue;
    seen.add(m);
    if (!r.months || month(now) - m < r.months) keep.add(b);
  }
  return backups.filter((b) => !keep.has(b) && now - b.created_at >= r.days * 86_400_000);
}

async function deleteStored(s: Storage, items: StoredBackup[], deleted: (b: StoredBackup) => Promise<void>) {
  const ftp = storageProtocol(s) === "ftps" ? await FtpsSession.open(ftpsLogin(s)) : null;
  try {
    for (const b of items) {
      try {
        for (let i = 1; i <= b.parts; i++) {
          const path = backupPart(b.site_id, b.name, i);
          if (ftp) await ftp.delete(path).catch((e) => { if (!(e instanceof FtpError && e.code === 550)) throw e; }); // 550: already gone
          else {
            const res = await fetch(sbUrl(s, path), { method: "DELETE", headers: sbAuth(s) });
            if (!res.ok && res.status !== 404) throw new Error(`HTTP ${res.status}`);
          }
        }
        await deleted(b);
      } catch (e) {
        console.error(`prune ${b.name}`, e); // left listed; tried again next time
      }
    }
  } finally {
    await ftp?.close();
  }
}

/* Storage Box space. FTPS only reports free bytes (AVBL); WebDAV may report free and used (RFC 4331 quota properties).
   Neither says the box's size, so the admin picks the plan on Settings ("storagebox_size", bytes); used = size − free.
   The reading is cached for 10 minutes ("storagebox_space") so opening Settings doesn't log in every time. */
export const BOX_SIZE_KEY = "storagebox_size";
const SPACE_KEY = "storagebox_space";
export const BOX_SIZES = [1e12, 5e12, 10e12, 20e12]; // Hetzner BX11, BX21, BX31, BX41
export type BoxSpace = { free: number | null; used: number | null; at: number; error?: string };

export async function readSpace(s: Storage): Promise<{ free: number | null; used: number | null }> {
  if (storageProtocol(s) === "ftps") {
    const ftp = await FtpsSession.open(ftpsLogin(s));
    try {
      return { free: await ftp.available(), used: null };
    } finally {
      await ftp.close();
    }
  }
  const res = await fetch(`${s.url.replace(/\/+$/, "")}/`, {
    method: "PROPFIND",
    headers: { ...sbAuth(s), depth: "0", "content-type": "application/xml" },
    body: '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:quota-available-bytes/><d:quota-used-bytes/></d:prop></d:propfind>',
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const xml = await res.text();
  const prop = (name: string) => {
    const v = xml.match(new RegExp(`<(?:\\w+:)?${name}[^>]*>\\s*(\\d+)\\s*<`))?.[1];
    return v === undefined ? null : Number(v);
  };
  return { free: prop("quota-available-bytes"), used: prop("quota-used-bytes") };
}

export async function boxSpace(env: Env, s: Storage, now = Date.now(), maxAge = 10 * 60_000): Promise<BoxSpace> {
  const cached = await getSetting(env, SPACE_KEY);
  const last = cached ? (JSON.parse(cached) as BoxSpace & { url?: string }) : null;
  if (last && last.url === s.url && now - last.at < maxAge) return last;
  let space: BoxSpace;
  try {
    space = { ...(await readSpace(s)), at: now };
  } catch (e) {
    // keep showing the last good numbers, marked with why they're old
    const error = e instanceof Error ? e.message : String(e);
    return last && last.url === s.url ? { ...last, error } : { free: null, used: null, at: now, error };
  }
  await putSetting(env, SPACE_KEY, JSON.stringify({ ...space, url: s.url }));
  return space;
}

export async function getBoxSize(env: Env) {
  const n = Number(await getSetting(env, BOX_SIZE_KEY));
  return n > 0 ? n : null;
}

// total, used and free from what the box reported plus the picked size; null where unknown
export function spaceSummary(space: Pick<BoxSpace, "free" | "used">, size: number | null) {
  const { free } = space;
  const total = size ?? (space.used !== null && free !== null ? space.used + free : null);
  const used = space.used ?? (total !== null && free !== null ? Math.max(0, total - free) : null);
  const pct = total && used !== null ? Math.min(100, Math.round((used / total) * 100)) : null;
  return { total, used, free, pct, low: free !== null && total !== null && free < total * 0.1 };
}

// what the storage holds now, and what the retention rule `r` would delete at the next clean-up
export async function storedBackupStats(env: Env, r: Retention | null, now = Date.now()) {
  const { results } = await env.DB.prepare(
    "SELECT site_id, created_at, json_extract(data, '$.size') size, json_extract(data, '$.scope') scope FROM reports WHERE type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL AND json_extract(data, '$.key') LIKE 'sb:%' ORDER BY id DESC",
  ).all<{ site_id: string; created_at: number; size: number; scope: string | null }>();
  const bySite = new Map<string, typeof results>();
  for (const row of results) bySite.set(row.site_id, [...(bySite.get(row.site_id) ?? []), row]);
  const expired = r ? [...bySite.values()].flatMap((list) => expiredBackups(list, r, now)) : [];
  const sum = (l: typeof results) => l.reduce((t, b) => t + (Number(b.size) || 0), 0);
  return { count: results.length, size: sum(results), sites: bySite.size, expired: expired.length, expiredSize: sum(expired) };
}

// deletes expired backups of every site from the storage and hides them from the lists; returns how many went
// every backup still on the Storage Box, per site, newest first; plus the sites a restore may be reading from right now
async function storedBySite(env: Env, now: number) {
  const { results } = await env.DB.prepare(
    "SELECT id, site_id, data, created_at FROM reports WHERE type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL AND json_extract(data, '$.key') LIKE 'sb:%' ORDER BY id DESC",
  ).all<{ id: number; site_id: string; data: string; created_at: number }>();
  const restoring = new Set(runningJobs(await recentReports(env, now), now).filter((j) => j.kind === "restore").map((j) => j.site_id));
  const bySite = new Map<string, StoredBackup[]>();
  for (const row of results) {
    const d = JSON.parse(row.data) as { key: string; parts?: number; size?: number; scope?: string; volumes?: unknown[] };
    const list = bySite.get(row.site_id) ?? [];
    list.push({ id: row.id, site_id: row.site_id, created_at: row.created_at, key: d.key, name: d.key.slice(3), parts: d.parts ?? 1, size: Number(d.size) || 0, scope: d.scope ?? null, volumes: Array.isArray(d.volumes) });
    bySite.set(row.site_id, list);
  }
  return { bySite, restoring };
}

// deletes the pieces from the storage, then hides each backup from the lists; returns how many went and their size
// error: the storage couldn't be reached at all (the ones already deleted still count)
async function deleteBackups(env: Env, s: Storage, items: StoredBackup[], now: number) {
  let n = 0, size = 0, error: string | undefined;
  if (items.length) {
    try {
      await deleteStored(s, items, async (b) => {
        await env.DB.prepare("UPDATE reports SET data = json_set(data, '$.deleted', ?) WHERE id = ?").bind(now, b.id).run();
        n++;
        size += b.size ?? 0;
      });
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
      console.error("delete backups", e);
    }
  }
  return { n, size, error };
}

export async function pruneBackups(env: Env, now = Date.now()) {
  const [r, s] = await Promise.all([getRetention(env), storageConfig(env)]);
  if (!r || !s) return 0;
  // a restore may be reading an old backup right now: leave that site for the next run
  const { bySite, restoring } = await storedBySite(env, now);
  const expired = [...bySite].filter(([site]) => !restoring.has(site)).flatMap(([, list]) => expiredBackups(list, r, now));
  return (await deleteBackups(env, s, expired, now)).n;
}

/* Settings → Delete backups: every backup made in [from, to) (ms, UTC), of all sites. A site's newest backup is always
   kept, like retention does, so no site is left without one; sites being restored right now are skipped. */
export async function backupsBetween(env: Env, from: number, to: number, now = Date.now()) {
  const { bySite, restoring } = await storedBySite(env, now);
  const matching: StoredBackup[] = [];
  let keptNewest = 0, skippedRestoring = 0;
  for (const [site, list] of bySite) {
    const inRange = list.filter((b) => b.created_at >= from && b.created_at < to);
    if (!inRange.length) continue;
    if (restoring.has(site)) { skippedRestoring += inRange.length; continue; }
    const deletable = inRange.filter((b) => b !== list[0]);
    keptNewest += inRange.length - deletable.length;
    matching.push(...deletable);
  }
  matching.sort((a, b) => b.created_at - a.created_at);
  return { backups: matching, size: matching.reduce((t, b) => t + (b.size ?? 0), 0), sites: new Set(matching.map((b) => b.site_id)).size, keptNewest, skippedRestoring };
}

export async function deleteBackupsBetween(env: Env, from: number, to: number, now = Date.now()) {
  const s = await storageConfig(env);
  if (!s) throw new Error("Backup storage isn't set up (Settings → Backup storage)");
  const { backups } = await backupsBetween(env, from, to, now);
  const done = await deleteBackups(env, s, backups, now);
  return { ...done, failed: backups.length - done.n };
}

/* Settings → Delete backups → old single-zip backups: full backups from before volumes (connector < 0.12) of sites
   that now have a full backup in volumes. A site without one keeps them, a site's newest backup always stays, and
   sites being restored right now are skipped. */
export function oldFormatOf<T extends { scope?: string | null; volumes?: boolean }>(list: T[]): T[] {
  if (!list.some((b) => b.volumes && (b.scope ?? "both") === "both")) return [];
  return list.filter((b, i) => i > 0 && !b.volumes);
}

export async function oldFormatBackups(env: Env, now = Date.now()) {
  const { bySite, restoring } = await storedBySite(env, now);
  const backups = [...bySite].filter(([site]) => !restoring.has(site)).flatMap(([, list]) => oldFormatOf(list));
  return { backups, size: backups.reduce((t, b) => t + (b.size ?? 0), 0), sites: new Set(backups.map((b) => b.site_id)).size };
}

export async function deleteOldFormatBackups(env: Env, now = Date.now()) {
  const s = await storageConfig(env);
  if (!s) throw new Error("Backup storage isn't set up (Settings → Backup storage)");
  const { backups } = await oldFormatBackups(env, now);
  const done = await deleteBackups(env, s, backups, now);
  return { ...done, failed: backups.length - done.n };
}

// "2026-11" → that month; "2026-11-03".."2026-11-20" → those days, both included. UTC. null = not a valid choice.
export function deleteRange(f: { mode?: string; month?: string; from?: string; to?: string }) {
  const day = (v?: string) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) ? Date.parse(`${v}T00:00:00Z`) : null);
  if (f.mode === "month") {
    const m = f.month?.match(/^(\d{4})-(\d{2})$/);
    if (!m || Number(m[2]) < 1 || Number(m[2]) > 12) return null;
    return { from: Date.UTC(Number(m[1]), Number(m[2]) - 1, 1), to: Date.UTC(Number(m[1]), Number(m[2]), 1) };
  }
  const from = day(f.from), to = day(f.to);
  if (from === null || to === null || to < from) return null;
  return { from, to: to + 86_400_000 };
}

// The one access rule for sites: super admins and unrestricted managers see all, the rest only their organizations'.
export const canSee = (user: HubUser | null, site: Pick<Site, "org_id">) =>
  !!user && (user.role === "super" || user.orgs.length === 0 || (!!site.org_id && user.orgs.includes(site.org_id)));
export const isRestricted = (user: HubUser | null) => user?.role === "manager" && user.orgs.length > 0;

export async function getOrgs(env: Env) {
  const { results } = await env.DB.prepare(
    "SELECT o.*, (SELECT COUNT(*) FROM sites s WHERE s.org_id = o.id) sites FROM orgs o ORDER BY o.name COLLATE NOCASE",
  ).all<Org>();
  return results;
}

export async function getSites(env: Env) {
  const { results } = await env.DB.prepare("SELECT * FROM sites ORDER BY url").all<Site>();
  return results;
}

export async function getSite(env: Env, id: string) {
  return env.DB.prepare("SELECT * FROM sites WHERE id = ?").bind(id).first<Site>();
}

// latest report of each type, keyed "<site_id>:<type>"
export async function latestReports(env: Env) {
  const { results } = await env.DB.prepare(
    `SELECT r.* FROM reports r JOIN (SELECT MAX(id) id FROM reports GROUP BY site_id, type) l ON r.id = l.id`,
  ).all<Report>();
  return new Map(results.map((r) => [`${r.site_id}:${r.type}`, r]));
}

export async function siteReports(env: Env, siteId: string, limit = 50) {
  const { results } = await env.DB.prepare("SELECT * FROM reports WHERE site_id = ? ORDER BY id DESC LIMIT ?")
    .bind(siteId, limit)
    .all<Report>();
  return results;
}

// shortcut: capped at 2000 rows; a daily cron makes ~5 rows/day, so 90 days fits easily
export async function siteReportsSince(env: Env, siteId: string, since: number) {
  const { results } = await env.DB.prepare("SELECT * FROM reports WHERE site_id = ? AND created_at >= ? ORDER BY id DESC LIMIT 2000")
    .bind(siteId, since)
    .all<Report>();
  return results;
}

export async function siteBackups(env: Env, siteId: string) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM reports WHERE site_id = ? AND type = 'backup' AND ok = 1 AND json_extract(data, '$.deleted') IS NULL ORDER BY id DESC LIMIT 60",
  )
    .bind(siteId)
    .all<Report>();
  return results.map((r) => ({ ...r, ...(JSON.parse(r.data) as { key: string; name?: string; size: number; update?: boolean; scope?: BackupScope }) }));
}

type Admin = { login: string; email: string };

// "few admin accounts only, otherwise mention"
export function adminIssues(site: Site, status: Report | undefined, maxAdmins: number) {
  if (!status?.ok) return [];
  const admins: Admin[] = JSON.parse(status.data).admins ?? [];
  const allowed = site.allowed_admins.split(",").map((s) => s.trim()).filter(Boolean);
  const issues: string[] = [];
  if (admins.length > maxAdmins) issues.push(`${admins.length} admins (max ${maxAdmins})`);
  for (const a of admins) if (allowed.length && !allowed.includes(a.login)) issues.push(`Unexpected admin: ${a.login} <${a.email}>`);
  return issues;
}

// "elementor-pro/elementor-pro.php" → "Elementor Pro", "core" → "WordPress core"
// Why each update didn't stick on its most recent attempt (reports newest first). A later success clears it.
export function updateFailures(reports: Report[]) {
  const seen = new Set<string>();
  const out = new Map<string, { reason: string; at: number }>();
  for (const r of reports) {
    if (r.type !== "update" || !r.ok) continue; // a crashed run has no per-update detail
    const d = JSON.parse(r.data);
    for (const id of d.failed ?? []) if (!seen.has(id)) { seen.add(id); out.set(id, { reason: d.errors?.[id] || "No reason recorded", at: r.created_at }); }
    for (const id of d.updated ?? []) if (!seen.has(id)) { seen.add(id); if (d.rolled_back) out.set(id, { reason: `Installed, then undone because ${d.reason}`, at: r.created_at }); }
  }
  return out;
}

export const updateName = (id: string) =>
  id === "core" ? "WordPress core" : id.split("/")[0].split(/[-_]/).map((w) => w && w[0].toUpperCase() + w.slice(1)).join(" ");

// Client report numbers for one site over a period (reports newest first, as siteReportsSince returns them)
export function summarize(reports: Report[]) {
  const ok = (t: string) => reports.filter((r) => r.type === t && r.ok).map((r) => ({ ...r, d: JSON.parse(r.data) }));
  const backups = ok("backup"), updates = ok("update"), scans = ok("scan");
  const installed = new Map<string, number>(); // id → when, latest first
  const failed = new Map<string, string>();
  for (const u of updates) {
    if (u.d.rolled_back) continue;
    for (const id of u.d.updated ?? []) if (!installed.has(id)) installed.set(id, u.created_at);
    for (const id of u.d.failed ?? []) if (!installed.has(id) && !failed.has(id)) failed.set(id, u.d.errors?.[id] ?? "");
  }
  return {
    backups: backups.map((b) => ({ at: b.created_at, size: b.d.size as number, scope: (b.d.scope ?? "both") as BackupScope })),
    backupBytes: backups.reduce((n, b) => n + (b.d.size ?? 0), 0),
    installed: [...installed].map(([id, at]) => ({ id, name: updateName(id), at })),
    failedUpdates: [...failed].filter(([id]) => !installed.has(id)).map(([id, reason]) => ({ id, name: updateName(id), reason })),
    rollbacks: updates.filter((u) => u.d.rolled_back).map((u) => ({ at: u.created_at, reason: u.d.reason as string })),
    scans: scans.length,
    latestFindings: (scans[0]?.d.findings ?? []) as { file: string; reason: string }[],
    lastScanAt: scans[0]?.created_at,
    failedJobs: reports.filter((r) => !r.ok).length,
    changes: [...ok("user"), ...ok("settings"), ...ok("plugin").filter((r) => r.d.removed?.length)].map((r) => ({
      at: r.created_at,
      text: r.type === "user" ? (r.d.action === "add" ? `Added user ${r.d.login} (${r.d.role})` : `Removed user ${r.d.login}`)
        : r.type === "plugin" ? `Removed plugin${r.d.removed.length > 1 ? "s" : ""} ${r.d.removed.map((p: string) => p.split("/")[0]).join(", ")}`
        : Object.entries(r.d).map(([k, v]) => `${SETTINGS[k as Setting] ?? k} turned ${v ? "on" : "off"}`).join(", "),
    })),
  };
}

// pending updates split: free ones (nightly runs install them) and pro ones (paid vendors: someone ticks them by hand)
export function countUpdates(updates?: { premium?: boolean }[] | null) {
  const pro = (updates ?? []).filter((u) => u.premium).length;
  return { free: (updates ?? []).length - pro, pro };
}

// What needs a human on one site, most serious first; tone = worst of them. Shared by the dashboard and site page.
export function siteAttention(a: {
  info?: { https?: boolean; indexing?: boolean; maintenance?: boolean; debug?: boolean };
  findings: number; pending: number; pro?: number; adminWarnings: number; lastBackupAt?: number; failedJobs?: number; failedUpdates?: number; now: number;
  lowDisk?: boolean;
}) {
  const bad = [
    a.findings && `${a.findings} suspicious file${a.findings > 1 ? "s" : ""}`,
    a.info && a.info.https === false && "HTTPS is off",
    a.failedJobs && `${a.failedJobs} failed job${a.failedJobs > 1 ? "s" : ""}`,
    a.lowDisk && "Not enough free disk for a backup",
  ];
  const warn = [
    (a.lastBackupAt ? a.now - a.lastBackupAt > 2 * 86_400_000 && "No backup in 2 days" : "Never backed up"),
    a.adminWarnings && `${a.adminWarnings} admin account warning${a.adminWarnings > 1 ? "s" : ""}`,
    a.failedUpdates && `${a.failedUpdates} update${a.failedUpdates > 1 ? "s" : ""} failed`,
    a.pending && `${a.pending} update${a.pending > 1 ? "s" : ""} pending`,
    a.pro && `${a.pro} pro update${a.pro > 1 ? "s" : ""} to install by hand`,
    a.info?.maintenance && "Maintenance mode is on",
    a.info?.debug && "Debug mode is on",
    a.info && a.info.indexing === false && "Hidden from search engines",
  ];
  const b = bad.filter(Boolean) as string[], w = warn.filter(Boolean) as string[];
  return { items: [...b, ...w], tone: (b.length ? "bad" : w.length ? "warn" : "ok") as "bad" | "warn" | "ok" };
}

// newest successful backup per site: when, and how big (SQLite takes the other columns from the MAX row)
export async function lastBackups(env: Env) {
  const { results } = await env.DB.prepare("SELECT site_id, MAX(created_at) at, json_extract(data, '$.size') size FROM reports WHERE type = 'backup' AND ok = 1 GROUP BY site_id").all<{ site_id: string; at: number; size: number | null }>();
  return new Map(results.map((r) => [r.site_id, { at: r.at, size: Number(r.size) || 0 }]));
}

export type DiskInfo = { disk_free?: number | null; disk_total?: number | null; db_size?: number; files_size?: { bytes: number; complete: boolean } };

/* ---------- Server: which host and machine a site runs on (connector 0.13.1+) ----------
   From the machine's hostname: the provider by its domain, the machine by the hostname's first part. Sites on the same
   machine share its limits (rate limits, CPU), so the dashboard counts them. */
const PROVIDERS: [RegExp, string][] = [
  [/main-hosting\.eu$|hstgr\.io$|hostinger/i, "Hostinger"], [/mysecurecloudhost\.com$|verpex/i, "Verpex"],
  [/atomicsites\.net$|wordpress\.com$/i, "WordPress.com"], [/your-server\.de$|hetzner/i, "Hetzner"], [/siteground|sgvps\.net$|sgsrv/i, "SiteGround"],
  [/cloudways/i, "Cloudways"], [/kinsta/i, "Kinsta"], [/wpengine/i, "WP Engine"], [/transip/i, "TransIP"], [/antagonist/i, "Antagonist"],
  [/vimexx/i, "Vimexx"], [/mijndomein/i, "Mijndomein"], [/hostnet/i, "Hostnet"], [/strato/i, "Strato"], [/ionos|1and1|1und1/i, "IONOS"],
  [/ovh/i, "OVH"], [/digitalocean/i, "DigitalOcean"], [/amazonaws|compute\.internal$/i, "AWS"], [/googleusercontent/i, "Google Cloud"],
  [/linode|akamai/i, "Akamai"], [/vultr/i, "Vultr"], [/gridserver|mediatemple/i, "Media Temple"], [/bluehost/i, "Bluehost"], [/hostgator/i, "HostGator"],
];

// WordPress returns the site title HTML-escaped ("Belle&#039;s Place"); React escapes again, so show it decoded
export function plainText(s: string | undefined) {
  if (!s) return s;
  const named: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", ndash: "–", mdash: "—", hellip: "…", rsquo: "’", lsquo: "‘", rdquo: "”", ldquo: "“" };
  return s.replace(/&(#x[\da-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] !== "#") return named[e.toLowerCase()] ?? m;
    const n = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1));
    return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
  });
}

export function cleanHostName(v: unknown) {
  return String(v ?? "").trim().replace(/\s+/g, " ").slice(0, 40);
}

// the hosts offered when setting a site's host by hand; Settings → Hosts adds and removes them
export const HOSTS_KEY = "hosts";
export const DEFAULT_HOSTS = ["Hostinger", "Verpex", "Pressable"];

export async function getHosts(env: Env) {
  const saved = await getSetting(env, HOSTS_KEY);
  return saved ? (JSON.parse(saved) as string[]) : DEFAULT_HOSTS;
}

// case doesn't make a second host: "hostinger" is Hostinger
export function addHost(list: string[], name: string) {
  const n = cleanHostName(name);
  if (!n || list.some((h) => h.toLowerCase() === n.toLowerCase())) return list;
  return [...list, n].sort((a, b) => a.localeCompare(b));
}

// manual: the host set by hand on the site, which wins over the one recognised from the hostname
export function siteServer(info?: { host?: string; ip?: string; server?: string }, manual?: string | null) {
  const hostname = (info?.host ?? "").trim().toLowerCase(), ip = (info?.ip ?? "").trim();
  if (!hostname && !ip && !manual) return null;
  const detected = PROVIDERS.find(([re]) => re.test(hostname))?.[1] ?? null;
  const provider = manual || detected;
  // "nl-bnl-web1874.main-hosting.eu" -> "nl-bnl-web1874"; a bare IP-like hostname stays whole
  const machine = hostname ? (/^[\d.]+$/.test(hostname) ? hostname : hostname.split(".")[0]) : ip;
  return { provider, detected, manual: !!manual, machine, key: hostname || ip, hostname, ip, software: info?.server ?? "" };
}

// A backup first builds the whole zip on the site's own disk, next to a database export: it needs about the last
// backup's size plus the database free (estimated from the site's size before its first backup), with 10% to spare.
export function diskSpace(info: DiskInfo | undefined, lastBackupSize = 0) {
  const free = info?.disk_free ?? null;
  const used = info?.files_size ? info.files_size.bytes + (info.db_size ?? 0) : null;
  const need = Math.round(((lastBackupSize || used || 0) + (info?.db_size ?? 0)) * 1.1);
  const low = free !== null && need > 0 && free < need;
  return { free, total: info?.disk_total ?? null, used, usedComplete: info?.files_size?.complete ?? true, need, low };
}
