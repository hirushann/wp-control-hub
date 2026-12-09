"use server";
import { getCloudflareContext } from "@opennextjs/cloudflare";
import { refresh } from "next/cache";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { backup, deleteBackupsBetween, deleteRange, enqueueSends, BOX_SIZE_KEY, BOX_SIZES, HISTORY_KEY, DEFAULT_SCHEDULE, RETENTION_KEY, type Schedule, SCHEDULE_KEY, validTimeZone, saveStorage, storageConfig, storageUrl, testStorage, JOBS, notConnected, PAIRING_HOURS, putSetting, queue, siteKey, type BackupScope, canSee, isRestricted, connectorVersion, authenticate, createSession, type Env, getSite, getSites, hashPassword, latestReports, PLUGIN_VERSION, ROOT_USERNAME, sessionUser, restore, SESSION_COOKIE, SESSION_TTL, type Setting, SETTINGS, siteSetting, updateConnector, userCommand, cleanHostName, deleteOldFormatBackups, sitesWithoutFullBackup, PLAN_KEY, type BackupPlan, getHosts, addHost, HOSTS_KEY, lastFullBackups, removablePlugin, versionAtLeast } from "@/lib/hub";

const env = () => getCloudflareContext().env as Env;

// shortcut: no rate limit on login; add a Cloudflare WAF rate-limit rule on POST /login
export async function login(form: FormData) {
  const user = await authenticate(env(), String(form.get("username") ?? "").trim().toLowerCase(), String(form.get("password") ?? ""));
  if (!user) redirect("/login?error=1");
  (await cookies()).set(SESSION_COOKIE, await createSession(env(), user.id), {
    httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: SESSION_TTL,
  });
  redirect("/");
}

export async function logout() {
  (await cookies()).delete(SESSION_COOKIE);
  redirect("/login");
}

export async function currentUser() {
  const token = (await cookies()).get(SESSION_COOKIE)?.value; // cookies first: marks the page dynamic before env is read
  return sessionUser(env(), token);
}

// worker.ts already blocks anonymous requests; this is the extra check for hub-user management
async function requireSuper() {
  const me = await currentUser();
  if (me?.role !== "super") throw new Error("Only super admins can manage hub users");
  return me;
}

const teamError = (msg: string) => redirect(`/team?error=${encodeURIComponent(msg)}`);

export async function addHubUser(form: FormData) {
  await requireSuper();
  const username = String(form.get("username") ?? "").trim().toLowerCase();
  const password = String(form.get("password") ?? "");
  const role = String(form.get("role"));
  if (!/^[a-z0-9._-]{3,32}$/.test(username)) teamError("Username: 3–32 characters, letters, numbers, dot, dash or underscore.");
  if (username === ROOT_USERNAME) teamError(`“${ROOT_USERNAME}” is reserved for the built-in super admin.`);
  if (password.length < 10) teamError("Password must be at least 10 characters.");
  if (role !== "super" && role !== "manager") teamError("Pick a role.");
  const orgs = role === "manager" ? await orgsFrom(form) : [];
  const id = crypto.randomUUID();
  try {
    await env().DB.batch([
      env().DB.prepare("INSERT INTO users (id, username, role, pw, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(id, username, role, await hashPassword(password), Date.now()),
      ...orgs.map((o) => env().DB.prepare("INSERT INTO user_orgs (user_id, org_id) VALUES (?, ?)").bind(id, o)),
    ]);
  } catch (e) {
    if (String(e).includes("UNIQUE")) teamError(`Username “${username}” is taken.`);
    throw e;
  }
  redirect("/team");
}

export async function setHubUserOrg(form: FormData) {
  await requireSuper();
  const uid = String(form.get("uid"));
  const orgs = await orgsFrom(form);
  if (!(await env().DB.prepare("SELECT 1 FROM users WHERE id = ? AND role = 'manager'").bind(uid).first())) teamError("User not found.");
  await env().DB.batch([
    env().DB.prepare("DELETE FROM user_orgs WHERE user_id = ?").bind(uid),
    ...orgs.map((o) => env().DB.prepare("INSERT INTO user_orgs (user_id, org_id) VALUES (?, ?)").bind(uid, o)),
  ]);
  redirect("/team?saved=org");
}

// ticked organizations, [] = all ("" ticked); nothing ticked is refused so "no access" can't silently become "all"
async function orgsFrom(form: FormData) {
  const ids = form.getAll("org_id").map(String);
  if (!(await env().DB.prepare("SELECT 1 FROM orgs LIMIT 1").first())) return [];
  if (ids.includes("")) return [];
  if (!ids.length) teamError("Tick at least one organization, or All organizations.");
  const { results } = await env().DB.prepare(`SELECT id FROM orgs WHERE id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all<{ id: string }>();
  if (results.length !== new Set(ids).size) throw new Error("Organization not found");
  return results.map((r) => r.id);
}

export async function deleteHubUser(form: FormData) {
  const me = await requireSuper();
  const id = String(form.get("uid"));
  if (id === me.id) teamError("You can’t delete your own account.");
  await env().DB.batch([
    env().DB.prepare("DELETE FROM user_orgs WHERE user_id = ?").bind(id),
    env().DB.prepare("DELETE FROM users WHERE id = ?").bind(id),
  ]);
  redirect("/team");
}

export async function setHubPassword(form: FormData) {
  await requireSuper();
  const password = String(form.get("password") ?? "");
  if (password.length < 10) teamError("Password must be at least 10 characters.");
  await env().DB.prepare("UPDATE users SET pw = ? WHERE id = ?").bind(await hashPassword(password), String(form.get("uid"))).run();
  redirect("/team?saved=1");
}

export async function changeOwnPassword(form: FormData) {
  const me = await currentUser();
  const fail = (msg: string) => redirect(`/account?error=${encodeURIComponent(msg)}`);
  if (!me || me.username === ROOT_USERNAME) fail("The built-in admin password is the ADMIN_PASSWORD secret; change it in Cloudflare.");
  const password = String(form.get("password") ?? "");
  if (!(await authenticate(env(), me!.username, String(form.get("current") ?? "")))) fail("Current password is wrong.");
  if (password.length < 10) fail("New password must be at least 10 characters.");
  if (password !== String(form.get("confirm") ?? "")) fail("The two new passwords don’t match.");
  await env().DB.prepare("UPDATE users SET pw = ? WHERE id = ?").bind(await hashPassword(password), me!.id).run();
  redirect("/account?saved=1");
}

// every site action goes through here, so a manager can't act on another organization's site by posting its id
async function siteFrom(form: FormData) {
  const [site, me] = await Promise.all([getSite(env(), String(form.get("id"))), currentUser()]);
  if (!site || !canSee(me, site)) throw new Error("Site not found");
  return site;
}

// "" = no organization; anything else must be an existing org id
async function orgFrom(form: FormData) {
  const id = String(form.get("org_id") ?? "");
  if (!id) return null;
  if (!(await env().DB.prepare("SELECT 1 FROM orgs WHERE id = ?").bind(id).first())) throw new Error("Organization not found");
  return id;
}

// one address ("url") or a pasted list ("urls": one per line, commas or spaces work too)
export async function addSite(form: FormData) {
  const me = await currentUser();
  const many = form.has("urls");
  const entries = String(form.get(many ? "urls" : "url") ?? "").split(/[\s,]+/).filter(Boolean).slice(0, 200);
  const urls: string[] = [];
  let skipped = 0;
  for (const e of entries) {
    try {
      const url = new URL(/^https?:\/\//i.test(e) ? e : `https://${e}`);
      if (url.protocol !== "https:") throw new Error();
      urls.push(url.origin + url.pathname.replace(/\/+$/, ""));
    } catch {
      if (!many) throw new Error("Site URL must be a valid https address");
      skipped++;
    }
  }
  let org = await orgFrom(form);
  // a restricted manager's sites always land in one of their own organizations
  if (isRestricted(me) && !me!.orgs.includes(org!)) {
    if (me!.orgs.length > 1) throw new Error("Pick one of your organizations");
    org = me!.orgs[0];
  }
  // already in the hub (www./trailing-slash variants included) or repeated in the list: skip
  const known = new Set((await getSites(env())).map((s) => siteKey(s.url)));
  const fresh: string[] = [];
  for (const u of urls) if (!known.has(siteKey(u))) { known.add(siteKey(u)); fresh.push(u); }
  skipped += urls.length - fresh.length;
  const ids = fresh.map(() => crypto.randomUUID());
  if (fresh.length) {
    await env().DB.batch(fresh.map((u, i) => env().DB.prepare("INSERT INTO sites (id, url, secret, created_at, org_id) VALUES (?, ?, ?, ?, ?)")
      .bind(ids[i], u, [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join(""), Date.now(), org)));
  }
  if (!many && ids.length) redirect(`/sites/${ids[0]}`);
  redirect(`/?added=${fresh.length}&skipped=${skipped}`);
}

// forgets the site and its history here; its stored backups and the WordPress plugin stay where they are
export async function deleteSite(form: FormData) {
  const site = await siteFrom(form);
  await env().DB.batch([
    env().DB.prepare("DELETE FROM reports WHERE site_id = ?").bind(site.id),
    env().DB.prepare("DELETE FROM settings WHERE k = ?").bind(`pair:${site.id}`),
    env().DB.prepare("DELETE FROM sites WHERE id = ?").bind(site.id),
  ]);
  redirect("/?removed=1");
}

export async function setPairing(form: FormData) {
  await requireSuper();
  await putSetting(env(), "pairing_until", String(form.get("open") === "1" ? Date.now() + PAIRING_HOURS * 3_600_000 : 0));
  refresh();
}

export async function setSiteOrg(form: FormData) {
  const [me, site, org] = await Promise.all([currentUser(), siteFrom(form), orgFrom(form)]);
  // restricted managers may only move sites between their own organizations (siteFrom already checked the current one)
  if (isRestricted(me) && !me!.orgs.includes(org!))
    redirect(`/sites/${site.id}?error=move`);
  await env().DB.prepare("UPDATE sites SET org_id = ? WHERE id = ?").bind(org, site.id).run();
  refresh();
}

// the site's hosting company, set by hand ("" = recognise it from the server's hostname again)
export async function setSiteHost(form: FormData) {
  const site = await siteFrom(form);
  await env().DB.prepare("UPDATE sites SET host = ? WHERE id = ?").bind(cleanHostName(form.get("host")) || null, site.id).run();
  refresh();
}

// dashboard bulk bar: the same for every ticked site
export async function bulkSetHost(form: FormData) {
  const [sites, me] = await Promise.all([getSites(env()), currentUser()]);
  const ticked = new Set(form.getAll("site").map(String));
  const ids = sites.filter((s) => ticked.has(s.id) && canSee(me, s)).map((s) => s.id);
  const host = cleanHostName(form.get("set_host")) || null;
  if (ids.length) await env().DB.batch(ids.map((id) => env().DB.prepare("UPDATE sites SET host = ? WHERE id = ?").bind(host, id)));
  const back = new URLSearchParams({ hostset: host ?? "", n: String(ids.length) });
  for (const k of ["org", "host", "q"]) { const v = String(form.get(k) ?? ""); if (v) back.set(k, v); }
  redirect(`/?${back}`);
}

const orgError = (msg: string) => redirect(`/organizations?error=${encodeURIComponent(msg)}`);
const orgName = (form: FormData) => {
  const name = String(form.get("name") ?? "").trim().replace(/\s+/g, " ");
  if (!name || name.length > 80) orgError("Name must be 1–80 characters.");
  return name;
};

// organizations are structure, so only super admins change them; anyone can file a site under one
export async function addOrg(form: FormData) {
  await requireSuper();
  const name = orgName(form);
  try {
    await env().DB.prepare("INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)").bind(crypto.randomUUID(), name, Date.now()).run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) orgError(`“${name}” already exists.`);
    throw e;
  }
  redirect("/organizations");
}

export async function renameOrg(form: FormData) {
  await requireSuper();
  const name = orgName(form);
  try {
    await env().DB.prepare("UPDATE orgs SET name = ? WHERE id = ?").bind(name, String(form.get("org_id"))).run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) orgError(`“${name}” already exists.`);
    throw e;
  }
  redirect("/organizations");
}

// sites stay; they just lose their organization
export async function deleteOrg(form: FormData) {
  await requireSuper();
  const id = String(form.get("org_id"));
  // for a manager whose only organization this is, deleting would turn their scope into "all"; make the super admin decide first
  const managers = await env().DB.prepare(
    "SELECT COUNT(*) n FROM user_orgs u WHERE org_id = ? AND NOT EXISTS (SELECT 1 FROM user_orgs x WHERE x.user_id = u.user_id AND x.org_id != u.org_id)",
  ).bind(id).first<number>("n");
  if (managers) orgError(`${managers} manager${managers > 1 ? "s are" : " is"} assigned only to this organization. Reassign or remove them on the Team page first.`);
  await env().DB.batch([
    env().DB.prepare("UPDATE sites SET org_id = NULL WHERE org_id = ?").bind(id),
    env().DB.prepare("DELETE FROM user_orgs WHERE org_id = ?").bind(id),
    env().DB.prepare("DELETE FROM orgs WHERE id = ?").bind(id),
  ]);
  redirect("/organizations");
}

export async function runCommand(form: FormData) {
  const site = await siteFrom(form);
  const cmd = String(form.get("cmd"));
  // "pick" = submitted from the Pending updates checklist: install only the ticked items
  const only = form.has("pick") ? form.getAll("only").map(String) : undefined;
  if (only && !only.length) return;
  const scope = String(form.get("scope") ?? "both");
  if (cmd === "backup" || cmd === "update") await backup(env(), site, cmd === "update", only, (["db", "files"].includes(scope) ? scope : "both") as BackupScope);
  else if (cmd === "connector") await updateConnector(env(), site, 120_000); // one site: the page can wait
  else if (cmd === "status" || cmd === "scan") await queue(env(), site, cmd, undefined, JOBS[cmd]);
  refresh();
}

export async function restoreBackup(form: FormData) {
  await restore(env(), await siteFrom(form), String(form.get("key")));
  refresh();
}

export async function saveAllowedAdmins(form: FormData) {
  const site = await siteFrom(form);
  await env().DB.prepare("UPDATE sites SET allowed_admins = ? WHERE id = ?")
    .bind(String(form.get("allowed_admins") ?? "").trim(), site.id)
    .run();
  refresh();
}

export async function toggleSetting(form: FormData) {
  const site = await siteFrom(form);
  const setting = String(form.get("setting"));
  if (!Object.hasOwn(SETTINGS, setting)) throw new Error("Unknown setting");
  await siteSetting(env(), site, setting as Setting, form.get("on") === "1");
  refresh();
}

export async function manageUser(form: FormData) {
  const site = await siteFrom(form);
  const login = String(form.get("login") ?? "").trim();
  if (!login) return;
  if (form.get("action") === "delete") await userCommand(env(), site, { action: "delete", login });
  else await userCommand(env(), site, { action: "add", login, email: String(form.get("email") ?? "").trim(), role: String(form.get("role") ?? "") });
  refresh();
}

// sites on 0.3.0+ that report an older connector; older plugins can't self-update.
// Bulk sends go on the send queue (see enqueueSends): the page answers at once and every site is reached.

export async function updateAllConnectors() {
  const [sites, latest, me] = await Promise.all([getSites(env()), latestReports(env()), currentUser()]);
  const targets = sites.filter((s) => canSee(me, s)).filter((s) => {
    const v = connectorVersion(latest.get(`${s.id}:status`));
    return v && v !== PLUGIN_VERSION;
  });
  await enqueueSends(env(), targets.map((s) => ({ site: s.id, steps: [{ cmd: "connector", job: "Connector update", timeout: 60_000 }] })));
  redirect(`/?bulk=connector&n=${targets.length}`);
}

// "Check for updates" / "Scan for malware" on the ticked sites, or on every connected site shown (org filter) when none are ticked
export async function bulkCommand(form: FormData) {
  const cmd = String(form.get("cmd"));
  if (cmd !== "status" && cmd !== "scan") throw new Error("Unknown command");
  const org = String(form.get("org") ?? "");
  // ticked sites, else the sites a search or host filter left on screen, else the whole organization
  const ticked = form.getAll("site").map(String);
  const filtered = !ticked.length && form.get("filtered") === "1";
  const picked = new Set(ticked.length ? ticked : form.getAll("shown").map(String));
  const [sites, latest, me] = await Promise.all([getSites(env()), latestReports(env()), currentUser()]);
  const targets = sites.filter((s) => canSee(me, s) && !notConnected(latest.get(`${s.id}:status`)) && (picked.size || filtered
    ? picked.has(s.id)
    : !org || (org === "none" ? !s.org_id : s.org_id === org)));
  await enqueueSends(env(), targets.map((s) => ({ site: s.id, steps: [{ cmd, job: JOBS[cmd] }] })));
  const back = new URLSearchParams({ bulk: cmd, n: String(targets.length) });
  for (const k of ["org", "host", "q"]) { const v = String(form.get(k) ?? ""); if (v) back.set(k, v); }
  redirect(`/?${back}`);
}

// Settings → Backup storage. "Test" checks the typed login without saving; "Save" saves only a login that works,
// so a typo can't break backups that run fine today. An empty password field keeps the saved password.
export async function saveBackupStorage(form: FormData) {
  await requireSuper();
  const fail = (msg: string) => redirect(`/settings?error=${encodeURIComponent(msg)}`);
  const protocol = form.get("protocol") === "ftps" ? "ftps" : "webdav";
  const url = storageUrl(protocol, String(form.get("server") ?? ""));
  const user = String(form.get("user") ?? "").trim();
  if (!url) fail(protocol === "ftps"
    ? "Server: the Storage Box’s address, e.g. u123456.your-storagebox.de (add :port only if it isn’t 21). SFTP isn’t supported; use FTPS."
    : "Server: the Storage Box’s address, e.g. u123456.your-storagebox.de.");
  if (!/^[\w.-]{1,64}$/.test(user)) fail("Username: e.g. u123456, or u123456-sub1 for a sub-account.");
  // the saved password is only reused for the same server, so it can't be sent to a newly typed address
  const saved = await storageConfig(env());
  const password = String(form.get("password") ?? "") || (saved && new URL(saved.url).hostname === new URL(url!).hostname ? saved.password : "");
  if (!password) fail("Enter the Storage Box password.");
  const storage = { url: url!, user, password };
  const problem = await testStorage(storage);
  if (form.get("do") === "test") redirect(problem ? `/settings?error=${encodeURIComponent(problem)}` : "/settings?tested=1");
  if (problem) fail(`Not saved. ${problem}`);
  await saveStorage(env(), storage);
  redirect("/settings?saved=1");
}

// Settings → Backup storage → Space: the Storage Box plan size ("" = don't know), used to work out used space
export async function saveBoxSize(form: FormData) {
  await requireSuper();
  const v = Number(form.get("size"));
  await putSetting(env(), BOX_SIZE_KEY, BOX_SIZES.includes(v) ? String(v) : "");
  redirect("/settings?sized=1#space");
}

// Settings → Delete backups: deletes the backups of all sites made in the chosen month or date range (each site's
// newest backup always stays). Needs the "can't be brought back" box ticked; the page showed the list first.
export async function deleteBackupsInRange(form: FormData) {
  await requireSuper();
  const f = { mode: String(form.get("delMode") ?? ""), month: String(form.get("delMonth") ?? ""), from: String(form.get("delFrom") ?? ""), to: String(form.get("delTo") ?? "") };
  const back = new URLSearchParams({ del: "1", delMode: f.mode, delMonth: f.month, delFrom: f.from, delTo: f.to });
  const range = deleteRange(f);
  if (!range) redirect(`/settings?${back}&delError=${encodeURIComponent("Pick a month, or a start and end date.")}#delete`);
  if (form.get("sure") !== "on") redirect(`/settings?${back}&delError=${encodeURIComponent("Tick the box to confirm: deleted backups can’t be brought back.")}#delete`);
  const r = await deleteBackupsBetween(env(), range!.from, range!.to);
  redirect(`/settings?deleted=${r.n}&deletedSize=${r.size}&deleteFailed=${r.failed}${r.error ? `&deleteError=${encodeURIComponent(r.error)}` : ""}#delete`);
}

// Settings → Delete backups → old single-zip backups (see oldFormatBackups); resumable: what's deleted stays deleted
export async function deleteOldBackups(form: FormData) {
  await requireSuper();
  if (form.get("sure") !== "on") redirect(`/settings?oldError=${encodeURIComponent("Tick the box to confirm: deleted backups can’t be brought back.")}#delete`);
  const r = await deleteOldFormatBackups(env());
  redirect(`/settings?deleted=${r.n}&deletedSize=${r.size}&deleteFailed=${r.failed}${r.error ? `&deleteError=${encodeURIComponent(r.error)}` : ""}#delete`);
}

// Settings → Remove plugins: from every connected site that has a full backup in storage (so it can be brought back)
// and connector 0.13.11+; the others are skipped and named on the page
export async function bulkRemovePlugins(form: FormData) {
  await requireSuper();
  const back = (q: Record<string, string>): never => redirect(`/settings?${new URLSearchParams(q)}#plugins`);
  const plugins = [...new Set(String(form.get("plugins") ?? "").split(/[\s,]+/).filter(Boolean))];
  const bad = plugins.filter((p) => !removablePlugin(p));
  if (!plugins.length) back({ pluginsError: "Enter at least one plugin file, like wpvivid-backuprestore/wpvivid-backuprestore.php." });
  if (bad.length) back({ pluginsError: `Not a plugin file: ${bad.join(", ")}. Use the folder and main file, like wpvivid-backuprestore/wpvivid-backuprestore.php.` });
  if (form.get("sure") !== "on") back({ pluginsError: "Tick the box to confirm: removed plugins and their settings can’t be brought back from the hub." });
  const [sites, latest, full, me] = await Promise.all([getSites(env()), latestReports(env()), lastFullBackups(env()), currentUser()]);
  const connected = sites.filter((s) => canSee(me, s) && !notConnected(latest.get(`${s.id}:status`)));
  const noBackup = connected.filter((s) => !full.has(s.id));
  const oldConnector = connected.filter((s) => full.has(s.id) && !versionAtLeast(connectorVersion(latest.get(`${s.id}:status`)), "0.13.11"));
  const targets = connected.filter((s) => full.has(s.id) && !oldConnector.includes(s));
  const job = `Removing ${plugins.map((p) => p.split("/")[0]).join(", ")}`;
  await enqueueSends(env(), targets.map((s) => ({ site: s.id, steps: [{ cmd: "plugin", args: { action: "remove", plugins }, job }] })));
  const names = (l: typeof sites) => l.map((s) => s.url.replace(/^https?:\/\//, "")).join(", ");
  back({ removing: String(targets.length), ...(noBackup.length && { noBackup: names(noBackup) }), ...(oldConnector.length && { oldConnector: names(oldConnector) }) });
}

// Settings → Schedule: when checks, backups and scans run (runScheduled reads it every 30 minutes)
export async function saveSchedule(form: FormData) {
  await requireSuper();
  const pick = <T extends string | number>(name: string, allowed: readonly T[], fallback: T): T => {
    const v = String(form.get(name) ?? "");
    return allowed.find((a) => String(a) === v) ?? fallback;
  };
  const tz = String(form.get("tz") ?? "");
  if (!validTimeZone(tz)) redirect(`/settings?scheduleError=${encodeURIComponent("Pick a time zone from the list.")}#schedule`);
  const schedule: Schedule = {
    tz,
    hour: pick("hour", Array.from({ length: 24 }, (_, i) => i), DEFAULT_SCHEDULE.hour),
    checks: pick("checks", [1, 3, 6, 12, 24] as const, 24),
    backup: pick("backup", ["update", "backup", "off"] as const, "update"),
    backupEvery: pick("backupEvery", [1, 2, 7] as const, 1),
    scan: pick("scan", [0, 1, 2, 7] as const, 2),
    day: pick("day", [0, 1, 2, 3, 4, 5, 6], 0),
  };
  await putSetting(env(), SCHEDULE_KEY, JSON.stringify(schedule));
  redirect("/settings?scheduled=1#schedule");
}

// Settings → Backup plan: a full backup now (no updates) for every connected site without one in volumes, the format
// the stepped backups make; each becomes that site's initial backup. Sites busy with another job say so in Activity.
export async function backupInitialFulls() {
  await requireSuper();
  const targets = await sitesWithoutFullBackup(env());
  await enqueueSends(env(), targets.map((s) => ({ site: s.id, steps: [{ backup: true as const, update: false, scope: "both" as const }] })));
  redirect(`/settings?initial=${targets.length}#retention`);
}

// Settings → Backup retention. "all" removes the rule: nothing is deleted.
// Settings → Backup plan & retention: what the scheduled backups hold, and which backups are kept
export async function saveRetention(form: FormData) {
  await requireSuper();
  const fail = (msg: string) => redirect(`/settings?retentionError=${encodeURIComponent(msg)}#retention`);
  const monthDay = Number(form.get("monthDay"));
  if (!Number.isInteger(monthDay) || monthDay < 1 || monthDay > 28) fail("Pick a day of the month from 1 to 28.");
  const plan: BackupPlan = { daily: form.get("daily") === "both" ? "both" : "db", monthly: !!form.get("monthly"), monthDay };
  if (form.get("mode") === "all") {
    await putSetting(env(), PLAN_KEY, JSON.stringify(plan));
    await env().DB.prepare("DELETE FROM settings WHERE k = ?").bind(RETENTION_KEY).run();
    redirect("/settings?retained=1#retention");
  }
  const days = Number(form.get("days")), months = Number(form.get("months"));
  if (!Number.isInteger(days) || days < 1 || days > 365) fail("Keep daily backups for 1 to 365 days.");
  if (!Number.isInteger(months) || months < 0 || months > 120) fail("Keep monthly backups for 0 (forever) to 120 months.");
  await putSetting(env(), PLAN_KEY, JSON.stringify(plan));
  await putSetting(env(), RETENTION_KEY, JSON.stringify({ days, months, initial: !!form.get("initial") }));
  redirect("/settings?retained=1#retention");
}

// Settings → Activity history: days to keep results, or "forever"
// Settings → Hosts: the list offered when setting a site's host. Removing one leaves sites that use it as they are.
export async function saveHosts(form: FormData) {
  await requireSuper();
  const hosts = await getHosts(env());
  const remove = form.get("remove");
  const next = remove ? hosts.filter((h) => h !== String(remove)) : addHost(hosts, String(form.get("name") ?? ""));
  if (!remove && next === hosts) redirect(`/settings?hostsError=${encodeURIComponent(cleanHostName(form.get("name")) ? "That host is already in the list." : "Type the host's name.")}#hosts`);
  await putSetting(env(), HOSTS_KEY, JSON.stringify(next));
  redirect("/settings#hosts");
}

export async function saveHistory(form: FormData) {
  await requireSuper();
  if (form.get("mode") === "forever") {
    await putSetting(env(), HISTORY_KEY, "forever");
    redirect("/settings?history=1#history");
  }
  const days = Number(form.get("days"));
  if (!Number.isInteger(days) || days < 7 || days > 730) redirect(`/settings?historyError=${encodeURIComponent("Keep the history for 7 to 730 days.")}#history`);
  await putSetting(env(), HISTORY_KEY, String(days));
  redirect("/settings?history=1#history");
}
