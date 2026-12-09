import { getCloudflareContext } from "@opennextjs/cloudflare";
import Link from "next/link";
import { connection } from "next/server";
import { Suspense } from "react";
import { addSite, bulkCommand, bulkSetHost, currentUser, setPairing, updateAllConnectors } from "./actions";
import { AutoRefresh, BulkBar, SiteFilters, SubmitButton } from "./buttons";
import { ago, Badge, bytes, Card, fmtDate, host, Icon, inputClass, Kpi, ProBadge, Running, Shell, Skeleton, type Tone } from "./ui";
import { siteMatches } from "@/lib/search";
import { adminIssues, diskSpace, getSchedule, canSee, isRestricted, notConnected, recentReports, runningJobs, updateFailures, connectorVersion, type Env, getOrgs, getSites, lastBackups, latestReports, pairingUntil, PLUGIN_VERSION, siteAttention, siteServer, plainText, getHosts, countUpdates } from "@/lib/hub";

export default function Home({ searchParams }: PageProps<"/">) {
  return (
    <Shell>
      <div className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight">Sites</h1>
        <Suspense fallback={<p className="mt-1 h-5" />}>
          <ScheduleNote />
        </Suspense>
      </div>
      <Suspense fallback={<Skeleton rows={4} />}>
        <Sites searchParams={searchParams} />
      </Suspense>
    </Shell>
  );
}

const EVERY = { 1: "every day", 2: "every 2 days", 7: "weekly" } as const;

// one line on what runs when (Settings → Schedule)
async function ScheduleNote() {
  await connection();
  const s = await getSchedule(getCloudflareContext().env as Env);
  const at = `${String(s.hour).padStart(2, "0")}:00 ${s.tz.replace(/_/g, " ")}`;
  const day = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][s.day];
  const often = (e: 1 | 2 | 7) => (e === 7 ? `every ${day}` : EVERY[e]);
  const parts = [
    s.backup === "off" ? "Scheduled backups are off" : `${s.backup === "update" ? "Backups and updates" : "Backups"} run ${often(s.backupEvery)} at ${at}`,
    s.scan ? `malware scans ${often(s.scan)}` : "malware scans are off",
    s.checks === 24 ? "update checks daily" : `update checks every ${s.checks === 1 ? "hour" : `${s.checks} hours`}`,
  ];
  return <p className="mt-1 text-sm text-zinc-500">{parts.join("; ")}.</p>;
}

// "1.2 GB used · 48.0 GB free"; red when a backup wouldn't fit
function DiskCell({ disk }: { disk: ReturnType<typeof diskSpace> }) {
  if (disk.free === null && disk.used === null) return <Muted>Unknown</Muted>;
  const title = disk.low ? `A backup needs about ${bytes(disk.need)} free on the site's server while it's made` : undefined;
  return (
    <span className="tabular-nums" title={title}>
      {disk.used !== null && <span className="text-zinc-600 dark:text-zinc-400">{disk.usedComplete ? "" : "≥ "}{bytes(disk.used)} used</span>}
      {disk.used !== null && disk.free !== null && <span className="text-zinc-400"> · </span>}
      {disk.free !== null && <span className={disk.low ? "font-medium text-red-600 dark:text-red-400" : "text-zinc-600 dark:text-zinc-400"}>{bytes(disk.free)} free</span>}
    </span>
  );
}

const toneLabel = { ok: "Healthy", warn: "Review", bad: "Action needed" } as const;

async function Sites({ searchParams }: { searchParams: PageProps<"/">["searchParams"] }) {
  await connection();
  const env = getCloudflareContext().env as Env;
  const [allSites, latest, backups, allOrgs, sp, me, pairUntil, hostList] = await Promise.all([getSites(env), latestReports(env), lastBackups(env), getOrgs(env), searchParams, currentUser(), pairingUntil(env), getHosts(env)]);
  // restricted managers only ever get their own organizations' sites and tabs
  const sites = allSites.filter((s) => canSee(me, s));
  const restricted = isRestricted(me);
  const orgs = restricted ? allOrgs.filter((o) => me!.orgs.includes(o.id)) : allOrgs;
  const tabs = restricted ? orgs.length > 1 : orgs.length > 0;
  // ?org=<id> one organization, ?org=none sites without one, otherwise all
  const orgFilter = typeof sp.org === "string" && (sp.org === "none" || orgs.some((o) => o.id === sp.org)) ? sp.org : "";
  const orgNames = new Map(allOrgs.map((o) => [o.id, o.name]));
  const unassigned = sites.filter((s) => !s.org_id).length;

  const orgPick = (id: string) => tabs && (
    <>
      <label className="sr-only" htmlFor={id}>Organization</label>
      <select id={id} name="org_id" defaultValue={orgFilter === "none" ? "" : orgFilter} className={`${inputClass} sm:w-48`}>
        {!restricted && <option value="">No organization</option>}
        {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
      </select>
    </>
  );
  const notice = typeof sp.added === "string" ? `Added ${sp.added} site${sp.added === "1" ? "" : "s"}${Number(sp.skipped) ? `, skipped ${sp.skipped} (already in the hub or not a valid address)` : ""}.`
    : sp.removed ? "Site removed from the hub."
    : typeof sp.hostset === "string" ? (sp.hostset ? `Host set to ${sp.hostset} on ${Number(sp.n) || 0} site${sp.n === "1" ? "" : "s"}.` : `Host set back to automatic on ${Number(sp.n) || 0} site${sp.n === "1" ? "" : "s"}.`)
    : typeof sp.bulk === "string" && BULK[sp.bulk] ? `${BULK[sp.bulk]} sent to ${Number(sp.n) || 0} site${sp.n === "1" ? "" : "s"}. Each one shows “Running…” until it reports back.` : null;

  const toolbar = (
    <div className="mb-6 flex flex-col gap-4 xl:flex-row xl:flex-wrap xl:items-center xl:justify-between">
      {notice && <p role="status" className="basis-full rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">{notice}</p>}
      {tabs ? (
        <nav aria-label="Filter by organization" className="-mx-1 flex gap-1 overflow-x-auto px-1 pb-1">
          {[["", "All sites", sites.length], ...orgs.map((o) => [o.id, o.name, o.sites]), ...(unassigned && unassigned < sites.length ? [["none", "No organization", unassigned]] : [])].map(([id, label, n]) => (
            <Link key={String(id)} href={id ? `/?org=${id}` : "/"} aria-current={orgFilter === id ? "page" : undefined}
              className={`inline-flex shrink-0 items-center gap-2 rounded-full border px-3.5 py-1.5 text-sm font-medium transition-colors ${orgFilter === id ? "border-indigo-600 bg-indigo-600 text-white" : "border-zinc-200 bg-white text-zinc-600 hover:border-zinc-300 hover:text-zinc-900 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"}`}>
              {label} <span className={`rounded-full px-1.5 text-xs tabular-nums ${orgFilter === id ? "bg-white/20" : "bg-zinc-100 dark:bg-zinc-800"}`}>{n}</span>
            </Link>
          ))}
        </nav>
      ) : <span />}
      <form action={addSite} className="flex w-full flex-col gap-2 sm:flex-row xl:w-auto">
        <label className="sr-only" htmlFor="url">Site URL</label>
        <input id="url" name="url" type="url" required placeholder="https://client-site.com" className={`${inputClass} xl:w-72`} />
        {orgPick("org_id")}
        <SubmitButton variant="primary">Add site</SubmitButton>
      </form>
      <details className="basis-full text-sm">
        <summary className="cursor-pointer font-medium text-zinc-600 dark:text-zinc-400">Add several sites at once</summary>
        <form action={addSite} className="mt-3 space-y-2">
          <label htmlFor="urls" className="block text-zinc-500">One address per line. Sites already in the hub are skipped.</label>
          <textarea id="urls" name="urls" required rows={6} placeholder={"client-one.com\nhttps://www.client-two.nl"} className={`${inputClass} h-auto py-2 font-mono`} />
          <div className="flex flex-col gap-2 sm:flex-row">{orgPick("urls_org")}<SubmitButton variant="primary">Add sites</SubmitButton></div>
        </form>
      </details>
    </div>
  );
  const max = Number(env.MAX_ADMINS);
  // eslint-disable-next-line react-hooks/purity -- server component, rendered per request
  const now = Date.now();
  const pairingOpen = pairUntil > now;
  const runningBy = Map.groupBy(runningJobs(await recentReports(env, now), now), (j) => j.site_id);

  if (!sites.length) {
    return (
      <>
      {toolbar}
      <Card>
        <div className="py-12 text-center">
          <span aria-hidden className="mx-auto grid size-12 place-items-center rounded-2xl bg-indigo-50 text-indigo-600 dark:bg-indigo-500/10 dark:text-indigo-400"><Icon name="shield" className="size-6" /></span>
          <p className="mt-4 font-semibold">No sites yet</p>
          <ol className="mx-auto mt-3 max-w-sm space-y-1 text-left text-sm text-zinc-500">
            <li>1. Add a site’s URL above{orgs.length ? " and pick its organization" : ""}.</li>
            <li>2. Install the connector plugin on that WordPress site (<a href="/wp-control-hub.zip" className="font-medium text-indigo-600 underline dark:text-indigo-400">download</a>).</li>
            <li>3. Paste the connection key from the site’s page into Settings → Control Hub.</li>
          </ol>
        </div>
      </Card>
      </>
    );
  }

  const allRows = sites.map((s) => {
    const r = (t: string) => latest.get(`${s.id}:${t}`);
    const status = r("status"), scan = r("scan");
    const st = status?.ok ? JSON.parse(status.data) : null;
    const findings = scan?.ok ? JSON.parse(scan.data).findings.length : 0;
    const { free: pending, pro } = countUpdates(st?.updates);
    const issues = adminIssues(s, status, max);
    // a job whose latest run failed (an older failure fixed by a later success doesn't count)
    const failedJobs = ["status", "scan", "update", "backup", "restore", "connector"].filter((t) => r(t) && !r(t)!.ok).length;
    const lastBackup = backups.get(s.id);
    const lastBackupAt = lastBackup?.at;
    const disk = diskSpace(st?.info, lastBackup?.size);
    // still-pending updates whose latest attempt failed
    const lastUpdate = r("update");
    const fails = updateFailures(lastUpdate ? [lastUpdate] : []);
    const failedUpdates = (st?.updates ?? []).filter((u: { id?: string }) => u.id && fails.has(u.id)).length;
    const attention = siteAttention({ info: st?.info, findings, pending, pro, adminWarnings: issues.length, lastBackupAt, failedJobs, failedUpdates, now, lowDisk: disk.low });
    return { s, st, scan, status, findings, pending, pro, failedUpdates, unconnected: notConnected(status), running: runningBy.get(s.id) ?? [], lastBackupAt, disk, attention, server: siteServer(st?.info, s.host), shared: 0, backupOk: r("backup")?.ok === 1, connector: connectorVersion(status), name: plainText(st?.info?.name as string | undefined), org: s.org_id ? orgNames.get(s.org_id) : undefined };
  });
  // sites per machine, across all sites (they share its limits whatever the filter)
  const onServer = new Map<string, number>();
  for (const x of allRows) if (x.server?.key) onServer.set(x.server.key, (onServer.get(x.server.key) ?? 0) + 1);
  // connector updates apply to every site, whatever the filter
  const outdated = allRows.filter((x) => !!x.connector && x.connector !== PLUGIN_VERSION).length;
  const manual = allRows.filter((x) => !!x.status?.ok && !x.connector).length;
  for (const x of allRows) x.shared = x.server?.key ? onServer.get(x.server.key)! : 0;
  const orgRows = allRows.filter((x) => !orgFilter || (orgFilter === "none" ? !x.s.org_id : x.s.org_id === orgFilter));
  // ?host=Hostinger (the hosts in this organization's sites, "Unknown" for the rest) and ?q= search
  const hostOf = (x: (typeof allRows)[number]) => x.server?.provider ?? "Unknown";
  const hosts = [...Map.groupBy(orgRows, hostOf)].map(([h, xs]) => ({ host: h, sites: xs.length }))
    .sort((a, b) => Number(a.host === "Unknown") - Number(b.host === "Unknown") || b.sites - a.sites);
  const hostFilter = typeof sp.host === "string" && hosts.some((h) => h.host === sp.host) ? sp.host : "";
  const q = typeof sp.q === "string" ? sp.q.trim() : "";
  const rows = orgRows.filter((x) => (!hostFilter || hostOf(x) === hostFilter) && siteMatches(q, [x.name, x.s.url, x.org, x.server?.provider, x.server?.hostname, x.server?.ip]));
  const filtered = rows.length < orgRows.length;
  const count = (f: (x: (typeof rows)[number]) => boolean) => rows.filter(f).length;
  const showOrg = !orgFilter && orgs.length > 0;
  const healthy = count((x) => x.attention.tone === "ok");
  const malware = count((x) => x.findings > 0);
  const pendingTotal = rows.reduce((n, x) => n + x.pending, 0);
  const proTotal = rows.reduce((n, x) => n + x.pro, 0);
  const failedTotal = rows.reduce((n, x) => n + x.failedUpdates, 0);
  const backedUp = count((x) => !!x.lastBackupAt && now - x.lastBackupAt < 2 * 86_400_000);
  // worst first, then by name
  const order = { bad: 0, warn: 1, ok: 2 };
  rows.sort((a, b) => order[a.attention.tone] - order[b.attention.tone] || (a.name ?? host(a.s.url)).localeCompare(b.name ?? host(b.s.url)));

  return (
    <>
    {rows.some((x) => x.running.length) && <AutoRefresh />}
    {toolbar}
    <div className="space-y-6">
      {(count((x) => x.unconnected) > 0 || pairingOpen) && (
        <div className="flex flex-col gap-3 rounded-2xl border border-amber-300 bg-amber-50 px-5 py-4 text-sm text-amber-950 sm:flex-row sm:items-center sm:justify-between dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-100">
          <p>
            {count((x) => x.unconnected) > 0 && <span className="font-semibold">{count((x) => x.unconnected)} site{count((x) => x.unconnected) > 1 ? "s aren’t" : " isn’t"} connected yet. </span>}
            {pairingOpen
              ? <>Pairing is open until {fmtDate(pairUntil)}: sites running connector 0.6.0+ connect themselves within 15 minutes.</>
              : <>Install connector 0.6.0+ on them and open pairing, or paste each site’s key into WordPress → Settings → Control Hub.</>}
          </p>
          {me?.role === "super" && (
            <form action={setPairing} className="shrink-0">
              <input type="hidden" name="open" value={pairingOpen ? "0" : "1"} />
              <SubmitButton variant={pairingOpen ? "secondary" : "primary"}>{pairingOpen ? "Close pairing" : "Open pairing for 24h"}</SubmitButton>
            </form>
          )}
        </div>
      )}
      {(outdated > 0 || manual > 0) && (
        <div className="flex flex-col gap-3 rounded-2xl border border-indigo-200 bg-indigo-50 px-5 py-4 text-sm text-indigo-950 sm:flex-row sm:items-center sm:justify-between dark:border-indigo-500/30 dark:bg-indigo-500/10 dark:text-indigo-100">
          <p>
            <span className="font-semibold">Connector {PLUGIN_VERSION} is available.</span>
            {outdated > 0 && ` ${outdated} site${outdated > 1 ? "s" : ""} can update from here.`}
            {manual > 0 && <> {manual} site{manual > 1 ? "s run" : " runs"} a version older than 0.3.0: install <a href="/wp-control-hub.zip" className="font-medium underline">the zip</a> by hand once.</>}
          </p>
          {outdated > 0 && (
            <form action={updateAllConnectors}>
              <SubmitButton variant="primary">Update {outdated} site{outdated > 1 ? "s" : ""}</SubmitButton>
            </form>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi icon="globe" label="Sites" tone={healthy === rows.length ? "ok" : "muted"} value={rows.length} sub={`${healthy} healthy · ${rows.length - healthy} to review`} />
        <Kpi icon="shield" label="Malware alerts" tone={malware ? "bad" : "ok"} value={malware ? `${malware} site${malware > 1 ? "s" : ""}` : "None"} sub={malware ? "Suspicious files found" : "All recent scans clean"} />
        <Kpi icon="refresh" label="Pending updates" tone={pendingTotal ? "warn" : "ok"} value={pendingTotal} sub={[failedTotal ? `${failedTotal} failed last time` : pendingTotal ? `Across ${count((x) => x.pending > 0)} site${count((x) => x.pending > 0) === 1 ? "" : "s"}` : "Everything current", proTotal > 0 && `+ ${proTotal} pro`].filter(Boolean).join(" · ")} />
        <Kpi icon="archive" label="Backed up in 48h" tone={backedUp === rows.length ? "ok" : "warn"} value={`${backedUp} / ${rows.length}`} sub={backedUp === rows.length ? "All sites covered" : `${rows.length - backedUp} need a backup`} />
      </div>

      <section className="overflow-hidden rounded-2xl border border-zinc-200/80 bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] dark:border-zinc-800 dark:bg-zinc-900">
        <div className="border-b border-zinc-100 px-5 py-3 dark:border-zinc-800">
          <SiteFilters hosts={hosts} host={hostFilter} q={q} shown={rows.length} total={orgRows.length} />
        </div>
        <div className="flex flex-col gap-3 border-b border-zinc-100 px-5 py-3.5 lg:flex-row lg:items-center lg:justify-between dark:border-zinc-800">
          <h2 className="text-[15px] font-semibold tracking-tight">{restricted && !tabs ? orgs[0]?.name : !orgFilter ? "All sites" : orgFilter === "none" ? "Sites without an organization" : orgNames.get(orgFilter)}</h2>
          <BulkBar action={bulkCommand} org={orgFilter} total={rows.filter((x) => !x.unconnected).length}
            shown={filtered ? rows.filter((x) => !x.unconnected).map((x) => x.s.id) : undefined} filters={{ host: hostFilter, q }}
            setHost={bulkSetHost} hostOptions={hostList} />
        </div>

        {/* table on wide screens */}
        <div className="hidden overflow-x-auto md:block">
        <table className="w-full whitespace-nowrap text-left text-sm">
          <thead className="bg-zinc-50/70 text-xs text-zinc-500 dark:bg-zinc-800/40">
            <tr>
              <th className="w-10 py-2.5 pl-5"><span className="sr-only">Select</span></th>
              {["Site", ...(showOrg ? ["Organization"] : []), "Health", "Security", "Updates", "Last backup", "Disk", "WordPress"].map((h) => <th key={h} className="px-5 py-2.5 font-medium">{h}</th>)}
              <th className="px-5 py-2.5"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
            {!rows.length && <tr><td colSpan={99} className="px-5 py-10 text-center text-zinc-500">No sites match{q ? ` “${q}”` : ""}{hostFilter ? ` on ${hostFilter}` : ""}.</td></tr>}
            {rows.map((x) => (
              <tr key={x.s.id} className="group relative hover:bg-zinc-50 dark:hover:bg-zinc-800/50">
                <td className="py-3.5 pl-5"><SiteCheck x={x} /></td>
                <td className="px-5 py-3.5">
                  <SiteName x={x} />
                  {x.running.length > 0 && <div className="mt-2"><RunningJobs jobs={x.running} /></div>}
                  {x.unconnected ? <div className="mt-2"><Badge tone="bad">Not connected</Badge></div> : x.backupOk && <div className="mt-2"><ConnectedBadge /></div>}
                </td>
                {showOrg && <td className="px-5 py-3.5 text-zinc-600 dark:text-zinc-400">{x.org ?? <Muted>–</Muted>}</td>}
                <td className="px-5 py-3.5"><HealthBadge tone={x.attention.tone} items={x.attention.items} /></td>
                <td className="px-5 py-3.5">{!x.scan ? <Muted>Not scanned</Muted> : !x.scan.ok ? <Badge tone="bad">Scan failed</Badge> : x.findings ? <Badge tone="bad">{x.findings} finding{x.findings > 1 ? "s" : ""}</Badge> : <Badge tone="ok">Clean</Badge>}</td>
                <td className="px-5 py-3.5"><span className="flex flex-wrap gap-1.5">{!x.st ? <Muted>Unknown</Muted> : x.pending ? <Badge tone="warn">{x.pending} pending</Badge> : !x.pro && <Badge tone="ok">Up to date</Badge>}{x.pro > 0 && <ProBadge n={x.pro} />}{x.failedUpdates > 0 && <Badge tone="bad">{x.failedUpdates} failed</Badge>}</span></td>
                <td className="px-5 py-3.5">{x.lastBackupAt ? <span className={now - x.lastBackupAt > 2 * 86_400_000 ? "text-amber-700 dark:text-amber-400" : ""}>{ago(x.lastBackupAt)}</span> : <Muted>Never</Muted>}</td>
                <td className="px-5 py-3.5"><DiskCell disk={x.disk} /></td>
                <td className="px-5 py-3.5 tabular-nums text-zinc-600 dark:text-zinc-400">{x.st?.wp ?? "–"}</td>
                <td className="px-5 py-3.5 text-right"><ReportLink id={x.s.id} name={x.name ?? host(x.s.url)} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>

        {/* cards on phones */}
        <ul className="divide-y divide-zinc-100 md:hidden dark:divide-zinc-800">
          {!rows.length && <li className="px-5 py-10 text-center text-sm text-zinc-500">No sites match{q ? ` “${q}”` : ""}{hostFilter ? ` on ${hostFilter}` : ""}.</li>}
          {rows.map((x) => (
            <li key={x.s.id} className="relative space-y-3 px-5 py-4">
              <div className="flex items-center gap-3"><SiteCheck x={x} /><SiteName x={x} /></div>
              <div className="flex flex-wrap gap-2">
                {showOrg && x.org && <Badge tone="muted">{x.org}</Badge>}
                <HealthBadge tone={x.attention.tone} items={x.attention.items} />
                <RunningJobs jobs={x.running} />
                {x.unconnected ? <Badge tone="bad">Not connected</Badge> : x.backupOk && <ConnectedBadge />}
                {x.findings > 0 && <Badge tone="bad">{x.findings} finding{x.findings > 1 ? "s" : ""}</Badge>}
                {x.pending > 0 && <Badge tone="warn">{x.pending} pending</Badge>}
                {x.pro > 0 && <ProBadge n={x.pro} />}
                {x.failedUpdates > 0 && <Badge tone="bad">{x.failedUpdates} update{x.failedUpdates > 1 ? "s" : ""} failed</Badge>}
                <Badge tone="muted">Backup {ago(x.lastBackupAt)}</Badge>
                {x.disk.free !== null && <Badge tone={x.disk.low ? "bad" : "muted"}>{bytes(x.disk.free)} free</Badge>}
              </div>
              <ReportLink id={x.s.id} name={x.name ?? host(x.s.url)} />
            </li>
          ))}
        </ul>
      </section>
    </div>
    </>
  );
}

type Server = NonNullable<ReturnType<typeof siteServer>>;

function serverTitle(sv: Server, shared: number) {
  return [sv.manual && `${sv.provider} (set by hand${sv.detected ? `; recognised as ${sv.detected}` : ""})`, sv.hostname, sv.ip && `IP ${sv.ip}`, sv.software, shared > 1 && `${shared} sites on this server`].filter(Boolean).join("\n");
}

// under the site's address: the host (Hostinger, Verpex…) or, if unknown, the machine; hostname, IP and neighbours on hover
function ServerLabel({ server, shared }: { server: Server; shared: number }) {
  return (
    <p title={serverTitle(server, shared)} className="mt-1 flex max-w-64 items-center gap-1.5 truncate text-xs text-zinc-500">
      <Icon name="server" className="size-3 shrink-0" />
      <span className="truncate"><span className="font-medium text-zinc-700 dark:text-zinc-300">{server.provider ?? server.machine}</span>{server.provider && server.machine && <> · {server.machine}</>}</span>
    </p>
  );
}

function SiteName({ x }: { x: { s: { id: string; url: string }; name?: string; server?: Server | null; shared?: number } }) {
  const label = x.name ?? host(x.s.url);
  return (
    <div className="flex min-w-0 items-center gap-3">
      <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-lg bg-gradient-to-br from-indigo-500 to-violet-600 text-sm font-semibold uppercase text-white">{label[0]}</span>
      <div className="min-w-0">
        {/* stretched link: the whole row/card is clickable */}
        <Link href={`/sites/${x.s.id}`} className="block truncate font-medium after:absolute after:inset-0 hover:underline">{label}</Link>
        {x.name && <p className="max-w-64 truncate text-xs text-zinc-500">{host(x.s.url)}</p>}
        {x.server && <ServerLabel server={x.server} shared={x.shared ?? 0} />}
      </div>
    </div>
  );
}

// the whole chain works: the hub reaches the site, and its latest backup made it to the Storage Box
function ConnectedBadge() {
  return <Badge tone="ok" title="The site's latest backup succeeded">Connected</Badge>;
}

function HealthBadge({ tone, items }: { tone: Tone; items: string[] }) {
  return <Badge tone={tone} title={items.join("\n") || undefined}>{tone === "ok" ? toneLabel.ok : `${toneLabel[tone as "warn" | "bad"]} · ${items.length}`}</Badge>;
}

// sits above the row's stretched link (relative z-10), so it opens the report instead of the site
function ReportLink({ id, name }: { id: string; name: string }) {
  return (
    <Link href={`/sites/${id}/report`} aria-label={`Report for ${name}`}
      className="relative z-10 inline-flex h-8 items-center gap-1.5 rounded-lg border border-zinc-200 bg-white px-2.5 text-xs font-medium text-zinc-700 hover:border-indigo-300 hover:text-indigo-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:border-indigo-500/50 dark:hover:text-indigo-300">
      <Icon name="report" className="size-3.5" /> Report
    </Link>
  );
}

function Muted({ children }: { children: React.ReactNode }) {
  return <span className="text-zinc-400 dark:text-zinc-500">{children}</span>;
}

function RunningJobs({ jobs }: { jobs: { job: string }[] }) {
  if (!jobs.length) return null;
  // short so the table doesn't widen; names on hover and on the site page
  return <span title={jobs.map((j) => j.job).join(", ")}><Running>{jobs.length > 1 ? `${jobs.length} running…` : "Running…"}<span className="sr-only">: {jobs.map((j) => j.job).join(", ")}</span></Running></span>;
}

const BULK: Record<string, string> = { status: "“Check for updates”", scan: "“Scan for malware”", connector: "Connector update" };

// above the row's stretched link; unconnected sites can't take commands
function SiteCheck({ x }: { x: { s: { id: string; url: string }; name?: string; unconnected: boolean } }) {
  return (
    <input type="checkbox" form="bulk" name="site" value={x.s.id} disabled={x.unconnected}
      aria-label={`Select ${x.name ?? host(x.s.url)}`} className="relative z-10 size-4 accent-indigo-600 disabled:opacity-30" />
  );
}
