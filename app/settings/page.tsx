import { notFound } from "next/navigation";
import { Suspense } from "react";
import { backupInitialFulls, bulkRemovePlugins, currentUser, deleteBackupsInRange, deleteOldBackups, saveBackupStorage, saveBoxSize, saveHistory, saveHosts, saveRetention, saveSchedule } from "@/app/actions";
import { SubmitButton } from "@/app/buttons";
import { Badge, bytes, Card, fmtDate, fmtDay, inputClass, Shell, Skeleton } from "@/app/ui";
import { getCloudflareContext } from "@opennextjs/cloudflare";
import { connection } from "next/server";
import { backupsBetween, BOX_SIZES, boxSpace, deleteRange, type Env, getSites, getBoxSize, getHistoryDays, spaceSummary, type Storage, historyStats, getRetention, getBackupPlan, DEFAULT_RETENTION, getHosts, getSchedule, getSetting, nextRun, oldFormatBackups, type Schedule, sitesWithoutFullBackup, STORAGE_KEY, storageConfig, storageProtocol, storedBackupStats } from "@/lib/hub";

export const metadata = { title: "Settings · WP Control Hub" };

export default function SettingsPage({ searchParams }: PageProps<"/settings">) {
  return (
    <Shell>
      <div className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
        <p className="mt-1 text-sm text-zinc-500">Hub-wide settings. Only super admins see this page.</p>
      </div>
      <Suspense fallback={<Skeleton rows={3} />}>
        <Settings searchParams={searchParams} />
      </Suspense>
    </Shell>
  );
}

async function Settings({ searchParams }: { searchParams: PageProps<"/settings">["searchParams"] }) {
  await connection();
  const me = await currentUser();
  if (me?.role !== "super") notFound();
  const env = getCloudflareContext().env as Env;
  const [sp, storage, inDashboard, schedule, retention, plan] = await Promise.all([searchParams, storageConfig(env), getSetting(env, STORAGE_KEY), getSchedule(env), getRetention(env), getBackupPlan(env)]);
  const { error, saved, tested } = sp;
  const [stats, historyDays, history, hosts, noFull] = await Promise.all([storedBackupStats(env, retention), getHistoryDays(env), historyStats(env), getHosts(env), sitesWithoutFullBackup(env)]);
  // what's in use now; with nothing saved, prefill the address and username from wrangler.jsonc
  const url = storage?.url ?? env.STORAGEBOX_URL ?? "";
  const user = storage?.user ?? env.STORAGEBOX_USER ?? "";
  const protocol = storage ? storageProtocol(storage) : "ftps"; // nothing working yet: suggest FTPS, which works with the FileZilla login
  const server = url.replace(/^[a-z]+:\/\//, "").replace(/:21$/, "");
  const option = "flex cursor-pointer items-start gap-3 rounded-lg border border-zinc-200 p-3 has-checked:border-indigo-600 has-checked:bg-indigo-50/60 dark:border-zinc-700 dark:has-checked:border-indigo-400 dark:has-checked:bg-indigo-500/10";

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      <Card title="Backup storage" className="lg:col-span-2"
        action={storage ? <Badge tone="ok">{inDashboard ? `Set up · ${protocol === "ftps" ? "FTPS" : "WebDAV"}` : "Set up in Cloudflare"}</Badge> : <Badge tone="bad">Not set up</Badge>}>
        {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(error)}</p>}
        {(saved || tested) && (
          <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">
            {saved ? "Connected and saved. The next backups go to this Storage Box." : "Connection works: the hub logged in and wrote a test file. Not saved yet."}
          </p>
        )}
        {!storage && !error && (
          <p className="mb-4 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-500/10 dark:text-amber-300">
            Backups, and the updates that wait for them, are skipped until a Storage Box is connected here.
          </p>
        )}
        <form action={saveBackupStorage} className="space-y-4">
          <fieldset className="space-y-1.5">
            <legend className="mb-1.5 block text-sm font-medium">Connection</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className={option}>
                <input type="radio" name="protocol" value="ftps" defaultChecked={protocol === "ftps"} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">FTPS</span><span className="block text-xs text-zinc-500">FTP with TLS encryption, port 21. Same login as FileZilla.</span></span>
              </label>
              <label className={option}>
                <input type="radio" name="protocol" value="webdav" defaultChecked={protocol === "webdav"} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">WebDAV</span><span className="block text-xs text-zinc-500">HTTPS. WebDAV must be turned on for the box in Hetzner.</span></span>
              </label>
            </div>
          </fieldset>
          <div className="space-y-1.5">
            <label htmlFor="server" className="block text-sm font-medium">Server</label>
            <input id="server" name="server" required defaultValue={server} placeholder="u123456.your-storagebox.de" autoComplete="off" autoCapitalize="none" spellCheck={false} className={inputClass} />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="user" className="block text-sm font-medium">Username</label>
              <input id="user" name="user" required defaultValue={user} placeholder="u123456" autoComplete="off" autoCapitalize="none" spellCheck={false} className={inputClass} />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="password" className="block text-sm font-medium">Password</label>
              <input id="password" name="password" type="password" required={!storage} autoComplete="new-password"
                placeholder={storage ? "Saved: leave empty to keep" : ""} className={inputClass} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <SubmitButton variant="primary" name="do" value="save">Connect &amp; save</SubmitButton>
            <SubmitButton name="do" value="test">Test connection</SubmitButton>
          </div>
        </form>
      </Card>

      <Card title="Where to find these">
        <ol className="list-decimal space-y-2 pl-4 text-sm text-zinc-600 dark:text-zinc-400">
          <li>Hetzner → Storage Box → your box: the username is shown there (<code>u123456</code>) and the server is <code>u123456.your-storagebox.de</code>. A sub-account works too.</li>
          <li>FTPS uses the same login as FileZilla. For WebDAV, turn on <span className="font-medium text-zinc-900 dark:text-zinc-100">WebDAV</span> in the box’s settings first.</li>
          <li>Reset the password there if you don’t have it.</li>
        </ol>
        <p className="mt-4 text-xs text-zinc-500">
          SFTP isn’t supported; FTPS is always encrypted, never plain FTP. Sites never see this login; they upload through the hub.
          “Connect &amp; save” only saves a login that works.
        </p>
      </Card>

      {storage && (
        <section id="space" className="scroll-mt-20 lg:col-span-2">
          <Suspense fallback={<Card title="Storage Box space"><Skeleton rows={2} /></Card>}>
            <SpaceCard storage={storage} hub={stats} sized={Boolean(sp.sized)} />
          </Suspense>
        </section>
      )}

      <section id="schedule" className="scroll-mt-20 lg:col-span-2">
        <ScheduleCard schedule={schedule} saved={Boolean(sp.scheduled)} error={sp.scheduleError ? String(sp.scheduleError) : undefined} />
      </section>
      <Card title="How the schedule works">
        <ul className="list-disc space-y-2 pl-4 text-sm text-zinc-600 dark:text-zinc-400">
          <li>Every site gets the same schedule. Backups, updates and scans start at the start time; update checks repeat through the day.</li>
          <li><span className="font-medium text-zinc-900 dark:text-zinc-100">Back up &amp; install updates</span> takes a full backup first and rolls the site back if an update breaks it. Pro (paid) plugins are left alone: tick them on the site’s page.</li>
          <li>Buttons on the dashboard and in WordPress still work any time.</li>
        </ul>
      </Card>

      <section id="retention" className="scroll-mt-20 lg:col-span-2">
        <Card title="Backup plan & retention" action={retention
          ? <Badge tone="ok">{`Daily ${retention.days} days · monthly ${retention.months ? `${retention.months} months` : "forever"}${retention.initial ? " · first forever" : ""}`}</Badge>
          : <Badge tone="warn">Keeping everything</Badge>}>
          {sp.retentionError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(sp.retentionError)}</p>}
          {sp.retained && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Saved. {retention ? `Old backups are deleted at ${pad(((schedule.hour + 23) % 24))}:00 (${schedule.tz}), an hour before the backups.` : "Nothing will be deleted."}</p>}
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            The Storage Box holds <span className="font-medium text-zinc-900 dark:text-zinc-100">{stats.count} backups{stats.count > 0 && ` (${bytes(stats.size)})`}</span> of {stats.sites} sites.
            {retention && (stats.expired ? <> The next clean-up deletes <span className="font-medium text-zinc-900 dark:text-zinc-100">{stats.expired} ({bytes(stats.expiredSize)})</span>.</> : " Nothing to delete right now.")}
          </p>
          {sp.initial && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Started full backups on {String(sp.initial)} sites. Big sites can take hours; Activity shows each as it finishes.</p>}
          {noFull.length > 0 && !sp.initial && (
            <form action={backupInitialFulls} className="mb-6 flex flex-col gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950 sm:flex-row sm:items-center sm:justify-between dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-100">
              <p><span className="font-semibold">{noFull.length} site{noFull.length > 1 ? "s have" : " has"} no initial full backup in the current format</span> (only older single-zip ones, or none). The next scheduled run makes one; or start them now, without updates.</p>
              <SubmitButton variant="primary" confirm={`Start a full backup (database + files, no updates) on ${noFull.length} sites now?`}>Make full backups now</SubmitButton>
            </form>
          )}
          <form action={saveRetention} className="group/ret space-y-6">
            <div className="space-y-3">
              <h3 className="text-sm font-semibold">What the scheduled backups contain</h3>
              <fieldset className="grid gap-2 sm:grid-cols-2">
                <legend className="sr-only">Daily backups</legend>
                <label className={option}>
                  <input type="radio" name="daily" value="db" defaultChecked={plan.daily === "db"} className="mt-0.5 accent-indigo-600" />
                  <span><span className="block text-sm font-medium">Daily: database only <span className="font-normal text-zinc-500">(default)</span></span><span className="block text-xs text-zinc-500">Small and fast. Enough to undo a bad update: updated plugins and themes are put back from their own copies.</span></span>
                </label>
                <label className={option}>
                  <input type="radio" name="daily" value="both" defaultChecked={plan.daily === "both"} className="mt-0.5 accent-indigo-600" />
                  <span><span className="block text-sm font-medium">Daily: database + files</span><span className="block text-xs text-zinc-500">A full backup every time; uses far more space.</span></span>
                </label>
              </fieldset>
              <div className="flex flex-wrap items-center gap-2 text-sm group-has-[input[name=daily][value=both]:checked]/ret:opacity-50">
                <label className="inline-flex items-center gap-2">
                  <input type="checkbox" name="monthly" defaultChecked={plan.monthly} className="size-4 accent-indigo-600" />
                  One full backup (database + files) a month, on day
                </label>
                <label htmlFor="monthDay" className="sr-only">Day of the month</label>
                <select id="monthDay" name="monthDay" defaultValue={plan.monthDay} className={`${inputClass} w-20`}>
                  {Array.from({ length: 28 }, (_, i) => <option key={i + 1} value={i + 1}>{i + 1}</option>)}
                </select>
              </div>
              <p className="text-xs text-zinc-500">
                A site with no full backup on the Storage Box (a new site, say) gets one at the next run, whatever the day. A run missed on the month’s day catches up at the next one.
                Backups run at the time set under Schedule; “Back up now” buttons still make whatever you pick.
              </p>
            </div>

            <div className="space-y-3">
              <h3 className="text-sm font-semibold">Which backups to keep</h3>
              <fieldset className="grid gap-2 sm:grid-cols-2">
                <legend className="sr-only">Which backups to keep</legend>
                <label className={option}>
                  <input type="radio" name="mode" value="all" defaultChecked={!retention} className="mt-0.5 accent-indigo-600" />
                  <span><span className="block text-sm font-medium">Keep every backup</span><span className="block text-xs text-zinc-500">Nothing is ever deleted; the box keeps filling up.</span></span>
                </label>
                <label className={option}>
                  <input type="radio" name="mode" value="limit" defaultChecked={Boolean(retention)} className="mt-0.5 accent-indigo-600" />
                  <span><span className="block text-sm font-medium">Delete by these rules</span><span className="block text-xs text-zinc-500">First backup, monthly and daily backups, each kept as long as you choose.</span></span>
                </label>
              </fieldset>
              {/* hidden while "Keep every backup" is picked; plain CSS, so it works before any script loads */}
              <div className="space-y-4 group-has-[input[value=all]:checked]/ret:hidden">
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" name="initial" defaultChecked={retention?.initial ?? DEFAULT_RETENTION.initial} className="mt-0.5 size-4 accent-indigo-600" />
                  <span><span className="font-medium">Keep each site’s first full backup forever</span> <span className="text-zinc-500">(default)</span><span className="block text-xs text-zinc-500">The site as it was when the hub first backed it up, to go back to whatever happens later.</span></span>
                </label>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label htmlFor="months" className="block text-sm font-medium">Keep monthly full backups for (months)</label>
                    <input id="months" name="months" type="number" min={0} max={120} defaultValue={retention?.months ?? DEFAULT_RETENTION.months} className={inputClass} />
                    <p className="text-xs text-zinc-500">0 keeps every month’s full backup forever.</p>
                  </div>
                  <div className="space-y-1.5">
                    <label htmlFor="days" className="block text-sm font-medium">Keep daily backups for (days)</label>
                    <input id="days" name="days" type="number" min={1} max={365} defaultValue={retention?.days ?? DEFAULT_RETENTION.days} className={inputClass} />
                    <p className="text-xs text-zinc-500">Every other backup: the daily ones, and full ones made by hand.</p>
                  </div>
                </div>
                <p className="text-xs text-zinc-500">
                  A month’s full backup is the first full one made that month (UTC). A site’s newest backup and newest full backup are always kept, even if they’re older.
                  Deleted backups are removed from the Storage Box and from the lists; they can’t be brought back.
                </p>
              </div>
            </div>
            <SubmitButton variant="primary">Save backup plan</SubmitButton>
          </form>
        </Card>
      </section>

      {storage && (
        <section id="delete" className="scroll-mt-20 lg:col-span-2">
          <Suspense fallback={<Card title="Delete backups"><Skeleton rows={2} /></Card>}>
            <DeleteCard sp={sp} />
          </Suspense>
        </section>
      )}

      <section id="plugins" className="scroll-mt-20 lg:col-span-2">
        <Card title="Remove plugins">
          {sp.pluginsError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(sp.pluginsError)}</p>}
          {sp.removing && (
            <div role="status" className="mb-4 space-y-1 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">
              <p>Removing on {String(sp.removing)} sites. Each site’s result shows in Activity under “Users, plugins & site settings”.</p>
              {sp.noBackup && <p className="text-amber-800 dark:text-amber-300">Skipped, no full backup in storage: {String(sp.noBackup)}</p>}
              {sp.oldConnector && <p className="text-amber-800 dark:text-amber-300">Skipped, connector older than 0.13.11: {String(sp.oldConnector)}</p>}
            </div>
          )}
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            Deactivates and deletes these plugins on every connected site, like Plugins → Delete in WordPress, which also runs the plugin’s own uninstall (its settings go).
            Only sites with a full backup in storage are included, so a site can be put back as it was; sites without the plugin just report it as not installed.
          </p>
          <form action={bulkRemovePlugins} className="space-y-3">
            <label htmlFor="plugins" className="block text-sm font-medium">Plugin files, one per line</label>
            <textarea id="plugins" name="plugins" required rows={3} placeholder={"wpvivid-backuprestore/wpvivid-backuprestore.php\nwpvivid-backup-pro/wpvivid-backup-pro.php"} className={`${inputClass} font-mono`} />
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="sure" className="size-4 accent-red-600" /> I understand removed plugins and their settings can’t be brought back from here</label>
            <SubmitButton variant="primary">Remove from all sites</SubmitButton>
          </form>
        </Card>
      </section>

      <section id="hosts" className="scroll-mt-20 lg:col-span-2">
        <Card title="Hosts" action={<Badge tone="muted">{hosts.length} host{hosts.length === 1 ? "" : "s"}</Badge>}>
          {sp.hostsError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(sp.hostsError)}</p>}
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            The hosting companies you can pick for a site (on its page, or for ticked sites on the dashboard). Hostinger, Verpex and others are also recognised automatically from the server’s name.
          </p>
          <ul className="mb-4 flex flex-wrap gap-2">
            {hosts.map((h) => (
              <li key={h}>
                <form action={saveHosts} className="inline-flex items-center gap-1 rounded-full border border-zinc-200 py-1 pr-1 pl-3 text-sm dark:border-zinc-700">
                  {h}
                  <input type="hidden" name="remove" value={h} />
                  <button aria-label={`Remove ${h}`} title="Remove" className="grid size-6 place-items-center rounded-full text-zinc-400 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10">×</button>
                </form>
              </li>
            ))}
            {!hosts.length && <li className="text-sm text-zinc-500">No hosts yet.</li>}
          </ul>
          <form action={saveHosts} className="flex max-w-md gap-2">
            <label htmlFor="host_name" className="sr-only">New host</label>
            <input id="host_name" name="name" required maxLength={40} placeholder="e.g. TransIP" className={inputClass} />
            <SubmitButton variant="primary">Add host</SubmitButton>
          </form>
          <p className="mt-3 text-xs text-zinc-500">Removing a host only takes it off this list; sites already set to it keep it until you change them.</p>
        </Card>
      </section>

      <section id="history" className="scroll-mt-20 lg:col-span-2">
        <Card title="Activity history" action={<Badge tone="muted">{historyDays === null ? "Kept forever" : `Kept ${historyDays} days`}</Badge>}>
          {sp.historyError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(sp.historyError)}</p>}
          {sp.history && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Saved. {historyDays === null ? "Nothing will be deleted." : `Older results are deleted nightly at ${pad((schedule.hour + 23) % 24)}:00 (${schedule.tz}).`}</p>}
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            The hub holds <span className="font-medium text-zinc-900 dark:text-zinc-100">{history.n.toLocaleString("en-GB")} results</span>{history.oldest && <>, the oldest from {fmtDay(history.oldest)}</>}.
          </p>
          <form action={saveHistory} className="group/hist space-y-4">
            <fieldset className="grid gap-2 sm:grid-cols-2">
              <legend className="sr-only">How long to keep the activity history</legend>
              <label className={option}>
                <input type="radio" name="mode" value="days" defaultChecked={historyDays !== null} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">Delete older results</span><span className="block text-xs text-zinc-500">Keeps the hub’s database small.</span></span>
              </label>
              <label className={option}>
                <input type="radio" name="mode" value="forever" defaultChecked={historyDays === null} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">Keep forever</span><span className="block text-xs text-zinc-500">The database keeps growing.</span></span>
              </label>
            </fieldset>
            <div className="max-w-xs space-y-1.5 group-has-[input[value=forever]:checked]/hist:hidden">
              <label htmlFor="history_days" className="block text-sm font-medium">Keep the history for (days)</label>
              <input id="history_days" name="days" type="number" min={7} max={730} defaultValue={historyDays ?? 90} className={inputClass} />
            </div>
            <p className="text-xs text-zinc-500">
              Applies to the Activity page and each site’s activity. Each site’s latest result of every kind, and the records of backups still on the Storage Box, are always kept.
              This is the hub’s history; the log inside each WordPress site keeps its own last 200 entries.
            </p>
            <SubmitButton variant="primary">Save history setting</SubmitButton>
          </form>
        </Card>
      </section>
    </div>
  );
}

const pad = (h: number) => String(h).padStart(2, "0");
const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

function ScheduleCard({ schedule: s, saved, error }: { schedule: Schedule; saved: boolean; error?: string }) {
  const zones = ["UTC", ...Intl.supportedValuesOf("timeZone").filter((z) => z !== "UTC")];
  const now = Date.now();
  const when = (job: "check" | "backup" | "scan") => {
    const at = nextRun(s, job, now);
    return at ? new Intl.DateTimeFormat("en-GB", { timeZone: s.tz, weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }).format(at) : "off";
  };
  const select = (name: string, value: string | number, options: [string | number, string][], label: string) => (
    <div className="space-y-1.5">
      <label htmlFor={name} className="block text-sm font-medium">{label}</label>
      <select id={name} name={name} defaultValue={String(value)} className={inputClass}>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
    </div>
  );
  const every: [number, string][] = [[1, "Every day"], [2, "Every 2 days"], [7, "Once a week"]];
  return (
    <Card title="Schedule">
      {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{error}</p>}
      {saved && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Schedule saved.</p>}
      <form action={saveSchedule} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          {select("tz", s.tz, zones.map((z) => [z, z.replace(/_/g, " ")]), "Time zone")}
          {select("hour", s.hour, Array.from({ length: 24 }, (_, h) => [h, `${pad(h)}:00`]), "Start time")}
          {select("backup", s.backup, [["update", "Back up & install updates"], ["backup", "Back up only"], ["off", "Off"]], "Scheduled backups")}
          {select("backupEvery", s.backupEvery, every, "How often")}
          {select("scan", s.scan, [...every, [0, "Off"]], "Malware scan")}
          {select("day", s.day, DAYS.map((d, i) => [i, d]), "Day for weekly runs")}
          {select("checks", s.checks, [[1, "Every hour"], [3, "Every 3 hours"], [6, "Every 6 hours"], [12, "Every 12 hours"], [24, "Once a day, at the start time"]], "Check for updates")}
        </div>
        <dl className="grid gap-2 rounded-lg bg-zinc-50 p-3 text-sm sm:grid-cols-3 dark:bg-zinc-800/50">
          <div><dt className="text-xs text-zinc-500">Next backup</dt><dd className="font-medium">{when("backup")}</dd></div>
          <div><dt className="text-xs text-zinc-500">Next malware scan</dt><dd className="font-medium">{when("scan")}</dd></div>
          <div><dt className="text-xs text-zinc-500">Next update check</dt><dd className="font-medium">{when("check")}</dd></div>
        </dl>
        <p className="text-xs text-zinc-500">Times shown are for the saved schedule, in its time zone. Save to apply changes.</p>
        <SubmitButton variant="primary">Save schedule</SubmitButton>
      </form>
    </Card>
  );
}

// free space as the box reports it now (cached 10 min), used/total from the picked plan size, and the hub's share
async function SpaceCard({ storage, hub, sized }: { storage: Storage; hub: { count: number; size: number }; sized: boolean }) {
  const env = getCloudflareContext().env as Env;
  const [space, size] = await Promise.all([boxSpace(env, storage), getBoxSize(env)]);
  const s = spaceSummary(space, size);
  const tooSmall = size !== null && space.free !== null && space.free > size;
  const other = s.used !== null ? Math.max(0, s.used - hub.size) : null;
  const hubPct = s.total ? (hub.size / s.total) * 100 : 0;
  const stat = (label: string, value: string, note?: string) => (
    <div><dt className="text-xs text-zinc-500">{label}</dt><dd className="text-lg font-semibold tabular-nums">{value}</dd>{note && <dd className="text-xs text-zinc-500">{note}</dd>}</div>
  );
  return (
    <Card title="Storage Box space"
      action={s.pct !== null ? <Badge tone={s.low ? "bad" : s.pct >= 75 ? "warn" : "ok"}>{s.pct}% used</Badge> : space.free !== null ? <Badge tone="muted">{bytes(space.free)} free</Badge> : null}>
      {sized && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Box size saved.</p>}
      {space.error && (
        <p role="alert" className="mb-4 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-500/10 dark:text-amber-300">
          Couldn’t read the space just now ({space.error}).{space.free !== null && ` Showing the reading from ${fmtDate(space.at)}.`}
        </p>
      )}
      {s.pct !== null && (
        <div className="mb-4">
          <div className="flex h-3 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800" role="img" aria-label={`${s.pct}% of the Storage Box used`}>
            <div className="bg-indigo-600 dark:bg-indigo-400" style={{ width: `${Math.min(hubPct, s.pct)}%` }} />
            <div className={s.low ? "bg-red-500" : "bg-zinc-400 dark:bg-zinc-500"} style={{ width: `${Math.max(0, s.pct - hubPct)}%` }} />
          </div>
          <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-zinc-500">
            <span><span className="mr-1.5 inline-block size-2 rounded-full bg-indigo-600 dark:bg-indigo-400" />Backups from this hub</span>
            <span><span className={`mr-1.5 inline-block size-2 rounded-full ${s.low ? "bg-red-500" : "bg-zinc-400 dark:bg-zinc-500"}`} />Other files and snapshots</span>
            <span><span className="mr-1.5 inline-block size-2 rounded-full bg-zinc-100 ring-1 ring-zinc-300 dark:bg-zinc-800 dark:ring-zinc-600" />Free</span>
          </p>
        </div>
      )}
      <dl className="grid gap-4 sm:grid-cols-4">
        {stat("Free", space.free !== null ? bytes(space.free) : "Unknown", s.low ? "Less than 10% left" : undefined)}
        {stat("Used", s.used !== null ? bytes(s.used) : "Pick the box size", undefined)}
        {stat("Box size", s.total !== null ? bytes(s.total) : "Not set")}
        {stat("Backups from this hub", hub.count ? bytes(hub.size) : "None yet", `${hub.count} backups${other !== null ? ` · other files ${bytes(other)}` : ""}`)}
      </dl>
      {s.low && <p className="mt-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">The Storage Box is almost full. Backups fail when it runs out: shorten the backup retention below, delete old files on the box, or upgrade the box at Hetzner.</p>}
      {tooSmall && <p className="mt-4 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-500/10 dark:text-amber-300">The box has more free space than the size picked, so the box is bigger: pick its real size.</p>}
      <form action={saveBoxSize} className="mt-4 flex flex-wrap items-end gap-2">
        <div className="space-y-1.5">
          <label htmlFor="size" className="block text-sm font-medium">Box size (your Hetzner plan)</label>
          <select id="size" name="size" defaultValue={size ? String(size) : ""} className={inputClass}>
            <option value="">I don’t know</option>
            {BOX_SIZES.map((b, i) => <option key={b} value={b}>{b / 1e12} TB (BX{["11", "21", "31", "41"][i]})</option>)}
          </select>
        </div>
        <SubmitButton>Save size</SubmitButton>
      </form>
      <p className="mt-3 text-xs text-zinc-500">
        {storageProtocol(storage) === "ftps" ? "Over FTPS the box only tells the hub its free space, so used space is worked out from the size picked here." : "Read from the box over WebDAV."}
        {" "}Checked {fmtDate(space.at)}; refreshed at most every 10 minutes. Used space includes Hetzner snapshots and files that didn’t come from this hub.
      </p>
    </Card>
  );
}

type SP = Awaited<PageProps<"/settings">["searchParams"]>;
const one = (v: SP[string]) => (Array.isArray(v) ? v[0] : v) ?? "";

// pick a month or a date range → "Show backups" lists what would go → tick the box → delete
async function DeleteCard({ sp }: { sp: SP }) {
  const env = getCloudflareContext().env as Env;
  const f = { mode: one(sp.delMode) || "month", month: one(sp.delMonth), from: one(sp.delFrom), to: one(sp.delTo) };
  const range = sp.del ? deleteRange(f) : null;
  const [found, sites, old] = await Promise.all([range ? backupsBetween(env, range.from, range.to) : null, getSites(env), oldFormatBackups(env)]);
  const hostOf = new Map(sites.map((x) => [x.id, x.url.replace(/^https?:\/\/(www\.)?/, "").replace(/\/$/, "")]));
  const deleted = sp.deleted !== undefined ? Number(one(sp.deleted)) : null;
  const failed = Number(one(sp.deleteFailed) || 0);
  const option = "flex cursor-pointer items-start gap-3 rounded-lg border border-zinc-200 p-3 has-checked:border-indigo-600 has-checked:bg-indigo-50/60 dark:border-zinc-700 dark:has-checked:border-indigo-400 dark:has-checked:bg-indigo-500/10";
  const label = range ? (f.mode === "month"
    ? new Date(range.from).toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" })
    : `${fmtDay(range.from)} – ${fmtDay(range.to - 86_400_000)}`) : "";
  const hidden = (
    <>
      <input type="hidden" name="delMode" value={f.mode} />
      <input type="hidden" name="delMonth" value={f.month} />
      <input type="hidden" name="delFrom" value={f.from} />
      <input type="hidden" name="delTo" value={f.to} />
    </>
  );
  return (
    <Card title="Delete backups">
      {deleted !== null && (
        <p role="status" className={`mb-4 rounded-lg px-3 py-2 text-sm ${failed > 0 ? "bg-amber-50 text-amber-800 dark:bg-amber-500/10 dark:text-amber-300" : "bg-emerald-50 text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300"}`}>
          Deleted {deleted} {deleted === 1 ? "backup" : "backups"}{deleted > 0 && ` (${bytes(Number(one(sp.deletedSize)))})`} from the Storage Box.
          {failed > 0 && ` ${failed} couldn’t be deleted right now and are still listed; try again later.`}
          {sp.deleteError && ` The Storage Box couldn’t be reached: ${one(sp.deleteError)}`}
        </p>
      )}
      {old.backups.length > 0 && (
        <form action={deleteOldBackups} className="mb-6 space-y-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-100">
          <p>
            <span className="font-semibold">{old.backups.length} old single-zip backups ({bytes(old.size)}) on {old.sites} sites</span> are from before backups came in volumes.
            Each of those sites now has a full backup in volumes; a site without one keeps its old ones, and every site keeps its newest backup.
          </p>
          {sp.oldError && <p role="alert" className="text-red-700 dark:text-red-400">{one(sp.oldError)}</p>}
          <label className="flex items-center gap-2"><input type="checkbox" name="sure" className="size-4 accent-red-600" /> I understand these can’t be brought back</label>
          <SubmitButton variant="primary">Delete old single-zip backups</SubmitButton>
        </form>
      )}
      {sp.delError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{one(sp.delError)}</p>}
      {sp.del && !range && !sp.delError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">Pick a month, or a start and end date (the end can’t be before the start).</p>}
      <form method="get" action="/settings#delete" className="group/del space-y-4">
        <input type="hidden" name="del" value="1" />
        <fieldset className="grid gap-2 sm:grid-cols-2">
          <legend className="sr-only">Which backups</legend>
          <label className={option}>
            <input type="radio" name="delMode" value="month" defaultChecked={f.mode !== "range"} className="mt-0.5 accent-indigo-600" />
            <span><span className="block text-sm font-medium">A month</span><span className="block text-xs text-zinc-500">Every backup made in that month.</span></span>
          </label>
          <label className={option}>
            <input type="radio" name="delMode" value="range" defaultChecked={f.mode === "range"} className="mt-0.5 accent-indigo-600" />
            <span><span className="block text-sm font-medium">Date range</span><span className="block text-xs text-zinc-500">From one day to another, both included.</span></span>
          </label>
        </fieldset>
        <div className="max-w-xs space-y-1.5 group-has-[input[value=range]:checked]/del:hidden">
          <label htmlFor="delMonth" className="block text-sm font-medium">Month</label>
          <input id="delMonth" name="delMonth" type="month" defaultValue={f.month} className={inputClass} />
        </div>
        <div className="hidden gap-4 group-has-[input[value=range]:checked]/del:grid sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="delFrom" className="block text-sm font-medium">From</label>
            <input id="delFrom" name="delFrom" type="date" defaultValue={f.from} className={inputClass} />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="delTo" className="block text-sm font-medium">To</label>
            <input id="delTo" name="delTo" type="date" defaultValue={f.to} className={inputClass} />
          </div>
        </div>
        <SubmitButton>Show backups</SubmitButton>
      </form>

      {found && (
        <div className="mt-5 border-t border-zinc-200 pt-5 dark:border-zinc-800">
          {found.backups.length === 0 ? (
            <p className="text-sm text-zinc-600 dark:text-zinc-400">No backups to delete from {label}.{found.keptNewest > 0 && ` ${found.keptNewest} are a site’s newest backup, which is always kept.`}</p>
          ) : (
            <>
              <p className="mb-3 text-sm text-zinc-600 dark:text-zinc-400">
                <span className="font-medium text-zinc-900 dark:text-zinc-100">{found.backups.length} backups ({bytes(found.size)})</span> of {found.sites} {found.sites === 1 ? "site" : "sites"} from {label}.
                {found.keptNewest > 0 && ` ${found.keptNewest} more ${found.keptNewest === 1 ? "is a site’s" : "are sites’"} newest backup and ${found.keptNewest === 1 ? "stays" : "stay"}.`}
                {found.skippedRestoring > 0 && ` ${found.skippedRestoring} of a site being restored right now are skipped.`}
              </p>
              <ul className="mb-4 max-h-64 divide-y divide-zinc-100 overflow-y-auto rounded-lg border border-zinc-200 text-sm dark:divide-zinc-800 dark:border-zinc-800">
                {found.backups.map((b) => (
                  <li key={b.id} className="flex justify-between gap-3 px-3 py-1.5">
                    <span className="truncate">{hostOf.get(b.site_id) ?? b.site_id}</span>
                    <span className="shrink-0 tabular-nums text-zinc-500">{fmtDate(b.created_at)} · {bytes(b.size ?? 0)}</span>
                  </li>
                ))}
              </ul>
              <form action={deleteBackupsInRange} className="space-y-3">
                {hidden}
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" name="sure" required className="mt-0.5 accent-red-600" />
                  <span>Delete these {found.backups.length} backups from the Storage Box. They can’t be brought back.</span>
                </label>
                <SubmitButton variant="danger">Delete {found.backups.length} backups</SubmitButton>
              </form>
            </>
          )}
        </div>
      )}
      <p className="mt-4 text-xs text-zinc-500">
        Dates are in UTC and cover all sites. Each site’s newest backup is always kept, so no site is left without one.
        Only backups made by this hub are deleted; other files on the Storage Box are left alone.
      </p>
    </Card>
  );
}
