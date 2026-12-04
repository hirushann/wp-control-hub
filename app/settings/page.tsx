import { notFound } from "next/navigation";
import { Suspense } from "react";
import { currentUser, saveBackupStorage, saveBoxSize, saveHistory, saveRetention, saveSchedule } from "@/app/actions";
import { SubmitButton } from "@/app/buttons";
import { Badge, bytes, Card, fmtDate, fmtDay, inputClass, Shell, Skeleton } from "@/app/ui";
import { getCloudflareContext } from "@opennextjs/cloudflare";
import { connection } from "next/server";
import { BOX_SIZES, boxSpace, type Env, getBoxSize, getHistoryDays, spaceSummary, type Storage, historyStats, getRetention, getSchedule, getSetting, nextRun, type Schedule, STORAGE_KEY, storageConfig, storageProtocol, storedBackupStats } from "@/lib/hub";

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
  const [sp, storage, inDashboard, schedule, retention] = await Promise.all([searchParams, storageConfig(env), getSetting(env, STORAGE_KEY), getSchedule(env), getRetention(env)]);
  const { error, saved, tested } = sp;
  const [stats, historyDays, history] = await Promise.all([storedBackupStats(env, retention), getHistoryDays(env), historyStats(env)]);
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
          <li><span className="font-medium text-zinc-900 dark:text-zinc-100">Back up &amp; install updates</span> takes a full backup first and rolls the site back if an update breaks it. Premium plugins without an update link are left alone.</li>
          <li>Buttons on the dashboard and in WordPress still work any time.</li>
        </ul>
      </Card>

      <section id="retention" className="scroll-mt-20 lg:col-span-2">
        <Card title="Backup retention" action={retention ? <Badge tone="ok">Keeping {retention.days} days{retention.old ? ` + 1 older` : ""}</Badge> : <Badge tone="warn">Keeping everything</Badge>}>
          {sp.retentionError && <p role="alert" className="mb-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-400">{String(sp.retentionError)}</p>}
          {sp.retained && <p role="status" className="mb-4 rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300">Saved. {retention ? `Old backups are deleted at ${pad(((schedule.hour + 23) % 24))}:00 (${schedule.tz}), an hour before the backups.` : "Nothing will be deleted."}</p>}
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">
            The Storage Box holds <span className="font-medium text-zinc-900 dark:text-zinc-100">{stats.count} backups{stats.count > 0 && ` (${bytes(stats.size)})`}</span> of {stats.sites} sites.
            {retention && (stats.expired ? <> The next clean-up deletes <span className="font-medium text-zinc-900 dark:text-zinc-100">{stats.expired} ({bytes(stats.expiredSize)})</span>.</> : " Nothing to delete right now.")}
          </p>
          <form action={saveRetention} className="group/ret space-y-4">
            <fieldset className="grid gap-2 sm:grid-cols-2">
              <legend className="sr-only">Which backups to keep</legend>
              <label className={option}>
                <input type="radio" name="mode" value="all" defaultChecked={!retention} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">Keep every backup</span><span className="block text-xs text-zinc-500">Nothing is ever deleted; the box keeps filling up.</span></span>
              </label>
              <label className={option}>
                <input type="radio" name="mode" value="limit" defaultChecked={Boolean(retention)} className="mt-0.5 accent-indigo-600" />
                <span><span className="block text-sm font-medium">Delete older backups</span><span className="block text-xs text-zinc-500">Choose how many days to keep.</span></span>
              </label>
            </fieldset>
            {/* hidden while "Keep every backup" is picked; plain CSS, so it works before any script loads */}
            <div className="space-y-4 group-has-[input[value=all]:checked]/ret:hidden">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="days" className="block text-sm font-medium">Keep backups for (days)</label>
                  <input id="days" name="days" type="number" min={1} max={365} defaultValue={retention?.days ?? 14} className={inputClass} />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="old" className="block text-sm font-medium">
                    <input type="checkbox" name="keepOld" defaultChecked={retention ? retention.old > 0 : true} className="mr-2 accent-indigo-600" />
                    Also keep one older backup, about this many days old
                  </label>
                  <input id="old" name="old" type="number" min={2} max={730} defaultValue={retention?.old || 60} className={inputClass} />
                </div>
              </div>
              <p className="text-xs text-zinc-500">
                Example: 14 and 60 keeps every backup from the last 14 days, plus one from about two months ago, so you can still go back before a problem nobody noticed for weeks.
                A site’s newest backup is always kept, even if it’s older. Deleted backups are removed from the Storage Box and from the lists; they can’t be brought back.
              </p>
            </div>
            <SubmitButton variant="primary">Save retention</SubmitButton>
          </form>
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
