import { getCloudflareContext } from "@opennextjs/cloudflare";
import Link from "next/link";
import { connection } from "next/server";
import { Suspense } from "react";
import { currentUser } from "@/app/actions";
import { AutoRefresh } from "@/app/buttons";
import { reportDetail } from "@/app/report-text";
import { ago, Card, fmtDate, host, inputClass, Running, Shell, Skeleton } from "@/app/ui";
import { activity, ACTIVITY_KINDS, type ActivityKind, activityLog, canSee, type Env, getSites } from "@/lib/hub";

export const metadata = { title: "Activity · WP Control Hub" };

const PERIODS = { "1": "Last 24 hours", "7": "Last 7 days", "30": "Last 30 days", "90": "Last 3 months", all: "All kept history" } as const;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";

export default function ActivityPage({ searchParams }: PageProps<"/activity">) {
  return (
    <Shell>
      <div className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight">Activity</h1>
        <p className="mt-1 text-sm text-zinc-500">What the hub is running on your sites right now, and everything it did. Updates by itself.</p>
      </div>
      <Suspense fallback={<Skeleton rows={4} />}>
        <Activity searchParams={searchParams} />
      </Suspense>
    </Shell>
  );
}

async function Activity({ searchParams }: { searchParams: PageProps<"/activity">["searchParams"] }) {
  await connection();
  const env = getCloudflareContext().env as Env;
  // eslint-disable-next-line react-hooks/purity -- server component, rendered per request
  const now = Date.now();
  const [me, sites, { running }, sp] = await Promise.all([currentUser(), getSites(env), activity(env, now), searchParams]);
  // managers limited to some organizations only see their sites' jobs
  const visible = new Map(sites.filter((s) => canSee(me, s)).map((s) => [s.id, s]));
  const jobs = running.filter((j) => visible.has(j.site_id));

  // filters come from the form below (GET), so a filtered view can be bookmarked or shared
  const q = one(sp.site).trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const kind = (Object.hasOwn(ACTIVITY_KINDS, one(sp.kind)) ? one(sp.kind) : "") as ActivityKind | "";
  const result = one(sp.result) === "ok" || one(sp.result) === "failed" ? (one(sp.result) as "ok" | "failed") : "";
  const period = (Object.hasOwn(PERIODS, one(sp.period)) ? one(sp.period) : "7") as keyof typeof PERIODS;
  const before = Number(one(sp.before)) || undefined;
  const matching = [...visible.values()].filter((s) => !q || host(s.url).toLowerCase().includes(q));
  const filtered = Boolean(q || kind || result || period !== "7");
  const { reports: results, more } = await activityLog(env, {
    // all sites and no restriction: no site list needed
    siteIds: q || matching.length !== sites.length ? matching.map((s) => s.id) : undefined,
    kind: kind || undefined, result: result || undefined,
    since: period === "all" ? undefined : now - Number(period) * 86_400_000,
    before, limit: 100,
  });
  const params = (extra: Record<string, string>) => new URLSearchParams({ ...(q && { site: one(sp.site) }), ...(kind && { kind }), ...(result && { result }), period, ...extra }).toString();
  const withPct = jobs.filter((j) => j.progress?.pct != null);
  const overall = withPct.length ? Math.round(withPct.reduce((t, j) => t + (j.progress!.pct ?? 0), 0) / withPct.length) : null;

  return (
    <div className="space-y-6">
      <AutoRefresh seconds={jobs.length ? 5 : 30} />
      <Card title="Running now" action={jobs.length > 0 && <Running>{jobs.length} {jobs.length === 1 ? "job" : "jobs"}{overall != null && ` · ${overall}% on average`}</Running>}>
        {jobs.length ? (
          <ul className="divide-y divide-zinc-100 dark:divide-zinc-800">
            {jobs.map((j) => {
              const site = visible.get(j.site_id)!;
              const p = j.progress;
              const waiting = !p && now - j.created_at < 2 * 60_000;
              const step = p ? p.step : waiting ? "Waiting for the site to start…" : "Running (this site’s connector doesn’t report progress; update it to 0.11.0)";
              return (
                <li key={j.id} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-sm">
                    <p className="min-w-0">
                      <Link href={`/sites/${site.id}`} className="font-medium hover:underline">{host(site.url)}</Link>
                      <span className="text-zinc-500"> · {j.job}</span>
                    </p>
                    <p className="text-xs text-zinc-500">started {ago(j.created_at)}{p && ` · last update ${ago(p.updated_at)}`}</p>
                  </div>
                  <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{step}</p>
                  <div className="mt-2 flex items-center gap-3">
                    {p?.pct != null ? (
                      <div role="progressbar" aria-label={`${host(site.url)} ${j.job}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={p.pct}
                        className="h-2 flex-1 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800">
                        <div className="h-full rounded-full bg-indigo-600 transition-[width] duration-700 dark:bg-indigo-400" style={{ width: `${p.pct}%` }} />
                      </div>
                    ) : (
                      <div role="progressbar" aria-label={`${host(site.url)} ${j.job}`} aria-valuetext="In progress" className="h-2 flex-1 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800">
                        <div className="h-full w-1/3 animate-pulse rounded-full bg-indigo-300 motion-reduce:animate-none dark:bg-indigo-500/50" />
                      </div>
                    )}
                    <span className="w-10 text-right text-sm font-medium tabular-nums">{p?.pct != null ? `${p.pct}%` : "—"}</span>
                  </div>
                </li>
              );
            })}
          </ul>
        ) : <p className="text-sm text-zinc-500">Nothing is running. Scheduled jobs and the buttons on each site start jobs here.</p>}
      </Card>

      <Card title="History" action={<span className="text-xs text-zinc-500">{results.length}{more ? "+" : ""} shown</span>}>
        <form className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-[2fr_1.3fr_1fr_1.2fr_auto]" role="search" aria-label="Filter activity">
          <div className="space-y-1">
            <label htmlFor="f_site" className="block text-xs font-medium text-zinc-500">Site</label>
            <input id="f_site" name="site" type="search" list="f_sites" defaultValue={one(sp.site)} placeholder="All sites, or type a site" autoComplete="off" className={inputClass} />
            <datalist id="f_sites">{[...visible.values()].map((s) => <option key={s.id} value={host(s.url)} />)}</datalist>
          </div>
          <div className="space-y-1">
            <label htmlFor="f_kind" className="block text-xs font-medium text-zinc-500">Job</label>
            <select id="f_kind" name="kind" defaultValue={kind} className={inputClass}>
              <option value="">All jobs</option>
              {Object.entries(ACTIVITY_KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="f_result" className="block text-xs font-medium text-zinc-500">Result</label>
            <select id="f_result" name="result" defaultValue={result} className={inputClass}>
              <option value="">Any result</option>
              <option value="ok">Succeeded</option>
              <option value="failed">Failed</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="f_period" className="block text-xs font-medium text-zinc-500">Period</label>
            <select id="f_period" name="period" defaultValue={period} className={inputClass}>
              {Object.entries(PERIODS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button type="submit" className="h-10 rounded-lg bg-indigo-600 px-4 text-sm font-medium text-white hover:bg-indigo-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600">Filter</button>
            {filtered && <Link href="/activity" className="h-10 content-center rounded-lg px-3 text-sm font-medium text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100">Clear</Link>}
          </div>
        </form>
        {q && matching.length === 0 && <p className="mb-4 text-sm text-amber-700 dark:text-amber-400">No site matches “{one(sp.site)}”.</p>}
        {results.length ? (
          <ol className="divide-y divide-zinc-100 dark:divide-zinc-800">
            {results.map((r) => {
              const site = visible.get(r.site_id)!;
              const { title, detail, dot } = reportDetail(r);
              return (
                <li key={r.id} className="flex gap-3 py-2.5 text-sm first:pt-0 last:pb-0">
                  <span aria-hidden className={`mt-1.5 size-[7px] shrink-0 rounded-full ${dot}`} />
                  <div className="min-w-0 flex-1">
                    <p>
                      <Link href={`/sites/${site.id}`} className="font-medium hover:underline">{host(site.url)}</Link>
                      <span className="text-zinc-500"> · {title} · {fmtDate(r.created_at)}</span>
                      {!r.ok && <span className="sr-only"> failed</span>}
                    </p>
                    {detail && <p className={`break-words ${!r.ok ? "text-red-600 dark:text-red-400" : "text-zinc-500"}`}>{detail}</p>}
                  </div>
                </li>
              );
            })}
          </ol>
        ) : <p className="text-sm text-zinc-500">{filtered ? "Nothing matches these filters." : "Nothing in the last 7 days."}</p>}
        {(more || before) && (
          <div className="mt-4 flex gap-4 border-t border-zinc-100 pt-3 text-sm dark:border-zinc-800">
            {before && <Link href={`/activity?${params({})}`} className="font-medium text-indigo-600 hover:underline dark:text-indigo-400">Newest</Link>}
            {more && <Link href={`/activity?${params({ before: String(results[results.length - 1].id) })}`} className="font-medium text-indigo-600 hover:underline dark:text-indigo-400">Older results</Link>}
          </div>
        )}
      </Card>
    </div>
  );
}
