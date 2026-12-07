"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { useFormStatus } from "react-dom";

const variants = {
  primary: "bg-indigo-600 text-white shadow-sm shadow-indigo-600/20 hover:bg-indigo-500",
  ghost: "text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-100",
  secondary: "border border-zinc-300 bg-white text-zinc-800 hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100 dark:hover:bg-zinc-800",
  danger: "border border-red-200 bg-white text-red-700 hover:bg-red-50 dark:border-red-900 dark:bg-transparent dark:text-red-400 dark:hover:bg-red-950",
};

// Shows a spinner on the clicked button only (forms with several name="cmd" buttons)
export function SubmitButton({ children, name, value, confirm: message, variant = "secondary", formAction }: {
  children: React.ReactNode; name?: string; value?: string; confirm?: string; variant?: keyof typeof variants;
  formAction?: (form: FormData) => Promise<void>;
}) {
  const { pending, data } = useFormStatus();
  const busy = pending && (!name || data?.get(name) === value);
  return (
    <button
      name={name}
      value={value}
      formAction={formAction}
      disabled={pending}
      aria-busy={busy}
      onClick={(e) => message && !confirm(message) && e.preventDefault()}
      className={`inline-flex h-9 items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 disabled:cursor-not-allowed disabled:opacity-60 ${variants[variant]}`}
    >
      {busy && <span aria-hidden className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />}
      {children}
    </button>
  );
}

// "Back up" opens a dialog to pick database, files or both, then runs the backup command
export function BackupDialog({ siteId, action }: { siteId: string; action: (form: FormData) => Promise<void> }) {
  const ref = useRef<HTMLDialogElement>(null);
  const option = "flex cursor-pointer items-start gap-3 rounded-lg border border-zinc-200 p-3 has-checked:border-indigo-600 has-checked:bg-indigo-50/60 dark:border-zinc-700 dark:has-checked:border-indigo-400 dark:has-checked:bg-indigo-500/10";
  return (
    <>
      <button type="button" onClick={() => ref.current?.showModal()}
        className={`inline-flex h-9 items-center justify-center whitespace-nowrap rounded-lg px-3.5 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-zinc-900 dark:focus-visible:outline-white ${variants.secondary}`}>
        Back up
      </button>
      <dialog ref={ref} aria-labelledby="backup-title"
        className="m-auto w-[calc(100%-2rem)] max-w-sm rounded-xl border border-zinc-200 bg-white p-0 text-zinc-900 shadow-xl backdrop:bg-black/40 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-100">
        <form action={async (form) => { await action(form); ref.current?.close(); }} className="space-y-4 p-5">
          <input type="hidden" name="id" value={siteId} />
          <input type="hidden" name="cmd" value="backup" />
          <div>
            <h2 id="backup-title" className="font-semibold">Back up this site</h2>
            <p className="mt-1 text-sm text-zinc-500">The backup is uploaded to the Storage Box.</p>
          </div>
          <fieldset className="space-y-2">
            <legend className="sr-only">What to back up</legend>
            {([["both", "Database + files", "Everything needed to restore the whole site"], ["db", "Database only", "Posts, pages, settings, users; small and fast"], ["files", "Files only", "Themes, plugins, uploads, WordPress core"]] as const).map(([v, label, hint]) => (
              <label key={v} className={option}>
                <input type="radio" name="scope" value={v} defaultChecked={v === "both"} className="mt-1 accent-indigo-600" />
                <span><span className="block text-sm font-medium">{label}</span><span className="block text-xs text-zinc-500">{hint}</span></span>
              </label>
            ))}
          </fieldset>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => ref.current?.close()} className={`inline-flex h-9 items-center rounded-lg px-3.5 text-sm font-medium ${variants.secondary}`}>Cancel</button>
            <SubmitButton variant="primary">Start backup</SubmitButton>
          </div>
        </form>
      </dialog>
    </>
  );
}

export function NavLink({ href, children }: { href: string; children: React.ReactNode }) {
  const path = usePathname();
  const active = href === "/" ? path === "/" || path.startsWith("/sites") : path.startsWith(href);
  return (
    <Link href={href} aria-current={active ? "page" : undefined}
      className={`rounded-lg px-3 py-1.5 font-medium transition-colors ${active ? "bg-zinc-100 text-zinc-900 dark:bg-zinc-800 dark:text-white" : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"}`}>
      {children}
    </Link>
  );
}

// On/off switch that submits its form; the server action flips the setting
export function Switch({ on, label, confirm: message }: { on: boolean; label: string; confirm?: string }) {
  const { pending } = useFormStatus();
  return (
    <button role="switch" aria-checked={on} aria-label={label} disabled={pending}
      onClick={(e) => message && !confirm(message) && e.preventDefault()}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 disabled:opacity-60 ${on ? "bg-indigo-600" : "bg-zinc-300 dark:bg-zinc-700"} ${pending ? "animate-pulse" : ""}`}>
      <span aria-hidden className={`inline-block size-5 rounded-full bg-white shadow transition-transform ${on ? "translate-x-5.5" : "translate-x-0.5"}`} />
    </button>
  );
}

export function PrintButton() {
  return (
    <button type="button" onClick={() => window.print()}
      className={`inline-flex h-9 items-center justify-center gap-2 rounded-lg px-3.5 text-sm font-medium ${variants.primary}`}>
      Save as PDF
    </button>
  );
}

// Re-renders the page every few seconds while jobs run, without a full reload: a reload used to cut off a bulk send
// in flight and wipe ticked boxes. Paused while sites are ticked for a bulk action.
export function AutoRefresh({ seconds = 10 }: { seconds?: number }) {
  const router = useRouter();
  useEffect(() => {
    const t = setInterval(() => { if (!document.querySelector('input[form="bulk"]:checked')) router.refresh(); }, seconds * 1000);
    return () => clearInterval(t);
  }, [router, seconds]);
  return null;
}

// Dashboard bar: act on the ticked sites (checkboxes in the rows point at form="bulk"), or on all shown when none are ticked
// shown: the sites a host filter or search leaves, so "all" means the sites on screen, not the whole organization
export function BulkBar({ action, org, total, shown, filters, setHost, hostOptions = [] }: {
  action: (form: FormData) => Promise<void>; org: string; total: number; shown?: string[]; filters?: { host: string; q: string };
  setHost?: (form: FormData) => Promise<void>; hostOptions?: string[];
}) {
  const [picked, setPicked] = useState(0);
  useEffect(() => {
    const boxes = () => [...document.querySelectorAll<HTMLInputElement>('input[form="bulk"][name="site"]')];
    // the table and the phone cards each have a box per site, so count unique sites
    const count = () => setPicked(new Set(boxes().filter((b) => b.checked).map((b) => b.value)).size);
    document.addEventListener("change", count);
    return () => document.removeEventListener("change", count);
  }, []);
  const toggleAll = (on: boolean) => {
    document.querySelectorAll<HTMLInputElement>('input[form="bulk"][name="site"]:not(:disabled)').forEach((b) => { b.checked = on; });
    document.dispatchEvent(new Event("change"));
  };
  return (
    <form id="bulk" action={action} className="flex flex-wrap items-center gap-2">
      <input type="hidden" name="org" value={org} />
      {shown && <input type="hidden" name="filtered" value="1" />}
      {filters?.host && <input type="hidden" name="host" value={filters.host} />}
      {filters?.q && <input type="hidden" name="q" value={filters.q} />}
      {shown?.map((id) => <input key={id} type="hidden" name="shown" value={id} />)}
      <label className="mr-1 inline-flex items-center gap-2 text-xs text-zinc-500">
        <input type="checkbox" checked={picked > 0} onChange={(e) => toggleAll(e.target.checked)} className="size-4 accent-indigo-600" aria-label="Select all sites" />
        {picked ? `${picked} selected` : `All ${total} ${shown ? "shown" : "connected"}`}
      </label>
      {/* only for ticked sites: a host is never set on a whole organization by accident */}
      {setHost && picked > 0 && (
        <span className="inline-flex items-center gap-1.5">
          <label htmlFor="bulk_host" className="sr-only">Host for the selected sites</label>
          <select id="bulk_host" name="set_host" defaultValue={hostOptions[0] ?? ""}
            className="h-9 rounded-lg border border-zinc-300 bg-white px-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 dark:border-zinc-700 dark:bg-zinc-900">
            {hostOptions.map((h) => <option key={h} value={h}>{h}</option>)}
            <option value="">Automatic</option>
          </select>
          <SubmitButton name="cmd" value="sethost" formAction={setHost}>Set host</SubmitButton>
        </span>
      )}
      <SubmitButton name="cmd" value="status">Check for updates</SubmitButton>
      <SubmitButton name="cmd" value="scan">Scan for malware</SubmitButton>
    </form>
  );
}

// Dashboard: search and host filter, kept in the address (?q=, ?host=) so the list is filtered on the server and a
// filtered view can be shared or reloaded. Typing filters after a short pause.
export function SiteFilters({ hosts, host, q, shown, total }: { hosts: { host: string; sites: number }[]; host: string; q: string; shown: number; total: number }) {
  const router = useRouter();
  const path = usePathname();
  const [text, setText] = useState(q);
  const url = (next: { q?: string; host?: string }) => {
    const p = new URLSearchParams(window.location.search);
    for (const k of ["bulk", "n", "added", "skipped", "removed"]) p.delete(k); // one-off notices
    for (const [k, v] of Object.entries(next)) { if (v) p.set(k, v); else p.delete(k); }
    const s = p.toString();
    return s ? `${path}?${s}` : path;
  };
  useEffect(() => {
    if (text.trim() === q) return;
    const t = setTimeout(() => router.replace(url({ q: text.trim() }), { scroll: false }), 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- url() reads the current address when it runs
  }, [text, q, router]);
  const chip = (on: boolean) => `inline-flex shrink-0 items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors ${on
    ? "border-zinc-900 bg-zinc-900 text-white dark:border-white dark:bg-white dark:text-zinc-900"
    : "border-zinc-200 text-zinc-600 hover:border-zinc-300 hover:text-zinc-900 dark:border-zinc-700 dark:text-zinc-400 dark:hover:text-zinc-100"}`;
  return (
    <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
      <div className="relative lg:w-72">
        <label htmlFor="site-search" className="sr-only">Search sites</label>
        <svg aria-hidden viewBox="0 0 24 24" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-zinc-400" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
        <input id="site-search" type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Search name, address, server…"
          onKeyDown={(e) => { if (e.key === "Escape") setText(""); }}
          className="h-9 w-full rounded-lg border border-zinc-200 bg-white pr-3 pl-9 text-sm outline-none placeholder:text-zinc-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 dark:border-zinc-700 dark:bg-zinc-900" />
      </div>
      {hosts.length > 1 && (
        <nav aria-label="Filter by host" className="-mx-1 flex gap-1.5 overflow-x-auto px-1">
          <Link href={url({ host: "" })} scroll={false} replace aria-current={!host ? "true" : undefined} className={chip(!host)}>All hosts</Link>
          {hosts.map((h) => (
            <Link key={h.host} href={url({ host: h.host })} scroll={false} replace aria-current={host === h.host ? "true" : undefined} className={chip(host === h.host)}>
              {h.host} <span className="tabular-nums opacity-60">{h.sites}</span>
            </Link>
          ))}
        </nav>
      )}
      {shown < total && <p role="status" className="text-xs text-zinc-500 lg:ml-auto">{shown} of {total} sites</p>}
    </div>
  );
}
