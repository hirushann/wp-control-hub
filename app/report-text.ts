import { bytes } from "@/app/ui";
import { countUpdates, type Report, type Setting, SETTINGS } from "@/lib/hub";

// "5 updates pending" or "5 updates pending, 2 pro"
const pendingText = (updates?: { premium?: boolean }[]) => {
  const { free, pro } = countUpdates(updates);
  return `${free} update${free === 1 ? "" : "s"} pending${pro ? `, ${pro} pro` : ""}`;
};

export const scopeLabel: Record<string, string> = { db: "database only", files: "files only" };

// one report as a line of text: what it was, what happened, and its colour on the timeline
export function reportDetail(r: Report) {
  const d = JSON.parse(r.data);
  const rolledBack = Boolean(r.type === "update" && r.ok && d.rolled_back);
  // connector 0.13.3+: the update check didn't reach wordpress.org, so updates were skipped or the list may be short
  const warning: string | undefined = r.ok ? (r.type === "backup" ? d.update_note : r.type === "status" ? d.update_check : undefined) : undefined;
  const detail: string = !r.ok ? d.error
    : r.type === "queued" ? `${d.job} started`
    : r.type === "update" ? (rolledBack ? `Rolled back: ${d.reason}` : `${d.updated.length} updated${d.failed?.length ? `, ${d.failed.length} failed` : ""}`)
      + (d.failed?.length ? ` · ${d.failed.map((f: string) => `${f.split("/")[0]}: ${d.errors?.[f] ?? "no reason recorded (connector older than 0.5.1)"}`).join(" · ")}` : "")
    : r.type === "status" ? [pendingText(d.updates), warning, d.info?.disk_free != null && `${bytes(d.info.disk_free)} disk free`, d.cleaned > 0 && `removed ${bytes(d.cleaned)} of leftover backup files`].filter(Boolean).join(" · ")
    : r.type === "scan" ? `${d.findings.length} findings`
    : r.type === "backup" ? `${bytes(d.size)} uploaded${scopeLabel[d.scope] ? ` (${scopeLabel[d.scope]})` : ""}${warning ? ` · ${warning}` : ""}`
    : r.type === "restore" ? (d.checked ? (d.was_broken ? "Checked afterwards: the site works again" : "Checked afterwards: the site works") : d.note ?? "Not checked afterwards (connector older than 0.12.0)")
    : r.type === "connector" ? `Connector updated to ${d.version}`
    : r.type === "settings" ? Object.entries(d).map(([k, v]) => `${SETTINGS[k as Setting] ?? k} ${v ? "on" : "off"}`).join(", ")
    : r.type === "user" ? (d.action === "add" ? `Added ${d.login} as ${d.role}` : `Deleted ${d.login}`)
    : r.type === "plugin" ? [d.removed.length ? `Removed ${d.removed.map((p: string) => p.split("/")[0]).join(", ")}` : "Nothing to remove", d.missing?.length && `not installed: ${d.missing.map((p: string) => p.split("/")[0]).join(", ")}`, d.warning].filter(Boolean).join(" · ") : "";
  const title = r.type === "queued" ? "Started" : r.type === "status" ? "Check for updates" : r.type === "scan" ? "Malware scan" : r.type[0].toUpperCase() + r.type.slice(1);
  const dot = !r.ok ? "bg-red-500" : rolledBack || warning || (r.type === "plugin" && d.warning) ? "bg-amber-500" : r.type === "queued" ? "bg-indigo-500" : "bg-emerald-500";
  return { title, detail: String(detail ?? "").slice(0, 600), dot, rolledBack };
}
