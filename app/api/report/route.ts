import { getCloudflareContext } from "@opennextjs/cloudflare";
import { continueJob, dropInstalled, dropRecentlyInstalled, type Env, getSite, insertReport, REPORT_TYPES, saveProgress, sendCommand, verify } from "@/lib/hub";

// Plugin → hub. Must be reachable without Cloudflare Access (add a bypass rule for /api/report).
export async function POST(req: Request) {
  const env = getCloudflareContext().env as Env;
  const site = await getSite(env, req.headers.get("x-wpch-site") ?? "");
  const body = await req.text();
  if (!site || !(await verify(site.secret, req.headers.get("x-wpch-ts") ?? "", body, req.headers.get("x-wpch-sig") ?? ""))) {
    return new Response("Unauthorized", { status: 401 });
  }
  const { type, ok, data } = JSON.parse(body);
  // where the running job is; overwritten each time, never kept as a report
  if (type === "progress") {
    await saveProgress(env, site.id, data ?? {});
    return new Response(null, { status: 204 });
  }
  // a step of a backup, update or restore is done: start the next one (never kept as a report)
  if (type === "continue") {
    await continueJob(env, site, data ?? {});
    return new Response(null, { status: 204 });
  }
  if (!REPORT_TYPES.includes(type)) return new Response("Bad type", { status: 400 });
  await insertReport(env, site.id, type, Boolean(ok), data ?? {});
  // the status sent along with a self-update comes from the old code still in memory; ask the new code for a fresh one
  if (type === "connector" && ok) await sendCommand(env, site, "status");
  if (type === "update" && ok) await dropInstalled(env, site.id, data ?? {});
  if (type === "status" && ok) await dropRecentlyInstalled(env, site.id);
  return new Response(null, { status: 204 });
}
