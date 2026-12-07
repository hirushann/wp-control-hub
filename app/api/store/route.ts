import { getCloudflareContext } from "@opennextjs/cloudflare";
import { type Env, getSite, storePart, ticketOk } from "@/lib/hub";

// Plugin → hub during a backup: one piece of a backup volume, passed straight on to the backup storage.
// Authorized by the one-time ticket the hub put in the backup command (see lib/hub.ts). Public in worker.ts.
export async function PUT(req: Request) {
  const env = getCloudflareContext().env as Env;
  const q = new URL(req.url).searchParams;
  const name = q.get("name") ?? "", part = Number(q.get("part")), exp = q.get("exp") ?? "", tok = q.get("tok") ?? "";
  const site = await getSite(env, req.headers.get("x-wpch-site") ?? "");
  if (!site || !/^[\w.-]+\.zip$/.test(name) || !Number.isInteger(part) || part < 1 || part > 9999 || !req.body || !(await ticketOk(site, name, exp, tok))) {
    return new Response("Unauthorized", { status: 401 });
  }
  const len = req.headers.get("content-length");
  try {
    await storePart(env, site.id, name, part, req.body, len ? Number(len) : null);
  } catch (e) {
    return new Response(e instanceof Error ? e.message : String(e), { status: 502 });
  }
  return new Response(null, { status: 201 });
}
