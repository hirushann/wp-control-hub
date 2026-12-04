import { getCloudflareContext } from "@opennextjs/cloudflare";
import { type Env, getSite, type SiteAction, siteAction, verify } from "@/lib/hub";

// Plugin → hub, from Settings → Control Hub in wp-admin: list backups, back up now, restore. Signed like /api/report.
export async function POST(req: Request) {
  const env = getCloudflareContext().env as Env;
  const site = await getSite(env, req.headers.get("x-wpch-site") ?? "");
  const body = await req.text();
  if (!site || !(await verify(site.secret, req.headers.get("x-wpch-ts") ?? "", body, req.headers.get("x-wpch-sig") ?? ""))) {
    return Response.json({ error: "Unauthorized" }, { status: 401 });
  }
  let action: SiteAction;
  try {
    action = JSON.parse(body);
  } catch {
    return Response.json({ error: "Bad request" }, { status: 400 });
  }
  const { status, body: out } = await siteAction(env, site, action);
  return Response.json(out, { status });
}
