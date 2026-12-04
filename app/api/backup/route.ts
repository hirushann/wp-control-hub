import { getCloudflareContext } from "@opennextjs/cloudflare";
import { backupDownload, type Env } from "@/lib/hub";

// Production answers /api/backup in worker.ts, before Next (see backupDownload); this route only serves `next dev`.
export async function GET(req: Request) {
  return backupDownload(getCloudflareContext().env as Env, req);
}
