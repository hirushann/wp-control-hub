# WP Control Hub

Next.js dashboard on Cloudflare Workers (OpenNext + D1 + Cron) that manages many WordPress sites through the
`wp-plugin/wp-control-hub` connector plugin.

| Feature | How |
|---|---|
| Malware scan every 2 days | Plugin checks core files against wordpress.org checksums, PHP in uploads, unknown files in core dirs, and known malicious code patterns |
| Daily admin account check | Plugin lists administrators; hub flags more than `MAX_ADMINS` or anyone not in the site's allowed list |
| Daily backup to a Hetzner Storage Box | Connector 0.13.0+ backs up in steps of under a minute, so hosts that stop every request after 2 minutes (Hostinger's shared servers) can finish: each step saves where it got to and reports "continue", and the hub sends the command that starts the next. The backup is a series of small zips (volumes): the database as SQL chunks of about 100 MB, read in batches that reconnect if MySQL drops the connection, then the files in batches of about 200 MB, each uploaded to the hub in ≤50 MB pieces with a one-time upload ticket as soon as it's made. The hub writes them to the Storage Box over WebDAV or FTPS (sites never hold its password). A step that dies is retried from its last save; the same point failing three times stops the job with the reason; a job the hub can't continue is picked up by the site's hourly watchdog. Leftover temp files are cleaned up. |
| Manual backups | Database + files, database only, or files only (updates always take a full backup) |
| Debug / maintenance mode | Toggle from the site page. Debug mode sets `WP_DEBUG` (never displayed to visitors), Debug log sets `WP_DEBUG_LOG` (writes `wp-content/debug.log` while debug mode is on), both in wp-config.php; maintenance shows visitors a 503 page while logged-in admins see the site |
| Daily updates with rollback | After the backup, plugin updates core/plugins/themes one at a time, each after a local copy of the folder it replaces, and loads the home page and login page after each. If either fails, that folder goes back at once, then the others and the database (from the backup's export) are rolled back. Premium (non-wordpress.org) updates are skipped unless ticked on the site page |
| Manual rollback / remote restore | Site page → Backups → Restore (backups taken before updates are marked "pre-update"). Connector 0.12.0+ makes a local safety copy first, then loads the home and login pages after restoring; if the site worked before and doesn't after, it puts the safety copy back and reports the restore as failed. 0.13.0+ restores in steps, one volume at a time: tables load into copies (`wpchr_…`) that are swapped in all at once, and the tables they replace are kept (`wpcho_…`) until the site has been checked; files are copied aside batch by batch, and an undo also removes files the restore added. The connector's own folder is never restored over. The hub connection and the site's activity log survive a database restore |

Flow: hub sends a signed command → plugin queues it in WP-Cron and replies 202 → when done, plugin POSTs a signed report to `/api/report`.
Both directions use HMAC-SHA256 with a per-site secret and a 5-minute timestamp window.

## Setup

1. `npm install`
2. `npx wrangler d1 create wp-control-hub` and put the `database_id` in `wrangler.jsonc`
3. `npm run db:init`, then `npx wrangler queues create wp-control-hub-sends` (bulk sends and the schedule go through this queue, 5 sites at a time, so every site is reached; see `enqueueSends` in `lib/hub.ts`)
4. Backups: enable WebDAV on the Storage Box (Hetzner Robot → Storage Box → Settings), then sign in to the hub as a super admin and enter its address, username and password under **Settings → Backup storage**; “Connect & save” tests the login and only saves one that works. (Older setup: `STORAGEBOX_URL`/`STORAGEBOX_USER` in `wrangler.jsonc` plus the `STORAGEBOX_PASSWORD` secret still work while nothing is saved on the Settings page.) Google Drive (only to restore backups made before the switch): in Google Cloud Console enable the Drive API, create an OAuth client (type *Web application*, redirect URI `https://developers.google.com/oauthplayground`). Set the consent screen to *Internal* (Workspace) or *In production* — in *Testing* the refresh token expires after 7 days. In the [OAuth Playground](https://developers.google.com/oauthplayground) tick “Use your own OAuth credentials”, authorize scope `https://www.googleapis.com/auth/drive`, exchange for tokens and copy the refresh token. Put the backup folder's id in `GDRIVE_FOLDER_ID` in `wrangler.jsonc`.
5. Secrets (dashboard → Workers → wp-control-hub → Settings → Variables and Secrets, type *Secret*): `ADMIN_PASSWORD`, and for old Drive backups `GDRIVE_CLIENT_ID`, `GDRIVE_CLIENT_SECRET`, `GDRIVE_REFRESH_TOKEN`
6. `npm run deploy`
7. Sign in at `/login` with `ADMIN_PASSWORD`. The login check runs in `worker.ts` in front of every page and action
   (`/api/report` is left open; it checks each site's HMAC signature instead). Changing the password signs everyone out.
   Recommended: a Cloudflare WAF rate-limit rule on `POST /login`.
8. Optional, under **Settings**: **Schedule** (time zone, start time, backups with or without updates, how often backups, scans and update checks run) and **Backup plan & retention** (scheduled backups hold the database only, with one full backup a month on a chosen day, and a full one for any site without one; keep each site's first full backup forever (the first in volumes, the current format; sites with only older single-zip full backups get a new full one at the next run, or from **Make full backups now** on that card), the monthly full backups for N months and the daily ones for N days; a site's newest backup and newest full backup always stay; deleted an hour before the backups. Database-only backups before updates need connector 0.13.2+; older connectors make a full one). The cron fires every 30 minutes and runs what the schedule says is due; until a schedule is saved everything runs daily at 02:00 UTC with scans every second day, and until a retention rule is saved no backup is ever deleted. **Activity history** sets how long the hub keeps results (default 90 days; each site's latest result of every kind and the records of backups still stored are always kept). **Storage Box space** shows free space (read from the box, at most every 10 minutes), and used space once you pick the box size: over FTPS the box only reports what's free.
9. Old backups are only deleted once a retention rule is saved (step 8); otherwise clean `wpch/<site id>/` on the Storage Box now and then.

## Adding a site

1. Dashboard → enter the site's https URL → Add site
2. Install the connector: download `https://<your hub>/wp-control-hub.zip` and upload it via Plugins → Add New. From 0.3.0 on it updates itself from the hub (site page → Plugin connection, or “Update N sites” on the dashboard). To ship a plugin change, bump `Version:` in the plugin header and `PLUGIN_VERSION` in `lib/hub.ts` (a test checks they match), then `npm run deploy`.
3. WordPress → Settings → Control Hub → paste the connection key from the hub's site page
4. Hub site page → set allowed admin usernames → "Check users & updates" to test the link

## Local dev

```bash
npm run db:init:local
```

Create `.dev.vars` with `ADMIN_PASSWORD=...` and the three `GDRIVE_*` secrets, then `npm run dev`.
`next dev` does not run `worker.ts`, so there is **no login in dev**; use `npm run preview` to test the real login gate. `npm test` checks hub/plugin signature compatibility and much else; with `mysqld` installed it also runs the connector's backup, restore and update steps against a throwaway MySQL server (harness in `wp-plugin/tests/steps/`), crashes included.

## Hub users

Sign in as `admin` with the `ADMIN_PASSWORD` secret (built-in super admin, always works). Super admins add people under **Team**:
*Manager* runs everything on the WordPress sites; *Super admin* can also add/remove hub users and set their passwords.
Everyone can change their own password by clicking their name in the header. Passwords are stored as salted PBKDF2 hashes in D1. Changing `ADMIN_PASSWORD` signs everyone out; removing a user signs them out immediately.

## Connecting sites

Each site's page shows its connection key to paste into WordPress → Settings → Control Hub. Or skip pasting: the plugin zip
(header button, built by `npm run plugin:zip` with `HUB_URL` from `wrangler.jsonc`) knows the hub's address, so a site running
connector 0.6.0+ asks for its key every 15 minutes. A super admin opens **pairing** on the dashboard (24 h); the hub only answers
for sites already added and never connected, and delivers the key to the site's own address with the one-time code the site
sent, so only the real site can take it. Add many sites at once with "Add several sites at once"; remove one at the bottom of its page.

Once connected, WordPress → Settings → Control Hub (connector 0.10.0+) lets the site's admins **back up now** (database,
files or both) and **restore** one of the site's backups; the site asks the hub (`POST /api/site`, signed with the site
key), and the hub runs it like a dashboard backup or restore, one at a time per site. The same page shows the activity log
(last 200 entries) with a button to clear it.

## Organizations

Super admins group sites under organizations (e.g. one per company) on the **Organizations** page. The dashboard filters by organization,
new sites can be filed under one, and a site's report is signed "Prepared by <organization>". Deleting an organization keeps its sites.
Managers can be limited to one or more organizations on the **Team** page: they then only see, act on, add and move sites between those (checked on the server for every page and action). Super admins always see everything; an organization that is some manager's only one can't be deleted.
Existing databases need `ALTER TABLE sites ADD COLUMN org_id TEXT;` and the `user_orgs` table once (see `schema.sql`), and `ALTER TABLE sites ADD COLUMN host TEXT;` for hosts set by hand.
