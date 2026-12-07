CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  secret TEXT NOT NULL,
  allowed_admins TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  org_id TEXT, -- organizations.id; NULL = no organization
  host TEXT -- hosting company set by hand (e.g. "Pressable"); NULL = detected from the server's hostname
);
-- every result the plugin sends back: status, scan, backup, update, restore
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id TEXT NOT NULL,
  type TEXT NOT NULL,
  ok INTEGER NOT NULL,
  data TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_site_type ON reports (site_id, type, created_at);
-- hub (dashboard) logins; "admin" + ADMIN_PASSWORD secret is a built-in super admin outside this table
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('super', 'manager')),
  pw TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
-- managers see only these organizations' sites; a manager with no rows sees all organizations
CREATE TABLE IF NOT EXISTS user_orgs (
  user_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  PRIMARY KEY (user_id, org_id)
);
-- companies/clients that sites are grouped under (e.g. one per agency)
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
-- existing databases created before organizations: ALTER TABLE sites ADD COLUMN org_id TEXT; then run the user_orgs CREATE above.
-- existing databases created before hosts could be set by hand: ALTER TABLE sites ADD COLUMN host TEXT;
-- hub-wide settings, e.g. pairing_until (ms timestamp: unconnected sites may fetch their key until then)
CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
-- what each site's running job is doing right now (connector 0.11.0+ sends it every ~10 s); one row per site, overwritten
CREATE TABLE IF NOT EXISTS progress (
  site_id TEXT PRIMARY KEY,
  job TEXT NOT NULL,
  step TEXT NOT NULL,
  pct INTEGER, -- 0–100, NULL = no percentage for this step
  updated_at INTEGER NOT NULL
);
