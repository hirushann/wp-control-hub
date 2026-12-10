// node --test lib/hub.test.ts
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { adminIssues, backup, PLUGIN_VERSION, checkPassword, createSession, type Env, hashPassword, passwordOk, removablePlugin, sessionUser, sign, verify, versionAtLeast, type Report, type Site } from "./hub.ts";

test("signature matches the plugin's PHP wpch_sign()", async () => {
  const ts = String(Math.floor(Date.now() / 1000));
  const body = '{"cmd":"status","args":{}}';
  const php = execFileSync("php", ["-r", 'echo hash_hmac("sha256", $argv[1] . "." . $argv[2], $argv[3]);', ts, body, "s3cret"]).toString();
  assert.equal(await sign("s3cret", ts, body), php);
  assert.ok(await verify("s3cret", ts, body, php));
  assert.ok(!(await verify("s3cret", ts, body + " ", php)), "tampered body");
  assert.ok(!(await verify("s3cret", String(Number(ts) - 600), body, await sign("s3cret", String(Number(ts) - 600), body))), "stale");
});

test("admin issues", () => {
  const site = { allowed_admins: "alice, bob" } as Site;
  const status = { ok: 1, data: JSON.stringify({ admins: [{ login: "alice", email: "a@x" }, { login: "eve", email: "e@x" }] }) } as Report;
  assert.deepEqual(adminIssues(site, status, 3), ["Unexpected admin: eve <e@x>"]);
  assert.deepEqual(adminIssues({ allowed_admins: "" } as Site, status, 1), ["2 admins (max 1)"]);
});

test("login session", async () => {
  const env = { ADMIN_PASSWORD: "hunter2" } as Parameters<typeof createSession>[0];
  assert.ok(await passwordOk(env, "hunter2"));
  assert.ok(!(await passwordOk(env, "hunter")));
  assert.ok(!(await passwordOk({ ADMIN_PASSWORD: "" } as typeof env, "")), "no password set = no login");
  const token = await createSession(env, "root");
  assert.equal((await sessionUser(env, token))?.role, "super");
  assert.equal(await sessionUser({ ADMIN_PASSWORD: "changed" } as typeof env, token), null, "secret change logs out");
  assert.equal(await sessionUser(env, await createSession(env, "root", Date.now() - 8 * 86_400_000)), null, "expired");
  assert.equal(await sessionUser(env, token.replace(/.$/, "x")), null, "tampered");
  assert.equal(await sessionUser(env, token.replace(/^root/, "u2")), null, "can't swap the user id");
  assert.equal(await sessionUser(env, null), null);
  // non-root sessions re-read the user row: deleted user = no session
  const gone = { ...env, DB: { prepare: () => ({ bind: () => ({ first: async () => null }) }) } } as unknown as typeof env;
  assert.equal(await sessionUser(gone, await createSession(gone, "u1")), null);
});

test("password hashing", async () => {
  const h = await hashPassword("correct horse");
  assert.match(h, /^pbkdf2\$100000\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
  assert.ok(await checkPassword("correct horse", h));
  assert.ok(!(await checkPassword("correct hors", h)));
  assert.notEqual(h, await hashPassword("correct horse"), "salted");
});

test("backup without backup storage set up records a failure and sends nothing to the site", async () => {
  const inserted: unknown[][] = [];
  const env = {
    STORAGEBOX_URL: "https://box.example", STORAGEBOX_USER: "u1",
    DB: { prepare: () => ({ bind: (...a: unknown[]) => ({ run: async () => inserted.push(a), first: async () => null }) }) },
  } as unknown as Env;
  const calls: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string) => {
    calls.push(String(url));
    return new Response(JSON.stringify({ error: "invalid_grant", error_description: "Token has been expired or revoked." }), { status: 400 });
  }) as typeof fetch;
  try {
    await backup(env, { id: "s1", url: "https://a.com", secret: "x", allowed_admins: "", created_at: 0, org_id: null }, true);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.deepEqual(calls, []); // never contacted the site
  assert.equal(inserted.length, 1);
  const [siteId, type, ok, data] = inserted[0];
  assert.equal(siteId, "s1");
  assert.equal(type, "backup");
  assert.equal(ok, 0);
  assert.match(String(data), /isn't set up \(Settings → Backup storage\) \(updates skipped\)/);
});

test("PLUGIN_VERSION matches the plugin header (bump both together)", () => {
  const php = readFileSync(new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url), "utf8");
  assert.equal(php.match(/^ \* Version: (.+)$/m)?.[1].trim(), PLUGIN_VERSION);
});

test("plugin edits wp-config.php debug defines safely", () => {
  // runs the plugin's real wpch_config_set() on sample configs, then php -l's each result
  const harness = `
    $src = file_get_contents($argv[1]);
    preg_match('/function wpch_config_set.*?\\n}\\n/s', $src, $m);
    function wp_generate_password($n) { return 'tmp'; }
    eval($m[0]);
    function wpch_config_path() { return $GLOBALS['f']; }
    $samples = [
      "<?php\\ndefine( 'DB_NAME', 'x' );\\ndefine('WP_DEBUG', false);\\n/* That's all, stop editing! */\\nrequire_once ABSPATH . 'wp-settings.php';\\n",
      "<?php\\nif ( ! defined( \\"WP_DEBUG\\" ) ) {\\n\\tdefine( \\"WP_DEBUG\\", true );\\n}\\nrequire_once(ABSPATH . 'wp-settings.php');\\n",
      "<?php\\ndefine('DB_NAME', 'x');\\nrequire_once ABSPATH . 'wp-settings.php';\\n",
    ];
    foreach ($samples as $i => $s) {
      $GLOBALS['f'] = tempnam(sys_get_temp_dir(), 'cfg'); file_put_contents($GLOBALS['f'], $s);
      wpch_config_set(['WP_DEBUG' => true, 'WP_DEBUG_LOG' => true, 'WP_DEBUG_DISPLAY' => false]);
      $out = file_get_contents($GLOBALS['f']);
      exec('php -l ' . escapeshellarg($GLOBALS['f']), $o, $rc);
      echo json_encode(['rc' => $rc, 'debug' => substr_count($out, "define( 'WP_DEBUG', true );"), 'display' => substr_count($out, "define( 'WP_DEBUG_DISPLAY', false );"), 'db' => substr_count($out, 'DB_NAME'), 'beforeSettings' => strpos($out, "WP_DEBUG_LOG") < strpos($out, 'wp-settings.php')]), "\\n";
      unlink($GLOBALS['f']);
    }`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const lines = execFileSync("php", ["-r", harness, plugin]).toString().trim().split("\n").map((l) => JSON.parse(l));
  for (const r of lines) assert.deepEqual(r, { rc: 0, debug: 1, display: 1, db: r.db, beforeSettings: true });
  assert.equal(lines.length, 3);
});

test("report summary for a period", async () => {
  const { summarize, updateName } = await import("./hub.ts");
  const r = (id: number, type: string, ok: number, data: unknown) => ({ id, site_id: "s", type, ok, data: JSON.stringify(data), created_at: id * 1000 });
  const s = summarize([
    r(6, "update", 1, { updated: ["acf/acf.php"], failed: [], rolled_back: false }),
    r(5, "update", 1, { updated: ["x/x.php"], failed: [], rolled_back: true, reason: "Home page HTTP 500" }),
    r(4, "update", 1, { updated: ["elementor/elementor.php"], failed: ["acf/acf.php", "elementor-pro/elementor-pro.php"], errors: { "elementor-pro/elementor-pro.php": "No download" } }),
    r(3, "backup", 1, { key: "a", size: 100, scope: "db" }),
    r(2, "backup", 0, { error: "boom" }),
    r(1, "user", 1, { action: "add", login: "jo", role: "editor" }),
  ]);
  assert.deepEqual(s.installed.map((i) => i.name), ["Acf", "Elementor"]); // rolled-back x not counted
  assert.deepEqual(s.failedUpdates, [{ id: "elementor-pro/elementor-pro.php", name: "Elementor Pro", reason: "No download" }]); // acf later succeeded
  assert.deepEqual(s.rollbacks, [{ at: 5000, reason: "Home page HTTP 500" }]);
  assert.equal(s.backups.length, 1);
  assert.equal(s.backupBytes, 100);
  assert.equal(s.failedJobs, 1);
  assert.deepEqual(s.changes.map((c) => c.text), ["Added user jo (editor)"]);
  assert.equal(updateName("core"), "WordPress core");
});

test("site attention items and tone", async () => {
  const { siteAttention } = await import("./hub.ts");
  const now = 10 * 86_400_000;
  assert.deepEqual(siteAttention({ findings: 0, pending: 0, adminWarnings: 0, lastBackupAt: now - 1000, now, info: { https: true, indexing: true } }), { items: [], tone: "ok" });
  const a = siteAttention({ findings: 2, pending: 1, adminWarnings: 0, now, info: { https: true, indexing: false, debug: true } });
  assert.deepEqual(a.items, ["2 suspicious files", "Never backed up", "1 update pending", "Debug mode is on", "Hidden from search engines"]);
  assert.equal(a.tone, "bad");
  assert.equal(siteAttention({ findings: 0, pending: 0, adminWarnings: 0, lastBackupAt: now - 3 * 86_400_000, now }).tone, "warn");
  // pro (paid) updates are their own item
  assert.deepEqual(siteAttention({ findings: 0, pending: 2, pro: 1, adminWarnings: 0, lastBackupAt: now - 1000, now }).items, ["2 updates pending", "1 pro update to install by hand"]);
});

test("pending updates: free and pro counted apart", async () => {
  const { countUpdates } = await import("./hub.ts");
  assert.deepEqual(countUpdates([{ premium: false }, {}, { premium: true }]), { free: 2, pro: 1 });
  assert.deepEqual(countUpdates(undefined), { free: 0, pro: 0 });
});

test("site access: super and unrestricted managers see all, restricted managers only their organizations", async () => {
  const { canSee } = await import("./hub.ts");
  const site = (org_id: string | null) => ({ org_id });
  const mgr = (...orgs: string[]) => ({ id: "u", username: "u", role: "manager" as const, orgs });
  assert.ok(canSee({ id: "root", username: "admin", role: "super", orgs: [] }, site("a")));
  assert.ok(canSee(mgr(), site("a")) && canSee(mgr(), site(null)));
  assert.ok(canSee(mgr("a"), site("a")));
  assert.ok(canSee(mgr("a", "b"), site("a")) && canSee(mgr("a", "b"), site("b")), "several organizations");
  assert.ok(!canSee(mgr("a"), site("b")) && !canSee(mgr("a", "b"), site("c")), "other organization");
  assert.ok(!canSee(mgr("a"), site(null)), "unassigned site");
  assert.ok(!canSee(null, site(null)), "signed out");
});

test("update failures: latest attempt wins, rollbacks count, crashed runs are ignored", async () => {
  const { updateFailures } = await import("./hub.ts");
  let n = 0;
  const rep = (ok: number, d: object) => ({ id: ++n, site_id: "s", type: "update", ok, data: JSON.stringify(d), created_at: n });
  // newest first
  const f = updateFailures([
    rep(0, { error: "crash" }),
    rep(1, { updated: ["a/a.php"], failed: ["b/b.php"], errors: { "b/b.php": "license" }, rolled_back: false }),
    rep(1, { updated: ["c/c.php"], failed: [], rolled_back: true, reason: "home page returned HTTP 500" }),
    rep(1, { updated: [], failed: ["a/a.php"], errors: {} }),
  ]);
  assert.equal(f.get("b/b.php")?.reason, "license");
  assert.match(f.get("c/c.php")!.reason, /undone because home page returned HTTP 500/);
  assert.ok(!f.has("a/a.php"), "a later success clears an older failure");
});

test("running jobs: done when the matching result arrives, update runs end early without updates, old ones time out", async () => {
  const { runningJobs } = await import("./hub.ts");
  let n = 0;
  const rep = (type: string, data: object, ok = 1, at = 1000) => ({ id: ++n, site_id: "s", type, ok, data: JSON.stringify(data), created_at: at });
  const now = 1000;
  const scan = rep("queued", { job: "Malware scan", kind: "scan" });
  const status = rep("queued", { job: "Checking for updates", kind: "status" });
  const upd = rep("queued", { job: "Backup & update", kind: "update" });
  const quiet = rep("queued", { job: "Backup & update", kind: "update" });
  const stale = rep("queued", { job: "Backup", kind: "backup" }, 1, now - 31 * 60_000);
  const names = (rs: object[]) => runningJobs(rs as never, now).map((j) => j.id);
  const base = [scan, status, upd, quiet, stale];
  assert.deepEqual(names(base), [scan.id, status.id, upd.id, quiet.id], "all running except the timed-out one");
  // a status result doesn't finish the scan; a backup with updates pending doesn't finish "Backup & update"
  const r1 = rep("status", {}), r2 = rep("backup", { update: true });
  assert.deepEqual(names([...base, r1, r2]), [scan.id, upd.id, quiet.id], "status done; backup with updates to come doesn't end an update job");
  assert.deepEqual(names([...base, r1, r2, rep("update", { updated: [] })]), [scan.id], "update result ends it");
  assert.deepEqual(names([...base, r1, rep("backup", { update: false })]), [scan.id], "nothing to update: the backup ends it");
  assert.deepEqual(names([...base, r1, rep("backup", { error: "x" }, 0)]), [scan.id], "failed backup ends it");
  assert.deepEqual(names([...base, r1, rep("update", {}), rep("scan", { error: "x" }, 0)]), [], "a failed result ends a job too");
});

test("site failures read as plain sentences", async () => {
  const { describeFailure } = await import("./hub.ts");
  assert.equal(describeFailure(401, JSON.stringify({ code: "wpch_denied", message: "Plugin not connected: paste the connection key." })), "Plugin not connected: paste the connection key.");
  const closed = describeFailure(503, '<html><head><style>img{max-width:100%}body{margin:0}</style></head><body><img src="gesloten.jpg" alt="x"></body></html>');
  assert.match(closed, /^HTTP 503: the site shows a maintenance/);
  assert.ok(!closed.includes("max-width") && !closed.includes("page says"), closed);
  assert.match(describeFailure(403, "<h1>Access denied</h1><p>Wordfence</p>"), /firewall.*page says: “Access denied Wordfence”/);
  assert.match(describeFailure(502, ""), /^HTTP 502: the site's server had an error\.$/);
});

test("site addresses match across scheme, www. and trailing slash", async () => {
  const { siteKey } = await import("./hub.ts");
  assert.equal(siteKey("https://www.Example.nl/"), "example.nl");
  assert.equal(siteKey("example.nl"), "example.nl");
  assert.equal(siteKey("http://example.nl/shop/"), "example.nl/shop");
  assert.notEqual(siteKey("https://example.nl"), siteKey("https://example.nl.evil.com"));
  assert.equal(siteKey("not a url"), "");
});

test("connector pairing: back-to-back requests share a code; only the right code and hub are accepted", () => {
  // the plugin's real pairing functions, with just enough WordPress stubbed (options live in an array)
  const harness = `
    const MINUTE_IN_SECONDS = 60, HOUR_IN_SECONDS = 3600; define('WPCH_OPT', 'wpch_connection'); define('WPCH_HUB', 'https://hub.example');
    $O = []; $SENT = [];
    function get_option($k) { return $GLOBALS['O'][$k] ?? false; }
    function update_option($k, $v, $a = null) { $GLOBALS['O'][$k] = $v; }
    function delete_option($k) { unset($GLOBALS['O'][$k]); }
    function home_url($p = '') { return 'https://site.example' . $p; }
    function wp_json_encode($v) { return json_encode($v); }
    function esc_url_raw($u) { return $u; }
    function sanitize_text_field($s) { return $s; }
    function wp_http_validate_url($u) { return filter_var($u, FILTER_VALIDATE_URL); }
    function untrailingslashit($s) { return rtrim($s, '/'); }
    function wp_remote_post($url, $a) { $GLOBALS['SENT'][] = json_decode($a['body'], true)['nonce']; }
    class WP_Error { public $data; function __construct($c, $m, $d) { $this->data = $d; } }
    class WP_REST_Request { function __construct(public $p) {} function get_param($k) { return $this->p[$k] ?? null; } }
    $src = file_get_contents($argv[1]);
    function maybe_unserialize($v) { return $v; }
    function wp_cache_delete($k, $g) {}
    $wpdb = new class { public $options = 'wp_options'; public $db = []; function prepare($q, $a) { return $a; } function get_var($name) { return $this->db[$name] ?? null; } };
    foreach (['wpch_conn', 'wpch_option', 'wpch_flush_option_cache', 'wpch_save_key', 'wpch_pair_request', 'wpch_pair_receive'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $key = fn($hub) => base64_encode(json_encode(['hub' => $hub, 'id' => 'a', 'secret' => 's']));
    $try = fn($n, $k) => ($r = wpch_pair_receive(new WP_REST_Request(['nonce' => $n, 'key' => $k]))) instanceof WP_Error ? $r->data['status'] : 'ok';
    wpch_pair_request(); wpch_pair_request();                       // cron and a visit, seconds apart
    $out = ['same' => $SENT[0] === $SENT[1]];
    $GLOBALS['O']['wpch_pair_nonce']['at'] -= 11 * 60; wpch_pair_request(); // an old code is replaced
    $out['renewed'] = $SENT[2] !== $SENT[0];
    $out['stale'] = $try($SENT[0], $key('https://hub.example'));
    $out['wrongHub'] = $try($SENT[2], $key('https://evil.example'));
    $out['right'] = $try($SENT[2], $key('https://hub.example/'));
    $out['again'] = $try($SENT[2], $key('https://hub.example'));
    // stale object cache: the option cache says "missing" but the row is in the database
    $saved = $GLOBALS['O']['wpch_connection']; unset($GLOBALS['O']['wpch_connection']); $wpdb->db['wpch_connection'] = $saved;
    $out['staleCache'] = wpch_conn() === $saved;
    echo json_encode($out);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  assert.deepEqual(JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString()),
    { same: true, renewed: true, stale: 403, wrongHub: 400, right: "ok", again: 409, staleCache: true });
});

test("connector lifts other plugins' REST blocks for its own routes only", () => {
  const harness = `
    $src = file_get_contents($argv[1]);
    preg_match('/^function wpch_rest_auth\\(.*?^}$/sm', $src, $m); eval($m[0]);
    $blocked = 'blocked'; // what Disable WP REST API / Force Login return
    $case = function ($qv, $get, $uri) use ($blocked) { $GLOBALS['wp'] = (object) ['query_vars' => $qv]; $_GET = $get; $_SERVER['REQUEST_URI'] = $uri; return wpch_rest_auth($blocked) ?? 'allowed'; };
    echo json_encode([
      'queryVar' => $case(['rest_route' => '/wpch/v1/command'], [], '/'),
      'getParam' => $case([], ['rest_route' => '/wpch/v1/pair'], '/?rest_route=/wpch/v1/pair'),
      'pretty'   => $case([], [], '/wp-json/wpch/v1/command'),
      'subdir'   => $case([], [], '/blog/wp-json/wpch/v1/pair'),
      'other'    => $case(['rest_route' => '/wp/v2/users'], [], '/'),
      'lookalike'=> $case(['rest_route' => '/evil/wpch/v1/x'], [], '/'),
      'prefix'   => $case(['rest_route' => '/wpch/v10/x'], [], '/'),
    ]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  assert.deepEqual(JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString()),
    { queryVar: "allowed", getParam: "allowed", pretty: "allowed", subdir: "allowed", other: "blocked", lookalike: "blocked", prefix: "blocked" });
});

test("connector runs hub jobs after answering, falling back to WP-cron only when it can't end the response early", () => {
  const harness = (canFinish: boolean) => `
    $LOG = [];
    ${canFinish ? "function litespeed_finish_request() { $GLOBALS['LOG'][] = 'finish, buffers left: ' . ob_get_level(); }" : ""}
    function add_action($hook, $fn) { $GLOBALS['LOG'][] = 'add_action:' . $hook; $GLOBALS['SHUTDOWN'] = $fn; }
    function wp_schedule_single_event($t, $hook, $args) { $GLOBALS['LOG'][] = 'cron:' . $args[0]; }
    function spawn_cron() {}
    function wpch_run_job($cmd, $args) { $GLOBALS['LOG'][] = 'run:' . $cmd . ':' . json_encode($args); }
    function wpch_log($dir, $what, ...$a) { $GLOBALS['LOG'][] = "log:$what"; }
    function wpch_log_request(...$a) { return ''; }
    $OPT = ['wpch_seen' => ['old-sig' => time() - 3600]];
    function wpch_option($n) { return $GLOBALS['OPT'][$n] ?? false; }
    function wpch_put_option($n, $v) { $GLOBALS['OPT'][$n] = $v; }
    class WP_Error { function __construct(...$a) {} }
    class WP_REST_Response { public $data, $status; function __construct($d, $s) { $this->data = $d; $this->status = $s; } }
    class WP_REST_Request { function __construct(public $b, public $sig) {} function get_body() { return $this->b; } function get_header($h) { return $h === 'x-wpch-sig' ? $this->sig : ''; } }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_command', 'wpch_can_finish_request', 'wpch_finish_request'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $res = wpch_command(new WP_REST_Request(json_encode(['cmd' => 'status', 'args' => ['x' => 1]]), 'sig1'));
    ob_start(); ob_start(); echo ''; // WordPress / a cache plugin buffering the reply
    if (isset($SHUTDOWN)) ($SHUTDOWN)();
    while (ob_get_level()) ob_end_clean();
    $first = $LOG; $LOG = []; $SHUTDOWN = null;
    // the same signed request again (Hostinger re-sends long ones): ignored; a job's next step: run, not logged
    $again = wpch_command(new WP_REST_Request(json_encode(['cmd' => 'status', 'args' => ['x' => 1]]), 'sig1'));
    $cont = wpch_command(new WP_REST_Request(json_encode(['cmd' => 'continue', 'args' => ['job' => 'j', 'step' => 2]]), 'sig2'));
    if (isset($SHUTDOWN)) ($SHUTDOWN)();
    while (ob_get_level()) ob_end_clean();
    echo json_encode(['status' => $res->status, 'data' => $res->data, 'log' => $first, 'again' => [$again->status, $again->data], 'cont' => [$cont->status, $cont->data], 'log2' => $LOG, 'seen' => array_keys($OPT['wpch_seen'])]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const run = (c: boolean) => JSON.parse(execFileSync("php", ["-r", harness(c), plugin]).toString());
  const fast = run(true);
  assert.deepEqual([fast.status, fast.data, fast.log], [202, { running: "status" }, ["log:status", "add_action:shutdown", "finish, buffers left: 0", 'run:status:{"x":1}']], "answer first, then run in-process");
  assert.deepEqual(fast.again, [200, { ignored: "status" }], "a repeated request is ignored");
  assert.deepEqual(fast.cont, [202, { running: "continue" }]);
  assert.deepEqual(fast.log2, ["add_action:shutdown", "finish, buffers left: 0", 'run:continue:{"job":"j","step":2}'], "steps run without a log line each");
  assert.deepEqual(fast.seen, ["sig1", "sig2"], "signatures older than 15 minutes are forgotten");
  const slow = run(false);
  assert.deepEqual([slow.status, slow.data, slow.log], [202, { queued: "status" }, ["log:status", "cron:status"]], "no early finish: queue on WP-cron");
});

test("backup upload tickets: only this site, this backup name, until they expire", async () => {
  const { uploadTicket, ticketOk, backupPart } = await import("./hub.ts");
  const site = { id: "s1", url: "https://a.com", secret: "sec", allowed_admins: "", created_at: 0, org_id: null };
  const now = Date.UTC(2026, 10, 25);
  const t = await uploadTicket(site, "a.com_x.zip", now);
  assert.ok(await ticketOk(site, "a.com_x.zip", t.exp, t.tok, now + 3600_000));
  assert.ok(!(await ticketOk(site, "a.com_y.zip", t.exp, t.tok, now)), "other backup name");
  assert.ok(!(await ticketOk({ ...site, id: "s2" }, "a.com_x.zip", t.exp, t.tok, now)), "other site");
  assert.ok(!(await ticketOk(site, "a.com_x.zip", t.exp, t.tok, now + 13 * 3600_000)), "expired");
  assert.ok(!(await ticketOk(site, "a.com_x.zip", String(Number(t.exp) + 9999), t.tok, now)), "stretched expiry");
  assert.equal(backupPart("s1", "a.zip", 7), "wpch/s1/a.zip.p007");
});

// (uploading in pieces, with retries, is covered by the "connector steps" test)
test("connector cleans up leftover temp files, never the running job's", () => {
  const dir = execFileSync("mktemp", ["-d"]).toString().trim();
  try {
    const harness = `
      const HOUR_IN_SECONDS = 3600; define('WPCH_DIR', '${dir}/tmp'); mkdir(WPCH_DIR);
      $JOB = null;
      function wpch_job() { return $GLOBALS['JOB']; }
      $src = file_get_contents($argv[1]);
      foreach (['wpch_tmp_files', 'wpch_clean_tmp'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
      $put = function ($name, $age) { file_put_contents(WPCH_DIR . "/$name", 'x'); touch(WPCH_DIR . "/$name", time() - $age); };
      $put('old.sql', 4 * 3600); $put('new.zip', 0); $put('.htaccess', 9 * 3600); $put('index.php', 9 * 3600);
      $put('old.zip.Ab12cd', 4 * 3600); // libzip's temp file of a zip cut off while closing
      $put('job-abc-files.txt', 9 * 3600); $put('job-abc-vol.zip', 9 * 3600); $put('job-old-vol.zip', 9 * 3600);
      $JOB = ['id' => 'abc'];
      $freed = wpch_clean_tmp(3 * HOUR_IN_SECONDS);
      $left = array_map('basename', glob(WPCH_DIR . '/{*,.htaccess}', GLOB_BRACE));
      $JOB = null;
      echo json_encode(['freed' => $freed, 'left' => $left, 'all' => wpch_clean_tmp(0), 'after' => array_map('basename', glob(WPCH_DIR . '/{*,.htaccess}', GLOB_BRACE))]);`;
    const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
    const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
    assert.equal(out.freed, 3, "only old leftovers go, half-written zips and a dead job's files too");
    assert.deepEqual(out.left.sort(), [".htaccess", "index.php", "job-abc-files.txt", "job-abc-vol.zip", "new.zip"], "the running job's files stay, however old");
    assert.equal(out.all, 3, "with no job running, every temp file goes");
    assert.deepEqual(out.after.sort(), [".htaccess", "index.php"], "the files that close the folder to the web stay");
  } finally {
    execFileSync("rm", ["-rf", dir]);
  }
});

test("backup storage: dashboard settings win over the Cloudflare vars; addresses are normalized, SFTP refused", async () => {
  const { storageConfig, storageUrl, storageProtocol } = await import("./hub.ts");
  const envWith = (saved: string | null, vars: Record<string, string>) =>
    ({ ...vars, DB: { prepare: () => ({ bind: () => ({ first: async () => saved }) }) } }) as unknown as Env;
  const vars = { STORAGEBOX_URL: "https://u1.your-storagebox.de", STORAGEBOX_USER: "u1" };
  assert.equal(await storageConfig(envWith(null, vars)), null, "no password anywhere");
  assert.deepEqual(await storageConfig(envWith(null, { ...vars, STORAGEBOX_PASSWORD: "pw" })), { url: vars.STORAGEBOX_URL, user: "u1", password: "pw" });
  const saved = { url: "ftps://u2.your-storagebox.de:21", user: "u2", password: "pw2" };
  assert.deepEqual(await storageConfig(envWith(JSON.stringify(saved), { ...vars, STORAGEBOX_PASSWORD: "pw" })), saved);
  assert.equal(storageProtocol(saved), "ftps");
  assert.equal(storageProtocol({ url: vars.STORAGEBOX_URL }), "webdav");

  assert.equal(storageUrl("webdav", "u1.your-storagebox.de"), "https://u1.your-storagebox.de");
  assert.equal(storageUrl("webdav", " https://u1.your-storagebox.de/ "), "https://u1.your-storagebox.de");
  assert.equal(storageUrl("webdav", "https://u1.your-storagebox.de/backups/"), "https://u1.your-storagebox.de/backups");
  assert.equal(storageUrl("ftps", "u1.your-storagebox.de"), "ftps://u1.your-storagebox.de:21");
  assert.equal(storageUrl("ftps", "ftp://u1.your-storagebox.de"), "ftps://u1.your-storagebox.de:21", "ftp:// still goes encrypted");
  assert.equal(storageUrl("ftps", "u1.your-storagebox.de:2121"), "ftps://u1.your-storagebox.de:2121");
  for (const [p, bad] of [["webdav", ""], ["ftps", "sftp://u1.your-storagebox.de"], ["webdav", "sftp://u1.your-storagebox.de"], ["webdav", "u1:pw@u1.your-storagebox.de"], ["ftps", "u1.your-storagebox.de/backups"], ["ftps", "https://"]] as const)
    assert.equal(storageUrl(p, bad), null, `${p} ${bad}`);
});

test("backup storage connection test: logs in, writes and removes a test file, explains failures", async () => {
  const { testStorage } = await import("./hub.ts");
  const s = { url: "https://u1.your-storagebox.de", user: "u1", password: "pw" };
  const realFetch = globalThis.fetch;
  const run = async (putStatus: number | Error) => {
    const calls: string[] = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push(`${init.method} ${url} ${(init.headers as Record<string, string>).authorization}`);
      if (init.method === "PUT") { if (putStatus instanceof Error) throw putStatus; return new Response(null, { status: putStatus }); }
      return new Response(null, { status: init.method === "MKCOL" ? 405 : 204 });
    }) as typeof fetch;
    try { return { result: await testStorage(s), calls }; } finally { globalThis.fetch = realFetch; }
  };
  const auth = `Basic ${btoa("u1:pw")}`;
  assert.deepEqual(await run(201), { result: null, calls: [
    `MKCOL https://u1.your-storagebox.de/wpch/ ${auth}`, `PUT https://u1.your-storagebox.de/wpch/.hub-test ${auth}`, `DELETE https://u1.your-storagebox.de/wpch/.hub-test ${auth}`,
  ] });
  assert.match((await run(401)).result!, /refused the login \(HTTP 401\).*WebDAV/);
  assert.match((await run(507)).result!, /refused a test file: HTTP 507/);
  assert.match((await run(new Error("connection refused"))).result!, /Can't reach u1\.your-storagebox\.de: connection refused/);
});

// Runs the FTPS client against a real FTPS server (pyftpdlib, TLS required on control and data), through a Node
// stand-in for Cloudflare's connect(). Skipped unless python3 can import pyftpdlib and OpenSSL
// (pip install pyftpdlib pyopenssl; or point FTPS_TEST_PYTHON at a venv's python).
test("FTPS backup storage: test login, upload pieces, read them back joined", async (t) => {
  const py = process.env.FTPS_TEST_PYTHON ?? "python3";
  try { execFileSync(py, ["-c", "import pyftpdlib.handlers, OpenSSL"], { stdio: "ignore" }); } catch { t.skip("needs python3 with pyftpdlib + pyopenssl"); return; }
  const { mkdtempSync, readFileSync: read, existsSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const net = await import("node:net");
  const tls = await import("node:tls");
  const { useConnect } = await import("./ftps.ts");
  const { readBackup, storePart, testStorage } = await import("./hub.ts");

  const dir = mkdtempSync(join(tmpdir(), "wpch-ftps-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"), "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], { stdio: "ignore" });
  const ca = read(join(dir, "cert.pem"));
  const server = spawn(py, ["-c", `
import sys, logging
logging.basicConfig(level=logging.ERROR)
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import TLS_FTPHandler
from pyftpdlib.servers import FTPServer
root, cert, key = sys.argv[1:4]
a = DummyAuthorizer(); a.add_user("u1", "pw-test", root, perm="elradfmwMT")
h = TLS_FTPHandler; h.certfile = cert; h.keyfile = key; h.authorizer = a
h.tls_control_required = True; h.tls_data_required = True
s = FTPServer(("127.0.0.1", 0), h); print(s.address[1], flush=True); s.serve_forever()
`, join(dir, "root"), join(dir, "cert.pem"), join(dir, "key.pem")]);
  execFileSync("mkdir", ["-p", join(dir, "root")]);
  const port = await new Promise<number>((resolve, reject) => {
    server.stdout.once("data", (d) => resolve(Number(String(d).trim())));
    server.once("exit", (c) => reject(new Error(`FTPS test server exited (${c})`)));
  });

  // Cloudflare's Socket shape over Node sockets; startTls hands the raw socket to TLS like workerd does
  type S = import("./ftps.ts").SocketLike;
  const wrap = (sock: import("node:net").Socket): S => {
    let ctrl!: ReadableStreamDefaultController<Uint8Array>;
    const onData = (b: Buffer) => ctrl.enqueue(new Uint8Array(b));
    const onEnd = () => { try { ctrl.close(); } catch {} };
    const onError = (e: Error) => { try { ctrl.error(e); } catch {} };
    sock.on("data", onData).on("end", onEnd).on("error", onError);
    return {
      readable: new ReadableStream({ start: (c) => { ctrl = c; } }),
      writable: new WritableStream({
        write: (chunk) => new Promise((res, rej) => sock.write(chunk, (e) => (e ? rej(e) : res()))),
        close: () => new Promise<void>((res) => sock.end(() => res())),
        abort: () => { sock.destroy(); },
      }),
      opened: Promise.resolve(),
      close: async () => { sock.destroy(); },
      startTls: () => {
        sock.off("data", onData).off("end", onEnd).off("error", onError);
        return wrap(tls.connect({ socket: sock, ca, servername: "localhost" }));
      },
    };
  };
  useConnect(({ hostname, port }, { secureTransport }) =>
    wrap(secureTransport === "on" ? tls.connect({ host: hostname, port, ca, servername: "localhost" }) : net.connect({ host: hostname, port })));

  try {
    const storage = { url: `ftps://127.0.0.1:${port}`, user: "u1", password: "pw-test" };
    assert.equal(await testStorage(storage), null);
    assert.ok(!existsSync(join(dir, "root/wpch/.hub-test")), "test file removed");
    assert.match((await testStorage({ ...storage, password: "nope" }))!, /refused the login \(530\)/);

    const env = { DB: { prepare: () => ({ bind: () => ({ first: async () => JSON.stringify(storage) }) }) } } as unknown as Env;
    const piece1 = crypto.getRandomValues(new Uint8Array(65536)).map((_, i) => i % 251);
    const big = new Uint8Array(3 * 1024 * 1024).map((_, i) => (i * 7) % 256);
    const piece2 = big;
    await storePart(env, "s1", "a.com_x.zip", 1, new Blob([piece1]).stream(), piece1.length);
    await storePart(env, "s1", "a.com_x.zip", 2, new Blob([piece2]).stream(), null);
    assert.deepEqual(new Uint8Array(read(join(dir, "root/wpch/s1/a.com_x.zip.p002"))), piece2);

    const joined = new Uint8Array(await new Response(readBackup(storage, "s1", "a.com_x.zip", 1, 2)).arrayBuffer());
    assert.equal(joined.length, piece1.length + piece2.length);
    assert.deepEqual(joined.slice(0, piece1.length), piece1);
    assert.deepEqual(joined.slice(piece1.length), piece2);

    await assert.rejects(new Response(readBackup(storage, "s1", "missing.zip", 1, 1)).arrayBuffer(), "missing piece fails the stream");
  } finally {
    useConnect(undefined);
    server.kill();
  }
});

test("connector logs what the hub asked and what it reported, for Settings → Control Hub", () => {
  const harness = `
    $OPT = []; $POST_CODE = 201;
    function wpch_option($n) { return $GLOBALS['OPT'][$n] ?? false; }
    function update_option($n, $v, $a = null) { $GLOBALS['OPT'][$n] = $v; }
    function wpch_flush_option_cache($n) {}
    function wpch_conn() { return ['hub' => 'https://hub.example', 'id' => 's1', 'secret' => 'k']; }
    function wpch_sign(...$a) { return 'sig'; }
    function wp_json_encode($v) { return json_encode($v); }
    function wp_remote_post($url, $o) { return ['code' => $GLOBALS['POST_CODE']]; }
    function is_wp_error($v) { return false; }
    function wp_remote_retrieve_response_code($r) { return $r['code']; }
    function size_format($b) { return round($b / 1048576) . ' MB'; }
    function sanitize_user($u) { return $u; }
    function sanitize_key($k) { return strtolower($k); }
    function esc_html($s) { return htmlspecialchars($s); }
    function wp_date($f, $t) { return '2026-12-04 10:00:00'; }
    function esc_url($u) { return $u; } function admin_url($p) { return "/wp-admin/$p"; }
    function wp_nonce_field(...$a) { return ''; } function submit_button($t, ...$a) { echo "<button>$t</button>"; }
    $src = file_get_contents($argv[1]);
    preg_match('/^const WPCH_LOG_NAMES = .*?^\\];$/sm', $src, $m); eval($m[0]);
    define('WPCH_LOG_MAX', 3);
    foreach (['wpch_log', 'wpch_log_request', 'wpch_log_result', 'wpch_log_table', 'wpch_report'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }

    wpch_log('in', 'backup', true, wpch_log_request('backup', ['name' => 'a.zip', 'scope' => 'db', 'upload' => ['tok' => 'SECRET-TICKET']]));
    wpch_report('backup', true, ['key' => 'sb:a.zip', 'parts' => 2, 'name' => 'a.zip', 'size' => 150 * 1048576, 'update' => false, 'scope' => 'db']);
    $POST_CODE = 500;
    wpch_report('update', true, ['updated' => ['akismet/akismet.php'], 'failed' => ['pro/pro.php'], 'errors' => ['pro/pro.php' => 'No download available'], 'rolled_back' => false]);
    wpch_log('denied', '', false, 'Bad signature');
    ob_start(); wpch_log_table(); $html = ob_get_clean();
    echo json_encode(['log' => array_map(fn($e) => [$e['dir'], $e['what'], $e['ok'], $e['text']], $OPT['wpch_log']), 'html' => $html]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.deepEqual(out.log, [
    ["denied", "", false, "Bad signature"],
    ["out", "update", true, "Updated akismet/akismet.php; failed: pro/pro.php (No download available) (not delivered to the hub: HTTP 500)"],
    ["out", "backup", true, "Saved a.zip (150 MB, 2 pieces)"],
  ], "newest first, capped at WPCH_LOG_MAX (the oldest, the request, fell off)");
  assert.match(out.html, /<td>Site reported<\/td><td>Backup<\/td><td>Saved a\.zip \(150 MB, 2 pieces\)<\/td><td><span style="color:#008a20">OK/);
  assert.match(out.html, /<td>Refused<\/td><td>—<\/td><td>Bad signature/);
  assert.ok(!out.html.includes("SECRET-TICKET"));
  assert.match(out.html, /confirm\('Delete all 3 activity log entries\?'\).*name="wpch_do" value="clear_log".*<button>Clear activity log/);

  const request = JSON.parse(execFileSync("php", ["-r", harness.replace("define('WPCH_LOG_MAX', 3);", "define('WPCH_LOG_MAX', 10);"), plugin]).toString());
  assert.deepEqual(request.log.at(-1), ["in", "backup", true, "Database backup"], "the request, without its upload ticket");
});

test("a 200 that isn't the connector's answer (bot challenge, cache page) counts as not started", async () => {
  const { commandAccepted, describeIntercepted } = await import("./hub.ts");
  assert.ok(commandAccepted('{"running":"status"}'));
  assert.ok(commandAccepted('{"queued":"backup"}'));
  assert.ok(commandAccepted('{"ignored":"continue"}'), "a repeat of a request already running");
  const challenge = '<!DOCTYPE html><html><head><script nonce="x">(function(){setTimeout(function(){window.location.reload();},5000);}())</script></head><body>Please wait…</body></html>';
  assert.ok(!commandAccepted(challenge));
  assert.ok(!commandAccepted('{"code":"rest_no_route"}'));
  assert.ok(!commandAccepted(""));
  assert.match(describeIntercepted(challenge), /bot protection answered with a challenge page.*User-Agent WP-Control-Hub\/1\.0.*page says: “Please wait…”/);
  assert.match(describeIntercepted("<html><body>Cached home page</body></html>"), /something other than the connector answered/);
});

test("site-initiated actions from wp-admin: list, back up now, restore; one heavy job at a time", async () => {
  const { siteAction } = await import("./hub.ts");
  const now = Date.now();
  const reports: Report[] = [
    { id: 1, site_id: "s1", type: "backup", ok: 1, data: JSON.stringify({ key: "sb:a.zip", name: "a.zip", size: 10, scope: "db" }), created_at: now - 86_400_000 },
    { id: 2, site_id: "s2", type: "backup", ok: 1, data: JSON.stringify({ key: "sb:other.zip", name: "other.zip", size: 5 }), created_at: now - 3_600_000 },
  ];
  let storage: string | null = JSON.stringify({ url: "ftps://box.example:21", user: "u1", password: "p" });
  const env = {
    HUB_URL: "https://hub.example",
    DB: {
      prepare: (sql: string) => ({
        bind: (...a: unknown[]) => ({
          all: async () => ({
            results: sql.includes("type = 'backup'") ? reports.filter((r) => r.site_id === a[0] && r.type === "backup" && r.ok).reverse()
              : reports.filter((r) => r.created_at > Number(a[0])),
          }),
          first: async () => sql.includes("FROM settings") ? storage
            : reports.find((r) => r.site_id === a[0] && r.type === "backup" && JSON.parse(r.data).key === a[1]) ?? null,
          run: async () => reports.push({ id: reports.length + 1, site_id: String(a[0]), type: String(a[1]), ok: Number(a[2]), data: String(a[3]), created_at: Number(a[4]) }),
        }),
      }),
    },
  } as unknown as Env;
  const site: Site = { id: "s1", url: "https://a.com", secret: "x", allowed_admins: "", created_at: 0, org_id: null };
  const sent: { cmd: string; args: Record<string, unknown> }[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    const { cmd, args } = JSON.parse(String(init.body));
    sent.push({ cmd, args });
    return new Response(JSON.stringify({ running: cmd }), { status: 202 });
  }) as typeof fetch;
  try {
    const list = await siteAction(env, site, { action: "list" }, now);
    assert.equal(list.status, 200);
    assert.deepEqual(list.body.backups, [{ key: "sb:a.zip", name: "a.zip", size: 10, scope: "db", update: false, created_at: now - 86_400_000 }], "only this site's backups");

    assert.equal((await siteAction(env, site, { action: "restore", key: "sb:other.zip" }, now)).status, 404, "another site's backup");
    assert.equal(sent.length, 0);

    const started = await siteAction(env, site, { action: "backup", scope: "files" }, now);
    assert.equal(started.status, 202);
    assert.equal(sent[0].cmd, "backup");
    assert.equal(sent[0].args.scope, "files");
    assert.match(String(sent[0].args.name), /^a\.com_.*_files\.zip$/);

    const busy = await siteAction(env, site, { action: "restore", key: "sb:a.zip" }, Date.now());
    assert.equal(busy.status, 409, "the backup just started is still running");
    assert.match(String(busy.body.error), /Files backup is still running/);
    assert.equal(sent.length, 1);

    reports.push({ id: reports.length + 1, site_id: "s1", type: "backup", ok: 0, data: JSON.stringify({ error: "x" }), created_at: Date.now() });
    const restored = await siteAction(env, site, { action: "restore", key: "sb:a.zip" }, Date.now());
    assert.equal(restored.status, 202, "free again once the backup reported");
    assert.deepEqual(sent[1], { cmd: "restore", args: { key: "sb:a.zip" } });

    reports.push({ id: reports.length + 1, site_id: "s1", type: "restore", ok: 1, data: "{}", created_at: Date.now() });
    storage = null;
    assert.equal((await siteAction(env, site, { action: "backup" }, Date.now())).status, 503, "no storage set up");
    assert.equal((await siteAction(env, site, { action: "nope" } as never, Date.now())).status, 400);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("connector: back up now, restore and clear the activity log from Settings → Control Hub", () => {
  const harness = `
    $OPT = ['wpch_log' => [['t' => 1, 'dir' => 'in', 'what' => 'status', 'ok' => true, 'text' => 'old']]]; $CALLS = []; $HUB = [202, ['started' => 'backup']]; $T = [];
    class WP_Error { function __construct($c, $m) { $this->m = $m; } function get_error_message() { return $this->m; } }
    function wpch_option($n) { return $GLOBALS['OPT'][$n] ?? false; }
    function get_option($n) { return $GLOBALS['OPT'][$n] ?? false; }
    function update_option($n, $v, $a = null) { $GLOBALS['OPT'][$n] = $v; }
    function delete_option($n) { unset($GLOBALS['OPT'][$n]); }
    function wpch_flush_option_cache($n) {}
    function wpch_job() { return $GLOBALS['OPT']['wpch_job'] ?? null; }
    function wpch_conn() { return ['hub' => 'https://hub.example', 'id' => 's1', 'secret' => 'k']; }
    function wpch_sign($s, $ts, $b) { return hash_hmac('sha256', "$ts.$b", $s); }
    function wp_json_encode($v) { return json_encode($v); }
    function wp_remote_post($url, $o) { $GLOBALS['CALLS'][] = [$url, json_decode($o['body'], true), $o['headers']['x-wpch-site']]; return json_decode($o['body'], true)['action'] === 'list' ? [200, ['backups' => [['key' => 'sb:a.zip', 'name' => 'a.zip', 'size' => 1048576, 'scope' => 'db', 'update' => false, 'created_at' => 1764800000000]]]] : $GLOBALS['HUB']; }
    function is_wp_error($v) { return $v instanceof WP_Error; }
    function wp_remote_retrieve_response_code($r) { return $r[0]; }
    function wp_remote_retrieve_body($r) { return json_encode($r[1]); }
    function current_user_can($c) { return true; }
    function check_admin_referer($a) { $GLOBALS['NONCE'] = $a; return true; }
    function wp_die($m) { throw new Exception($m); }
    function sanitize_key($k) { return strtolower(preg_replace('/[^a-z0-9_\\-]/i', '', $k)); }
    function sanitize_text_field($s) { return trim($s); }
    function wp_unslash($s) { return $s; }
    function wp_get_current_user() { return (object) ['user_login' => 'admin1']; }
    function get_current_user_id() { return 7; }
    function set_transient($k, $v, $e) { $GLOBALS['T'][$k] = $v; }
    function get_transient($k) { return $GLOBALS['T'][$k] ?? false; }
    function delete_transient($k) { unset($GLOBALS['T'][$k]); }
    function admin_url($p) { return "https://a.com/wp-admin/$p"; }
    function wp_safe_redirect($u) { $GLOBALS['REDIRECT'] = $u; }
    function esc_url($u) { return $u; } function esc_attr($s) { return htmlspecialchars($s, ENT_QUOTES); } function esc_html($s) { return htmlspecialchars($s); }
    function wp_nonce_field($a, $n, $r, $e) { return '<input type="hidden" name="_wpnonce" value="' . $a . '">'; }
    function submit_button($t, $type, $n, $w, $attr = []) { echo '<button' . (isset($attr['disabled']) ? ' disabled' : '') . ">$t</button>"; }
    function size_format($b) { return round($b / 1048576) . ' MB'; }
    function wp_date($f, $t) { return '2025-12-03 22:13'; }
    $src = file_get_contents($argv[1]);
    foreach (['WPCH_LOG_NAMES', 'WPCH_SCOPES'] as $c) { preg_match('/^const ' . $c . ' = .*?\\];$/sm', $src, $m); eval($m[0]); }
    define('WPCH_LOG_MAX', 200); define('HOUR_IN_SECONDS', 3600); define('MINUTE_IN_SECONDS', 60);
    define('WPCH_DIR', sys_get_temp_dir() . '/wpch-test-' . getmypid()); @mkdir(WPCH_DIR); file_put_contents(WPCH_DIR . '/index.php', '<?php');
    foreach (['wpch_tmp_files', 'wpch_clean_tmp', 'wpch_job_running', 'wpch_log', 'wpch_tab_url', 'wpch_hub_call', 'wpch_handle_action', 'wpch_notice', 'wpch_backups_section', 'wpch_log_table'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval(str_replace("\texit;", "\treturn; // test", $m[0])); }
    $out = [];
    $run = function ($post) use (&$out) { $_POST = $post; wpch_handle_action(); ob_start(); wpch_notice(); $out[] = ob_get_clean(); };

    $run(['wpch_do' => 'backup', 'scope' => 'db']);
    $REDIRECTS[] = $REDIRECT;
    $HUB = [409, ['error' => 'Backup is still running for this site; try again when it has finished.']];
    $run(['wpch_do' => 'restore', 'key' => 'sb:a.zip']);
    $HUB = [202, ['started' => 'restore']];
    $run(['wpch_do' => 'restore', 'key' => 'sb:a.zip']);
    file_put_contents(WPCH_DIR . '/x.zip', str_repeat('z', 3 * 1048576));
    ob_start(); wpch_backups_section(); $section = ob_get_clean();
    $run(['wpch_do' => 'clean_tmp']);
    $tmpLeft = array_map('basename', glob(WPCH_DIR . '/*'));
    $before = count($OPT['wpch_log']);
    $run(['wpch_do' => 'clear_log']);
    $REDIRECTS[] = $REDIRECT;
    $OPT['wpch_lock'] = time();
    file_put_contents(WPCH_DIR . '/y.zip', 'in use');
    ob_start(); wpch_backups_section(); $busy = ob_get_clean();
    $run(['wpch_do' => 'clean_tmp']);
    $busyLeft = array_map('basename', glob(WPCH_DIR . '/*'));
    array_map('unlink', glob(WPCH_DIR . '/*')); rmdir(WPCH_DIR);
    echo json_encode(['calls' => $CALLS, 'notices' => $out, 'before' => $before, 'log' => $OPT['wpch_log'], 'nonce' => $NONCE, 'redirects' => $REDIRECTS, 'section' => $section, 'busy' => $busy, 'tmpLeft' => $tmpLeft, 'busyLeft' => $busyLeft]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.deepEqual(out.calls.slice(0, 3).map((c: unknown[]) => [c[0], c[1], c[2]]), [
    ["https://hub.example/api/site", { action: "backup", scope: "db" }, "s1"],
    ["https://hub.example/api/site", { action: "restore", key: "sb:a.zip" }, "s1"],
    ["https://hub.example/api/site", { action: "restore", key: "sb:a.zip" }, "s1"],
  ]);
  assert.match(out.notices[0], /notice-success.*Backup started/);
  assert.match(out.notices[1], /notice-error.*Backup is still running/);
  assert.match(out.notices[2], /notice-success.*Restore started/);
  assert.equal(out.nonce, "wpch_action");
  assert.deepEqual(out.redirects, ["https://a.com/wp-admin/options-general.php?page=wpch&tab=backups", "https://a.com/wp-admin/options-general.php?page=wpch&tab=activity"], "back to the tab the button was on");
  assert.equal(out.before, 5, "old entry + three requests + the leftover clean-up");
  assert.match(out.section, /Temporary backup files on this server: <strong>3 MB<\/strong> \(1 files\).*name="wpch_do" value="clean_tmp".*Delete leftover files/);
  assert.match(out.notices[3], /notice-success.*Deleted 3 MB of leftover temporary backup files/);
  assert.deepEqual(out.tmpLeft, ["index.php"]);
  assert.match(out.busy, /In use by the running job/);
  assert.ok(!out.busy.includes("Delete leftover files"));
  assert.match(out.notices[5], /notice-error.*its files are deleted when it finishes/);
  assert.deepEqual(out.busyLeft.sort(), ["index.php", "y.zip"], "a running job's files are never deleted");
  assert.deepEqual(out.log.map((e: { dir: string; what: string; text: string }) => [e.dir, e.what, e.text]), [["local", "log", "Activity log cleared by admin1"]]);
  assert.match(out.section, /<code style="white-space:nowrap">a\.zip<\/code><\/td><td>Database only<\/td><td>1 MB/);
  assert.match(out.section, /name="key" value="sb:a.zip"/);
  assert.match(out.section, /confirm\(&quot;Restore a\.zip\?\\n\\nThis replaces this site&#039;s database/);
  assert.ok(!out.section.includes("disabled"));
  assert.match(out.busy, /has been running on this site since/);
  assert.match(out.busy, /<button disabled>Back up now/);
});

test("schedule: what each half-hour tick starts, in the chosen time zone", async () => {
  const { DEFAULT_SCHEDULE, dueJobs, nextRun } = await import("./hub.ts");
  const at = (iso: string) => Date.parse(iso);
  // default = the old fixed cron: everything at 02:00 UTC, scans on even days
  assert.deepEqual(dueJobs(DEFAULT_SCHEDULE, at("2026-12-04T02:00:00Z")), { check: true, backup: true, scan: false, prune: false }); // 4 Dec 2026 is an odd day number: no scan
  assert.equal(dueJobs(DEFAULT_SCHEDULE, at("2026-12-05T02:00:00Z")).scan, !dueJobs(DEFAULT_SCHEDULE, at("2026-12-04T02:00:00Z")).scan, "scans every second day");
  assert.deepEqual(dueJobs(DEFAULT_SCHEDULE, at("2026-12-04T02:30:00Z")), { check: false, backup: false, scan: false, prune: false }, "the :30 tick doesn't repeat it");
  assert.deepEqual(dueJobs(DEFAULT_SCHEDULE, at("2026-12-04T01:00:00Z")), { check: false, backup: false, scan: false, prune: true }, "clean-up an hour before");

  // Colombo is UTC+5:30: 02:00 there is 20:30 UTC the day before
  const colombo = { ...DEFAULT_SCHEDULE, tz: "Asia/Colombo", checks: 6 as const, backup: "backup" as const, backupEvery: 7 as const, day: 5, scan: 0 as const };
  assert.equal(dueJobs(colombo, at("2026-12-03T20:30:00Z")).backup, true, "Friday 02:00 in Colombo");
  assert.equal(dueJobs(colombo, at("2026-12-04T20:30:00Z")).backup, false, "Saturday: weekly runs only on the chosen day");
  assert.equal(dueJobs(colombo, at("2026-12-04T02:30:00Z")).check, true, "08:00 Colombo: 6 hours after the start");
  assert.equal(dueJobs(colombo, at("2026-12-04T03:30:00Z")).check, false);
  assert.equal(dueJobs(colombo, at("2026-12-03T20:30:00Z")).scan, false, "scans off");
  assert.equal(nextRun(colombo, "backup", at("2026-12-04T10:00:00Z")), at("2026-12-10T20:30:00Z"), "next Friday 02:00 Colombo");
  assert.equal(nextRun(colombo, "scan", at("2026-12-04T10:00:00Z")), null);
  assert.equal(nextRun({ ...DEFAULT_SCHEDULE, backup: "off" }, "backup", 0), null);
});

test("retention: first full backup forever, one full a month for N months, daily backups N days; nothing deleted without a rule", async () => {
  const { expiredBackups, pruneBackups, useConnect, scheduledScope, DEFAULT_PLAN } = await import("./hub.ts").then(async (h) => ({ ...h, ...(await import("./ftps.ts")) }));
  const day = 86_400_000;
  const now = Date.UTC(2027, 5, 15, 3); // 15 Jun 2027
  // 200 days, newest first: a database backup every day, a full one on the 1st of each month; the very first is full too
  const list = Array.from({ length: 200 }, (_, i) => {
    const t = now - i * day;
    return { id: 200 - i, created_at: t, scope: new Date(t).getUTCDate() === 1 || i === 199 ? "both" : "db" };
  });
  const kept = (r: { days: number; months: number; initial: boolean }, l = list) =>
    l.filter((b) => !expiredBackups(l, r, now).includes(b)).map((b) => `${new Date(b.created_at).toISOString().slice(0, 10)} ${b.scope}`);
  const k = kept({ days: 7, months: 3, initial: true });
  assert.deepEqual(k.slice(0, 7), Array.from({ length: 7 }, (_, i) => `${new Date(now - i * day).toISOString().slice(0, 10)} db`), "the last 7 days");
  assert.deepEqual(k.slice(7), ["2027-06-01 both", "2027-05-01 both", "2027-04-01 both", "2026-11-28 both"], "this month and the 2 before, plus the first full backup");
  assert.deepEqual(kept({ days: 7, months: 3, initial: false }).slice(7), ["2027-06-01 both", "2027-05-01 both", "2027-04-01 both"], "first one not kept");
  assert.equal(kept({ days: 7, months: 0, initial: false }).length, 7 + 8, "months 0: every month's full backup (Nov–Jun), forever");
  const stopped = list.slice(100).map((b) => ({ ...b, scope: "db" }));
  assert.deepEqual(kept({ days: 7, months: 3, initial: true }, stopped).length, 1, "a site that stopped backing up keeps its newest");
  const old = [{ id: 2, created_at: now - 40 * day, scope: "db" }, { id: 1, created_at: now - 300 * day }];
  assert.equal(expiredBackups(old, { days: 7, months: 1, initial: false }, now).length, 0, "the newest full backup always stays (no scope = full, from before scopes)");
  // the initial backup kept forever is the first full one in volumes (the current format), not an older single-zip one
  const mixed = [
    { id: 4, created_at: now - 2 * day, scope: "db", volumes: true },
    { id: 3, created_at: now - 60 * day, scope: "both", volumes: true },
    { id: 2, created_at: now - 200 * day, scope: "both", volumes: true },
    { id: 1, created_at: now - 300 * day, scope: "both" },
  ];
  assert.deepEqual(expiredBackups(mixed, { days: 7, months: 1, initial: true }, now).map((b) => b.id), [1], "first in volumes kept, the old single-zip one goes");
  assert.deepEqual(expiredBackups(mixed.map(({ volumes, ...b }) => b), { days: 7, months: 1, initial: true }, now).map((b) => b.id), [2], "only single-zip ones: the first of those stays until there's one in volumes");

  // what a scheduled backup holds: full for a site without one, on the month's day (or the first run after it), else the database
  const at = (iso: string) => Date.parse(iso);
  const p = DEFAULT_PLAN;
  assert.equal(scheduledScope(p, "UTC", at("2027-06-10T02:00:00Z")), "both", "no full backup yet");
  assert.equal(scheduledScope(p, "UTC", at("2027-06-10T02:00:00Z"), at("2027-06-01T02:05:00Z")), "db");
  assert.equal(scheduledScope(p, "UTC", at("2027-07-01T02:00:00Z"), at("2027-06-01T02:05:00Z")), "both", "the 1st");
  assert.equal(scheduledScope(p, "UTC", at("2027-07-03T02:00:00Z"), at("2027-06-01T02:05:00Z")), "both", "missed the 1st: catches up");
  assert.equal(scheduledScope({ ...p, monthDay: 15 }, "UTC", at("2027-07-10T02:00:00Z"), at("2027-06-16T02:00:00Z")), "db", "the 15th hasn't come yet");
  assert.equal(scheduledScope({ ...p, monthDay: 15 }, "UTC", at("2027-01-10T02:00:00Z"), at("2026-12-01T02:00:00Z")), "both", "last month's 15th was missed");
  assert.equal(scheduledScope({ ...p, monthly: false }, "UTC", at("2027-07-01T02:00:00Z"), at("2027-01-01T02:00:00Z")), "db");
  assert.equal(scheduledScope({ ...p, daily: "both" }, "UTC", at("2027-07-02T02:00:00Z"), at("2027-07-01T02:00:00Z")), "both");
  assert.equal(scheduledScope(p, "Asia/Colombo", at("2027-06-30T20:30:00Z"), at("2027-06-01T00:00:00Z")), "both", "1 July 02:00 in Colombo is still 30 June in UTC");

  // pruning over WebDAV: deletes every piece, then hides the backup; a failed delete leaves it listed
  const rows = [
    { id: 3, site_id: "s1", created_at: now, data: JSON.stringify({ key: "sb:c.zip", parts: 1 }) },
    { id: 2, site_id: "s1", created_at: now - day, data: JSON.stringify({ key: "sb:b.zip", parts: 2, scope: "db" }) },
    { id: 1, site_id: "s2", created_at: now - day, data: JSON.stringify({ key: "sb:x.zip", parts: 1 }) },
  ];
  let retention: string | null = null;
  const marked: unknown[][] = [];
  const env = {
    DB: {
      prepare: (sql: string) => ({
        bind: (...a: unknown[]) => ({
          first: async () => (a[0] === "retention" ? retention : a[0] === "storagebox" ? JSON.stringify({ url: "https://box.example", user: "u", password: "p" }) : null),
          all: async () => ({ results: sql.includes("LIKE 'sb:%'") ? rows : [] }),
          run: async () => marked.push(a),
        }),
        all: async () => ({ results: sql.includes("LIKE 'sb:%'") ? rows : [] }),
      }),
    },
  } as unknown as Env;
  const deleted: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    deleted.push(`${init.method} ${url}`);
    return new Response(null, { status: 204 });
  }) as typeof fetch;
  try {
    assert.equal(await pruneBackups(env, now), 0, "no rule saved: keep everything");
    assert.deepEqual(deleted, []);
    retention = JSON.stringify({ days: 1, months: 12, initial: true });
    assert.equal(await pruneBackups(env, now), 1);
    assert.deepEqual(deleted, ["DELETE https://box.example/wpch/s1/b.zip.p001", "DELETE https://box.example/wpch/s1/b.zip.p002"]);
    assert.deepEqual(marked, [[now, 2]], "marked deleted, so lists and restores skip it");
  } finally {
    globalThis.fetch = realFetch;
    useConnect(undefined);
  }
});

test("progress: long jobs stay running while their site keeps reporting; old progress isn't shown for a new job", async () => {
  const { runningJobs, activity, saveProgress } = await import("./hub.ts");
  const now = 10 * 3_600_000;
  const queued = (id: number, site: string, age: number): Report => ({ id, site_id: site, type: "queued", ok: 1, data: JSON.stringify({ job: "Backup", kind: "backup" }), created_at: now - age });
  const reports = [queued(1, "big", 3 * 3_600_000), queued(2, "dead", 3 * 3_600_000), queued(3, "new", 60_000)];
  const progress = new Map([
    ["big", { site_id: "big", job: "backup", step: "Compressing", pct: 41, updated_at: now - 60_000 }],
    ["dead", { site_id: "dead", job: "backup", step: "Compressing", pct: 10, updated_at: now - 2 * 3_600_000 }],
    ["new", { site_id: "new", job: "backup", step: "Old step", pct: 100, updated_at: now - 3_600_000 }],
  ]);
  assert.deepEqual(runningJobs(reports, now).map((j) => j.site_id), ["new"], "without progress: 30-minute timeout");
  assert.deepEqual(runningJobs(reports, now, progress).map((j) => j.site_id), ["big", "new"], "3 hours in, still sending progress");

  const writes: unknown[][] = [];
  const env = {
    DB: {
      prepare: (sql: string) => ({
        bind: (...a: unknown[]) => ({
          run: async () => writes.push(a),
          all: async () => ({ results: sql.includes("FROM progress") ? [...progress.values()] : sql.includes("created_at >") ? reports : [] }),
        }),
      }),
    },
  } as unknown as Env;
  const { running } = await activity(env, now);
  assert.deepEqual(running.map((j) => [j.site_id, j.progress?.step ?? null]), [["big", "Compressing"], ["new", null]], "progress from before the job started isn't this job's");

  await saveProgress(env, "s1", { job: "backup", step: "Uploading piece 2 of 5", pct: 140.6 }, now);
  await saveProgress(env, "s1", { job: "scan", step: "x".repeat(300), pct: "half" }, now);
  assert.deepEqual(writes.map((w) => [w[0], w[1], String(w[2]).length, w[3]]), [["s1", "backup", 22, 100], ["s1", "scan", 200, null]]);
});

test("connector progress: scaled into the current phase, throttled, only inside hub jobs", () => {
  const harness = `
    $SENT = [];
    function wpch_conn() { return ['hub' => 'https://hub.example', 'id' => 's1', 'secret' => 'k']; }
    function wpch_sign(...$a) { return 'sig'; }
    function wp_json_encode($v) { return json_encode($v); }
    function wp_remote_post($url, $o) { $GLOBALS['SENT'][] = [$url, json_decode($o['body'], true)['data']]; }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_phase', 'wpch_progress'] as $fn) { preg_match('/^function ' . $fn . '\\\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    wpch_progress('Outside a job', 5);
    $GLOBALS['wpch_job'] = 'backup';
    wpch_phase(0, 50);
    wpch_progress('Uploading piece 1 of 4', 0);
    wpch_progress('Uploading piece 2 of 4', 25);   // same step, too soon: skipped
    wpch_progress('Checking the site still works', 50);
    wpch_phase(50, 100);
    wpch_progress('Updating 3 plugins', 50);
    wpch_progress('Collecting files', null);
    echo json_encode($SENT);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const sent = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.equal(sent[0][0], "https://hub.example/api/report");
  assert.deepEqual(sent.map((s: [string, { step: string; pct: number | null }]) => [s[1].step, s[1].pct]), [
    ["Uploading piece 1 of 4", 0],
    ["Checking the site still works", 25],
    ["Updating 3 plugins", 75],
    ["Collecting files", null],
  ]);
});

test("disk space: a backup needs room for its zip and a database export on the site", async () => {
  const { diskSpace, siteAttention } = await import("./hub.ts");
  const GB = 1e9;
  const info = { disk_free: 50 * GB, disk_total: 100 * GB, db_size: 0.1 * GB, files_size: { bytes: 2 * GB, complete: true } };
  assert.deepEqual(diskSpace(info, 0.5 * GB), { free: 50 * GB, total: 100 * GB, used: 2.1 * GB, usedComplete: true, need: Math.round(0.6 * GB * 1.1), low: false });
  assert.equal(diskSpace({ ...info, disk_free: 0.5 * GB }, 0.5 * GB).low, true, "0.5 GB free, needs 0.66 GB");
  assert.equal(diskSpace({ ...info, disk_free: 2 * GB }).need, Math.round(2.2 * GB * 1.1), "no backup yet: estimated from the site's size");
  assert.deepEqual(diskSpace(undefined), { free: null, total: null, used: null, usedComplete: true, need: 0, low: false }, "old connector: unknown, never flagged");
  assert.deepEqual(siteAttention({ findings: 0, pending: 0, adminWarnings: 0, lastBackupAt: 1, now: 1, lowDisk: true }), { items: ["Not enough free disk for a backup"], tone: "bad" });
});

test("connector measures the site's size once per 12 hours", () => {
  const dir = execFileSync("mktemp", ["-d"]).toString().trim();
  const harness = `
    define('ABSPATH', '${dir}/site/'); define('WPCH_DIR', ABSPATH . 'wp-content/wpch-backups'); define('HOUR_IN_SECONDS', 3600);
    @mkdir(WPCH_DIR, 0777, true); file_put_contents(ABSPATH . 'a.php', str_repeat('a', 1000)); @mkdir(ABSPATH . 'wp-content/uploads', 0777, true);
    file_put_contents(ABSPATH . 'wp-content/uploads/b.jpg', str_repeat('b', 5000)); file_put_contents(WPCH_DIR . '/temp.zip', str_repeat('t', 9000));
    $T = [];
    function get_transient($k) { return $GLOBALS['T'][$k] ?? false; }
    function set_transient($k, $v, $e) { $GLOBALS['T'][$k] = $v; $GLOBALS['TTL'] = $e; }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_files', 'wpch_files_size'] as $fn) { preg_match('/^function ' . $fn . '\\\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $first = wpch_files_size();
    file_put_contents(ABSPATH . 'c.txt', str_repeat('c', 100));
    echo json_encode([$first, wpch_files_size(), $TTL]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  try {
    const [first, second, ttl] = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
    assert.deepEqual(first, { bytes: 6000, complete: true }, "our temp backups aren't the site's size");
    assert.deepEqual(second, first, "cached");
    assert.equal(ttl, 12 * 3600);
  } finally {
    execFileSync("rm", ["-rf", dir]);
  }
});

test("an update report takes what it installed off the latest check's pending list", async () => {
  const { dropInstalled } = await import("./hub.ts");
  let status: { id: number; data: string } | null = { id: 7, data: JSON.stringify({ wp: "7.1", updates: [
    { id: "wordfence/wordfence.php" }, { id: "core", type: "core" }, { id: "acf-pro/acf.php", premium: true },
  ] }) };
  const writes: unknown[][] = [];
  const env = { DB: { prepare: (sql: string) => ({ bind: (...a: unknown[]) => ({
    first: async () => (assert.match(sql, /type = 'status' AND ok = 1/), status),
    run: async () => writes.push(a),
  }) }) } } as unknown as Env;
  await dropInstalled(env, "s", { updated: ["wordfence/wordfence.php", "core", "other/other.php"] });
  assert.equal(writes.length, 1);
  const d = JSON.parse(writes[0][0] as string);
  assert.deepEqual(d.updates, [{ id: "acf-pro/acf.php", premium: true }]);
  assert.deepEqual(d.installed_since, ["wordfence/wordfence.php", "core"]);
  assert.equal(d.wp, "7.1");
  assert.equal(writes[0][1], 7);
  await dropInstalled(env, "s", { updated: ["wordfence/wordfence.php"], rolled_back: true });
  await dropInstalled(env, "s", { updated: [] });
  status = null;
  await dropInstalled(env, "s", { updated: ["core"] });
  assert.equal(writes.length, 1, "rolled back, nothing installed, or no check yet: nothing changes");
});

test("a check that reports just after an update run doesn't bring back what was installed", async () => {
  const { dropRecentlyInstalled } = await import("./hub.ts");
  const writes: unknown[][] = [];
  let since = 0;
  const env = { DB: { prepare: (sql: string) => ({ bind: (...a: unknown[]) => ({
    all: async () => (since = a[1] as number, { results: [
      { data: JSON.stringify({ updated: ["wordfence/wordfence.php"] }) },
      { data: JSON.stringify({ updated: ["elementor/elementor.php"], rolled_back: true }) },
    ] }),
    first: async () => ({ id: 3, data: JSON.stringify({ updates: [{ id: "wordfence/wordfence.php" }, { id: "elementor/elementor.php" }] }) }),
    run: async () => writes.push(a),
  }) }) } } as unknown as Env;
  await dropRecentlyInstalled(env, "s", 1_000_000_000);
  assert.equal(since, 1_000_000_000 - 600_000);
  assert.deepEqual(JSON.parse(writes[0][0] as string).updates, [{ id: "elementor/elementor.php" }], "a rolled-back item stays pending");
});

test("activity history: 90 days unless set; the clean-up keeps what pages still need", async () => {
  const { getHistoryDays, pruneHistory, activityLog } = await import("./hub.ts");
  let saved: string | null = null;
  const calls: { sql: string; args: unknown[] }[] = [];
  const env = {
    DB: {
      prepare: (sql: string) => ({
        bind: (...args: unknown[]) => ({
          first: async () => saved,
          run: async () => (calls.push({ sql, args }), { meta: { changes: 3 } }),
          all: async () => (calls.push({ sql, args }), { results: [{ id: 9 }, { id: 8 }, { id: 7 }] }),
        }),
      }),
    },
  } as unknown as Env;
  assert.equal(await getHistoryDays(env), 90);
  saved = "30";
  assert.equal(await getHistoryDays(env), 30);
  const now = 1000 * 86_400_000;
  assert.equal(await pruneHistory(env, now), 3);
  assert.equal(calls[0].args[0], now - 30 * 86_400_000);
  assert.match(calls[0].sql, /NOT \(type = 'backup' AND ok = 1 AND json_extract\(data, '\$\.deleted'\) IS NULL\)/, "backups still on the storage stay restorable");
  assert.match(calls[0].sql, /id NOT IN \(SELECT MAX\(id\) FROM reports GROUP BY site_id, type, ok\)/, "each site's latest result of every kind stays");
  saved = "forever";
  calls.length = 0;
  assert.equal(await pruneHistory(env, now), 0);
  assert.equal(calls.length, 0, "keep forever: nothing deleted");

  const page = await activityLog(env, { siteIds: ["a", "b"], kind: "admin", result: "failed", since: 5, before: 100, limit: 2 });
  assert.deepEqual(page, { reports: [{ id: 9 }, { id: 8 }], more: true });
  const q = calls.at(-1)!;
  assert.equal(q.sql, "SELECT * FROM reports WHERE site_id IN (?,?) AND type IN (?,?,?) AND ok = 0 AND created_at >= ? AND id < ? ORDER BY id DESC LIMIT ?");
  assert.deepEqual(q.args, ["a", "b", "user", "settings", "plugin", 5, 100, 3]);
  assert.deepEqual(await activityLog(env, { siteIds: [] }), { reports: [], more: false }, "a search matching no site shows nothing");
});

test("Storage Box space: free from FTPS AVBL or WebDAV quota, used from the picked box size, cached 10 minutes", async () => {
  const { boxSpace, spaceSummary } = await import("./hub.ts");
  const { FtpsSession, useConnect } = await import("./ftps.ts");
  assert.deepEqual(spaceSummary({ free: 1.5e12, used: null }, 5e12), { total: 5e12, used: 3.5e12, free: 1.5e12, pct: 70, low: false });
  assert.deepEqual(spaceSummary({ free: 2e11, used: 3e12 }, null), { total: 3.2e12, used: 3e12, free: 2e11, pct: 94, low: true }, "WebDAV reports both");
  assert.deepEqual(spaceSummary({ free: 1.8e12, used: null }, null), { total: null, used: null, free: 1.8e12, pct: null, low: false }, "FTPS without a size: free only");
  assert.equal(spaceSummary({ free: 2e12, used: null }, 1e12).used, 0, "size picked too small: never negative");

  // FTPS: a scripted server that answers AVBL
  const enc = new TextEncoder();
  const sent: string[] = [];
  const answers: Record<string, string> = { "AUTH TLS": "234 ok", USER: "331 ok", PASS: "230 ok", PBSZ: "200 ok", PROT: "200 ok", TYPE: "200 ok", AVBL: "213 1867465883648", QUIT: "221 bye" };
  const fakeSocket = () => {
    let push!: (s: string) => void;
    const readable = new ReadableStream<Uint8Array>({ start(c) { push = (s) => c.enqueue(enc.encode(`${s}\r\n`)); push("220 hello"); } });
    const sock = {
      readable,
      writable: new WritableStream<Uint8Array>({ write(chunk) { const line = new TextDecoder().decode(chunk).trim(); sent.push(line.startsWith("PASS") ? "PASS" : line); push(answers[line] ?? answers[line.split(" ")[0]] ?? "500 no"); } }),
      opened: Promise.resolve(),
      close: async () => {},
      startTls: () => sock,
    };
    return sock;
  };
  useConnect(() => fakeSocket());
  try {
    const ftp = await FtpsSession.open({ host: "box", port: 21, user: "u", password: "secret" });
    assert.equal(await ftp.available(), 1867465883648);
    answers.AVBL = "502 not implemented";
    assert.equal(await ftp.available(), null, "servers without AVBL");
    await ftp.close();
    assert.ok(!sent.some((l) => l.includes("secret")));
  } finally {
    useConnect(undefined);
  }

  // WebDAV quota + the 10-minute cache; a failed reading keeps the last numbers with the reason
  const settings = new Map<string, string>();
  const env = { DB: { prepare: (sql: string) => ({ bind: (...a: string[]) => ({
    first: async () => settings.get(a[0]) ?? null,
    run: async () => { if (sql.startsWith("INSERT")) settings.set(a[0], a[1]); },
  }) }) } } as unknown as Env;
  const s = { url: "https://box.example", user: "u", password: "p" };
  let calls = 0;
  let fail = false;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    calls++;
    assert.equal(init.method, "PROPFIND");
    if (fail) return new Response("", { status: 503 });
    return new Response('<d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:prop><d:quota-available-bytes>400</d:quota-available-bytes><d:quota-used-bytes>600</d:quota-used-bytes></d:prop></d:propstat></d:response></d:multistatus>', { status: 207 });
  }) as typeof fetch;
  try {
    assert.deepEqual(await boxSpace(env, s, 1000), { free: 400, used: 600, at: 1000 });
    assert.equal((await boxSpace(env, s, 1000 + 60_000)).at, 1000, "cached");
    assert.equal(calls, 1);
    fail = true;
    const late = await boxSpace(env, s, 1000 + 11 * 60_000);
    assert.equal(calls, 2);
    assert.deepEqual([late.free, late.used, late.at, late.error], [400, 600, 1000, "HTTP 503"]);
    assert.equal((await boxSpace(env, { ...s, url: "https://other.example" }, 1000)).free, null, "another box: the old reading isn't reused");
  } finally {
    globalThis.fetch = realFetch;
  }
});

/* The connector's step engine against a real MySQL (a throwaway server in a temp folder; skipped without mysqld).
   wp-plugin/tests/steps/ has a minimal WordPress (boot.php), a fake hub that stores pieces and serves volumes, test data
   with awkward rows and files, and a snapshot of the site. Each step runs in its own PHP process, as on a site, and
   the next starts when it reports "continue", as the hub does; steps are 0.3 s so every job takes several. */
test("connector steps: back up, restore, undo a restore that broke the site, roll back an update; through crashes", async (t) => {
  const has = (cmd: string) => { try { execFileSync("which", [cmd]); return true; } catch { return false; } };
  if (!has("mysqld") || !has("mysql")) return t.skip("no mysqld here");
  const H = new URL("../wp-plugin/tests/steps/", import.meta.url).pathname;
  const W = mkdtempSync(join(tmpdir(), "wpch-steps-"));
  const sock = `${W}/mysql.sock`;
  const sh = (cmd: string, args: string[], env: Record<string, string> = {}) => execFileSync(cmd, args, { encoding: "utf8", env: { ...process.env, WORK: W, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  const sql = (q: string) => sh("mysql", [`--socket=${sock}`, "-uroot", "-N", "wp", "-e", q]).trim();
  sh("mysqld", ["--initialize-insecure", `--datadir=${W}/data`, `--log-error=${W}/init.log`]);
  const db = spawn("mysqld", [`--datadir=${W}/data`, `--socket=${sock}`, "--skip-networking", "--mysqlx=OFF", `--pid-file=${W}/mysql.pid`, `--log-error=${W}/mysqld.log`], { stdio: "ignore" });
  const port = 18900 + (process.pid % 500);
  const hub = spawn("php", ["-S", `127.0.0.1:${port}`, `${H}hub.php`], { stdio: "ignore", env: { ...process.env, WORK: W, FAILFIRST: "1" } });
  try {
    for (let i = 0; ; i++) {
      try { sh("mysqladmin", [`--socket=${sock}`, "-uroot", "ping"]); break; } catch { if (i > 60) throw new Error("mysqld didn't start"); await new Promise((r) => setTimeout(r, 500)); }
    }
    const reports = (): Sent[] => { try { return readFileSync(`${W}/reports.jsonl`, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; } };
    // a step that crashes (on purpose: CRASH) exits with an error, like PHP on a site
    const php = (action: string, args: unknown = {}, env: Record<string, string> = {}) => {
      try { return sh("php", [`${H}boot.php`, action, JSON.stringify(args)], { STEP: "0.3", ...env }); } catch (e) { return String((e as { stdout?: string }).stdout ?? ""); }
    };
    // a job, step by step; a step killed without a word (no "continue") is picked up by the watchdog
    const runJob = (cmd: string, args: unknown, env: Record<string, string> = {}, killStep?: number) => {
      let seen = reports().length, steps = 1;
      php("start", { cmd, args }, env);
      for (;;) {
        const fresh = reports().slice(seen);
        seen += fresh.length;
        const next = fresh.filter((r) => r.type === "continue").pop();
        if (++steps > 300) throw new Error("too many steps");
        if (next && next.data.step === killStep) { // as if the host killed PHP outright: nothing runs, nothing reports
          killStep = undefined;
          continue;
        }
        if (next) php("continue", next.data, env);
        else if (php("state") !== "null") { php("age"); php("watchdog", {}, env); }
        else return { steps, reports: reports() };
      }
    };
    const setup = () => {
      for (const d of ["site", "pieces"]) rmSync(`${W}/${d}`, { recursive: true, force: true });
      mkdirSync(`${W}/pieces`);
      for (const f of ["reports.jsonl", "events.log"]) rmSync(`${W}/${f}`, { force: true });
      sh("mysql", [`--socket=${sock}`, "-uroot", "-e", readFileSync(`${H}setup.sql`, "utf8")]);
      sh("php", [`${H}fixtures.php`]);
      mkdirSync(`${W}/site/wp-content/plugins/wp-control-hub`, { recursive: true });
      // the real plugin, with the functions the harness fakes renamed out of the way
      const src = readFileSync(new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url), "utf8")
        .replace("function wpch_status(", "function wpch_status_real(").replace("function wpch_health_problem(", "function wpch_health_problem_real(").replace("function wpch_admin_includes(", "function wpch_admin_includes_real(")
        .replace("function wpch_update_list(", "function wpch_update_list_real(").replace("function wpch_updates_ready(", "function wpch_updates_ready_real(").replace("function wpch_offered(", "function wpch_offered_real(");
      writeFileSync(`${W}/site/wp-content/plugins/wp-control-hub/wp-control-hub.php`, src);
    };
    const snap = () => JSON.parse(sh("php", [`${H}snap.php`]));
    const health = (q: (string | null)[]) => writeFileSync(`${W}/health.json`, JSON.stringify(q));
    const events = () => { try { return readFileSync(`${W}/events.log`, "utf8").trim().split("\n").sort(); } catch { return []; } };
    type Sent = { type: string; ok: boolean; data: Record<string, unknown> & { volumes?: { first: number; last: number; size: number }[]; parts?: number; size?: number; key?: string; error?: string } };
    const last = (rs: Sent[], type: string) => rs.filter((r) => r.type === type).pop()!;
    const upload = (name: string) => ({ url: `http://127.0.0.1:${port}/api/store`, name, exp: "1", tok: "t" });
    const mutate = () => {
      sql(`DELETE FROM wp_posts WHERE ID % 3 = 0; UPDATE wp_options SET option_value = 'Changed' WHERE option_name = 'blogname';
        UPDATE wp_options SET option_value = REPLACE(option_value, 's:3:"old"', 's:3:"new"') WHERE option_name = 'wpch_connection';
        DELETE FROM wp_nopk WHERE a > 600; DROP TABLE IF EXISTS wp_compo; CREATE TABLE IF NOT EXISTS wp_extra (id int PRIMARY KEY); INSERT IGNORE INTO wp_child VALUES (99, 1);`);
      writeFileSync(`${W}/site/index.php`, "<?php // hacked");
      rmSync(`${W}/site/wp-content/themes/t/part-5.php`, { force: true });
      writeFileSync(`${W}/site/wp-content/uploads/new-after-backup.txt`, "new");
      writeFileSync(`${W}/site/wp-content/plugins/wp-control-hub/marker.txt`, "current connector");
    };
    const noLeftovers = (s: { temp: string[]; job: boolean; lock: boolean }) => {
      assert.deepEqual(s.temp, [], "no temp files left");
      assert.equal(s.job, false);
      assert.equal(s.lock, false);
      assert.equal(sql("SHOW TABLES LIKE 'wpch%'"), "", "no wpchr_/wpcho_ tables left");
    };

    // backup; the database connection drops in step 2, PHP runs out of memory in step 3, step 5 is killed outright,
    // and every piece's first upload fails
    setup(); health([]);
    const original = snap();
    const b = runJob("backup", { name: "x.zip", upload: upload("x.zip"), update: false }, { KILLDB: "2", CRASH: "3" }, 5);
    const rep = last(b.reports, "backup");
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.deepEqual(events(), ["crash", "killdb"]);
    const vols = rep.data.volumes as { first: number; last: number; size: number }[];
    assert.ok(vols.length >= 5 && b.steps >= 10, `${vols.length} volumes in ${b.steps} steps`);
    vols.forEach((v, i) => assert.equal(v.first, i ? vols[i - 1].last + 1 : 1, "each volume's pieces follow the last"));
    assert.equal(vols.at(-1)!.last, rep.data.parts);
    assert.equal(rep.data.size, vols.reduce((n, v) => n + v.size, 0));
    assert.equal(readdirSync(`${W}/pieces`).filter((f) => f.startsWith("x.zip.p")).length, rep.data.parts);
    const s1 = snap();
    noLeftovers(s1);
    assert.deepEqual(s1.tables, original.tables);

    // restore: as at the backup, except the hub connection (kept as it is now), the table and the file added since,
    // and this plugin's own folder
    mutate(); health([null, null]);
    const changed = snap();
    const r = runJob("restore", { key: rep.data.key, volumes: vols.length }, { NOEXC: "1", CRASH: "4" });
    assert.deepEqual(last(r.reports, "restore"), { type: "restore", ok: true, data: { key: "sb:x.zip", checked: true, was_broken: false } });
    const s2 = snap();
    assert.deepEqual(s2.tables, { ...original.tables, wp_extra: changed.tables.wp_extra });
    assert.equal(s2.blogname, "Original");
    assert.equal(s2.secret, "new", "hub connection kept");
    assert.deepEqual(s2.files, { ...original.files, "wp-content/uploads/new-after-backup.txt": changed.files["wp-content/uploads/new-after-backup.txt"] });
    assert.equal(readFileSync(`${W}/site/wp-content/plugins/wp-control-hub/marker.txt`, "utf8"), "current connector");
    assert.match(sql("SHOW CREATE TABLE wp_child"), /REFERENCES `wp_parent`/, "foreign key points at the live table");
    noLeftovers(s2);

    // a restore that breaks the site: tables and files go back, including removing files the restore added
    mutate(); health([null, "https://x.test/ returned HTTP 500"]);
    const before = snap();
    const r3 = last(runJob("restore", { key: rep.data.key, volumes: vols.length }).reports, "restore");
    assert.equal(r3.ok, false);
    assert.equal(r3.data.rolled_back, true);
    assert.match(String(r3.data.error), /didn't work \(https:\/\/x.test\/ returned HTTP 500\), so it was put back/);
    const s3 = snap();
    assert.deepEqual(s3.tables, before.tables);
    assert.deepEqual(s3.files, before.files);
    noLeftovers(s3);

    // backup, then an update that breaks the site: its folder goes back at once, then the database
    setup(); health(["https://x.test/ shows a critical error"]);
    const pre = snap();
    const updates = { UPDATES: JSON.stringify([{ id: "acme/main.php", type: "plugin" }]) };
    const u = last(runJob("backup", { name: "u.zip", upload: upload("u.zip"), update: true }, updates).reports, "update");
    assert.deepEqual(u, { type: "update", ok: true, data: { updated: ["acme/main.php"], failed: [], errors: [], rolled_back: true, reason: "https://x.test/ shows a critical error" } });
    const s4 = snap();
    assert.deepEqual(s4.files, pre.files, "plugin folder as before (the file the update added is gone)");
    assert.deepEqual(s4.tables, pre.tables, "database as before");
    noLeftovers(s4);

    // an update that works stays
    setup(); health([null]);
    assert.deepEqual(last(runJob("backup", { name: "v.zip", upload: upload("v.zip"), update: true }, updates).reports, "update").data, { updated: ["acme/main.php"], failed: [], errors: [], rolled_back: false });
    assert.equal(snap().blogname, "changed by update");

    // a database-only backup is enough to roll an update back (connector 0.13.2+); a files-only one isn't allowed
    setup(); health(["https://x.test/ shows a critical error"]);
    const pre2 = snap();
    const r5 = runJob("backup", { name: "w.zip", upload: upload("w.zip"), update: true, scope: "db" }, updates).reports;
    assert.equal(last(r5, "backup").data.scope, "db");
    assert.equal(last(r5, "update").data.rolled_back, true);
    const s5 = snap();
    assert.deepEqual(s5.files, pre2.files, "plugin folder put back from the update's own copy");
    assert.deepEqual(s5.tables, pre2.tables, "database put back from the export");
    noLeftovers(s5);
    setup(); health([null]);
    assert.equal(last(runJob("backup", { name: "x.zip", upload: upload("x.zip"), update: true, scope: "files" }, updates).reports, "backup").data.scope, "both");

    // wordpress.org didn't answer for themes: what's listed is still installed, and the backup says the list may be short
    setup(); health([null]);
    const r6 = runJob("backup", { name: "y.zip", upload: upload("y.zip"), update: true, scope: "db" }, { ...updates, CHECK_FAILS: "themes" }).reports;
    assert.equal(last(r6, "backup").ok, true);
    assert.equal(last(r6, "backup").data.update, true);
    assert.match(String(last(r6, "backup").data.update_note), /didn't answer the update check for themes/);
    assert.deepEqual(last(r6, "update").data.updated, ["acme/main.php"]);
    assert.equal(snap().blogname, "changed by update");

    // WordPress's update list is lost between requests: the install steps use the list the job made at its start
    setup(); health([null]);
    const r7 = runJob("backup", { name: "z.zip", upload: upload("z.zip"), update: true, scope: "db" }, { ...updates, LOST_LIST: "1" }).reports;
    assert.deepEqual(last(r7, "update").data, { updated: ["acme/main.php"], failed: [], errors: [], rolled_back: false });
  } finally {
    hub.kill();
    db.kill();
    await new Promise((r) => db.once("exit", r));
    rmSync(W, { recursive: true, force: true });
  }
});

test("stepped jobs on the hub: next steps sent quietly, restores told the volume count, one volume downloaded at a time", async () => {
  const { continueJob, restore, backupDownload, runSend } = await import("./hub.ts");
  const site: Site = { id: "s1", url: "https://a.com", secret: "sec", allowed_admins: "", created_at: 0, org_id: null };
  const volumes = [{ first: 1, last: 2, size: 6 }, { first: 3, last: 4, size: 6 }, { first: 5, last: 5, size: 2 }];
  const reports: Report[] = [
    { id: 1, site_id: "s1", type: "backup", ok: 1, data: JSON.stringify({ key: "sb:v.zip", size: 14, parts: 5, volumes }), created_at: 1 },
    { id: 2, site_id: "s1", type: "backup", ok: 1, data: JSON.stringify({ key: "sb:old.zip", size: 9, parts: 3 }), created_at: 1 },
  ];
  const env = {
    HUB_URL: "https://hub.example",
    DB: {
      prepare: (sql: string) => ({
        bind: (...a: unknown[]) => ({
          first: async () => sql.includes("FROM sites") ? site
            : sql.includes("FROM settings") ? JSON.stringify({ url: "https://box.example/dav", user: "u", password: "p" })
            : reports.find((r) => r.site_id === a[0] && r.type === "backup" && JSON.parse(r.data).key === a[1]) ?? null,
          run: async () => reports.push({ id: reports.length + 1, site_id: String(a[0]), type: String(a[1]), ok: Number(a[2]), data: String(a[3]), created_at: Number(a[4]) }),
        }),
      }),
    },
  } as unknown as Env;
  const sent: { cmd: string; args: Record<string, unknown> }[] = [];
  let siteStatus = 202;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const piece = String(url).match(/\.p(\d{3})$/);
    if (piece) return new Response(`[${Number(piece[1])}]`); // WebDAV: piece n holds "[n]"
    const { cmd, args } = JSON.parse(String(init?.body));
    sent.push({ cmd, args });
    return new Response(siteStatus === 202 ? JSON.stringify({ running: cmd }) : "Internal error", { status: siteStatus });
  }) as typeof fetch;
  try {
    await continueJob(env, site, { job: "j1", step: 3, kind: "restore" });
    assert.deepEqual(sent, [{ cmd: "continue", args: { job: "j1", step: 3 } }]);
    assert.equal(reports.length, 2, "no \"started\" marker: the job is already showing as running");
    await continueJob(env, site, { job: "j1", step: "x" });
    assert.equal(sent.length, 1, "nonsense is ignored");
    siteStatus = 500;
    await continueJob(env, site, { job: "j1", step: 4, kind: "update" });
    const failed = reports.at(-1)!;
    assert.deepEqual([failed.type, failed.ok], ["update", 0], "a step that can't start ends the job");
    assert.match(JSON.parse(failed.data).error, /^Couldn't start the next step: /);

    // with the queue: a rate limit or overloaded host is tried again later, 4 times, then ends the job
    const delayed: { body: { site: string; steps: { tries?: number }[] }; delaySeconds?: number }[] = [];
    const qenv = { ...env, SENDS: {
      send: async (body: never, o?: { delaySeconds?: number }) => void delayed.push({ body, delaySeconds: o?.delaySeconds }),
      sendBatch: async (b: { body: never }[]) => { for (const x of b) await runSend(qenv, x.body); },
    } } as unknown as Env;
    siteStatus = 429;
    const before = reports.length;
    await continueJob(qenv, site, { job: "j1", step: 5, kind: "backup" });
    for (let i = 0; i < 10 && delayed.length > i; i++) await runSend(qenv, delayed[i].body as never);
    assert.deepEqual(delayed.map((d) => [d.delaySeconds, d.body.steps[0].tries]), [[30, 1], [60, 2], [120, 3], [240, 4]]);
    assert.equal(reports.length, before + 1, "one failure, after the last try");
    assert.match(JSON.parse(reports.at(-1)!.data).error, /rate-limiting/);
    // a retry that gets through starts the step; nothing is recorded
    delayed.length = 0;
    await continueJob(qenv, site, { job: "j1", step: 6, kind: "backup" });
    siteStatus = 202;
    sent.length = 0;
    await runSend(qenv, delayed[0].body as never);
    assert.deepEqual(sent, [{ cmd: "continue", args: { job: "j1", step: 6 } }]);
    assert.equal(reports.length, before + 1);
    // the hosting account's resource limit (508, during a big backup) is tried again too
    delayed.length = 0;
    siteStatus = 508;
    await continueJob(qenv, site, { job: "j1", step: 7, kind: "backup" });
    assert.deepEqual(delayed.map((d) => d.delaySeconds), [30]);
    siteStatus = 202;
    await runSend(qenv, delayed[0].body as never);
    assert.equal(reports.length, before + 1, "got through on the retry");
    // a real error (500) isn't retried
    siteStatus = 500;
    delayed.length = 0;
    await continueJob(qenv, site, { job: "j1", step: 8, kind: "backup" });
    assert.equal(delayed.length, 0);
    assert.equal(reports.length, before + 2);
    siteStatus = 202;

    sent.length = 0;
    await restore(env, site, "sb:v.zip");
    await restore(env, site, "sb:old.zip");
    assert.deepEqual(sent.map((s) => s.args), [{ key: "sb:v.zip", volumes: 3 }, { key: "sb:old.zip" }]);

    const download = async (file: string, vol?: string) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const res = await backupDownload(env, new Request(`https://hub.example/api/backup?file=${encodeURIComponent(file)}${vol === undefined ? "" : `&vol=${vol}`}`, {
        headers: { "x-wpch-site": "s1", "x-wpch-ts": ts, "x-wpch-sig": await sign("sec", ts, file) },
      }));
      return [res.status, res.status === 200 ? await res.text() : ""];
    };
    assert.deepEqual(await download("sb:v.zip", "1"), [200, "[3][4]"], "volume 2 = pieces 3 and 4");
    assert.deepEqual(await download("sb:v.zip", "2"), [200, "[5]"]);
    assert.deepEqual(await download("sb:v.zip", "3"), [404, ""]);
    assert.deepEqual(await download("sb:v.zip", "1e0"), [404, ""]);
    assert.deepEqual(await download("sb:v.zip"), [409, ""], "an older connector can't restore a backup in volumes");
    assert.deepEqual(await download("sb:old.zip"), [200, "[1][2][3]"], "backups from before volumes come whole");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("sending to many sites: one queue message per site, then at most 5 at once", async () => {
  const { enqueueSends, inPool, runScheduled } = await import("./hub.ts");
  // the pool: never more than the limit running, every item done once
  let running = 0, peak = 0;
  const done: number[] = [];
  await inPool(Array.from({ length: 23 }, (_, i) => i), 5, async (i) => {
    peak = Math.max(peak, ++running);
    try {
      await new Promise((r) => setTimeout(r, 2 + (i % 3)));
      if (i === 7) throw new Error("one site failing doesn't stop the rest");
      done.push(i);
    } finally {
      running--;
    }
  });
  assert.equal(peak, 5);
  assert.equal(done.length, 22);

  // with a queue: messages in batches of at most 100, nothing sent from here
  const batches: unknown[][] = [];
  const queued = { SENDS: { sendBatch: async (b: unknown[]) => void batches.push(b) } } as unknown as Env;
  await enqueueSends(queued, Array.from({ length: 230 }, (_, i) => ({ site: `s${i}`, steps: [{ cmd: "status", job: "Checking for updates" }] })));
  assert.deepEqual(batches.map((b) => b.length), [100, 100, 30]);
  assert.deepEqual(batches[0][0], { body: { site: "s0", steps: [{ cmd: "status", job: "Checking for updates" }] } });

  // the schedule: one message per site with that tick's steps in order (check, backup, scan)
  const sent: { site: string; steps: unknown[] }[] = [];
  const env = {
    SENDS: { sendBatch: async (b: { body: { site: string; steps: unknown[] } }[]) => void sent.push(...b.map((m) => m.body)) },
    DB: { prepare: (sql: string) => ({
      bind: () => ({ first: async () => (sql.includes("settings") ? null : null) }),
      all: async () => ({ results: sql.includes("FROM sites") ? [{ id: "a" }, { id: "b" }]
        : sql.includes("max(created_at)") ? [{ site_id: "a", t: Date.UTC(2026, 11, 1, 2, 5) }] : [] }), // a: full backup on the 1st
    }) },
  } as unknown as Env;
  await runScheduled(env, Date.UTC(2026, 11, 6, 2, 0)); // 02:00 UTC: the default schedule's check + backup & update (no scan that day)
  assert.deepEqual(sent.map((m) => m.site), ["a", "b"]);
  assert.deepEqual(sent[0].steps, [{ cmd: "status", job: "Checking for updates" }, { backup: true, update: true, scope: "db" }], "daily: the database");
  assert.deepEqual(sent[1].steps[1], { backup: true, update: true, scope: "both" }, "b has no full backup yet");
});

test("delete backups by month or date range: UTC days, both ends included, a site's newest always stays", async () => {
  const { backupsBetween, deleteRange } = await import("./hub.ts");
  assert.deepEqual(deleteRange({ mode: "month", month: "2026-11" }), { from: Date.UTC(2026, 10, 1), to: Date.UTC(2026, 11, 1) });
  assert.deepEqual(deleteRange({ mode: "month", month: "2026-12" }), { from: Date.UTC(2026, 11, 1), to: Date.UTC(2027, 0, 1) }, "December runs into next year");
  assert.deepEqual(deleteRange({ mode: "range", from: "2026-11-03", to: "2026-11-03" }), { from: Date.UTC(2026, 10, 3), to: Date.UTC(2026, 10, 4) }, "one day");
  assert.equal(deleteRange({ mode: "range", from: "2026-11-10", to: "2026-11-03" }), null, "end before start");
  assert.equal(deleteRange({ mode: "range", from: "2026-11-10" }), null);
  assert.equal(deleteRange({ mode: "month", month: "2026-13" }), null);

  const day = (d: number) => Date.UTC(2026, 10, d, 2);
  const row = (id: number, site: string, d: number) => ({ id, site_id: site, created_at: day(d), data: JSON.stringify({ key: `sb:${site}-${d}.zip`, parts: 2, size: 100 }) });
  // newest first, as the hub lists them; s2's only backups are both in November
  const rows = [row(6, "s1", 30), row(5, "s2", 20), row(4, "s1", 15), row(3, "s1", 5), row(2, "s2", 2), row(1, "s1", 1)];
  const env = { DB: { prepare: (sql: string) => ({
    all: async () => ({ results: sql.includes("LIKE 'sb:%'") ? rows : [] }),
    bind: () => ({ all: async () => ({ results: [] }) }),
  }) } } as unknown as Env;
  const nov = await backupsBetween(env, Date.UTC(2026, 10, 1), Date.UTC(2026, 11, 1), day(30) + 3_600_000);
  assert.deepEqual(nov.backups.map((b) => b.id), [4, 3, 2, 1], "s1's newest (30 Nov) and s2's newest (20 Nov) stay");
  assert.equal(nov.keptNewest, 2);
  assert.equal(nov.size, 400);
  assert.equal(nov.sites, 2);
  const early = await backupsBetween(env, Date.UTC(2026, 10, 1), Date.UTC(2026, 10, 6), day(30));
  assert.deepEqual(early.backups.map((b) => b.id), [3, 2, 1], "1–5 November");
});

test("server: provider and machine from the site's hostname, IP when there's none", async () => {
  const { siteServer } = await import("./hub.ts");
  assert.equal(siteServer({}), null, "connector before 0.13.1");
  assert.deepEqual(siteServer({ host: "nl-bnl-web1874.main-hosting.eu", ip: "10.1.2.3", server: "LiteSpeed" }),
    { provider: "Hostinger", detected: "Hostinger", manual: false, machine: "nl-bnl-web1874", key: "nl-bnl-web1874.main-hosting.eu", hostname: "nl-bnl-web1874.main-hosting.eu", ip: "10.1.2.3", software: "LiteSpeed" });
  assert.equal(siteServer({ host: "static.88-99-1-2.clients.your-server.de" })!.provider, "Hetzner");
  assert.deepEqual([siteServer({ host: "s1385.fra1.mysecurecloudhost.com" })!.provider, siteServer({ host: "s1385.fra1.mysecurecloudhost.com" })!.machine], ["Verpex", "s1385"]);
  assert.equal(siteServer({ host: "de-fra-h5g-node24.hstgr.io" })!.provider, "Hostinger");
  assert.equal(siteServer({ host: "pool300-102-25.ams.atomicsites.net" })!.provider, "WordPress.com");
  assert.deepEqual([siteServer({ host: "web42" })!.provider, siteServer({ host: "web42" })!.machine], [null, "web42"]);
  assert.deepEqual([siteServer({ ip: "1.2.3.4" })!.machine, siteServer({ ip: "1.2.3.4" })!.key], ["1.2.3.4", "1.2.3.4"]);
  // a host set by hand wins, and works before the site has reported a hostname
  const p = siteServer({ host: "pool300-102-25.ams.atomicsites.net" }, "Pressable")!;
  assert.deepEqual([p.provider, p.detected, p.manual, p.machine], ["Pressable", "WordPress.com", true, "pool300-102-25"]);
  assert.deepEqual([siteServer({}, "Pressable")!.provider, siteServer({}, "Pressable")!.key], ["Pressable", ""]);
});

test("site titles from WordPress shown without HTML escapes", async () => {
  const { plainText } = await import("./hub.ts");
  assert.equal(plainText("Belle&#039;s Place"), "Belle's Place");
  assert.equal(plainText("Tom &amp; Jerry &#x2013; &hellip; &bogus;"), "Tom & Jerry – … &bogus;");
  assert.equal(plainText(undefined), undefined);
});

test("site search: every word in some field, any case or accents", async () => {
  const { siteMatches } = await import("./search.ts");
  const f = ["Daisies", "https://daisies.nl", "Dayz Solutions", "Hostinger", "fr-int-web1465.main-hosting.eu"];
  assert.ok(siteMatches("", f));
  assert.ok(siteMatches("  DAISIES  hostinger ", f));
  assert.ok(siteMatches("web1465", f));
  assert.ok(!siteMatches("daisies verpex", f));
  assert.ok(siteMatches("cafe", ["Café Noir", undefined, null]));
});

test("hosts list: defaults, no duplicates in any case, sorted", async () => {
  const { addHost, DEFAULT_HOSTS } = await import("./hub.ts");
  assert.deepEqual(DEFAULT_HOSTS, ["Hostinger", "Verpex", "Pressable"]);
  assert.deepEqual(addHost(["Hostinger", "Verpex"], "  TransIP "), ["Hostinger", "TransIP", "Verpex"]);
  const l = ["Hostinger"];
  assert.equal(addHost(l, "hostinger"), l, "already there");
  assert.equal(addHost(l, "   "), l, "nothing typed");
});

test("connector retries an update check wordpress.org didn't answer, and never takes it for 'nothing to update'", () => {
  const harness = `
    // each try answers with the next row: per part, an HTTP code (null = no answer), "pre" = served from a plugin's
    // cache through pre_http_request, "kept" = no HTTP seen but WordPress kept wordpress.org's list
    $ANSWERS = []; $CHECKS = 0; $OPT = []; $F = [];
    function wpch_admin_includes() {}
    function is_wp_error($x) { return false; }
    function wpch_option($n) { return $GLOBALS['OPT'][$n] ?? false; }
    function wpch_put_option($n, $v) { $GLOBALS['OPT'][$n] = $v; }
    function wp_cache_delete() {}
    // another check on the site: LOCKS = what each GET_LOCK answers in turn (default: free)
    $LOCKS = []; $HELD = 0;
    function wpch_check_lock($wait) {
      $got = array_key_exists(0, $GLOBALS['LOCKS']) ? array_shift($GLOBALS['LOCKS']) : true;
      if ($got) $GLOBALS['HELD']++;
      return $got;
    }
    function wpch_check_unlock() { $GLOBALS['HELD']--; }
    function add_filter($h, $fn) { $GLOBALS['F'][$h] = $fn; }
    function remove_filter($h) { unset($GLOBALS['F'][$h]); }
    function wp_remote_retrieve_response_code($r) { return $r['code']; }
    function wp_clean_update_cache() { $GLOBALS['CHECKS']++; $GLOBALS['ROW'] = array_shift($GLOBALS['ANSWERS']) ?? []; $GLOBALS['KEPT'] = []; }
    function ask($part, $url) {
      $a = $GLOBALS['ROW'][$part] ?? null;
      if ($a === 'pre') { ($GLOBALS['F']['pre_http_request'])(['code' => 200], [], $url); $GLOBALS['KEPT'][$part] = 1; }
      elseif ($a === 'kept') $GLOBALS['KEPT'][$part] = 1;
      elseif ($a === 'custom') $GLOBALS['KEPT'][$part] = 'custom'; // answered, for a site with only custom themes
      elseif ($a !== null) { ($GLOBALS['F']['http_response'])(['code' => $a], [], $url); if ($a === 200) $GLOBALS['KEPT'][$part] = 1; }
    }
    function wp_version_check() { ask('core', 'https://api.wordpress.org/core/version-check/1.7/'); }
    function wp_update_plugins() { ask('plugins', 'https://api.wordpress.org/plugins/update-check/1.1/'); }
    function wp_update_themes() { ask('themes', 'https://api.wordpress.org/themes/update-check/1.1/'); }
    function get_core_updates() { return $GLOBALS['CORE']; }
    // what the check left: a premium vendor's entry always (added even when wordpress.org didn't answer), wordpress.org's when it did
    function get_site_transient($k) {
      $part = substr($k, 7);
      if ($k === 'update_core') return (object) ['updates' => isset($GLOBALS['KEPT']['core']) ? [(object) ['response' => 'latest']] : []];
      $vendor = ['id' => 'vendor/x', 'url' => 'https://vendor.example'];
      $org = $part === 'plugins' ? ['id' => 'w.org/plugins/a'] : ['url' => 'https://wordpress.org/themes/t/'];
      $kept = $GLOBALS['KEPT'][$part] ?? null;
      return (object) (['response' => ['v/v.php' => (object) $vendor, 'a/a.php' => 1] + ($kept === 1 ? ['org' => (object) $org] : [])] + ($kept ? ['translations' => []] : []));
    }
    $src = file_get_contents($argv[1]);
    preg_match_all('/^const WPCH_CHECK_\\w+ = \\d+;/m', $src, $c); eval(str_replace('PAUSE = 5', 'PAUSE = 0', implode("\\n", $c[0])));
    foreach (['wpch_premium', 'wpch_answered', 'wpch_refresh_updates', 'wpch_check_wordpress_org', 'wpch_updates_ready', 'wpch_core_offer', 'wpch_offered'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $ok = ['core' => 200, 'plugins' => 200, 'themes' => 200];
    $out = [];
    $ANSWERS = [['core' => 200, 'plugins' => 429, 'themes' => 200], $ok]; $CHECKS = 0;
    $out['retried'] = [wpch_refresh_updates(0), $CHECKS, $OPT['wpch_updates_checked'] > 0];
    $ANSWERS = [$ok]; $CHECKS = 0;
    $out['ownCheck'] = [wpch_updates_ready(), $CHECKS];    // a good check minutes ago is not reused: a backup checks itself
    $ANSWERS = [['core' => 'pre', 'plugins' => 'pre', 'themes' => 'kept']]; $CHECKS = 0;
    $out['cached'] = [wpch_refresh_updates(0), $CHECKS];   // answered from a host's cache, or no HTTP seen at all: still good
    $ANSWERS = [['core' => 'kept', 'plugins' => 'kept', 'themes' => 'custom']]; $CHECKS = 0;
    $out['custom'] = [wpch_refresh_updates(0), $CHECKS];   // no wordpress.org theme installed, no HTTP seen: still good
    $ANSWERS = [['plugins' => 200, 'themes' => 200], ['core' => 503, 'plugins' => 200, 'themes' => 200], ['core' => 200, 'themes' => 200]]; $CHECKS = 0;
    $out['failed'] = [wpch_refresh_updates(0), $CHECKS, $OPT['wpch_updates_checked']];
    $ANSWERS = []; $CHECKS = 0;
    $out['notReady'] = [wpch_updates_ready(), $CHECKS];     // a failed check isn't reused, and an unanswered one names every part
    // a check already running (the status check the hub sent a second before the backup) still running after the wait:
    // check anyway; the lock is released after every check
    $LOCKS = [false]; $ANSWERS = [$ok]; $CHECKS = 0;
    $out['busy'] = [wpch_refresh_updates(0), $CHECKS, $HELD];
    // no named locks on this server (null): check anyway
    $LOCKS = [null]; $ANSWERS = [$ok]; $CHECKS = 0;
    $out['noLocks'] = [wpch_refresh_updates(0), $CHECKS, $HELD];
    $CORE = [(object) ['response' => 'latest', 'current' => '7.0.9'], (object) ['response' => 'upgrade', 'current' => '7.1.5']];
    $out['core'] = wpch_core_offer()->current;
    $CORE = [(object) ['response' => 'latest', 'current' => '7.1.5']];
    $out['noCore'] = wpch_core_offer();
    $out['offered'] = [wpch_offered('plugin', 'a/a.php'), wpch_offered('plugin', 'b/b.php')];
    echo json_encode($out);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  assert.deepEqual(JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString()), {
    retried: [[], 2, true],
    ownCheck: [[], 1],
    cached: [[], 1],
    custom: [[], 1],
    failed: [["plugins"], 3, 0],
    notReady: [["core", "plugins", "themes"], 3],
    busy: [[], 1, 0],
    noLocks: [[], 1, 0],
    core: "7.1.5",
    noCore: null,
    offered: [true, false],
  });
});

test("connector update errors include the files or reason WordPress gives with them", () => {
  const harness = `
    class WP_Error { function __construct(public $c, public $m, public $d = null) {} function get_error_code() { return $this->c; } function get_error_message() { return $this->m; } function get_error_data() { return $this->d; } }
    function wp_strip_all_tags($s) { return strip_tags($s); }
    $src = file_get_contents($argv[1]);
    preg_match('/^function wpch_update_error\\(.*?^}$/sm', $src, $m); eval($m[0]);
    echo json_encode([
      wpch_update_error(new WP_Error('files_not_writable', 'Some files could not be copied.', 'wp-includes/version.php, wp-admin/about.php')),
      wpch_update_error(new WP_Error('copy_failed', 'Copy failed.', ['wp-includes/a.php', 'wp-includes/b.php'])),
      wpch_update_error(new WP_Error('download_failed', 'Download failed.', 'cURL error 28: Operation timed out')),
      wpch_update_error(new WP_Error('http', 'Not found.', ['status' => 404])),
      wpch_update_error(new WP_Error('x', 'Same text.', 'Same text.')),
      wpch_update_error(new WP_Error('x', 'Plain.')),
      wpch_update_error(new WP_Error('no_package', 'Update package not available.')),
    ]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.deepEqual(out.slice(0, 6), [
    "Some files could not be copied. (wp-includes/version.php, wp-admin/about.php)",
    "Copy failed. (wp-includes/a.php, wp-includes/b.php)",
    "Download failed. (cURL error 28: Operation timed out)",
    "Not found.",
    "Same text.",
    "Plain.",
  ]);
  assert.match(out[6], /activate its license/);
});

test("connector remove plugins: deletes what's installed, keeps WPvivid's backups, refuses bad names", () => {
  const harness = `
    $PLUGINS = ['wpvivid-backuprestore/wpvivid-backuprestore.php' => [], 'wpvivid-backup-pro/wpvivid-backup-pro.php' => [], 'akismet/akismet.php' => []];
    $OPTS = ['wpvivid_common_setting' => ['uninstall_clear_folder' => 1, 'x' => 2]]; $DONE = []; $REPORTS = [];
    class WP_Error { function get_error_message() { return 'e'; } }
    function is_wp_error($x) { return $x instanceof WP_Error; }
    function wpch_admin_includes() {}
    function plugin_basename($f) { return 'wp-control-hub/wp-control-hub.php'; }
    function validate_file($f) { return str_contains($f, '..') ? 1 : 0; }
    function get_plugins() { return $GLOBALS['PLUGINS']; }
    function get_option($k) { return $GLOBALS['OPTS'][$k] ?? false; }
    function update_option($k, $v) { $GLOBALS['OPTS'][$k] = $v; }
    function deactivate_plugins($p) { $GLOBALS['DONE'][] = 'deactivate ' . implode(',', $p); }
    function delete_plugins($p) { $GLOBALS['DONE'][] = 'delete:' . $GLOBALS['OPTS']['wpvivid_common_setting']['uninstall_clear_folder']; foreach ($p as $x) unset($GLOBALS['PLUGINS'][$x]); return true; }
    function wp_clean_plugins_cache($x) {}
    function wpch_update_error($e) { return 'e'; }
    function wpch_health_problem($t, $p) { return null; }
    function wpch_status() { return []; }
    function wpch_report($type, $ok, $d) { $GLOBALS['REPORTS'][] = [$type, $d]; }
    $src = file_get_contents($argv[1]);
    preg_match('/^function wpch_plugin\\(.*?^}$/sm', $src, $m); eval($m[0]);
    $try = function ($args) { $GLOBALS['REPORTS'] = []; try { wpch_plugin($args); return $GLOBALS['REPORTS'][0]; } catch (Exception $e) { return $e->getMessage(); } };
    echo json_encode([
      'remove' => $try(['action' => 'remove', 'plugins' => ['wpvivid-backup-pro/wpvivid-backup-pro.php', 'wpvivid-backuprestore/wpvivid-backuprestore.php', 'gone/gone.php']]),
      'done' => $DONE, 'opts' => $OPTS, 'left' => array_keys($PLUGINS),
      'self' => $try(['action' => 'remove', 'plugins' => ['wp-control-hub/wp-control-hub.php']]),
      'bad' => $try(['action' => 'remove', 'plugins' => ['../wp-config.php']]),
      'none' => $try(['action' => 'remove', 'plugins' => []]),
    ]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.deepEqual(out.remove, ["plugin", { action: "remove", removed: ["wpvivid-backup-pro/wpvivid-backup-pro.php", "wpvivid-backuprestore/wpvivid-backuprestore.php"], missing: ["gone/gone.php"] }]);
  assert.deepEqual(out.done, ["deactivate wpvivid-backup-pro/wpvivid-backup-pro.php,wpvivid-backuprestore/wpvivid-backuprestore.php", "delete:"]);
  assert.deepEqual(out.opts.wpvivid_common_setting, { uninstall_clear_folder: false, x: 2 });
  assert.deepEqual(out.left, ["akismet/akismet.php"]);
  assert.equal(out.self, "The connector can't remove itself");
  assert.equal(out.bad, "Not a plugin file: ../wp-config.php");
  assert.equal(out.none, "No plugins given");
});

test("versionAtLeast and removablePlugin", () => {
  assert.ok(versionAtLeast("0.13.11", "0.13.11") && versionAtLeast("0.13.11", "0.13.9") && versionAtLeast("1.0", "0.13.11"));
  assert.ok(!versionAtLeast("0.13.10", "0.13.11") && !versionAtLeast(undefined, "0.1"));
  assert.ok(removablePlugin("wpvivid-backup-pro/wpvivid-backup-pro.php"));
  assert.ok(!removablePlugin("wp-control-hub/wp-control-hub.php") && !removablePlugin("hello.php") && !removablePlugin("a/../b.php"));
});

test("connector health check: a slow first load is asked again, a broken site rolls back at once", () => {
  const harness = `
    // each call answers with the next entry: "timeout", an HTTP code, or "critical"
    $ANSWERS = []; $CALLS = [];
    class WP_Error { function __construct(public $m) {} function get_error_message() { return $this->m; } }
    function is_wp_error($x) { return $x instanceof WP_Error; }
    function home_url($p) { return 'https://x.test/'; }
    function wp_login_url() { return 'https://x.test/login'; }
    function add_query_arg($k, $v, $u) { return $u; }
    function wp_remote_get($url, $a) {
      $GLOBALS['CALLS'][] = basename($url) . ':' . $a['timeout'];
      $x = array_shift($GLOBALS['ANSWERS']) ?? 200;
      if ($x === 'timeout') return new WP_Error('cURL error 28: Operation timed out');
      return ['code' => $x === 'critical' ? 200 : $x, 'body' => $x === 'critical' ? 'There has been a critical error' : 'ok'];
    }
    function wp_remote_retrieve_response_code($r) { return $r['code']; }
    function wp_remote_retrieve_body($r) { return $r['body']; }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_health_problem', 'wpch_health_once'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $run = function ($answers, $patience) { $GLOBALS['ANSWERS'] = $answers; $GLOBALS['CALLS'] = []; return [wpch_health_problem(15, $patience, 0), $GLOBALS['CALLS']]; };
    echo json_encode([
      'slowThenOk' => $run(['timeout', 200, 200], 45),
      'busyThenOk' => $run([503, 200, 200], 45),
      'alwaysSlow' => $run(['timeout', 'timeout', 'timeout'], 45),
      'broken' => $run([500], 45),
      'critical' => $run(['critical'], 45),
      'noPatience' => $run(['timeout'], 0),
    ]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
  assert.deepEqual(out.slowThenOk, [null, ["x.test:15", "x.test:25", "login:25"]]);
  assert.deepEqual(out.busyThenOk, [null, ["x.test:15", "x.test:25", "login:25"]]);
  assert.deepEqual(out.alwaysSlow, ["https://x.test/ unreachable: cURL error 28: Operation timed out (tried 3 times)", ["x.test:15", "x.test:25", "x.test:25"]]);
  assert.deepEqual(out.broken, ["https://x.test/ returned HTTP 500", ["x.test:15"]]);
  assert.deepEqual(out.critical, ["https://x.test/ shows a critical error", ["x.test:15"]]);
  assert.deepEqual(out.noPatience, ["https://x.test/ unreachable: cURL error 28: Operation timed out", ["x.test:15"]]);
});

test("old single-zip backups: only for sites with a full backup in volumes, never a site's newest", async () => {
  const { oldFormatOf } = await import("./hub.ts");
  const b = (id: number, scope: string, volumes?: boolean) => ({ id, scope, volumes });
  assert.deepEqual(oldFormatOf([b(5, "db", true), b(4, "both", true), b(3, "both"), b(2, "both"), b(1, "db")]).map((x) => x.id), [3, 2, 1]);
  assert.deepEqual(oldFormatOf([b(3, "both"), b(2, "db", true), b(1, "both")]), [], "no full backup in volumes: keep the old ones");
  assert.deepEqual(oldFormatOf([b(3, "both"), b(2, "both", true), b(1, "both")]).map((x) => x.id), [1], "the newest stays even when it's old-style");
});
