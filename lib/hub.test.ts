// node --test lib/hub.test.ts
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import test from "node:test";
import { adminIssues, backup, PLUGIN_VERSION, checkPassword, createSession, type Env, hashPassword, passwordOk, sessionUser, sign, verify, type Report, type Site } from "./hub.ts";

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

test("backup without the storage password set records a failure and sends nothing to the site", async () => {
  const inserted: unknown[][] = [];
  const env = {
    STORAGEBOX_URL: "https://box.example", STORAGEBOX_USER: "u1",
    DB: { prepare: () => ({ bind: (...a: unknown[]) => ({ run: async () => inserted.push(a) }) }) },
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
  assert.match(String(data), /STORAGEBOX_PASSWORD secret missing\) \(updates skipped\)/);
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
    class WP_Error { function __construct(...$a) {} }
    class WP_REST_Response { public $data, $status; function __construct($d, $s) { $this->data = $d; $this->status = $s; } }
    class WP_REST_Request { function __construct(public $b) {} function get_body() { return $this->b; } }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_command', 'wpch_can_finish_request', 'wpch_finish_request'] as $fn) { preg_match('/^function ' . $fn . '\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    $res = wpch_command(new WP_REST_Request(json_encode(['cmd' => 'status', 'args' => ['x' => 1]])));
    ob_start(); ob_start(); echo ''; // WordPress / a cache plugin buffering the reply
    if (isset($SHUTDOWN)) ($SHUTDOWN)();
    echo json_encode(['status' => $res->status, 'data' => $res->data, 'log' => $LOG]);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const run = (c: boolean) => JSON.parse(execFileSync("php", ["-r", harness(c), plugin]).toString());
  assert.deepEqual(run(true), { status: 202, data: { running: "status" }, log: ["add_action:shutdown", "finish, buffers left: 0", 'run:status:{"x":1}'] }, "answer first, then run in-process");
  assert.deepEqual(run(false), { status: 202, data: { queued: "status" }, log: ["cron:status"] }, "no early finish: queue on WP-cron");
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

test("connector uploads a backup in pieces and cleans up leftover temp files", () => {
  // real wpch_store against a tiny PHP server that fails the first try of piece 2, then checks the pieces add up
  const dir = execFileSync("mktemp", ["-d"]).toString().trim();
  const server = `<?php
    $q = $_GET; $n = (int) $q['part']; $f = "${dir}/try" . $n;
    if ($n === 2 && !file_exists($f)) { touch($f); http_response_code(502); return; }
    file_put_contents("${dir}/p" . $n, file_get_contents('php://input'));
    http_response_code(201);`;
  writeFileSync(`${dir}/server.php`, server);
  const port = 8900 + Math.floor(Math.random() * 90);
  const srv = spawn("php", ["-S", `127.0.0.1:${port}`, `${dir}/server.php`], { stdio: "ignore" });
  try {
    execFileSync("sleep", ["0.5"]);
    const harness = `
      const MB_IN_BYTES = 1048576, HOUR_IN_SECONDS = 3600; define('WPCH_DIR', '${dir}/tmp'); mkdir(WPCH_DIR);
      function wpch_conn() { return ['id' => 'site1']; }
      function add_query_arg($a, $u) { return $u . '?' . http_build_query($a); }
      function sleep_($s) {}
      $src = file_get_contents($argv[1]);
      foreach (['wpch_store', 'wpch_clean_tmp'] as $fn) { preg_match('/^function ' . $fn . '\\\\(.*?^}$/sm', $src, $m); eval(str_replace('sleep(5 * $try)', 'sleep_(0)', $m[0])); }
      $zip = WPCH_DIR . '/b.zip'; file_put_contents($zip, str_repeat('abcdefghij', 25)); // 250 bytes
      $r = wpch_store($zip, ['url' => 'http://127.0.0.1:${port}/', 'name' => 'x.zip', 'exp' => '1', 'tok' => 't'], 100);
      $joined = ''; for ($i = 1; $i <= $r['parts']; $i++) $joined .= file_get_contents('${dir}/p' . $i);
      file_put_contents(WPCH_DIR . '/old.sql', 'x'); touch(WPCH_DIR . '/old.sql', time() - 4 * 3600);
      file_put_contents(WPCH_DIR . '/new.zip', 'y'); file_put_contents(WPCH_DIR . '/.htaccess', 'z'); touch(WPCH_DIR . '/.htaccess', time() - 9 * 3600);
      unlink($zip);
      $freed = wpch_clean_tmp(3 * HOUR_IN_SECONDS);
      echo json_encode(['r' => $r, 'same' => $joined === str_repeat('abcdefghij', 25), 'freed' => $freed, 'left' => array_map('basename', glob(WPCH_DIR . '/{*,.htaccess}', GLOB_BRACE))]);`;
    const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
    const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
    assert.deepEqual(out.r, { key: "sb:x.zip", parts: 3 });
    assert.ok(out.same, "pieces join back into the original file (piece 2 retried)");
    assert.equal(out.freed, 1, "only the 4-hour-old leftover goes");
    assert.deepEqual(out.left.sort(), [".htaccess", "new.zip"]);
  } finally {
    srv.kill();
  }
});
