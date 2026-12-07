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
    function wpch_log(...$a) {}
    function wpch_log_request(...$a) { return ''; }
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
      function wpch_progress(...$a) {}
      $src = file_get_contents($argv[1]);
      foreach (['wpch_store', 'wpch_tmp_files', 'wpch_clean_tmp'] as $fn) { preg_match('/^function ' . $fn . '\\\\(.*?^}$/sm', $src, $m); eval(str_replace('sleep(5 * $try)', 'sleep_(0)', $m[0])); }
      $zip = WPCH_DIR . '/b.zip'; file_put_contents($zip, str_repeat('abcdefghij', 25)); // 250 bytes
      $r = wpch_store($zip, ['url' => 'http://127.0.0.1:${port}/', 'name' => 'x.zip', 'exp' => '1', 'tok' => 't'], 100);
      $joined = ''; for ($i = 1; $i <= $r['parts']; $i++) $joined .= file_get_contents('${dir}/p' . $i);
      file_put_contents(WPCH_DIR . '/old.sql', 'x'); touch(WPCH_DIR . '/old.sql', time() - 4 * 3600);
      file_put_contents(WPCH_DIR . '/new.zip', 'y'); file_put_contents(WPCH_DIR . '/.htaccess', 'z'); touch(WPCH_DIR . '/.htaccess', time() - 9 * 3600);
      file_put_contents(WPCH_DIR . '/old.zip.Ab12cd', 'half'); touch(WPCH_DIR . '/old.zip.Ab12cd', time() - 4 * 3600); // libzip's temp file of a zip cut off while closing
      file_put_contents(WPCH_DIR . '/index.php', '<?php'); touch(WPCH_DIR . '/index.php', time() - 9 * 3600);
      unlink($zip);
      $freed = wpch_clean_tmp(3 * HOUR_IN_SECONDS);
      echo json_encode(['r' => $r, 'same' => $joined === str_repeat('abcdefghij', 25), 'freed' => $freed, 'left' => array_map('basename', glob(WPCH_DIR . '/{*,.htaccess}', GLOB_BRACE)), 'all' => wpch_clean_tmp(0), 'after' => array_map('basename', glob(WPCH_DIR . '/{*,.htaccess}', GLOB_BRACE))]);`;
    const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
    const out = JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString());
    assert.deepEqual(out.r, { key: "sb:x.zip", parts: 3 });
    assert.ok(out.same, "pieces join back into the original file (piece 2 retried)");
    assert.equal(out.freed, 5, "only the 4-hour-old leftovers go, half-written zips too");
    assert.deepEqual(out.left.sort(), [".htaccess", "index.php", "new.zip"]);
    assert.equal(out.all, 1, "with no job running, every temp file goes");
    assert.deepEqual(out.after.sort(), [".htaccess", "index.php"], "the files that close the folder to the web stay");
  } finally {
    srv.kill();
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

    const joined = new Uint8Array(await new Response(readBackup(storage, "s1", "a.com_x.zip", 2)).arrayBuffer());
    assert.equal(joined.length, piece1.length + piece2.length);
    assert.deepEqual(joined.slice(0, piece1.length), piece1);
    assert.deepEqual(joined.slice(piece1.length), piece2);

    await assert.rejects(new Response(readBackup(storage, "s1", "missing.zip", 1)).arrayBuffer(), "missing piece fails the stream");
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
    define('WPCH_LOG_MAX', 200); define('HOUR_IN_SECONDS', 3600);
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

test("retention: keep the last N days plus one long-term copy; nothing deleted without a rule", async () => {
  const { expiredBackups, pruneBackups, useConnect } = await import("./hub.ts").then(async (h) => ({ ...h, ...(await import("./ftps.ts")) }));
  const day = 86_400_000;
  const now = 100 * day;
  const daily = Array.from({ length: 40 }, (_, i) => ({ id: 40 - i, created_at: now - i * day })); // newest first, one a day for 40 days
  const ids = (l: { id: number }[]) => l.map((b) => b.id);
  assert.deepEqual(ids(expiredBackups(daily, { days: 7, old: 0 }, now)), ids(daily.slice(7)), "younger than 7 days stay");
  const kept = (r: { days: number; old: number }, list = daily) => ids(list.filter((b) => !expiredBackups(list, r, now).includes(b)));
  assert.deepEqual(kept({ days: 7, old: 30 }), [40, 39, 38, 37, 36, 35, 34, 10], "plus the newest one at least 30 days old");
  assert.deepEqual(kept({ days: 3, old: 30 }, daily.slice(0, 10)), [40, 39, 38, 31], "none that old yet: the oldest stays, to become it");
  assert.deepEqual(kept({ days: 7, old: 30 }, daily.slice(0, 5)), [40, 39, 38, 37, 36], "all younger: nothing to delete");
  assert.deepEqual(kept({ days: 7, old: 0 }, daily.slice(20)), [20], "a site that stopped backing up keeps its newest backup");

  // pruning over WebDAV: deletes every piece, then hides the backup; a failed delete leaves it listed
  const rows = [
    { id: 3, site_id: "s1", created_at: now, data: JSON.stringify({ key: "sb:c.zip", parts: 1 }) },
    { id: 2, site_id: "s1", created_at: now - day, data: JSON.stringify({ key: "sb:b.zip", parts: 2 }) },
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
    retention = JSON.stringify({ days: 1, old: 0 });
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
  assert.equal(q.sql, "SELECT * FROM reports WHERE site_id IN (?,?) AND type IN (?,?) AND ok = 0 AND created_at >= ? AND id < ? ORDER BY id DESC LIMIT ?");
  assert.deepEqual(q.args, ["a", "b", "user", "settings", 5, 100, 3]);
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

test("connector restore: safety copy first, site checked afterwards, put back if the restore broke it", () => {
  const dir = execFileSync("mktemp", ["-d"]).toString().trim();
  const harness = (health: string, opts = "") => `
    define('DIR', '${dir}'); define('WPCH_OPT', 'wpch_connection'); const WPCH_KEEP_OPTIONS = [WPCH_OPT, 'wpch_log', 'wpch_lock'];
    $R = []; $HEALTH = ${health}; $N = 0; ${opts}
    function wpch_tmp($ext) { return DIR . '/t' . (++$GLOBALS['N']) . ".$ext"; }
    function wpch_conn() { return ['hub' => 'https://hub', 'id' => 's1', 'secret' => 'k']; }
    function wpch_sign($s, $t, $b) { return 'sig'; }
    function is_wp_error($r) { return false; }
    function wp_remote_retrieve_response_code($r) { return 200; }
    function wp_remote_get($url, $a) { $z = new ZipArchive(); $z->open($a['filename'], ZipArchive::CREATE); $z->addFromString('wpch-db.sql', 'x'); $z->addFromString('index.php', 'x'); $z->close(); return []; }
    function wpch_phase($a, $b) {}
    function wpch_progress($t, $p) {}
    function wpch_health_problem() { return array_shift($GLOBALS['HEALTH']); }
    function wpch_make_backup($scope) { if (!empty($GLOBALS['NOSPACE'])) throw new Exception('disk full'); $GLOBALS['R'][] = "safety:$scope"; $f = wpch_tmp('zip'); file_put_contents($f, 'safety'); return $f; }
    function wpch_restore_zip($f) { $what = file_get_contents($f) === 'safety' ? 'safety' : 'backup'; $GLOBALS['R'][] = "restore:$what"; if ($what === 'backup' && !empty($GLOBALS['BADZIP'])) throw new Exception('Extracting files failed'); }
    function wpch_report($t, $ok, $d) { $GLOBALS['R'][] = ['ok' => $ok] + $d; }
    $src = file_get_contents($argv[1]);
    foreach (['wpch_restore', 'wpch_zip_scope'] as $fn) { preg_match('/^function ' . $fn . '\\\\(.*?^}$/sm', $src, $m); eval($m[0]); }
    try { wpch_restore(['key' => 'sb:b.zip']); } catch (Throwable $e) { $R[] = 'error: ' . $e->getMessage(); }
    $R[] = count(glob(DIR . '/*')) . ' temp files left';
    echo json_encode($R);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  const run = (health: (string | null)[], opts = "") => JSON.parse(execFileSync("php", ["-r", harness(JSON.stringify(health).replace(/^\[/, "[").replace(/"/g, "'"), opts), plugin]).toString());
  try {
    assert.deepEqual(run([null, null]), ["safety:both", "restore:backup", { ok: true, key: "sb:b.zip", checked: true, was_broken: false }, "0 temp files left"]);
    const broke = run([null, "https://x/ returned HTTP 500"]);
    assert.deepEqual(broke.slice(0, 3), ["safety:both", "restore:backup", "restore:safety"], "restored site broken: the safety copy goes back");
    assert.equal(broke[3].ok, false);
    assert.equal(broke[3].rolled_back, true);
    assert.match(broke[3].error, /didn't work \(https:\/\/x\/ returned HTTP 500\), so it was put back/);
    assert.equal(broke[4], "0 temp files left");
    assert.deepEqual(run(["https://x/ shows a critical error", null]), ["restore:backup", { ok: true, key: "sb:b.zip", checked: true, was_broken: true }, "0 temp files left"], "already broken: no safety copy, fixed by the restore");
    const still = run(["https://x/ shows a critical error", "https://x/ shows a critical error"]);
    assert.equal(still[1].ok, false);
    assert.match(still[1].error, /still doesn't work.*wasn't working before/);
    assert.deepEqual(run(["https://x/ unreachable: blocked", "https://x/ unreachable: blocked"])[1], { ok: true, key: "sb:b.zip", checked: false, note: "Couldn't check the site afterwards: https://x/ unreachable: blocked" }, "host blocks loopback: restored, unchecked");
    assert.deepEqual(run([null], "$BADZIP = true;"), ["safety:both", "restore:backup", "restore:safety", "error: Extracting files failed (site put back as it was)", "0 temp files left"]);
    assert.deepEqual(run([null], "$NOSPACE = true;"), ["error: Could not make a safety copy before restoring, so nothing was changed: disk full", "0 temp files left"]);
  } finally {
    execFileSync("rm", ["-rf", dir]);
  }
});

test("connector database restore keeps the hub connection, activity log and job lock", () => {
  const dir = execFileSync("mktemp", ["-d"]).toString().trim();
  const harness = `
    define('DIR', '${dir}'); define('WPCH_OPT', 'wpch_connection'); const WPCH_KEEP_OPTIONS = [WPCH_OPT, 'wpch_log', 'wpch_lock']; $N = 0;
    $O = ['wpch_connection' => ['secret' => 'new'], 'wpch_log' => ['today'], 'wpch_lock' => 999, 'blogname' => 'Now'];
    function wpch_tmp($ext) { return DIR . '/t' . (++$GLOBALS['N']) . ".$ext"; }
    function wpch_option($o) { return $GLOBALS['O'][$o] ?? false; }
    function update_option($o, $v, $a = null) { $GLOBALS['O'][$o] = $v; }
    function delete_option($o) { unset($GLOBALS['O'][$o]); }
    function wpch_flush_option_cache($o) {}
    function wpch_dump_db($f) { file_put_contents($f, 'now'); }
    function wpch_import_db($f) { $GLOBALS['O'] = ['wpch_connection' => ['secret' => 'old'], 'wpch_log' => ['then'], 'wpch_lock' => 1, 'blogname' => 'Then']; }
    $zip = DIR . '/b.zip'; $z = new ZipArchive(); $z->open($zip, ZipArchive::CREATE); $z->addFromString('wpch-db.sql', 'x'); $z->close();
    $src = file_get_contents($argv[1]);
    preg_match('/^function wpch_restore_db\\\\(.*?^}$/sm', $src, $m); eval($m[0]);
    wpch_restore_db($zip);
    echo json_encode($O);`;
  const plugin = new URL("../wp-plugin/wp-control-hub/wp-control-hub.php", import.meta.url).pathname;
  try {
    assert.deepEqual(JSON.parse(execFileSync("php", ["-r", harness, plugin]).toString()),
      { wpch_connection: { secret: "new" }, wpch_log: ["today"], wpch_lock: 999, blogname: "Then" });
  } finally {
    execFileSync("rm", ["-rf", dir]);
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
      all: async () => ({ results: sql.includes("FROM sites") ? [{ id: "a" }, { id: "b" }] : [] }),
    }) },
  } as unknown as Env;
  await runScheduled(env, Date.UTC(2026, 11, 6, 2, 0)); // 02:00 UTC: the default schedule's check + backup & update (no scan that day)
  assert.deepEqual(sent.map((m) => m.site), ["a", "b"]);
  assert.deepEqual(sent[0].steps, [{ cmd: "status", job: "Checking for updates" }, { backup: true, update: true }]);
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
