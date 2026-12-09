<?php
// One step of the connector, against a throwaway MySQL (lib/hub.test.ts starts it). php boot.php <action> [json args]
$W = getenv('WORK') ?: __DIR__;
// env: WORK (data folder), STEP (step seconds), CRASH / KILLDB (step numbers, comma-separated, where PHP runs out of memory /
// the database connection is killed, once each), UPDATES (pending updates), NOEXC (mysqli without exceptions, as WordPress)
define('ABSPATH', "$W/site/");
define('WP_CONTENT_DIR', ABSPATH . 'wp-content');
define('WP_PLUGIN_DIR', WP_CONTENT_DIR . '/plugins');
define('MB_IN_BYTES', 1048576);
define('MINUTE_IN_SECONDS', 60);
define('HOUR_IN_SECONDS', 3600);
define('WPCH_STEP_SECONDS', (float) (getenv('STEP') ?: 2));
define('WPCH_VOLUME_BYTES', 200000);
define('WPCH_PIECE_BYTES', 70000);
define('WPCH_SQL_CHUNK_BYTES', 100000);
if (getenv('NOEXC')) mysqli_report(MYSQLI_REPORT_OFF); // as WordPress does

class FakeWpdb {
	public $dbh, $prefix = 'wp_', $base_prefix = 'wp_', $options = 'wp_options', $charset = 'utf8mb4';
	function __construct() { $this->db_connect(); }
	function db_connect($allow_bail = true) {
		$this->dbh = mysqli_connect('localhost', 'root', '', 'wp', 0, $GLOBALS['W'] . '/mysql.sock');
		mysqli_set_charset($this->dbh, 'utf8mb4');
		$GLOBALS['CONNECTS'] = ($GLOBALS['CONNECTS'] ?? 0) + 1;
		return true;
	}
	function check_connection($allow_bail = true) {
		try { if (@mysqli_query($this->dbh, 'SELECT 1')) return true; } catch (Throwable $e) {}
		return false;
	}
	function q($sql) {
		try { $r = mysqli_query($this->dbh, $sql); } catch (mysqli_sql_exception $e) { $r = false; }
		if ($r === false && in_array(mysqli_errno($this->dbh) ?: ($e ?? null)?->getCode(), [2006, 2013])) { $this->db_connect(); $r = mysqli_query($this->dbh, $sql); }
		return $r;
	}
	function query($sql) { return $this->q($sql) === false ? false : 1; }
	function get_var($sql) { $r = $this->q($sql); $row = $r ? mysqli_fetch_row($r) : null; return $row ? $row[0] : null; }
	function get_col($sql) { $r = $this->q($sql); $o = []; while ($row = mysqli_fetch_row($r)) $o[] = $row[0]; return $o; }
	function prepare($q, ...$args) {
		if (count($args) === 1 && is_array($args[0])) $args = $args[0];
		$i = 0;
		return preg_replace_callback('/%[sd]/', function ($m) use (&$i, $args) { $v = $args[$i++]; return $m[0] === '%d' ? (int) $v : "'" . mysqli_real_escape_string($this->dbh, (string) $v) . "'"; }, $q);
	}
	function esc_like($t) { return addcslashes($t, '_%\\'); }
}
$wpdb = new FakeWpdb();

class WP_Error { public $m; function __construct($c = '', $m = '') { $this->m = $m; } function get_error_message() { return $this->m; } function get_error_code() { return ''; } }
function is_wp_error($x) { return $x instanceof WP_Error; }
function add_action(...$a) {}
function is_multisite() { return false; }
function add_filter(...$a) {}
function register_activation_hook(...$a) {}
function register_deactivation_hook(...$a) {}
function wp_cache_delete(...$a) {}
function wp_cache_flush() {}
function wp_raise_memory_limit(...$a) {}
function wp_mkdir_p($d) { return is_dir($d) || mkdir($d, 0777, true); }
function wp_generate_password($n = 12, $s = true) { return substr(bin2hex(random_bytes($n)), 0, $n); }
function maybe_serialize($v) { return is_array($v) || is_object($v) ? serialize($v) : $v; }
function maybe_unserialize($v) { return is_string($v) && preg_match('/^(a|O|s|i|b|d):/', $v) ? @unserialize($v) : $v; }
function get_option($n) { global $wpdb; $v = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM wp_options WHERE option_name = %s", $n)); return $v === null ? false : maybe_unserialize($v); }
function update_option($n, $v, $a = null) { wpch_put_option($n, $v); }
function delete_option($n) { wpch_delete_option($n); }
function wp_json_encode($v) { return json_encode($v); }
function size_format($b) { return "$b B"; }
function plugin_dir_path($f) { return dirname($f) . '/'; }
function add_query_arg($args, $url) { return $url . (strpos($url, '?') === false ? '?' : '&') . http_build_query($args); }
function wp_remote_retrieve_response_code($r) { return $r['response']['code']; }
function wp_strip_all_tags($s) { return strip_tags($s); }

// hub: reports go to a file; a progress report can crash PHP or kill the DB connection (CRASH, KILLDB)
function wp_remote_post($url, $args) {
	$body = json_decode($args['body'], true);
	if ($body['type'] === 'progress') {
		$job = wpch_job();
		$once = function ($what) use ($job) {
			if (!$job || !in_array((string) $job['step'], explode(',', (string) getenv(strtoupper($what))), true)) return false;
			$mark = $GLOBALS['W'] . "/done-$what-{$job['id']}-{$job['step']}";
			if (file_exists($mark)) return false;
			touch($mark);
			file_put_contents($GLOBALS['W'] . '/events.log', "$what\n", FILE_APPEND);
			return true;
		};
		if ($once('crash')) { ini_set('memory_limit', '16M'); $GLOBALS['boom'] = str_repeat('x', 64 * 1048576); }
		if ($once('killdb')) {
			global $wpdb;
			$k = mysqli_connect('localhost', 'root', '', 'wp', 0, $GLOBALS['W'] . '/mysql.sock');
			mysqli_query($k, 'KILL ' . mysqli_thread_id($wpdb->dbh));
		}
		return ['response' => ['code' => 204]];
	}
	file_put_contents($GLOBALS['W'] . '/reports.jsonl', json_encode($body) . "\n", FILE_APPEND);
	return ['response' => ['code' => 204]];
}
// hub: a backup volume, joined from its stored pieces
function wp_remote_get($url, $args) {
	parse_str(parse_url($url, PHP_URL_QUERY), $q);
	$backup = null;
	foreach (file($GLOBALS['W'] . '/reports.jsonl') as $l) { $r = json_decode($l, true); if ($r['type'] === 'backup' && $r['ok'] && $r['data']['key'] === $q['file']) $backup = $r['data']; }
	if (!$backup) return ['response' => ['code' => 404]];
	$name = substr($q['file'], 3);
	[$first, $last] = isset($q['vol']) ? [$backup['volumes'][$q['vol']]['first'], $backup['volumes'][$q['vol']]['last']] : [1, $backup['parts']];
	$out = fopen($args['filename'], 'wb');
	for ($i = $first; $i <= $last; $i++) fwrite($out, file_get_contents(sprintf('%s/pieces/%s.p%03d', $GLOBALS['W'], $name, $i)));
	fclose($out);
	return ['response' => ['code' => 200]];
}
function wpch_status() { return ['updates' => json_decode(getenv('UPDATES') ?: '[]', true)]; }
function wpch_update_list() { return json_decode(getenv('UPDATES') ?: '[]', true); }
// CHECK_FAILS=themes,…: the parts wordpress.org didn't answer the update check for
function wpch_updates_ready() { return array_filter(explode(',', (string) getenv('CHECK_FAILS'))); }
function wpch_offered($type, $id) { return true; }
function wpch_health_problem($t = 30) {
	$f = $GLOBALS['W'] . '/health.json';
	$q = file_exists($f) ? json_decode(file_get_contents($f), true) : [];
	$v = array_shift($q);
	file_put_contents($f, json_encode($q));
	return $v;
}
function wpch_admin_includes() {}

// updates: a fake plugin update that changes the plugin's files and the database
// LOST_LIST=1: WordPress's own list comes back empty in later requests (an object cache that loses it)
function get_plugin_updates() { return getenv('LOST_LIST') ? [] : array_flip(array_column(json_decode(getenv('UPDATES') ?: '[]', true), 'id')); }
function get_theme_updates() { return []; }
function get_core_updates() { return []; }
class Automatic_Upgrader_Skin { function get_upgrade_messages() { return []; } }
class Plugin_Upgrader {
	function __construct($skin) {}
	function bulk_upgrade($ids) {
		global $wpdb;
		$out = [];
		foreach ($ids as $id) {
			$dir = WP_PLUGIN_DIR . '/' . dirname($id);
			file_put_contents("$dir/main.php", '<?php // version 2');
			file_put_contents("$dir/added-in-v2.php", '<?php');
			$wpdb->query("UPDATE wp_options SET option_value = 'changed by update' WHERE option_name = 'blogname'");
			$out[$id] = true;
		}
		return $out;
	}
}

require WP_PLUGIN_DIR . '/wp-control-hub/wp-control-hub.php';

$action = $argv[1];
$args = json_decode($argv[2] ?? '{}', true);
switch ($action) {
	case 'start':    wpch_run_job($args['cmd'], $args['args']); break;
	case 'continue': wpch_run_job('continue', $args); break;
	case 'watchdog': wpch_job_watchdog(); break;
	case 'age':      $s = wpch_job(); $s['saved'] -= 3600; wpch_put_option('wpch_job', $s); break;
	case 'state':    echo json_encode(wpch_job()); break;
}
