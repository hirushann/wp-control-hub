<?php
/**
 * Plugin Name: WP Control Hub Connector
 * Description: Links this site to WP Control Hub: malware scans, admin account checks, backups to a Hetzner Storage Box, updates with automatic rollback, remote restore. Settings → Control Hub: back up now, restore a backup, and see (or clear) what the hub did on this site.
 * Version: 0.13.12
 * Requires PHP: 7.4
 */

defined('ABSPATH') || exit;

define('WPCH_OPT', 'wpch_connection');
define('WPCH_DIR', WP_CONTENT_DIR . '/wpch-backups');
// not worth backing up: our temp files, caches, WP upgrade temp dirs, other backup plugins' archives
define('WPCH_SKIP', '#^' . preg_quote(WP_CONTENT_DIR, '#') . '/(wpch-backups|cache|upgrade|upgrade-temp-backup|wpvividbackups|updraft|ai1wm-backups|backups-dup-lite|backups-dup-pro|backup-db|uploads/backup-guard)/#');

const WPCH_SIGNATURES = [
	'eval() of encoded payload'       => '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev)\s*\(/i',
	'eval/assert of request input'    => '/\b(?:eval|assert)\s*\(\s*(?:stripslashes\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b/i',
	'request input called as function' => '/\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(/',
	'shell command from request input' => '/\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b/i',
	'base64-decoded request input'    => '/base64_decode\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b/i',
];

function wpch_conn() {
	$c = wpch_option(WPCH_OPT);
	return is_array($c) ? $c : null;
}

// get_option, but straight from the database when the cache says "missing": a stale external object cache
// (seen with LiteSpeed's object-cache.php) kept reporting our options as absent after they were saved.
function wpch_option($name) {
	global $wpdb;
	$v = get_option($name);
	if ($v !== false) return $v;
	$raw = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name));
	return $raw === null ? false : maybe_unserialize($raw);
}

// after writing our options, so the next request doesn't read a cached "missing"
function wpch_flush_option_cache($name) {
	wp_cache_delete($name, 'options');
	wp_cache_delete('notoptions', 'options');
	wp_cache_delete('alloptions', 'options');
}

// Must match sign() in the hub's lib/hub.ts
function wpch_sign($secret, $ts, $body) {
	return hash_hmac('sha256', $ts . '.' . $body, $secret);
}

/* ---------- Settings page: paste the connection key from the hub ---------- */

add_action('admin_menu', function () {
	add_options_page('Control Hub', 'Control Hub', 'manage_options', 'wpch', 'wpch_settings_page');
});

// connection key = base64 JSON {hub, id, secret} from the hub; returns the saved connection or null
function wpch_save_key($key) {
	$c = json_decode(base64_decode(trim((string) $key)), true);
	if (!is_array($c) || empty($c['id']) || empty($c['secret']) || empty($c['hub']) || !wp_http_validate_url($c['hub'])) return null;
	$c = ['hub' => esc_url_raw($c['hub']), 'id' => sanitize_text_field($c['id']), 'secret' => sanitize_text_field($c['secret'])];
	update_option(WPCH_OPT, $c, false);
	delete_option('wpch_pair_nonce');
	wpch_flush_option_cache(WPCH_OPT);
	return $c;
}

function wpch_tab_url($tab) {
	return admin_url('options-general.php?page=wpch&tab=' . $tab);
}

function wpch_settings_page() {
	if (isset($_POST['wpch_key']) && check_admin_referer('wpch_save') && current_user_can('manage_options')) {
		if (wpch_save_key(wp_unslash($_POST['wpch_key']))) {
			echo '<div class="notice notice-success"><p>Connected.</p></div>';
		} else {
			echo '<div class="notice notice-error"><p>Invalid connection key.</p></div>';
		}
	}
	$c    = wpch_conn();
	$tabs = ['connection' => 'Connection', 'backups' => 'Backups', 'activity' => 'Activity'];
	$tab  = sanitize_key($_GET['tab'] ?? '');
	if (!isset($tabs[$tab])) $tab = $c ? 'backups' : 'connection';
	$log  = wpch_option('wpch_log');
	$tabs['activity'] .= is_array($log) && $log ? ' (' . count($log) . ')' : '';
	?>
	<div class="wrap">
		<h1>Control Hub</h1>
		<?php wpch_notice(); ?>
		<nav class="nav-tab-wrapper" style="margin-bottom:16px">
			<?php foreach ($tabs as $k => $label) printf('<a href="%s" class="nav-tab%s"%s>%s</a>', esc_url(wpch_tab_url($k)), $k === $tab ? ' nav-tab-active' : '', $k === $tab ? ' aria-current="page"' : '', esc_html($label)); ?>
		</nav>
		<?php if ($tab === 'backups') : ?>
			<?php if ($c) wpch_backups_section(); else echo '<p>Connect this site to the hub first (Connection tab).</p>'; ?>
		<?php elseif ($tab === 'activity') : ?>
			<?php wpch_log_table(); ?>
		<?php else : ?>
		<p>Status: <?php echo $c ? 'Connected to ' . esc_html($c['hub']) : (defined('WPCH_HUB') ? 'Not connected yet. This site asks ' . esc_html(WPCH_HUB) . ' for its key every 15 minutes; it connects once a super admin opens pairing there. Or paste the key below.' : 'Not connected'); ?></p>
		<p>Login URL: <?php echo wpch_login_slug_on() ? '<a href="' . esc_url(wpch_login_url()) . '"><code>' . esc_html(wpch_login_url()) . '</code></a> (bookmark it: /wp-login.php and /wp-admin now return 404 when logged out)' : 'default (/wp-login.php)'; ?></p>
		<form method="post">
			<?php wp_nonce_field('wpch_save'); ?>
			<p><label for="wpch_key">Connection key (from the hub's site page)</label><br>
				<textarea id="wpch_key" name="wpch_key" rows="4" cols="80" required></textarea></p>
			<?php submit_button('Save'); ?>
		</form>
		<?php endif; ?>
	</div>
	<?php
}

/* ---------- Backups from wp-admin: back up now, restore one of this site's backups ----------
   The site asks the hub (signed, POST /api/site); the hub then sends the usual backup/restore command back, so the
   dashboard shows it running and the backup lands on the hub's storage like a nightly one. Buttons post to
   admin-post.php and come back here, so reloading the page never repeats a backup or restore. */

// signed call to the hub; returns [HTTP status, decoded JSON] or WP_Error
function wpch_hub_call($payload, $timeout = 30) {
	$c = wpch_conn();
	if (!$c) return new WP_Error('wpch', 'Not connected to the hub');
	$body = wp_json_encode($payload);
	$ts   = (string) time();
	$res  = wp_remote_post(rtrim($c['hub'], '/') . '/api/site', [
		'timeout' => $timeout,
		'headers' => ['content-type' => 'application/json', 'x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $body)],
		'body'    => $body,
	]);
	if (is_wp_error($res)) return $res;
	return [(int) wp_remote_retrieve_response_code($res), json_decode(wp_remote_retrieve_body($res), true)];
}

const WPCH_SCOPES = ['both' => 'Database + files', 'db' => 'Database only', 'files' => 'Files only'];

add_action('admin_post_wpch_action', 'wpch_handle_action');

function wpch_handle_action() {
	if (!current_user_can('manage_options')) wp_die('Not allowed', 403);
	check_admin_referer('wpch_action');
	$do   = sanitize_key($_POST['wpch_do'] ?? '');
	$who  = wp_get_current_user()->user_login;
	$fail = null;
	if ($do === 'clean_tmp') {
		if (wpch_job_running()) {
			$fail = 'A backup, update or restore is running; its files are deleted when it finishes.';
		} else {
			$freed = wpch_clean_tmp(0);
			wpch_log('local', 'backup', true, 'Deleted ' . size_format($freed) . " of leftover temporary backup files ($who)");
			$done = 'Deleted ' . size_format($freed) . ' of leftover temporary backup files.';
		}
	} elseif ($do === 'clear_log') {
		delete_option('wpch_log');
		wpch_flush_option_cache('wpch_log');
		wpch_log('local', 'log', true, "Activity log cleared by $who");
		$done = 'Activity log cleared.';
	} elseif ($do === 'backup' || $do === 'restore') {
		$scope   = sanitize_key($_POST['scope'] ?? 'both');
		$scope   = isset(WPCH_SCOPES[$scope]) ? $scope : 'both';
		$key     = sanitize_text_field(wp_unslash($_POST['key'] ?? ''));
		$payload = $do === 'backup' ? ['action' => 'backup', 'scope' => $scope] : ['action' => 'restore', 'key' => $key];
		$what    = $do === 'backup' ? 'Backup (' . WPCH_SCOPES[$scope] . ')' : 'Restore ' . preg_replace('/^sb:/', '', $key);
		$r = wpch_hub_call($payload, 60);
		if (is_wp_error($r)) $fail = 'The hub could not be reached: ' . $r->get_error_message();
		elseif ($r[0] !== 202) $fail = (string) ($r[1]['error'] ?? 'The hub answered HTTP ' . $r[0]);
		wpch_log('local', $do, !$fail, "$what requested here by $who" . ($fail ? ": $fail" : ''));
		$done = $do === 'backup'
			? 'Backup started. It runs in the background and appears in the list below when it has been uploaded; reload this page in a few minutes.'
			: 'Restore started. The site is in maintenance mode until it finishes; the Activity log below shows the result.';
	} else {
		$fail = 'Unknown action';
	}
	set_transient('wpch_notice_' . get_current_user_id(), $fail ? ['error', $fail] : ['success', $done], 60);
	wp_safe_redirect(wpch_tab_url($do === 'clear_log' ? 'activity' : 'backups'));
	exit;
}

function wpch_notice() {
	$n = get_transient('wpch_notice_' . get_current_user_id());
	if (!$n) return;
	delete_transient('wpch_notice_' . get_current_user_id());
	printf('<div class="notice notice-%s is-dismissible"><p>%s</p></div>', esc_attr($n[0]), esc_html($n[1]));
}

function wpch_backups_section() {
	$job   = wpch_option('wpch_job');
	$since = (int) (is_array($job) && !empty($job['started']) ? $job['started'] : wpch_option('wpch_lock')); // the lock is renewed every step
	$busy  = wpch_job_running();
	$form  = '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline"%s>'
		. '<input type="hidden" name="action" value="wpch_action">' . wp_nonce_field('wpch_action', '_wpnonce', true, false);
	echo '<p>Stored on the hub\'s backup storage, not on this server. The hub also backs up every night before installing updates.</p>';
	if ($busy) echo '<p><strong>A backup, update or restore has been running on this site since ' . esc_html(wp_date('H:i', $since)) . '.</strong> Wait for it to finish.</p>';
	$tmp = wpch_tmp_files();
	if ($tmp) {
		$bytes = array_sum(array_map(fn($f) => (int) @filesize($f), $tmp));
		echo '<p>Temporary backup files on this server: <strong>' . esc_html(size_format($bytes)) . '</strong> (' . count($tmp) . ' files). ';
		if ($busy) {
			echo 'In use by the running job; deleted when it finishes.</p>';
		} else {
			echo 'Left over from a job that didn\'t finish. </p>';
			printf($form, ' onsubmit="return confirm(\'Delete the leftover temporary backup files?\')"');
			echo '<input type="hidden" name="wpch_do" value="clean_tmp">';
			submit_button('Delete leftover files', 'secondary', 'submit', false);
			echo '</form>';
		}
	}
	printf($form, '');
	echo '<input type="hidden" name="wpch_do" value="backup"><label for="wpch_scope">Back up </label><select id="wpch_scope" name="scope">';
	foreach (WPCH_SCOPES as $k => $label) printf('<option value="%s">%s</option>', esc_attr($k), esc_html($label));
	echo '</select> ';
	submit_button('Back up now', 'primary', 'submit', false, $busy ? ['disabled' => 'disabled'] : []);
	echo '</form>';

	$r = wpch_hub_call(['action' => 'list'], 15);
	if (is_wp_error($r) || $r[0] !== 200 || !isset($r[1]['backups'])) {
		$why = is_wp_error($r) ? $r->get_error_message() : (string) ($r[1]['error'] ?? 'HTTP ' . $r[0]);
		echo '<p class="notice notice-error inline" style="padding:8px 12px">Could not load the backup list from the hub: ' . esc_html($why) . '</p>';
		return;
	}
	$backups = (array) $r[1]['backups'];
	if (!$backups) {
		echo '<p><em>No backups yet.</em></p>';
		return;
	}
	echo '<div style="overflow-x:auto;max-width:1100px;margin-top:12px"><table class="widefat striped"><thead><tr><th style="width:150px">Taken</th><th>Backup</th><th style="width:150px">Contains</th><th style="width:90px">Size</th><th style="width:90px"></th></tr></thead><tbody>';
	foreach ($backups as $b) {
		$name     = (string) ($b['name'] ?? '');
		$contains = (WPCH_SCOPES[$b['scope'] ?? 'both'] ?? WPCH_SCOPES['both']) . (!empty($b['update']) ? ', before updates' : '');
		$confirm  = sprintf("Restore %s?\n\nThis replaces this site's %s with the copy from the backup. The site is in maintenance mode while it runs.", $name, ['db' => 'database', 'files' => 'files'][$b['scope'] ?? ''] ?? 'database and files');
		printf('<tr><td>%s</td><td><code style="white-space:nowrap">%s</code></td><td>%s</td><td>%s</td><td>',
			esc_html(wp_date('Y-m-d H:i', intdiv((int) ($b['created_at'] ?? 0), 1000))), esc_html($name), esc_html($contains), esc_html(size_format((int) ($b['size'] ?? 0))));
		printf($form, ' onsubmit="return confirm(' . esc_attr(wp_json_encode($confirm)) . ')"');
		printf('<input type="hidden" name="wpch_do" value="restore"><input type="hidden" name="key" value="%s">', esc_attr((string) ($b['key'] ?? '')));
		submit_button('Restore', 'small', 'submit', false, $busy ? ['disabled' => 'disabled'] : []);
		echo '</form></td></tr>';
	}
	echo '</tbody></table></div>';
}

/* ---------- Self-pairing: no key to paste ----------
   While not connected, the site asks the hub (WPCH_HUB, written into hub.php when the hub builds the zip) for its key and
   sends a one-time code. The hub only answers for sites it already lists, and POSTs the key to that site's own address
   with the code. Only this site stored the code, so a key can't be planted by anyone else, and nobody but this site gets it. */

if (is_readable(__DIR__ . '/hub.php')) require_once __DIR__ . '/hub.php';

add_filter('cron_schedules', function ($s) {
	$s['wpch_15min'] = ['interval' => 15 * MINUTE_IN_SECONDS, 'display' => 'Every 15 minutes'];
	return $s;
});
register_activation_hook(__FILE__, 'wpch_pair_request');
add_action('wpch_pair', 'wpch_pair_request');
add_action('init', function () {
	$want = defined('WPCH_HUB') && !wpch_conn();
	$next = wp_next_scheduled('wpch_pair');
	if ($want && !$next) wp_schedule_event(time() + MINUTE_IN_SECONDS, 'wpch_15min', 'wpch_pair');
	if (!$want && $next) wp_clear_scheduled_hook('wpch_pair');
});

// cron may never run (see wpch_command), so an admin visiting wp-admin also asks, at most every 5 minutes
add_action('admin_init', function () {
	if (!defined('WPCH_HUB') || wpch_conn() || get_transient('wpch_pair_wait')) return;
	set_transient('wpch_pair_wait', 1, 5 * MINUTE_IN_SECONDS);
	wpch_pair_request();
});

function wpch_pair_request() {
	if (!defined('WPCH_HUB') || wpch_conn()) return;
	// reuse a fresh code: two requests seconds apart (cron + a visit) must not cancel the key already on its way
	$p = wpch_option('wpch_pair_nonce');
	if (is_array($p) && time() - (int) $p['at'] < 10 * MINUTE_IN_SECONDS) {
		$nonce = (string) $p['nonce'];
	} else {
		$nonce = bin2hex(random_bytes(16));
		update_option('wpch_pair_nonce', ['nonce' => $nonce, 'at' => time()], false);
		wpch_flush_option_cache('wpch_pair_nonce');
	}
	// fire and forget: the hub answers right away and delivers the key in its own request
	wp_remote_post(rtrim(WPCH_HUB, '/') . '/api/pair', [
		'blocking' => false,
		'timeout'  => 5,
		'headers'  => ['content-type' => 'application/json'],
		'body'     => wp_json_encode(['url' => home_url('/'), 'nonce' => $nonce]),
	]);
}

function wpch_pair_receive(WP_REST_Request $r) {
	if (wpch_conn()) return new WP_Error('wpch_pair', 'Already connected.', ['status' => 409]);
	$p = wpch_option('wpch_pair_nonce');
	if (!is_array($p) || time() - (int) $p['at'] > HOUR_IN_SECONDS || !hash_equals((string) $p['nonce'], (string) $r->get_param('nonce'))) {
		return new WP_Error('wpch_pair', 'Unknown or expired pairing code.', ['status' => 403]);
	}
	// only accept a key for the hub this plugin was built for
	$c = json_decode(base64_decode((string) $r->get_param('key')), true);
	if (!defined('WPCH_HUB') || !is_array($c) || untrailingslashit((string) ($c['hub'] ?? '')) !== untrailingslashit(WPCH_HUB) || !wpch_save_key($r->get_param('key'))) {
		return new WP_Error('wpch_pair', 'Invalid connection key.', ['status' => 400]);
	}
	return ['ok' => true];
}

/* ---------- Custom login URL: /ynlog instead of /wp-login.php and /wp-admin ----------
   wp-admin itself can't be renamed (core hardcodes it). Instead: login lives at /ynlog, and
   /wp-login.php plus /wp-admin for logged-out visitors return 404. Logged-in users still use /wp-admin.
   Escape hatch if locked out: define('WPCH_DISABLE_LOGIN_SLUG', true); in wp-config.php (or remove the plugin folder). */

const WPCH_LOGIN_SLUG = 'ynlog';

function wpch_login_slug_on() {
	return !defined('WPCH_DISABLE_LOGIN_SLUG') && !(defined('WP_CLI') && WP_CLI) && !is_multisite(); // shortcut: single-site only
}

function wpch_login_url() {
	return home_url(WPCH_LOGIN_SLUG);
}

// Request path relative to the WordPress home path, e.g. "ynlog" or "wp-login.php"
function wpch_request_path() {
	$path = trim((string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/');
	$home = trim((string) parse_url(home_url(), PHP_URL_PATH), '/');
	return $home !== '' && strpos($path, $home) === 0 ? trim(substr($path, strlen($home)), '/') : $path;
}

function wpch_not_found() {
	wp_die('Not found.', 'Not found', ['response' => 404]);
}

// Rewrite every generated wp-login.php link (login, logout, lost password, reset emails, post password form)
function wpch_filter_login_link($url) {
	if (strpos((string) $url, 'wp-login.php') === false) return $url;
	$query = parse_url($url, PHP_URL_QUERY);
	return wpch_login_url() . ($query ? "?$query" : '');
}

/* ---------- Maintenance mode: visitors get a 503 page, logged-in admins see the site ---------- */

add_action('template_redirect', function () {
	if (!get_option('wpch_maintenance') || current_user_can('manage_options')) return;
	header('Retry-After: 3600');
	wp_die(
		'<h1>' . esc_html(get_bloginfo('name')) . '</h1><p>We’re doing some scheduled maintenance. Please check back soon.</p>',
		esc_html(get_bloginfo('name')) . ' · Maintenance',
		['response' => 503]
	);
});

if (wpch_login_slug_on()) {
	foreach (['site_url', 'network_site_url', 'wp_redirect'] as $hook) add_filter($hook, 'wpch_filter_login_link', 100);

	add_action('plugins_loaded', function () {
		$path = wpch_request_path();
		if ($path === 'wp-login.php') wpch_not_found();
		if ($path !== WPCH_LOGIN_SLUG) return;
		// Serve the real login screen at /ynlog once WordPress is fully loaded
		add_action('wp_loaded', function () {
			global $pagenow, $error, $interim_login, $action, $user_login; // wp-login.php expects these as globals
			$pagenow = 'wp-login.php';
			require_once ABSPATH . 'wp-login.php';
			exit;
		});
	}, 1);

	// Logged-out visits to /wp-admin would normally redirect to the login page and reveal it
	add_action('wp_loaded', function () {
		global $pagenow;
		if (is_admin() && !is_user_logged_in() && !wp_doing_ajax() && $pagenow !== 'admin-post.php') wpch_not_found();
	});
}

/* ---------- Hub → site: signed command, queued as a background job ---------- */

// Plugins like Disable WP REST API and Force Login refuse every REST request from logged-out visitors, which includes
// the hub. Our routes authenticate themselves (HMAC signature, or the one-time pairing code), so lift that block for them only.
add_filter('rest_authentication_errors', 'wpch_rest_auth', PHP_INT_MAX);

function wpch_rest_auth($result) {
	$route = $GLOBALS['wp']->query_vars['rest_route'] ?? ($_GET['rest_route'] ?? '');
	// pretty permalinks: /wp-json/wpch/v1/...
	if ($route === '' && preg_match('#/wp-json(/.*)$#', (string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), $m)) $route = $m[1];
	return strpos('/' . ltrim((string) $route, '/'), '/wpch/v1/') === 0 ? null : $result;
}

add_action('rest_api_init', function () {
	register_rest_route('wpch/v1', '/pair', [
		'methods'             => 'POST',
		'permission_callback' => '__return_true', // proven by the one-time code, see wpch_pair_receive()
		'callback'            => 'wpch_pair_receive',
	]);
	register_rest_route('wpch/v1', '/command', [
		'methods'             => 'POST',
		'permission_callback' => 'wpch_check_request',
		'callback'            => 'wpch_command',
	]);
});

function wpch_verify_request(WP_REST_Request $r) {
	$c   = wpch_conn();
	$ts  = (string) $r->get_header('x-wpch-ts');
	$sig = (string) $r->get_header('x-wpch-sig');
	// specific reasons so the hub's Activity shows what to fix; none of them leak the secret
	$deny = fn($msg) => new WP_Error('wpch_denied', $msg, ['status' => 401]);
	if (!$c) return $deny('Plugin not connected: paste the connection key in Settings → Control Hub.');
	if ($sig === '' || !ctype_digit($ts)) return $deny('Signature headers missing: a proxy/firewall/security plugin is stripping X-WPCH-* headers.');
	if (abs(time() - (int) $ts) > 300) return $deny('Clock skew: site time is ' . gmdate('c') . ', hub sent ' . gmdate('c', (int) $ts) . '.');
	if (!hash_equals(wpch_sign($c['secret'], $ts, $r->get_body()), $sig)) return $deny('Bad signature: the connection key on this site belongs to a different hub entry. Re-paste the key from this site\'s hub page.');
	return true;
}

// the permission callback, logging what it refused; the reason never includes the secret
function wpch_check_request(WP_REST_Request $r) {
	$ok = wpch_verify_request($r);
	if (is_wp_error($ok)) wpch_log('denied', '', false, $ok->get_error_message());
	return $ok;
}

function wpch_command(WP_REST_Request $r) {
	$p   = json_decode($r->get_body(), true);
	$cmd = $p['cmd'] ?? '';
	if (!in_array($cmd, ['status', 'scan', 'backup', 'restore', 'connector', 'user', 'settings', 'plugin', 'continue'], true)) {
		return new WP_Error('wpch_cmd', 'Unknown command', ['status' => 400]);
	}
	// Hostinger hands a long-running request to PHP a second time, minutes later; a signed request is acted on once
	$sig  = (string) $r->get_header('x-wpch-sig');
	$seen = wpch_option('wpch_seen');
	$seen = array_filter(is_array($seen) ? $seen : [], fn($t) => $t > time() - 900);
	if (isset($seen[$sig])) return new WP_REST_Response(['ignored' => $cmd], 200);
	$seen[$sig] = time();
	wpch_put_option('wpch_seen', $seen);
	$args = (array) ($p['args'] ?? []);
	if ($cmd !== 'continue') wpch_log('in', $cmd, true, wpch_log_request($cmd, $args)); // steps aren't worth a log line each
	// Answer the hub, then do the work in this same PHP process once the response is out. WP-cron only runs on visits
	// and is broken outright on some sites (one crashing event stops every run), which left jobs queued forever.
	if (wpch_can_finish_request()) {
		add_action('shutdown', function () use ($cmd, $args) {
			wpch_finish_request();
			wpch_run_job($cmd, $args);
		}, PHP_INT_MAX);
		return new WP_REST_Response(['running' => $cmd], 202);
	}
	// shortcut: without a way to end the response early the hub would wait for the whole job, so fall back to WP-cron
	// uniqid: WP drops identical single events queued within 10 minutes
	wp_schedule_single_event(time(), 'wpch_job', [$cmd, $args, uniqid()]);
	spawn_cron();
	return new WP_REST_Response(['queued' => $cmd], 202);
}

// PHP-FPM and LiteSpeed (Hostinger) can send the response and keep running
function wpch_can_finish_request() {
	return function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request');
}

function wpch_finish_request() {
	// WordPress and caching plugins hold the REST reply in output buffers until PHP exits, so the hub waited for the
	// whole job (and gave up on long ones); hand the reply over first
	while (ob_get_level() > 0 && @ob_end_flush());
	flush();
	if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
	elseif (function_exists('litespeed_finish_request')) litespeed_finish_request();
}

/* ---------- Site → hub: signed report ---------- */

// true when the hub got it
function wpch_report($type, $ok, $data) {
	$c = wpch_conn();
	if (!$c) return false;
	$body = wp_json_encode(['type' => $type, 'ok' => $ok, 'data' => $data]);
	$ts   = (string) time();
	$res  = wp_remote_post(rtrim($c['hub'], '/') . '/api/report', [
		'timeout' => 30,
		'headers' => ['content-type' => 'application/json', 'x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $body)],
		'body'    => $body,
	]);
	$code = is_wp_error($res) ? 0 : (int) wp_remote_retrieve_response_code($res);
	$delivered = $code >= 200 && $code < 300;
	if ($type === 'continue') return $delivered; // the caller retries; steps aren't worth a log line each
	$sent = $delivered ? '' : ' (not delivered to the hub: ' . (is_wp_error($res) ? $res->get_error_message() : 'HTTP ' . $code) . ')';
	wpch_log('out', $type, (bool) $ok, wpch_log_result($type, $ok, (array) $data) . $sent);
	return $delivered;
}

/* ---------- Progress: what the running job is doing, for the hub's Activity page ----------
   wpch_progress('Compressing files', 40) → this job is 40% done. Inside a phase set by wpch_phase(from, to) the 0–100
   is scaled into that range (a backup before updates is 0–50% of the whole job). Sent at most every 10 s, and at
   each new step; null pct = no percentage known for this step. */

function wpch_phase($from, $to) {
	$GLOBALS['wpch_phase'] = [$from, $to];
}

function wpch_progress($step, $pct = null) {
	static $last = 0, $last_step = '';
	if (empty($GLOBALS['wpch_job'])) return; // not inside a hub job (e.g. a test or an admin page)
	[$from, $to] = $GLOBALS['wpch_phase'] ?? [0, 100];
	$total = $pct === null ? null : (int) floor($from + ($to - $from) * max(0, min(100, $pct)) / 100);
	// "Uploading piece 2 of 5" and "… 3 of 5" are the same step: counters alone don't send early
	$kind = preg_replace('/\d+/', '#', $step);
	if ($kind === $last_step && microtime(true) - $last < 10) return;
	$last = microtime(true);
	$last_step = $kind;
	$c = wpch_conn();
	if (!$c) return;
	$body = wp_json_encode(['type' => 'progress', 'ok' => true, 'data' => ['job' => $GLOBALS['wpch_job'], 'step' => $step, 'pct' => $total]]);
	$ts   = (string) time();
	// short timeout: progress is nice to have and must never hold up the job
	wp_remote_post(rtrim($c['hub'], '/') . '/api/report', [
		'timeout' => 5,
		'headers' => ['content-type' => 'application/json', 'x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $body)],
		'body'    => $body,
	]);
}

/* ---------- Activity log: what the hub asked for and what this site did, shown under Settings → Control Hub ----------
   Newest first, last WPCH_LOG_MAX entries, in a non-autoloaded option. Never holds keys, passwords or upload tickets. */

define('WPCH_LOG_MAX', 200);

function wpch_log($dir, $what, $ok, $text) {
	$log = wpch_option('wpch_log');
	$log = is_array($log) ? $log : [];
	array_unshift($log, ['t' => time(), 'dir' => $dir, 'what' => (string) $what, 'ok' => (bool) $ok, 'text' => mb_substr((string) $text, 0, 500)]);
	update_option('wpch_log', array_slice($log, 0, WPCH_LOG_MAX), false);
	wpch_flush_option_cache('wpch_log');
}

const WPCH_LOG_NAMES = [
	'status' => 'Check for updates', 'scan' => 'Malware scan', 'backup' => 'Backup', 'update' => 'Updates', 'restore' => 'Restore',
	'connector' => 'Connector update', 'user' => 'WordPress user', 'settings' => 'Site settings', 'plugin' => 'Remove plugins', 'log' => 'Activity log',
];

// what the hub asked for, in words; only the parts worth showing (never the upload ticket)
function wpch_log_request($cmd, $args) {
	switch ($cmd) {
		case 'backup':
			$what = !empty($args['update']) ? 'Backup, then install updates' : ['db' => 'Database backup', 'files' => 'Files backup'][$args['scope'] ?? ''] ?? 'Backup (database + files)';
			return $what . (isset($args['only']) ? ': ' . implode(', ', array_map('strval', (array) $args['only'])) : '');
		case 'restore':  return 'Restore backup ' . preg_replace('/^sb:/', '', (string) ($args['key'] ?? ''));
		case 'user':     return (($args['action'] ?? '') === 'delete' ? 'Delete user ' : 'Add user ') . sanitize_user((string) ($args['login'] ?? '')) . (isset($args['role']) ? ' (' . sanitize_key($args['role']) . ')' : '');
		case 'settings': return implode(', ', array_map(fn($k, $v) => sanitize_key($k) . ' ' . ($v ? 'on' : 'off'), array_keys($args), $args));
		case 'plugin':   return 'Remove plugins: ' . implode(', ', array_map('sanitize_text_field', array_map('strval', (array) ($args['plugins'] ?? []))));
		default:         return WPCH_LOG_NAMES[$cmd] ?? $cmd;
	}
}

// the result this site reported, in one line
function wpch_log_result($type, $ok, $d) {
	if (!$ok) return (string) ($d['error'] ?? 'Failed');
	switch ($type) {
		case 'backup':
			return 'Saved ' . ($d['name'] ?? '') . ' (' . size_format((int) ($d['size'] ?? 0)) . (!empty($d['parts']) ? ', ' . (int) $d['parts'] . ' pieces' : '') . ')';
		case 'update':
			$up = (array) ($d['updated'] ?? []);
			$text = $up ? 'Updated ' . implode(', ', $up) : 'Nothing to update';
			if (!empty($d['failed'])) $text .= '; failed: ' . implode(', ', array_map(fn($i) => $i . (isset($d['errors'][$i]) ? ' (' . $d['errors'][$i] . ')' : ''), (array) $d['failed']));
			if (!empty($d['rolled_back'])) $text .= '; site rolled back: ' . ($d['reason'] ?? 'health check failed');
			return $text;
		case 'status':
			return count((array) ($d['updates'] ?? [])) . ' updates pending, ' . count((array) ($d['admins'] ?? [])) . ' admin accounts' . (!empty($d['cleaned']) ? ', removed ' . size_format((int) $d['cleaned']) . ' of leftover backup files' : '');
		case 'scan':
			$n = count((array) ($d['findings'] ?? []));
			return $n ? "$n suspicious files" : 'No suspicious files';
		case 'restore':
			$text = 'Restored ' . preg_replace('/^sb:/', '', (string) ($d['key'] ?? ''));
			if (!empty($d['checked'])) $text .= !empty($d['was_broken']) ? '; the site works again' : '; checked: the site works';
			elseif (!empty($d['note'])) $text .= '; ' . $d['note'];
			return $text;
		case 'connector': return 'Now version ' . ($d['version'] ?? '?');
		case 'user':      return (($d['action'] ?? '') === 'delete' ? 'Deleted ' : 'Added ') . ($d['login'] ?? '') . (isset($d['role']) ? ' (' . $d['role'] . ')' : '');
		case 'settings':  return implode(', ', array_map(fn($k, $v) => $k . ' ' . ($v ? 'on' : 'off'), array_keys($d), $d));
		case 'plugin':    return ($d['removed'] ? 'Removed ' . implode(', ', $d['removed']) : 'Nothing to remove') . (!empty($d['missing']) ? '; not installed: ' . implode(', ', $d['missing']) : '') . (!empty($d['warning']) ? '; ' . $d['warning'] : '');
		default:          return 'Done';
	}
}

function wpch_log_table() {
	$log = wpch_option('wpch_log');
	echo '<p>What the hub asked this site to do, and what the site did and reported back. Newest first, last ' . WPCH_LOG_MAX . ' entries; times in the site\'s timezone.</p>';
	if (!is_array($log) || !$log) {
		echo '<p><em>Nothing yet.</em></p>';
		return;
	}
	echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" onsubmit="return confirm(\'Delete all ' . count($log) . ' activity log entries?\')" style="margin-bottom:8px">'
		. '<input type="hidden" name="action" value="wpch_action"><input type="hidden" name="wpch_do" value="clear_log">' . wp_nonce_field('wpch_action', '_wpnonce', true, false);
	submit_button('Clear activity log', 'secondary', 'submit', false);
	echo '</form>';
	$label = ['in' => 'Hub asked', 'out' => 'Site reported', 'denied' => 'Refused', 'local' => 'Requested here'];
	echo '<table class="widefat striped" style="max-width:1100px"><thead><tr><th style="width:150px">Time</th><th style="width:110px">Direction</th><th style="width:150px">Job</th><th>Details</th><th style="width:70px">Result</th></tr></thead><tbody>';
	foreach ($log as $e) {
		$result = $e['dir'] === 'in' ? '' : ($e['ok'] ? '<span style="color:#008a20">OK</span>' : '<span style="color:#d63638">Failed</span>');
		printf('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
			esc_html(wp_date('Y-m-d H:i:s', (int) $e['t'])), esc_html($label[$e['dir']] ?? $e['dir']),
			esc_html(WPCH_LOG_NAMES[$e['what']] ?? ($e['what'] ?: '—')), esc_html($e['text']), $result);
	}
	echo '</tbody></table>';
}

add_action('wpch_job', 'wpch_run_job', 10, 2);

function wpch_run_job($cmd, $args) {
	ignore_user_abort(true);
	@set_time_limit(0);
	wp_raise_memory_limit('admin');
	// the next step of a backup, update or restore
	if ($cmd === 'continue') {
		$s = wpch_job();
		// a repeated or out-of-date request (that step already ran, or the job ended): nothing to do
		if (!$s || ($args['job'] ?? '') !== $s['id'] || (int) ($args['step'] ?? -1) !== (int) $s['step']) return;
		if (isset($s['running']) && time() - (int) $s['saved'] < 3 * MINUTE_IN_SECONDS) return; // another request has it
		wpch_job_run($s);
		return;
	}
	// one heavy job at a time: a second backup during an update would zip a half-updated site
	if (in_array($cmd, ['backup', 'restore'], true)) {
		if (wpch_job_running()) {
			wpch_report($cmd, false, ['error' => 'Skipped: another backup, update or restore is still running on this site.']);
			return;
		}
		if ($old = wpch_job()) wpch_job_fail($old, 'Stopped: it stalled between steps, and a new backup or restore has started.');
		wpch_clean_tmp(0); // nothing runs, so anything still in the temp folder is a leftover
		wpch_job_run(['id' => wp_generate_password(20, false), 'cmd' => $cmd, 'kind' => $cmd, 'step' => 0, 'stage' => 'start', 'started' => time(), 'args' => $args]);
		return;
	}
	$GLOBALS['wpch_job'] = $cmd;
	wpch_phase(0, 100);
	try {
		switch ($cmd) {
			case 'status':  wpch_report('status', true, wpch_status() + ['cleaned' => wpch_clean_leftovers()]); break;
			case 'scan':    wpch_report('scan', true, wpch_scan()); break;
			case 'connector': wpch_self_update(); break;
			case 'user':    wpch_user($args); break;
			case 'settings': wpch_settings($args); break;
			case 'plugin':  wpch_plugin($args); break;
		}
	} catch (Throwable $e) {
		wpch_report($cmd, false, ['error' => $e->getMessage()]);
	}
}

/* ---------- Status: admin accounts + pending updates ---------- */

function wpch_admin_includes() {
	foreach (['update', 'plugin', 'theme', 'file', 'misc', 'user', 'class-wp-upgrader'] as $f) {
		require_once ABSPATH . "wp-admin/includes/$f.php";
	}
}

// premium = the update isn't served by wordpress.org (licensed vendor). These install only when someone ticks them in the hub.
function wpch_premium($u) {
	$u = (array) $u;
	return strpos((string) ($u['id'] ?? ''), 'w.org/') !== 0 && strpos((string) ($u['url'] ?? ''), '//wordpress.org/') === false;
}

/* A fresh update check, asked of wordpress.org. When it doesn't answer (a shared host's IP rate-limited, a timeout),
   WordPress keeps an emptied list, with only the premium vendors' updates in it: that looks like "nothing to update",
   and backups before updates went ahead without installing anything. So: retry, install what is listed, and say when
   the list may be short.
   Whether it answered is read two ways, either is enough: the HTTP answer itself (also when a plugin serves it from its
   own cache through pre_http_request, as on Hostinger), and what WordPress kept from the check. */
const WPCH_CHECK_TRIES = 3;
const WPCH_CHECK_PAUSE = 5; // seconds before the 2nd try, twice that before the 3rd

// what WordPress kept from the check: core always gets at least a "latest" offer; plugins and themes get a translations
// list (even on a site with only custom themes or premium plugins), or at least an entry served by wordpress.org
function wpch_answered($part) {
	$t = get_site_transient($part === 'core' ? 'update_core' : "update_$part");
	if (!is_object($t)) return false;
	if ($part === 'core') return !empty($t->updates);
	if (isset($t->translations)) return true;
	foreach (['response', 'no_update'] as $k) foreach ((array) ($t->$k ?? []) as $u) if (!wpch_premium($u)) return true;
	return false;
}

/* One check at a time on a site. The hub starts a status check and then a backup before updates a second apart, and
   both ran a check at once: each one's wp_clean_update_cache() emptied the list the other had just filled, so the
   backup read a short or empty list and skipped most updates. Now the second waits for the first, then checks itself:
   reusing the other's answer means reading what it left in WordPress's update list from another request, and on some
   sites that list doesn't last from one request to the next (an object cache that loses it).
   A MySQL named lock: released by the server if the PHP process dies. true = held, false = busy, null = no locks here. */
const WPCH_CHECK_WAIT = 120; // seconds to wait for a check already running (3 tries with pauses and timeouts)

function wpch_check_lock_name() {
	global $wpdb;
	return 'wpch_check_' . md5(DB_NAME . '|' . $wpdb->prefix); // locks are server-wide; shared hosts share the server
}

function wpch_check_lock($wait) {
	global $wpdb;
	$got = $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, %d)', wpch_check_lock_name(), $wait));
	return $got === null ? null : (int) $got === 1;
}

function wpch_check_unlock() {
	global $wpdb;
	$wpdb->query($wpdb->prepare('SELECT RELEASE_LOCK(%s)', wpch_check_lock_name()));
}

// the parts wordpress.org didn't answer for, of core, plugins and themes ([] = a good check); up to WPCH_CHECK_TRIES tries
function wpch_refresh_updates($pause = WPCH_CHECK_PAUSE) {
	wpch_admin_includes();
	$lock = wpch_check_lock(WPCH_CHECK_WAIT); // false after the wait: check anyway rather than not at all
	try {
		return wpch_check_wordpress_org($pause);
	} finally {
		if ($lock) wpch_check_unlock();
	}
}

function wpch_check_wordpress_org($pause) {
	for ($try = 1; ; $try++) {
		$ok   = ['core' => false, 'plugins' => false, 'themes' => false];
		$seen = function ($response, $url) use (&$ok) {
			if (preg_match('#//api\.wordpress\.org/(core|plugins|themes)/(?:version|update)-check/#', (string) $url, $m) && !is_wp_error($response)) {
				$ok[$m[1]] = $ok[$m[1]] || (int) wp_remote_retrieve_response_code($response) === 200;
			}
		};
		$sent = function ($response, $args, $url) use ($seen) { $seen($response, $url); return $response; };
		$pre  = function ($preempt, $args, $url) use ($seen) { if ($preempt !== false) $seen($preempt, $url); return $preempt; };
		add_filter('http_response', $sent, 10, 3);
		add_filter('pre_http_request', $pre, PHP_INT_MAX, 3);
		wp_clean_update_cache(); // force fresh checks instead of the 12h cached ones
		wp_version_check();
		wp_update_plugins();
		wp_update_themes();
		remove_filter('http_response', $sent, 10);
		remove_filter('pre_http_request', $pre, PHP_INT_MAX);
		$failed = array_keys(array_filter($ok, fn($v, $part) => !$v && !wpch_answered($part), ARRAY_FILTER_USE_BOTH));
		if (!$failed) {
			wpch_put_option('wpch_updates_checked', time());
			return [];
		}
		if ($try >= WPCH_CHECK_TRIES) break;
		sleep($pause * $try);
	}
	wpch_put_option('wpch_updates_checked', 0);
	return $failed;
}

// a check of this request's own before installing (see wpch_check_lock); the parts wordpress.org didn't answer for
function wpch_updates_ready() {
	return wpch_refresh_updates();
}

// pending updates as the last check left them
function wpch_update_list() {
	wpch_admin_includes();
	$updates = [];
	// id = what the hub sends back in args.only to pick items
	foreach (get_plugin_updates() as $file => $p) {
		$updates[] = ['id' => $file, 'type' => 'plugin', 'name' => $p->Name, 'from' => $p->Version, 'to' => $p->update->new_version, 'premium' => wpch_premium($p->update)];
	}
	foreach (get_theme_updates() as $slug => $t) {
		$updates[] = ['id' => $slug, 'type' => 'theme', 'name' => $t->get('Name'), 'from' => $t->get('Version'), 'to' => $t->update['new_version'], 'premium' => wpch_premium($t->update)];
	}
	if ($core = wpch_core_offer()) {
		$updates[] = ['id' => 'core', 'type' => 'core', 'name' => 'WordPress', 'from' => get_bloginfo('version'), 'to' => $core->current];
	}
	return $updates;
}

function wpch_status() {
	$failed  = wpch_refresh_updates();
	$updates = wpch_update_list();
	// the list may be missing wordpress.org's updates
	$check = !$failed ? [] : ['update_check' => "wordpress.org didn't answer the update check for " . implode(', ', $failed) . ' (' . WPCH_CHECK_TRIES . ' tries): free updates may be missing from this list'];

	$admins = array_map(function ($u) {
		return ['login' => $u->user_login, 'email' => $u->user_email];
	}, get_users(['role' => 'administrator']));

	// shortcut: staff only (no subscribers/customers), first 200; add paging/search if a site needs to manage customers
	$users = array_map(function ($u) {
		return ['login' => $u->user_login, 'email' => $u->user_email, 'role' => implode(', ', $u->roles)];
	}, get_users(['number' => 200, 'orderby' => 'login', 'role__not_in' => ['subscriber', 'customer']]));

	global $wpdb;
	$theme = wp_get_theme();
	$disk  = function_exists('disk_free_space') ? @disk_free_space(ABSPATH) : false;
	$total = function_exists('disk_total_space') ? @disk_total_space(ABSPATH) : false;
	$info  = [
		'name'           => get_bloginfo('name'),
		'theme'          => trim($theme->get('Name') . ' ' . $theme->get('Version')),
		'plugins_active' => count((array) get_option('active_plugins', [])),
		'plugins_total'  => count(get_plugins()),
		'users'          => (int) count_users()['total_users'],
		'db_size'        => (int) $wpdb->get_var($wpdb->prepare('SELECT SUM(data_length + index_length) FROM information_schema.TABLES WHERE table_schema = %s', DB_NAME)),
		'disk_free'      => $disk === false ? null : (int) $disk,
		'disk_total'     => $total === false ? null : (int) $total,
		'files_size'     => wpch_files_size(),
		'https'          => strpos(home_url(), 'https://') === 0,
		'indexing'       => (bool) get_option('blog_public'),
		'debug'          => defined('WP_DEBUG') && WP_DEBUG,
		'debug_log'      => defined('WP_DEBUG_LOG') && WP_DEBUG_LOG,
		'maintenance'    => (bool) get_option('wpch_maintenance'),
		'memory_limit'   => ini_get('memory_limit'),
		'server'         => $_SERVER['SERVER_SOFTWARE'] ?? '',
		// which machine the site runs on, so the hub can show the host and group sites that share a server
		'host'           => function_exists('gethostname') ? (string) @gethostname() : '',
		'ip'             => (string) ($_SERVER['SERVER_ADDR'] ?? ''),
	];
	// read from disk, not a constant: right after a self-update the old code is still in memory
	$connector = get_file_data(__FILE__, ['v' => 'Version'])['v'];

	return ['wp' => get_bloginfo('version'), 'php' => PHP_VERSION, 'connector' => $connector, 'info' => $info, 'admins' => $admins, 'users' => $users, 'updates' => $updates, 'login_url' => wp_login_url()] + $check;
}

/* ---------- Malware scan ---------- */

function wpch_files($dir) {
	if (!is_dir($dir)) return;
	// CATCH_GET_CHILD: skip folders that vanish mid-walk (WP deletes upgrade temp dirs during updates)
	$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
	foreach ($it as $f) {
		if ($f->isFile()) yield $f->getPathname();
	}
}

// Size of the WordPress folder in bytes (our temp backups left out). Walking a big site takes a while, so the result
// is kept for 12 hours, and a walk stops after 30 s: then the size counted so far is reported as a minimum.
function wpch_files_size() {
	$cached = get_transient('wpch_files_size');
	if (is_array($cached)) return $cached;
	$start = microtime(true);
	$size  = 0;
	$done  = true;
	foreach (wpch_files(ABSPATH) as $path) {
		if (strpos($path, WPCH_DIR) === 0) continue;
		$size += (int) @filesize($path);
		if (microtime(true) - $start > 30) {
			$done = false;
			break;
		}
	}
	$r = ['bytes' => $size, 'complete' => $done];
	set_transient('wpch_files_size', $r, 12 * HOUR_IN_SECONDS);
	return $r;
}

// shortcut: core checksums + uploads PHP + a few signatures. Not a full AV; add plugin checksums (downloads.wordpress.org/plugin-checksums) if needed.
function wpch_scan() {
	wpch_admin_includes();
	$findings = [];
	$add = function ($path, $reason) use (&$findings) {
		$findings[] = ['file' => str_replace(ABSPATH, '', $path), 'reason' => $reason];
	};

	wpch_progress('Checking WordPress core files', 0);
	$version = get_bloginfo('version');
	$sums    = get_core_checksums($version, get_locale()) ?: get_core_checksums($version, 'en_US');
	if (!$sums) {
		$add('(core)', 'Could not fetch core checksums from wordpress.org');
	} else {
		foreach ($sums as $file => $md5) {
			if (strpos($file, 'wp-content/') === 0) continue; // bundled themes/plugins may be removed legitimately
			if (!file_exists(ABSPATH . $file)) $add($file, 'Core file missing');
			elseif (md5_file(ABSPATH . $file) !== $md5) $add($file, 'Core file modified');
		}
		foreach (['wp-admin', 'wp-includes'] as $dir) {
			foreach (wpch_files(ABSPATH . $dir) as $path) {
				if (!isset($sums[substr($path, strlen(ABSPATH))])) $add($path, 'Unknown file in core directory');
			}
		}
		foreach (glob(ABSPATH . '*.php') as $path) {
			if (!isset($sums[basename($path)]) && basename($path) !== 'wp-config.php') $add($path, 'Unknown PHP file in site root');
		}
	}

	$uploads = wp_upload_dir()['basedir'];
	foreach (wpch_files($uploads) as $path) {
		if (preg_match('/\.(php\d?|phtml|phar)$/i', $path)) $add($path, 'PHP file in uploads');
	}

	foreach (wpch_files(WP_CONTENT_DIR) as $path) {
		if (!preg_match('/\.(php\d?|phtml|inc)$/i', $path) || strpos($path, WPCH_DIR) === 0 || filesize($path) > 2 * MB_IN_BYTES) continue;
		$src = file_get_contents($path);
		foreach (WPCH_SIGNATURES as $reason => $re) {
			if (preg_match($re, $src)) {
				$add($path, "Suspicious code: $reason");
				break;
			}
		}
	}
	return ['findings' => $findings];
}

/* ---------- Backup / update / restore: a chain of short steps ----------
   Hostinger's shared servers stop every PHP request after about 2 minutes, whatever max_execution_time says, so big
   backups never finished there. Backups (and the updates after them) and restores now run as a chain of steps of at
   most WPCH_STEP_SECONDS: a step does small pieces of work, saves where it got to after each (the wpch_job option), and
   when its time is up asks the hub for a "continue" command, which runs the next step in a new request.

   A backup is a series of volumes, each a small zip uploaded as soon as it's made: the database as SQL chunks of about
   100 MB (wpch-db.sql in each), then the files in batches of about 200 MB. The hub stores their pieces one after another
   and records which pieces make up each volume. A restore downloads and applies one volume at a time. Tables are
   restored into copies (wpchr_…) and swapped in all at once, so the site keeps working while they load; the tables they
   replace are kept (wpcho_…) until the restored site has been checked, so a failed restore can be undone. */

defined('WPCH_STEP_SECONDS') || define('WPCH_STEP_SECONDS', 50);
defined('WPCH_VOLUME_BYTES') || define('WPCH_VOLUME_BYTES', 200 * MB_IN_BYTES);
defined('WPCH_PIECE_BYTES') || define('WPCH_PIECE_BYTES', 50 * MB_IN_BYTES);
defined('WPCH_SQL_CHUNK_BYTES') || define('WPCH_SQL_CHUNK_BYTES', 100 * MB_IN_BYTES);
// already compressed: stored in the zip as they are, which is much faster than compressing them again
const WPCH_STORE_EXT = '/\.(jpe?g|png|gif|webp|avif|heic|mp4|m4v|mov|webm|mp3|m4a|ogg|zip|gz|tgz|bz2|xz|7z|rar|woff2?|pdf)$/i';
const WPCH_TMP_PREFIX = 'wpchr_';
const WPCH_OLD_PREFIX = 'wpcho_';

class WPCH_Yield extends Exception {}

function wpch_tmp_dir() {
	wp_mkdir_p(WPCH_DIR);
	if (!file_exists(WPCH_DIR . '/.htaccess')) {
		file_put_contents(WPCH_DIR . '/.htaccess', "Require all denied\nDeny from all\n");
		file_put_contents(WPCH_DIR . '/index.php', '<?php // Silence');
	}
	return WPCH_DIR;
}

// the job's temp files: job-<unguessable id>-<what>, deleted when it ends
function wpch_job_path(array $s, $what) {
	return wpch_tmp_dir() . "/job-{$s['id']}-$what";
}

// seconds left in this step, counted from the start of the request, as the host counts
function wpch_time_left() {
	return WPCH_STEP_SECONDS - (microtime(true) - ($GLOBALS['wpch_t0'] ?? $_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true)));
}

// the next piece of work takes up to about $sec seconds: without that much left, it waits for the next step. A fresh
// step always has enough (capped at 80% of a step), so every step gets something done.
function wpch_need($sec) {
	if (wpch_time_left() < min($sec, WPCH_STEP_SECONDS * 0.8)) throw new WPCH_Yield();
}

// end of a few seconds' work that stops at any point (listing files, loading SQL): 3 s, less near the step's end
function wpch_slice() {
	return microtime(true) + max(0.5, min(3, wpch_time_left() - 2));
}

// a piece of work that failed for a passing reason (a download or upload): try it again in the next step
function wpch_retry_later(array &$s, $why) {
	$s['err'] = $why;
	throw new WPCH_Yield();
}

// our options, written straight to the database (no hooks, no stale object cache in the way)
function wpch_put_option($name, $value) {
	global $wpdb;
	$wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = VALUES(option_value)", $name, maybe_serialize($value)));
	wpch_flush_option_cache($name);
}

function wpch_delete_option($name) {
	global $wpdb;
	$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name = %s", $name));
	wpch_flush_option_cache($name);
}

function wpch_job() {
	global $wpdb;
	$raw = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'wpch_job'));
	$s = $raw === null ? null : maybe_unserialize($raw);
	return is_array($s) ? $s : null;
}

function wpch_job_save(array &$s) {
	$s['saved'] = time();
	wpch_put_option('wpch_job', $s);
	wpch_put_option('wpch_lock', time());
}

function wpch_job_end(array $s) {
	foreach ((array) glob(WPCH_DIR . "/job-{$s['id']}-*") as $f) @unlink($f);
	wpch_delete_option('wpch_job');
	wpch_delete_option('wpch_lock');
}

function wpch_job_fail(array $s, $error) {
	try {
		wpch_drop_tables(WPCH_TMP_PREFIX); // a restore's half-loaded tables
	} catch (Throwable $e) {
	}
	wpch_job_end($s);
	if (($s['stage'] ?? '') === 'undo') $error = "The restore failed, and putting the site back failed too: $error";
	wpch_report($s['kind'], false, ['error' => $error] + (isset($s['key']) ? ['key' => $s['key']] : []));
}

// saves the job and asks the hub to start its next step
function wpch_job_next(array $s) {
	$s['step']++;
	unset($s['running']);
	wpch_job_save($s);
	for ($try = 1; $try <= 3; $try++) {
		if (wpch_report('continue', true, ['job' => $s['id'], 'step' => $s['step'], 'kind' => $s['kind']])) return;
		sleep(5);
	}
	// the hub can't be reached: the hourly watchdog runs the next step
}

// where the job is, for noticing a step that keeps failing at the same point
function wpch_job_pos(array $s) {
	unset($s['step'], $s['saved'], $s['running'], $s['tries'], $s['pos'], $s['err'], $s['stalls']);
	return md5(serialize($s));
}

// One step: run the job's stages (wpch_<cmd>_<stage>) until it's done or this step's time is up.
function wpch_job_run(array $s) {
	ignore_user_abort(true);
	@set_time_limit(0);
	wp_raise_memory_limit('admin');
	$GLOBALS['wpch_job'] = $s['cmd'];
	wpch_phase(0, !empty($s['update']) && $s['kind'] === 'backup' ? 50 : 100);
	$pos = wpch_job_pos($s);
	$s['tries'] = ($s['pos'] ?? '') === $pos ? ($s['tries'] ?? 0) + 1 : 0;
	$s['pos'] = $pos;
	if ($s['tries'] >= 3) {
		wpch_job_fail($s, 'Stopped: the same part of the job failed three times in a row' . (!empty($s['err']) ? " ({$s['err']})" : ''));
		return;
	}
	$s['running'] = $s['step'];
	wpch_job_save($s);
	// PHP stopped mid-step (the host's time limit, out of memory): the next step tries again from the last save
	$finished = false;
	$id = $s['id'];
	register_shutdown_function(function () use (&$finished, $id) {
		if ($finished) return;
		@ini_set('memory_limit', '-1');
		$e = error_get_last();
		$saved = wpch_job();
		if (!$saved || $saved['id'] !== $id) return;
		$saved['err'] = $e && in_array($e['type'], [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true) ? $e['message'] : 'PHP stopped before the step finished';
		try {
			wpch_job_next($saved);
		} catch (Throwable $t) {
		}
	});
	for (;;) {
		try {
			while ($s['stage'] !== 'done') {
				wpch_need(5);
				$fn = "wpch_{$s['cmd']}_{$s['stage']}";
				$fn($s);
				wpch_job_save($s);
			}
			wpch_job_end($s);
			break;
		} catch (WPCH_Yield $y) {
			$finished = true;
			wpch_job_next($s);
			return;
		} catch (Throwable $e) {
			// a restore or update that already changed the site puts it back instead of stopping
			$undo = "wpch_{$s['cmd']}_failed";
			if (function_exists($undo) && $undo($s, $e)) {
				wpch_job_save($s);
				continue;
			}
			wpch_job_fail($s, $e->getMessage());
			break;
		}
	}
	$finished = true;
}

// hourly: a job that stopped between steps (the hub couldn't start the next one) gets its next step here, twice at most
function wpch_job_watchdog() {
	$s = wpch_job();
	if (!$s || time() - (int) ($s['saved'] ?? 0) < 10 * MINUTE_IN_SECONDS) return;
	$s['stalls'] = ($s['stalls'] ?? 0) + 1;
	if ($s['stalls'] > 2) {
		wpch_job_fail($s, 'Stopped: the job stalled between steps (the hub could not start the next one)');
		return;
	}
	unset($s['running']);
	wpch_job_run($s);
}

/* ---------- Database: export in batches, restore into copies ---------- */

// a query that survives "MySQL server has gone away": connect again and repeat it (exports read in batches, so a
// repeat is cheap)
function wpch_db_query($sql) {
	global $wpdb;
	for ($try = 1; ; $try++) {
		try {
			$res = mysqli_query($wpdb->dbh, $sql);
			$err = $res ? null : [mysqli_errno($wpdb->dbh), mysqli_error($wpdb->dbh)];
		} catch (mysqli_sql_exception $e) {
			$res = false;
			$err = [$e->getCode(), $e->getMessage()];
		}
		if ($res) return $res;
		if (!in_array($err[0], [2006, 2013], true) || $try >= 3) throw new Exception("Database error: {$err[1]}");
		sleep($try);
		if (!$wpdb->check_connection(false)) $wpdb->db_connect(false);
	}
}

function wpch_db_tables($like) {
	global $wpdb;
	$res = wpch_db_query("SHOW FULL TABLES LIKE '" . mysqli_real_escape_string($wpdb->dbh, $wpdb->esc_like($like)) . "%'");
	$tables = [];
	while ($row = mysqli_fetch_row($res)) {
		if ($row[1] === 'BASE TABLE') $tables[] = $row[0]; // views would need the tables they read; WordPress has none
	}
	mysqli_free_result($res);
	return $tables;
}

function wpch_drop_tables($prefix) {
	$tables = wpch_db_tables($prefix);
	if (!$tables) return;
	wpch_db_query('SET FOREIGN_KEY_CHECKS=0');
	wpch_db_query('DROP TABLE IF EXISTS `' . implode('`, `', $tables) . '`');
}

// a table's single whole-number primary key, for reading it in key order without OFFSET (slow on big tables); '' = none
function wpch_db_int_key($t) {
	global $wpdb;
	$res  = wpch_db_query("SHOW KEYS FROM `$t` WHERE Key_name = 'PRIMARY'");
	$cols = [];
	while ($r = mysqli_fetch_assoc($res)) $cols[] = $r['Column_name'];
	mysqli_free_result($res);
	if (count($cols) !== 1) return '';
	$res  = wpch_db_query("SHOW COLUMNS FROM `$t` WHERE Field = '" . mysqli_real_escape_string($wpdb->dbh, $cols[0]) . "'");
	$type = (string) (mysqli_fetch_assoc($res)['Type'] ?? '');
	mysqli_free_result($res);
	return preg_match('/^(tiny|small|medium|big)?int\b/i', $type) ? $cols[0] : '';
}

function wpch_sql_file(array $s, $chunk) {
	return wpch_job_path($s, sprintf('db-%04d.sql', $chunk));
}

// Appends to the export's current chunk; a new chunk (with the session settings first) every WPCH_SQL_CHUNK_BYTES.
// Opening a chunk cuts it back to the saved size: anything after that came from a step that didn't finish.
function wpch_sql_write(array $s, array &$db, $text) {
	global $wpdb;
	static $fh = null, $open = '';
	if (empty($db['chunk']) || $db['bytes'] >= WPCH_SQL_CHUNK_BYTES) {
		$db['chunk'] = ($db['chunk'] ?? 0) + 1;
		$db['bytes'] = 0;
	}
	$file = wpch_sql_file($s, $db['chunk']);
	if ($open !== $file) {
		if ($fh) fclose($fh);
		$fh = fopen($file, 'cb');
		if (!$fh) throw new Exception('Cannot write the database export (is the disk full?)');
		$open = $file;
		ftruncate($fh, $db['bytes']);
		fseek($fh, 0, SEEK_END);
	}
	if (!$db['bytes']) $text = 'SET NAMES ' . ($wpdb->charset ?: 'utf8mb4') . ";\nSET FOREIGN_KEY_CHECKS=0;\n" . $text;
	if (fwrite($fh, $text) !== strlen($text)) throw new Exception('Writing the database export failed (is the disk full?)');
	fflush($fh);
	$db['bytes'] += strlen($text);
}

// One table's start, or one batch of its rows. One statement per line (values escaped, CREATE flattened), so the
// restore can read it line by line.
function wpch_dump_some(array $s, array &$db) {
	global $wpdb;
	$t = $db['tables'][$db['t']];
	if (!isset($db['key'])) {
		$res    = wpch_db_query("SHOW CREATE TABLE `$t`");
		$create = mysqli_fetch_row($res)[1];
		mysqli_free_result($res);
		$key = wpch_db_int_key($t);
		wpch_sql_write($s, $db, "DROP TABLE IF EXISTS `$t`;\n" . str_replace(["\r", "\n"], ' ', $create) . ";\n");
		$db += ['n' => 500];
		$db['key'] = $key;
		$db['after'] = null;
		$db['offset'] = 0;
		return;
	}
	$n   = $db['n'];
	$key = $db['key'];
	$sql = $key !== ''
		? "SELECT * FROM `$t`" . ($db['after'] !== null ? " WHERE `$key` > {$db['after']}" : '') . " ORDER BY `$key` LIMIT $n"
		: "SELECT * FROM `$t` LIMIT {$db['offset']}, $n";
	$res = wpch_db_query($sql);
	$ki  = null;
	if ($key !== '') {
		foreach (mysqli_fetch_fields($res) as $i => $f) if ($f->name === $key) $ki = $i;
	}
	$dbh = $wpdb->dbh;
	$out = '';
	$count = 0;
	$last = null;
	while ($row = mysqli_fetch_row($res)) {
		$out .= "INSERT INTO `$t` VALUES (" . implode(',', array_map(fn($v) => $v === null ? 'NULL' : "'" . mysqli_real_escape_string($dbh, $v) . "'", $row)) . ");\n";
		if ($ki !== null) $last = $row[$ki];
		$count++;
	}
	mysqli_free_result($res);
	if ($count) wpch_sql_write($s, $db, $out);
	if ($count < $n) {
		unset($db['key'], $db['after'], $db['offset']); // this table is done
		$db['t']++;
	} else {
		if ($ki !== null && !preg_match('/^-?\d+$/', (string) $last)) throw new Exception("Unexpected key value in $t");
		$db['after'] = $last;
		$db['offset'] += $count;
	}
	// big rows (post content, serialized options): fewer per batch; small ones: more
	$db['n'] = strlen($out) > 8 * MB_IN_BYTES ? max(20, intdiv($n, 2)) : (strlen($out) < MB_IN_BYTES ? min(5000, $n * 2) : $n);
}

function wpch_table_name($prefix, $t) {
	global $wpdb;
	return $prefix . (strpos($t, $wpdb->base_prefix) === 0 ? substr($t, strlen($wpdb->base_prefix)) : $t);
}

// an export line, aimed at the wpchr_ copy of its table. INSERT IGNORE: lines that a step which didn't finish already
// ran are run again, and mustn't stop the restore.
function wpch_import_line($line, array &$tables) {
	if (!preg_match('/^(DROP TABLE IF EXISTS|CREATE TABLE|INSERT INTO) `([^`]+)`/', $line, $m)) return $line; // SET …
	$tmp  = wpch_table_name(WPCH_TMP_PREFIX, $m[2]);
	$rest = substr($line, strlen($m[0]));
	if ($m[1] === 'INSERT INTO') return "INSERT IGNORE INTO `$tmp`$rest";
	if ($m[1] === 'DROP TABLE IF EXISTS') return "DROP TABLE IF EXISTS `$tmp`$rest";
	if (!in_array($m[2], $tables, true)) $tables[] = $m[2];
	// constraint names are unique per database, and the live table has these: let MySQL name the copy's
	$rest = preg_replace('/CONSTRAINT `[^`]*` /', '', $rest);
	$rest = preg_replace_callback('/REFERENCES `([^`]+)`/', fn($r) => 'REFERENCES `' . wpch_table_name(WPCH_TMP_PREFIX, $r[1]) . '`', $rest);
	return "CREATE TABLE `$tmp`$rest";
}

// about 3 seconds of an export file from $s['off']; true at its end
function wpch_import_some(array &$s, $file) {
	$fh = fopen($file, 'rb');
	if (!$fh) throw new Exception('Cannot read the database export');
	fseek($fh, $s['off'] ?? 0);
	wpch_db_query('SET FOREIGN_KEY_CHECKS=0');
	$tables = $s['tables'] ?? [];
	$until  = wpch_slice();
	$end    = false;
	while (microtime(true) < $until) {
		$line = fgets($fh);
		if ($line === false) {
			$end = true;
			break;
		}
		$line = rtrim($line, "\r\n");
		if ($line !== '') wpch_db_query(wpch_import_line($line, $tables));
	}
	$s['off'] = ftell($fh);
	$s['tables'] = $tables;
	fclose($fh);
	return $end;
}

// Our own options stay as they are now through a database restore: the hub connection (it may have been re-paired
// since the backup), the activity log, and the running job.
const WPCH_KEEP_OPTIONS = [WPCH_OPT, 'wpch_log', 'wpch_lock', 'wpch_job', 'wpch_seen'];

function wpch_keep_options() {
	global $wpdb;
	$keep = [];
	foreach (WPCH_KEEP_OPTIONS as $o) $keep[$o] = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $o));
	return $keep;
}

function wpch_put_kept_options(array $keep) {
	global $wpdb;
	wp_cache_flush();
	foreach ($keep as $o => $raw) {
		if ($raw === null) wpch_delete_option($o);
		else $wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = VALUES(option_value)", $o, $raw));
		wpch_flush_option_cache($o);
	}
}

// the restored copies take the live tables' places in one statement; the live ones become wpcho_…
function wpch_db_swap(array &$s) {
	global $wpdb;
	$keep  = wpch_keep_options();
	$live  = array_flip(wpch_db_tables($wpdb->base_prefix));
	$had   = [];
	$pairs = [];
	foreach ($s['tables'] as $t) {
		if (isset($live[$t])) {
			$pairs[] = "`$t` TO `" . wpch_table_name(WPCH_OLD_PREFIX, $t) . '`';
			$had[] = $t;
		}
	}
	foreach ($s['tables'] as $t) $pairs[] = '`' . wpch_table_name(WPCH_TMP_PREFIX, $t) . "` TO `$t`";
	wpch_drop_tables(WPCH_OLD_PREFIX);
	if ($pairs) wpch_db_query('RENAME TABLE ' . implode(', ', $pairs));
	wpch_put_kept_options($keep);
	$s['swapped'] = $had;
}

// and back: the live tables before the swap return, the restored ones go
function wpch_db_unswap(array $s) {
	$keep  = wpch_keep_options();
	$pairs = [];
	foreach ($s['tables'] as $t) $pairs[] = "`$t` TO `" . wpch_table_name(WPCH_TMP_PREFIX, $t) . '`';
	foreach ($s['swapped'] as $t) $pairs[] = '`' . wpch_table_name(WPCH_OLD_PREFIX, $t) . "` TO `$t`";
	if ($pairs) wpch_db_query('RENAME TABLE ' . implode(', ', $pairs));
	wpch_drop_tables(WPCH_TMP_PREFIX);
	wpch_put_kept_options($keep);
}

/* ---------- Zips ---------- */

// $items: [absolute path, name in the zip]; false = none of them exist any more. A file deleted between listing and
// zipping makes libzip fail the whole zip, so it tries once more without the missing ones.
function wpch_zip_files($zipfile, array $items) {
	for ($try = 1; ; $try++) {
		$zip = new ZipArchive();
		if ($zip->open($zipfile, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) throw new Exception('Cannot create a backup zip (is the disk full?)');
		foreach ($items as [$path, $name]) {
			if (!is_file($path) || !is_readable($path)) continue;
			$zip->addFile($path, $name);
			if (preg_match(WPCH_STORE_EXT, $name)) $zip->setCompressionName($name, ZipArchive::CM_STORE);
		}
		$empty = $zip->numFiles === 0;
		if ($zip->close() && !$empty) return true;
		@unlink($zipfile);
		if ($empty) return false;
		if ($try >= 2) throw new Exception('Writing backup zip failed (is the disk full?)');
	}
}

// One piece of a volume to the hub (Cloudflare caps a request at 100 MB), which writes it to the backup storage.
// $u = the one-time upload ticket from the backup command.
function wpch_put_piece(array &$s, $file, $offset, $len, $part) {
	$u  = $s['args']['upload'];
	$c  = wpch_conn();
	$fh = fopen($file, 'rb');
	fseek($fh, $offset);
	$ch = curl_init(add_query_arg(['name' => $u['name'], 'part' => $part, 'exp' => $u['exp'], 'tok' => $u['tok']], $u['url']));
	curl_setopt_array($ch, [
		CURLOPT_UPLOAD         => true, // PUT, streamed from disk
		CURLOPT_INFILE         => $fh,
		CURLOPT_INFILESIZE     => $len,
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_TIMEOUT        => 600,
		CURLOPT_HTTPHEADER     => ['Content-Type: application/octet-stream', 'x-wpch-site: ' . $c['id']],
	]);
	$res  = curl_exec($ch);
	$code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
	$err  = curl_error($ch);
	if (PHP_VERSION_ID < 80000) curl_close($ch); // a no-op since PHP 8.0, deprecated in 8.5
	fclose($fh);
	if ($code !== 201) wpch_retry_later($s, "Upload of backup piece $part failed (HTTP $code): " . ($err ?: substr((string) $res, 0, 300)));
}

/* ---------- Backup ----------
   start → dump (database chunks) → list (files) → pack ⇄ upload (one volume at a time) → report
   → with updates: prepare → snapshot → install → (rollback if the site broke) */

function wpch_backup_pct(array $s) {
	if ($s['stage'] === 'dump') return 10 * $s['db']['t'] / max(1, count($s['db']['tables']));
	if ($s['stage'] === 'list') return 10;
	return 10 + 90 * min(1, $s['done'] / max(1, $s['total']));
}

function wpch_backup_start(array &$s) {
	$args    = $s['args'];
	$only    = isset($args['only']) ? array_map('strval', (array) $args['only']) : null;
	// a check of its own (not the status check the hub sent just before). What's listed is installed either way; when
	// wordpress.org didn't answer for a part, its free updates may be missing from the list, and the backup says so
	$failed  = empty($args['update']) ? [] : wpch_updates_ready();
	$updates = wpch_update_list();
	// nightly / "update everything" runs leave premium updates alone
	if ($only === null) $only = array_column(array_filter($updates, fn($u) => empty($u['premium'])), 'id');
	$update = !empty($args['update']) && array_intersect(array_column($updates, 'id'), $only);
	if ($failed) $s['update_note'] = "wordpress.org didn't answer the update check for " . implode(', ', $failed) . ' (' . WPCH_CHECK_TRIES . ' tries): any of those updates missing from the list are installed at the next run.';
	// rolling back after an update needs the database; files are snapshotted separately
	// before updates the database is enough when the hub asks for it: an update's rollback puts files back from its own
	// copies of the folders it replaces, and the database from this export. A files-only backup can't roll back.
	$scope = in_array($args['scope'] ?? '', $update ? ['db'] : ['db', 'files'], true) ? $args['scope'] : 'both';
	// what to install, kept with the job: on some sites WordPress's update list doesn't last from one request to the next
	// (an object cache that loses it), and the install steps, requests later, found nothing and installed nothing
	$listed = !$update ? [] : array_values(array_map(fn($u) => [$u['type'], $u['id']], array_filter($updates, fn($u) => in_array($u['id'], $only, true))));
	$s += ['only' => array_values($only), 'listed' => $listed, 'update' => (bool) $update, 'scope' => $scope, 'volumes' => [], 'part' => 1, 'size' => 0, 'chunks' => 0, 'packed' => 0, 'done' => 0, 'total' => 0, 'listpos' => 0];
	if ($scope === 'files') {
		$s['stage'] = 'list';
		return;
	}
	global $wpdb;
	$s['db'] = ['tables' => wpch_db_tables($wpdb->base_prefix), 't' => 0];
	$s['stage'] = 'dump';
}

function wpch_backup_dump(array &$s) {
	$db = $s['db'];
	if ($db['t'] < count($db['tables'])) {
		wpch_progress('Exporting the database', wpch_backup_pct($s));
		wpch_dump_some($s, $db);
		$s['db'] = $db;
		return;
	}
	clearstatcache();
	$s['chunks'] = (int) ($db['chunk'] ?? 0);
	for ($c = 1; $c <= $s['chunks']; $c++) $s['total'] += (int) filesize(wpch_sql_file($s, $c));
	unset($s['db']);
	$s['stage'] = $s['scope'] === 'db' ? 'pack' : 'list';
}

// The files to back up, into files.txt (paths from the WordPress folder), a few seconds at a time; the folders still
// to look into are kept in the job.
function wpch_backup_list(array &$s) {
	$w  = $s['walk'] ?? ['dirs' => [''], 'bytes' => 0, 'files' => 0];
	$fh = fopen(wpch_job_path($s, 'files.txt'), 'cb');
	ftruncate($fh, $w['bytes']);
	fseek($fh, 0, SEEK_END);
	$root  = rtrim(ABSPATH, '/');
	$total = $s['total'];
	$until = wpch_slice();
	wpch_progress("Listing files ({$w['files']} so far)", 10);
	while ($w['dirs'] && microtime(true) < $until) {
		$rel   = array_pop($w['dirs']);
		$names = @scandir($rel === '' ? $root : "$root/$rel");
		if ($names === false) continue;
		$buf = '';
		foreach ($names as $name) {
			if ($name === '.' || $name === '..' || strpbrk($name, "\r\n") !== false) continue;
			$r    = $rel === '' ? $name : "$rel/$name";
			$path = "$root/$r";
			if (is_dir($path)) {
				if (!is_link($path) && !preg_match(WPCH_SKIP, "$path/")) $w['dirs'][] = $r;
			} elseif (is_file($path) && !preg_match(WPCH_SKIP, $path)) {
				$buf .= "$r\n";
				$w['files']++;
				$total += (int) @filesize($path);
			}
		}
		fwrite($fh, $buf);
	}
	fflush($fh);
	$w['bytes'] = ftell($fh);
	fclose($fh);
	$s['total'] = $total;
	if ($w['dirs']) {
		$s['walk'] = $w;
		return;
	}
	unset($s['walk']);
	$s['stage'] = 'pack';
}

// the next volume: a database chunk, or the next batch of files
function wpch_backup_pack(array &$s) {
	wpch_need(25); // compressing a volume can't be split
	$zipfile = wpch_job_path($s, 'vol.zip');
	if ($s['packed'] < $s['chunks']) {
		$c   = $s['packed'] + 1;
		$sql = wpch_sql_file($s, $c);
		$in  = (int) filesize($sql);
		wpch_progress("Compressing the database ($c of {$s['chunks']})", wpch_backup_pct($s));
		if (!wpch_zip_files($zipfile, [[$sql, 'wpch-db.sql']])) throw new Exception("Database export part $c is missing");
		if (!$s['update']) @unlink($sql); // kept until the updates are done, for rolling them back
		$s['packed'] = $c;
	} else {
		if ($s['scope'] === 'db') {
			$s['stage'] = 'report';
			return;
		}
		$fh = fopen(wpch_job_path($s, 'files.txt'), 'rb');
		fseek($fh, $s['listpos']);
		$items = [];
		$in = 0;
		while ($in < WPCH_VOLUME_BYTES && count($items) < 5000 && ($line = fgets($fh)) !== false) {
			$rel  = rtrim($line, "\n");
			$path = ABSPATH . $rel;
			if (!is_file($path)) continue; // deleted since it was listed
			$items[] = [$path, $rel];
			$in += (int) filesize($path);
		}
		$pos = ftell($fh);
		fclose($fh);
		if (!$items) {
			$s['stage'] = 'report';
			return;
		}
		wpch_progress('Compressing files', wpch_backup_pct($s));
		$made = wpch_zip_files($zipfile, $items);
		$s['listpos'] = $pos;
		if (!$made) return;
	}
	$s['done'] += $in;
	$s['pending'] = ['size' => (int) filesize($zipfile), 'off' => 0, 'first' => $s['part']];
	$s['stage'] = 'upload';
}

function wpch_backup_upload(array &$s) {
	wpch_need(20);
	$p    = $s['pending'];
	$file = wpch_job_path($s, 'vol.zip');
	$len  = min(WPCH_PIECE_BYTES, $p['size'] - $p['off']);
	wpch_progress('Uploading', wpch_backup_pct($s));
	wpch_put_piece($s, $file, $p['off'], $len, $s['part']);
	$p['off'] += $len;
	if ($p['off'] < $p['size']) {
		$s['pending'] = $p;
		$s['part']++;
		return;
	}
	$s['volumes'][] = ['first' => $p['first'], 'last' => $s['part'], 'size' => $p['size']];
	$s['size'] += $p['size'];
	$s['part']++;
	@unlink($file);
	unset($s['pending']);
	$s['stage'] = 'pack';
}

function wpch_backup_report(array &$s) {
	if (!$s['volumes']) throw new Exception('Nothing to back up: no database tables or files found');
	$a    = $s['args'];
	$data = ['key' => 'sb:' . $a['upload']['name'], 'parts' => $s['part'] - 1, 'volumes' => $s['volumes'], 'name' => $a['name'] ?? '', 'size' => $s['size'], 'update' => $s['update'], 'scope' => $s['scope']] + (isset($s['update_note']) ? ['update_note' => $s['update_note']] : []);
	for ($try = 1; !wpch_report('backup', true, $data) && $try < 3; $try++) sleep(5);
	$s['stage'] = $s['update'] ? 'prepare' : 'done';
}

/* ---------- Updates, after their backup ----------
   One plugin, theme or WordPress itself at a time, each after a local copy of the folder it replaces. The site is
   checked after each in the same request: an update that breaks the site has its folder put back straight away, while
   the site can still run the next step, and then the rest is rolled back (files from the copies, the database from
   the export made for the backup). */

function wpch_update_paths($type, $id) {
	if ($type === 'plugin') return [WP_PLUGIN_DIR . '/' . (dirname($id) === '.' ? $id : dirname($id))];
	if ($type === 'theme') return [get_theme_root($id) . '/' . $id];
	return array_merge([ABSPATH . 'wp-admin', ABSPATH . 'wp-includes'], array_filter((array) glob(ABSPATH . '*.php'), fn($f) => basename($f) !== 'wp-config.php'));
}

function wpch_backup_prepare(array &$s) {
	wpch_admin_includes();
	$s['kind'] = 'update';
	$only  = $s['only'];
	$pick  = fn($ids) => array_values(array_intersect($ids, $only));
	$items = $s['listed'] ?? null; // each install step asks wordpress.org again if WordPress no longer has the item offered
	if ($items === null) { // a job started by an older connector
		$items = [];
		foreach ($pick(array_keys(get_plugin_updates())) as $id) $items[] = ['plugin', $id];
		foreach ($pick(array_keys(get_theme_updates())) as $id) $items[] = ['theme', $id];
		if (wpch_core_offer() && $pick(['core'])) $items[] = ['core', 'core'];
	}
	$s += ['items' => $items, 'snaps' => 0, 'i' => 0, 'res' => ['updated' => [], 'failed' => [], 'errors' => []]];
	$s['stage'] = 'snapshot';
}

function wpch_snap_file(array $s, $n) {
	return wpch_job_path($s, sprintf('snap-%04d.zip', $n));
}

function wpch_backup_snapshot(array &$s) {
	if ($s['snaps'] >= count($s['items'])) {
		$s['stage'] = 'install';
		return;
	}
	wpch_need(25);
	wpch_phase(50, 100);
	wpch_progress('Saving a copy of what the updates replace', 0);
	[$type, $id] = $s['items'][$s['snaps']];
	$items = [];
	foreach (wpch_update_paths($type, $id) as $path) {
		if (strpos($path, ABSPATH) !== 0) continue;
		if (is_file($path)) $items[] = [$path, substr($path, strlen(ABSPATH))];
		else foreach (wpch_files($path) as $f) $items[] = [$f, substr($f, strlen(ABSPATH))];
	}
	if ($items) wpch_zip_files(wpch_snap_file($s, $s['snaps'] + 1), $items);
	$s['snaps']++;
}

// puts item $n's folder back from its copy; plugin and theme folders are emptied first (files the update added go)
function wpch_unsnap(array $s, $n) {
	[$type, $id] = $s['items'][$n - 1];
	$file = wpch_snap_file($s, $n);
	if (!file_exists($file)) return;
	if ($type !== 'core') foreach (wpch_update_paths($type, $id) as $path) wpch_rmdir($path);
	$zip = new ZipArchive();
	if ($zip->open($file) !== true || !$zip->extractTo(ABSPATH)) throw new Exception("Putting back $id failed");
	$zip->close();
	@unlink($file);
	if (function_exists('opcache_reset')) opcache_reset();
}

function wpch_rmdir($path) {
	if (is_link($path) || is_file($path)) return @unlink($path);
	if (!is_dir($path)) return;
	foreach ((array) scandir($path) as $name) if ($name !== '.' && $name !== '..') wpch_rmdir("$path/$name");
	@rmdir($path);
}

// the newest WordPress release offered as an upgrade (the first offer isn't always one)
function wpch_core_offer() {
	foreach ((array) get_core_updates() as $o) if (is_object($o) && ($o->response ?? '') === 'upgrade') return $o;
	return null;
}

// is this update still in WordPress's list?
function wpch_offered($type, $id) {
	if ($type === 'core') return (bool) wpch_core_offer();
	$t = get_site_transient($type === 'plugin' ? 'update_plugins' : 'update_themes');
	return is_object($t) && !empty($t->response[$id]);
}

function wpch_backup_install(array &$s) {
	if ($s['i'] >= count($s['items'])) {
		wpch_report('update', true, $s['res'] + ['rolled_back' => false]);
		$s['stage'] = 'done';
		return;
	}
	wpch_need(40);
	wpch_admin_includes();
	wpch_phase(50, 100);
	[$type, $id] = $s['items'][$s['i']];
	$s['i']++;
	wpch_progress('Updating ' . ($type === 'core' ? 'WordPress' : $id), 100 * ($s['i'] - 1) / count($s['items']));
	// WordPress checks for updates again after each install; if wordpress.org didn't answer, the item looks up to date: ask again
	if (!wpch_offered($type, $id)) wpch_refresh_updates(3);
	$skin = new Automatic_Upgrader_Skin();
	if ($type === 'plugin') $results = (new Plugin_Upgrader($skin))->bulk_upgrade([$id]);
	elseif ($type === 'theme') $results = (new Theme_Upgrader($skin))->bulk_upgrade([$id]);
	else $results = ['core' => ($offer = wpch_core_offer()) ? (new Core_Upgrader($skin))->upgrade($offer) : new WP_Error('no_offer', "wordpress.org didn't offer the WordPress update when it was time to install it; it's tried again at the next run")];
	foreach ((array) $results as $item => $r) {
		if ($r && !is_wp_error($r)) {
			$s['res']['updated'][] = $item;
			continue;
		}
		$s['res']['failed'][] = $item;
		$s['res']['errors'][$item] = is_wp_error($r) ? wpch_update_error($r) : (wpch_last_error($skin) ?: 'WordPress gave no reason');
	}
	if ($problem = wpch_health_problem(15, 45)) { // 15 s, then once more for 25 s: a slow first load; the step must end within ~2 min
		wpch_unsnap($s, $s['i']); // now, while this request still runs: the next step needs a site that loads
		$s['reason'] = $problem;
		$s['stage'] = 'rollback';
	}
}

function wpch_backup_failed(array &$s, Throwable $e) {
	if ($s['stage'] !== 'install') return false;
	try {
		wpch_unsnap($s, $s['i']);
	} catch (Throwable $t) {
	}
	$s['error'] = $e->getMessage();
	$s['stage'] = 'rollback';
	return true;
}

// the other updated folders back from their copies, then the database from the backup's export
function wpch_backup_rollback(array &$s) {
	wpch_phase(0, 100);
	wpch_progress('Rolling back the updates: ' . ($s['reason'] ?? $s['error']), null);
	for ($n = $s['i']; $n >= 1; $n--) {
		if (!file_exists(wpch_snap_file($s, $n))) continue;
		wpch_need(25);
		wpch_unsnap($s, $n);
		return;
	}
	$s += ['r' => 1, 'off' => 0, 'tables' => []];
	if ($s['r'] <= $s['chunks']) {
		if (wpch_import_some($s, wpch_sql_file($s, $s['r']))) {
			$s['r']++;
			$s['off'] = 0;
		}
		return;
	}
	if (!isset($s['swapped'])) {
		wpch_db_swap($s);
		return;
	}
	wpch_drop_tables(WPCH_OLD_PREFIX);
	if (isset($s['reason'])) wpch_report('update', true, $s['res'] + ['rolled_back' => true, 'reason' => $s['reason']]);
	else wpch_report('update', false, ['error' => $s['error'] . ' (site rolled back)']);
	$s['stage'] = 'done';
}

/* ---------- Restore ----------
   start (check the site) → per volume: download → sql → import (into wpchr_ copies) → files (each batch after a local
   safety copy of the files it replaces) → finish (swap the tables in) → check → done, or undo: the old tables and the
   safety copies go back. A site that was already broken gets no safety copies (nothing good to go back to). */

function wpch_restore_pct(array $s) {
	return 90 * min(1, $s['v'] / max(1, $s['n']));
}

function wpch_restore_start(array &$s) {
	wpch_need(40);
	$s += ['key' => (string) $s['args']['key'], 'n' => max(0, (int) ($s['args']['volumes'] ?? 0)), 'v' => 0, 'tables' => [], 'safe' => 0];
	wpch_drop_tables(WPCH_TMP_PREFIX);
	wpch_drop_tables(WPCH_OLD_PREFIX);
	wpch_progress('Checking the site before restoring', 0);
	$s['before'] = wpch_health_problem();
	$s['safety'] = !$s['before'];
	$s['stage'] = 'download';
}

// one volume (n = 0: a backup from before volumes, downloaded whole), streamed from the backup storage through the
// hub; signed like reports, with the backup key as the signed body
function wpch_restore_download(array &$s) {
	wpch_need(30);
	$file = wpch_job_path($s, 'vol.zip');
	$c    = wpch_conn();
	$ts   = (string) time();
	wpch_progress($s['n'] > 1 ? sprintf('Downloading part %d of %d', $s['v'] + 1, $s['n']) : 'Downloading the backup', wpch_restore_pct($s));
	$r = wp_remote_get(rtrim($c['hub'], '/') . '/api/backup?file=' . rawurlencode($s['key']) . ($s['n'] ? '&vol=' . $s['v'] : ''), [
		'stream' => true, 'filename' => $file, 'timeout' => 3600,
		'headers' => ['x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $s['key'])],
	]);
	$code = is_wp_error($r) ? 0 : (int) wp_remote_retrieve_response_code($r);
	if ($code === 404 || $code === 401) throw new Exception("Backup download failed: HTTP $code");
	if ($code !== 200) wpch_retry_later($s, 'Backup download failed: ' . (is_wp_error($r) ? $r->get_error_message() : "HTTP $code"));
	$zip = new ZipArchive();
	if ($zip->open($file) !== true) wpch_retry_later($s, 'Cannot open the downloaded backup zip');
	$s['vol'] = ['sql' => $zip->locateName('wpch-db.sql') !== false, 'i' => 0, 'count' => $zip->numFiles];
	$zip->close();
	$s['stage'] = $s['vol']['sql'] ? 'sql' : 'files';
}

function wpch_restore_sql(array &$s) {
	wpch_need(20);
	if (!copy('zip://' . wpch_job_path($s, 'vol.zip') . '#wpch-db.sql', wpch_job_path($s, 'restore.sql'))) throw new Exception('Cannot read the database export from the backup');
	$s['off'] = 0;
	$s['stage'] = 'import';
}

function wpch_restore_import(array &$s) {
	wpch_progress('Restoring the database', wpch_restore_pct($s));
	if (!wpch_import_some($s, wpch_job_path($s, 'restore.sql'))) return;
	@unlink(wpch_job_path($s, 'restore.sql'));
	unset($s['off']);
	$s['stage'] = 'files';
}

// before a batch is extracted: a zip of the files it will overwrite, as they are now, and a list of the ones it will add
function wpch_safety_copy(array &$s, array $names) {
	$items = [];
	$added = '';
	foreach ($names as $n) {
		if (substr($n, -1) === '/') continue;
		if (is_file(ABSPATH . $n)) $items[] = [ABSPATH . $n, $n];
		else $added .= "$n\n";
	}
	$k = $s['safe'] + 1;
	if ($items) wpch_zip_files(wpch_job_path($s, sprintf('safe-%04d.zip', $k)), $items);
	if ($added !== '' && file_put_contents(wpch_job_path($s, sprintf('safe-%04d.txt', $k)), $added) === false) throw new Exception('Cannot write the safety copy (is the disk full?)');
	$s['safe'] = $k;
}

function wpch_restore_files(array &$s) {
	wpch_need(25);
	$vol = $s['vol'];
	$zip = new ZipArchive();
	if ($zip->open(wpch_job_path($s, 'vol.zip')) !== true) throw new Exception('Cannot open backup zip');
	// never this plugin: the restore's next steps need this version of it
	$mine  = substr(plugin_dir_path(__FILE__), strlen(ABSPATH));
	$names = [];
	$bytes = 0;
	$i     = $vol['i'];
	while ($i < $vol['count'] && $bytes < WPCH_VOLUME_BYTES / 2 && count($names) < 2000) {
		$st = $zip->statIndex($i++);
		$n  = $st['name'];
		if ($n === 'wpch-db.sql' || strpos($n, '..') !== false || $n[0] === '/' || ($mine !== '' && strpos($n, $mine) === 0)) continue;
		$names[] = $n;
		$bytes += $st['size'];
	}
	if ($names && $s['tables'] && !isset($s['swapped'])) { // the database first, once all its parts are loaded
		$zip->close();
		wpch_db_swap($s);
		$s['changed'] = true;
		return;
	}
	if ($names) {
		wpch_progress('Restoring files', wpch_restore_pct($s) + 90 / max(1, $s['n']) * $i / max(1, $vol['count']));
		if ($s['safety']) wpch_safety_copy($s, $names);
		$s['changed'] = true;
		if (!$zip->extractTo(ABSPATH, $names)) throw new Exception('Extracting files failed');
	}
	$zip->close();
	$s['vol']['i'] = $i;
	if ($i < $vol['count']) return;
	@unlink(wpch_job_path($s, 'vol.zip'));
	unset($s['vol']);
	$s['v']++;
	$s['stage'] = $s['v'] < max(1, $s['n']) ? 'download' : 'finish';
}

function wpch_restore_finish(array &$s) {
	if ($s['tables'] && !isset($s['swapped'])) {
		wpch_db_swap($s);
		$s['changed'] = true;
		return;
	}
	if (function_exists('opcache_reset')) opcache_reset();
	$s['stage'] = 'check';
}

function wpch_restore_check(array &$s) {
	wpch_need(45);
	wpch_progress('Checking the restored site works', 92);
	$key    = $s['key'];
	$before = $s['before'];
	$after  = wpch_health_problem();
	if ($after && $s['safety']) {
		$s['undo_report'] = ['key' => $key, 'rolled_back' => true, 'reason' => $after, 'error' => "The restored site didn't work ($after), so it was put back as it was before the restore."];
		$s['stage'] = 'undo';
		return;
	}
	wpch_drop_tables(WPCH_OLD_PREFIX);
	if ($after && strpos($after, 'unreachable') !== false && $after === $before) {
		// the site can't reach itself (some hosts block it): restored, but neither check could run
		wpch_report('restore', true, ['key' => $key, 'checked' => false, 'note' => "Couldn't check the site afterwards: $after"]);
	} elseif ($after) {
		wpch_report('restore', false, ['key' => $key, 'restored' => true, 'error' => "Restored, but the site still doesn't work: $after. It wasn't working before the restore either ($before)."]);
	} else {
		wpch_report('restore', true, ['key' => $key, 'checked' => true, 'was_broken' => (bool) $before]);
	}
	$s['stage'] = 'done';
}

function wpch_restore_failed(array &$s, Throwable $e) {
	if ($s['stage'] === 'undo' || empty($s['changed']) || !$s['safety']) return false;
	$s['undo_report'] = ['key' => $s['key'], 'error' => $e->getMessage() . ' (site put back as it was)'];
	$s['stage'] = 'undo';
	return true;
}

// the tables from before, then the safety copies, newest first
function wpch_restore_undo(array &$s) {
	wpch_progress('Putting the site back as it was', null);
	if (isset($s['swapped'])) {
		wpch_db_unswap($s);
		unset($s['swapped']);
		$s['tables'] = [];
		return;
	}
	if ($s['safe'] > 0) {
		wpch_need(25);
		$zipfile = wpch_job_path($s, sprintf('safe-%04d.zip', $s['safe']));
		$added   = wpch_job_path($s, sprintf('safe-%04d.txt', $s['safe']));
		if (file_exists($added)) {
			foreach (file($added, FILE_IGNORE_NEW_LINES) as $n) @unlink(ABSPATH . $n);
			@unlink($added);
		}
		if (file_exists($zipfile)) {
			$zip = new ZipArchive();
			if ($zip->open($zipfile) !== true || !$zip->extractTo(ABSPATH)) throw new Exception('Putting files back failed');
			$zip->close();
			@unlink($zipfile);
		}
		$s['safe']--;
		return;
	}
	if (function_exists('opcache_reset')) opcache_reset();
	wpch_drop_tables(WPCH_TMP_PREFIX);
	wpch_report('restore', false, $s['undo_report']);
	$s['stage'] = 'done';
}

/* Does the site still load? null = yes, else why not. With $patience (seconds), a page that times out or answers with a
   passing server error (502/503/504/508, Cloudflare's 52x) is asked again until that much time has gone: the first
   load after an update (Elementor rebuilding its files, a cold cache, a busy shared server at night) often takes
   longer than 15 seconds, and those sites were rolled back every night. An HTTP 500 or a critical error counts at once.
   It stays inside this request: a site that really hangs can't run the next step, so the rollback has to happen here. */
function wpch_health_problem($timeout = 30, $patience = 0, $pause = 5) {
	$until = microtime(true) + $patience;
	foreach ([home_url('/'), wp_login_url()] as $url) {
		for ($try = 1; ; $try++) {
			[$problem, $passing] = wpch_health_once($url, $timeout);
			if (!$problem) break;
			$left = $until - microtime(true);
			if (!$passing || $try >= 3 || $left < $pause + 5) return $try > 1 ? "$problem (tried $try times)" : $problem;
			sleep($pause);
			$timeout = (int) max(5, min(25, $left - $pause));
		}
	}
	return null;
}

// one try: [problem or null, whether the problem may pass]
function wpch_health_once($url, $timeout) {
	$r = wp_remote_get(add_query_arg('wpch_health', time(), $url), ['timeout' => $timeout, 'sslverify' => false]);
	if (is_wp_error($r)) return ["$url unreachable: " . $r->get_error_message(), true];
	$code = wp_remote_retrieve_response_code($r);
	if ($code >= 500) return ["$url returned HTTP $code", in_array($code, [502, 503, 504, 508, 520, 521, 522, 523, 524], true)];
	if (stripos(wp_remote_retrieve_body($r), 'critical error') !== false) return ["$url shows a critical error", false];
	return [null, false];
}

function wpch_update_error(WP_Error $e) {
	// premium plugins/themes only hand WordPress a download link while their license is active
	if ($e->get_error_code() === 'no_package') return 'No download available: activate its license on the site, or update it from the vendor.';
	$msg = wp_strip_all_tags($e->get_error_message());
	// WordPress keeps the details apart: which files it couldn't copy or write ("wp-includes/x.php, …"), or why a
	// download failed. A list of names or a line of text is added; anything else (HTTP codes, arrays of options) isn't.
	$data = $e->get_error_data();
	if (is_array($data) && $data && array_values($data) === $data && count(array_filter($data, 'is_string')) === count($data)) $data = implode(', ', $data);
	if (is_string($data) && ($data = trim(wp_strip_all_tags($data))) !== '' && stripos($msg, $data) === false) {
		$msg .= ' (' . (strlen($data) > 500 ? substr($data, 0, 500) . '…' : $data) . ')';
	}
	return $msg;
}

// bulk upgrades usually return false and leave the real error in the skin's messages
function wpch_last_error($skin) {
	if (method_exists($skin, 'get_errors')) { // not on every WP version; a fatal here would roll the site back
		foreach (array_reverse((array) $skin->get_errors()->get_error_messages()) as $m) return wp_strip_all_tags($m);
	}
	foreach (array_reverse((array) $skin->get_upgrade_messages()) as $m) {
		if (stripos($m, 'error') !== false || stripos($m, 'fail') !== false || stripos($m, 'not available') !== false) return wp_strip_all_tags($m);
	}
	return '';
}

// Our temp files: backup zips, SQL dumps, and libzip's half-written "<name>.zip.XXXXXX" from a zip that never finished
// closing. Not .htaccess (glob skips dotfiles) or index.php, which keep the folder closed to the web.
function wpch_tmp_files() {
	return array_values(array_filter((array) glob(WPCH_DIR . '/*'), fn($f) => is_file($f) && basename($f) !== 'index.php'));
}

// Deletes temp files older than $max_age seconds, except the running job's; returns the bytes freed. A job PHP never
// finished (killed on a time or memory limit) skips its own cleanup, and those leftovers filled up sites' disks.
function wpch_clean_tmp($max_age) {
	$freed = 0;
	$job   = wpch_job();
	$mine  = $job ? WPCH_DIR . "/job-{$job['id']}-" : null;
	foreach (wpch_tmp_files() as $f) {
		if ($mine && strpos($f, $mine) === 0) continue;
		if (time() - (int) @filemtime($f) < $max_age) continue;
		$size = (int) @filesize($f);
		if (@unlink($f)) $freed += $size;
	}
	return $freed;
}

// a backup, update or restore holds the lock, renewed at every save; 30 minutes without one and it counts as dead
function wpch_job_running() {
	$since = (int) wpch_option('wpch_lock');
	return $since && time() - $since < 30 * MINUTE_IN_SECONDS;
}

// leftovers of jobs that died: everything when no job runs, else only what no live job can still be writing
function wpch_clean_leftovers() {
	return wpch_clean_tmp(wpch_job_running() ? 6 * HOUR_IN_SECONDS : 0);
}

// hourly, so leftovers go even when the hub doesn't check this site for a while; and a stalled job gets going again
add_action('wpch_cleanup', function () {
	wpch_job_watchdog();
	wpch_clean_leftovers();
});
add_action('init', function () {
	if (!wp_next_scheduled('wpch_cleanup')) wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'wpch_cleanup');
});
register_deactivation_hook(__FILE__, function () {
	wp_clear_scheduled_hook('wpch_cleanup');
	wpch_delete_option('wpch_job');
	wpch_delete_option('wpch_lock');
	wpch_clean_tmp(0);
});

/* ---------- Self-update: install the connector zip the hub serves ---------- */

function wpch_self_update() {
	wpch_admin_includes();
	// the zip unpacks to wp-control-hub/; any other folder name would install a second copy
	if (dirname(plugin_basename(__FILE__)) !== 'wp-control-hub') {
		throw new Exception('Plugin folder is "' . dirname(plugin_basename(__FILE__)) . '", not "wp-control-hub": reinstall it once from the hub zip.');
	}
	$up = new Plugin_Upgrader(new Automatic_Upgrader_Skin());
	$r  = $up->install(rtrim(wpch_conn()['hub'], '/') . '/wp-control-hub.zip', ['overwrite_package' => true]);
	if (!$r || is_wp_error($r)) {
		throw new Exception('Connector update failed: ' . (is_wp_error($r) ? $r->get_error_message() : implode(' ', (array) $up->skin->get_upgrade_messages())));
	}
	if (function_exists('opcache_reset')) opcache_reset();
	wpch_report('connector', true, ['version' => get_file_data(__FILE__, ['v' => 'Version'])['v']]);
	wpch_report('status', true, wpch_status());
}

/* ---------- Users: add / delete from the hub ---------- */

function wpch_user($args) {
	wpch_admin_includes();
	$login = sanitize_user((string) ($args['login'] ?? ''), true);
	if ($login === '') throw new Exception('Username is required');

	if (($args['action'] ?? '') === 'add') {
		$email = sanitize_email((string) ($args['email'] ?? ''));
		$role  = (string) ($args['role'] ?? '');
		if (!is_email($email)) throw new Exception("Invalid email for $login");
		if (!get_role($role)) throw new Exception("Role \"$role\" does not exist on this site");
		// random password never leaves the site; WordPress emails the user a link to set their own
		$id = wp_insert_user(['user_login' => $login, 'user_email' => $email, 'role' => $role, 'user_pass' => wp_generate_password(32)]);
		if (is_wp_error($id)) throw new Exception($id->get_error_message());
		wp_new_user_notification($id, null, 'user');
		wpch_report('user', true, ['action' => 'add', 'login' => $login, 'role' => $role]);
	} elseif (($args['action'] ?? '') === 'delete') {
		$user = get_user_by('login', $login);
		if (!$user) throw new Exception("User $login not found");
		$admins = get_users(['role' => 'administrator', 'exclude' => [$user->ID], 'number' => 1, 'fields' => 'ID']);
		if (in_array('administrator', $user->roles, true) && !$admins) throw new Exception("$login is the last administrator; add another admin first");
		// their posts go to another admin instead of being deleted
		if (!wp_delete_user($user->ID, $admins ? (int) $admins[0] : null)) throw new Exception("Deleting $login failed");
		wpch_report('user', true, ['action' => 'delete', 'login' => $login]);
	} else {
		throw new Exception('Unknown user action');
	}
	wpch_report('status', true, wpch_status());
}

/* ---------- Plugins: remove (deactivate, then delete like Plugins → Delete, which runs the plugin's uninstall) ---------- */

// args: action "remove", plugins: plugin files ("folder/file.php"). Plugins that aren't installed are listed as missing.
function wpch_plugin($args) {
	wpch_admin_includes();
	if (($args['action'] ?? '') !== 'remove') throw new Exception('Unknown plugin action');
	$want = [];
	foreach ((array) ($args['plugins'] ?? []) as $p) {
		$p = (string) $p;
		if (!preg_match('~^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.php$~', $p) || validate_file($p) !== 0) throw new Exception("Not a plugin file: $p");
		if (dirname($p) === dirname(plugin_basename(__FILE__))) throw new Exception("The connector can't remove itself");
		$want[] = $p;
	}
	if (!$want) throw new Exception('No plugins given');
	$installed = get_plugins();
	$present = array_values(array_filter($want, fn($p) => isset($installed[$p])));
	$missing = array_values(array_diff($want, $present));
	$removed = [];
	if ($present) {
		// WPvivid's uninstall deletes its local backup folder when its "clear folder on uninstall" option is on: keep those files
		$wpvivid = get_option('wpvivid_common_setting');
		if (is_array($wpvivid) && !empty($wpvivid['uninstall_clear_folder'])) update_option('wpvivid_common_setting', ['uninstall_clear_folder' => false] + $wpvivid);
		deactivate_plugins($present);
		$r = delete_plugins($present);
		if ($r === null) throw new Exception("WordPress can't write to the plugins folder without FTP details, so nothing was deleted (the plugins are now deactivated)");
		if (is_wp_error($r)) throw new Exception('Deleting failed: ' . wpch_update_error($r) . ' (the plugins are now deactivated)');
		wp_clean_plugins_cache(false);
		$left = get_plugins();
		$removed = array_values(array_filter($present, fn($p) => !isset($left[$p])));
		if ($still = array_diff($present, $removed)) throw new Exception('Still installed after deleting: ' . implode(', ', $still));
	}
	$d = ['action' => 'remove', 'removed' => $removed, 'missing' => $missing];
	if ($removed && ($problem = wpch_health_problem(15, 45))) $d['warning'] = "the site doesn't load properly since: $problem";
	wpch_report('plugin', true, $d);
	wpch_report('status', true, wpch_status());
}

/* ---------- Site settings: debug mode (wp-config.php) and maintenance mode ---------- */

// args: maintenance / debug / debug_log => bool
function wpch_settings($args) {
	$set = [];
	foreach (['maintenance', 'debug', 'debug_log'] as $k) if (isset($args[$k])) $set[$k] = (bool) $args[$k];
	if (isset($set['maintenance'])) update_option('wpch_maintenance', $set['maintenance'] ? 1 : 0);
	$config = [];
	// debug output never goes on the page for visitors; errors only reach wp-content/debug.log when the log is on
	if (isset($set['debug'])) $config += ['WP_DEBUG' => $set['debug'], 'WP_DEBUG_DISPLAY' => false];
	if (isset($set['debug_log'])) $config['WP_DEBUG_LOG'] = $set['debug_log'];
	if ($config) wpch_config_set($config);
	wpch_report('settings', true, $set);
	$status = wpch_status();
	foreach (['debug', 'debug_log'] as $k) if (isset($set[$k])) $status['info'][$k] = $set[$k]; // constants in memory are still the old values
	wpch_report('status', true, $status);
}

// same lookup WordPress itself uses: ABSPATH, or one folder up
function wpch_config_path() {
	if (file_exists(ABSPATH . 'wp-config.php')) return ABSPATH . 'wp-config.php';
	if (file_exists(dirname(ABSPATH) . '/wp-config.php')) return dirname(ABSPATH) . '/wp-config.php';
	throw new Exception('wp-config.php not found');
}

// Sets define()s in wp-config.php: replaces existing ones, else inserts before the "stop editing" line.
function wpch_config_set($consts) {
	$file = wpch_config_path();
	$src  = file_get_contents($file);
	if ($src === false || !is_writable($file)) throw new Exception('wp-config.php is not writable by PHP');
	foreach ($consts as $name => $value) {
		$line = "define( '$name', " . ($value ? 'true' : 'false') . ' );';
		$re   = '/define\s*\(\s*([\'"])' . $name . '\1\s*,\s*[^)]*\)\s*;/';
		if (preg_match($re, $src)) {
			$src = preg_replace($re, $line, $src, 1);
			continue;
		}
		$at = stripos($src, "/* That's all");
		if ($at === false && preg_match('/require_once\s*\(?\s*ABSPATH\s*\.\s*[\'"]wp-settings\.php/', $src, $m, PREG_OFFSET_CAPTURE)) $at = $m[0][1];
		if ($at === false) throw new Exception("Can't find where to add $name in wp-config.php");
		$src = substr_replace($src, "$line\n", $at, 0);
	}
	// write a temp file and rename over: a half-written wp-config.php would take the site down
	$tmp = $file . '.wpch-' . wp_generate_password(8, false);
	if (file_put_contents($tmp, $src) === false) throw new Exception('Could not write wp-config.php');
	@chmod($tmp, fileperms($file) & 0777);
	if (!rename($tmp, $file)) {
		@unlink($tmp);
		throw new Exception('Could not replace wp-config.php');
	}
	if (function_exists('opcache_invalidate')) opcache_invalidate($file, true);
}
