<?php
/**
 * Plugin Name: WP Control Hub Connector
 * Description: Links this site to WP Control Hub: malware scans, admin account checks, backups to a Hetzner Storage Box, updates with automatic rollback, remote restore. Settings → Control Hub: back up now, restore a backup, and see (or clear) what the hub did on this site.
 * Version: 0.12.0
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
	$since = (int) wpch_option('wpch_lock');
	$busy  = $since && time() - $since < 2 * HOUR_IN_SECONDS;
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
	if (!in_array($cmd, ['status', 'scan', 'backup', 'restore', 'connector', 'user', 'settings'], true)) {
		return new WP_Error('wpch_cmd', 'Unknown command', ['status' => 400]);
	}
	$args = (array) ($p['args'] ?? []);
	wpch_log('in', $cmd, true, wpch_log_request($cmd, $args));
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

function wpch_report($type, $ok, $data) {
	$c = wpch_conn();
	if (!$c) return;
	$body = wp_json_encode(['type' => $type, 'ok' => $ok, 'data' => $data]);
	$ts   = (string) time();
	$res  = wp_remote_post(rtrim($c['hub'], '/') . '/api/report', [
		'timeout' => 30,
		'headers' => ['content-type' => 'application/json', 'x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $body)],
		'body'    => $body,
	]);
	$code = is_wp_error($res) ? 0 : (int) wp_remote_retrieve_response_code($res);
	$sent = $code >= 200 && $code < 300 ? '' : ' (not delivered to the hub: ' . (is_wp_error($res) ? $res->get_error_message() : 'HTTP ' . $code) . ')';
	wpch_log('out', $type, (bool) $ok, wpch_log_result($type, $ok, (array) $data) . $sent);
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
	'connector' => 'Connector update', 'user' => 'WordPress user', 'settings' => 'Site settings', 'log' => 'Activity log',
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
	// one heavy job at a time: a second backup during an update would zip a half-updated site
	$heavy = in_array($cmd, ['backup', 'restore'], true);
	if ($heavy) {
		if (wpch_job_running()) {
			wpch_report($cmd, false, ['error' => 'Skipped: another backup, update or restore is still running on this site.']);
			return;
		}
		update_option('wpch_lock', time(), false);
		wpch_flush_option_cache('wpch_lock');
		wpch_clean_tmp(0); // we hold the lock, so anything still in the temp folder is a leftover
		// a PHP fatal error (out of memory, time limit) skips finally{}, but shutdown functions still run:
		// delete the half-made backup, free the lock and tell the hub now instead of leaving it waiting
		register_shutdown_function(function () use (&$heavy, $cmd) {
			if (!$heavy) return; // finished normally
			wpch_clean_tmp(0);
			delete_option('wpch_lock');
			@ini_set('memory_limit', '-1'); // the report needs a little memory; a fatal may have used it all
			$e   = error_get_last();
			$why = $e && in_array($e['type'], [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true) ? $e['message'] : 'PHP stopped before it finished';
			try {
				wpch_report($cmd, false, ['error' => "Stopped: $why. Temporary backup files were deleted."]);
			} catch (Throwable $t) {
			}
		});
	}
	$GLOBALS['wpch_job'] = $cmd;
	wpch_phase(0, 100);
	try {
		switch ($cmd) {
			case 'status':  wpch_report('status', true, wpch_status() + ['cleaned' => wpch_clean_leftovers()]); break;
			case 'scan':    wpch_report('scan', true, wpch_scan()); break;
			case 'backup':  wpch_backup($args); break;
			case 'restore': wpch_restore($args); break;
			case 'connector': wpch_self_update(); break;
			case 'user':    wpch_user($args); break;
			case 'settings': wpch_settings($args); break;
		}
	} catch (Throwable $e) {
		wpch_report($cmd, false, ['error' => $e->getMessage()]);
	} finally {
		if ($heavy) {
			delete_option('wpch_lock');
			wpch_flush_option_cache('wpch_lock');
			$heavy = false; // tells the shutdown function the job ended normally
		}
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

function wpch_status() {
	wpch_admin_includes();
	wp_clean_update_cache(); // force fresh checks instead of the 12h cached ones
	wp_version_check();
	wp_update_plugins();
	wp_update_themes();

	$updates = [];
	// id = what the hub sends back in args.only to pick items
	foreach (get_plugin_updates() as $file => $p) {
		$updates[] = ['id' => $file, 'type' => 'plugin', 'name' => $p->Name, 'from' => $p->Version, 'to' => $p->update->new_version, 'premium' => wpch_premium($p->update)];
	}
	foreach (get_theme_updates() as $slug => $t) {
		$updates[] = ['id' => $slug, 'type' => 'theme', 'name' => $t->get('Name'), 'from' => $t->get('Version'), 'to' => $t->update['new_version'], 'premium' => wpch_premium($t->update)];
	}
	$core = get_core_updates();
	if ($core && $core[0]->response === 'upgrade') {
		$updates[] = ['id' => 'core', 'type' => 'core', 'name' => 'WordPress', 'from' => get_bloginfo('version'), 'to' => $core[0]->current];
	}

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
	];
	// read from disk, not a constant: right after a self-update the old code is still in memory
	$connector = get_file_data(__FILE__, ['v' => 'Version'])['v'];

	return ['wp' => get_bloginfo('version'), 'php' => PHP_VERSION, 'connector' => $connector, 'info' => $info, 'admins' => $admins, 'users' => $users, 'updates' => $updates, 'login_url' => wp_login_url()];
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

/* ---------- Backup / update / restore ---------- */

function wpch_tmp($ext) {
	wp_mkdir_p(WPCH_DIR);
	if (!file_exists(WPCH_DIR . '/.htaccess')) {
		file_put_contents(WPCH_DIR . '/.htaccess', "Require all denied\nDeny from all\n");
		file_put_contents(WPCH_DIR . '/index.php', '<?php // Silence');
	}
	return WPCH_DIR . '/' . wp_generate_password(24, false) . ".$ext"; // unguessable name, deleted after use
}

// One statement per line (values escaped, CREATE flattened) so import can stream line by line.
function wpch_dump_db($file) {
	global $wpdb;
	$dbh = $wpdb->dbh;
	$out = fopen($file, 'wb');
	fwrite($out, "SET NAMES " . ($wpdb->charset ?: "utf8mb4") . ";\nSET FOREIGN_KEY_CHECKS=0;\n");
	$tables = $wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($wpdb->base_prefix) . '%'));
	foreach ($tables as $i => $t) {
		wpch_progress('Exporting the database', 100 * $i / max(1, count($tables)));
		$create = $wpdb->get_row("SHOW CREATE TABLE `$t`", ARRAY_N)[1];
		fwrite($out, "DROP TABLE IF EXISTS `$t`;\n" . str_replace(["\r", "\n"], ' ', $create) . ";\n");
		$res = mysqli_query($dbh, "SELECT * FROM `$t`", MYSQLI_USE_RESULT);
		if (!$res) throw new Exception("Dump of $t failed: " . mysqli_error($dbh));
		while ($row = mysqli_fetch_row($res)) {
			$vals = array_map(function ($v) use ($dbh) {
				return $v === null ? 'NULL' : "'" . mysqli_real_escape_string($dbh, $v) . "'";
			}, $row);
			fwrite($out, "INSERT INTO `$t` VALUES (" . implode(',', $vals) . ");\n");
		}
		mysqli_free_result($res);
	}
	fclose($out);
}

function wpch_import_db($file) {
	global $wpdb;
	$in = fopen($file, 'rb');
	while (($line = fgets($in)) !== false) {
		$line = rtrim($line, "\r\n");
		if ($line !== '' && !mysqli_query($wpdb->dbh, $line)) {
			$err = mysqli_error($wpdb->dbh);
			fclose($in);
			throw new Exception("SQL import failed: $err");
		}
	}
	fclose($in);
	wp_cache_flush();
}

// shortcut: assumes wp-content lives inside ABSPATH and the site fits in one S3 PUT (5 GB); use multipart upload beyond that
// $scope: 'both' | 'db' | 'files'
function wpch_make_backup($scope = 'both') {
	$zipfile = wpch_tmp('zip');
	$zip = new ZipArchive();
	if ($zip->open($zipfile, ZipArchive::CREATE) !== true) throw new Exception('Cannot create zip');
	$sql = null;
	$ok  = false;
	try {
		// share of the backup: database export, listing files, compressing (the slow part), then uploading (wpch_store)
		[$from, $to] = $GLOBALS['wpch_phase'] ?? [0, 100];
		$at = fn($a, $b) => wpch_phase($from + ($to - $from) * $a / 100, $from + ($to - $from) * $b / 100);
		if ($scope !== 'files') {
			$at(0, $scope === 'db' ? 50 : 15);
			$sql = wpch_tmp('sql');
			wpch_dump_db($sql);
			$zip->addFile($sql, 'wpch-db.sql');
		}
		if ($scope !== 'db') {
			$at(15, 20);
			$n = 0;
			foreach (wpch_files(ABSPATH) as $path) {
				if (preg_match(WPCH_SKIP, $path)) continue;
				$zip->addFile($path, substr($path, strlen(ABSPATH)));
				if (++$n % 2000 === 0) wpch_progress("Collecting files ($n so far)", null);
			}
		}
		$at($scope === 'db' ? 50 : 20, 60);
		wpch_progress('Compressing', 0);
		// libzip does the real work in close(); PHP 8+ can report how far it got
		if (method_exists($zip, 'registerProgressCallback')) $zip->registerProgressCallback(0.01, fn($r) => wpch_progress('Compressing', 100 * $r));
		$ok = $zip->close();
		$at(60, 100);
	} finally {
		// a failed dump or zip used to leave both files behind
		if ($sql) @unlink($sql);
		if (!$ok) @unlink($zipfile);
	}
	if (!$ok) throw new Exception('Writing backup zip failed (is the disk full?)');
	return $zipfile;
}

// Sends the zip to the hub in pieces (Cloudflare caps a request at 100 MB); the hub writes them to the backup storage.
// $u = the one-time upload ticket from the backup command.
function wpch_store($file, $u, $chunk = 90 * MB_IN_BYTES) {
	$size  = filesize($file);
	$parts = max(1, (int) ceil($size / $chunk));
	$c     = wpch_conn();
	$fh    = fopen($file, 'rb');
	try {
		for ($i = 1; $i <= $parts; $i++) {
			wpch_progress("Uploading piece $i of $parts", 100 * ($i - 1) / $parts);
			$len = min($chunk, $size - ($i - 1) * $chunk);
			$url = add_query_arg(['name' => $u['name'], 'part' => $i, 'exp' => $u['exp'], 'tok' => $u['tok']], $u['url']);
			for ($try = 1; ; $try++) {
				fseek($fh, ($i - 1) * $chunk);
				$ch = curl_init($url);
				curl_setopt_array($ch, [
					CURLOPT_UPLOAD         => true, // PUT, streamed from disk
					CURLOPT_INFILE         => $fh,
					CURLOPT_INFILESIZE     => $len,
					CURLOPT_RETURNTRANSFER => true,
					CURLOPT_TIMEOUT        => 900,
					CURLOPT_HTTPHEADER     => ['Content-Type: application/octet-stream', 'x-wpch-site: ' . $c['id']],
				]);
				$res  = curl_exec($ch);
				$code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
				$err  = curl_error($ch);
				if (PHP_VERSION_ID < 80000) curl_close($ch); // a no-op since PHP 8.0, deprecated in 8.5
				if ($code === 201) break;
				if ($try >= 3) throw new Exception("Upload of backup piece $i/$parts failed (HTTP $code): " . ($err ?: substr((string) $res, 0, 300)));
				sleep(5 * $try);
			}
		}
	} finally {
		fclose($fh);
	}
	return ['key' => 'sb:' . $u['name'], 'parts' => $parts];
}

// Our temp files: backup zips, SQL dumps, and libzip's half-written "<name>.zip.XXXXXX" from a zip that never finished
// closing. Not .htaccess (glob skips dotfiles) or index.php, which keep the folder closed to the web.
function wpch_tmp_files() {
	return array_values(array_filter((array) glob(WPCH_DIR . '/*'), fn($f) => is_file($f) && basename($f) !== 'index.php'));
}

// Deletes temp files older than $max_age seconds; returns the bytes freed. A job PHP never finished (killed on a time
// or memory limit) skips its own cleanup, and those leftovers filled up sites' disks.
function wpch_clean_tmp($max_age) {
	$freed = 0;
	foreach (wpch_tmp_files() as $f) {
		if (time() - (int) @filemtime($f) < $max_age) continue;
		$size = (int) @filesize($f);
		if (@unlink($f)) $freed += $size;
	}
	return $freed;
}

// a backup, update or restore holds the lock; after 2 hours it counts as dead (the process was killed)
function wpch_job_running() {
	$since = (int) wpch_option('wpch_lock');
	return $since && time() - $since < 2 * HOUR_IN_SECONDS;
}

// leftovers of jobs that died: everything when no job runs, else only what no live job can still be writing
function wpch_clean_leftovers() {
	return wpch_clean_tmp(wpch_job_running() ? 6 * HOUR_IN_SECONDS : 0);
}

// hourly, so leftovers go even when the hub doesn't check this site for a while
add_action('wpch_cleanup', 'wpch_clean_leftovers');
add_action('init', function () {
	if (!wp_next_scheduled('wpch_cleanup')) wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'wpch_cleanup');
});
register_deactivation_hook(__FILE__, function () {
	wp_clear_scheduled_hook('wpch_cleanup');
	wpch_clean_tmp(0);
});

// Our own options come through a database restore unchanged: the hub connection (it may have been re-paired since
// the backup), the activity log, and the lock of the job doing the restore.
const WPCH_KEEP_OPTIONS = [WPCH_OPT, 'wpch_log', 'wpch_lock'];

function wpch_restore_db($zipfile) {
	$sql    = wpch_tmp('sql');
	$safety = wpch_tmp('sql');
	$keep   = [];
	foreach (WPCH_KEEP_OPTIONS as $o) $keep[$o] = wpch_option($o);
	try {
		if (!copy("zip://$zipfile#wpch-db.sql", $sql)) throw new Exception('Cannot read database dump from backup');
		wpch_dump_db($safety);
		try {
			wpch_import_db($sql);
		} catch (Throwable $e) {
			wpch_import_db($safety);
			throw $e;
		}
	} finally {
		@unlink($sql);
		@unlink($safety);
		foreach ($keep as $o => $v) {
			if ($v === false) delete_option($o);
			else update_option($o, $v, false);
			wpch_flush_option_cache($o);
		}
	}
}

// what a backup zip holds: 'both', 'db' or 'files'
function wpch_zip_scope($zipfile) {
	$zip = new ZipArchive();
	if ($zip->open($zipfile) !== true) throw new Exception('Cannot open backup zip');
	$db    = $zip->locateName('wpch-db.sql') !== false;
	$files = $zip->numFiles > ($db ? 1 : 0);
	$zip->close();
	return $db && $files ? 'both' : ($db ? 'db' : 'files');
}

function wpch_restore_zip($zipfile) {
	$zip = new ZipArchive();
	if ($zip->open($zipfile) !== true) throw new Exception('Cannot open backup zip');

	// Database first (files-only backups have none), with a safety dump so a failed import doesn't leave a half-restored DB
	if ($zip->locateName('wpch-db.sql') !== false) {
		wpch_progress('Restoring the database', 0);
		wpch_restore_db($zipfile);
	}

	$names = [];
	for ($i = 0; $i < $zip->numFiles; $i++) {
		$n = $zip->getNameIndex($i);
		if ($n !== 'wpch-db.sql' && strpos($n, '..') === false) $names[] = $n;
	}
	// shortcut: overwrites files but doesn't delete ones added after the backup (e.g. new plugin files)
	// in batches, so the hub can show how far it got; db-only backup: nothing to extract
	foreach (array_chunk($names, 500) as $i => $batch) {
		wpch_progress('Restoring files', 40 + 60 * $i * 500 / max(1, count($names)));
		if (!$zip->extractTo(ABSPATH, $batch)) throw new Exception('Extracting files failed');
	}
	$zip->close();
	if (function_exists('opcache_reset')) opcache_reset();
}

function wpch_health_problem() {
	foreach ([home_url('/'), wp_login_url()] as $url) {
		$r = wp_remote_get(add_query_arg('wpch_health', time(), $url), ['timeout' => 30, 'sslverify' => false]);
		if (is_wp_error($r)) return "$url unreachable: " . $r->get_error_message();
		$code = wp_remote_retrieve_response_code($r);
		if ($code >= 500) return "$url returned HTTP $code";
		if (stripos(wp_remote_retrieve_body($r), 'critical error') !== false) return "$url shows a critical error";
	}
	return null;
}

// $only: update ids to install (null = everything pending)
function wpch_update($zipfile, $only = null) {
	$pick    = function ($ids) use ($only) { return $only === null ? $ids : array_values(array_intersect($ids, $only)); };
	$skin    = new Automatic_Upgrader_Skin();
	$updated = [];
	$failed  = [];
	$errors  = []; // id => why it failed
	$collect = function ($results) use (&$updated, &$failed, &$errors, $skin) {
		foreach ((array) $results as $item => $r) {
			if ($r && !is_wp_error($r)) { $updated[] = $item; continue; }
			$failed[] = $item;
			$errors[$item] = is_wp_error($r) ? wpch_update_error($r) : (wpch_last_error($skin) ?: 'WordPress gave no reason');
		}
	};
	if ($plugins = $pick(array_keys(get_plugin_updates()))) {
		wpch_progress('Updating ' . count($plugins) . ' plugins', 0);
		$collect((new Plugin_Upgrader($skin))->bulk_upgrade($plugins));
	}
	if ($themes = $pick(array_keys(get_theme_updates()))) {
		wpch_progress('Updating ' . count($themes) . ' themes', 60);
		$collect((new Theme_Upgrader($skin))->bulk_upgrade($themes));
	}
	$core = get_core_updates();
	if ($core && $core[0]->response === 'upgrade' && $pick(['core'])) {
		wpch_progress('Updating WordPress', 75);
		$collect(['core' => (new Core_Upgrader($skin))->upgrade($core[0])]);
	}

	wpch_progress('Checking the site still works', 90);
	if ($problem = wpch_health_problem()) {
		wpch_phase(0, 100);
		wpch_progress('Rolling back: ' . $problem, null);
		wpch_restore_zip($zipfile);
		return ['updated' => $updated, 'failed' => $failed, 'errors' => $errors, 'rolled_back' => true, 'reason' => $problem];
	}
	return ['updated' => $updated, 'failed' => $failed, 'errors' => $errors, 'rolled_back' => false];
}

function wpch_update_error(WP_Error $e) {
	// premium plugins/themes only hand WordPress a download link while their license is active
	if ($e->get_error_code() === 'no_package') return 'No download available: activate its license on the site, or update it from the vendor.';
	return wp_strip_all_tags($e->get_error_message());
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

function wpch_backup($args) {
	$only = isset($args['only']) ? array_map('strval', (array) $args['only']) : null;
	$updates = wpch_status()['updates'];
	// nightly / "update everything" runs leave premium updates alone
	if ($only === null) $only = array_column(array_filter($updates, fn($u) => empty($u['premium'])), 'id');
	$will_update = !empty($args['update']) && array_intersect(array_column($updates, 'id'), $only);
	// rollback after an update needs both database and files
	$scope = $will_update ? 'both' : (in_array($args['scope'] ?? '', ['db', 'files'], true) ? $args['scope'] : 'both');
	wpch_phase(0, $will_update ? 50 : 100);
	$zip = wpch_make_backup($scope);
	try {
		$stored = wpch_store($zip, $args['upload']);
		if ($will_update) wpch_phase(50, 100);
		wpch_report('backup', true, $stored + ['name' => $args['name'] ?? '', 'size' => filesize($zip), 'update' => (bool) $will_update, 'scope' => $scope]);
		if ($will_update) {
			try {
				wpch_report('update', true, wpch_update($zip, $only));
			} catch (Throwable $e) {
				wpch_restore_zip($zip); // updates half-applied: put the site back
				wpch_report('update', false, ['error' => $e->getMessage() . ' (site rolled back)']);
			}
		}
	} finally {
		@unlink($zip);
	}
}

/* Restore: download the backup, check the site, make a local safety copy of what the restore will replace, restore,
   then check the site again (homepage and login page load, no "critical error"). If the site worked before and doesn't
   after, the safety copy goes back and the restore is reported as failed. A site that was already broken gets no safety
   copy (there's nothing good to go back to) and is only checked afterwards. */
function wpch_restore($args) {
	$zip    = wpch_tmp('zip');
	$safety = null;
	$key    = (string) $args['key'];
	try {
		// streamed from the backup storage through the hub; signed like reports (signed body = backup key)
		$c  = wpch_conn();
		$ts = (string) time();
		wpch_phase(0, 30);
		wpch_progress('Downloading the backup', 0);
		$r  = wp_remote_get(rtrim($c['hub'], '/') . '/api/backup?file=' . rawurlencode($key), [
			'stream' => true, 'filename' => $zip, 'timeout' => 3600,
			'headers' => ['x-wpch-site' => $c['id'], 'x-wpch-ts' => $ts, 'x-wpch-sig' => wpch_sign($c['secret'], $ts, $key)],
		]);
		if (is_wp_error($r) || wp_remote_retrieve_response_code($r) !== 200) {
			throw new Exception('Backup download failed: ' . (is_wp_error($r) ? $r->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code($r)));
		}

		wpch_phase(30, 60);
		wpch_progress('Checking the site before restoring', 0);
		$before = wpch_health_problem();
		if (!$before) {
			wpch_progress('Making a safety copy of the site', 5);
			try {
				$safety = wpch_make_backup(wpch_zip_scope($zip));
			} catch (Throwable $e) {
				throw new Exception('Could not make a safety copy before restoring, so nothing was changed: ' . $e->getMessage());
			}
		}

		wpch_phase(60, 90);
		try {
			wpch_restore_zip($zip);
		} catch (Throwable $e) {
			if (!$safety) throw $e;
			wpch_progress('Restore failed: putting the site back', null);
			wpch_restore_zip($safety);
			throw new Exception($e->getMessage() . ' (site put back as it was)');
		}

		wpch_phase(90, 100);
		wpch_progress('Checking the restored site works', 0);
		$after = wpch_health_problem();
		if ($after && $safety) {
			wpch_progress('Putting the site back: ' . $after, null);
			wpch_restore_zip($safety);
			wpch_report('restore', false, ['key' => $key, 'rolled_back' => true, 'reason' => $after,
				'error' => "The restored site didn't work ($after), so it was put back as it was before the restore."]);
			return;
		}
		if ($after && strpos($after, 'unreachable') !== false && $after === $before) {
			// the site can't reach itself (some hosts block it): restored, but neither check could run
			wpch_report('restore', true, ['key' => $key, 'checked' => false, 'note' => "Couldn't check the site afterwards: $after"]);
			return;
		}
		if ($after) {
			wpch_report('restore', false, ['key' => $key, 'restored' => true,
				'error' => "Restored, but the site still doesn't work: $after. It wasn't working before the restore either ($before)."]);
			return;
		}
		wpch_report('restore', true, ['key' => $key, 'checked' => true, 'was_broken' => (bool) $before]);
	} finally {
		@unlink($zip);
		if ($safety) @unlink($safety);
	}
}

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
