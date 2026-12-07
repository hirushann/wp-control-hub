<?php
$W = getenv('WORK') ?: __DIR__;
// what the site looks like: every table's rows (hashed) and every file's hash
$db = mysqli_connect('localhost', 'root', '', 'wp', 0, $GLOBALS['W'] . '/mysql.sock'); mysqli_set_charset($db, 'utf8mb4');
$out = ['tables' => [], 'files' => []];
$r = mysqli_query($db, 'SHOW TABLES');
while ([$t] = mysqli_fetch_row($r)) {
	$rows = [];
	$q = mysqli_query($db, "SELECT * FROM `$t`");
	while ($row = mysqli_fetch_assoc($q)) {
		if ($t === 'wp_options' && in_array($row['option_name'], ['wpch_job', 'wpch_lock', 'wpch_seen', 'wpch_log', 'wpch_connection'])) continue;
		unset($row['option_id']);
		$rows[] = md5(serialize($row));
	}
	sort($rows);
	$out['tables'][$t] = count($rows) . ':' . md5(implode(',', $rows));
}
ksort($out['tables']);
$site = $GLOBALS['W'] . '/site/';
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($site, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
	$rel = substr($f->getPathname(), strlen($site));
	if (strpos($rel, 'wp-content/plugins/wp-control-hub/') === 0 || strpos($rel, 'wp-content/wpch-backups/') === 0) continue;
	$out['files'][$rel] = md5_file($f->getPathname());
}
ksort($out['files']);
$opt = fn($n) => mysqli_fetch_row(mysqli_query($db, "SELECT option_value FROM wp_options WHERE option_name = '$n'"))[0] ?? null;
$out['secret'] = unserialize($opt('wpch_connection') ?? 'b:0;')['secret'] ?? null;
$out['blogname'] = $opt('blogname');
$out['job'] = $opt('wpch_job') !== null;
$out['lock'] = $opt('wpch_lock') !== null;
$out['temp'] = array_values(array_map('basename', array_filter(glob($site . 'wp-content/wpch-backups/*'), fn($f) => basename($f) !== 'old.zip' && basename($f) !== 'index.php')));
echo json_encode($out);
